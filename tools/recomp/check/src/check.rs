//! Builds one translated routine for MIPS and compares it with the original over many inputs.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use object::read::archive::ArchiveFile;
use object::{Object, ObjectSection, ObjectSymbol};
use unicorn_engine::Mips64CpuModel;

use crate::emu::{INSTRUCTIONS, QUIET_INSTRUCTIONS, REWRITE_INSTRUCTIONS, Abi, Case, End, Recorded, Side, detail, difference, prefix_difference, execute, execute_with_prefix, mix, plausible, keeps_data_in_fp, Trace, swap_doublewords};
use crate::unit::{self, Unit};

/// The little-endian name of a big-endian target.
fn triple(big: &str, little: bool) -> String {
    if little { big.replacen("mips", "mipsel", 1).replacen("mipsel64", "mips64el", 1) } else { big.into() }
}

/// The rustc target, CPU and ISA features of an image's ABI. The targets turn MIPS32 and release 2 on by
/// their own features, which a CPU choice alone leaves in place.
fn target(abi: Abi) -> (&'static str, &'static str, &'static str) {
    match abi {
        Abi::O32 => ("mips-unknown-linux-gnu", "mips2", "-mips32r2,-mips32,-mips4_32r2,-mips4_32,+mips2"),
        Abi::N64 => ("mips64-unknown-linux-gnuabi64", "mips3", "-mips64r2,-mips32r2,-mips64,-mips32,-mips5,-mips4_32r2,-mips4_32,+mips3"),
    }
}

/// Where a routine's rewrite and its unknown callees go: the routine's own 256 MB jump region, so calls
/// link straight to the original addresses.
fn region(abi: Abi, routine: u64, offset: u64) -> u64 {
    let address = routine & !0x0fff_ffff | offset;
    if abi == Abi::O32 { address & 0xffff_ffff } else { address }
}

/// Ghidra's names for instructions that C cannot express.
const PRIVILEGED: [&str; 7] = [
    "cacheOp", "setCopReg", "SYNC", "TLB_write_indexed_entry", "TLB_write_random_entry", "TLB_read_indexed_entry",
    "TLB_probe_for_matching_entry",
];

pub struct Image {
    pub abi: Abi,
    pub segments: Vec<(u64, Vec<u8>)>,
    /// Routine name to address and size.
    pub routines: HashMap<String, (u64, u64)>,
    pub names: HashMap<u64, String>,
    /// Code that routines jump into, which has no unit of its own.
    pub tails: Vec<std::ops::Range<u64>>,
    pub recorded: HashMap<u64, Vec<Recorded>>,
    /// Indirect call sites and how many argument registers each sets, from the pipeline.
    pub indirect: HashMap<u64, u32>,
    /// Routines labelled strlen, whatever the confidence.
    pub strlen: Vec<u64>,
    /// Physical addresses of routines that leave the argument registers as they found them.
    pub keeping: Vec<u64>,
    /// The processor the image runs on.
    pub cpu: Mips64CpuModel,
    /// Check the rewrite built for, and run in, little-endian.
    pub little: bool,
    /// The $gp the image's code expects.
    pub gp: u64,
    /// Print both traces of a case that differs.
    pub trace: bool,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "status", content = "cause", rename_all = "lowercase")]
pub enum Verdict {
    Pass,
    /// Passed, including on calls recorded from a real boot.
    PassRecorded,
    /// Neither side returns, and they did the same things up to the instruction limit.
    PassPrefix,
    /// The cause, and where the two first part.
    Differs(String, String),
    /// Nothing could be compared.
    Unchecked(String),
}

/// What rewritten units need beyond themselves.
#[derive(Default)]
pub struct Extra {
    /// The `recomp_rt` rlib.
    runtime: Option<PathBuf>,
    /// The generated `registers.rs`, which units reach as `crate::registers`.
    registers: Option<PathBuf>,
    /// Data the facts name, by name.
    pub data: HashMap<String, u64>,
}

impl Extra {
    /// What the units are compiled against, as far as it changes what they do.
    pub fn contents(&self) -> Result<[Vec<u8>; 2]> {
        let read = |path: &Option<PathBuf>| path.as_ref().map_or(Ok(Vec::new()), std::fs::read);
        Ok([read(&self.runtime)?, read(&self.registers)?])
    }

    pub fn build(runtime: Option<&Path>, registers: Option<&Path>, abi: Abi, little: bool, dir: &Path) -> Result<Extra> {
        let registers = registers.map(|r| r.canonicalize().with_context(|| format!("cannot read {}", r.display()))).transpose()?;
        let Some(source) = runtime else { return Ok(Extra { runtime: None, registers, data: HashMap::new() }) };
        let rlib = dir.join("librecomp_rt.rlib");
        // its assembly saves and moves FPU registers, which the assembler refuses without one
        tool(rustc(abi, little, true).args(["--crate-type", "rlib", "--crate-name", "recomp_rt", "-o"]).arg(&rlib).arg(source))?;
        any_float_abi(&rlib)?;
        Ok(Extra { runtime: Some(rlib), registers, data: HashMap::new() })
    }
}

/// rustc for the image's ISA, without the standard library.
fn rustc(abi: Abi, little: bool, fp: bool) -> Command {
    let (big, cpu, isa) = target(abi);
    let triple = triple(big, little);
    let mut command = Command::new("rustc");
    command
        .args(["--sysroot", "/opt/sysroot", "--target", &triple, "-Zcrate-attr=no_std", "-Zcrate-attr=no_builtins", "--edition", "2021", "-A", "warnings"])
        .args(["-Copt-level=2", "-Crelocation-model=static"])
        .arg(format!("-Ctarget-cpu={cpu}"))
        .arg(format!("-Ctarget-feature={},+noabicalls,{isa}", if fp { "-soft-float" } else { "+soft-float" }))
        .args(["-Cpanic=abort", "-Ccodegen-units=1"]);
    command
}

struct Rewrite {
    segments: Vec<(u64, Vec<u8>)>,
    entry: u64,
    text: std::ops::Range<u64>,
    stubs: HashMap<u64, String>,
}

/// An address as a 64-bit CPU holds it: a 32-bit one is sign-extended.
pub fn canonical(abi: Abi, address: u64) -> u64 {
    match abi {
        Abi::O32 => address as u32 as i32 as i64 as u64,
        Abi::N64 if address >> 31 == 1 => address | 0xffff_ffff_0000_0000,
        Abi::N64 => address,
    }
}

fn tool(command: &mut Command) -> Result<()> {
    let out = command.env("RUSTC_BOOTSTRAP", "1").output().with_context(|| format!("cannot run {command:?}"))?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).lines().find(|l| l.contains("error")).unwrap_or("failed"));
    }
    Ok(())
}

/// Marks every member of `rlib` as fitting any float ABI: the linker otherwise refuses
/// the runtime, built with the FPU, beside a unit built without it.
fn any_float_abi(rlib: &Path) -> Result<()> {
    let mut bytes = std::fs::read(rlib)?;
    let mut fields = Vec::new();
    for member in ArchiveFile::parse(&*bytes)?.members() {
        let member = member?;
        let Ok(object) = object::File::parse(member.data(&*bytes)?) else { continue };
        let flags = object.section_by_name(".MIPS.abiflags").and_then(|s| s.file_range());
        // fp_abi is the eighth byte of the section; 0 is Val_GNU_MIPS_ABI_FP_ANY
        fields.extend(flags.map(|(at, _)| (member.file_range().0 + at + 7) as usize));
    }
    for at in fields {
        bytes[at] = 0;
    }
    Ok(std::fs::write(rlib, bytes)?)
}

/// Where a global lives: at the address its `g_` name carries, or where the facts put a datum of that name.
fn data_address(name: &str, abi: Abi, extra: &Extra) -> Option<u64> {
    let carried = name.strip_prefix("g_").and_then(|hex| u64::from_str_radix(hex, 16).ok()).map(|a| canonical(abi, a));
    carried.or_else(|| extra.data.get(name).copied())
}

fn build(source: &Path, unit: &Unit, routine: u64, image: &Image, extra: &Extra, dir: &Path) -> Result<Rewrite> {
    let (object_file, elf_file) = (dir.join("r.o"), dir.join("r.elf"));
    let triple = triple(target(image.abi).0, image.little);
    let text = std::fs::read_to_string(source)?;
    // the runtime's FP register moves need the FPU; other units stay off it so the compiler cannot use it
    let fp = ["mtc1", "mfc1", "ctc1", "cfc1"].iter().any(|m| text.contains(m));
    let mut compile = rustc(image.abi, image.little, fp);
    compile.args(["--extern"]).arg(format!("libc=/opt/sysroot/liblibc-{triple}.rlib"));
    if let Some(rlib) = &extra.runtime {
        compile.arg("--extern").arg(format!("recomp_rt={}", rlib.display()));
    }
    let source = match &extra.registers {
        Some(registers) => {
            let wrapped = dir.join("unit.rs");
            std::fs::write(&wrapped, format!("{text}\n#[path = {registers:?}]\nmod registers;\n"))?;
            wrapped
        }
        None => source.to_path_buf(),
    };
    tool(compile.args(["--crate-type", "lib", "--emit=obj", "--crate-name", "x", "-o"]).arg(&object_file).arg(&source))?;
    let bytes = std::fs::read(&object_file)?;
    let object = object::File::parse(&*bytes)?;
    let mut stubs = HashMap::new();
    let mut symbols = Vec::new();
    for symbol in object.symbols().filter(|s| s.is_undefined()) {
        let name = symbol.name()?;
        // mangled names come from core, which the link provides
        if name.is_empty() || name.starts_with("_R") || name.starts_with("_ZN") {
            continue;
        }
        let data = unit.statics.iter().any(|s| s == name).then(|| data_address(name, image.abi, extra)).flatten();
        // the image's own memset may be beyond a direct jump, and then ours to stand in for like any callee
        let reachable = |at: &u64| !matches!(name, "memset" | "memcpy" | "memmove") || at >> 28 == routine >> 28;
        let address = match image.routines.get(name).map(|r| r.0).filter(reachable).or(data) {
            Some(address) => address,
            // compiler-builtins, which the libraries provide
            None if name.starts_with("__") => continue,
            None => {
                let address = canonical(image.abi, region(image.abi, routine, 0x0d00_0000)) + 8 * stubs.len() as u64;
                stubs.insert(address, name.to_string());
                address
            }
        };
        let address = if image.abi == Abi::O32 { address & 0xffff_ffff } else { address };
        symbols.push(format!("--defsym={name}={address:#x}"));
    }
    let sysroot = String::from_utf8(Command::new("rustc").args(["--print", "sysroot"]).output()?.stdout)?;
    let linker = format!("{}/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld", sysroot.trim());
    let libraries = std::fs::read_dir(format!("/opt/sysroot/lib/rustlib/{triple}/lib"))?.map(|e| Ok(e?.path())).collect::<Result<Vec<_>>>()?;
    tool(Command::new(linker)
        .args(["-flavor", "gnu", "--gc-sections", "--unresolved-symbols=ignore-all", "-e", &unit.name])
        .arg(format!("-Ttext={:#x}", region(image.abi, routine, 0x0e00_0000)))
        .args(symbols)
        .arg("-o")
        .arg(&elf_file)
        .arg(&object_file)
        .args(&extra.runtime)
        .args(libraries))?;
    let bytes = std::fs::read(&elf_file)?;
    let elf = object::File::parse(&*bytes)?;
    let mut segments = Vec::new();
    let mut text = 0..0;
    for section in elf.sections() {
        let address = canonical(image.abi, section.address());
        let name = section.name()?;
        if name == ".text" {
            text = address..address + section.size();
        }
        let allocated = matches!(section.flags(), object::SectionFlags::Elf { sh_flags } if sh_flags & u64::from(object::elf::SHF_ALLOC) != 0);
        if allocated && section.size() > 0 {
            let mut data = section.data()?.to_vec();
            data.resize(section.size() as usize, 0);
            segments.push((address, data));
        }
    }
    Ok(Rewrite { segments, entry: canonical(image.abi, elf.entry()), text, stubs })
}

fn case(unit: &Unit, abi: Abi, n: u64, pointers: bool) -> Case {
    let seed = mix(0x5347_4921, n);
    // every 32-bit value sits sign-extended in its register
    let word = |w: u32| canonical(Abi::O32, w.into());
    let mut args = Vec::new();
    for (i, (&mask, &pointer)) in unit.signature.params.iter().zip(&unit.pointers).enumerate() {
        let r = mix(seed, 0x3000 + i as u64);
        if abi == Abi::O32 && mask == u64::MAX {
            args.resize(args.len() + args.len() % 2, 0);
            args.extend([word(plausible(r)), word(plausible(r >> 7))]);
        } else if pointer {
            args.push(word(0x8010_0000 + 0x1_0000 * i as u32));
        } else if unit.signed[i] && mask < u32::MAX.into() {
            // the ABI has the caller extend it
            let sign = 32 - mask.count_ones();
            args.push(word(((plausible(r) << sign) as i32 >> sign) as u32));
        } else {
            args.push(word(plausible(r) & mask as u32));
        }
    }
    Case { args, seed, pointers, recorded: None }
}

/// Runs the rewrite on the original's case. Little-endian o32 keeps a 64-bit value's halves the other way round,
/// going in and coming out.
fn run_rewrite(side: &Side, case: &Case, unit: &Unit, prefix: Option<&Trace>) -> Result<Trace> {
    if side.little.is_none() || side.abi != Abi::O32 {
        return execute_with_prefix(side, case, prefix);
    }
    let mut trace = execute_with_prefix(side, &swap_doublewords(case, &unit.signature), prefix)?;
    if let End::Returned(v0, v1) = trace.end {
        if unit.signature.result == u64::MAX {
            trace.end = End::Returned(v1, v0);
        }
    }
    Ok(trace)
}

/// A frame restore with only buffer-relative loads and a local branch can move without changing its effects.
fn has_identical_restore(body: &[u32], rewrite: &Rewrite, little: bool) -> bool {
    let [0x00a0_1025, loads @ .., 0x1440_0002, delay, 0x2402_0001, 0x03e0_0008, 0] = body else { return false };
    let mut registers = 0u32;
    for &w in loads.iter().chain(std::iter::once(delay)) {
        if w & 0xffe0_0000 != 0xdc80_0000 { return false; }
        registers |= 1 << (w >> 16 & 31);
    }
    if registers != 0xe0ff_0000 || loads.len() != 10 || !rewrite.text.contains(&rewrite.entry) || rewrite.entry % 4 != 0 {
        return false;
    }
    let size = body.len() * 4;
    if rewrite.text.end - rewrite.entry < size as u64 { return false; }
    rewrite.segments.iter().any(|(base, bytes)| {
        let Some(start) = rewrite.entry.checked_sub(*base).and_then(|n| usize::try_from(n).ok()) else { return false };
        let Some(end) = start.checked_add(size) else { return false };
        bytes.get(start..end).is_some_and(|bytes| bytes.chunks_exact(4).zip(body).all(|(bytes, &word)| {
            bytes == if little { word.to_le_bytes() } else { word.to_be_bytes() }
        }))
    })
}

pub fn check(source: &Path, address: u64, image: &Image, extra: &Extra, cases: u64, dir: &Path) -> Result<Verdict> {
    let unit = unit::parse(&std::fs::read_to_string(source)?, image.abi)?;
    let Some(name) = image.names.get(&address) else { return Ok(Verdict::Unchecked("not in the code map".into())) };
    let size = image.routines[name].1;
    if let Some(register) = unit::left_by_call(&std::fs::read_to_string(source)?) {
        return Ok(Verdict::Differs("register a call left".into(), format!("{register} reaches a store, device access or result")));
    }
    if !image.segments.iter().any(|(base, b)| *base <= address && address - base < b.len() as u64) {
        return Ok(Verdict::Unchecked("its bytes are not loaded".into()));
    }
    if unit.externs.keys().any(|n| PRIVILEGED.contains(&n.as_str())) {
        return Ok(Verdict::Unchecked("privileged instructions".into()));
    }
    if unit.statics.iter().any(|name| data_address(name, image.abi, extra).is_none()) {
        return Ok(Verdict::Unchecked("globals declared by name".into()));
    }
    let rewrite = match build(source, &unit, address, image, extra, dir) {
        Ok(r) => r,
        Err(e) => return Ok(Verdict::Unchecked(format!("does not build: {e}"))),
    };
    let mut callees = image.names.clone();
    callees.extend(rewrite.stubs.clone());
    let body: Vec<u32> = image
        .segments
        .iter()
        .find(|(at, bytes)| (*at..*at + bytes.len() as u64).contains(&address))
        .map(|(at, bytes)| bytes[(address - at) as usize..].chunks_exact(4).take(size as usize / 4).map(|w| u32::from_be_bytes(w.try_into().unwrap())).collect())
        .unwrap_or_default();
    if image.abi == Abi::N64 && has_identical_restore(&body, &rewrite, image.little) {
        return Ok(Verdict::Pass);
    }
    let fp_moves = keeps_data_in_fp(&body);
    let original = Side {
        little: None,
        instructions: INSTRUCTIONS,
        abi: image.abi,
        cpu: image.cpu,
        segments: &image.segments,
        entry: address,
        body: address..address + size,
        tails: &image.tails,
        callees: &image.names,
        signatures: &unit.externs,
        gp: image.gp,
        fp_moves,
        indirect: Some(&image.indirect),
        strlen: &image.strlen,
        keeping: &image.keeping,
    };
    // where the rewrite keeps its own copies of string literals
    let own: Vec<std::ops::Range<u64>> =
        rewrite.segments.iter().map(|(at, b)| (*at & 0xffff_ffff)..(*at & 0xffff_ffff) + b.len() as u64).collect();
    let translated = Side {
        little: image.little.then_some(image.segments.len()),
        instructions: REWRITE_INSTRUCTIONS,
        abi: image.abi,
        cpu: image.cpu,
        segments: &[image.segments.clone(), rewrite.segments].concat(),
        entry: rewrite.entry,
        body: rewrite.text,
        tails: &[],
        callees: &callees,
        signatures: &unit.externs,
        gp: image.gp,
        fp_moves,
        indirect: None,
        strlen: &image.strlen,
        keeping: &[],
    };
    let real = image.recorded.get(&address).map_or(&[][..], Vec::as_slice).iter().enumerate().map(|(n, r)| Case {
        args: r.args.clone(),
        seed: mix(0x5347_4921, n as u64),
        pointers: false,
        recorded: Some(r.clone()),
    });
    let (mut compared, mut replayed, mut faults, mut endless, mut quiet, mut overran) = (0, 0, 0, 0, 0, 0);
    let mut partial = false;
    // a second round, for a routine every ordinary case faulted in
    for mut case in real.chain((0..2 * cases).map(|n| case(&unit, image.abi, n, n >= cases))) {
        if case.pointers && (compared > 0 || endless > 0) {
            break;
        }
        let (mut a, mut budget) = (execute(&original, &case)?, INSTRUCTIONS);
        if a.end == End::Limit && a.events() == 0 && !a.stuck {
            budget = QUIET_INSTRUCTIONS;
            a = execute(&Side { instructions: budget, body: original.body.clone(), ..original }, &case)?;
        }
        if let Some(recorded) = &mut case.recorded {
            recorded.write_spilled(&a);
        }
        if a.end == End::Limit && (a.events() > 0 || a.stuck) {
            // on the original's own budget: with more, one that only gets further would leave nothing to compare
            let b = run_rewrite(&Side { instructions: budget, body: translated.body.clone(), ..translated }, &case, &unit, None)?;
            // a rewrite that gets out may only have spent fewer instructions on the same long loop
            if !a.stuck && matches!(b.end, End::Returned(..)) {
                continue;
            }
            if let Some(cause) = prefix_difference(&a, &b) {
                return Ok(Verdict::Differs(cause.into(), detail(&a, &b, cause)));
            }
            // on other memory a spin or a long loop may end, so neither rules out the second round
            *if a.stuck || budget > INSTRUCTIONS { &mut quiet } else { &mut endless } += 1;
            continue;
        }
        if a.end == End::Overran {
            let b = run_rewrite(&translated, &case, &unit, Some(&a))?;
            if let Some(cause) = prefix_difference(&a, &b) {
                return Ok(Verdict::Differs(cause.into(), detail(&a, &b, cause)));
            }
            overran += 1;
            continue;
        }
        if !matches!(a.end, End::Returned(..)) {
            faults += matches!(a.end, End::Fault(_)) as u64;
            continue;
        }
        let mut b = run_rewrite(&translated, &case, &unit, None)?;
        // a short text elsewhere than in a literal is as likely some other zeroed memory
        b.texts.retain(|at, t| t.len() >= 4 || own.iter().any(|r| r.contains(at)));
        let unfinished = case.recorded.as_ref().is_some_and(|r| r.returned == Some(false));
        if let Some(cause) = difference(&a, &b, image.abi, unit.signature.result) {
            if image.trace {
                eprintln!("args {:x?}\nrewrite entry {:#x} text {:x?}\noriginal {a:#x?}\nrewrite {b:#x?}", case.args, translated.entry, translated.body);
            }
            let input = if unfinished { "partial recording" } else if case.recorded.is_some() { "recorded" } else { "random" };
            return Ok(Verdict::Differs(cause.into(), format!("{input}: {}", detail(&a, &b, cause))));
        }
        if unfinished {
            partial = true;
        } else {
            compared += 1;
            replayed += u64::from(case.recorded.is_some());
        }
    }
    Ok(match compared {
        0 if endless + quiet > 0 => Verdict::PassPrefix,
        0 if partial => Verdict::Unchecked("only an unfinished recorded call could be compared".into()),
        0 if overran > 0 => Verdict::Unchecked("the original overruns its frame on the inputs tried".into()),
        0 if faults >= cases => Verdict::Unchecked("the original faults on every input".into()),
        0 => Verdict::Unchecked("the original never returns within the instruction limit".into()),
        _ if replayed > 0 => Verdict::PassRecorded,
        _ => Verdict::Pass,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: u64 = 0xffff_ffff_8100_0000;
    const HELPER: u64 = 0xffff_ffff_8100_1000;

    /// The original: `helper(x + 1) + 2`, with `helper` at 0x81001000.
    const ORIGINAL: [u32; 7] = [0x27bd_ffe8, 0xafbf_0010, 0x0c40_0400, 0x2484_0001, 0x8fbf_0010, 0x2442_0002, 0x03e0_0008];

    fn verdict(body: &str, tag: &str) -> Verdict {
        verdict_with(body, tag, &Extra::default())
    }

    fn verdict_with(body: &str, tag: &str, extra: &Extra) -> Verdict {
        let mut code: Vec<u32> = ORIGINAL.to_vec();
        code.push(0x27bd_0018); // addiu sp,24 in the delay slot
        verdict_on(&code, &[], body, tag, extra)
    }

    fn little(code: &[u32], data: &[u8], unit: &str, tag: &str) -> Verdict {
        LITTLE.set(true);
        let v = verdict_of(None, code, data, unit, tag, &Extra::default());
        LITTLE.set(false);
        v
    }

    thread_local!(static HELPER_NAME: std::cell::Cell<&'static str> = const { std::cell::Cell::new("helper") });
    thread_local!(static LITTLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

    /// `data` follows the routine in the image.
    fn verdict_on(code: &[u32], data: &[u8], body: &str, tag: &str, extra: &Extra) -> Verdict {
        verdict_among(None, code, data, body, tag, extra)
    }

    /// `first` is a segment the manifest lists ahead of the routine's.
    fn verdict_among(first: Option<(u64, Vec<u8>)>, code: &[u32], data: &[u8], body: &str, tag: &str, extra: &Extra) -> Verdict {
        let unit = format!("extern \"C\" {{ fn helper(a0: i32) -> i32; }}\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i32) -> i32 {{ {body} }}\n");
        verdict_of(first, code, data, &unit, tag, extra)
    }

    fn verdict_of(first: Option<(u64, Vec<u8>)>, code: &[u32], data: &[u8], unit: &str, tag: &str, extra: &Extra) -> Verdict {
        verdict_of_with_recorded(first, code, data, unit, tag, extra, &[])
    }

    fn verdict_of_with_recorded(first: Option<(u64, Vec<u8>)>, code: &[u32], data: &[u8], unit: &str, tag: &str, extra: &Extra, calls: &[Recorded]) -> Verdict {
        let dir = std::env::temp_dir().join(format!("sgi-check-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("r.rs");
        std::fs::write(&source, unit).unwrap();
        let image = Image {
            abi: Abi::O32,
            segments: first.into_iter().chain([(AT, code.iter().flat_map(|w| w.to_be_bytes()).chain(data.iter().copied()).collect())]).collect(),
            // an image's own memset may be in another 256 MB region
            routines: HashMap::from([("caller".into(), (AT, 4 * code.len() as u64)), (HELPER_NAME.get().into(), (HELPER, 8)), ("memset".into(), (0xffff_ffff_a000_0100, 8))]),
            tails: Vec::new(), names: HashMap::from([(AT, "caller".into()), (HELPER, HELPER_NAME.get().into())]),
            recorded: HashMap::from([(AT, calls.to_vec())]),
            indirect: HashMap::new(),
            strlen: Vec::new(), keeping: Vec::new(),
            cpu: Mips64CpuModel::R4000,
            little: LITTLE.get(),
            gp: 0,
            trace: false,
        };
        let v = check(&source, AT, &image, extra, 8, &dir).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        v
    }

    #[test]
    fn an_unfinished_recording_checks_for_differences_without_a_full_pass() {
        let code = [0x3c08_54c0, 0x3508_a45f, 0x1488_0003, 0, 0x03e0_0008, 0x2402_0001, 0x1000_ffff, 0x2529_0001];
        let checked = |returned, output, tag| {
            let call = Recorded { routine: AT, args: vec![0x54c0_a45f], sp: 0, returned, reads: vec![], stack_writes: vec![], returns: vec![] };
            let unit = format!("#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i32) -> i32 {{ if x != 0x54c0a45f {{ loop {{ core::hint::spin_loop(); }} }} {output} }}");
            verdict_of_with_recorded(None, &code, &[], &unit, tag, &Extra::default(), &[call])
        };
        assert_eq!(checked(Some(false), 1, "partial"), Verdict::Unchecked("only an unfinished recorded call could be compared".into()));
        assert_eq!(checked(Some(true), 1, "returned"), Verdict::PassRecorded);
        assert_eq!(checked(None, 1, "legacy"), Verdict::PassRecorded);
        assert!(matches!(checked(Some(false), 2, "partial-differs"), Verdict::Differs(cause, _) if cause == "return value"));
    }

    #[test]
    fn a_compiler_helper_is_linked_not_stubbed() {
        // int to float and back is a call into compiler-builtins without an FPU
        let body = "let low = x & 0xff; let same = (low as f32 + 0.5) as i32; helper(x + 1) + 2 + (same - low)";
        assert_eq!(verdict(body, "builtins"), Verdict::Pass);
    }

    #[test]
    fn a_compiler_helper_is_not_linked_to_a_copy_a_jump_cannot_reach() {
        // jr ra; li v0,0
        let code = [0x03e0_0008, 0x2402_0000];
        let body = "let mut b = [0u8; 4096]; core::hint::black_box(&mut b); x.wrapping_sub(x)";
        assert_eq!(verdict_among(None, &code, &[], body, "far-memset", &Extra::default()), Verdict::Pass);
    }

    #[test]
    fn a_lost_or_changed_coprocessor_write_is_a_difference() {
        // mtc0 a0,$12; jr ra; nop
        let code = [0x4084_6000, 0x03e0_0008, 0];
        let unit = |body: &str| format!("#![feature(asm_experimental_arch)]\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i32) {{ {body} }}\n");
        let written = |u: &str, tag: &str| verdict_of(None, &code, &[], &unit(u), tag, &Extra::default());
        assert_eq!(written("core::arch::asm!(\"mtc0 {0}, $12\", in(reg) x);", "cp0-kept"), Verdict::Pass);
        for (body, tag) in [("", "cp0-lost"), ("core::arch::asm!(\"mtc0 {0}, $12\", in(reg) x ^ 1);", "cp0-changed")] {
            let Verdict::Differs(cause, _) = written(body, tag) else { panic!("{tag}") };
            assert_eq!(cause, "coprocessor effects");
        }
    }

    #[test]
    fn a_lost_fpu_control_access_is_a_difference() {
        // cfc1 v0,$0, then ctc1 a0,$31, each before jr ra; nop
        for (word, asm, tag) in [(0x4442_0000, "cfc1 {0}, $0", "cfc1"), (0x44c4_f800, "ctc1 {0}, $31", "ctc1")] {
            let code = [word, 0x03e0_0008, 0];
            let run = |body: &str, kept: &str| {
                let unit = format!("#![feature(asm_experimental_arch)]\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i32) {{ {body} }}\n");
                verdict_of(None, &code, &[], &unit, &format!("{tag}-{kept}"), &Extra::default())
            };
            assert_eq!(run(&format!("core::arch::asm!(\"{asm}\", inout(reg) x => _);"), "kept"), Verdict::Pass);
            let Verdict::Differs(cause, _) = run("", "lost") else { panic!("{tag}") };
            assert_eq!(cause, "coprocessor effects");
        }
    }

    #[test]
    fn a_call_through_a_null_code_pointer_jumps_to_0_on_both_sides() {
        // move s0,ra; move t9,zero; jalr t9; nop; jr s0; li v0,7
        let code: [u32; 6] = [0x03e0_8025, 0x0000_c825, 0x0320_f809, 0, 0x0200_0008, 0x2402_0007];
        // the form the engine writes for a call through a code pointer
        let stub = ".pushsection .text.caller_null_call,\\\"ax\\\",@progbits\\n.globl caller_null_call\\n.hidden caller_null_call\\n.set push\\n.set noreorder\\ncaller_null_call:\\n jr $0\\n nop\\n.set pop\\n.popsection";
        let jump = "::core::mem::transmute::<usize, unsafe extern \"C\" fn()>(match ::core::mem::transmute::<_, usize>(p) { 0 => caller_null_call as usize, word => word })();";
        let run = |call: &str, tag: &str| {
            let unit = format!("#![feature(asm_experimental_arch)]\nextern \"C\" {{ fn caller_null_call(); }}\ncore::arch::global_asm!(\"{stub}\");\n#[no_mangle]\npub unsafe extern \"C\" fn caller() -> i64 {{ let p: Option<unsafe extern \"C\" fn()> = core::hint::black_box(None); {call} 7 }}\n");
            r10000(&code, &unit, tag)
        };
        assert_eq!(run(jump, "null-call"), Verdict::Pass);
        assert!(matches!(run("let _ = p;", "null-no-call"), Verdict::Differs(..)));
    }

    /// An n64 routine at the R10000's PROM address.
    fn r10000(code: &[u32], unit: &str, tag: &str) -> Verdict {
        const HIGH: u64 = 0xc000_0000_1fc0_0000;
        let dir = std::env::temp_dir().join(format!("sgi-check-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("r.rs");
        std::fs::write(&source, unit).unwrap();
        let image = Image {
            abi: Abi::N64,
            segments: vec![(HIGH, code.iter().flat_map(|w| w.to_be_bytes()).collect())],
            routines: HashMap::from([("caller".into(), (HIGH, 4 * code.len() as u64))]),
            tails: Vec::new(), names: HashMap::from([(HIGH, "caller".into())]),
            recorded: HashMap::new(),
            indirect: HashMap::new(),
            strlen: Vec::new(), keeping: Vec::new(),
            cpu: Mips64CpuModel::R10000,
            little: false,
            gp: 0,
            trace: false,
        };
        let v = check(&source, HIGH, &image, &Extra::default(), 8, &dir).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        v
    }

    #[test]
    fn a_frame_restore_passes_only_with_the_same_saved_register_loads() {
        let registers = [31, 29, 30, 16, 17, 18, 19, 20, 21, 22, 23];
        let mut code = vec![0x00a0_1025];
        code.extend(registers[..10].iter().enumerate().map(|(i, &r)| 0xdc80_0000 | r << 16 | (0x40 + i as u32 * 8)));
        code.extend([0x1440_0002, 0xdc97_0090, 0x2402_0001, 0x03e0_0008, 0]);
        let loads = registers[..10].iter().enumerate().map(|(i, r)| format!("\"ld ${r},{}($4)\",", 0x40 + i * 8)).collect::<String>();
        let restore = |last| format!(r#"#![feature(asm_experimental_arch)]
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "C" fn caller(from: *const u64, result: u64) {{
    core::arch::naked_asm!(".set push", ".set noreorder", "or $2,$5,$0", {loads}
        "bne $2,$0,2f", "ld $23,{last}($4)", "addiu $2,$0,1", "2:", "jr $31", "nop", ".set pop");
}}
"#);
        assert_eq!(r10000(&code, &restore(0x90), "same-restore"), Verdict::Pass);
        assert!(!matches!(r10000(&code, &restore(0x98), "changed-restore"), Verdict::Pass | Verdict::PassRecorded));
    }

    #[test]
    fn a_rewritten_context_save_can_read_the_incoming_stack_pointer() {
        // sd sp,0(a0); sdc1 f7,16(a0); jr ra; sd s7,8(a0)
        let code = [0xfc9d_0000, 0xf487_0010, 0x03e0_0008, 0xfc97_0008];
        let unit = r#"#![feature(asm_experimental_arch)]
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "C" fn caller(to: *mut u64) {
    core::arch::naked_asm!(".set push", ".set noreorder", ".set hardfloat", "sd $29,0($4)", "sdc1 $f7,16($4)", "jr $31", "sd $23,8($4)", ".set pop");
}
"#;
        assert_eq!(r10000(&code, unit, "save-context"), Verdict::Pass);
    }

    #[test]
    fn a_rewrite_uses_only_instructions_the_r10000_has() {
        // a store by width; the rewrite's jump table index counts leading zeros, an instruction MIPS IV lacks
        let code: [u32; 21] = [
            0x2401_0001, 0x2403_0004, 0x10a1_000c, 0x2407_0008, 0x2402_0002, 0x10a2_000b, 0, 0x10a3_000b, 0, 0x10a7_0003, 0,
            0x03e0_0008, 0, 0x03e0_0008, 0xfc86_0000, 0x03e0_0008, 0xa086_0000, 0x03e0_0008, 0xa486_0000, 0x03e0_0008, 0xac86_0000,
        ];
        let unit = "#[no_mangle]\npub unsafe extern \"C\" fn caller(p: *mut u8, width: i64, value: i64) { match width { 1 => *p = value as u8, 2 => *(p as *mut i16) = value as i16, 4 => *(p as *mut i32) = value as i32, 8 => *(p as *mut i64) = value, _ => {} } }\n";
        assert_eq!(r10000(&code, unit, "mips4-only"), Verdict::Pass);
    }

    #[test]
    fn a_unit_that_moves_through_fp_registers_builds() {
        // mtc1 a0,$f12; jr ra; nop
        let code = [0x4484_6000, 0x03e0_0008, 0];
        let unit = "#![feature(asm_experimental_arch)]\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i32) { core::arch::asm!(\"mtc1 {0}, $f12\", in(reg) x); }\n";
        assert_eq!(verdict_of(None, &code, &[], unit, "fp-moves", &Extra::default()), Verdict::Pass);
    }

    #[test]
    fn a_rewrite_that_takes_more_instructions_still_returns() {
        // jr ra; li v0,0
        let code = [0x03e0_0008, 0x2402_0000];
        let unit = "#[no_mangle]\npub unsafe extern \"C\" fn caller() -> u32 { let mut i = 0u32; while i < 20_000 { i = core::hint::black_box(i + 1); } 0 }\n";
        assert_eq!(verdict_of(None, &code, &[], unit, "slow", &Extra::default()), Verdict::Pass);
    }

    #[test]
    fn a_long_loop_neither_side_finishes_in_time_is_still_compared() {
        // move s0,ra; jal helper; nop; li t0,0x7fff; 1: bnez t0,1b; addiu t0,-1; jr s0; nop
        let code = [0x03e0_8025, 0x0c40_0400, 0, 0x2408_7fff, 0x1500_ffff, 0x2508_ffff, 0x0200_0008, 0];
        let body = "helper(x); let mut i = 0u32; while i < 0x7fff { i = core::hint::black_box(i + 1); } 0";
        assert_eq!(verdict_on(&code, &[], body, "long-loop", &Extra::default()), Verdict::PassPrefix);
    }

    #[test]
    fn a_store_of_what_memory_already_holds_is_no_difference() {
        // jr ra; nop
        let code = [0x03e0_0008, 0];
        let unit = |flip: u32| format!("#[no_mangle]\npub unsafe extern \"C\" fn caller() {{ let p = 0x8020_0000u32 as *mut u32; core::ptr::write_volatile(p, core::ptr::read_volatile(p) ^ {flip}); }}\n");
        let checked = |flip, tag| verdict_of(None, &code, &[], &unit(flip), tag, &Extra::default());
        assert_eq!(checked(0, "same-store"), Verdict::Pass);
        assert!(matches!(checked(1, "new-store"), Verdict::Differs(c, _) if c == "memory writes"));
    }

    #[test]
    fn a_routine_that_follows_pointers_out_of_memory_is_still_compared() {
        // lui t0,0x8030; lw t0,0(t0) five times over; jr ra; lw v0,0(t0)
        let code = [0x3c08_8030, 0x8d08_0000, 0x8d08_0000, 0x8d08_0000, 0x8d08_0000, 0x8d08_0000, 0x03e0_0008, 0x8d02_0000];
        let unit = |off: &str| format!("#[no_mangle]\npub unsafe extern \"C\" fn caller() -> u32 {{ let mut p = 0x8030_0000u32; for _ in 0..5 {{ p = core::ptr::read_volatile(p as *const u32); }} core::ptr::read_volatile(p as *const u32){off} }}\n");
        assert_eq!(verdict_of(None, &code, &[], &unit(""), "chain", &Extra::default()), Verdict::Pass);
        assert!(matches!(verdict_of(None, &code, &[], &unit(" ^ 1"), "chain-wrong", &Extra::default()), Verdict::Differs(..)));
    }

    #[test]
    fn a_narrow_signed_argument_arrives_sign_extended() {
        // sll a0,a0,16; sra a0,a0,16; jr ra; slti v0,a0,10
        let code = [0x0004_2400, 0x0004_2403, 0x03e0_0008, 0x2882_000a];
        let unit = "#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i16) -> i32 { (x < 10) as i32 }\n";
        assert_eq!(verdict_of(None, &code, &[], unit, "narrow", &Extra::default()), Verdict::Pass);
    }

    #[test]
    fn pointers_to_the_same_text_are_the_same_result() {
        // lui v0,0x8100; addiu v0,v0,24; sw v0,0(a0); jr ra; nop; nop; then "hello"
        let code = [0x3c02_8100, 0x2442_0018, 0xac82_0000, 0x03e0_0008, 0, 0];
        let unit = |text: &str| format!("#[no_mangle]\npub unsafe extern \"C\" fn caller(to: *mut i32) -> i32 {{ let p = c\"{text}\".as_ptr() as i32; core::ptr::write_volatile(to, p); p }}\n");
        let checked = |text: &str| verdict_of(None, &code, b"hello\0\0\0", &unit(text), text, &Extra::default());
        assert_eq!(checked("hello"), Verdict::Pass);
        assert!(matches!(checked("other"), Verdict::Differs(..)));
        // lui t0,0x8100; addiu t0,t0,16; jr ra; sw t0,0(a0)
        let code = [0x3c08_8100, 0x2508_0010, 0x03e0_0008, 0xac88_0000];
        // shorter than text found by chance, and holding a control code
        for (bytes, text, tag) in [(b"net\0\0\0\0\0", "net", "short"), (b"\x01Esc\x06\0\0\0", "\\x01Esc\\x06", "control")] {
            let unit = format!("#[no_mangle]\npub unsafe extern \"C\" fn caller(to: *mut i32) {{ core::ptr::write_volatile(to, c\"{text}\".as_ptr() as i32); }}\n");
            assert_eq!(verdict_of(None, &code, bytes, &unit, tag, &Extra::default()), Verdict::Pass, "{tag}");
        }
    }

    #[test]
    fn a_returned_empty_string_may_live_elsewhere() {
        // lui v0,0x8100; addiu v0,v0,24; jr ra; nop; nop; nop; then zeroes
        let code = [0x3c02_8100, 0x2442_0018, 0x03e0_0008, 0, 0, 0];
        let unit = |body: &str| format!("#[no_mangle]\npub unsafe extern \"C\" fn caller() -> i32 {{ {body} }}\n");
        let checked = |body: &str, tag| verdict_of(None, &code, &[0; 8], &unit(body), tag, &Extra::default());
        assert_eq!(checked("c\"\".as_ptr() as i32", "empty"), Verdict::Pass);
        assert!(matches!(checked("0x8100001cu32 as i32", "other-zero"), Verdict::Differs(..)));
    }

    #[test]
    fn a_routine_that_never_returns_is_compared_as_far_as_both_get() {
        // move s0,a0; 1: jal helper; move a0,s0; j 1b; nop
        let code = [0x0080_8021, 0x0c40_0400, 0x0200_2021, 0x0840_0001, 0];
        assert_eq!(verdict_on(&code, &[], "loop { helper(x); }", "loops", &Extra::default()), Verdict::PassPrefix);
        for (body, tag) in [("loop { helper(x ^ 1); }", "loops-wrong"), ("loop { core::ptr::read_volatile(&x); }", "loops-silent"), ("helper(x); core::ptr::read_volatile(1 as *const i32); loop {}", "loops-faults")] {
            assert!(matches!(verdict_on(&code, &[], body, tag, &Extra::default()), Verdict::Differs(..)), "{tag}");
        }
    }

    #[test]
    fn a_breakpoint_is_an_event_on_both_sides() {
        let unit = |body: &str| format!("#![feature(asm_experimental_arch)]\nextern \"C\" {{ fn helper(a0: i32) -> i32; }}\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i32) {{ {body} }}\n");
        let checked = |code: &[u32], body: &str, tag| verdict_of(None, code, &[], &unit(body), tag, &Extra::default());
        // break 1; j helper; nop
        let code = [0x0001_000d, 0x0840_0400, 0];
        assert_eq!(checked(&code, "core::arch::asm!(\"break 1\"); helper(x);", "break"), Verdict::Pass);
        for (body, tag) in [("helper(x);", "break-lost"), ("core::arch::asm!(\"break 2\"); helper(x);", "break-code"), ("core::arch::asm!(\"break 1\");", "break-after"), ("helper(x); core::arch::asm!(\"break 1\");", "break-late")] {
            assert!(matches!(checked(&code, body, tag), Verdict::Differs(c, _) if c == "calls" || c == "call arguments"), "{tag}");
        }
        // j helper; nop
        assert!(matches!(checked(&[0x0840_0400, 0], "core::arch::asm!(\"break 1\"); helper(x);", "break-added"), Verdict::Differs(..)));
        // a compiler's own division check: break 7; jr ra; nop
        assert_eq!(checked(&[0x0007_000d, 0x03e0_0008, 0], "", "break-divide"), Verdict::Unchecked("the original faults on every input".into()));
        // nothing follows: the next routine is not where it goes on
        assert_eq!(checked(&[0x0001_000d], "core::arch::asm!(\"break 1\");", "break-last"), Verdict::Unchecked("the original faults on every input".into()));
    }

    #[test]
    fn a_routine_that_only_spins_is_compared_up_to_the_spin() {
        // sw zero,0(a0); b .; nop
        let code = [0xac80_0000, 0x1000_ffff, 0];
        let checked = |body: &str, tag| verdict_of(None, &code, &[], &format!("#[no_mangle]\npub unsafe extern \"C\" fn caller(p: *mut i32) {{ {body} }}\n"), tag, &Extra::default());
        assert_eq!(checked("core::ptr::write_volatile(p, 0); loop {}", "spin"), Verdict::PassPrefix);
        for (body, tag) in [
            ("core::ptr::write_volatile(p, 0);", "spin-returns"),
            ("core::ptr::write_volatile(p, 1); loop {}", "spin-store"),
            ("core::ptr::write_volatile(p, 0); core::ptr::read_volatile(1 as *const i32); loop {}", "spin-faults"),
            ("core::ptr::write_volatile(p, 0); let mut n = 0u32; loop { n = core::hint::black_box(n + 1); }", "spin-counts"),
        ] {
            assert!(matches!(checked(body, tag), Verdict::Differs(..)), "{tag}");
        }
        // a loop that still changes something may yet end: 1: addiu a0,a0,1; b 1b; nop
        let counts = [0x2484_0001, 0x1000_fffe, 0];
        let v = verdict_of(None, &counts, &[], "#[no_mangle]\npub unsafe extern \"C\" fn caller() { loop {} }\n", "counts", &Extra::default());
        assert_eq!(v, Verdict::Unchecked("the original never returns within the instruction limit".into()));
    }

    #[test]
    fn a_routine_that_spins_on_most_memory_is_tried_with_pointers() {
        // li t2,0x802; three times: lw t0,N(a0); srl t0,t0,20; bne t0,t2,.; nop; then jr ra; li v0,7
        let wait = |at: u32| [0x8c88_0000 | at, 0x0008_4502, 0x150a_ffff, 0];
        let code = [&[0x340a_0802][..], &wait(0), &wait(4), &wait(8), &[0x03e0_0008, 0x2402_0007]].concat();
        let unit = |v: u32| format!("#[no_mangle]\npub unsafe extern \"C\" fn caller(p: *mut u32) -> u32 {{ for i in 0..3 {{ if core::ptr::read_volatile(p.add(i)) >> 20 != 0x802 {{ loop {{}} }} }} {v} }}\n");
        assert_eq!(verdict_of(None, &code, &[], &unit(7), "waits", &Extra::default()), Verdict::Pass);
        assert!(matches!(verdict_of(None, &code, &[], &unit(8), "waits-wrong", &Extra::default()), Verdict::Differs(c, _) if c == "return value"));
    }

    #[test]
    fn a_long_loop_over_memory_is_run_to_its_end() {
        // lui t0,0x8030; ori t1,t0,0xc000; 1: addiu t0,t0,4; bne t0,t1,1b; sw zero,-4(t0); jr ra; nop
        let code = [0x3c08_8030, 0x3509_c000, 0x2508_0004, 0x1509_fffe, 0xad00_fffc, 0x03e0_0008, 0];
        let checked = |words: u32, tag| verdict_of(None, &code, &[], &format!("#[no_mangle]\npub unsafe extern \"C\" fn caller() {{ let p = 0x8030_0000u32 as *mut u32; for i in 0..{words} {{ core::ptr::write_volatile(p.add(i), 0); }} }}\n"), tag, &Extra::default());
        assert_eq!(checked(0x3000, "clears"), Verdict::Pass);
        assert!(matches!(checked(0x2fff, "clears-less"), Verdict::Differs(c, _) if c == "memory writes"));
    }

    #[test]
    fn a_compilers_64_bit_division_divides() {
        // 1: the quotient by 10 until it is 0, counting: s0=ra; s1=0; a1=a0; a0=0; 1: a2=0; jal helper; li a3,10;
        // addiu s1,1; move a0,v0; or t0,v0,v1; bnez t0,1b; move a1,v1; move v0,s1; jr s0; nop
        let code = [
            0x03e0_8025, 0x0000_8825, 0x0080_2825, 0x0000_2025, 0x0000_3025, 0x0c40_0400, 0x2407_000a, 0x2631_0001, 0x0040_2025,
            0x0043_4025, 0x1500_fff9, 0x0060_2825, 0x0220_1025, 0x0200_0008, 0,
        ];
        let unit = |result: &str| format!("extern \"C\" {{ fn __udivdi3(a: u32, b: u32, c: u32, d: u32) -> u64; }}\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: u32) -> i32 {{ let (mut v, mut n) = (x as u64, 0); loop {{ v = __udivdi3((v >> 32) as u32, v as u32, 0, 10); n += 1; if v == 0 {{ return {result}; }} }} }}\n");
        HELPER_NAME.set("__udivdi3");
        let verdicts = (verdict_of(None, &code, &[], &unit("n"), "divides", &Extra::default()), verdict_of(None, &code, &[], &unit("n + 1"), "divides-wrong", &Extra::default()));
        // and by 10: what it counts is the digits
        let digits = verdict_of(None, &code, &[], &unit("x.max(1).ilog10() as i32 + 1"), "divides-by-10", &Extra::default());
        let whole = "extern \"C\" { fn __udivdi3(a: u64, b: u64) -> u64; }\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: u32) -> i32 { let (mut v, mut n) = (x as u64, 0); loop { v = __udivdi3(v, 10); n += 1; if v == 0 { return n; } } }\n";
        let swapped = [(unit("n"), "divides-halves"), (whole.into(), "divides-whole")].map(|(u, tag)| little(&code, &[], &u, tag));
        HELPER_NAME.set("helper");
        assert_eq!(digits, Verdict::Pass);
        assert_eq!(swapped, [Verdict::Pass, Verdict::Pass]);
        assert_eq!(verdicts.0, Verdict::Pass);
        assert!(matches!(verdicts.1, Verdict::Differs(c, _) if c == "return value"));
    }

    #[test]
    fn a_walk_of_a_made_up_tree_ends() {
        // count(p): 0 for null, else 1 + count(helper(p)) + count(helper(p))
        let code = [
            0x1480_0003, 0, 0x03e0_0008, 0x0000_1025, 0x27bd_ffe0, 0xafbf_0010, 0xafb0_0014, 0xafb1_0018, 0x0080_8025, 0x0c40_0400, 0,
            0x0c40_0000, 0x0040_2025, 0x2451_0001, 0x0c40_0400, 0x0200_2025, 0x0c40_0000, 0x0040_2025, 0x0051_1021, 0x8fbf_0010,
            0x8fb0_0014, 0x8fb1_0018, 0x03e0_0008, 0x27bd_0020,
        ];
        let unit = |one: u32| format!("extern \"C\" {{ fn helper(a0: *mut u32) -> *mut u32; }}\n#[no_mangle]\npub unsafe extern \"C\" fn caller(p: *mut u32) -> u32 {{ if p.is_null() {{ return 0; }} let n = {one} + caller(helper(p)); n + caller(helper(p)) }}\n");
        assert_eq!(verdict_of(None, &code, &[], &unit(1), "tree", &Extra::default()), Verdict::Pass);
        assert!(matches!(verdict_of(None, &code, &[], &unit(2), "tree-wrong", &Extra::default()), Verdict::Differs(..)));
    }

    /// Hands out the first `helper(buffer)` bytes of an 8-byte buffer, the last thing in the frame.
    const HANDS_OUT: [u32; 21] = [
        0x27bd_ffe0, 0xafbf_0010, 0xafb0_0014, 0xafb1_0008, 0xafa4_0020, 0x0c40_0400, 0x27a4_0018, 0x1840_0007, 0x27b0_0018, 0x0202_8821,
        0x9204_0000, 0x0c40_0400, 0x2610_0001, 0x1611_fffc, 0, 0x8fbf_0010, 0x8fb0_0014, 0x8fb1_0008, 0x0000_1025, 0x03e0_0008, 0x27bd_0020,
    ];

    #[test]
    fn a_made_up_length_that_leaves_the_frame_ends_the_comparison_there() {
        let unit = |byte: &str| format!("extern \"C\" {{ fn helper(a0: *mut u8) -> i32; }}\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i32) -> i32 {{ let mut b = [0u8; 8]; let b = core::hint::black_box(&mut b).as_mut_ptr(); let n = helper(b); let mut i = 0; while i < n {{ helper({byte} as usize as *mut u8); i += 1; }} 0 }}\n");
        let checked = |byte: &str, tag| verdict_of(None, &HANDS_OUT, &[], &unit(byte), tag, &Extra::default());
        assert_eq!(checked("core::ptr::read_volatile(b.offset(i as isize))", "overrun"), Verdict::Pass);
        // the last byte that is the buffer's
        assert!(matches!(checked("(core::ptr::read_volatile(b.offset(i as isize)) ^ (i == 7) as u8)", "overrun-wrong"), Verdict::Differs(c, _) if c == "calls"));
        // stopping where the buffer ends is not what the original does with a length of 8
        assert!(matches!(checked("{ if i == 7 { return 0; } core::ptr::read_volatile(b.offset(i as isize)) }", "overrun-short"), Verdict::Differs(..)));
    }

    #[test]
    fn a_recorded_callees_update_of_a_spilled_argument_reaches_the_rewrites_copy() {
        // addiu sp,-24; sw ra,16(sp); sw a0,24(sp); jal helper; addiu a0,sp,24; lw v0,24(sp); lw ra,16(sp); jr ra; addiu sp,24
        let code = [0x27bd_ffe8, 0xafbf_0010, 0xafa4_0018, 0x0c40_0400, 0x27a4_0018, 0x8fa2_0018, 0x8fbf_0010, 0x03e0_0008, 0x27bd_0018];
        let call = Recorded {
            routine: AT, args: vec![5, 0, 0, 0], sp: 0xffff_ffff_8120_0000, returned: Some(true), stack_writes: vec![], returns: vec![(0, 0)],
            reads: vec![crate::emu::Read { calls: 1, address: 0xffff_ffff_8120_0000, size: 4, value: 77 }],
        };
        let unit = |result: &str| format!("extern \"C\" {{ fn helper(a0: *mut i32) -> i32; }}\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i32) -> i32 {{ let mut pad = [0i32; 9]; core::hint::black_box(&mut pad); let mut own = x; helper(&mut own); {result} }}\n");
        let checked = |result: &str, tag| verdict_of_with_recorded(None, &code, &[], &unit(result), tag, &Extra::default(), &[call.clone()]);
        assert_eq!(checked("own", "spilled"), Verdict::PassRecorded);
        assert!(matches!(checked("x", "spilled-stale"), Verdict::Differs(c, d) if c == "return value" && d.starts_with("recorded")));
    }

    #[test]
    fn a_jump_into_the_routines_own_uncached_alias_runs_it() {
        // lui t0,0xa100; addiu t0,16; jr t0; nop; li v0,7; jr ra; nop
        let code = [0x3c08_a100, 0x2508_0010, 0x0100_0008, 0, 0x2402_0007, 0x03e0_0008, 0];
        assert_eq!(verdict_on(&code, &[], "7", "alias", &Extra::default()), Verdict::Pass);
        assert!(matches!(verdict_on(&code, &[], "helper(x)", "alias-lost", &Extra::default()), Verdict::Differs(..)));
    }

    #[test]
    fn a_rewrite_uses_no_instruction_the_processor_lacks() {
        // bnez a0,1f; move v0,a0; li v0,7; 1: jr ra; nop
        let code = [0x1480_0002, 0x0080_1025, 0x2402_0007, 0x03e0_0008, 0];
        assert_eq!(verdict_on(&code, &[], "if x != 0 { x } else { 7 }", "isa", &Extra::default()), Verdict::Pass);
    }

    #[test]
    fn a_stack_address_stored_to_a_device_is_any_stack_address() {
        // lui t0,0xbf00; addiu t1,sp,-8; jr ra; sw t1,0(t0)
        let code = [0x3c08_bf00, 0x27a9_fff8, 0x03e0_0008, 0xad09_0000];
        let unit = "#[no_mangle]\npub unsafe extern \"C\" fn caller() { let mut deep = [0u8; 64]; core::ptr::write_volatile(0xbf000000u32 as *mut u32, core::hint::black_box(&mut deep) as *mut _ as u32); }\n";
        assert_eq!(verdict_of(None, &code, &[], unit, "stack-device", &Extra::default()), Verdict::Pass);
    }

    #[test]
    fn a_global_named_for_its_address_or_by_the_facts_is_that_datum() {
        // lui v0,0x8100; lw v0,16(v0); jr ra; nop; then the datum
        let code = [0x3c02_8100, 0x8c42_0010, 0x03e0_0008, 0];
        let extra = Extra { data: HashMap::from([("str_table".into(), AT + 16)]), ..Extra::default() };
        for (name, tag) in [("g_81000010", "by-address"), ("str_table", "by-name")] {
            let unit = format!("extern \"C\" {{ static mut {name}: u8; }}\n#[no_mangle]\npub unsafe extern \"C\" fn caller() -> i32 {{ core::ptr::read_volatile(core::ptr::addr_of_mut!({name}) as *const i32) }}\n");
            assert_eq!(verdict_of(None, &code, &1234u32.to_be_bytes(), &unit, tag, &extra), Verdict::Pass, "{name}");
        }
        let unit = "extern \"C\" { static mut unheard_of: u8; }\n#[no_mangle]\npub unsafe extern \"C\" fn caller() -> i32 { unheard_of as i32 }\n";
        assert_eq!(verdict_of(None, &code, &[0; 4], unit, "unknown", &extra), Verdict::Unchecked("globals declared by name".into()));
    }

    #[test]
    fn a_64_bit_rewrite_of_a_mapped_prom_passes_and_a_wrong_one_is_caught() {
        const HIGH: u64 = 0xc000_0000_1fc0_0000;
        // daddiu sp,-16; sd ra,8(sp); jal helper; daddiu a0,a0,1; ld ra,8(sp); jr ra; daddiu sp,16
        let code: [u32; 7] = [0x67bd_fff0, 0xffbf_0008, 0x0ff0_0400, 0x6484_0001, 0xdfbf_0008, 0x03e0_0008, 0x67bd_0010];
        let run = |body: &str, tag: &str| {
            let dir = std::env::temp_dir().join(format!("sgi-check-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let source = dir.join("r.rs");
            std::fs::write(&source, format!("extern \"C\" {{ fn helper(a0: i64) -> i64; }}\n#[no_mangle]\npub unsafe extern \"C\" fn caller(x: i64) -> i64 {{ {body} }}\n")).unwrap();
            let image = Image {
                abi: Abi::N64,
                segments: vec![(HIGH, code.iter().flat_map(|w| w.to_be_bytes()).collect())],
                routines: HashMap::from([("caller".into(), (HIGH, 28)), ("helper".into(), (HIGH + 0x1000, 8))]),
                tails: Vec::new(), names: HashMap::from([(HIGH, "caller".into()), (HIGH + 0x1000, "helper".into())]),
                recorded: HashMap::new(),
                indirect: HashMap::new(),
                strlen: Vec::new(), keeping: Vec::new(),
                cpu: Mips64CpuModel::R10000,
                little: false,
                gp: 0,
                trace: false,
            };
            let v = check(&source, HIGH, &image, &Extra::default(), 8, &dir).unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            v
        };
        assert_eq!(run("helper(x.wrapping_add(1))", "wide"), Verdict::Pass);
        assert!(matches!(run("helper(x.wrapping_add(2))", "wide-wrong"), Verdict::Differs(c, _) if c == "call arguments"));
    }

    #[test]
    fn a_rewrite_links_in_the_region_of_its_routine_whatever_the_manifest_lists_first() {
        let mut code: Vec<u32> = ORIGINAL.to_vec();
        code.push(0x27bd_0018);
        let rom = (0xffff_ffff_bfc0_0000, vec![0; 16]);
        let body = "helper(x.wrapping_add(1)).wrapping_add(2)";
        assert_eq!(verdict_among(Some(rom), &code, &[], body, "region", &Extra::default()), Verdict::Pass);
    }

    #[test]
    fn rewrites_use_no_instruction_newer_than_the_sgi_processors() {
        for (abi, ty) in [(Abi::O32, "u32"), (Abi::N64, "u64")] {
            let dir = std::env::temp_dir().join(format!("sgi-check-isa-{ty}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let source = dir.join("r.rs");
            // field extraction, insertion, byte swaps and sign extension all have release 2 instructions
            let body = format!("((x >> 5) & 0x3f) ^ (x & !0xff00 | 0x1200) ^ x.swap_bytes() ^ (x as i8 as {ty}) ^ x.rotate_right(9)");
            std::fs::write(&source, format!("#[no_mangle]\npub unsafe extern \"C\" fn f(x: {ty}) -> {ty} {{ {body} }}\n")).unwrap();
            let unit = unit::parse(&std::fs::read_to_string(&source).unwrap(), abi).unwrap();
            let image = Image { abi, segments: Vec::new(), routines: HashMap::new(), names: HashMap::new(), tails: Vec::new(), recorded: HashMap::new(), indirect: HashMap::new(), strlen: Vec::new(), keeping: Vec::new(), cpu: Mips64CpuModel::R10000, little: false, gp: 0, trace: false };
            let rewrite = build(&source, &unit, AT, &image, &Extra::default(), &dir).unwrap();
            for (at, bytes) in rewrite.segments.iter().filter(|s| rewrite.text.contains(&s.0)) {
                for (i, w) in bytes.chunks_exact(4).enumerate() {
                    let word = u32::from_be_bytes(w.try_into().unwrap());
                    // SPECIAL2 and SPECIAL3, and the rotates SPECIAL hides behind an operand bit
                    let rotate = word >> 26 == 0
                        && (matches!(word & 63, 2 | 0x3a | 0x3e) && word >> 21 & 31 == 1 || matches!(word & 63, 6 | 0x16) && word >> 6 & 31 == 1);
                    assert!(!matches!(word >> 26, 0x1c | 0x1f) && !rotate, "{abi:?} {:#x}: {word:08x}", at + 4 * i as u64);
                }
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_return_register_the_original_never_wrote_is_not_compared() {
        // jr ra; nop
        assert_eq!(verdict_on(&[0x03e0_0008, 0], &[], "0", "no-result", &Extra::default()), Verdict::Pass);
    }

    #[test]
    fn a_little_endian_rewrite_sees_the_values_the_original_sees() {
        // lui t0,0x8100; lbu v0,24(t0); lw t1,28(t0); sw t1,0(a0); jr ra; addu v0,v0,t1; "abcdefgh"
        let code = [0x3c08_8100, 0x9102_0018, 0x8d09_001c, 0xac89_0000, 0x03e0_0008, 0x0049_1021];
        let unit = "#[no_mangle]\npub unsafe extern \"C\" fn caller(to: *mut u32) -> u32 { let b = core::ptr::read_volatile(0x8100_0018u32 as *const u8) as u32; let w = core::ptr::read_volatile(0x8100_001cu32 as *const u32); core::ptr::write_volatile(to, w); b + w }\n";
        assert_eq!(little(&code, b"abcdefgh", unit, "le-values"), Verdict::Pass);
        assert!(matches!(little(&code, b"abcdefgh", &unit.replace("b + w", "w"), "le-wrong"), Verdict::Differs(..)));
    }

    #[test]
    fn a_word_read_of_bytes_already_read_is_a_little_endian_difference() {
        // lui t0,0x8100; lbu t1,24(t0); lw v0,24(t0); jr ra; addu v0,v0,t1; nop; "abcd"
        let code = [0x3c08_8100, 0x9109_0018, 0x8d02_0018, 0x03e0_0008, 0x0049_1021, 0];
        let unit = "#[no_mangle]\npub unsafe extern \"C\" fn caller() -> u32 { let b = core::ptr::read_volatile(0x8100_0018u32 as *const u8) as u32; b + core::ptr::read_volatile(0x8100_0018u32 as *const u32) }\n";
        assert_eq!(verdict_of(None, &code, b"abcd", unit, "pun-big", &Extra::default()), Verdict::Pass);
        assert!(matches!(little(&code, b"abcd", unit, "pun-little"), Verdict::Differs(..)));
    }

    #[test]
    fn little_endian_keeps_the_halves_of_a_64_bit_value() {
        // a result from a callee: move s0,ra; jal helper; nop; andi v0,v1,2; jr s0; nop
        let code = [0x03e0_8025, 0x0c40_0400, 0, 0x3062_0002, 0x0200_0008, 0];
        let unit = "extern \"C\" { fn helper() -> u64; }\n#[no_mangle]\npub unsafe extern \"C\" fn caller() -> u32 { helper() as u32 & 2 }\n";
        assert_eq!(little(&code, &[], unit, "le-callee"), Verdict::Pass);
        // its own result: li v0,0; jr ra; li v1,5
        let code = [0x2402_0000, 0x03e0_0008, 0x2403_0005];
        let unit = "#[no_mangle]\npub unsafe extern \"C\" fn caller() -> u64 { 5 }\n";
        assert_eq!(little(&code, &[], unit, "le-result"), Verdict::Pass);
        // its own parameter: jr ra; move v0,a1
        let code = [0x03e0_0008, 0x00a0_1025];
        let unit = "#[no_mangle]\npub unsafe extern \"C\" fn caller(x: u64) -> u32 { x as u32 }\n";
        assert_eq!(little(&code, &[], unit, "le-param"), Verdict::Pass);
    }

    #[test]
    fn a_little_endian_doubleword_store_is_compared_as_bytes() {
        // lui t1,0xbf00; li t0,1; sd t0,0(t1); jr ra; nop
        let code = [0x3c09_bf00, 0x2408_0001, 0xfd28_0000, 0x03e0_0008, 0];
        let unit = |shift: &str| format!("#![feature(asm_experimental_arch)]\n#[no_mangle]\npub unsafe extern \"C\" fn caller() {{ core::arch::asm!(\".set push\", \".set mips3\", \"li {{t}}, 1\", {shift} \"sd {{t}}, 0({{p}})\", \".set pop\", p = in(reg) 0xbf000000u32, t = out(reg) _); }}\n");
        assert_eq!(little(&code, &[], &unit("\"dsll32 {t}, {t}, 24\","), "sd-swapped"), Verdict::Pass);
        assert!(matches!(little(&code, &[], &unit(""), "sd-raw"), Verdict::Differs(..)));
    }

    #[test]
    fn a_device_keeps_its_byte_order_under_a_little_endian_processor() {
        // lui t0,0xbf00; lw v0,0(t0); jr ra; sw v0,4(t0)
        let code = [0x3c08_bf00, 0x8d02_0000, 0x03e0_0008, 0xad02_0004];
        let unit = |read: &str, write: &str| format!("#[no_mangle]\npub unsafe extern \"C\" fn caller() -> u32 {{ let v = {read}(core::ptr::read_volatile(0xbf000000u32 as *const u32)); core::ptr::write_volatile(0xbf000004u32 as *mut u32, {write}(v)); v }}\n");
        assert_eq!(little(&code, &[], &unit("u32::from_be", "u32::to_be"), "le-device"), Verdict::Pass);
        assert!(matches!(little(&code, &[], &unit("u32::from", "u32::from"), "le-device-raw"), Verdict::Differs(..)));
    }

    #[test]
    fn an_argument_register_a_direct_call_never_set_is_not_compared() {
        // move s0,ra; jal helper; nop; jal helper; nop; jr s0; nop
        let code = [0x03e0_8025, 0x0c40_0400, 0, 0x0c40_0400, 0, 0x0200_0008, 0];
        assert_eq!(verdict_on(&code, &[], "helper(x); helper(7)", "unset-direct", &Extra::default()), Verdict::Pass);
        // one the site does set still is: li a0,9 in the second call's delay slot
        let code = [0x03e0_8025, 0x0c40_0400, 0, 0x0c40_0400, 0x2404_0009, 0x0200_0008, 0];
        assert!(matches!(verdict_on(&code, &[], "helper(x); helper(7)", "set-direct", &Extra::default()), Verdict::Differs(..)));
    }

    #[test]
    fn a_faithful_rewrite_passes() {
        assert_eq!(verdict("helper(x.wrapping_add(1)).wrapping_add(2)", "pass"), Verdict::Pass);
    }

    #[test]
    fn a_rewritten_unit_can_use_the_runtime_crate_and_the_register_file() {
        let dir = std::env::temp_dir().join(format!("sgi-check-extra-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // a runtime saves and restores floating-point registers in assembly
        let save = "core::arch::global_asm!(\".globl save_f0\\nsave_f0:\\n swc1 $f0, 0($4)\\n jr $31\");";
        std::fs::write(dir.join("rt.rs"), format!("#![feature(asm_experimental_arch)]\n{save}\n#[inline(never)]\npub fn two() -> i32 {{ 2 }}\n")).unwrap();
        std::fs::write(dir.join("regs.rs"), "pub const ONE: i32 = 1;\n").unwrap();
        let extra = Extra::build(Some(&dir.join("rt.rs")), Some(&dir.join("regs.rs")), Abi::O32, false, &dir).unwrap();
        let body = "helper(x.wrapping_add(crate::registers::ONE)).wrapping_add(recomp_rt::two())";
        assert_eq!(verdict_with(body, "runtime", &extra), Verdict::Pass);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_string_literal_matches_the_same_string_in_the_image() {
        // helper("hi\n"), the string just past the routine
        let code = [0x27bd_ffe8, 0xafbf_0010, 0x3c04_8100, 0x0c40_0400, 0x2484_0020, 0x8fbf_0010, 0x03e0_0008, 0x27bd_0018];
        let body = |s: &str| format!("helper(b\"{s}\\n\\0\".as_ptr() as i32)");
        assert_eq!(verdict_on(&code, b"hi\n\0", &body("hi"), "text", &Extra::default()), Verdict::Pass);
        assert!(matches!(verdict_on(&code, b"hi\n\0", &body("ho"), "other-text", &Extra::default()), Verdict::Differs(c, _) if c == "call arguments"));
    }

    #[test]
    fn a_wrong_result_and_a_wrong_argument_are_caught() {
        assert!(matches!(verdict("helper(x.wrapping_add(1)).wrapping_add(3)", "result"), Verdict::Differs(c, _) if c == "return value"));
        assert!(matches!(verdict("helper(x).wrapping_add(2)", "argument"), Verdict::Differs(c, _) if c == "call arguments"));
        assert!(matches!(verdict("x", "call"), Verdict::Differs(c, _) if c == "return value"));
    }
}
