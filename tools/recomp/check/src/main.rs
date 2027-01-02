//! sgi-check: does each translated routine behave like the original?

mod cache;
mod check;
mod emu;
mod manifest;
mod unit;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, bail};
use unicorn_engine::Mips64CpuModel;
use check::{Extra, Image, Verdict, canonical, check};
use emu::Abi;
use manifest::hex;

const USAGE: &str = "usage: sgi-check --abi o32|n64 --work DIR --code-map FILE --prom FILE.prom.json [--runtime lib.rs] [--registers registers.rs] [--cases N] [--jobs N] [--routines FILE] [--calls FILE] [--trace 0xADDR] [--cpu r4000|r10000] [--byte-order big|little] [--cache DIR]";
/// Names below this matcher confidence are not used, as in the decompile stage.
const MIN_CONFIDENCE: u32 = 65;

#[derive(serde::Deserialize)]
struct CodeMap {
    functions: Vec<Function>,
    #[serde(default)]
    data: Vec<Datum>,
}

#[derive(serde::Deserialize)]
struct Datum {
    address: Address,
    name: Option<String>,
}

#[derive(serde::Deserialize)]
struct Function {
    address: Address,
    size: String,
    name: Option<String>,
    confidence: Option<u32>,
    kind: Option<String>,
    /// Where it runs, when that is not where its bytes sit.
    link_address: Option<String>,
}

#[derive(serde::Deserialize)]
struct Address {
    address: String,
}

/// The view of `address`, through KSEG0 or KSEG1, that the image is loaded at; the facts may list the other one.
fn loaded(segments: &[(u64, Vec<u8>)], address: u64) -> u64 {
    let holds = |a: u64| segments.iter().any(|(base, bytes)| a >= *base && a - base < bytes.len() as u64);
    let other = address ^ 0x2000_0000;
    if !holds(address) && holds(other) { other } else { address }
}

/// Where each datum the facts name lives; a name used twice places nothing.
fn data_names(code_map: &str, abi: Abi, segments: &[(u64, Vec<u8>)]) -> Result<HashMap<String, u64>> {
    let map: CodeMap = serde_json::from_str(code_map).context("code map")?;
    let mut uses: HashMap<&str, usize> = HashMap::new();
    map.data.iter().filter_map(|d| d.name.as_deref()).for_each(|n| *uses.entry(n).or_default() += 1);
    let unique = map.data.iter().filter_map(|d| Some((d.name.as_deref().filter(|n| uses[n] == 1)?, &d.address.address)));
    unique.map(|(name, address)| Ok((name.to_owned(), loaded(segments, canonical(abi, hex(address)?))))).collect()
}

fn image(abi: Abi, code_map: &str, mut segments: Vec<(u64, Vec<u8>)>) -> Result<Image> {
    segments.iter_mut().for_each(|s| s.0 = canonical(abi, s.0));
    let map: CodeMap = serde_json::from_str(code_map).context("code map")?;
    let mut uses: HashMap<&str, usize> = HashMap::new();
    map.functions.iter().filter_map(|f| f.name.as_deref()).for_each(|n| *uses.entry(n).or_default() += 1);
    let (mut routines, mut names, mut tails, mut strlen) = (HashMap::new(), HashMap::new(), Vec::new(), Vec::new());
    for f in &map.functions {
        let at = hex(f.link_address.as_ref().unwrap_or(&f.address.address))?;
        let address = loaded(&segments, canonical(abi, at));
        if f.kind.as_deref() == Some("tail") {
            tails.push(address..address + hex(&f.size)?);
            continue;
        }
        // the pipeline names a 64-bit image's routines by the address it loads them at
        let at = if abi == Abi::N64 { address } else { at };
        // spelled as the pipeline spells them, which is what a rewrite links against
        let identifier = |n: &&str| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !n.starts_with(|c: char| c.is_ascii_digit());
        let name = match f.name.as_deref().filter(|n| f.confidence.unwrap_or(0) >= MIN_CONFIDENCE && identifier(n)) {
            Some(n) if uses[n] == 1 => n.to_owned(),
            Some(n) => format!("{n}_{at:x}"),
            None => format!("fn_{at:x}"),
        };
        if f.name.as_deref() == Some("strlen") {
            strlen.push(address);
        }
        routines.insert(name.clone(), (address, hex(&f.size)?));
        names.insert(address, name);
    }
    let gp = if abi == Abi::N64 { emu::global_pointer(&segments) } else { 0 };
    let words = |&(at, size): &(u64, u64)| segments.iter().find_map(|(base, bytes)| bytes.get(at.checked_sub(*base)? as usize..(at - base + size) as usize));
    let keeping = routines.values().filter(|r| words(r).is_some_and(|b| emu::keeps_arguments(&b.chunks_exact(4).map(|w| u32::from_be_bytes(w.try_into().unwrap())).collect::<Vec<_>>()))).map(|&(at, _)| emu::physical(at)).collect();
    Ok(Image { abi, segments, routines, names, tails, recorded: HashMap::new(), indirect: HashMap::new(), strlen, keeping, cpu: Mips64CpuModel::R10000, little: false, gp, trace: false })
}

/// Each loaded routine's address and bytes, a line apiece.
fn watch_list(image: &Image) -> String {
    let mut addresses: Vec<_> = image.routines.values().collect();
    addresses.sort_unstable();
    let mut out = String::new();
    for &&(address, size) in &addresses {
        let found = image.segments.iter().find_map(|(base, bytes)| {
            let start = address.checked_sub(*base)? as usize;
            bytes.get(start..start + size as usize)
        });
        if let Some(bytes) = found {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            // the recorder takes 16 digits to mean 64-bit registers
            out += &match image.abi {
                Abi::O32 => format!("{:#010x} {hex}\n", address as u32),
                Abi::N64 => format!("{address:#018x} {hex}\n"),
            };
        }
    }
    out
}

fn main() -> Result<()> {
    let (mut work, mut code_map, mut segments) = (None, None, Vec::new());
    let (mut runtime, mut registers, mut routines, mut calls) = (None, None, None, None);
    let (mut abi, mut only, mut cache) = (None, None, None);
    let mut recorded = String::new();
    let mut cpu = Mips64CpuModel::R10000;
    let mut little = false;
    let (mut cases, mut jobs) = (16, std::thread::available_parallelism()?.get().min(16));
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().context(USAGE)?;
        match flag.as_str() {
            "--work" => work = Some(PathBuf::from(value)),
            "--code-map" => code_map = Some(value),
            "--prom" => segments = manifest::load(&PathBuf::from(value))?,
            "--runtime" => runtime = Some(PathBuf::from(value)),
            "--registers" => registers = Some(PathBuf::from(value)),
            "--routines" => routines = Some(PathBuf::from(value)),
            "--calls" => calls = Some(PathBuf::from(value)),
            "--trace" => only = Some(hex(&value)?),
            "--abi" => {
                abi = match value.as_str() {
                    "o32" => Some(Abi::O32),
                    "n64" => Some(Abi::N64),
                    _ => bail!("unknown --abi {value}"),
                }
            }
            "--cpu" => {
                cpu = match value.as_str() {
                    "r4000" => Mips64CpuModel::R4000,
                    "r10000" => Mips64CpuModel::R10000,
                    _ => bail!("unknown --cpu {value}"),
                }
            }
            "--byte-order" => {
                little = match value.as_str() {
                    "big" => false,
                    "little" => true,
                    _ => bail!("unknown --byte-order {value}"),
                }
            }
            "--cache" => cache = Some(PathBuf::from(value)),
            "--cases" => cases = value.parse()?,
            "--jobs" => jobs = value.parse()?,
            _ => bail!("{USAGE}"),
        }
    }
    let (work, code_map) = (work.context(USAGE)?, code_map.context(USAGE)?);
    let mut image = image(abi.context(USAGE)?, &std::fs::read_to_string(&code_map).with_context(|| format!("cannot read {code_map}"))?, segments)?;
    image.cpu = cpu;
    image.little = little;
    // absent for units made without the pipeline; their pointer calls go uncompared
    if let Ok(sites) = std::fs::read_to_string(work.join("check/calls.tsv")) {
        image.indirect = sites.lines().filter_map(|l| l.split_once('\t')).filter_map(|(at, n)| Some((canonical(image.abi, u64::from_str_radix(at, 16).ok()?), n.parse().ok()?))).collect();
    }
    if let Some(file) = routines {
        // the recorder's watch list: nothing is checked
        std::fs::write(file, watch_list(&image))?;
        return Ok(());
    }
    if let Some(file) = calls {
        let text = std::fs::read_to_string(&file).with_context(|| format!("cannot read {}", file.display()))?;
        recorded = text;
        for line in recorded.lines() {
            let call: emu::Recorded = serde_json::from_str(line).context("recorded call")?;
            let call = call.extended(image.abi);
            image.recorded.entry(loaded(&image.segments, call.routine)).or_default().push(call);
        }
    }
    let mut units = Vec::new();
    for entry in std::fs::read_dir(work.join("rust"))? {
        let path = entry?.path();
        let typed = path.with_file_name(format!("{}.typed", path.file_name().unwrap_or_default().to_string_lossy())).exists();
        let address = path.file_stem().and_then(|s| s.to_str()?.strip_prefix("r_")).and_then(|s| u64::from_str_radix(s, 16).ok());
        if let (Some(address), true, Some("rs")) = (address, typed, path.extension().and_then(|e| e.to_str())) {
            units.push((canonical(image.abi, address), path));
        }
    }
    units.sort();
    if let Some(only) = only {
        let only = canonical(image.abi, only);
        units.retain(|u| u.0 == only);
        image.trace = true;
        jobs = 1;
    }
    let out = work.join("check");
    std::fs::create_dir_all(&out)?;
    let mut extra = Extra::build(runtime.as_deref(), registers.as_deref(), image.abi, image.little, &out)?;
    extra.data = data_names(&std::fs::read_to_string(&code_map)?, image.abi, &image.segments)?;
    let cache = match cache.filter(|_| only.is_none()) {
        Some(dir) => {
            let [runtime, registers] = extra.contents()?;
            let checker = std::fs::read(std::env::current_exe()?)?;
            let code = std::fs::read(&code_map)?;
            let sites = std::fs::read(work.join("check/calls.tsv")).unwrap_or_default();
            let settings = format!("{:?} {:?} {little} {cases}", image.abi, image.cpu);
            let mut shared: Vec<&[u8]> = vec![&checker, &runtime, &registers, &code, &sites, recorded.as_bytes(), settings.as_bytes()];
            let bases: Vec<_> = image.segments.iter().map(|s| s.0.to_le_bytes()).collect();
            for (base, (_, bytes)) in bases.iter().zip(&image.segments) {
                shared.extend([&base[..], bytes]);
            }
            Some(cache::Cache::open(&dir.join(if little { "little" } else { "big" }), &shared)?)
        }
        None => None,
    };
    let (next, reused) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let verdicts = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..jobs)
            .map(|worker| {
                let (units, image, extra, next, dir) = (&units, &image, &extra, &next, out.join(format!("job{worker}")));
                let (cache, reused) = (&cache, &reused);
                scope.spawn(move || -> Result<Vec<(String, Verdict)>> {
                    std::fs::create_dir_all(&dir)?;
                    let mut done = Vec::new();
                    while let Some((address, path)) = units.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let unit = std::fs::read(path)?;
                        let verdict = match cache.as_ref().and_then(|c| c.get(*address, &unit)) {
                            Some(verdict) => {
                                reused.fetch_add(1, Ordering::Relaxed);
                                verdict
                            }
                            // a check that could not run is tried again next time
                            None => match check(path, *address, image, extra, cases, &dir) {
                                Ok(verdict) => {
                                    if let Some(c) = cache {
                                        c.put(*address, &unit, &verdict);
                                    }
                                    verdict
                                }
                                Err(e) => Verdict::Unchecked(format!("{e:#}")),
                            },
                        };
                        let shown = if image.abi == Abi::O32 { *address & 0xffff_ffff } else { *address };
                        done.push((format!("{shown:#010x}"), verdict));
                    }
                    std::fs::remove_dir_all(&dir)?;
                    Ok(done)
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().expect("a checker thread panicked")).collect::<Result<Vec<_>>>()
    })?;
    let mut verdicts: BTreeMap<String, Verdict> = verdicts.into_iter().flatten().collect();
    let parsed: Vec<(String, unit::Unit)> = units
        .iter()
        .filter_map(|(address, path)| {
            let shown = if image.abi == Abi::O32 { *address & 0xffff_ffff } else { *address };
            Some((format!("{shown:#010x}"), unit::parse(&std::fs::read_to_string(path).ok()?, image.abi).ok()?))
        })
        .collect();
    let wrong = unit::disagreements(&parsed.iter().map(|p| &p.1).collect::<Vec<_>>());
    for ((address, _), callee) in parsed.iter().zip(wrong) {
        if let (Some(callee), Some(v @ (Verdict::Pass | Verdict::PassRecorded | Verdict::PassPrefix))) = (callee, verdicts.get_mut(address)) {
            *v = Verdict::Differs("declares a callee unlike its definition".into(), callee.to_owned());
        }
    }
    // one routine's trace must not replace the results of a whole run
    let results = if only.is_some() { "trace.json" } else if image.little { "results-little.json" } else { "results.json" };
    std::fs::write(out.join(results), serde_json::to_string_pretty(&verdicts)?)?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for verdict in verdicts.values() {
        *counts.entry(match verdict {
            Verdict::Pass => "pass".into(),
            Verdict::PassRecorded => "pass, recorded calls included".into(),
            Verdict::PassPrefix => "pass, as far as neither returns".into(),
            Verdict::Differs(c, _) => format!("differs: {c}"),
            Verdict::Unchecked(c) => format!("unchecked: {c}"),
        })
        .or_default() += 1;
    }
    for (cause, n) in &counts {
        println!("{n:6}  {cause}");
    }
    println!("{:6}  routines, {} verdicts reused", verdicts.len(), reused.into_inner());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_name_takes_its_address() {
        let row = |at| format!(r#"{{"address":{{"address":"{at}"}},"size":"0x10","name":"twin","confidence":90}}"#);
        let code = format!(r#"{{"functions":[{},{}]}}"#, row("0xbfc00100"), row("0xbfc00200"));
        let image = image(Abi::O32, &code, Vec::new()).unwrap();
        assert_eq!(image.routines["twin_bfc00200"].1, 0x10);
    }

    #[test]
    fn a_shared_tail_is_code_of_others_and_no_routine() {
        let code = r#"{"functions":[{"address":{"address":"0xbfc00100"},"size":"0x10","kind":"tail"}]}"#;
        let image = image(Abi::O32, code, Vec::new()).unwrap();
        assert_eq!((image.routines.len(), image.tails), (0, vec![canonical(Abi::O32, 0xbfc0_0100)..canonical(Abi::O32, 0xbfc0_0110)]));
    }

    #[test]
    fn a_64_bit_routine_is_checked_at_its_sign_extended_address() {
        let code = r#"{"functions":[{"address":{"address":"0xbfc06fd0"},"size":"0x10"}]}"#;
        let image = image(Abi::N64, code, vec![(0xbfc0_6fd0, vec![0; 16])]).unwrap();
        assert_eq!(image.routines["fn_ffffffffbfc06fd0"], (0xffff_ffff_bfc0_6fd0, 0x10));
        assert_eq!(watch_list(&image), format!("0xffffffffbfc06fd0 {}\n", "0".repeat(32)));
    }

    #[test]
    fn either_view_of_an_address_is_the_one_the_image_is_loaded_at() {
        let segments = [(0xffff_ffff_9fc0_0000, vec![0; 16])];
        assert_eq!(loaded(&segments, 0xffff_ffff_bfc0_0008), 0xffff_ffff_9fc0_0008);
        assert_eq!(loaded(&segments, 0xffff_ffff_9fc0_0008), 0xffff_ffff_9fc0_0008);
        assert_eq!(loaded(&segments, 0xffff_ffff_bfc0_0010), 0xffff_ffff_bfc0_0010);
        let code = r#"{"functions":[{"address":{"address":"0xbfc00008"},"size":"0x8"}]}"#;
        assert_eq!(image(Abi::N64, code, segments.to_vec()).unwrap().routines["fn_ffffffff9fc00008"].0, 0xffff_ffff_9fc0_0008);
    }

    #[test]
    fn a_copied_routine_is_checked_where_it_runs() {
        let code = r#"{"functions":[{"address":{"address":"0xbfc06fd0"},"size":"0x10","link_address":"0xa0004000"}]}"#;
        let image = image(Abi::O32, code, Vec::new()).unwrap();
        assert_eq!(image.routines["fn_a0004000"], (0xffff_ffff_a000_4000, 0x10));
    }
}
