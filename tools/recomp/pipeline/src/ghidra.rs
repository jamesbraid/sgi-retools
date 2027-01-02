//! Stage 2: decompile every chips routine of one image with Ghidra.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::accessors;
use crate::asm;
use crate::config::Image;
use crate::facts::{Facts, Routine, parse_hex, placed};
use crate::second::{fall_through_alias_jumps, load_image, place_segments};
use crate::translate::{header, is_void, lost_result};

/// The `--hand-functions` list: each routine's exact body.
pub fn boundaries(routines: &[Routine]) -> Value {
    routines
        .iter()
        .map(|r| json!({"entry": format!("{:#x}", r.address), "end": format!("{:#x}", r.address + r.size), "name": r.name}))
        .collect()
}

/// Ghidra's C parser rejects a header of nothing but comments, which a build without structs writes.
fn declares_something(header: &str) -> bool {
    let mut rest = header;
    loop {
        rest = rest.trim_start();
        rest = match (rest.strip_prefix("/*"), rest.strip_prefix("//")) {
            (Some(block), _) => block.split_once("*/").map_or("", |(_, after)| after),
            (_, Some(line)) => line.split_once('\n').map_or("", |(_, after)| after),
            _ => return !rest.is_empty(),
        };
    }
}

fn placeholder(after_a: &str) -> bool {
    let rest = after_a.trim_start_matches(|c: char| c.is_ascii_digit());
    rest.len() < after_a.len() && (rest.is_empty() || rest.starts_with(')'))
}

/// A generic `int`, or a type the facts do not know, says only that a register is passed or returned. On n64
/// it holds 64 bits, and a signed `long` keeps the sign that casts from it need.
fn widen(prototype: &str) -> String {
    const GENERIC: [&str; 3] = ["int", "undefined4", "undefined8"];
    let Some((head, list)) = prototype.split_once('(') else { return prototype.to_owned() };
    let parameters: Vec<String> = list
        .split(',')
        .map(|p| {
            let (space, rest) = p.split_at(p.len() - p.trim_start().len());
            match rest.split_once(" a") {
                // only a placeholder name, `a` and its number
                Some((ty, tail)) if GENERIC.contains(&ty) && placeholder(tail) => format!("{space}long a{tail}"),
                _ => p.to_owned(),
            }
        })
        .collect();
    let head = match head.split_once(' ') {
        Some((ty, rest)) if GENERIC.contains(&ty) && !rest.starts_with('*') => format!("long {rest}"),
        _ => head.to_owned(),
    };
    format!("{head}({}", parameters.join(","))
}

/// The `--types` spec: the chips header, typed data and prototypes.
pub fn types_spec(facts: &Facts, pairs: &BTreeSet<u64>, n64: bool) -> Value {
    let prototypes: Vec<Value> = facts
        .routines
        .iter()
        // A prototype is applied after the retype rules and would undo a pair result the binary shows.
        .filter(|r| !pairs.contains(&r.address))
        .filter_map(|r| r.prototype.as_ref().map(|p| json!({"address": format!("{:#x}", r.address), "prototype": if n64 { widen(p) } else { p.clone() }})))
        .collect();
    json!({
        "headers": facts.types.as_deref().filter(|t| declares_something(t)).map(|_| vec!["types.h"]).unwrap_or_default(),
        // Ghidra's `code` returns one byte, which cuts an n64 result; a call through `void *` keeps the register.
        "globals": facts.data.iter().map(|d| json!({"address": d.address.address, "type": if n64 { d.ty.replace("code *", "void *") } else { d.ty.clone() }, "name": d.name})).collect::<Vec<_>>(),
        "prototypes": prototypes,
    })
}

#[derive(Deserialize)]
pub struct Export {
    pub functions: Vec<Function>,
}

#[derive(Deserialize)]
pub struct Function {
    pub address: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub complete: bool,
    pub c: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Row {
    pub address: String,
    pub name: String,
    pub size: u64,
    /// `ok`, `failed` or `missing`.
    pub status: &'static str,
    pub detail: Option<String>,
    pub warnings: Vec<String>,
}

/// Match the export to the chips routines. Returns one row and the C of each routine, in chips order;
/// functions Ghidra found outside the routine list are returned as addresses.
pub fn collect<'a>(routines: &[Routine], export: &'a Export) -> Result<(Vec<(Row, Option<&'a str>)>, Vec<u64>)> {
    let mut found = BTreeMap::new();
    for f in &export.functions {
        found.insert(parse_hex(&f.address)?, f);
    }
    let rows = routines
        .iter()
        .map(|r| {
            let f = found.remove(&r.address);
            let c = f.and_then(|f| f.c.as_deref()).filter(|_| f.is_some_and(|f| f.complete));
            let row = Row {
                address: format!("{:#x}", r.address),
                name: r.name.clone(),
                size: r.size,
                status: match (f, c) {
                    (None, _) => "missing",
                    (Some(_), None) => "failed",
                    _ => "ok",
                },
                detail: f.and_then(|f| f.error.clone()),
                warnings: f.map(|f| f.warnings.clone()).unwrap_or_default(),
            };
            (row, c)
        })
        .collect();
    Ok((rows, found.into_keys().collect()))
}

pub struct Paths {
    /// The sgi-retools checkout.
    pub retools: PathBuf,
    /// The directory holding the PROM images.
    pub images: PathBuf,
    /// Where this image's work goes; holds SGI bytes, so never a git work tree.
    pub work: PathBuf,
}

fn re_run(paths: &Paths, args: &[String]) -> Result<String> {
    let out = Command::new(paths.retools.join("tools/re-run"))
        .arg("--no-prune-images")
        .arg("--workspace")
        .arg(&paths.work)
        .args(args)
        .stderr(Stdio::inherit())
        .output()?;
    if !out.status.success() {
        bail!("re-run {} failed: {}", args.join(" "), out.status);
    }
    Ok(String::from_utf8(out.stdout)?)
}

pub fn run(image: &Image, facts: &Facts, paths: &Paths, cpus: usize) -> Result<()> {
    let input = paths.work.join("in");
    std::fs::create_dir_all(&input)?;
    std::fs::copy(paths.images.join(&image.image), input.join(&image.image))
        .with_context(|| format!("cannot copy {}", image.image))?;
    std::fs::write(input.join("boundaries.json"), boundaries(&facts.routines).to_string())?;
    if let Some(types) = &facts.types {
        std::fs::write(input.join("types.h"), types)?;
    }
    let name = &image.image;
    re_run(
        paths,
        &[
            "--".into(),
            "python3".into(),
            "/opt/retools/tools/prom/promkit".into(),
            "unpack".into(),
            format!("in/{name}"),
            "--out".into(),
            "unpack".into(),
        ],
    )?;
    let listing = paths.work.join("unpack").join(format!("{name}.prom.json"));
    if let Some(known) = &facts.manifest {
        place_segments(&listing, known)?;
    }
    std::fs::write(&listing, placed(image, std::fs::read_to_string(&listing)?)?)?;
    let patched = fall_through_alias_jumps(&paths.work.join("unpack"), &paths.work.join("decompile-in"), name)?;
    let removed: String = patched.iter().map(|at| format!("{at:#x}\n")).collect();
    std::fs::write(paths.work.join("uncached.tsv"), removed)?;
    if !patched.is_empty() {
        println!("{} jumps to the uncached alias now fall through", patched.len());
    }
    let argument_registers = if image.abi == "o32" { 4 } else { 8 };
    let code = load_image(&paths.work.join("unpack"), name)?.0;
    let (indirect, variadic_registers) = call_arguments(&code, &facts.routines, argument_registers);
    let calls: String = indirect.iter().map(|(address, count)| format!("{address:x}\t{count}\n")).collect();
    std::fs::write(input.join("calls.tsv"), calls)?;
    let registers: String = variadic_registers.iter().map(|(address, count)| format!("{address:x}\t{count}\n")).collect();
    std::fs::write(input.join("variadic-registers.tsv"), registers)?;
    std::fs::write(input.join("variadics.tsv"), variadics(&facts.routines))?;
    std::fs::write(input.join("CallArguments.java"), include_str!("../../ghidra/CallArguments.java"))?;
    std::fs::copy(paths.retools.join("ghidra/scripts/IrixJumpTables.java"), input.join("IrixJumpTables.java"))?;
    let ranges: Vec<(u64, u64)> = facts.routines.iter().map(|r| (r.address, r.size)).collect();
    let returned = asm::returned_calls(&code, &ranges);
    let pairs = if image.abi == "o32" {
        asm::pair_results(&code, &ranges)
    } else {
        BTreeSet::new()
    };
    let mut spec = types_spec(facts, &pairs, image.abi == "n64");
    if image.abi == "n64" {
        move_prototypes(&mut spec, &code, &facts.routines);
        spec["conventions"] = keeping_conventions(&code, &facts.routines);
    }
    std::fs::write(input.join("types.json"), spec.to_string())?;
    let mut args: Vec<String> = vec![
        "--ghidra-export".into(),
        format!("in/{name}"),
        "--sgi-prom".into(),
        format!("decompile-in/{name}.prom.json"),
        "--hand-functions".into(),
        "in/boundaries.json".into(),
        "--types".into(),
        "in/types.json".into(),
        "--decompile-all".into(),
        "--param-id".into(),
        "--post-script".into(),
        "in/IrixJumpTables.java".into(),
        "--post-script".into(),
        "in/CallArguments.java".into(),
        "--cpus".into(),
        cpus.to_string(),
    ];
    for [start, end] in &image.volatile {
        args.push("--volatile".into());
        args.push(format!("{start}-{end}"));
    }
    if image.preserve_load_order {
        args.push("--preserve-load-order".into());
    }
    // Retyping a result can expose the same loss in what that routine calls, hence more than two passes.
    let value = if image.abi == "n64" { "undefined8" } else { "undefined4" };
    let mut applied = BTreeSet::new();
    let pair_names: BTreeSet<String> = facts.routines.iter().filter(|r| pairs.contains(&r.address)).map(|r| r.name.clone()).collect();
    args.extend(pair_names.iter().flat_map(|n| ["--return-pair".to_string(), n.clone()]));
    let mut result_roots: BTreeSet<u64> = facts.routines.iter()
        .filter(|r| r.prototype.as_deref().is_some_and(|p| !is_void(p)))
        .map(|r| r.address).collect();
    let mut first = true;
    let (file, export) = loop {
        let shown = re_run(paths, &args)?;
        let file = shown.lines().last().context("ghidra-export named no output file")?.to_string();
        let export: Export = serde_json::from_str(&std::fs::read_to_string(paths.work.join(&file))?)?;
        let missing = lost_results(&export);
        if first {
            result_roots.extend(export.functions.iter()
                .filter(|f| missing.contains(&f.name))
                .filter_map(|f| parse_hex(&f.address).ok()));
            first = false;
        }
        let mut rules: Vec<[String; 2]> = missing.iter().map(|n| ["--return-type".into(), format!("{n}:{value}")]).collect();
        let mut voids = returned_voids(&export, &returned, &result_roots)?;
        for f in export.functions.iter().filter(|f| missing.contains(&f.name)) {
            voids.insert(parse_hex(&f.address)?, f.name.clone());
        }
        rules.extend(voids.values().map(|name| ["--return-type".into(), format!("{name}:{value}")]));
        // o32 passes 64 bits as two registers, but Ghidra lets one register be a 64-bit parameter.
        if image.abi == "o32" {
            rules.extend(wide_params(&export).into_iter().map(|r| ["--param-type".into(), r]));
            rules.extend(wide_results(&export, &pair_names).into_iter().map(|r| ["--return-type".into(), r]));
        }
        rules.retain(|r| applied.insert(r.clone()));
        let known: BTreeMap<u64, String> = spec["prototypes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| Some((parse_hex(p["address"].as_str()?).ok()?, p["prototype"].as_str()?.to_string())))
            .collect();
        let formatted = std::fs::read_to_string(input.join("format-calls.tsv"))?;
        let formatted: BTreeMap<u64, u32> = formatted.lines().map(|line| {
            let (address, count) = line.split_once('\t').context("format call site and argument count")?;
            Ok((parse_hex(address)?, count.parse()?))
        }).collect::<Result<_>>()?;
        let n64 = image.abi == "n64";
        let mut call_sites = if n64 { indirect.clone() } else { BTreeMap::new() };
        call_sites.extend(formatted);
        let mut widened = passed_through(&export, &known, &call_sites, argument_registers as usize, n64, &code, &facts.routines);
        widened.retain(|w| applied.insert([format!("{:#x}", w.0), w.1.clone()]));
        if rules.is_empty() && widened.is_empty() {
            break (file, export);
        }
        if let Some(prototypes) = spec["prototypes"].as_array_mut() {
            for (address, prototype) in &widened {
                let address = format!("{address:#x}");
                prototypes.retain(|p| p["address"] != address.as_str());
                prototypes.push(json!({"address": address, "prototype": prototype}));
            }
        }
        // after the widening, which takes its return type from this export
        voids.keys().for_each(|&address| give_result(&mut spec, address, value));
        std::fs::write(input.join("types.json"), spec.to_string())?;
        println!("decompiling again with {} corrected types and {} routines given the registers they read", rules.len(), widened.len());
        args.extend(rules.into_iter().flatten());
    };
    let out = paths.work.join("ghidra");
    write(facts, &export, &out)?;
    std::fs::copy(paths.work.join(&file), out.join("decompile.json"))?;
    Ok(())
}

/// How many parameters a C prototype declares.
fn parameter_count(prototype: &str) -> u32 {
    let inside = prototype.split_once('(').and_then(|(_, rest)| rest.rsplit_once(')')).map_or("", |(inside, _)| inside.trim());
    if inside.is_empty() || inside == "void" { 0 } else { inside.split(',').count() as u32 }
}

/// A register-move routine takes and returns what its instructions say, whatever the facts declare.
fn move_prototypes(spec: &mut Value, code: &asm::Image, routines: &[Routine]) {
    let Some(prototypes) = spec["prototypes"].as_array_mut() else { return };
    for r in routines {
        let words: Vec<u32> = (0..r.size / 4).filter_map(|i| code.word(r.address + 4 * i)).collect();
        if let Some(prototype) = accessors::prototype(&words, &r.name) {
            let address = format!("{:#x}", r.address);
            prototypes.retain(|p| p["address"] != address.as_str());
            prototypes.push(json!({"address": address, "prototype": prototype}));
        }
    }
}

/// n64 routines a call leaves a0-a3 and t0-t3 alone across, for the cspec's `__keepargs`.
fn keeping_conventions(code: &asm::Image, routines: &[Routine]) -> Value {
    let keeps = |r: &&Routine| asm::keeps_arguments(&(0..r.size / 4).filter_map(|i| code.word(r.address + 4 * i)).collect::<Vec<_>>());
    routines.iter().filter(keeps).map(|r| json!({"address": format!("{:#x}", r.address), "calling_convention": "__keepargs"})).collect()
}

/// The routines whose last fixed parameter may be a format, one `address<TAB>fixed parameters` to a line.
fn variadics(routines: &[Routine]) -> String {
    let fixed = |r: &Routine| {
        let prototype = r.prototype.as_deref().filter(|p| p.contains("..."))?;
        Some(format!("{:x}\t{}\n", r.address, parameter_count(prototype) - 1))
    };
    routines.iter().filter_map(fixed).collect()
}

/// Argument counts for indirect calls and direct n64 variadic calls, by call site.
fn call_arguments(code: &asm::Image, routines: &[Routine], argument_registers: u32) -> (BTreeMap<u64, u32>, BTreeMap<u64, u32>) {
    let variadic: BTreeSet<_> = routines.iter().filter(|r| argument_registers == 8 && r.prototype.as_deref().is_some_and(|p| p.contains("..."))).map(|r| r.address).collect();
    let (mut indirect, mut direct) = (BTreeMap::new(), BTreeMap::new());
    for r in routines {
        let words: Vec<u32> = (0..r.size / 4).filter_map(|i| code.word(r.address + 4 * i)).collect();
        let params = r.prototype.as_deref().map_or(0, parameter_count);
        for (at, count) in asm::call_registers(&words, r.address, params, argument_registers,
                |target| variadic.contains(&target), |i| asm::switch_targets(&words, r.address, i, code)) {
            if count > 0 {
                let counts = if code.word(at).is_some_and(|w| w >> 26 == 3) { &mut direct } else { &mut indirect };
                counts.insert(at, count);
            }
        }
        if let Some((at, _, count)) = asm::register_dispatch(&words, r.address, code) && count > 0 {
            indirect.insert(at, count);
        }
    }
    (indirect, direct)
}

/// Prototypes widened to the argument registers a routine takes as they came, reading them or leaving them to a
/// callee, which the original passes on and the rewrite would zero. Each is built on the `known` prototype at its
/// address, else on Ghidra's.
fn passed_through(
    export: &Export,
    known: &BTreeMap<u64, String>,
    call_sites: &BTreeMap<u64, u32>,
    argument_registers: usize,
    n64: bool,
    code: &asm::Image,
    routines: &[Routine],
) -> Vec<(u64, String)> {
    // (prototype, declared, whether it may grow) and the registers each takes, by address
    let mut shown: BTreeMap<u64, (String, usize, bool)> = BTreeMap::new();
    let mut taken: BTreeMap<u64, usize> = BTreeMap::new();
    for f in &export.functions {
        let (Some(c), Ok(address)) = (f.c.as_deref(), parse_hex(&f.address)) else { continue };
        let Some(head) = header(c) else { continue };
        let base = known.get(&address).cloned().unwrap_or(head);
        let variadic = base.contains("...");
        let declared = parameter_count(&base) as usize - usize::from(variadic);
        // o32 gives a 64-bit parameter two registers, so a parameter's index is not its register's.
        let grows = !variadic && (n64 || !base.to_lowercase().contains("longlong")) && base.contains('(');
        // a register Ghidra shows as read at entry, as a format's argument is, is passed in too
        let read = (0..argument_registers).rev().find(|&n| read_at_entry(c, n)).map_or(0, |n| n + 1);
        taken.insert(address, if grows { declared.max(read) } else { declared });
        shown.insert(address, (base, declared, grows));
    }
    // Ghidra also shows a register left over from a call as one passed in, so the binary decides.
    loop {
        let mut grew = false;
        for r in routines {
            if !shown.get(&r.address).is_some_and(|s| s.2) {
                continue;
            }
            let words: Vec<u32> = (0..r.size / 4).map_while(|i| code.word(r.address + 4 * i)).collect();
            let needs = |site: u64, target: Option<u64>| {
                let fixed = target.and_then(|at| taken.get(&at)).map_or(0, |&n| n as u32);
                call_sites.get(&site).copied().unwrap_or(0).max(fixed)
            };
            let cases = |i| asm::switch_targets(&words, r.address, i, code);
            let passed = asm::passed_on(&words, r.address, needs, argument_registers as u32, cases) as usize;
            if passed > taken[&r.address] {
                taken.insert(r.address, passed);
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    let ty = if n64 { "long" } else { "int" };
    let mut out = Vec::new();
    for (address, (base, declared, _)) in shown {
        let needed = taken[&address];
        if needed <= declared {
            continue;
        }
        let open = base.find('(').unwrap_or(base.len());
        let mut params: Vec<String> =
            if declared == 0 { Vec::new() } else { vec![base[open + 1..base.rfind(')').unwrap_or(base.len())].trim().to_string()] };
        params.extend((declared..needed).map(|i| format!("{ty} a{i}")));
        out.push((address, format!("{}({})", &base[..open], params.join(", "))));
    }
    out
}

/// Whether Ghidra's C reads argument register `n` as the routine found it: `in_a1`, or `in_t0` for n64's a4.
fn read_at_entry(c: &str, n: usize) -> bool {
    let names = [Some(format!("in_a{n}")), n.checked_sub(4).map(|t| format!("in_t{t}"))];
    names.into_iter().flatten().any(|name| {
        c.match_indices(&name).any(|(at, _)| {
            let word = |ch: Option<char>| ch.is_some_and(|ch| ch.is_alphanumeric() || ch == '_');
            !word(c[..at].chars().next_back()) && !word(c[at + name.len()..].chars().next())
        })
    })
}

/// Routines decompiled as void whose result a caller reads.
fn lost_results(export: &Export) -> Vec<String> {
    let bodies = || export.functions.iter().filter_map(|f| f.c.as_deref());
    export
        .functions
        .iter()
        .filter(|f| f.c.as_deref().and_then(header).is_some_and(|h| lost_result(&h, &f.name, bodies())))
        .map(|f| f.name.clone())
        .collect()
}

/// Follow returned values from routines whose results are declared or used before inference.
fn returned_voids(export: &Export, returned: &BTreeSet<(u64, u64)>, roots: &BTreeSet<u64>) -> Result<BTreeMap<u64, String>> {
    let mut void = BTreeMap::new();
    for f in &export.functions {
        if let Some(head) = f.c.as_deref().and_then(header) {
            void.insert(parse_hex(&f.address)?, (is_void(&head), &f.name));
        }
    }
    let returns_value = |address: &u64| void.get(address).is_some_and(|(is_void, _)| !is_void);
    let mut needed = roots.clone();
    loop {
        let before = needed.len();
        for (caller, callee) in returned {
            if needed.contains(caller) && returns_value(caller) {
                needed.insert(*callee);
            }
        }
        if needed.len() == before {
            break;
        }
    }
    Ok(returned.iter().filter(|(caller, _)| needed.contains(caller) && returns_value(caller))
        .filter_map(|(_, callee)| void.get(callee).filter(|c| c.0).map(|c| (*callee, c.1.clone()))).collect())
}

/// Gives a void prototype a result; one that is applied would undo a `--return-type` rule.
fn give_result(spec: &mut Value, address: u64, ty: &str) {
    let address = format!("{address:#x}");
    for entry in spec["prototypes"].as_array_mut().into_iter().flatten().filter(|p| p["address"] == address.as_str()) {
        if let Some(prototype) = entry["prototype"].as_str().filter(|p| is_void(p)) {
            entry["prototype"] = json!(prototype.replacen("void", ty, 1));
        }
    }
}

/// `--param-type` rules for every parameter declared 64 bits wide.
fn wide_params(export: &Export) -> Vec<String> {
    let mut rules = Vec::new();
    for f in &export.functions {
        let Some(head) = f.c.as_deref().and_then(header) else { continue };
        let Some((_, params)) = head.split_once('(') else { continue };
        for (i, param) in params.trim_end_matches(')').split(',').enumerate() {
            let narrow = match param.split_whitespace().collect::<Vec<_>>()[..] {
                ["ulonglong", name] if !name.starts_with('*') => "uint",
                ["longlong" | "undefined8", name] if !name.starts_with('*') => "int",
                _ => continue,
            };
            rules.push(format!("{}:{i}:{narrow}", f.name));
        }
    }
    rules
}

/// `--return-type` rules for 64-bit results that are one register, not one of the `pairs`.
fn wide_results(export: &Export, pairs: &BTreeSet<String>) -> Vec<String> {
    export
        .functions
        .iter()
        .filter(|f| !pairs.contains(&f.name))
        .filter_map(|f| {
            let head = f.c.as_deref().and_then(header)?;
            let narrow = match head.split_whitespace().next()? {
                "ulonglong" => "uint",
                "longlong" | "undefined8" => "int",
                _ => return None,
            };
            (!head.split_once('(')?.0.contains('*')).then(|| format!("{}:{narrow}", f.name))
        })
        .collect()
}

fn write(facts: &Facts, export: &Export, out: &Path) -> Result<()> {
    if out.exists() {
        std::fs::remove_dir_all(out)?;
    }
    std::fs::create_dir_all(out.join("c"))?;
    let (rows, extra) = collect(&facts.routines, export)?;
    for (row, c) in &rows {
        if let Some(c) = c {
            std::fs::write(out.join(format!("c/{}.c", row.address)), c)?;
        }
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (row, _) in &rows {
        *counts.entry(row.status).or_default() += 1;
    }
    let report = json!({
        "counts": counts,
        "outside_chips": extra.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>(),
        "routines": rows.iter().map(|(r, _)| r).collect::<Vec<_>>(),
    });
    std::fs::write(out.join("results.json"), serde_json::to_string_pretty(&report)?)?;
    println!("routines: {counts:?}, {} decompiled outside the chips routines", extra.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_type_that_says_nothing_is_a_long_on_n64() {
        assert_eq!(widen("undefined8 f(undefined4 a0, int a1, void *a2, uint a3)"), "long f(long a0, long a1, void *a2, uint a3)");
        assert_eq!(widen("undefined4 * g(void)"), "undefined4 * g(void)");
        assert_eq!(widen("int h(char *a0, ...)"), "long h(char *a0, ...)");
    }

    #[test]
    fn variadic_routines_are_listed_with_their_fixed_parameters() {
        let routine = |address, prototype: &str| Routine { address, size: 4, name: "f".into(), prototype: Some(prototype.into()) };
        let routines = [routine(0x81044634, "int sprintf(char * a0, const char * a1, ...)"), routine(0x81000000, "void f(int a0)")];
        assert_eq!(variadics(&routines), "81044634\t2\n");
    }

    use super::*;

    #[test]
    fn narrows_arguments_one_register_cannot_pass() {
        let c = "void f(ulonglong param_1,int param_2,undefined8 *param_3,longlong param_4)\n{\n}\n";
        let export: Export = serde_json::from_value(json!({"functions": [{"address": "0x0", "name": "f", "c": c}]})).unwrap();
        assert_eq!(wide_params(&export), ["f:0:uint", "f:3:int"]);
    }

    #[test]
    fn narrows_results_one_register_holds_unless_they_are_pairs() {
        let export: Export = serde_json::from_value(json!({"functions": [
            {"address": "0x0", "name": "single", "c": "undefined8 single(void)\n{\n}\n"},
            {"address": "0x4", "name": "pair", "c": "ulonglong pair(void)\n{\n}\n"},
            {"address": "0x8", "name": "pointer", "c": "undefined8 * pointer(void)\n{\n}\n"},
        ]}))
        .unwrap();
        assert_eq!(wide_results(&export, &["pair".to_string()].into()), ["single:int"]);
    }

    #[test]
    fn finds_the_void_routines_someone_reads() {
        let export: Export = serde_json::from_value(json!({"functions": [
            {"address": "0x0", "name": "read", "c": "void read(void)\n{\n}\n"},
            {"address": "0x4", "name": "quiet", "c": "void quiet(void)\n{\n  v = read();\n  quiet();\n}\n"},
        ]}))
        .unwrap();
        assert_eq!(lost_results(&export), ["read"]);
    }

    fn image(at: u64, words: &[u32]) -> asm::Image {
        asm::Image { spans: vec![(at, words.iter().flat_map(|w| w.to_be_bytes()).collect())] }
    }

    #[test]
    fn argument_registers_a_routine_reads_become_parameters() {
        let export: Export = serde_json::from_value(json!({"functions": [
            {"address": "0x10", "c": "LONG load_abs(CHAR *a0,ULONG *a1)\n{\n}\n"},
            {"address": "0x20", "c": "void show(void)\n{\n}\n"},
            {"address": "0x30", "c": "void more(long a0,...)\n{\n}\n"},
            {"address": "0x40", "c": "void take(long a0,long a1)\n{\n}\n"},
        ]}))
        .unwrap();
        let known = BTreeMap::from([(0x10, "LONG load_abs(CHAR * a0, ULONG * a1)".to_string())]);
        // each returns a register: jr ra; move v0,a3 | t0 | a1 | a1
        let words = [0x03e0_0008, 0x00e0_1025, 0, 0, 0x03e0_0008, 0x0100_1025, 0, 0, 0x03e0_0008, 0x00a0_1025, 0, 0, 0x03e0_0008, 0x00a0_1025];
        let code = image(0x10, &words);
        let routines = [routine(0x10, "load_abs", None), routine(0x20, "show", None), routine(0x30, "more", None), Routine { size: 8, ..routine(0x40, "take", None) }];
        assert_eq!(
            passed_through(&export, &known, &BTreeMap::new(), 8, true, &code, &routines),
            [(0x10, "LONG load_abs(CHAR * a0, ULONG * a1, long a2, long a3)".to_string()),
             (0x20, "void show(long a0, long a1, long a2, long a3, long a4)".to_string())]
        );
        // o32 passes four in registers, so t0 is no argument there.
        assert_eq!(passed_through(&export, &known, &BTreeMap::new(), 4, false, &code, &routines), [(0x10, "LONG load_abs(CHAR * a0, ULONG * a1, int a2, int a3)".to_string())]);
    }

    #[test]
    fn a_caller_that_leaves_a_widened_callee_its_registers_takes_them_too() {
        let export: Export = serde_json::from_value(json!({"functions": [
            {"address": "0x10", "c": "long load_abs(long a0,long a1)\n{\n}\n"},
            {"address": "0x20", "c": "void caller(long a0)\n{\n}\n"},
        ]}))
        .unwrap();
        // load_abs: jr ra; move v0,a3. caller: li a1,0; jal 0x10; nop; jr ra; nop
        let words = [0x03e0_0008, 0x00e0_1025, 0, 0, 0x2405_0000, 0x0c00_0004, 0, 0x03e0_0008, 0];
        let routines = [routine(0x10, "load_abs", None), Routine { size: 20, ..routine(0x20, "caller", None) }];
        assert_eq!(
            passed_through(&export, &BTreeMap::new(), &BTreeMap::new(), 8, true, &image(0x10, &words), &routines),
            [(0x10, "long load_abs(long a0,long a1, long a2, long a3)".to_string()),
             (0x20, "void caller(long a0, long a1, long a2, long a3)".to_string())]
        );
    }

    #[test]
    fn a_register_ghidra_shows_as_read_at_entry_is_a_parameter() {
        // fmt(x, in_a1): a format names the register, which the binary shows only inside the callee
        let c = "void show(long a0)\n{\n  long in_a1;\n  long in_t0;\n  \n  printf(\"%d %d\",in_a1,in_t0);\n}\n";
        let export: Export = serde_json::from_value(json!({"functions": [{"address": "0x10", "c": c}]})).unwrap();
        let code = image(0x10, &[0x03e0_0008, 0]);
        let routines = [Routine { size: 8, ..routine(0x10, "show", None) }];
        assert_eq!(passed_through(&export, &BTreeMap::new(), &BTreeMap::new(), 8, true, &code, &routines), [(0x10, "void show(long a0, long a1, long a2, long a3, long a4)".to_string())]);
        // o32 passes four in registers, so t0 is no argument there
        assert_eq!(passed_through(&export, &BTreeMap::new(), &BTreeMap::new(), 4, false, &code, &routines), [(0x10, "void show(long a0, int a1)".to_string())]);
    }

    #[test]
    fn only_variadic_direct_calls_report_their_prepared_registers() {
        // li a3,7; jal format; move a2,a0; jal other; nop; jr ra; nop
        let words = [0x2407_0007, 0x0c00_0800, 0x0080_3025, 0x0c00_0c00, 0, 0x03e0_0008, 0];
        let code = image(0x1000, &words);
        let routines = [Routine { size: 28, ..routine(0x1000, "caller", None) },
            routine(0x2000, "format", Some("void format(char *s, ...)")), routine(0x3000, "other", None)];
        let (indirect, direct) = call_arguments(&code, &routines, 8);
        assert!(indirect.is_empty());
        assert_eq!(direct, BTreeMap::from([(0x1004, 4)]));
        assert!(call_arguments(&code, &routines, 4).1.is_empty());
    }

    #[test]
    fn a_format_call_can_read_argument_registers_the_wrapper_leaves_alone() {
        let export: Export = serde_json::from_value(json!({"functions": [
            {"address": "0x1000", "c": "void show(long a0)\n{\n}\n"},
            {"address": "0x2000", "c": "void print(char *format,...)\n{\n}\n"},
        ]})).unwrap();
        // move a2,a0; jal 0x2000; li a0,1; jr ra; nop. The string argument in a1 comes from show's caller.
        let words = [0x0080_3025, 0x0c00_0800, 0x2404_0001, 0x03e0_0008, 0];
        let routines = [Routine { size: 20, ..routine(0x1000, "show", None) }];
        assert_eq!(passed_through(&export, &BTreeMap::new(), &BTreeMap::from([(0x1004, 3)]), 8, true, &image(0x1000, &words), &routines),
            [(0x1000, "void show(long a0, long a1)".to_owned())]);
    }

    #[test]
    fn an_indirect_call_can_read_an_unwritten_argument_register() {
        let export: Export = serde_json::from_value(json!({"functions": [
            {"address": "0x1000", "c": "void dispatch(void)\n{\n}\n"},
        ]})).unwrap();
        // li a1,1; li a2,2; jalr t9; li a3,3; jr ra; nop
        let words = [0x2405_0001, 0x2406_0002, 0x0320_f809, 0x2407_0003, 0x03e0_0008, 0];
        let code = image(0x1000, &words);
        let routines = [Routine { size: 24, ..routine(0x1000, "dispatch", None) }];
        let (indirect, _) = call_arguments(&code, &routines, 8);
        assert_eq!(indirect, [(0x1008, 4)].into_iter().collect());
        assert_eq!(
            passed_through(&export, &BTreeMap::new(), &indirect, 8, true, &code, &routines),
            [(0x1000, "void dispatch(long a0)".to_owned())]
        );
    }

    #[test]
    fn a_forwarded_result_needs_a_caller_whose_result_is_observed() {
        let mut export: Export = serde_json::from_value(json!({"functions": [
            {"address": "0x10", "name": "save", "c": "int save(void)\n{\n}\n"},
            {"address": "0x20", "name": "quiet", "c": "void quiet(void)\n{\n}\n"},
            {"address": "0x30", "name": "crash", "c": "void crash(void)\n{\n}\n"},
            {"address": "0x40", "name": "find", "c": "void * find(void)\n{\n}\n"},
            {"address": "0x50", "name": "cleanup", "c": "int cleanup(void)\n{\n}\n"},
            {"address": "0x60", "name": "release", "c": "void release(void)\n{\n}\n"},
            {"address": "0x70", "name": "nested", "c": "void nested(void)\n{\n}\n"},
        ]}))
        .unwrap();
        let edges = BTreeSet::from([(0x10, 0x30), (0x10, 0x40), (0x20, 0x20), (0x30, 0x70), (0x50, 0x60)]);
        let roots = BTreeSet::from([0x10]);
        assert_eq!(returned_voids(&export, &edges, &roots).unwrap(), BTreeMap::from([(0x30, "crash".to_owned())]));
        export.functions[2].c = Some("int crash(void)\n{\n}\n".into());
        assert_eq!(returned_voids(&export, &edges, &roots).unwrap(), BTreeMap::from([(0x70, "nested".to_owned())]));
        let mut spec = json!({"prototypes": [{"address": "0x30", "prototype": "void crash(void)"}, {"address": "0x20", "prototype": "void quiet(void)"}]});
        give_result(&mut spec, 0x30, "undefined4");
        assert_eq!(spec["prototypes"][0]["prototype"], "undefined4 crash(void)");
        assert_eq!(spec["prototypes"][1]["prototype"], "void quiet(void)");
    }

    fn routine(address: u64, name: &str, prototype: Option<&str>) -> Routine {
        Routine { address, size: 0x10, name: name.into(), prototype: prototype.map(str::to_owned) }
    }

    #[test]
    fn boundaries_end_at_address_plus_size() {
        assert_eq!(boundaries(&[routine(0xbfc00000, "a", None)])[0]["end"], "0xbfc00010");
    }

    #[test]
    fn a_header_of_only_comments_declares_nothing() {
        assert!(!declares_something("/* built */\n// nothing\n\n"));
        assert!(!declares_something(""));
        assert!(declares_something("/* built */\ntypedef int t;\n"));
    }

    #[test]
    fn spec_names_the_header_only_when_chips_has_one() {
        let mut facts = Facts { routines: vec![routine(0x1000, "a", Some("int a(void)"))], ..Facts::default() };
        assert_eq!(types_spec(&facts, &BTreeSet::new(), false)["headers"], json!([]));
        assert_eq!(types_spec(&facts, &BTreeSet::new(), false)["prototypes"][0]["prototype"], "int a(void)");
        facts.types = Some("typedef int x;".into());
        assert_eq!(types_spec(&facts, &BTreeSet::new(), false)["headers"], json!(["types.h"]));
    }

    #[test]
    fn an_n64_call_through_a_table_of_code_pointers_keeps_its_whole_result() {
        let datum = crate::facts::Datum { address: crate::facts::Address { address: "0x1000".into() }, ty: "code *[13]".into(), name: "table".into(), size: None };
        let facts = Facts { data: vec![datum], ..Facts::default() };
        assert_eq!(types_spec(&facts, &BTreeSet::new(), true)["globals"][0]["type"], "void *[13]");
        assert_eq!(types_spec(&facts, &BTreeSet::new(), false)["globals"][0]["type"], "code *[13]");
    }

    #[test]
    fn rows_say_what_ghidra_did_with_each_routine() {
        let routines = [routine(0x1000, "a", None), routine(0x1010, "b", None), routine(0x1020, "c", None)];
        let export: Export = serde_json::from_value(json!({"functions": [
            {"address": "0x1000", "complete": true, "c": "int a(void){}"},
            {"address": "0x1010", "complete": false, "c": "partial", "error": "timeout"},
            {"address": "0x2000", "complete": true, "c": "x"},
        ]}))
        .unwrap();
        let (rows, extra) = collect(&routines, &export).unwrap();
        let status: Vec<_> = rows.iter().map(|(r, c)| (r.status, c.is_some())).collect();
        assert_eq!(status, [("ok", true), ("failed", false), ("missing", false)]);
        assert_eq!(extra, [0x2000]);
    }

    #[test]
    fn a_generic_argument_keeps_its_whole_register_on_n64() {
        assert_eq!(widen("int f(int a0, char *a1, int a2)"), "long f(long a0, char *a1, long a2)");
        assert_eq!(widen("int *g(void)"), "int *g(void)");
        assert_eq!(widen("void g(int count, int a1x)"), "void g(int count, int a1x)");
    }
}
