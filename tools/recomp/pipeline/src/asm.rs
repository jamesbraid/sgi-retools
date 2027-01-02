//! One routine as assembly m2c can read: its instructions, the tails it branches into and the data it names.

use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A PROM image as it runs: stretches of bytes and where each sits.
pub struct Image {
    pub spans: Vec<(u64, Vec<u8>)>,
}

impl Image {
    pub fn read(&self, address: u64, len: u64) -> Option<&[u8]> {
        self.spans.iter().find_map(|(at, bytes)| {
            let start = usize::try_from(address.checked_sub(*at)?).ok()?;
            bytes.get(start..start + len as usize)
        })
    }

    pub fn word(&self, address: u64) -> Option<u32> {
        self.read(address, 4).map(|b| u32::from_be_bytes(b.try_into().unwrap()))
    }
}

/// The decompiler takes a jump to the next instruction through KSEG1 (going uncached) for a call and loses the
/// rest, so make it fall through. Returns the addresses of the jumps removed from `code`, which sits at `base`.
pub fn fall_through_alias_jumps(code: &mut [u8], base: u64) -> Vec<u64> {
    let mut known: HashMap<u32, u64> = HashMap::new();
    let mut patched = Vec::new();
    for (i, chunk) in code.chunks_exact_mut(4).enumerate() {
        let w = u32::from_be_bytes((&*chunk).try_into().unwrap());
        let (op, rs, rt) = fields(w);
        let (rd, shift, funct) = ((w >> 11) & 31, (w >> 6) & 31, w & 63);
        let get = |r: u32| if r == 0 { Some(0) } else { known.get(&r).copied() };
        let next = base.wrapping_add(4 * i as u64 + 8);
        if op == 0 && funct == 8 {
            let alias = get(rs).is_some_and(|to| to != next && to >> 29 == 0xffff_ffff_a000_0000_u64 >> 29 && to & 0x1fff_ffff == next & 0x1fff_ffff);
            if alias {
                chunk.fill(0);
                patched.push(next - 8);
            }
            continue;
        }
        let set = match (op, funct) {
            (0x0f, _) => Some((rt, Some((signed(w) << 16) as u64))),
            (0x09, _) => Some((rt, get(rs).map(|v| (v.wrapping_add_signed(signed(w)) as i32) as u64))),
            (0x19, _) => Some((rt, get(rs).map(|v| v.wrapping_add_signed(signed(w))))),
            (0x0d, _) => Some((rt, get(rs).map(|v| v | u64::from(w as u16)))),
            (0, 0x25) => Some((rd, get(rs).zip(get(rt)).map(|(a, b)| a | b))),
            (0, 0x38) => Some((rd, get(rt).map(|v| v << shift))),
            (0, 0x3c) => Some((rd, get(rt).map(|v| v << (shift + 32)))),
            // nops and stores write no register; anything else unmodelled forgets what was built
            (0x28..=0x2f | 0x3f, _) => None,
            _ if w == 0 => None,
            _ => {
                known.clear();
                None
            }
        };
        if let Some((register, value)) = set {
            match value {
                Some(v) => known.insert(register, v),
                None => known.remove(&register),
            };
        }
    }
    patched
}

/// The `[unaligned]` rules: the routines with `lwl`/`lwr` and the like in pairs, which Ghidra shows as one ordinary
/// access. It shows one without its partner as an access of the aligned word, so that needs no rule.
pub fn unaligned_rules(image: &Image, routines: &[(u64, u64)]) -> String {
    let mut out = "\n[unaligned]\n".to_owned();
    for &(address, size) in routines {
        let words: Vec<u32> = (0..size / 4).filter_map(|i| image.word(address + 4 * i)).collect();
        // the two halves name the first and last byte through the same registers
        let paired = |left: u32, right: u32, last: u16| {
            let half = |op: u32| words.iter().filter(move |&&w| fields(w).0 == op);
            half(left).any(|&l| half(right).any(|&r| (l ^ r) & 0x03ff_0000 == 0 && (r as u16).wrapping_sub(l as u16) == last))
        };
        let mut widths = Vec::new();
        // lwl, lwr or swl, swr; then ldl, ldr or sdl, sdr
        if paired(0x22, 0x26, 3) || paired(0x2a, 0x2e, 3) {
            widths.push(32);
        }
        if paired(0x1a, 0x1b, 7) || paired(0x2c, 0x2d, 7) {
            widths.push(64);
        }
        if !widths.is_empty() {
            out += &format!("\"{address:#x}\" = {widths:?}\n");
        }
    }
    out
}

/// The general register an integer instruction writes.
pub(crate) fn written(w: u32) -> Option<u32> {
    let (op, _, rt) = fields(w);
    let (rd, funct) = ((w >> 11) & 31, w & 63);
    match op {
        0 if !matches!(funct, 8 | 12 | 13 | 15 | 17 | 19 | 24..=31) => Some(rd),
        8..=15 | 24..=27 | 32..=39 | 55 => Some(rt),
        _ => None,
    }
}

/// Whether a routine is a leaf that returns through `ra` leaving n64's argument registers a0-a3 and t0-t3 as they
/// were, which hand-written callers rely on across the call.
pub fn keeps_arguments(code: &[u32]) -> bool {
    // jal, j, jalr, bltzal and its kin, or a jr through anything but ra
    let leaves = |w: u32| matches!(w >> 26, 2 | 3) || (w >> 26 == 0 && (w & 63 == 9 || w & 63 == 8 && w >> 21 & 31 != 31)) || (w >> 26 == 1 && w >> 16 & 31 >= 16);
    // also mfc0, cfc1 and their kin, and ll, lld, sc and scd
    let writes = |w: u32| written(w).or_else(|| matches!((w >> 26, w >> 21 & 31), (16 | 17, 0..=2) | (48 | 52 | 56 | 60, _)).then_some(w >> 16 & 31));
    code.contains(&0x03e0_0008) && !code.iter().any(|&w| leaves(w) || writes(w).is_some_and(|r| (4..=11).contains(&r)))
}

/// The addresses inside `image` that the instructions build from a `lui` or load from a slot at `gp`.
pub fn built_addresses(image: &Image, code: &[u32], gp: Option<u64>) -> BTreeSet<u64> {
    let mut known: HashMap<u32, u64> = gp.map(|gp| (28, gp)).into_iter().chain([(0, 0)]).collect();
    // what each register last got from a `lui`, which another path may finish as well
    let mut upper: HashMap<u32, u64> = HashMap::new();
    let mut found = BTreeSet::new();
    for &w in code {
        let (op, rs, rt) = fields(w);
        let sum = |from: &HashMap<u32, u64>| from.get(&rs).map(|base| base.wrapping_add_signed(signed(w)));
        let sums = [sum(&known), sum(&upper)];
        let value = match op {
            0x0f => Some((signed(w) << 16) as u64),
            0x09 | 0x19 => sums[0],
            0x23 | 0x37 if rs == 28 => sums[0].and_then(|slot| image.read(slot, if op == 0x37 { 8 } else { 4 })).map(|b| b.iter().fold(0, |v, &b| v << 8 | u64::from(b))),
            // dsll and dsll32
            0 if matches!(w & 63, 0x38 | 0x3c) => known.get(&rt).map(|v| v << ((w >> 6 & 31) + if w & 4 == 0 { 0 } else { 32 })),
            // add, addu, dadd, daddu: an index added to a base leaves the rest of the address to what follows
            0 if matches!(w & 63, 0x20 | 0x21 | 0x2c | 0x2d) => match (known.get(&rs), known.get(&rt)) {
                (Some(a), Some(b)) => Some(a.wrapping_add(*b)),
                (Some(&a), None) | (None, Some(&a)) => Some(a).filter(|&a| a != 0),
                _ => None,
            },
            _ => None,
        };
        // a 32-bit image sits where its addresses are not sign-extended
        let inside = |a: u64| [a, a & 0xffff_ffff].into_iter().find(|&a| image.read(a, 1).is_some());
        let named = sums.into_iter().flatten().filter(|_| op >= 0x20 || matches!(op, 0x09 | 0x19));
        found.extend(value.into_iter().chain(named).filter_map(inside));
        if let Some(register) = written(w).filter(|&r| r != 0) {
            match value {
                Some(value) => known.insert(register, value),
                None => known.remove(&register),
            };
            match op {
                0x0f => drop(upper.insert(register, (signed(w) << 16) as u64)),
                0x09 | 0x19 if rs == rt => {}
                _ => drop(upper.remove(&register)),
            }
        }
    }
    found
}

/// How many argument registers each indirect or selected direct call is given: up to the highest one set since the
/// previous call on any path there, or passed in by its own caller if there was none.
pub fn call_registers(code: &[u32], base: u64, params: u32, argument_registers: u32, direct: impl Fn(u64) -> bool, cases: impl Fn(usize) -> Vec<u64>) -> Vec<(u64, u32)> {
    let bit = |i: usize| {
        let register = code.get(i).copied().and_then(written).and_then(|r| r.checked_sub(4)).filter(|&n| n < argument_registers);
        register.map_or(0u32, |n| 1 << n)
    };
    // the registers set on the way into each instruction, over every path found to it
    let mut given: Vec<Option<u32>> = vec![None; code.len()];
    let mut found: BTreeMap<u64, u32> = BTreeMap::new();
    let mut work = Vec::new();
    for root in 0..code.len() {
        // a delay slot belongs to the walks that pass its jump, and starts none of its own
        if given[root].is_some() || (root > 0 && (code[root] == 0 || has_delay_slot(code[root - 1]))) {
            continue;
        }
        work.push((root, if root == 0 { (1u32 << params.min(argument_registers)) - 1 } else { 0 }));
        while let Some((i, mask)) = work.pop() {
            let Some(&w) = code.get(i) else { continue };
            let joined = given[i].unwrap_or(0) | mask;
            if given[i] == Some(joined) {
                continue;
            }
            given[i] = Some(joined);
            let (op, rs, rt) = fields(w);
            let through_delay = joined | bit(i + 1);
            let relative = (i as i64 + 1 + i64::from(w as i16)) as usize;
            let jumped = (((base + 4 * i as u64 + 4) & !0x0fff_ffff) | u64::from(w & 0x03ff_ffff) << 2).checked_sub(base).map(|at| at as usize / 4);
            match (op, w & 63) {
                (3, _) | (0, 9) => {
                    let at = base + 4 * i as u64;
                    if op == 0 || direct(jump_target(w, at)) {
                        *found.entry(at).or_default() |= through_delay;
                    }
                    work.push((i + 2, 0));
                }
                (2, _) => work.extend(jumped.map(|at| (at, through_delay))),
                (0, 8) if rs != 31 => {
                    let inside = cases(i).into_iter().filter_map(|t| t.checked_sub(base)).map(|at| (at as usize / 4, through_delay));
                    work.extend(inside.filter(|c| c.0 < code.len()));
                }
                (0, 8) => {}
                (1, _) if matches!(rt, 16 | 17) => work.push((i + 2, 0)),
                (1 | 4..=7 | 20..=23, _) => {
                    work.push((relative, through_delay));
                    // `b` is beq zero,zero
                    if !(op == 4 && rs == 0 && rt == 0) {
                        work.push((i + 2, through_delay));
                    }
                }
                (17, _) if rs == 8 => work.extend([(relative, through_delay), (i + 2, through_delay)]),
                _ => work.push((i + 1, joined | bit(i))),
            }
        }
    }
    found.into_iter().map(|(at, mask)| (at, 32 - mask.leading_zeros())).collect()
}

/// The general registers an integer instruction reads, as a mask by register number.
pub(crate) fn read(w: u32) -> u32 {
    let (op, rs, rt) = fields(w);
    let funct = w & 63;
    let registers: &[u32] = match op {
        0 => match funct {
            0 | 2 | 3 | 56 | 58 | 59 | 60 | 62 | 63 => &[rt],
            8 | 9 | 17 | 19 => &[rs],
            12 | 13 | 15 | 16 | 18 => &[],
            _ => &[rs, rt],
        },
        // an unaligned load pair replaces every byte of its register, so neither half counts as reading it
        1 | 6 | 7 | 22 | 23 | 8..=14 | 24..=27 | 32..=39 | 47 | 48..=55 | 57 | 61 => &[rs],
        4 | 5 | 20 | 21 | 40..=46 | 56 | 60 | 63 => &[rs, rt],
        16 if rs == 4 || rs == 5 => &[rt],
        17 if matches!(rs, 4 | 5 | 6) => &[rt],
        _ => &[],
    };
    registers.iter().fold(0, |mask, &r| mask | 1 << r)
}

/// How many argument registers a routine takes as they came: the highest it reads, or a callee takes (`needs` of
/// the site and target), along a path that has not set it or called anything first. `cases` gives
/// the case addresses of a switch through the `jr` at an index.
pub fn passed_on(code: &[u32], base: u64, needs: impl Fn(u64, Option<u64>) -> u32, argument_registers: u32, cases: impl Fn(usize) -> Vec<u64>) -> u32 {
    let bit = |i: usize| {
        let register = code.get(i).copied().and_then(written).and_then(|r| r.checked_sub(4)).filter(|&n| n < argument_registers);
        register.map_or(0u32, |n| 1 << n)
    };
    let inside = |at: u64| at.checked_sub(base).map(|o| o as usize / 4).filter(|&i| i < code.len());
    let mut given: Vec<Option<u32>> = vec![None; code.len()];
    let mut taken = 0u32;
    let mut work = vec![(0usize, 0u32)];
    while let Some((i, mask)) = work.pop() {
        let Some(&w) = code.get(i) else { continue };
        // fewer registers set is the stronger claim, so a path in keeps only what every path so far set
        let joined = given[i].map_or(mask, |g| g & mask);
        if given[i] == Some(joined) {
            continue;
        }
        given[i] = Some(joined);
        let (op, rs, rt) = fields(w);
        let through_delay = joined | bit(i + 1);
        let pc = base + 4 * i as u64;
        let arguments = |w: u32| (read(w) >> 4) & ((1u64 << argument_registers) - 1) as u32;
        // a transfer's delay slot runs before it lands
        let transfer = matches!(op, 1..=7 | 20..=23) || (op == 0 && matches!(w & 63, 8 | 9)) || (op == 17 && rs == 8);
        let unset = (arguments(w) & !joined) | if transfer { arguments(code.get(i + 1).copied().unwrap_or(0)) & !joined } else { 0 };
        taken = taken.max(32 - unset.leading_zeros());
        let mut call = |target: Option<u64>| {
            let want = needs(pc, target).min(argument_registers);
            let missing = ((1u64 << want) - 1) as u32 & !through_delay;
            taken = taken.max(32 - missing.leading_zeros());
        };
        match (op, w & 63) {
            (3, _) => call(Some(jump_target(w, pc))),
            (2, _) => match inside(jump_target(w, pc)) {
                Some(at) => work.push((at, through_delay)),
                None => call(Some(jump_target(w, pc))),
            },
            (0, 8) if rs != 31 => {
                for target in cases(i) {
                    match inside(target) {
                        Some(at) => work.push((at, through_delay)),
                        None => call(Some(target)),
                    }
                }
            }
            (0, 9) => call(None),
            (0, 8) => {}
            (1, _) if matches!(rt, 16 | 17) => {}
            (1 | 4..=7 | 20..=23, _) | (17, _) if op != 17 || rs == 8 => {
                // a branch out of the routine is a tail call, often into a shared tail
                let target = pc.wrapping_add_signed(4 + signed(w) * 4);
                match inside(target) {
                    Some(at) => work.push((at, through_delay)),
                    None => call(Some(target)),
                }
                if !(op == 4 && rs == 0 && rt == 0) {
                    work.push((i + 2, through_delay));
                }
            }
            _ => work.push((i + 1, joined | bit(i))),
        }
    }
    taken
}

/// A CP0 or FPU dispatcher branches to one of 32 inline register moves.
pub fn register_dispatch(code: &[u32], base: u64, image: &Image) -> Option<(u64, u64, u32)> {
    let [0x0004_10f8, 0x03e0_d825, 0x0411_0001, 0, 0x03e0_d025, 0x0360_f825,
        0x0342_d02d, 0x675a_0018, 0x0340_0008, 0, ..] = code else { return None };
    let table = base + 0x28;
    let move_zero = image.word(table + 4)?;
    let args = match move_zero {
        0x4022_0000 | 0x4422_0000 => 0,
        0x40a5_0000 | 0x44a5_0000 => 2,
        _ => return None,
    };
    for register in 0..32 {
        let entry = table + 8 * u64::from(register);
        if image.word(entry) != Some(0x03e0_0008) || image.word(entry + 4) != Some(move_zero | register << 11) {
            return None;
        }
    }
    Some((base + 0x20, table, args))
}

/// The cases of a switch through the `jr` at index `i`: the entries of the table its target is loaded from, as
/// many as the nearest `sltiu` before it allows. The table's address must be a constant the routine builds.
pub fn switch_targets(code: &[u32], base: u64, i: usize, image: &Image) -> Vec<u64> {
    if i == 8 && let Some((_, table, _)) = register_dispatch(code, base, image) {
        return (0..32).map(|n| table + 8 * n).collect();
    }
    let Some(&jump) = code.get(i) else { return Vec::new() };
    let Some(load) = defined(code, i, fields(jump).1) else { return Vec::new() };
    let (op, index_base, _) = fields(code[load]);
    let width = match op {
        55 => 8,
        35 => 4,
        _ => return Vec::new(),
    };
    // the entry's address adds the table's to the scaled index
    let Some(sum) = defined(code, load, index_base) else { return Vec::new() };
    let (op, rs, rt) = fields(code[sum]);
    if !(op == 0 && matches!(code[sum] & 63, 33 | 45)) {
        return Vec::new();
    }
    let Some(table) = constant(code, sum, rs).or_else(|| constant(code, sum, rt)) else { return Vec::new() };
    // a 32-bit image's addresses are not sign-extended
    let address = |a: u64| if base <= u64::from(u32::MAX) { a & 0xffff_ffff } else { a };
    let table = address(table.wrapping_add_signed(signed(code[load])));
    let Some(count) = (i.saturating_sub(16)..i).rev().find(|&k| code[k] >> 26 == 11).map(|k| u64::from(code[k] & 0xffff)) else {
        return Vec::new();
    };
    (0..count)
        .map_while(|n| image.read(table + width * n, width))
        .map(|b| b.iter().fold(0u64, |v, &b| v << 8 | u64::from(b)))
        .map(|e| address(if width == 4 { e as u32 as i32 as i64 as u64 } else { e }))
        .filter(|&e| e % 4 == 0 && e.abs_diff(base) < 0x10_0000)
        .collect()
}

/// The index of the nearest instruction before `before` that writes `register`.
fn defined(code: &[u32], before: usize, register: u32) -> Option<usize> {
    (0..before).rev().find(|&k| written(code[k]) == Some(register))
}

/// The value `register` holds at `at`, when the instructions before build it from constants.
fn constant(code: &[u32], at: usize, register: u32) -> Option<u64> {
    if register == 0 {
        return Some(0);
    }
    let k = defined(code, at, register)?;
    let w = code[k];
    let (op, rs, rt) = fields(w);
    let (shift, funct) = ((w >> 6) & 31, w & 63);
    let immediate = w & 0xffff;
    Some(match op {
        15 => (immediate << 16) as i32 as i64 as u64,
        9 => (constant(code, k, rs)? as u32).wrapping_add(signed(w) as u32) as i32 as i64 as u64,
        25 => constant(code, k, rs)?.wrapping_add_signed(signed(w)),
        13 => constant(code, k, rs)? | u64::from(immediate),
        0 => match funct {
            56 => constant(code, k, rt)? << shift,
            60 => constant(code, k, rt)? << (shift + 32),
            37 => constant(code, k, rs)? | constant(code, k, rt)?,
            33 => (constant(code, k, rs)? as u32).wrapping_add(constant(code, k, rt)? as u32) as i32 as i64 as u64,
            44 | 45 => constant(code, k, rs)?.wrapping_add(constant(code, k, rt)?),
            _ => return None,
        },
        _ => return None,
    })
}

/// objdump's text for each instruction address: mnemonic and operands.
pub type Listing = HashMap<u64, (String, String)>;

pub fn parse_listing(text: &str) -> Listing {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let address = u64::from_str_radix(fields.next()?.trim().strip_suffix(':')?, 16).ok()?;
            fields.next()?;
            let mnemonic = fields.next()?.trim().to_owned();
            Some((address, (mnemonic, fields.next().unwrap_or("").trim().to_owned())))
        })
        .collect()
}

pub struct Context<'a> {
    pub image: &'a Image,
    pub listing: &'a Listing,
    /// Every routine's start and name.
    pub entries: &'a BTreeMap<u64, String>,
    /// The n64 global pointer.
    pub gp: Option<u64>,
    pub n64: bool,
}

const MAX_TAIL_WORDS: u64 = 256;
const REGISTERS: &[&str] = &[
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9",
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "k0", "k1", "gp", "sp", "ra", "fp",
];

fn fields(w: u32) -> (u32, u32, u32) {
    (w >> 26, (w >> 21) & 31, (w >> 16) & 31)
}

fn signed(w: u32) -> i64 {
    i64::from(w as u16 as i16)
}

/// (target, unconditional) of a branch that does not link.
pub(crate) fn branch(w: u32, pc: u64) -> Option<(u64, bool)> {
    let (op, rs, rt) = fields(w);
    let is = matches!(op, 4..=7 | 20..=23) || (op == 1 && rt < 4) || (op == 17 && rs == 8);
    is.then(|| (pc.wrapping_add_signed(4 + signed(w) * 4), op == 4 && rs == rt))
}

pub(crate) fn has_delay_slot(w: u32) -> bool {
    matches!(w >> 26, 2 | 3) || (w >> 26 == 0 && matches!(w & 63, 8 | 9)) || (w >> 26 == 1 && w >> 19 & 1 == 0) || branch(w, 0).is_some()
}

pub(crate) fn jump_target(w: u32, pc: u64) -> u64 {
    ((pc + 4) & !0x0fff_ffff) | u64::from((w & 0x03ff_ffff) << 2)
}

/// Control does not fall through: jr, eret, j, an unconditional branch.
fn ends_flow(w: u32) -> bool {
    (w >> 26 == 0 && w & 63 == 8) || w == 0x4200_0018 || w >> 26 == 2 || branch(w, 0).is_some_and(|b| b.1)
}

/// Whether `w` reads and whether it writes `register`; None where control leaves the straight line.
fn touches(w: u32, register: u32) -> Option<(bool, bool)> {
    let (op, rs, rt) = fields(w);
    let (rd, funct) = ((w >> 11) & 31, w & 63);
    let (reads, writes) = match op {
        0 => match funct {
            8 | 9 => return None,
            0 | 2 | 3 | 56 | 58 | 59 | 60 | 62 | 63 => ([rt, 0], rd),
            24..=31 | 48..=54 => ([rs, rt], 0),
            _ => ([rs, rt], rd),
        },
        8..=14 | 24..=27 | 32..=39 | 55 => ([rs, 0], rt),
        15 => ([0, 0], rt),
        16 if rs < 2 => ([0, 0], rt),
        16 => ([rt, 0], 0),
        40..=47 | 63 => ([rs, rt], 0),
        _ => return None,
    };
    Some((reads.contains(&register), writes == register))
}

/// Callees some caller reads `v1` from before writing it: they return 64 bits in `v0:v1`.
pub fn pair_results(image: &Image, routines: &[(u64, u64)]) -> BTreeSet<u64> {
    const V1: u32 = 3;
    let mut found = BTreeSet::new();
    for &(start, size) in routines {
        for pc in (start..start + size).step_by(4) {
            let Some(call) = image.word(pc).filter(|w| w >> 26 == 3) else { continue };
            let mut last = false;
            for at in (pc + 8..start + size).step_by(4) {
                let Some(w) = image.word(at) else { break };
                let Some((reads, writes)) = touches(w, V1) else {
                    // A branch's delay slot still runs before control leaves.
                    if std::mem::replace(&mut last, true) || !matches!(w >> 26, 1 | 4..=7 | 20..=23) {
                        break;
                    }
                    continue;
                };
                if reads {
                    found.insert(jump_target(call, pc));
                }
                if reads || writes || last {
                    break;
                }
            }
        }
    }
    found
}

/// The calls whose $v0 is still there when their routine returns, as (routine, callee).
pub fn returned_calls(image: &Image, routines: &[(u64, u64)]) -> BTreeSet<(u64, u64)> {
    const V0: u32 = 2;
    // written() leaves out the moves from a coprocessor
    let sets = |w: u32| written(w) == Some(V0) || (matches!(w >> 26, 16 | 17) && fields(w).1 < 3 && fields(w).2 == V0);
    let mut found = BTreeSet::new();
    for &(start, size) in routines {
        for call in (start..start + size).step_by(4) {
            let Some(callee) = image.word(call).filter(|w| w >> 26 == 3).map(|w| jump_target(w, call)) else { continue };
            let (mut work, mut seen) = (vec![call + 8], BTreeSet::new());
            while let Some(pc) = work.pop() {
                let inside = (start..start + size).contains(&pc) && seen.insert(pc);
                let Some(w) = image.word(pc).filter(|_| inside) else { continue };
                let (op, _, rt) = fields(w);
                let slot = image.word(pc + 4).is_some_and(sets);
                if w == 0x03e0_0008 && !slot {
                    found.insert((start, callee));
                } else if let Some((target, always)) = branch(w, pc) {
                    // the slot of a likely branch runs only when it is taken
                    let likely = op >= 20 || (op == 1 && rt & 2 != 0) || (op == 17 && rt & 2 != 0);
                    work.extend((!slot).then_some(target));
                    work.extend((!always && (!slot || likely)).then_some(pc + 8));
                } else if op == 2 {
                    work.extend((!slot).then_some(jump_target(w, pc)));
                } else if !has_delay_slot(w) && !sets(w) {
                    work.push(pc + 4);
                }
            }
        }
    }
    found
}

/// The value the image builds in $gp most often, from `lui $gp` and the shifts and adds that finish it.
pub fn find_gp(image: &Image) -> Option<u64> {
    let mut seen: BTreeMap<u64, u32> = BTreeMap::new();
    for (at, bytes) in &image.spans {
        for a in (*at..*at + bytes.len() as u64 / 4 * 4).step_by(4) {
            let Some(w) = image.word(a).filter(|w| w >> 16 == 0x3c1c) else { continue };
            let mut value = (signed(w) << 16) as u64;
            let mut pc = a + 4;
            while let Some(n) = image.word(pc) {
                let shift = (n >> 6) & 31;
                value = match n {
                    _ if n >> 16 == 0x279c || n >> 16 == 0x679c => value.wrapping_add_signed(signed(n)),
                    _ if n >> 16 == 0x379c => value | u64::from(n & 0xffff),
                    _ if n & 0xffff_f83f == 0x001c_e038 => value << shift,
                    _ if n & 0xffff_f83f == 0x001c_e03c => value << (shift + 32),
                    _ => break,
                };
                pc += 4;
            }
            if pc > a + 4 {
                *seen.entry(value).or_default() += 1;
            }
        }
    }
    seen.into_iter().max_by_key(|s| s.1).map(|s| s.0)
}

#[derive(Default)]
struct Plan {
    start: u64,
    end: u64,
    /// Code borrowed from outside the routine.
    blocks: BTreeMap<u64, u64>,
    labels: BTreeSet<u64>,
    /// Operand text that replaces objdump's at an instruction.
    operands: HashMap<u64, String>,
    nops: BTreeSet<u64>,
    /// Jump tables and their targets.
    tables: BTreeMap<u64, Vec<u64>>,
    data: BTreeSet<u64>,
}

impl Plan {
    fn inside(&self, a: u64) -> bool {
        (self.start..self.end).contains(&a) || self.blocks.iter().any(|(&lo, &hi)| (lo..hi).contains(&a))
    }

    /// Borrow from `target` to the next end of flow, if there is one soon.
    fn borrow(&mut self, image: &Image, target: u64) -> Option<u64> {
        let mut end = target;
        while end < target + 4 * MAX_TAIL_WORDS && !self.inside(end) {
            let w = image.word(end)?;
            end += 4;
            if ends_flow(w) {
                self.blocks.insert(target, end + 4);
                return Some(end + 4);
            }
        }
        // It runs into code already there.
        (end > target && self.inside(end)).then(|| {
            self.blocks.insert(target, end);
            end
        })
    }

    /// The code addresses of a table of pointers at `at`; a case may be a shared tail near the routine.
    fn table(&self, image: &Image, at: u64, width: u64, limit: u64) -> Option<Vec<u64>> {
        let targets: Vec<u64> = (0..limit)
            .map_while(|i| image.read(at + width * i, width))
            .map(|b| b.iter().fold(0u64, |v, &b| v << 8 | u64::from(b)))
            // A 32-bit table holds the low half of a sign-extended or kernel address.
            .map(|e| if width == 4 { self.start & !0xffff_ffff | e } else { e })
            .take_while(|&e| e % 4 == 0 && ((self.start..self.end).contains(&e) || e.abs_diff(self.start) < 0x4000))
            .collect();
        (targets.len() >= 2).then_some(targets)
    }

    /// Record what the code in [lo, hi) branches to and names; returns branch targets not yet covered.
    fn scan(&mut self, c: &Context, lo: u64, hi: u64) -> Vec<u64> {
        let words: Vec<u32> = (lo..hi).step_by(4).map_while(|a| c.image.word(a)).collect();
        let computed = words.iter().any(|w| w >> 26 == 0 && w & 63 == 8 && (w >> 21) & 31 != 31);
        // The case count a switch checks: the nearest `sltiu` within eight words.
        let limit = |i: usize| {
            (i.saturating_sub(8)..words.len().min(i + 9))
                .filter(|&k| words[k] >> 26 == 11 && (2..=1024).contains(&(words[k] & 0xffff)))
                .min_by_key(|&k| k.abs_diff(i))
                .map_or(1024, |k| u64::from(words[k] & 0xffff))
        };
        let mut todo = Vec::new();
        let mut high: HashMap<u32, (u64, u64)> = HashMap::new();
        for (i, &w) in words.iter().enumerate() {
            let pc = lo + 4 * i as u64;
            let (op, rs, rt) = fields(w);
            let jump = (op == 2).then(|| jump_target(w, pc)).filter(|t| *t == self.start || !c.entries.contains_key(t));
            for target in branch(w, pc).map(|b| b.0).into_iter().chain(jump) {
                self.labels.insert(target);
                todo.push(target);
            }
            if let Some(gp) = c.gp.filter(|_| rs == 28 && matches!(op, 35 | 39 | 55)) {
                todo.extend(self.slot(c, gp, pc, w, computed.then(|| limit(i))));
            }
            if c.n64 {
                continue;
            }
            if op == 15 {
                // The address an o32 `lui` starts: the image sits where 32-bit values extend to it.
                high.insert(rt, (pc, u64::from(w & 0xffff) << 16));
            } else if let Some(&(lui, upper)) = high.get(&rs).filter(|_| matches!(op, 9 | 32..=38 | 40..=43 | 46 | 49 | 53 | 57 | 61)) {
                let at = self.start & !0xffff_ffff | (upper.wrapping_add_signed(signed(w)) & 0xffff_ffff);
                if c.image.read(at, 1).is_some() {
                    if computed && !self.tables.contains_key(&at) {
                        if let Some(targets) = self.table(c.image, at, 4, limit(i)) {
                            todo.extend(&targets);
                            self.labels.extend(&targets);
                            self.tables.insert(at, targets);
                        }
                    }
                    self.pair(c, lui, pc, at);
                }
                if rt == rs {
                    high.remove(&rs);
                }
            }
        }
        todo
    }

    /// Write a `lui` and the instruction that finishes its address as %hi and %lo of a symbol.
    fn pair(&mut self, c: &Context, lui: u64, low: u64, at: u64) {
        let symbol = if self.tables.contains_key(&at) {
            format!("jtbl_{at:X}")
        } else {
            self.data.insert(at);
            format!("D_{at:X}")
        };
        if let Some((_, operands)) = c.listing.get(&lui) {
            let register = operands.split(',').next().unwrap_or_default();
            self.operands.insert(lui, format!("{}, %hi({symbol})", dollar(register)));
        }
        if let Some((_, operands)) = c.listing.get(&low) {
            let text = match operands.rsplit_once('(') {
                Some((head, base)) => {
                    let register = head.split(',').next().unwrap_or_default();
                    format!("{}, %lo({symbol})({})", dollar(register), dollar(base.trim_end_matches(')')))
                }
                None => {
                    let mut parts = operands.split(',');
                    let (to, from) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
                    format!("{}, {}, %lo({symbol})", dollar(to), dollar(from))
                }
            };
            self.operands.insert(low, text);
        }
    }

    /// n64: a load of a global-pointer slot holding an address becomes a load of its symbol.
    fn slot(&mut self, c: &Context, gp: u64, pc: u64, w: u32, computed: Option<u64>) -> Vec<u64> {
        let (op, _, register) = fields(w);
        let width = if op == 55 { 8 } else { 4 };
        let Some(bytes) = c.image.read(gp.wrapping_add_signed(signed(w)), width) else { return Vec::new() };
        let mut value = bytes.iter().fold(0u64, |v, &b| v << 8 | u64::from(b));
        let Some(to) = c.listing.get(&pc).and_then(|l| l.1.split(',').next()).map(dollar) else { return Vec::new() };
        let mut todo = Vec::new();
        let symbol = if let Some(name) = c.entries.get(&value) {
            name.clone()
        } else if let Some(targets) = computed.filter(|_| width == 8).and_then(|limit| self.table(c.image, value, 8, limit)) {
            todo.clone_from(&targets);
            self.labels.extend(&targets);
            self.tables.insert(value, targets);
            format!("jtbl_{value:X}")
        } else if c.image.read(value, 1).is_some() {
            // The offset within an object is often added just after.
            for next in (1..=4).map(|k| pc + 4 * k) {
                let Some(n) = c.image.word(next) else { break };
                let (op, rs, rt) = fields(n);
                if matches!(op, 9 | 25) && rs == register && rt == register {
                    value = value.wrapping_add_signed(signed(n));
                    self.nops.insert(next);
                    break;
                }
                if rs == register || rt == register || branch(n, next).is_some() || matches!(op, 0 | 2 | 3) {
                    break;
                }
            }
            self.data.insert(value);
            format!("D_{value:X}")
        } else {
            return todo;
        };
        self.operands.insert(pc, format!("{to}, %got({symbol})($gp)"));
        todo
    }
}

fn dollar(token: &str) -> String {
    if REGISTERS.contains(&token) { format!("${token}") } else { token.to_owned() }
}

/// objdump's operands with `$` on registers and symbols for branch and call targets.
fn operands(c: &Context, mnemonic: &str, text: &str) -> String {
    let transfers = mnemonic.starts_with('b') && mnemonic != "break" || matches!(mnemonic, "j" | "jal");
    let parts: Vec<String> = text
        .split(',')
        .filter(|p| !p.is_empty())
        .map(|part| {
            if let Some(address) = part.strip_prefix("0x").filter(|_| transfers).and_then(|h| u64::from_str_radix(h, 16).ok()) {
                let call = mnemonic == "jal" || mnemonic.ends_with("al");
                match c.entries.get(&address) {
                    Some(name) if call || mnemonic == "j" => name.clone(),
                    None if call => format!("fn_{address:x}"),
                    _ => format!(".L{address:X}"),
                }
            } else if let Some((offset, base)) = part.strip_suffix(')').and_then(|p| p.split_once('(')) {
                format!("{offset}({})", dollar(base))
            } else if let Some(number) = part.strip_prefix('$').filter(|n| n.starts_with(|c: char| c.is_ascii_digit())) {
                // A coprocessor register: m2c would take `$12` for another name of a general one.
                number.to_owned()
            } else {
                dollar(part)
            }
        })
        .collect();
    parts.join(", ")
}

/// The assembly of the routine at `start`, or None when its bytes are not in the image.
pub fn routine(context: &Context, start: u64, size: u64) -> Option<String> {
    context.image.read(start, size)?;
    let name = context.entries.get(&start)?;
    let mut plan = Plan { start, end: start + size, ..Plan::default() };
    let mut queue = plan.scan(context, start, start + size);
    while let Some(target) = queue.pop() {
        if !plan.inside(target) && plan.borrow(context.image, target).is_some() {
            let end = plan.blocks[&target];
            queue.extend(plan.scan(context, target, end));
        }
    }
    let mut out = format!(".set noat\n.set noreorder\n.text\nglabel {name}\n");
    let mut written = BTreeSet::new();
    let spans = std::iter::once((start, plan.end)).chain(plan.blocks.iter().map(|(&a, &b)| (a, b)));
    for (lo, hi) in spans {
        for pc in (lo..hi).step_by(4) {
            if !written.insert(pc) {
                continue;
            }
            if plan.labels.contains(&pc) {
                out += &format!(".L{pc:X}:\n");
            }
            let (mnemonic, text) = context.listing.get(&pc)?;
            let line = match plan.operands.get(&pc) {
                _ if plan.nops.contains(&pc) => "nop".to_owned(),
                Some(replaced) => format!("{mnemonic} {replaced}"),
                None => format!("{mnemonic} {}", operands(context, mnemonic, text)),
            };
            out += &format!("    {}\n", line.trim_end());
        }
    }
    out += &format!("endlabel {name}\n");
    if !plan.tables.is_empty() || !plan.data.is_empty() {
        out += ".section .rodata\n";
    }
    for &at in &plan.data {
        out += &format!("dlabel D_{at:X}\n");
        if let Some(text) = string(context.image, at) {
            out += &format!(".asciz \"{text}\"\n");
        }
    }
    let width = if context.n64 { ".dword" } else { ".word" };
    for (at, targets) in &plan.tables {
        out += &format!("dlabel jtbl_{at:X}\n");
        targets.iter().for_each(|t| out += &format!("{width} .L{t:X}\n"));
    }
    Some(out)
}

/// The C string at `at` when it reads as text.
fn string(image: &Image, at: u64) -> Option<String> {
    let bytes: Vec<u8> = (at..at + 513).map_while(|a| image.read(a, 1).map(|b| b[0])).take_while(|&b| b != 0).collect();
    let text = (3..=512).contains(&bytes.len()) && bytes.iter().all(|b| matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r'));
    text.then(|| bytes.escape_ascii().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leaf_that_writes_no_argument_register_keeps_them() {
        // IP27's 0xc00000001fc04800: dsll32 t5,a0,0; ...; ld t6,40(v0); ...; jr ra; nop
        let mmr = [0x0004_683c, 0x2403_004b, 0x0003_1e7c, 0x01a3_1025, 0x10a0_0002, 0xdc4e_0028, 0x0043_1025, 0x03e0_0008, 0];
        assert!(keeps_arguments(&mmr));
        // IP35's 0xc00000001fc043f0, which its launch routines 0x1fc014cc and 0x1fc014d4 call: mult t6,a1; mflo t6
        let ip35 = [0x0004_687c, 0x2403_004b, 0x0003_1e7c, 0x01a3_1025, 0x2403_2000, 0x0043_1025, 0xdc4e_0028, 0x01c5_0018, 0x0000_7012, 0, 0xdc42_0008, 0x004e_102d, 0x03e0_0008, 0];
        assert!(keeps_arguments(&ip35));
        // daddiu a2,a2,1 writes one; so does mfc0 t0,Status; a jal may clobber any
        assert!(!keeps_arguments(&[0x64c6_0001, 0x03e0_0008, 0]));
        assert!(!keeps_arguments(&[0x4008_6000, 0x03e0_0008, 0]));
        assert!(!keeps_arguments(&[0x0c40_001b, 0, 0x03e0_0008, 0]));
        // one that leaves through jr t4 need not come back
        assert!(!keeps_arguments(&[0x0180_0008, 0]));
    }

    #[test]
    fn routines_with_left_and_right_pairs_are_listed_with_their_widths() {
        // ldl v0,0(a0); ldr v0,7(a0) | swr v0,3(a1) | swl v0,-4(a1); ld v0,0(a0); swr v0,-1(a1) | lwl v0,0(a0); lwr v1,3(a0)
        let words: [u32; 8] = [0x6882_0000, 0x6c82_0007, 0xb8a2_0003, 0xa8a2_fffc, 0xdc82_0000, 0xb8a2_ffff, 0x8882_0000, 0x9883_0003];
        let image = Image { spans: vec![(0x1000, words.iter().flat_map(|w| w.to_be_bytes()).collect())] };
        let rules = unaligned_rules(&image, &[(0x1000, 8), (0x1008, 4), (0x100c, 12), (0x1018, 8)]);
        assert_eq!(rules, "\n[unaligned]\n\"0x1000\" = [64]\n\"0x100c\" = [32]\n");
    }

    #[test]
    fn a_caller_reading_v1_after_a_call_means_a_pair() {
        // jal 0x1000; nop; move a0,v1; jal 0x2000; nop; li v1,1; move a0,v1
        let words: [u32; 7] = [0x0c00_0400, 0, 0x0060_2021, 0x0c00_0800, 0, 0x2403_0001, 0x0060_2021];
        let image = Image { spans: vec![(0, words.iter().flat_map(|w| w.to_be_bytes()).collect())] };
        assert_eq!(pair_results(&image, &[(0, 28)]), BTreeSet::from([0x1000]));
        // jal 0x1000; nop; bnez v0; sw v1,68(sp)
        let words: [u32; 4] = [0x0c00_0400, 0, 0x1440_0003, 0xafa3_0044];
        let image = Image { spans: vec![(0, words.iter().flat_map(|w| w.to_be_bytes()).collect())] };
        assert_eq!(pair_results(&image, &[(0, 16)]), BTreeSet::from([0x1000]));
    }

    #[test]
    fn a_callee_takes_on_the_registers_no_path_sets_before_the_call() {
        let needs = |_, target| if target == Some(0x2000) { 4 } else { 1 };
        // li a0,1; li a1,2; jal 0x2000; nop: a2 and a3 come from the routine's own caller
        assert_eq!(passed_on(&[0x2404_0001, 0x2405_0002, 0x0c00_0800, 0], 0x1000, needs, 8, |_| Vec::new()), 4);
        // beqz a0,+3; li a2,1 (delay slot); li a3,1; jal 0x2000; li a1,1: a path without a3 reaches the call
        assert_eq!(passed_on(&[0x1080_0002, 0x2406_0001, 0x2407_0001, 0x0c00_0800, 0x2405_0001], 0x1000, needs, 8, |_| Vec::new()), 4);
        // li a1..a3; j 0x2000 (a tail call); li a0,0: everything is set
        let set = [0x2405_0001, 0x2406_0001, 0x2407_0001, 0x0800_0800, 0x2404_0000];
        assert_eq!(passed_on(&set, 0x1000, needs, 8, |_| Vec::new()), 0);
        // jal 0x3000; nop; jal 0x2000; nop: registers after a call are its leftovers, not the caller's
        assert_eq!(passed_on(&[0x0c00_0c00, 0, 0x0c00_0800, 0], 0x1000, needs, 8, |_| Vec::new()), 1);
    }

    #[test]
    fn a_register_read_before_anything_sets_it_is_taken_too() {
        let needs = |_, _| 0;
        // addu v0,a0,a1; jr ra; nop
        assert_eq!(passed_on(&[0x0085_1021, 0x03e0_0008, 0], 0x1000, needs, 8, |_| Vec::new()), 2);
        // jr ra; move v0,a2: the delay slot reads it before the return
        assert_eq!(passed_on(&[0x03e0_0008, 0x00c0_1025], 0x1000, needs, 8, |_| Vec::new()), 3);
        // sd t0,0(sp): a store reads the register it stores
        assert_eq!(passed_on(&[0xffa8_0000, 0x03e0_0008, 0], 0x1000, needs, 8, |_| Vec::new()), 5);
        // jal 0x3000; nop; move v0,a3; jr ra; nop: after a call it is the callee's leftover
        assert_eq!(passed_on(&[0x0c00_0c00, 0, 0x00e0_1025, 0x03e0_0008, 0], 0x1000, needs, 8, |_| Vec::new()), 0);
        // li a1,1; move v0,a1: set first
        assert_eq!(passed_on(&[0x2405_0001, 0x00a0_1025, 0x03e0_0008, 0], 0x1000, needs, 8, |_| Vec::new()), 0);
    }

    #[test]
    fn a_switch_leaves_each_case_the_registers() {
        // sltiu at,a2,2; lui t1,0; daddiu t1,t1,0x2000; dsll t2,a2,3; daddu t1,t1,t2; ld t2,0(t1); jr t2; nop
        let words = [0x2cc1_0002, 0x3c09_0000, 0x6529_2000, 0x0006_50f8, 0x012a_482d, 0xdd2a_0000, 0x0140_0008, 0];
        let table: Vec<u8> = [0x3000u64, 0x3008].iter().flat_map(|e| e.to_be_bytes()).collect();
        let image = Image { spans: vec![(0x2000, table)] };
        assert_eq!(switch_targets(&words, 0x1000, 6, &image), [0x3000, 0x3008]);
        // a case outside the routine reads a3
        let needs = |_, target| if target == Some(0x3000) { 4 } else { 0 };
        assert_eq!(passed_on(&words, 0x1000, needs, 8, |i| switch_targets(&words, 0x1000, i, &image)), 4);
    }

    #[test]
    fn an_inline_register_writer_leaves_its_second_argument_in_place() {
        let code: [u32; 10] = [0x0004_10f8, 0x03e0_d825, 0x0411_0001, 0, 0x03e0_d025, 0x0360_f825,
            0x0342_d02d, 0x675a_0018, 0x0340_0008, 0];
        let table = (0..32u32).flat_map(|r| [0x03e0_0008, 0x44a5_0000 | r << 11]);
        let mut image = Image { spans: vec![(0x1028, table.flat_map(u32::to_be_bytes).collect())] };
        assert_eq!(register_dispatch(&code, 0x1000, &image), Some((0x1020, 0x1028, 2)));
        assert_eq!(switch_targets(&code, 0x1000, 8, &image).len(), 32);
        image.spans[0].1[15] ^= 1;
        assert!(register_dispatch(&code, 0x1000, &image).is_none());
    }

    #[test]
    fn an_unaligned_load_pair_sets_its_register_without_reading_it() {
        // ldl t0,32(a0); ldr t0,39(a0); jr ra; nop
        assert_eq!(passed_on(&[0x6888_0020, 0x6c88_0027, 0x03e0_0008, 0], 0x1000, |_, _| 0, 8, |_| Vec::new()), 1);
    }

    #[test]
    fn a_branch_out_of_the_routine_leaves_its_target_the_registers() {
        // b 0xf84; lw t1,136(a0): a shared tail at 0xf84 takes seven, and this entry sets the sixth
        let needs = |_, target| if target == Some(0xf84) { 7 } else { 0 };
        assert_eq!(passed_on(&[0x1000_ffe0, 0x8c89_0088], 0x1000, needs, 8, |_| Vec::new()), 7);
    }

    #[test]
    fn a_result_still_there_at_the_return_is_returned() {
        let calls = |words: &[u32]| {
            let image = Image { spans: vec![(0, words.iter().flat_map(|w| w.to_be_bytes()).collect())] };
            returned_calls(&image, &[(0, 4 * words.len() as u64)])
        };
        // jal 0x1000; li v0,1; lw ra,20(sp); jr ra; addiu sp,sp,24
        assert_eq!(calls(&[0x0c00_0400, 0x2402_0001, 0x8fbf_0014, 0x03e0_0008, 0x27bd_0018]), BTreeSet::from([(0, 0x1000)]));
        // li v0,1 in the slot of the return
        assert_eq!(calls(&[0x0c00_0400, 0, 0x03e0_0008, 0x2402_0001]), BTreeSet::new());
        // jal; nop; beqzl a0,+2; li v0,1; jr ra; nop: only the path that is not taken keeps it
        assert_eq!(calls(&[0x0c00_0400, 0, 0x5080_0001, 0x2402_0001, 0x03e0_0008, 0]), BTreeSet::from([(0, 0x1000)]));
        // a second call replaces it
        assert_eq!(calls(&[0x0c00_0400, 0, 0x0c00_0800, 0, 0x03e0_0008, 0]), BTreeSet::from([(0, 0x2000)]));
    }

    fn asm(at: u64, words: &[(u32, &str, &str)], data: &[(u64, &[u8])], n64: bool, gp: Option<u64>) -> String {
        let mut spans = vec![(at, words.iter().flat_map(|w| w.0.to_be_bytes()).collect())];
        spans.extend(data.iter().map(|(a, b)| (*a, b.to_vec())));
        let listing = words.iter().enumerate().map(|(i, w)| (at + 4 * i as u64, (w.1.to_owned(), w.2.to_owned()))).collect();
        let entries = BTreeMap::from([(at, "f".to_owned()), (0x2000, "g".to_owned())]);
        let context = Context { image: &Image { spans }, listing: &listing, entries: &entries, gp, n64 };
        routine(&context, at, if words.len() > 4 { words.len() as u64 * 4 - 12 } else { words.len() as u64 * 4 }).unwrap()
    }

    #[test]
    fn registers_labels_and_calls_are_written_as_m2c_reads_them() {
        let text = asm(0x1000, &[(0x10800002, "beqz", "a0,0x100c"), (0x0c000800, "jal", "0x2000"), (0x8fa20004, "lw", "v0,4(sp)"), (0x03e00008, "jr", "ra")], &[], false, None);
        for line in ["glabel f", "beqz $a0, .L100C", "jal g", "lw $v0, 4($sp)", ".L100C:", "jr $ra", "endlabel f"] {
            assert!(text.lines().any(|l| l.trim() == line), "{line} not in\n{text}");
        }
    }

    #[test]
    fn coprocessor_registers_are_not_general_ones() {
        let text = asm(0x1000, &[(0x40086000, "mfc0", "t0,$12")], &[], false, None);
        assert!(text.contains("mfc0 $t0, 12\n"), "{text}");
    }

    #[test]
    fn a_tail_outside_the_routine_comes_with_it() {
        // Four words of routine; three more that it branches into.
        let words = [(0x10000003, "b", "0x1010"), (0, "nop", ""), (0, "nop", ""), (0, "nop", ""), (0x03e00008, "jr", "ra"), (0x24020001, "li", "v0,1"), (0, "nop", "")];
        let text = asm(0x1000, &words, &[], false, None);
        assert!(text.contains(".L1010:") && text.contains("li $v0, 1"), "{text}");
    }

    #[test]
    fn o32_addresses_of_strings_and_jump_tables_are_symbols() {
        let words = [(0x3c020000, "lui", "v0,0x0"), (0x8c423000, "lw", "v0,12288(v0)"), (0x00400008, "jr", "v0"), (0x3c040000, "lui", "a0,0x0"), (0x24844000, "addiu", "a0,a0,16384")];
        let table: Vec<u8> = [0x1000u32, 0x1008].iter().flat_map(|w| w.to_be_bytes()).collect();
        let text = asm(0x1000, &words[..3], &[(0x3000, &table)], false, None);
        for line in ["lui $v0, %hi(jtbl_3000)", "lw $v0, %lo(jtbl_3000)($v0)", "dlabel jtbl_3000", ".word .L1008"] {
            assert!(text.lines().any(|l| l.trim() == line), "{line} not in\n{text}");
        }
        let text = asm(0x1000, &words[3..], &[(0x4000, b"hello\0")], false, None);
        assert!(text.contains("addiu $a0, $a0, %lo(D_4000)") && text.contains(".asciz \"hello\""), "{text}");
    }

    #[test]
    fn n64_global_pointer_slots_become_symbols() {
        let words = [(0xdf848000, "ld", "a0,-32768(gp)"), (0x64840002, "daddiu", "a0,a0,2"), (0xdf998008, "ld", "t9,-32760(gp)"), (0x0320f809, "jalr", "t9")];
        let slots: Vec<u8> = [0x4000u64, 0x2000].iter().flat_map(|w| w.to_be_bytes()).collect();
        let data: [(u64, &[u8]); 3] = [(0x8000, &slots), (0x4000, b"xxhello\0"), (0x2000, &[0; 4])];
        let text = asm(0x1000, &words, &data, true, Some(0x10000));
        for line in ["ld $a0, %got(D_4002)($gp)", "nop", "ld $t9, %got(g)($gp)", "jalr $t9", "dlabel D_4002"] {
            assert!(text.lines().any(|l| l.trim() == line), "{line} not in\n{text}");
        }
    }

    #[test]
    fn gp_is_the_constant_built_in_it() {
        let words = [0x3c1c1fc0u32, 0x279c7ff0]; // lui gp,0x1fc0; addiu gp,gp,0x7ff0
        let image = Image { spans: vec![(0x1fc00000, words.iter().flat_map(|w| w.to_be_bytes()).collect())] };
        assert_eq!(find_gp(&image), Some(0x1fc07ff0));
    }

    #[test]
    fn listing_lines_are_read_from_objdump() {
        let listing = parse_listing("    bfc00000:\t10000011 \tb\t0xbfc00048\n    bfc00004:\t00000000 \tnop\n");
        assert_eq!(listing[&0xbfc00000], ("b".to_owned(), "0xbfc00048".to_owned()));
        assert_eq!(listing[&0xbfc00004].0, "nop");
    }

    #[test]
    fn a_jump_to_the_uncached_alias_of_the_next_instruction_falls_through() {
        // IP27: build 0xc00000001fc05818, or in 0xa0000000, jr there
        let words: [u32; 11] = [0x3c0d_c000, 0x65ad_0000, 0x000d_6c38, 0x65ad_1fc0, 0x000d_6c38, 0x65ad_5818, 0x3c01_a000, 0x01a1_6825, 0x01a0_0008, 0, 0x2401_8000];
        let mut code: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        assert_eq!(fall_through_alias_jumps(&mut code, 0xc000_0000_1fc0_57f0), [0xc000_0000_1fc0_5810]);
        assert_eq!(&code[32..36], [0; 4]);
        // O2 saves registers between building the address and jumping
        let words: [u32; 7] = [0x3c08_8100, 0x2508_5a6c, 0x3c09_a000, 0x0109_4025, 0xffaa_0070, 0x0100_0008, 0xffac_0060];
        let mut code: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        assert!(fall_through_alias_jumps(&mut code, 0x8100_5a50 - 4).is_empty());
        assert_eq!(fall_through_alias_jumps(&mut code, 0x8100_5a50), [0x8100_5a64]);
        // the same jump from anywhere else goes somewhere, and stays
        let mut code: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        assert!(fall_through_alias_jumps(&mut code, 0xc000_0000_1fc0_6000).is_empty());
    }

    #[test]
    fn addresses_are_built_from_an_upper_half_or_loaded_from_a_slot() {
        let image = Image { spans: vec![(0x8104_0000, vec![0; 0x8000]), (0x9000, vec![0, 0, 0, 0, 0x81, 0x04, 0, 0x10])] };
        // lui v1; addiu v1,v1,0x365c | lui at; addu at,at,t6; lbu t9,0x10(at) | lui a0; addiu a0 (outside the image)
        let code = [0x3c03_8104, 0x2463_365c, 0x3c01_8104, 0x002e_0821, 0x9039_0010, 0x3c04_8200, 0x2484_0000];
        assert_eq!(built_addresses(&image, &code, None), BTreeSet::from([0x8104_0000, 0x8104_0010, 0x8104_365c]));
        // lui a3; addiu a3,a3,8; addiu a3,a3,0x20, the second on another path
        let code = [0x3c07_8104, 0x24e7_0008, 0x24e7_0020];
        assert!(built_addresses(&image, &code, None).is_superset(&BTreeSet::from([0x8104_0008, 0x8104_0020])));
        // nop; lui t1,0; lui t2; li t3,0x18a0; daddu t2,t2,t3; dsll32 t1,t1,0; dadd t1,t1,t2; daddu t3,t1,a0; li t4,0x780; daddu t3,t3,t4
        let code = [0, 0x3c09_0000, 0x3c0a_8104, 0x240b_18a0, 0x014b_502d, 0x0009_483c, 0x012a_482c, 0x0124_582d, 0x240c_0780, 0x016c_582d];
        assert!(built_addresses(&image, &code, None).contains(&0x8104_2020));
        // ld a0,-0x7000(gp)
        assert_eq!(built_addresses(&image, &[0xdf84_9000], Some(0x10000)), BTreeSet::from([0x9000, 0x8104_0010]));
    }

    #[test]
    fn an_indirect_call_is_given_the_argument_registers_set_for_it() {
        // O2 Ph_CheckCondition from 0x8101b714: jal, sets a1, then two jalr through driver tables
        let words: [u32; 20] = [
            0x0c40_9618, 0x2624_003f, 0x304300ff, 0xa202001b, 0x26240038, 0x0c409618, 0xa3a30025, 0x93a30025, 0x24010002, 0x304500ff,
            0x8e040004, 0x8d99_00dc, 0x0320_f809, 0x0000_0000, 0x8e040004, 0xa3a50026, 0x8db9_00d8, 0x0320_f809, 0x0000_0000, 0x93a5_0026,
        ];
        assert_eq!(call_registers(&words, 0x8101_b714, 2, 4, |_| false, |_| Vec::new()), [(0x8101_b744, 2), (0x8101_b758, 1)]);
        // a call on the other side of a branch takes nothing from this one: li a1; bne a0,zero; jalr; jr ra; jalr
        let branched = [0x2405_0005, 0x1480_0005, 0, 0x0320_f809, 0, 0x03e0_0008, 0, 0, 0x0320_f809, 0];
        assert_eq!(call_registers(&branched, 0, 0, 4, |_| false, |_| Vec::new()), [(12, 2), (32, 2)]);
        // untouched incoming arguments are passed on before the first call
        assert_eq!(call_registers(&[0x0320_f809, 0], 0, 3, 4, |_| false, |_| Vec::new()), [(0, 3)]);
        // the argument in a call's delay slot is for that call only: jalr; move a3,s3; jalr
        assert_eq!(call_registers(&[0x0320_f809, 0x0260_3825, 0x0320_f809, 0], 0, 0, 4, |_| false, |_| Vec::new()), [(0, 4), (8, 0)]);
    }

    #[test]
    fn a_switch_case_keeps_the_arguments_set_before_the_switch() {
        // li a1,5; sltiu at,a2,2; beqz at,+9; sll t6,a2,2; lui at,0x8100; addu at,at,t6; lw t6,0x100(at); jr t6; nop;
        // case: jalr t9; nop; jr ra; jr ra; nop
        let at = 0x8100_0000;
        let code = [0x2405_0005, 0x2cc1_0002, 0x1020_0009, 0x0006_7080, 0x3c01_8100, 0x002e_0821, 0x8c2e_0100, 0x01c0_0008, 0, 0x0320_f809, 0, 0x03e0_0008, 0x03e0_0008, 0];
        let table = [0x8100_0024u32, 0x8100_0024].iter().flat_map(|w| w.to_be_bytes()).collect();
        let image = Image { spans: vec![(at + 0x100, table)] };
        assert_eq!(call_registers(&code, at, 0, 4, |_| false, |i| switch_targets(&code, at, i, &image)), [(at + 36, 2)]);
    }

}
