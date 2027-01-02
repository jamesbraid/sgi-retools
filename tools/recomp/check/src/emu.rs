//! Runs one routine in Unicorn and records what it did that a caller or a device could see.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::rc::Rc;

use anyhow::{Result, anyhow};
use unicorn_engine::{Arch, HookType, Mips64CpuModel, Mode, Prot, RegisterMIPS as R, TlbEntry, TlbType, Unicorn};

const PAGE: u64 = 0x1000;
/// Where a routine returns to.
pub const STOP: u32 = 0x8060_0000;
pub const STACK_TOP: u32 = 0x8070_0000;
const STACK: Range<u64> = 0x006f_0000..0x0071_0000;
pub const INSTRUCTIONS: u64 = 20_000;
/// For a run that has shown nothing to compare by then: a loop over memory of up to 65,535 rounds, say.
pub const QUIET_INSTRUCTIONS: u64 = 20 * INSTRUCTIONS;
/// A rewrite is built without the FPU, and each float operation is then a long routine.
pub const REWRITE_INSTRUCTIONS: u64 = 50 * INSTRUCTIONS;
/// The longest loop, in instructions, recognised as going round for ever.
const SPIN: u64 = 1_000;
/// Physical addresses from here up are the O2's devices; hooks do not see which segment an access used.
const DEVICES: u64 = 0x1000_0000;
/// Marks a physical address as an Origin's uncached I/O or HSPEC space, which its attribute bits say.
const ORIGIN_DEVICE: u64 = 1 << 44;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Abi {
    O32,
    N64,
}

/// How a routine takes and returns values, as the bits each one holds; on o32 `u64::MAX` takes two slots.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Signature {
    pub params: Vec<u64>,
    /// 0 for no result.
    pub result: u64,
    /// Whether the result is a pointer.
    pub pointer: bool,
    pub signed_result: bool,
}

impl Signature {
    pub fn synthetic_return(&self, abi: Abi, value: u32) -> u64 {
        match (abi, self.result, self.signed_result) {
            (Abi::N64, 0xff, true) => value as i8 as i64 as u64,
            (Abi::N64, 0xffff, true) => value as i16 as i64 as u64,
            (Abi::N64, 0xff | 0xffff, false) => u64::from(value) & self.result,
            _ => extend(value),
        }
    }
}

pub struct Side<'a> {
    pub abi: Abi,
    /// Bytes to load, by virtual address.
    pub segments: &'a [(u64, Vec<u8>)],
    pub entry: u64,
    /// Addresses that belong to the routine; reaching any other is a call.
    pub body: Range<u64>,
    /// Code that routines jump into, which runs as part of each.
    pub tails: &'a [Range<u64>],
    pub callees: &'a HashMap<u64, String>,
    pub signatures: &'a HashMap<String, Signature>,
    pub cpu: Mips64CpuModel,
    /// Some runs the side little-endian: the segments from this index on are its own, the earlier ones are
    /// big-endian and each load gets the value the original would at that address and width.
    pub little: Option<usize>,
    /// Instructions a run may take.
    pub instructions: u64,
    /// The image's $gp, which its code loads addresses through; 0 where it sets none.
    pub gp: u64,
    /// Whether moves to and from FP registers are compared, as `keeps_data_in_fp` of the original says.
    pub fp_moves: bool,
    /// The original's indirect call sites and how many argument registers each sets. None for a rewrite, which
    /// records them all.
    pub indirect: Option<&'a HashMap<u64, u32>>,
    /// Where the image's strlen is, which may be too unsure a name for `callees`.
    pub strlen: &'a [u64],
    /// Physical addresses of callees that leave the argument registers as they found them.
    pub keeping: &'a [u64],
}

/// Whether a routine moves raw values through FP registers and does no floating point. In one that does, the
/// compiler's choice of registers is free and the moves cannot be compared.
pub fn keeps_data_in_fp(body: &[u32]) -> bool {
    let moves = |w: &u32| w >> 26 == 17 && matches!(w >> 21 & 31, 0..=2 | 4..=6);
    let float = |w: &u32| (w >> 26 == 17 && w >> 21 & 31 >= 8) || matches!(w >> 26, 49 | 53 | 57 | 61);
    body.iter().any(moves) && !body.iter().any(float)
}

/// Whether a routine is a leaf that returns through `ra` writing none of a0-a3 and t0-t3, which hand-written callers
/// rely on across the call. The pipeline's `asm::keeps_arguments` gives the translator the same rule.
pub fn keeps_arguments(code: &[u32]) -> bool {
    // jal, j, jalr, bltzal and its kin, or a jr through anything but ra
    let leaves = |w: u32| matches!(w >> 26, 2 | 3) || (w >> 26 == 0 && (w & 63 == 9 || w & 63 == 8 && w >> 21 & 31 != 31)) || (w >> 26 == 1 && w >> 16 & 31 >= 16);
    let written = |w: u32| match w >> 26 {
        0 if !matches!(w & 63, 8 | 12 | 13 | 15 | 17 | 19 | 24..=31) => Some(w >> 11 & 31),
        8..=15 | 24..=27 | 32..=39 | 55 => Some(w >> 16 & 31),
        // mfc0, cfc1 and their kin, and ll, lld, sc and scd
        16 | 17 if w >> 21 & 31 <= 2 => Some(w >> 16 & 31),
        48 | 52 | 56 | 60 => Some(w >> 16 & 31),
        _ => None,
    };
    code.contains(&0x03e0_0008) && !code.iter().any(|&w| leaves(w) || written(w).is_some_and(|r| (4..=11).contains(&r)))
}

#[derive(Clone)]
pub struct Case {
    /// Argument slots: the argument registers, then the stack.
    pub args: Vec<u64>,
    /// Picks the contents of untouched memory and what callees return.
    pub seed: u64,
    /// Makes most words the routine finds pointers into RAM.
    pub pointers: bool,
    pub recorded: Option<Recorded>,
}

/// One input the recorder saw a routine take, after `calls` of its callees had returned.
#[derive(Clone, serde::Deserialize)]
pub struct Read {
    pub calls: usize,
    pub address: u64,
    pub size: u8,
    pub value: u64,
}

#[derive(Clone, serde::Deserialize)]
pub struct StackWrite {
    pub calls: usize,
    pub argument: usize,
    pub offset: u64,
    pub size: u8,
    pub value: u64,
}

/// A real call, as sgi-record writes it.
#[derive(Clone, serde::Deserialize)]
pub struct Recorded {
    pub routine: u64,
    pub args: Vec<u64>,
    pub sp: u64,
    /// Older recordings did not distinguish a return from an unfinished capture.
    #[serde(default)]
    pub returned: Option<bool>,
    pub reads: Vec<Read>,
    #[serde(default)]
    pub stack_writes: Vec<StackWrite>,
    pub returns: Vec<(u64, u64)>,
}

impl Recorded {
    /// A 32-bit recording holds the low halves of registers whose upper halves copy bit 31.
    pub fn extended(mut self, abi: Abi) -> Recorded {
        if abi == Abi::O32 {
            let wide = |v: &mut u64| *v = extend(*v as u32);
            wide(&mut self.routine);
            wide(&mut self.sp);
            self.args.iter_mut().for_each(wide);
            self.reads.iter_mut().for_each(|r| wide(&mut r.address));
            self.returns.iter_mut().for_each(|(v0, v1)| {
                wide(v0);
                wide(v1);
            });
        }
        self
    }

    /// Has callees write a spilled argument through the pointer that the original handed them. The recording knows
    /// only the slot's address, and a rewrite keeps its copy elsewhere.
    pub fn write_spilled(&mut self, original: &Trace) {
        for read in &self.reads {
            let above = read.address.wrapping_sub(self.sp);
            let handed = original.spilled.iter().rfind(|(calls, _, slot)| *calls <= read.calls && (*slot..slot + 4).contains(&above));
            if let Some(&(calls, argument, slot)) = handed {
                self.stack_writes.push(StackWrite { calls, argument, offset: above - slot, size: read.size, value: read.value });
            }
        }
    }
}

/// Whether an access to this physical address is one of a device's registers.
fn is_device(abi: Abi, phys: u64, loaded: &[Range<u64>]) -> bool {
    match abi {
        Abi::O32 => phys >= DEVICES && !loaded.iter().any(|r| r.contains(&phys)),
        Abi::N64 => phys & ORIGIN_DEVICE != 0,
    }
}

#[derive(Debug, PartialEq, Clone)]
pub enum Value {
    Word(u64),
    /// A pointer into the caller's frame, which differs between compilers.
    Stack,
    /// A pointer to a string in the loaded bytes.
    Text(Vec<u8>),
    /// An argument register the original left as the last call clobbered it.
    Unset,
}

#[derive(Debug, PartialEq)]
pub enum End {
    Returned(u64, u64),
    Limit,
    Fault(String),
    /// A loop over the frame ran off its top into the caller's, whose layout a rewrite need not share.
    Overran,
}

#[derive(Debug, PartialEq)]
pub struct Access {
    pub write: bool,
    pub address: u64,
    pub size: usize,
    pub value: u64,
}

#[derive(Debug)]
pub struct Trace {
    pub end: End,
    pub calls: Vec<(String, Vec<Value>)>,
    /// The run got back to an instruction with nothing changed, so it goes round for ever.
    pub stuck: bool,
    /// Pointers to o32's home slots handed to callees: the call, the argument register and the slot's offset.
    pub spilled: Vec<(usize, usize, u64)>,
    /// Device accesses, in order.
    pub device: Vec<Access>,
    /// Address and size of each RAM load through o32's uncached segment.
    pub uncached: BTreeSet<(u64, usize)>,
    /// The routine came back with v0 as it found it, so it returns nothing a caller can use.
    pub no_result: bool,
    /// Coprocessor writes, TLB and cache operations in order: the instruction without its GPR, and its operand.
    pub privileged: Vec<(u32, u64)>,
    /// Returned or stored words that point at text in the loaded bytes.
    pub texts: HashMap<u64, Vec<u8>>,
    /// Bytes left written in memory outside the stack.
    pub ram: BTreeMap<u64, u8>,
    /// What each of them held before the first store, where that is known.
    pub before: BTreeMap<u64, u8>,
    /// The stack pointer at each return or tail jump that left it away from where the caller put it.
    pub stack: Vec<u64>,
}

/// splitmix64: the same inputs give the same bytes on both sides.
pub fn mix(seed: u64, value: u64) -> u64 {
    let mut z = seed.wrapping_add(value.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Where an address is in Unicorn's memory. Cached and uncached views of the same RAM share it.
pub fn physical(address: u64) -> u64 {
    match address >> 62 {
        // already physical, which is what the hooks pass back
        0 => return address,
        0b10 => {}
        _ => return address & 0x1fff_ffff,
    }
    let (attribute, space, offset) = (address >> 59 & 7, address >> 57 & 3, address & 0xff_ffff_ffff);
    if attribute == 2 && space != 3 { ORIGIN_DEVICE | space << 40 | offset } else { offset }
}

/// A word in a side's byte order.
fn order(little: bool, bytes: [u8; 4]) -> u32 {
    if little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) }
}

fn extend(address: u32) -> u64 {
    address as i32 as i64 as u64
}

/// The value the image builds in $gp most often, from `lui gp` and the shifts and adds that finish it.
/// The pipeline's second look reads the image the same way.
pub fn global_pointer(segments: &[(u64, Vec<u8>)]) -> u64 {
    let mut seen: BTreeMap<u64, u32> = BTreeMap::new();
    for (_, bytes) in segments {
        let words: Vec<u32> = bytes.chunks_exact(4).map(|w| u32::from_be_bytes(w.try_into().unwrap())).collect();
        for (i, &w) in words.iter().enumerate().filter(|(_, w)| *w >> 16 == 0x3c1c) {
            let signed = |w: u32| i64::from(w as u16 as i16);
            let mut value = (signed(w) << 16) as u64;
            let mut used = 0;
            for &n in &words[i + 1..] {
                let shift = (n >> 6) & 31;
                value = match n {
                    _ if n >> 16 == 0x279c || n >> 16 == 0x679c => value.wrapping_add_signed(signed(n)),
                    _ if n >> 16 == 0x379c => value | u64::from(n & 0xffff),
                    _ if n & 0xffff_f83f == 0x001c_e038 => value << shift,
                    _ if n & 0xffff_f83f == 0x001c_e03c => value << (shift + 32),
                    _ => break,
                };
                used += 1;
            }
            if used > 0 {
                *seen.entry(value).or_default() += 1;
            }
        }
    }
    seen.into_iter().max_by_key(|s| s.1).map_or(0, |s| s.0)
}

/// A value a register or memory word may plausibly hold: a flag, a small number, a pointer or noise.
pub fn plausible(r: u64) -> u32 {
    match r % 6 {
        0 => 0,
        1 => 1,
        2 => u32::MAX,
        3 => (r >> 8) as u32 & 0xff,
        4 => 0x8020_0000 | (r >> 8) as u32 & 0xfff8,
        _ => (r >> 32) as u32,
    }
}

/// `plausible`, or mostly a pointer for a routine that faults on what it finds otherwise.
fn found(pointers: bool, r: u64) -> u32 {
    match pointers && r & 7 != 0 {
        true => 0x8020_0000 | (r >> 8) as u32 & 0xfff8,
        false => plausible(if pointers { r >> 3 } else { r }),
    }
}

/// What a callee that returns a pointer returns: RAM or null. Half are null once many calls have been made, so that
/// a walk of a made-up tree ends. A routine that then always faults may need them, and is tried again with few.
fn found_pointer(pointers: bool, calls: usize, r: u64) -> u32 {
    let nulls = if pointers { 1 } else if calls > 6 { 8 } else { 4 };
    if r % 16 < nulls { 0 } else { 0x8020_0000 | (r >> 8) as u32 & 0xfff8 }
}

struct State {
    trace: Trace,
    pages: Vec<u64>,
    reads: u64,
    steps: u64,
    seed: u64,
    pointers: bool,
    /// Physical ranges holding the image, which the boot ROM serves from among the devices.
    loaded: Vec<Range<u64>>,
    /// Callees made to return at once.
    stubs: HashSet<u64>,
    /// What the stubs last wrote to each of `CLOBBERED`, which stays junk while no one writes the register.
    left: [Option<u64>; 14],
    /// The stub whose delay slot comes next.
    returning: Option<u64>,
    /// What a recorded call found in device registers, by physical address.
    devices: HashMap<u64, VecDeque<u64>>,
    little: bool,
    /// Bytes of a little-endian side that are already in its order.
    native: HashSet<u64>,
    /// The uncached load the current instruction makes, if it runs: a branch-likely can skip it.
    uncached: Option<(u64, usize)>,
    /// Where a run near its limit was and what its registers held, if it has stored nothing since.
    spin: Option<(u64, [u64; 32])>,
    /// The instruction, stack pointer and address of the load or store about to run, unless it names a fixed slot.
    moving: Option<(u64, u64, u64)>,
    /// The last stack address each of those used.
    walks: HashMap<(u64, u64), u64>,
    overran: bool,
}

fn map(uc: &mut Unicorn<()>, state: &mut State, address: u64) -> bool {
    let page = physical(address) & !(PAGE - 1);
    if state.pages.contains(&page) {
        return true;
    }
    if uc.mem_map(page, PAGE, Prot::ALL).is_err() {
        return false;
    }
    // what a frame held before is unspecified, and Rust starts its locals at zero
    let bytes: Vec<u8> = (0..PAGE / 4)
        .flat_map(|i| if STACK.contains(&page) { 0 } else { found(state.pointers, mix(state.seed, page + i * 4)) }.to_be_bytes())
        .collect();
    state.pages.push(page);
    uc.mem_write(page, &bytes).is_ok()
}

/// Puts in memory what the recorded call found there once `calls` callees had returned.
fn replay(uc: &mut Unicorn<()>, state: &mut State, abi: Abi, recorded: &Recorded, calls: usize) {
    let mut set = HashSet::new();
    // the caller's stack arguments are there on entry, however late the original loads them
    let incoming = if abi == Abi::O32 { 16..0x100 } else { 0..0x100 };
    let early = recorded.reads.iter().filter(|r| calls == 0 && r.calls > 0 && incoming.contains(&r.address.wrapping_sub(recorded.sp)));
    // arguments on the stack move with it, but a pointer into the caller's frame still holds the recorded address
    let places = |r: &Read| {
        let above = r.address.wrapping_sub(recorded.sp);
        std::iter::once(r.address).chain((above < 0x100).then(|| extend(STACK_TOP + above as u32)))
    };
    for (read, address) in recorded.reads.iter().filter(|r| r.calls == calls).chain(early).flat_map(|r| places(r).map(move |at| (r, at))) {
        let phys = physical(address);
        if is_device(abi, phys, &state.loaded) {
            continue;
        }
        let size = usize::from(read.size);
        let mut bytes = read.value.to_be_bytes()[8 - size..].to_vec();
        if state.little {
            bytes.reverse();
            state.native.extend(phys..phys + size as u64);
        }
        for (i, byte) in bytes.iter().enumerate() {
            // the first read of a byte is the one that was there to be found
            if set.insert(phys + i as u64) && map(uc, state, address + i as u64) {
                let _ = uc.mem_write(phys + i as u64, &[*byte]);
            }
        }
    }
}

fn replay_stack_writes(uc: &mut Unicorn<()>, state: &mut State, abi: Abi, recorded: &Recorded, calls: usize) {
    let registers = if abi == Abi::O32 { 4 } else { 8 };
    for write in recorded.stack_writes.iter().filter(|w| w.calls == calls && (1..=8).contains(&w.size)) {
        let Some(&register) = ARGS[..registers].get(write.argument) else { continue };
        let base = uc.reg_read(register).unwrap_or(0);
        let base = if abi == Abi::O32 { extend(base as u32) } else { base };
        let address = base.wrapping_add(write.offset);
        let last = address.wrapping_add(u64::from(write.size) - 1);
        if ![base, address, last].into_iter().all(|a| STACK.contains(&physical(a))) {
            continue;
        }
        if !map(uc, state, address) || !map(uc, state, last) {
            continue;
        }
        let mut data = write.value.to_be_bytes();
        let bytes = &mut data[8 - usize::from(write.size)..];
        if state.little {
            bytes.reverse();
            state.native.extend(physical(address)..=physical(last));
        }
        let _ = uc.mem_write(physical(address), bytes);
    }
}

fn read_bytes(uc: &mut Unicorn<()>, state: &mut State, address: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    for (i, byte) in out.iter_mut().enumerate() {
        let a = address.wrapping_add(i as u64);
        if map(uc, state, a) {
            let _ = uc.mem_read(physical(a), std::slice::from_mut(byte));
        }
    }
    out
}

fn value(uc: &mut Unicorn<()>, loaded: &[Range<u64>], word: u64) -> Value {
    let phys = physical(if word <= u64::from(u32::MAX) { extend(word as u32) } else { word });
    // a kernel pointer: o32's KSEG0 and KSEG1 as 32 bits, or any 64-bit kernel segment
    let kernel = (0x8000_0000..0xc000_0000).contains(&word) || word >= 0x8000_0000_0000_0000;
    if kernel && STACK.contains(&phys) {
        return Value::Stack;
    }
    if kernel && loaded.iter().any(|r| r.contains(&phys)) {
        let mut text = Vec::new();
        let mut byte = [0];
        while text.len() < 256 && uc.mem_read(phys + text.len() as u64, &mut byte).is_ok() {
            match byte[0] {
                0 => return Value::Text(text),
                // menus colour their text with control codes
                1..0x7f => text.push(byte[0]),
                _ => break,
            }
        }
    }
    Value::Word(word)
}

/// A relinked rewrite names a routine, whichever segment the original reaches it through.
fn linked(abi: Abi, callees: &HashMap<u64, String>, word: u64) -> u64 {
    let cached = abi == Abi::O32 && (0x8000_0000..0xa000_0000).contains(&word);
    if cached && callees.contains_key(&extend(word as u32 | 0x2000_0000)) { word | 0x2000_0000 } else { word }
}

/// o32 passes four in registers, n64 eight.
const ARGS: [R; 8] = [R::A0, R::A1, R::A2, R::A3, R::T0, R::T1, R::T2, R::T3];
const CLOBBERED: [R; 14] = [R::AT, R::V0, R::V1, R::A0, R::A1, R::A2, R::A3, R::T0, R::T1, R::T2, R::T3, R::T4, R::T8, R::T9];
/// What a callee that `keeps_arguments` leaves alone.
const KEPT: [R; 8] = [R::A0, R::A1, R::A2, R::A3, R::T0, R::T1, R::T2, R::T3];

/// o32: four registers, then the stack from sp+16, a 64-bit value on an even pair. n64: eight, then sp+0.
fn arguments(uc: &mut Unicorn<()>, state: &mut State, loaded: &[Range<u64>], abi: Abi, sig: &Signature) -> Vec<Value> {
    let mut slot = 0usize;
    let mut out = Vec::new();
    let word = |slot: usize, uc: &mut Unicorn<()>, state: &mut State| {
        let sp = uc.reg_read(R::SP).unwrap_or(0);
        match abi {
            Abi::O32 if slot < 4 => uc.reg_read(ARGS[slot]).unwrap_or(0) & 0xffff_ffff,
            Abi::N64 if slot < 8 => uc.reg_read(ARGS[slot]).unwrap_or(0),
            Abi::O32 => order(state.little, read_bytes(uc, state, sp + 4 * slot as u64, 4).try_into().unwrap()).into(),
            Abi::N64 => {
                let bytes = read_bytes(uc, state, sp + 8 * (slot - 8) as u64, 8).try_into().unwrap();
                if state.little { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) }
            }
        }
    };
    for &mask in &sig.params {
        let width = if abi == Abi::O32 && mask == u64::MAX { 2 } else { 1 };
        if width == 2 {
            slot += slot % 2;
            let (first, second) = (word(slot, uc, state), word(slot + 1, uc, state));
            let (high, low) = if state.little { (second, first) } else { (first, second) };
            out.push(Value::Word(high << 32 | low));
        } else {
            let w = word(slot, uc, state) & mask;
            out.push(value(uc, loaded, w));
        }
        slot += width;
    }
    out
}

/// The same call as a little-endian o32 routine receives it: the halves of each 64-bit argument change places.
pub fn swap_doublewords(case: &Case, sig: &Signature) -> Case {
    let mut case = case.clone();
    let mut slot = 0;
    for &mask in &sig.params {
        if mask == u64::MAX {
            slot += slot % 2;
            if slot + 1 < case.args.len() {
                case.args.swap(slot, slot + 1);
            }
            slot += 1;
        }
        slot += 1;
    }
    case
}

/// General registers by number.
const GPR: [R; 32] = [
    R::ZERO, R::AT, R::V0, R::V1, R::A0, R::A1, R::A2, R::A3, R::T0, R::T1, R::T2, R::T3, R::T4, R::T5, R::T6, R::T7,
    R::S0, R::S1, R::S2, R::S3, R::S4, R::S5, R::S6, R::S7, R::T8, R::T9, R::K0, R::K1, R::GP, R::SP, R::FP, R::RA,
];

/// A routine also runs through the other views of its own bytes, such as the uncached one.
fn within(bodies: &[Range<u64>], address: u64) -> bool {
    bodies.iter().any(|b| b.contains(&address) || (physical(b.start)..physical(b.start) + (b.end - b.start)).contains(&physical(address)))
}

/// Gets memory ready for a jump before it runs: Unicorn runs it again if memory is mapped under it, and
/// loses the delay slot if a hook moves PC. So a target outside the routine is made to return by itself.
fn prepare_jump(uc: &mut Unicorn<()>, state: &mut State, body: &[Range<u64>], pc: u64) {
    let little = state.little;
    let word = |uc: &Unicorn<()>, at: u64| {
        let mut bytes = [0; 4];
        uc.mem_read(physical(at), &mut bytes).ok().map(|()| order(little, bytes))
    };
    let Some(jump) = word(uc, pc) else { return };
    let op = jump >> 26;
    let register = |uc: &mut Unicorn<()>, n: u32| uc.reg_read(GPR[(n & 31) as usize]).unwrap_or(0);
    let relative = (pc + 4).wrapping_add((jump as i16 as u64) << 2);
    let target = match op {
        2 | 3 => (pc + 4) & !0x0fff_ffff | u64::from(jump & 0x03ff_ffff) << 2,
        0 if matches!(jump & 63, 8 | 9) => register(uc, jump >> 21),
        1 | 4..=7 | 20..=23 => relative,
        17 if jump >> 21 & 31 == 8 => relative,
        _ => return,
    };
    // code running uncached returns through the uncached view of its caller: that is still the return
    if op == 0 && target != extend(STOP) && physical(target) == physical(extend(STOP)) {
        let _ = uc.reg_write(GPR[(jump >> 21 & 31) as usize], extend(STOP));
        return;
    }
    if !within(body, target) && target != extend(STOP) && target % 4 == 0 && map(uc, state, target) && state.stubs.insert(target) {
        // jr ra; nop
        let _ = uc.mem_write(physical(target), &if state.little { [0x08, 0x00, 0xe0, 0x03, 0, 0, 0, 0] } else { [0x03, 0xe0, 0x00, 0x08, 0, 0, 0, 0] });
    }
    let Some(slot) = word(uc, pc + 4) else { return };
    // loads and stores, leaving out cache and prefetch
    if slot >> 26 >= 32 && !matches!(slot >> 26, 47 | 51) {
        let base = register(uc, slot >> 21);
        map(uc, state, base.wrapping_add(slot as i16 as u64));
    }
}

/// A load from RAM through o32's uncached segment, which the program sees even when it drops the value: it
/// is how a PROM probes its caches.
fn uncached_load(uc: &Unicorn<()>, pc: u64, little: bool, loaded: &[Range<u64>]) -> Option<(u64, usize)> {
    let mut bytes = [0; 4];
    uc.mem_read(physical(pc), &mut bytes).ok()?;
    let w = order(little, bytes);
    let size = match w >> 26 {
        32 | 36 => 1,
        33 | 37 => 2,
        35 | 39 => 4,
        55 => 8,
        _ => return None,
    };
    let base = uc.reg_read(GPR[(w >> 21 & 31) as usize]).unwrap_or(0);
    let at = base.wrapping_add(w as i16 as u64) as u32;
    let address = u64::from(at & 0x1fff_ffff);
    // device registers are recorded where they are read
    let ram = (0xa000_0000..0xc000_0000).contains(&at) && address < DEVICES && !loaded.iter().any(|r| r.contains(&address));
    ram.then_some((address, size))
}

/// Where the load or store at `pc` goes, with the stack pointer, when its base is another register.
fn moving_access(uc: &Unicorn<()>, pc: u64, little: bool) -> Option<(u64, u64, u64)> {
    let mut bytes = [0; 4];
    uc.mem_read(physical(pc), &mut bytes).ok()?;
    let w = order(little, bytes);
    let register = |n: u32| uc.reg_read(GPR[(n & 31) as usize]).unwrap_or(0);
    let access = w >> 26 >= 32 && !matches!(w >> 26, 47 | 51) && w >> 21 & 31 != 29;
    access.then(|| (pc, register(29), register(w >> 21).wrapping_add(w as i16 as u64)))
}

/// What the instruction at `pc` does to the processor, which leaves no other trace.
fn privileged(uc: &mut Unicorn<()>, pc: u64, fp_moves: bool, little: bool) -> Option<(u32, u64)> {
    let mut bytes = [0; 4];
    uc.mem_read(physical(pc), &mut bytes).ok()?;
    let w = order(little, bytes);
    let register = |n: u32| uc.reg_read(GPR[(n & 31) as usize]).unwrap_or(0);
    match (w >> 26, w >> 21 & 31) {
        // a coprocessor register read into $zero changes nothing
        (16, 0) | (17, 0..=2) if w >> 16 & 31 == 0 => None,
        // mfc0 of Random or Count, which change by themselves
        (16, 0) if matches!(w >> 11 & 31, 1 | 9) => Some((w & !(31 << 16), 0)),
        // mtc0, dmtc0
        (16, 4) => Some((w & !(31 << 16), register(w >> 16) & 0xffff_ffff)),
        (16, 5) => Some((w & !(31 << 16), register(w >> 16))),
        // tlbr, tlbwi, tlbwr, tlbp
        (16, 16) if matches!(w & 63, 1 | 2 | 6 | 8) => Some((w, 0)),
        // mfc1, dmfc1, cfc1, mtc1, dmtc1, ctc1
        (17, 0..=2) if fp_moves => Some((w & !(31 << 16), 0)),
        (17, 4 | 5) if fp_moves => Some((w & !(31 << 16), register(w >> 16))),
        (17, 6) if fp_moves => Some((w & !(31 << 16), register(w >> 16) & 0xffff_ffff)),
        // cache
        (47, base) => Some((w & 0xfc1f_0000, register(base).wrapping_add(w as i16 as u64))),
        _ => None,
    }
}

/// The code of a breakpoint a programmer wrote. A compiler's own checks use 6 for overflow and 7 for division by
/// zero, in either half of the field, and a rewrite need not repeat those.
fn breakpoint(uc: &Unicorn<()>, pc: u64, little: bool) -> Option<u64> {
    let mut bytes = [0; 4];
    uc.mem_read(physical(pc), &mut bytes).ok()?;
    let w = order(little, bytes);
    let code = w >> 6 & 0xf_ffff;
    (w & 0xfc00_003f == 13 && !matches!(code, 6 | 7) && !matches!(code >> 10, 6 | 7)).then_some(code.into())
}

/// What a stubbed callee leaves in a buffer of the caller's frame: a short string or a number, so a caller
/// that reads it back does more than see its own zeroes.
fn left_behind(r: u64) -> [u8; 4] {
    if r & 1 == 0 {
        return plausible(r >> 1).to_be_bytes();
    }
    let letter = |n: u32| b"ab\n "[(r >> n) as usize % 4];
    [b'a', letter(8), letter(16), 0]
}

fn symbol_basename(name: &str) -> &str {
    // a name two programs of the image share carries its address
    let shared = name.rsplit_once('_').filter(|(_, at)| at.len() >= 8 && at.bytes().all(|b| b.is_ascii_hexdigit()));
    shared.map_or(name, |(name, _)| name)
}

/// Where the format is among a printf-like callee's arguments, and the width of each argument it reads.
fn format_reads(name: &str, args: &[Value], abi: Abi) -> Option<(usize, Vec<u64>)> {
    if !symbol_basename(name).ends_with("printf") {
        return None;
    }
    let texts = || args.iter().enumerate().filter_map(|(i, a)| match a {
        Value::Text(t) => Some((i, t)),
        _ => None,
    });
    let (at, format) = texts().find(|(_, t)| t.contains(&b'%')).or_else(|| texts().next())?;
    let (mut read, mut open, mut longs) = (Vec::new(), false, 0);
    for &c in format {
        match c {
            b'%' => (open, longs) = (!open, 0),
            b'*' if open => read.push(u32::MAX.into()),
            b'l' | b'L' if open => longs += 1,
            // The PROM's %C prints the current CPU without reading a variadic slot.
            b'C' if open => open = false,
            _ if open && c.is_ascii_alphabetic() && !b"hqjzt".contains(&c) => {
                read.push(match c {
                    b'c' => 0xff,
                    b'H' | b'M' | b'S' => u16::MAX.into(),
                    _ if longs > 1 || abi == Abi::N64 && (longs != 0 || matches!(c, b'y' | b'P')) => u64::MAX,
                    _ => u32::MAX.into(),
                });
                // and then the table that names the bits
                if b"rRb".contains(&c) {
                    read.push(u32::MAX.into());
                }
                open = false;
            }
            _ => {}
        }
    }
    Some((at, read))
}

/// What a printf-like callee is handed past what its format reads is whatever the registers held.
fn drop_unread(name: &str, args: &mut Vec<Value>, abi: Abi) {
    if let Some((at, read)) = format_reads(name, args, abi) {
        args.truncate(at + 1 + read.len());
    }
}

fn index_result(uc: &Unicorn<()>, state: &State, abi: Abi, needle: u64) -> Option<u64> {
    let start = uc.reg_read(R::A0).ok()?;
    let start = if abi == Abi::O32 { extend(start as u32) } else { start };
    let needle = u8::try_from(needle).ok()?;
    let mut byte = [0];
    // Search only mapped bytes. Fabricating a pointer can make a caller index past its frame.
    for offset in 0..0x1000 {
        let address = start.wrapping_add(offset);
        let phys = physical(address);
        if is_device(abi, phys, &state.loaded) {
            return None;
        }
        uc.mem_read(phys, &mut byte).ok()?;
        if byte[0] == needle {
            return Some(address);
        }
        if byte[0] == 0 {
            return Some(0);
        }
    }
    None
}

fn substring_result(uc: &Unicorn<()>, state: &State, abi: Abi, needle: u64) -> Option<u64> {
    let pointer = |address| if abi == Abi::O32 { extend(address as u32) } else { address };
    let start = pointer(uc.reg_read(R::A0).ok()?);
    let text = |address: u64| {
        let mut bytes = Vec::new();
        for i in 0..0x1000 {
            let at = physical(address.wrapping_add(i));
            if is_device(abi, at, &state.loaded) { return None; }
            let mut byte = [0];
            uc.mem_read(at, &mut byte).ok()?;
            if byte[0] == 0 { return Some(bytes); }
            bytes.push(byte[0]);
        }
        None
    };
    let needle = text(pointer(needle))?;
    if needle.is_empty() { return Some(start); }
    Some(text(start)?.windows(needle.len()).position(|bytes| bytes == needle).map_or(0, |at| start.wrapping_add(at as u64)))
}

/// What o32's 64-bit division helpers return. Their callers loop until a quotient is 0 and index with a remainder.
fn division(uc: &Unicorn<()>, name: &str, swapped: bool) -> Option<u64> {
    let pair = |high: R, low: R| {
        let [high, low] = if swapped { [low, high] } else { [high, low] }.map(|r| uc.reg_read(r).unwrap_or(0));
        high << 32 | low & 0xffff_ffff
    };
    let (n, d) = (pair(R::A0, R::A1), pair(R::A2, R::A3));
    match symbol_basename(name) {
        "__udivdi3" => n.checked_div(d),
        "__umoddi3" => n.checked_rem(d),
        "__divdi3" => (n as i64).checked_div(d as i64).map(|q| q as u64),
        "__moddi3" => (n as i64).checked_rem(d as i64).map(|r| r as u64),
        _ => None,
    }
}

/// The byte-moving helpers a compiler emits calls to; they are not calls the original made.
fn builtin(uc: &mut Unicorn<()>, state: &mut State, name: &str) -> bool {
    let [a, b, n] = [R::A0, R::A1, R::A2].map(|r| uc.reg_read(r).unwrap_or(0));
    let n = (n & 0xffff_ffff) as usize;
    let bytes = match name {
        "memcpy" | "memmove" if n <= 0x10000 => read_bytes(uc, state, b, n),
        "memset" if n <= 0x10000 => vec![b as u8; n],
        _ => return false,
    };
    for (i, &byte) in bytes.iter().enumerate() {
        let at = a.wrapping_add(i as u64);
        if map(uc, state, at) {
            let _ = uc.mem_write(physical(at), &[byte]);
            if !STACK.contains(&physical(at)) {
                state.trace.ram.insert(physical(at), byte);
            }
        }
    }
    let _ = uc.reg_write(R::V0, a);
    true
}

pub fn execute(side: &Side, case: &Case) -> Result<Trace> {
    execute_with_prefix(side, case, None)
}

/// Stop once every observable event in the original's valid prefix can be compared.
pub fn execute_with_prefix(side: &Side, case: &Case, prefix: Option<&Trace>) -> Result<Trace> {
    let prefix = prefix.filter(|t| !t.stuck).map(|t| (t.calls.len(), t.device.len(), t.privileged.len()));
    let e = |x| anyhow!("unicorn: {x:?}");
    let mut uc = Unicorn::new(Arch::MIPS, Mode::MIPS64 | if side.little.is_some() { Mode::LITTLE_ENDIAN } else { Mode::BIG_ENDIAN }).map_err(e)?;
    uc.ctl_set_cpu_model(side.cpu as i32).map_err(e)?;
    let trace = Trace { end: End::Limit, no_result: false, calls: Vec::new(), stuck: false, spilled: Vec::new(), device: Vec::new(), uncached: BTreeSet::new(), privileged: Vec::new(), texts: HashMap::new(), ram: BTreeMap::new(), before: BTreeMap::new(), stack: Vec::new() };
    let state = Rc::new(RefCell::new(State { trace, pages: Vec::new(), reads: 0, steps: 0, seed: case.seed, pointers: case.pointers, loaded: Vec::new(), stubs: HashSet::new(), left: [None; 14], returning: None, devices: HashMap::new(), little: side.little.is_some(), native: HashSet::new(), uncached: None, spin: None, moving: None, walks: HashMap::new(), overran: false }));
    let mut loaded = Vec::new();
    {
        let mut s = state.borrow_mut();
        for (n, (base, bytes)) in side.segments.iter().enumerate() {
            let start = physical(*base);
            if side.little.is_some_and(|own| n >= own) {
                s.native.extend(start..start + bytes.len() as u64);
            }
            // one region per run of pages: each new region costs more the more there are
            let end = start + bytes.len() as u64;
            let mut page = start & !(PAGE - 1);
            while page < end {
                let mut next = page;
                while next < end && !s.pages.contains(&next) {
                    next += PAGE;
                }
                if next > page {
                    uc.mem_map(page, next - page, Prot::ALL).map_err(e)?;
                    s.pages.extend((page..next).step_by(PAGE as usize));
                }
                page = next.max(page + PAGE);
            }
            uc.mem_write(start, bytes).map_err(e)?;
            loaded.push(start..start + bytes.len() as u64);
        }
        s.loaded.clone_from(&loaded);
        map(&mut uc, &mut s, extend(STOP));
        if let Some(recorded) = &case.recorded {
            replay(&mut uc, &mut s, side.abi, recorded, 0);
            for read in &recorded.reads {
                let phys = physical(read.address);
                if is_device(side.abi, phys, &loaded) {
                    s.devices.entry(phys).or_default().push_back(read.value);
                }
            }
        }
    }

    let junk = |i: u64| extend(mix(case.seed, 0x1000 + i) as u32);
    for (i, r) in (1..32).zip([
        R::AT, R::V0, R::V1, R::A0, R::A1, R::A2, R::A3, R::T0, R::T1, R::T2, R::T3, R::T4, R::T5, R::T6, R::T7, R::S0,
        R::S1, R::S2, R::S3, R::S4, R::S5, R::S6, R::S7, R::T8, R::T9, R::K0, R::K1, R::GP, R::SP, R::FP, R::RA,
    ]) {
        uc.reg_write(r, junk(i)).map_err(e)?;
    }
    let registers = if side.abi == Abi::O32 { 4 } else { 8 };
    for (r, v) in ARGS.iter().take(registers).zip(&case.args) {
        uc.reg_write(*r, *v).map_err(e)?;
    }
    for (slot, v) in case.args.iter().enumerate().skip(registers) {
        let (at, mut bytes) = match side.abi {
            Abi::O32 => (extend(STACK_TOP + 4 * slot as u32), (*v as u32).to_be_bytes().to_vec()),
            Abi::N64 => (extend(STACK_TOP + 8 * (slot - 8) as u32), v.to_be_bytes().to_vec()),
        };
        if side.little.is_some() {
            bytes.reverse();
        }
        map(&mut uc, &mut state.borrow_mut(), at);
        uc.mem_write(physical(at), &bytes).map_err(e)?;
    }
    if side.abi == Abi::N64 {
        uc.ctl_set_tlb_type(TlbType::VIRTUAL).map_err(e)?;
        uc.add_tlb_hook(1, 0, |_, address, _| Some(TlbEntry { paddr: physical(address), perms: Prot::ALL })).map_err(e)?;
    }
    uc.reg_write(R::GP, side.gp).map_err(e)?;
    uc.reg_write(R::SP, extend(STACK_TOP)).map_err(e)?;
    uc.reg_write(R::RA, extend(STOP)).map_err(e)?;
    uc.reg_write(R::CP0_STATUS, 0x3440_00e0).map_err(e)?;

    let s = state.clone();
    uc.add_mem_hook(HookType::MEM_INVALID, 1, 0, move |uc, _, address, _, _| map(uc, &mut s.borrow_mut(), address)).map_err(e)?;

    // a real call's lengths are what they are
    let bounded = side.indirect.is_some() && case.recorded.is_none();
    let s = state.clone();
    let abi = side.abi;
    uc.add_mem_hook(HookType::MEM_READ | HookType::MEM_WRITE, 1, 0, move |uc, kind, address, size, written| {
        let mut s = s.borrow_mut();
        let write = matches!(kind, unicorn_engine::MemType::WRITE);
        if write {
            s.spin = None;
        }
        let phys = physical(address);
        if let Some((pc, sp, at)) = s.moving.take().filter(|m| physical(m.2) == phys && STACK.contains(&phys)) {
            let top = extend(STACK_TOP);
            s.overran |= s.walks.insert((pc, sp), at).is_some_and(|last| last < top && (top..last + 64).contains(&at));
        }
        if !write && s.uncached == Some((phys, size)) {
            s.uncached = None;
            s.trace.uncached.insert((phys, size));
        }
        if STACK.contains(&phys) || !map(uc, &mut s, address) {
            return true;
        }
        let mut value = written as u64 & (u64::MAX >> (64 - 8 * size.min(8)));
        if s.little && !is_device(abi, phys, &s.loaded) {
            // the first load of big-endian bytes turns them round, so it gets the original's value
            let range = phys..phys + size as u64;
            if !write && !range.clone().any(|b| s.native.contains(&b)) {
                let mut bytes = vec![0; size];
                if uc.mem_read(phys, &mut bytes).is_ok() {
                    bytes.reverse();
                    let _ = uc.mem_write(phys, &bytes);
                }
            }
            s.native.extend(range);
        }
        if is_device(abi, phys, &s.loaded) {
            if !write {
                // a device register changes between reads, so a polling loop can end
                s.reads += 1;
                value = match s.devices.get_mut(&phys).and_then(VecDeque::pop_front) {
                    Some(seen) => seen,
                    None => mix(s.seed, phys ^ s.reads << 40) & (u64::MAX >> (64 - 8 * size.min(8))),
                };
                let _ = uc.mem_write(phys, &value.to_be_bytes()[8 - size.min(8)..]);
            }
            // devices stay big-endian at the same addresses, so what reaches one is the bytes, not the register
            if write && s.little {
                value = value.swap_bytes() >> (64 - 8 * size.min(8));
            }
            s.trace.device.push(Access { write, address: phys, size, value });
        } else if write {
            // the hook runs ahead of the store; a little-endian side's memory is not in address order
            let mut held = vec![0; size.min(8)];
            if !s.little && uc.mem_read(phys, &mut held).is_ok() {
                for (i, byte) in held.into_iter().enumerate() {
                    s.trace.before.entry(phys + i as u64).or_insert(byte);
                }
            }
            for (i, byte) in value.to_be_bytes()[8 - size.min(8)..].iter().enumerate() {
                s.trace.ram.insert(phys + i as u64, *byte);
            }
        }
        true
    })
    .map_err(e)?;

    let loaded_after = loaded.clone();
    let s = state.clone();
    let body = [std::slice::from_ref(&side.body), side.tails].concat();
    let abi = side.abi;
    let fp_moves = side.fp_moves;
    let indirect = side.indirect.cloned();
    let argument_data = if indirect.is_none() {
        // Treat executable bytes in the rewrite as addresses even when the first byte is zero.
        let start = physical(side.body.start);
        let end = start + (side.body.end - side.body.start);
        loaded.iter().flat_map(|r| [r.start..r.end.min(start), r.start.max(end)..r.end]).filter(|r| !r.is_empty()).collect()
    } else {
        loaded
    };
    let recorded = case.recorded.clone();
    let limit = side.instructions;
    let (callees, signatures, strlen) = (side.callees.clone(), side.signatures.clone(), side.strlen.to_vec());
    let keeping = side.keeping.to_vec();
    uc.add_code_hook(1, 0, move |uc, pc, _| {
        let mut s = s.borrow_mut();
        s.steps += 1;
        let done = prefix.is_some_and(|(calls, device, privileged)| {
            s.trace.calls.len() >= calls && s.trace.device.len() >= device && s.trace.privileged.len() >= privileged
        });
        if s.steps > limit || s.overran || done {
            let _ = uc.emu_stop();
            return;
        }
        s.moving = if bounded { moving_access(uc, pc, s.little) } else { None };
        if s.steps + SPIN > limit && !s.trace.stuck && s.trace.events() == 0 && s.spin.is_none_or(|(at, _)| at == pc) {
            let now = (pc, GPR.map(|r| uc.reg_read(r).unwrap_or(0)));
            s.trace.stuck = s.spin.replace(now) == Some(now);
        }
        if within(&body, pc) {
            if let Some(effect) = privileged(uc, pc, fp_moves, s.little) {
                s.trace.privileged.push(effect);
            }
            // one that ends the routine has nothing to carry on with and stays a fault
            if let Some(code) = breakpoint(uc, pc, s.little).filter(|_| within(&body, pc + 4)) {
                // among the calls, so that one the other side lacks shows however the runs end
                s.trace.calls.push(("break".into(), vec![Value::Word(code)]));
                let _ = uc.reg_write(R::PC, pc + 4);
                return;
            }
            s.uncached = if abi == Abi::O32 { uncached_load(uc, pc, s.little, &s.loaded) } else { None };
            prepare_jump(uc, &mut s, &body, pc);
            return;
        }
        if pc == extend(STOP) || s.returning.take() == Some(pc) {
            return;
        }
        // as the pipeline and engine spell an unnamed routine
        let other_view = || callees.iter().find(|(at, _)| physical(**at) == physical(pc)).map(|(_, name)| name.clone());
        let name = callees.get(&pc).cloned().or_else(other_view).unwrap_or_else(|| format!("fn_{:x}", if abi == Abi::O32 { pc & 0xffff_ffff } else { pc }));
        let back = uc.reg_read(R::RA).unwrap_or(0);
        let sp = uc.reg_read(R::SP).unwrap_or(0);
        if physical(back) == physical(extend(STOP)) && sp != extend(STACK_TOP) {
            s.trace.stack.push(sp);
        }
        // a compiler clears its own locals with memset, which the original need not
        let frame = name == "memset" && STACK.contains(&physical(uc.reg_read(R::A0).unwrap_or(0))) && builtin(uc, &mut s, &name);
        if !frame && (signatures.contains_key(&name) || !builtin(uc, &mut s, &name)) {
            let callee = symbol_basename(&name);
            let lookup = matches!(callee, "index" | "find_nonzero_byte" | "strstr");
            let length = strlen.iter().any(|&at| physical(at) == physical(pc));
            let result = match uc.reg_read(R::A1) {
                Ok(needle) if callee == "index" => index_result(uc, &s, abi, needle),
                Ok(needle) if callee == "find_nonzero_byte" => {
                    if (1..=255).contains(&needle) { index_result(uc, &s, abi, needle) } else { Some(0) }
                }
                Ok(needle) if callee == "strstr" => substring_result(uc, &s, abi, needle),
                _ if length => index_result(uc, &s, abi, 0).zip(uc.reg_read(R::A0).ok()).map(|(end, start)| u64::from(end as u32 - start as u32)),
                _ => None,
            };
            let mut sig = signatures.get(&name).cloned().unwrap_or_default();
            let mut args = arguments(uc, &mut s, &argument_data, abi, &sig);
            // a variadic callee declares only what comes before what its format reads
            if let Some((at, read)) = format_reads(&name, &args, abi) {
                if signatures.contains_key(&name) && at + 1 + read.len() > sig.params.len() {
                    sig.params.extend_from_slice(&read[sig.params.len().saturating_sub(at + 1)..]);
                    args = arguments(uc, &mut s, &argument_data, abi, &sig);
                }
            }
            // what the calls left behind, which a site reached over another path never overwrote
            let stubbed = s.left;
            let left = |uc: &Unicorn<()>, register: R| {
                let junk = CLOBBERED.iter().position(|c| *c == register).and_then(|i| stubbed[i]);
                junk.is_some_and(|junk| uc.reg_read(register).is_ok_and(|held| held == junk))
            };
            for arg in &mut args {
                if let Value::Word(w) = arg {
                    *w = linked(abi, &callees, *w);
                }
            }
            if indirect.is_some() {
                // only argument registers: a 64-bit o32 value takes two, and is junk only if both are
                let mut slot = 0;
                for (arg, &mask) in args.iter_mut().zip(&sig.params) {
                    let width = if abi == Abi::O32 && mask == u64::MAX { 2 } else { 1 };
                    slot += slot % width;
                    let registers = ARGS.get(slot..slot + width).filter(|_| slot + width <= if abi == Abi::O32 { 4 } else { 8 });
                    if registers.is_some_and(|r| r.iter().all(|&r| left(uc, r))) {
                        *arg = Value::Unset;
                    }
                    slot += width;
                }
            }
            drop_unread(&name, &mut args, abi);
            let mut slot = 0;
            for (n, (arg, &mask)) in args.iter().zip(&sig.params).enumerate() {
                let width = if abi == Abi::O32 && mask == u64::MAX { 2 } else { 1 };
                slot += slot % width;
                if !lookup && !length && *arg == Value::Stack && slot < if abi == Abi::O32 { 4 } else { 8 } {
                    let at = uc.reg_read(ARGS[slot]).unwrap_or(0);
                    let at = if abi == Abi::O32 { extend(at as u32) } else { at };
                    let above = at.wrapping_sub(extend(STACK_TOP));
                    if abi == Abi::O32 && above < 16 {
                        let call = s.trace.calls.len() + 1;
                        s.trace.spilled.push((call, slot, above));
                    }
                    let seen = 0x3000 + ((s.trace.calls.len() as u64) << 8) + n as u64;
                    // no further than the word: the pointer may be to one byte, with something live beside it
                    for (i, byte) in (0..4 - at % 4).zip(left_behind(mix(s.seed, seen))) {
                        if map(uc, &mut s, at + i) {
                            let _ = uc.mem_write(physical(at + i), &[byte]);
                            s.native.remove(&physical(at + i));
                        }
                    }
                }
                slot += width;
            }
            // nothing declares what a pointer is called with
            if !signatures.contains_key(&name) && args.is_empty() {
                let all = if abi == Abi::O32 { 4 } else { 8 };
                let count = indirect.as_ref().map_or(all, |sites| sites.get(&back.wrapping_sub(8)).copied().unwrap_or(0));
                let word = if abi == Abi::O32 { u64::from(u32::MAX) } else { u64::MAX };
                for &register in ARGS.iter().take(count as usize) {
                    let w = uc.reg_read(register).unwrap_or(0) & word;
                    args.push(if indirect.is_some() && left(uc, register) { Value::Unset } else { value(uc, &argument_data, w) });
                }
            }
            s.trace.calls.push((name.clone(), args));
            let calls = s.trace.calls.len();
            // Argument registers still point to this build's frame here.
            if let Some(recorded) = &recorded {
                replay_stack_writes(uc, &mut s, abi, recorded, calls);
            }
            // declared with 64-bit parameters, a little-endian caller passes the low halves first
            let swapped = s.little && sig.params.first() == Some(&u64::MAX);
            let divided = if abi == Abi::O32 { division(uc, &name, swapped) } else { None };
            let r = mix(s.seed, 0x2000 + calls as u64);
            // the translation keeps them only where it knows the callee
            let keeps = keeping.contains(&physical(pc)) && !indirect.as_ref().is_some_and(|sites| sites.contains_key(&back.wrapping_sub(8)));
            for (i, reg) in CLOBBERED.iter().enumerate().filter(|(_, reg)| !(keeps && KEPT.contains(reg))) {
                let junk = extend(mix(r, i as u64) as u32);
                s.left[i] = Some(junk);
                let _ = uc.reg_write(*reg, junk);
            }
            let _ = uc.reg_write(R::V0, result.unwrap_or_else(|| if sig.pointer { extend(found_pointer(s.pointers, calls, r)) } else { sig.synthetic_return(abi, found(s.pointers, r)) }));
            if let Some(v) = divided {
                let _ = uc.reg_write(R::V0, extend((v >> 32) as u32));
                let _ = uc.reg_write(R::V1, extend(v as u32));
            }
            if let Some(recorded) = &recorded {
                if let Some(&(v0, v1)) = recorded.returns.get(calls - 1) {
                    let _ = uc.reg_write(R::V0, v0);
                    let _ = uc.reg_write(R::V1, v1);
                }
                replay(uc, &mut s, abi, recorded, calls);
            }
            if s.little && abi == Abi::O32 && sig.result == u64::MAX {
                let [v0, v1] = [R::V0, R::V1].map(|r| uc.reg_read(r).unwrap_or(0));
                let _ = uc.reg_write(R::V0, v1);
                let _ = uc.reg_write(R::V1, v0);
            }
        }
        if s.stubs.contains(&pc) {
            s.returning = Some(pc + 4);
        } else {
            // reached by running off the end of the routine
            let _ = uc.reg_write(R::PC, back);
        }
    })
    .map_err(e)?;

    let run = uc.emu_start(side.entry, extend(STOP), 0, 0);
    let end = match (run, uc.reg_read(R::PC).map_err(e)?) {
        (Ok(()), pc) if pc == extend(STOP) => End::Returned(uc.reg_read(R::V0).map_err(e)?, uc.reg_read(R::V1).map_err(e)?),
        (Ok(()), _) if state.borrow().overran => End::Overran,
        (Ok(()), _) => End::Limit,
        (Err(x), pc) => End::Fault(format!("{x:?} at {pc:#x}")),
    };
    state.borrow_mut().trace.no_result = matches!(end, End::Returned(v0, _) if v0 == junk(2));
    let sp = uc.reg_read(R::SP).map_err(e)?;
    if matches!(end, End::Returned(..)) && sp != extend(STACK_TOP) {
        state.borrow_mut().trace.stack.push(sp);
    }
    let mut words: Vec<u64> = state.borrow().trace.ram.keys().filter(|&&k| k % 4 == 0).filter_map(|&k| word(&state.borrow().trace.ram, k)).collect();
    if let End::Returned(v0, v1) = end {
        words.extend([v0, v1].map(|v| v & 0xffff_ffff));
    }
    let mut texts = HashMap::new();
    for w in words {
        // shorter runs of printable bytes turn up in any data
        if let Value::Text(t) = value(&mut uc, &loaded_after, w) {
            texts.insert(w, t);
        }
    }
    drop(uc);
    state.borrow_mut().trace.texts = texts;
    let mut trace = Rc::try_unwrap(state).map_err(|_| anyhow!("hooks outlived the engine"))?.into_inner().trace;
    let words = trace.ram.keys().filter(|&&k| k % 4 == 0).filter_map(|&k| Some((k, word(&trace.ram, k)?)));
    for (at, w) in words.map(|(at, w)| (at, linked(side.abi, side.callees, w), w)).filter_map(|(at, new, old)| (new != old).then_some((at, new))).collect::<Vec<_>>() {
        trace.ram.extend((at..).zip((w as u32).to_be_bytes()));
    }
    trace.end = end;
    Ok(trace)
}

/// The word stored at `at`, when all four of its bytes were written.
fn word(ram: &BTreeMap<u64, u8>, at: u64) -> Option<u64> {
    (0..4).try_fold(0u64, |w, i| Some(w << 8 | u64::from(*ram.get(&(at + i))?)))
}

/// Each build keeps its own copy of a string literal, so what two pointers to text point at is compared.
fn same_text(original: &Trace, rewrite: &Trace, a: u64, b: u64) -> bool {
    let text = original.texts.get(&(a & 0xffff_ffff));
    text.is_some() && text == rewrite.texts.get(&(b & 0xffff_ffff))
}

/// Each build lays out its own frames, so only the fact of pointing into the stack is comparable.
fn stack_address(word: u64) -> bool {
    let word = word & 0xffff_ffff;
    word >> 30 == 2 && STACK.contains(&(word & 0x1fff_ffff))
}

fn same_accesses(original: &[Access], rewrite: &[Access]) -> bool {
    original.len() == rewrite.len()
        && original.iter().zip(rewrite).all(|(a, b)| {
            a == b || a.write && b.write && (a.address, a.size) == (b.address, b.size) && stack_address(a.value) && stack_address(b.value)
        })
}

/// The byte at `at` once `side` is done: a store of what memory already held changes nothing.
fn left<'a>(side: &'a Trace, other: &'a Trace, at: u64) -> Option<&'a u8> {
    side.ram.get(&at).or_else(|| other.before.get(&at))
}

/// The lowest written byte that differs, where two stored stack addresses, or pointers to the same text,
/// count as equal. So do NaNs: the MIPS FPU makes only one, and the rewrite's soft float others.
fn first_write_apart(before: &Trace, after: &Trace) -> Option<u64> {
    let (original, rewrite) = (&before.ram, &after.ram);
    let text = |at: u64| word(original, at).zip(word(rewrite, at)).is_some_and(|(a, b)| same_text(before, after, a, b));
    let stack = |ram: &BTreeMap<u64, u8>, at: u64| word(ram, at).is_some_and(stack_address);
    let nan = |at: u64| word(original, at) == Some(0x7fbf_ffff) && word(rewrite, at).is_some_and(|w| w & 0x7fff_ffff > 0x7f80_0000);
    let keys = original.keys().chain(rewrite.keys());
    keys.filter(|&&k| left(before, after, k) != left(after, before, k) && !(stack(original, k & !3) && stack(rewrite, k & !3)) && !text(k & !3) && !nan(k & !3)).min().copied()
}

impl Trace {
    /// What can be compared before a routine returns.
    pub fn events(&self) -> usize {
        self.calls.len() + self.device.len() + self.privileged.len()
    }
}

/// Events the slower side must match when neither returns, where the other got further.
const PREFIX: usize = 32;

/// For two runs cut off, at the instruction limit or where the original overran its frame: whether what both got to do differs.
pub fn prefix_difference(original: &Trace, rewrite: &Trace) -> Option<&'static str> {
    // the faster side may reach a fault the other was cut off before, so only an early one counts
    // and before it overran its frame the original did nothing a rewrite may leave out
    let needed = if matches!(rewrite.end, End::Fault(_)) || original.end == End::Overran { usize::MAX } else { PREFIX };
    fn apart<T: PartialEq>(a: &[T], b: &[T], needed: usize) -> bool {
        let n = a.len().min(b.len());
        a[..n] != b[..n] || b.len() < a.len().min(needed)
    }
    if original.stuck {
        // nothing more will happen, so what was stored is final
        return if !rewrite.stuck { Some("endless loop") } else { first_write_apart(original, rewrite).map(|_| "memory writes") };
    }
    if let End::Fault(_) = rewrite.end {
        if rewrite.events() < original.events() {
            return Some("rewrite faults");
        }
    }
    if apart(&original.calls, &comparable(original, rewrite), needed) {
        Some("calls")
    } else if apart(&original.device, &rewrite.device, needed) {
        Some("device accesses")
    } else if apart(&original.privileged, &rewrite.privileged, needed) {
        Some("coprocessor effects")
    } else {
        None
    }
}

/// The first difference a caller or a device could tell apart, as a short cause.
pub fn difference(original: &Trace, rewrite: &Trace, abi: Abi, result: u64) -> Option<&'static str> {
    match (&original.end, &rewrite.end) {
        (End::Returned(a0, a1), End::Returned(b0, b1)) => {
            let pair = abi == Abi::O32 && result == u64::MAX;
            let whole = |v0: u64, v1: u64| if pair { v0 << 32 | v1 & 0xffff_ffff } else { v0 };
            if !original.no_result && whole(*a0, *a1) & result != whole(*b0, *b1) & result && !same_text(original, rewrite, *a0, *b0) {
                return Some("return value");
            }
        }
        (End::Returned(..), End::Fault(_)) => return Some("rewrite faults"),
        (End::Returned(..), End::Limit) => return Some("rewrite does not return"),
        _ => return Some("original does not return"),
    }
    if original.stack != rewrite.stack {
        return Some("stack pointer");
    }
    let cut = comparable(original, rewrite);
    if original.calls.iter().map(|c| &c.0).ne(cut.iter().map(|c| &c.0)) {
        Some("calls")
    } else if original.calls != cut {
        Some("call arguments")
    } else if !same_accesses(&original.device, &rewrite.device) {
        Some("device accesses")
    } else if !original.uncached.is_subset(&rewrite.uncached) {
        // order and extra reads are the compiler's business
        Some("uncached reads")
    } else if original.privileged != rewrite.privileged {
        Some("coprocessor effects")
    } else if first_write_apart(original, rewrite).is_some() {
        Some("memory writes")
    } else {
        None
    }
}

/// The rewrite's calls, cut to the arguments the original's record: a rewrite records every argument register for a
/// pointer call, the original only those its site sets.
fn comparable(original: &Trace, rewrite: &Trace) -> Vec<(String, Vec<Value>)> {
    let cut = |(n, (name, args)): (usize, &(String, Vec<Value>))| {
        let Some((_, wanted)) = original.calls.get(n) else { return (name.clone(), args.clone()) };
        let as_original = |(a, w): (&Value, &Value)| if *w == Value::Unset { Value::Unset } else { a.clone() };
        (name.clone(), args.iter().zip(wanted).map(as_original).collect())
    };
    rewrite.calls.iter().enumerate().map(cut).collect()
}

fn show(value: &Value) -> String {
    match value {
        Value::Word(w) => format!("{w:#x}"),
        Value::Stack => "<stack>".into(),
        Value::Unset => "<unset>".into(),
        Value::Text(t) => format!("{:?}", String::from_utf8_lossy(t)),
    }
}

/// Where the two first part, for someone reading why a routine differs.
pub fn detail(original: &Trace, rewrite: &Trace, cause: &str) -> String {
    let call = |c: Option<&(String, Vec<Value>)>| {
        c.map_or("nothing".into(), |(name, args)| format!("{name}({})", args.iter().map(show).collect::<Vec<_>>().join(", ")))
    };
    match cause {
        "calls" | "call arguments" => {
            let calls = comparable(original, rewrite);
            let n = (0..).find(|&n| original.calls.get(n) != calls.get(n)).unwrap_or(0);
            format!("call {n}: {} | {}", call(original.calls.get(n)), call(calls.get(n)))
        }
        "device accesses" => {
            let n = (0..).find(|&n| original.device.get(n) != rewrite.device.get(n)).unwrap_or(0);
            format!("access {n}: {:x?} | {:x?}", original.device.get(n), rewrite.device.get(n))
        }
        "uncached reads" => {
            let missing = original.uncached.difference(&rewrite.uncached).map(|(a, n)| format!("{n} bytes at {a:x}"));
            format!("not read: {}", missing.collect::<Vec<_>>().join(", "))
        }
        "coprocessor effects" => {
            let n = (0..).find(|&n| original.privileged.get(n) != rewrite.privileged.get(n)).unwrap_or(0);
            format!("effect {n}: {:x?} | {:x?}", original.privileged.get(n), rewrite.privileged.get(n))
        }
        "stack pointer" => format!("{:x?} | {:x?}", original.stack, rewrite.stack),
        "memory writes" => {
            let at = first_write_apart(original, rewrite);
            at.map_or(String::new(), |a| format!("byte {a:#x}: {:x?} | {:x?}", original.ram.get(&a), rewrite.ram.get(&a)))
        }
        _ => format!("{:x?} | {:x?}", original.end, rewrite.end),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: u32 = 0x8100_0000;
    const HIGH: u64 = 0xc000_0000_1fc0_0000;

    fn run(words: &[u32], a0: u32) -> Trace {
        run_case(words, &Case { args: vec![extend(a0)], seed: 7, pointers: false, recorded: None })
    }

    fn run_case(words: &[u32], case: &Case) -> Trace {
        run_case_as(Abi::O32, words, case)
    }

    fn run_counting(words: &[u32], indirect: Option<&HashMap<u64, u32>>) -> Trace {
        let segments = [(extend(AT), words.iter().flat_map(|w| w.to_be_bytes()).collect())];
        let (callees, signatures) = (HashMap::new(), HashMap::new());
        let body = extend(AT)..extend(AT) + 4 * words.len() as u64;
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry: extend(AT), body, callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, tails: &[], fp_moves: false, indirect, strlen: &[], keeping: &[] };
        execute(&side, &Case { args: vec![], seed: 7, pointers: false, recorded: None }).unwrap()
    }

    fn run_case_as(abi: Abi, words: &[u32], case: &Case) -> Trace {
        let segments = [(extend(AT), words.iter().flat_map(|w| w.to_be_bytes()).collect())];
        let callees = HashMap::from([(extend(0x8100_1000), "helper".to_string())]);
        let signatures = HashMap::from([("helper".to_string(), Signature { params: vec![u32::MAX.into()], result: u32::MAX.into(), ..Signature::default() })]);
        let body = extend(AT)..extend(AT) + 4 * words.len() as u64;
        let fp_moves = keeps_data_in_fp(words);
        let side = Side { instructions: INSTRUCTIONS, abi, segments: &segments, entry: extend(AT), body, callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, tails: &[], fp_moves, indirect: None, strlen: &[], keeping: &[] };
        execute(&side, case).unwrap()
    }

    #[test]
    fn the_cpu_model_decides_which_instructions_exist() {
        // movz v0,a0,zero is MIPS IV, which an R4000 lacks
        let segments = [(extend(AT), [0x0080_100a, JR_RA, NOP].iter().flat_map(|w: &u32| w.to_be_bytes()).collect())];
        let (callees, signatures) = (HashMap::new(), HashMap::new());
        let on = |cpu| {
            let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry: extend(AT), body: extend(AT)..extend(AT) + 12, callees: &callees, signatures: &signatures, cpu, little: None, gp: 0, tails: &[], fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
            execute(&side, &Case { args: vec![5], seed: 7, pointers: false, recorded: None }).unwrap().end
        };
        assert!(matches!(on(Mips64CpuModel::R10000), End::Returned(..)));
        assert!(!matches!(on(Mips64CpuModel::R4000), End::Returned(..)));
    }

    const JR_RA: u32 = 0x03e0_0008;
    const NOP: u32 = 0;

    #[test]
    fn frames_may_differ_in_a_stored_stack_address() {
        let store = |word: u32| {
            let mut t = run(&[JR_RA, NOP], 0);
            t.ram = (0..4).map(|i| (0x100 + i, word.to_be_bytes()[i as usize])).collect();
            t
        };
        let differ = |a, b| difference(&store(a), &store(b), Abi::O32, 0);
        assert_eq!(differ(0x806f_ff80, 0x806f_ff64), None);
        assert_eq!(differ(0x806f_ff80, 0x8106_0000), Some("memory writes"));
        assert_eq!(differ(0x80, 0x64), Some("memory writes"));
    }

    #[test]
    fn an_invalid_operation_stores_the_same_nan() {
        let store = |word: u32| {
            let mut t = run(&[JR_RA, NOP], 0);
            t.ram = (0..4).map(|i| (0x100 + i, word.to_be_bytes()[i as usize])).collect();
            t
        };
        let differ = |a, b| difference(&store(a), &store(b), Abi::O32, 0);
        assert_eq!(differ(0x7fbf_ffff, 0x7fc0_0000), None);
        assert_eq!(differ(0x7fbf_ffff, 0xffff_ffff), None);
        assert_eq!(differ(0x7fbf_ffff, 0xff80_0000), Some("memory writes"));
        assert_eq!(differ(0x7f80_0000, 0x7fc0_0000), Some("memory writes"));
    }

    #[test]
    fn a_return_through_another_view_of_memory_is_a_return() {
        // lui at,0x2000; or ra,ra,at; jr ra
        let t = run(&[0x3c01_2000, 0x03e1_f825, JR_RA, NOP], 0);
        assert!(matches!(t.end, End::Returned(..)), "{:?}", t.end);
        assert!(t.calls.is_empty(), "{:?}", t.calls);
    }

    #[test]
    fn a_call_through_another_view_of_memory_keeps_the_callees_name() {
        // move t0,ra; li t9,0xa1001000; jalr t9; jr t0
        let t = run(&[0x03e0_4025, 0x3c19_a100, 0x3739_1000, 0x0320_f809, NOP, 0x0100_0008, NOP], 0);
        assert_eq!(t.calls.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(), ["helper"]);
    }

    #[test]
    fn a_coprocessor_read_into_zero_leaves_nothing_to_compare() {
        // mtc1 a0,$f12; dmfc1 zero,$f6; mfc0 zero,Count
        let code = [0x4484_6000, 0x4420_3000, 0x4000_4800, JR_RA, NOP];
        assert_eq!(run(&code, 5).privileged, [(0x4480_6000, 5)]);
    }

    #[test]
    fn a_routine_that_only_stores_in_fp_registers_has_those_moves_compared() {
        // mtc1 a0,$f12; dmfc1 v0,$f13
        let moves = [0x4484_6000, 0x4422_6800, JR_RA, NOP];
        assert!(keeps_data_in_fp(&moves));
        assert_eq!(run(&moves, 5).privileged, [(0x4480_6000, 5), (0x4420_6800, 0)]);
        // add.s: real floating point, where the compiler's choice of registers is free
        assert!(!keeps_data_in_fp(&[0x4484_6000, 0x4600_6000, JR_RA]));
        assert!(run(&[0x4484_6000, 0x4600_6000, JR_RA, NOP], 5).privileged.is_empty());
    }

    #[test]
    fn an_argument_register_nothing_set_since_the_last_call_is_not_compared() {
        // move s0,ra; li t9,0x81001008; jalr t9; nop; li a0,7; li t9,0x81001008; jalr t9; nop; jr s0
        let call = [0x3c19_8100, 0x3739_1008, 0x0320_f809, NOP];
        let words = |a0: u32| [&[0x03e0_8025][..], &call, &[0x2404_0000 | a0], &call, &[0x0200_0008, NOP]].concat();
        // the site sets a1 on some other path
        let sites = HashMap::from([(extend(AT) + 32, 2)]);
        let original = run_counting(&words(7), Some(&sites));
        assert_eq!(original.calls[1].1, [Value::Word(7), Value::Unset]);
        assert_eq!(difference(&original, &run_counting(&words(7), None), Abi::O32, 0), None);
        assert_eq!(difference(&original, &run_counting(&words(8), None), Abi::O32, 0), Some("call arguments"));
    }

    #[test]
    fn an_indirect_call_is_compared_on_the_arguments_its_site_sets() {
        // move s0,ra; li a0,7; li a1,9; li t9,0x81001008; jalr t9; nop; jr s0
        let words = |a1: u32| [0x03e0_8025, 0x2404_0007, 0x2405_0000 | a1, 0x3c19_8100, 0x3739_1008, 0x0320_f809, NOP, 0x0200_0008, NOP];
        let sites = HashMap::from([(extend(AT) + 20, 2)]);
        let original = run_counting(&words(9), Some(&sites));
        assert_eq!(original.calls[0].1, [Value::Word(7), Value::Word(9)]);
        assert_eq!(difference(&original, &run_counting(&words(9), None), Abi::O32, 0), None);
        let wrong = run_counting(&words(8), None);
        assert_eq!(difference(&original, &wrong, Abi::O32, 0), Some("call arguments"));
        assert!(detail(&original, &wrong, "call arguments").ends_with("(0x7, 0x8)"));
        assert_eq!(prefix_difference(&original, &run_counting(&words(9), None)), None);
        assert_eq!(prefix_difference(&original, &wrong), Some("calls"));
    }

    #[test]
    fn a_callee_leaves_something_in_a_frame_buffer_it_is_handed() {
        // move s0,ra; addiu a0,sp,-8; li t9,0x81001000; jalr t9; nop; lw v0,-8(sp); jr s0
        let words = [0x03e0_8025, 0x27a4_fff8, 0x3c19_8100, 0x3739_1000, 0x0320_f809, NOP, 0x8fa2_fff8, 0x0200_0008, NOP];
        let End::Returned(v0, _) = run(&words, 0).end else { panic!() };
        assert_eq!(v0, extend(u32::from_be_bytes(left_behind(mix(7, 0x3000)))));
        assert!(left_behind(1).starts_with(b"a") && left_behind(1)[3] == 0);
    }

    #[test]
    fn a_callee_that_leaves_the_argument_registers_keeps_them_for_its_caller() {
        // move s0,ra; li a1,7; li t9,0x81001000; jalr t9; nop; move v0,a1; jr s0; nop
        let words = [0x03e0_8025, 0x2405_0007, 0x3c19_8100, 0x3739_1000, 0x0320_f809, NOP, 0x00a0_1025, 0x0200_0008, NOP];
        let segments = [(extend(AT), words.iter().flat_map(|w: &u32| w.to_be_bytes()).collect())];
        let (callees, signatures) = (HashMap::new(), HashMap::new());
        let v0 = |keeping: &[u64], indirect: Option<&HashMap<u64, u32>>| {
            let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry: extend(AT), body: extend(AT)..extend(AT) + 36, callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, tails: &[], fp_moves: false, indirect, strlen: &[], keeping };
            let End::Returned(v0, _) = execute(&side, &Case { args: vec![], seed: 7, pointers: false, recorded: None }).unwrap().end else { panic!() };
            v0
        };
        let keeper = [physical(extend(0x8100_1000))];
        assert_eq!(v0(&keeper, None), 7);
        assert_ne!(v0(&[], None), 7);
        // through a pointer, where the translation cannot know the callee
        assert_ne!(v0(&keeper, Some(&HashMap::from([(extend(AT + 16), 0)]))), 7);
        // and what an earlier call left in one stays junk: li a0,1; li a1,2 before calling helper once more
        let words = [0x03e0_8025, 0x3c19_8100, 0x3739_1000, 0x0320_f809, NOP, 0x3c19_8100, 0x3739_2000, 0x0320_f809, NOP, 0x2404_0001, 0x2405_0002, 0x3c19_8100, 0x3739_1000, 0x0320_f809, NOP, 0x0200_0008, NOP];
        let segments = [(extend(AT), words.iter().flat_map(|w: &u32| w.to_be_bytes()).collect())];
        let callees = HashMap::from([(extend(0x8100_1000), "helper".to_string())]);
        let signatures = HashMap::from([("helper".to_string(), Signature { params: vec![u32::MAX.into(); 3], result: 0, ..Signature::default() })]);
        let indirect = HashMap::new();
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry: extend(AT), body: extend(AT)..extend(AT) + 4 * words.len() as u64, callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, tails: &[], fp_moves: false, indirect: Some(&indirect), strlen: &[], keeping: &[physical(extend(0x8100_2000))] };
        let t = execute(&side, &Case { args: vec![], seed: 7, pointers: false, recorded: None }).unwrap();
        assert_eq!(t.calls[2].1, [Value::Word(1), Value::Word(2), Value::Unset]);
        // jr ra; nop keeps them; daddiu a2,a2,1, mfc0 t0,Status or a jal does not
        assert!(keeps_arguments(&[JR_RA, NOP]));
        assert!([0x64c6_0001, 0x4008_6000, 0x0c40_001b].iter().all(|&w| !keeps_arguments(&[w, JR_RA, NOP])));
    }

    #[test]
    fn a_pointer_result_is_memory_or_null() {
        let results = |few, calls| (0..64).map(move |n| found_pointer(few, calls, mix(7, n)));
        for (few, calls) in [(false, 1), (false, 20), (true, 20)] {
            assert!(results(few, calls).all(|p| p == 0 || p % 8 == 0 && (0x8020_0000..0x8021_0000).contains(&p)));
        }
        let nulls = |few, calls| results(few, calls).filter(|p| *p == 0).count();
        assert!((8..24).contains(&nulls(false, 1)) && (24..40).contains(&nulls(false, 20)) && nulls(true, 20) < 8);
    }

    #[test]
    fn a_callee_handed_the_last_byte_of_a_word_leaves_the_next_word_alone() {
        // move s0,ra; sw zero,0(sp); addiu a0,sp,-1; li t9,0x81001000; jalr t9; nop; lw v0,0(sp); jr s0
        let words = [0x03e0_8025, 0xafa0_0000, 0x27a4_ffff, 0x3c19_8100, 0x3739_1000, 0x0320_f809, NOP, 0x8fa2_0000, 0x0200_0008, NOP];
        assert!(matches!(run(&words, 0).end, End::Returned(0, _)));
    }

    #[test]
    fn a_routines_cached_address_is_the_pointer_to_it() {
        // move s0,ra; a0 = 0x9fc02000; li t9,0xbfc01000; jalr t9; nop; jr s0; nop
        let words = [0x03e0_8025, 0x3c04_9fc0, 0x3484_2000, 0x3c19_bfc0, 0x3739_1000, 0x0320_f809, NOP, 0x0200_0008, NOP];
        let segments = [(extend(AT), words.iter().flat_map(|w: &u32| w.to_be_bytes()).collect())];
        let callees = HashMap::from([(extend(0xbfc0_1000), "sink".to_string()), (extend(0xbfc0_2000), "out".to_string())]);
        let signatures = HashMap::from([("sink".to_string(), Signature { params: vec![u32::MAX.into()], result: 0, ..Signature::default() })]);
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry: extend(AT), body: extend(AT)..extend(AT) + 36, callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, tails: &[], fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
        let t = execute(&side, &Case { args: vec![], seed: 7, pointers: false, recorded: None }).unwrap();
        assert_eq!(t.calls[0].1, [Value::Word(0xbfc0_2000)]);
        // and the same word stored: sw a0,0x1000(zero) through KSEG0
        let words = [0x3c04_9fc0, 0x3484_2000, 0x3c01_8030, 0xac24_0000, JR_RA, NOP];
        let segments = [(extend(AT), words.iter().flat_map(|w: &u32| w.to_be_bytes()).collect())];
        let t = execute(&Side { segments: &segments, body: extend(AT)..extend(AT) + 24, ..side }, &Case { args: vec![], seed: 7, pointers: false, recorded: None }).unwrap();
        assert_eq!(t.ram.into_values().collect::<Vec<_>>(), 0xbfc0_2000_u32.to_be_bytes());
    }

    #[test]
    fn what_a_format_reads_is_compared_though_nothing_declares_it() {
        // move s0,ra; a0 = the format at +0x30; li a1,7; li t9,0x81001000; jalr t9; nop; jr s0; nop; "%d"
        let words = [0x03e0_8025, 0x3c04_8100, 0x3484_0030, 0x2405_0007, 0x3c19_8100, 0x3739_1000, 0x0320_f809, NOP, 0x0200_0008, NOP, NOP, NOP, 0x2564_0000];
        let segments = [(extend(AT), words.iter().flat_map(|w: &u32| w.to_be_bytes()).collect())];
        let callees = HashMap::from([(extend(0x8100_1000), "sprintf".to_string())]);
        let signatures = HashMap::from([("sprintf".to_string(), Signature { params: vec![u32::MAX.into()], result: 0, ..Signature::default() })]);
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry: extend(AT), body: extend(AT)..extend(AT) + 40, callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, tails: &[], fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
        let t = execute(&side, &Case { args: vec![], seed: 7, pointers: false, recorded: None }).unwrap();
        assert_eq!(t.calls[0].1, [Value::Text(b"%d".to_vec()), Value::Word(7)]);
    }

    #[test]
    fn a_load_through_uncached_space_is_an_access_even_if_nothing_uses_it() {
        // lui at,0xa070; lw zero,4(at); jr ra; nop
        let t = run(&[0x3c01_a070, 0x8c20_0004, JR_RA, NOP], 0);
        assert_eq!(t.uncached, BTreeSet::from([(0x0070_0004, 4)]));
        // the same through cached space is nobody's business
        assert!(run(&[0x3c01_8070, 0x8c20_0004, JR_RA, NOP], 0).uncached.is_empty());
    }

    #[test]
    fn a_stack_pointer_left_moved_at_an_exit_is_part_of_the_result() {
        // jr ra; move sp,a0: the rewrite of a routine that sets sp must set it too
        let original = run(&[JR_RA, 0x0080_e825], AT + 0x1000);
        assert_eq!(difference(&original, &run(&[JR_RA, NOP], AT + 0x1000), Abi::O32, 0), Some("stack pointer"));
        // move sp,a1; jr a0; nop: a tail jump on a new stack
        let target = AT + 0x2000;
        let jump = |words: &[u32]| run_case(words, &Case { args: vec![extend(target), extend(AT + 0x1000)], seed: 7, pointers: false, recorded: None });
        assert_eq!(difference(&jump(&[0x00a0_e825, 0x0080_0008, NOP]), &jump(&[0x0080_0008, NOP]), Abi::O32, 0), Some("stack pointer"));
        // a frame a routine takes and gives back is its own business
        assert_eq!(difference(&run(&[0x27bd_fff0, 0x27bd_0010, JR_RA, NOP], 0), &run(&[JR_RA, NOP], 0), Abi::O32, 0), None);
    }

    #[test]
    fn every_read_of_a_register_that_counts_is_an_effect() {
        // mfc0 v1,Count; mfc0 v1,Count; jr ra; nop
        let original = run(&[0x4003_4800, 0x4003_4800, JR_RA, NOP], 0);
        // into another register
        assert_eq!(difference(&original, &run(&[0x4005_4800, 0x4006_4800, JR_RA, NOP], 0), Abi::O32, 0), None);
        assert_eq!(difference(&original, &run(&[0x4003_4800, JR_RA, NOP], 0), Abi::O32, 0), Some("coprocessor effects"));
    }

    #[test]
    fn a_load_a_branch_likely_skips_is_no_access() {
        // lui at,0xa070; bnel zero,zero,+1; lbu v0,4(at); jr ra; nop
        let t = run(&[0x3c01_a070, 0x5400_0001, 0x9022_0004, JR_RA, NOP], 0);
        assert!(t.uncached.is_empty(), "{:?}", t.uncached);
    }

    #[test]
    fn a_rewrite_may_read_uncached_in_another_order_or_more_but_not_less() {
        // lui at,0xa070; lw zero,4(at); lw zero,8(at); jr ra; nop
        let original = run(&[0x3c01_a070, 0x8c20_0004, 0x8c20_0008, JR_RA, NOP], 0);
        let reordered = run(&[0x3c01_a070, 0x8c20_0008, 0x8c20_000c, 0x8c20_0004, JR_RA, NOP], 0);
        assert_eq!(difference(&original, &reordered, Abi::O32, 0), None);
        let fewer = run(&[0x3c01_a070, 0x8c20_0004, JR_RA, NOP], 0);
        assert_eq!(difference(&original, &fewer, Abi::O32, 0), Some("uncached reads"));
        assert_eq!(detail(&original, &fewer, "uncached reads"), "not read: 4 bytes at 700008");
    }

    #[test]
    fn a_print_routine_named_with_its_address_still_reads_a_format() {
        let args = [Value::Text(b"%d".to_vec()), Value::Word(1)];
        assert!(format_reads("sprintf_c00000001fc581b4", &args, Abi::O32).is_some());
        assert!(format_reads("printf_init", &args, Abi::O32).is_none());
        let mixed = [Value::Text(b"%c %d %llx".to_vec())];
        assert_eq!(format_reads("printf", &mixed, Abi::O32).unwrap().1, [0xff, 0xffff_ffff, u64::MAX]);
        let cpu = [Value::Text(b"CPU %C: %d %H %M %S".to_vec())];
        assert_eq!(format_reads("printf", &cpu, Abi::N64).unwrap().1, [0xffff_ffff, 0xffff, 0xffff, 0xffff]);
        // the PROM's %r, %R and %b each take a value and the table that names its bits
        let bits = [Value::Text(b"%r %8R %b %d".to_vec())];
        assert_eq!(format_reads("printf", &bits, Abi::O32).unwrap().1.len(), 7);
    }

    #[test]
    fn prom_hex_and_symbol_conversions_read_the_whole_register() {
        let args = [Value::Text(b"%y (%P) %lx %x".to_vec())];
        assert_eq!(format_reads("printf", &args, Abi::N64).unwrap().1, [u64::MAX, u64::MAX, u64::MAX, 0xffff_ffff]);
        assert_eq!(format_reads("printf", &args, Abi::O32).unwrap().1, [0xffff_ffff; 4]);
    }

    #[test]
    fn returns_v0() {
        // jr ra; addiu v0,a0,1
        assert!(matches!(run(&[JR_RA, 0x2482_0001], 41).end, End::Returned(42, _)));
    }

    #[test]
    fn a_store_to_ram_is_a_memory_write_and_one_to_a_device_an_access() {
        // sw a0,0(a1) through KSEG0 then KSEG1: lui at,0x8030; sw a0,0(at); lui at,0xb400; sw a0,4(at)
        let t = run(&[0x3c01_8030, 0xac24_0000, 0x3c01_b400, 0xac24_0004, JR_RA, NOP], 0x0102_0304);
        assert_eq!(t.ram.into_iter().collect::<Vec<_>>(), [(0x30_0000, 1), (0x30_0001, 2), (0x30_0002, 3), (0x30_0003, 4)]);
        assert_eq!(t.device, [Access { write: true, address: 0x1400_0004, size: 4, value: 0x0102_0304 }]);
    }

    #[test]
    fn two_reads_of_a_device_register_give_different_values() {
        // lui at,0xb400; lw v0,0(at); lw v1,0(at)
        let t = run(&[0x3c01_b400, 0x8c22_0000, 0x8c23_0000, JR_RA, NOP], 0);
        let End::Returned(a, b) = t.end else { panic!("{:?}", t.end) };
        assert_ne!(a, b);
        assert_eq!(t.device.iter().map(|d| d.value as u32).collect::<Vec<_>>(), [a as u32, b as u32]);
    }

    #[test]
    fn a_jump_out_of_the_routine_is_a_call_that_comes_back() {
        // addiu sp,-24; sw ra,16(sp); jal helper; addiu a0,a0,1; lw ra,16(sp); jr ra; addiu sp,24
        let t = run(&[0x27bd_ffe8, 0xafbf_0010, 0x0c40_0400, 0x2484_0001, 0x8fbf_0010, JR_RA, 0x27bd_0018], 4);
        assert_eq!(t.calls, [("helper".to_string(), vec![Value::Word(5)])]);
        assert!(matches!(t.end, End::Returned(..)), "{:?}", t.end);
        assert!(t.ram.is_empty(), "stack writes are private: {:?}", t.ram);
    }

    #[test]
    fn a_jump_to_a_shared_tail_runs_it() {
        // j tail; li v0,1; a routine between; tail: jr ra; addiu v0,v0,4
        let words: [u32; 6] = [0x0840_0004, 0x2402_0001, JR_RA, 0, JR_RA, 0x2442_0004];
        let segments = [(extend(AT), words.iter().flat_map(|w| w.to_be_bytes()).collect())];
        let (callees, signatures) = (HashMap::new(), HashMap::new());
        let tails = [extend(AT) + 16..extend(AT) + 24];
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry: extend(AT), body: extend(AT)..extend(AT) + 8, tails: &tails, callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
        let t = execute(&side, &Case { args: vec![], seed: 7, pointers: false, recorded: None }).unwrap();
        assert!(t.calls.is_empty() && matches!(t.end, End::Returned(5, _)), "{:?} {:?}", t.calls, t.end);
    }

    #[test]
    fn a_coprocessor_write_at_the_start_of_a_stubbed_routine_does_not_execute() {
        let words = [0x4084_e000, 0x4084_e800, JR_RA, NOP];
        let entry = extend(AT);
        let segments = [(entry, words.iter().flat_map(|w| w.to_be_bytes()).collect())];
        let callees = HashMap::from([(entry + 4, "helper".to_string())]);
        let signatures = HashMap::new();
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry, body: entry..entry + 4, tails: &[], callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
        let trace = execute(&side, &Case { args: vec![5], seed: 7, pointers: false, recorded: None }).unwrap();
        assert_eq!(trace.calls[0].0, "helper");
        assert_eq!(trace.privileged, [(0x4080_e000, 5)]);
    }

    #[test]
    fn a_first_touch_of_a_page_in_a_delay_slot_does_not_call_twice() {
        // addiu sp,-24; sw ra,16(sp); lui at,0x8030; jal helper; lw t0,0(at); lw ra,16(sp); jr ra; addiu sp,24
        let t = run(&[0x27bd_ffe8, 0xafbf_0010, 0x3c01_8030, 0x0c40_0400, 0x8c28_0000, 0x8fbf_0010, JR_RA, 0x27bd_0018], 0);
        assert_eq!(t.calls.len(), 1, "{:?}", t.calls);
        assert!(matches!(t.end, End::Returned(..)), "{:?}", t.end);
        // and a store: addiu sp,-24; sw ra,16(sp); jal helper; sw a0,28(sp)
        let t = run(&[0x27bd_ffe8, 0xafbf_0010, 0x0c40_0400, 0xafa4_1000, 0x8fbf_0010, JR_RA, 0x27bd_0018], 0);
        assert_eq!(t.calls.len(), 1, "{:?}", t.calls);
        assert!(matches!(t.end, End::Returned(..)), "{:?}", t.end);
    }

    #[test]
    fn a_loop_that_never_ends_stops_at_the_limit() {
        // b .; nop
        assert_eq!(run(&[0x1000_ffff, NOP], 0).end, End::Limit);
    }

    #[test]
    fn a_recorded_call_supplies_memory_devices_stack_arguments_and_what_callees_did() {
        let read = |calls, address, value| Read { calls, address, size: 4, value };
        let recorded = Recorded {
            routine: AT.into(),
            args: vec![0; 4],
            sp: 0x8120_0000,
            returned: None,
            reads: vec![read(0, 0x8030_0000, 10), read(0, 0xb400_0000, 20), read(0, 0x8120_0010, 40), read(1, 0x8030_0000, 80)],
            stack_writes: Vec::new(),
            returns: vec![(160, 0)],
        };
        // lui at,0x8030; lw t0,0(at); lui at,0xb400; lw t1,0(at); lw t2,16(sp)
        // addu s0,t0,t1; addu s0,s0,t2; addiu sp,-24; sw ra,16(sp); jal helper; nop
        // lui at,0x8030; lw t0,0(at); addu s0,s0,t0; addu v0,s0,v0; lw ra,16(sp); jr ra; addiu sp,24
        let words = [
            0x3c01_8030, 0x8c28_0000, 0x3c01_b400, 0x8c29_0000, 0x8faa_0010, 0x0109_8021, 0x020a_8021, 0x27bd_ffe8,
            0xafbf_0010, 0x0c40_0400, 0, 0x3c01_8030, 0x8c28_0000, 0x0208_8021, 0x0202_1021, 0x8fbf_0010, JR_RA, 0x27bd_0018,
        ];
        let recorded = recorded.extended(Abi::O32);
        let case = Case { args: recorded.args.clone(), seed: 7, pointers: false, recorded: Some(recorded) };
        // s0 is kept across the call, so the sum is every input once
        assert!(matches!(run_case(&words, &case).end, End::Returned(v, _) if v == 10 + 20 + 40 + 80 + 160));
    }

    #[test]
    fn a_stack_argument_read_after_a_callee_is_there_from_the_start() {
        let recorded = Recorded {
            routine: AT.into(),
            args: vec![0; 4],
            sp: 0x8120_0000,
            returned: None,
            reads: vec![Read { calls: 1, address: 0x8120_0010, size: 4, value: 40 }],
            stack_writes: Vec::new(),
            returns: Vec::new(),
        }
        .extended(Abi::O32);
        let case = Case { args: recorded.args.clone(), seed: 7, pointers: false, recorded: Some(recorded) };
        // lw v0,16(sp); jr ra; nop
        assert!(matches!(run_case(&[0x8fa2_0010, JR_RA, NOP], &case).end, End::Returned(40, _)));
    }

    #[test]
    fn an_argument_pointing_at_the_bottom_of_the_callers_frame_finds_what_was_there() {
        let recorded = Recorded {
            routine: extend(AT),
            args: vec![0xa800_0000_0120_0000, 0, 0, 0, 0, 0, 0, 0],
            sp: 0xa800_0000_0120_0000,
            returned: None,
            reads: vec![Read { calls: 0, address: 0xa800_0000_0120_0000, size: 8, value: 40 }],
            stack_writes: Vec::new(),
            returns: Vec::new(),
        };
        let case = Case { args: recorded.args.clone(), seed: 7, pointers: false, recorded: Some(recorded) };
        // ld v0,0(a0); jr ra; nop
        assert!(matches!(run_case_as(Abi::N64, &[0xdc82_0000, JR_RA, NOP], &case).end, End::Returned(40, _)));
    }

    #[test]
    fn a_64_bit_recording_is_replayed_at_its_own_addresses() {
        const UALIAS: u64 = 0x9200_0000_0100_0000;
        let read = |address, value| Read { calls: 0, address, size: 8, value };
        let recorded = Recorded {
            routine: extend(AT),
            args: vec![0xa800_0000_0030_0000, UALIAS, 0, 0, 0, 0, 0, 0],
            sp: 0xa800_0000_0120_0000,
            returned: None,
            reads: vec![read(0xa800_0000_0030_0000, 0x1_0000_0002), read(UALIAS, 0x20)],
            stack_writes: Vec::new(),
            returns: Vec::new(),
        };
        // ld t0,0(a0); ld t1,0(a1); jr ra; daddu v0,t0,t1
        let words = [0xdc88_0000, 0xdca9_0000, JR_RA, 0x0109_102d];
        let case = Case { args: recorded.args.clone(), seed: 7, pointers: false, recorded: Some(recorded) };
        assert!(matches!(run_case_as(Abi::N64, &words, &case).end, End::Returned(v, _) if v == 0x1_0000_0022));
    }

    #[test]
    fn a_recorded_callee_write_follows_the_buffer_in_this_frame() {
        let recorded = Recorded {
            routine: extend(AT),
            args: vec![0; 4],
            sp: 0x8120_0000,
            returned: Some(true),
            reads: vec![],
            stack_writes: vec![StackWrite { calls: 1, argument: 0, offset: 1, size: 1, value: 0x39 }],
            returns: vec![(0, 0)],
        };
        let case = Case { args: recorded.args.clone(), seed: 7, pointers: false, recorded: Some(recorded) };
        for offset in [4, 8] {
            let code = [0x27bd_ffe0, 0xafbf_0018, 0x0c40_0400, 0x27a4_0000 | offset, 0x93a2_0000 | (offset + 1), 0x8fbf_0018, JR_RA, 0x27bd_0020];
            assert!(matches!(run_case(&code, &case).end, End::Returned(0x39, _)));
        }
    }

    #[test]
    fn a_frame_slot_nothing_wrote_reads_as_zero() {
        // lw v0,-8(sp); jr ra; nop
        assert!(matches!(run(&[0x8fa2_fff8, JR_RA, NOP], 0).end, End::Returned(0, _)));
    }

    #[test]
    fn clearing_the_frame_is_not_a_call() {
        // move s0,ra; addiu a0,sp,-64; li a2,16; jal helper; li a1,0; jr s0
        let words = [0x03e0_8025, 0x27a4_ffc0, 0x2406_0010, 0x0c40_0400, 0x2405_0000, 0x0200_0008, NOP];
        let segments = [(extend(AT), words.iter().flat_map(|w: &u32| w.to_be_bytes()).collect())];
        let callees = HashMap::from([(extend(AT) + 0x1000, "memset".to_string())]);
        let signatures = HashMap::from([("memset".to_string(), Signature { params: vec![u32::MAX.into(); 3], result: 0, ..Signature::default() })]);
        let body = extend(AT)..extend(AT) + 4 * words.len() as u64;
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry: extend(AT), body, callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, tails: &[], fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
        assert!(execute(&side, &Case { args: vec![], seed: 7, pointers: false, recorded: None }).unwrap().calls.is_empty());
    }

    #[test]
    fn searches_return_pointers_into_the_strings_they_read() {
        // move s0,ra; jal search; nop; jr s0; nop
        let words = [0x03e0_8025, 0x0c40_0400, NOP, 0x0200_0008, NOP];
        let entry = extend(AT);
        let text = entry + 0x2000;
        let segments = [(entry, words.iter().flat_map(|w| w.to_be_bytes()).collect()), (text, b"tag/data\0foo\0".to_vec())];
        let body = entry..entry + 4 * words.len() as u64;
        for (name, needle, expected) in [
            ("index", b'/'.into(), text + 3), ("index", b'x'.into(), 0), ("index", 0, text + 8),
            ("find_nonzero_byte", b'/'.into(), text + 3), ("find_nonzero_byte", 0, 0),
            ("strstr", text + 4, text + 4), ("strstr", text + 9, 0), ("strstr", text + 8, text),
        ] {
            let callees = HashMap::from([(entry + 0x1000, name.to_owned())]);
            let signatures = HashMap::from([(name.to_owned(), Signature { params: vec![u64::MAX; 2], result: u64::MAX, pointer: true, signed_result: false })]);
            let side = Side { instructions: INSTRUCTIONS, abi: Abi::N64, segments: &segments, entry, body: body.clone(), tails: &[], callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
            let case = Case { args: vec![text, needle], seed: 7, pointers: false, recorded: None };
            let trace = execute(&side, &case).unwrap();
            assert!(matches!(trace.end, End::Returned(result, _) if result == expected));
            assert_eq!(trace.calls.len(), 1);
        }
    }

    #[test]
    fn a_prefix_replay_stops_after_every_kind_of_event_it_must_compare() {
        // Save ra, call a helper, read two device registers, and return.
        let words = [0x03e0_8025, 0x0c40_0400, NOP, 0x3c08_b400, 0x8d02_0000, 0x8d03_0004, 0x0200_0008, NOP];
        let entry = extend(AT);
        let segments = [(entry, words.iter().flat_map(|w: &u32| w.to_be_bytes()).collect())];
        let callees = HashMap::from([(entry + 0x1000, "helper".into())]);
        let signatures = HashMap::new();
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry, body: entry..entry + 4 * words.len() as u64,
            tails: &[], callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
        let case = Case { args: vec![], seed: 7, pointers: false, recorded: None };
        let mut prefix = execute(&side, &case).unwrap();
        assert_eq!((prefix.calls.len(), prefix.device.len()), (1, 2));
        prefix.device.truncate(1);
        prefix.end = End::Overran;
        let replay = execute_with_prefix(&side, &case, Some(&prefix)).unwrap();
        assert_eq!((replay.calls.len(), replay.device.len()), (1, 1));
        assert_eq!(replay.end, End::Limit);
        assert_eq!(prefix_difference(&prefix, &replay), None);
    }

    #[test]
    fn strlen_returns_the_length_of_the_string() {
        // move s0,ra; jal strlen; nop; jr s0; nop
        let words = [0x03e0_8025, 0x0c40_0400, NOP, 0x0200_0008, NOP];
        let entry = extend(AT);
        let segments = [(entry, words.iter().flat_map(|w: &u32| w.to_be_bytes()).collect()), (entry + 0x2000, b"disk \0".to_vec())];
        let (callees, signatures) = (HashMap::from([(entry + 0x1000, "fn_81001000".to_string())]), HashMap::new());
        let body = entry..entry + 4 * words.len() as u64;
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::O32, segments: &segments, entry, body, tails: &[], callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, fp_moves: false, indirect: None, strlen: &[entry + 0x1000], keeping: &[] };
        let trace = execute(&side, &Case { args: vec![entry + 0x2000], seed: 7, pointers: false, recorded: None }).unwrap();
        assert!(matches!(trace.end, End::Returned(5, _)), "{:?}", trace.end);
    }

    #[test]
    fn a_pointer_to_the_rewrite_code_is_kept_as_an_address() {
        // nop; move s0,ra; jal observe; nop; jr s0; nop
        let code = [NOP, 0x03e0_8025, 0x0c40_0400, NOP, 0x0200_0008, NOP];
        let entry = extend(AT);
        let text = entry + 0x2000;
        let segments = [(entry, code.iter().flat_map(|w| w.to_be_bytes()).collect()), (text, vec![0])];
        let callees = HashMap::from([(entry + 0x1000, "observe".to_string())]);
        let signatures = HashMap::from([("observe".to_string(), Signature { params: vec![u64::MAX], result: 0, ..Signature::default() })]);
        let body = entry..entry + 4 * code.len() as u64;
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::N64, segments: &segments, entry, body, tails: &[], callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
        for (argument, expected) in [(entry, Value::Word(entry)), (text, Value::Text(Vec::new()))] {
            let case = Case { args: vec![argument], seed: 7, pointers: false, recorded: None };
            let trace = execute(&side, &case).unwrap();
            assert_eq!(trace.calls[0].1, vec![expected]);
        }
    }

    #[test]
    fn a_format_says_how_many_of_a_printf_calls_arguments_count() {
        let text = |t: &str| Value::Text(t.as_bytes().to_vec());
        let trimmed = |name, mut args: Vec<Value>| {
            drop_unread(name, &mut args, Abi::O32);
            args.len()
        };
        let junk = Value::Word(7);
        assert_eq!(trimmed("sprintf", vec![Value::Stack, text("%c%%%*d"), junk.clone(), junk.clone(), junk.clone(), junk.clone()]), 5);
        assert_eq!(trimmed("kf_printf", vec![text("%llx\n"), junk.clone(), junk.clone()]), 2);
        // without a format to read, everything counts
        assert_eq!(trimmed("printf", vec![junk.clone(), junk.clone()]), 2);
        // a format that converts nothing still ends what counts
        assert_eq!(trimmed("sprintf", vec![Value::Stack, text("ver"), junk.clone(), junk.clone()]), 2);
        assert_eq!(trimmed("copy", vec![text("%d"), junk.clone(), junk]), 3);
    }

    fn wide(words: &[u32], a0: u64) -> Trace {
        let segments = [(HIGH, words.iter().flat_map(|w| w.to_be_bytes()).collect())];
        let callees = HashMap::from([(HIGH + 0x1000, "helper".to_string())]);
        let signatures = HashMap::from([("helper".to_string(), Signature { params: vec![u64::MAX], result: u64::MAX, ..Signature::default() })]);
        let body = HIGH..HIGH + 4 * words.len() as u64;
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::N64, segments: &segments, entry: HIGH, body, callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: 0, tails: &[], fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
        execute(&side, &Case { args: vec![a0], seed: 7, pointers: false, recorded: None }).unwrap()
    }

    #[test]
    fn a_mapped_64_bit_routine_calls_with_64_bit_arguments() {
        // daddiu sp,-16; sd ra,8(sp); jal helper; daddiu a0,a0,1; ld ra,8(sp); jr ra; daddiu sp,16
        let t = wide(&[0x67bd_fff0, 0xffbf_0008, 0x0ff0_0400, 0x6484_0001, 0xdfbf_0008, JR_RA, 0x67bd_0010], 0x1234_5678_9abc_def0);
        assert_eq!(t.calls, [("helper".to_string(), vec![Value::Word(0x1234_5678_9abc_def1)])]);
        assert!(matches!(t.end, End::Returned(..)), "{:?}", t.end);
    }

    #[test]
    fn the_global_pointer_is_the_one_the_image_builds_and_loads_go_through_it() {
        // lui gp,0xc000; dsll32 gp,gp,0; lui at,0x1fc0; daddu gp,gp,at; jr ra; lw v0,32(gp); two words of data
        let words = [0x3c1c_c000u32, 0x001c_e03c, 0x3c01_1fc0, 0x0381_e02d, JR_RA, 0x8f82_0020, 0, 0, 1234];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        // lui gp,0x1fc0; daddiu gp,gp,0x7ff0
        let built = [(HIGH, [0x3c1c_1fc0u32, 0x679c_7ff0].iter().flat_map(|w| w.to_be_bytes()).collect())];
        assert_eq!(global_pointer(&built), 0x1fc0_7ff0);
        let segments = [(HIGH, bytes)];
        let (callees, signatures) = (HashMap::new(), HashMap::new());
        let side = Side { instructions: INSTRUCTIONS, abi: Abi::N64, segments: &segments, entry: HIGH + 16, body: HIGH..HIGH + 24, callees: &callees, signatures: &signatures, cpu: Mips64CpuModel::R10000, little: None, gp: HIGH, tails: &[], fp_moves: false, indirect: None, strlen: &[], keeping: &[] };
        let end = execute(&side, &Case { args: Vec::new(), seed: 7, pointers: false, recorded: None }).unwrap().end;
        assert!(matches!(end, End::Returned(1234, _)), "{end:?}");
    }

    #[test]
    fn origin_io_space_is_a_device_and_cached_memory_is_not() {
        // lui at,0x9200; dsll32 at,at,0; lui v1,0x0100; daddu at,at,v1; sw a0,0(at)
        // lui at,0xa800; dsll32 at,at,0; sw a0,64(at)
        let t = wide(&[0x3c01_9200, 0x0001_083c, 0x3c03_0100, 0x0023_082d, 0xac24_0000, 0x3c01_a800, 0x0001_083c, 0xac24_0040, JR_RA, 0], 5);
        assert_eq!(t.device, [Access { write: true, address: ORIGIN_DEVICE | 1 << 40 | 0x0100_0000, size: 4, value: 5 }]);
        assert_eq!(t.ram.keys().copied().collect::<Vec<_>>(), [0x40, 0x41, 0x42, 0x43]);
    }

    #[test]
    fn differences_are_found() {
        let (a, b) = (run(&[JR_RA, 0x2482_0001], 1), run(&[JR_RA, 0x2482_0002], 1));
        assert_eq!(difference(&a, &b, Abi::O32, u32::MAX.into()), Some("return value"));
        assert_eq!(difference(&a, &b, Abi::O32, 0), None);
        assert_eq!(difference(&a, &a, Abi::O32, u32::MAX.into()), None);
    }
}
