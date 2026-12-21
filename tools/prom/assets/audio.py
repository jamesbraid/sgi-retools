"""Pure-stdlib audio extractor and synthesizer for SGI PROM boot, shutdown, and error chimes.

Supports 4-bit ADPCM (IP22 5.1, IP24, IP30), Karplus-Strong synthesis (IP22 5.3,
IP26, IP28, IP32), and Motorola DSP56001 4-voice wavetable synthesis (IP12, IP20).
"""
import hashlib
import io
import json
import math
import os
import struct
import wave
from dataclasses import dataclass

from . import AssetError

_F32 = struct.Struct('<f')
_BE_I32 = struct.Struct('>i')
_BE_U32 = struct.Struct('>I')
_BE_F32 = struct.Struct('>f')
_LE_I16_PAIR = struct.Struct('<h')

ADPCM_INDEX_TABLE = (-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8)
ADPCM_STEP_TABLE = (
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493, 10442,
    11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
)

DSP56K_NATIVE_RATE = 48000
DSP56K_SIG_BYTES = struct.pack('>3I', 0x0008f4be, 0x00000004, 0x000506ba)
DSP56K_SEQ_WORDS = 20
DSP56K_XY_WORDS = 160
DSP56K_FRAME_COUNT = 6
DSP56K_FRAME_PAIRS = 13
DSP56K_FRAME_WORDS = DSP56K_FRAME_PAIRS * 2
DSP56K_TABLE_BASE_ADDR = 0x1a

_KS_SCALE_BITS = struct.unpack('<f', struct.pack('<I', 0x30000000))[0]
_O2_DAC_GAIN = struct.unpack('<f', struct.pack('<f', 10.0 ** -0.375))[0]
_O2_LAYOUT = (
    ('boot', 'boot', 0x720, 7),
    ('shutdown', 'shutdown', 0x160, 5),
    ('tune-2', 'extra', 0x320, 6),
    ('tune-3', 'extra', 0x0a0, 6),
    ('tune-4', 'extra', 0x000, 5),
    ('tune-5', 'extra', 0x200, 5),
    ('tune-6', 'extra', 0x2a0, 4),
    ('tune-7', 'extra', 0x3e0, 5),
    ('tune-8', 'extra', 0x480, 7),
    ('tune-9', 'extra', 0x560, 7),
    ('tune-10', 'extra', 0x640, 7),
)


def _f32(x):
    return _F32.unpack(_F32.pack(x))[0]


def _i32(x):
    x &= 0xffffffff
    return x - 0x100000000 if x & 0x80000000 else x


def _clamp(v, lo, hi):
    return lo if v < lo else hi if v > hi else v


def _sign_extend_24(w):
    v = w & 0x00ffffff
    return v - 0x01000000 if v & 0x00800000 else v


def _round_half_away(v):
    mag = int(math.floor(abs(v) + 0.5))
    return mag if v >= 0.0 else -mag


def _pack_i16_le(samples):
    return struct.pack('<%dh' % len(samples), *samples)


def wav_bytes(samples, sample_rate, channels=1):
    """Encode signed 16-bit PCM samples into a little-endian RIFF/WAVE byte string."""
    buf = io.BytesIO()
    with wave.open(buf, 'wb') as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(_pack_i16_le(samples))
    return buf.getvalue()


def write_wav(path, samples, sample_rate, channels=1):
    data = wav_bytes(samples, sample_rate, channels=channels)
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)
    return data


def pcm_i16_sha256(samples):
    return hashlib.sha256(_pack_i16_le(samples)).hexdigest()


@dataclass(frozen=True)
class AdpcmStream:
    data_offset: int
    byte_len: int
    len_word_offset: int
    sample_count: int
    padded_sample_count: int


@dataclass(frozen=True)
class VoiceRow:
    n: int
    cnt: int
    off: int
    amp: float
    g: float
    a: float
    b: float
    c: float


@dataclass(frozen=True)
class TuneDescriptor:
    table_offset: int
    alloc_frames: int
    total_frames: int
    nvoices: int


@dataclass(frozen=True)
class Dsp56kFrame:
    phase_inc: tuple
    seg_slopes: tuple
    seg_durations: tuple

    @property
    def total_frames(self):
        return sum(self.seg_durations)


@dataclass(frozen=True)
class Dsp56kTables:
    program_offset: int
    table_offset: int
    sequences: tuple
    frames: tuple


@dataclass(frozen=True)
class TuneSpec:
    id: str
    kind: str
    method: str
    native_rate: int
    native_frames: int
    source_offset: int
    source: tuple


def find_adpcm_step_table(rom):
    """Locate the 89-entry big-endian ADPCM step table preceded by the 16-entry index table."""
    min_len = 0x40 + len(ADPCM_STEP_TABLE) * 4
    if len(rom) < min_len:
        return None
    needle = b'\x00\x00\x00\x07\x00\x00\x00\x08'
    pos = 0x40
    while True:
        sa = rom.find(needle, pos)
        if sa < 0:
            return None
        if sa % 4 == 0 and sa + len(ADPCM_STEP_TABLE) * 4 <= len(rom):
            steps_ok = all(
                _BE_I32.unpack_from(rom, sa + i * 4)[0] == ADPCM_STEP_TABLE[i]
                for i in range(len(ADPCM_STEP_TABLE))
            )
            ix_ok = all(
                _BE_I32.unpack_from(rom, sa - 0x40 + i * 4)[0] == ADPCM_INDEX_TABLE[i]
                for i in range(len(ADPCM_INDEX_TABLE))
            )
            if steps_ok and ix_ok:
                return sa
        pos = sa + (4 - (sa % 4)) if sa % 4 else sa + 4


def discover_adpcm_streams(rom, step_off, is_ip30=False):
    """Discover up to three chained ADPCM streams following the step table."""
    streams = []
    if is_ip30:
        cur = (step_off + len(ADPCM_STEP_TABLE) * 4 + 7) & ~7
        # Newer IP30 revisions place two 8-byte pointers ahead of the first stream.
        while cur + 8 <= len(rom) and rom[cur:cur + 4] == b'\xff\xff\xff\xff':
            cur += 8
    else:
        cur = step_off + 364

    for _ in range(3):
        if cur + 4 > len(rom) or rom[cur:cur + 4] == b'\xff\xff\xff\xff':
            break
        scan_start = (cur + 3) & ~3
        scan_end = min(cur + 120000, len(rom) - 4)
        found = None
        for o in range(scan_start, scan_end + 1, 4):
            n = _BE_U32.unpack_from(rom, o)[0]
            if 5000 <= n <= 100000:
                end_align4 = (cur + n + 3) & ~3
                end_align8 = (cur + n + 7) & ~7
                if end_align4 == o or (is_ip30 and end_align8 == o):
                    found = (o, n)
                    break
        if found is None:
            break
        len_word_offset, byte_len = found
        if cur + byte_len > len(rom):
            break
        sample_count = byte_len * 2
        padded = ((0x10000 + sample_count * 8) // 128) * 128 // 8 if is_ip30 else sample_count
        streams.append(AdpcmStream(cur, byte_len, len_word_offset, sample_count, padded))
        cur = ((len_word_offset + 4 + 7) & ~7) if is_ip30 else (len_word_offset + 4)
    return streams


def decode_adpcm_stream(rom, step_off, stream, mode='prom', pad_to_dma=False):
    """Decode a high-nibble-first 4-bit ADPCM stream into mono signed 16-bit PCM."""
    if step_off < 0x40 or step_off + len(ADPCM_STEP_TABLE) * 4 > len(rom):
        raise AssetError('ADPCM step table out of bounds')
    if stream.data_offset + stream.byte_len > len(rom):
        raise AssetError('ADPCM stream out of bounds')
    if mode not in ('prom', 'ima'):
        raise AssetError('unknown ADPCM mode: %s' % mode)

    ix = [_BE_I32.unpack_from(rom, step_off - 0x40 + i * 4)[0] for i in range(16)]
    steps = [_BE_I32.unpack_from(rom, step_off + i * 4)[0] for i in range(89)]
    pred = 0
    idx = 0
    step = steps[0]
    out = []
    prom_mode = mode == 'prom'

    for b in rom[stream.data_offset:stream.data_offset + stream.byte_len]:
        for code in (b >> 4, b & 0x0f):
            if prom_mode:
                d = (((code & 7) * step) >> 2) + (step >> 3)
            else:
                d = (step >> 3) + (step if code & 4 else 0) + ((step >> 1) if code & 2 else 0) + ((step >> 2) if code & 1 else 0)
            idx = _clamp(idx + ix[code], 0, 88)
            pred = pred - d if code & 8 else pred + d
            pred = _clamp(pred, -32768, 32767)
            step = steps[idx]
            out.append(pred)

    if pad_to_dma and len(out) < stream.padded_sample_count:
        out.extend([0] * (stream.padded_sample_count - len(out)))
    return out


def parse_ks_voice_row(rom, off):
    """Parse one 32-byte big-endian Karplus-Strong voice descriptor if in valid range."""
    if off + 32 > len(rom):
        return None
    n, cnt, start_off = _BE_U32.unpack_from(rom, off), _BE_U32.unpack_from(rom, off + 4), _BE_U32.unpack_from(rom, off + 8)
    n, cnt, start_off = n[0], cnt[0], start_off[0]
    amp = _BE_F32.unpack_from(rom, off + 12)[0]
    g = _BE_F32.unpack_from(rom, off + 16)[0]
    a = _BE_F32.unpack_from(rom, off + 20)[0]
    b = _BE_F32.unpack_from(rom, off + 24)[0]
    c = _BE_F32.unpack_from(rom, off + 28)[0]

    if not (8 <= n <= 600 and 10000 <= cnt <= 200000 and start_off < 400000):
        return None
    if not all(math.isfinite(v) for v in (amp, g, a, b, c)):
        return None
    if not (1.0 <= amp <= 100000.0 and 0.8 <= g <= 1.05):
        return None
    if not (0.0 <= a <= 1.0 and 0.0 <= b <= 1.0 and abs((a + b) - 1.0) < 0.1 and -1.0 <= c <= 1.0):
        return None
    return VoiceRow(n, cnt, start_off, amp, g, a, b, c)


def read_ks_voices(rom, off, count):
    voices = []
    for k in range(count):
        row = parse_ks_voice_row(rom, off + k * 32)
        if row is None:
            raise AssetError('invalid Karplus-Strong voice row at 0x%x' % (off + k * 32))
        voices.append(row)
    return voices


def find_ks_groups(rom, min_rows=4):
    """Find contiguous runs of at least min_rows valid 32-byte Karplus-Strong rows."""
    groups = []
    o = 0
    end = len(rom)
    while o + 32 <= end:
        if parse_ks_voice_row(rom, o) is not None:
            start = o
            count = 0
            while o + 32 <= end and parse_ks_voice_row(rom, o) is not None:
                count += 1
                o += 32
            if count >= min_rows:
                groups.append((start, count))
        else:
            o += 4
    return groups


def find_tune_descriptors(rom, expected_hi, expected_len):
    """Locate a contiguous array of expected_len 24-byte IP26/IP28 tune descriptors."""
    entry_bytes = 24
    need = expected_len * entry_bytes
    if len(rom) < need:
        return None
    for o in range(0, len(rom) - need + 1, 4):
        parsed = []
        ok = True
        for i in range(expected_len):
            eo = o + i * entry_bytes
            hi, lo, alloc, max_n, total, nv = struct.unpack_from('>6I', rom, eo)
            tab_off = lo & 0xfffff
            if (
                hi != expected_hi
                or not (4 <= nv <= 18)
                or not (40000 <= total <= 200000)
                or not (total <= alloc <= 250000)
                or not (8 <= max_n <= 600)
                or tab_off + nv * 32 > len(rom)
                or parse_ks_voice_row(rom, tab_off) is None
            ):
                ok = False
                break
            parsed.append(TuneDescriptor(tab_off, alloc, total, nv))
        if ok:
            return parsed
    return None


def _fill_ks_buffer(row, seed, seed_policy, reset_seed):
    pack = _F32.pack
    unpack = _F32.unpack
    scale = _KS_SCALE_BITS
    if seed_policy == 'reset':
        seed = reset_seed & 0xffffffff

    n = row.n
    buf = [0.0] * n
    keep = seed
    target_keep = n % 4

    for i in range(n):
        seed = (seed * 0x41c64e6d + 12345) & 0xffffffff
        # Arithmetic right shift by 1 matches the PROM's signed LCG update.
        seed = ((_i32(seed) >> 1) - 1) & 0xffffffff
        if seed_policy == 'keep_mod4' and i + 1 == target_keep:
            keep = seed
        sv = unpack(pack(float(_i32(seed))))[0]
        x = unpack(pack(unpack(pack(sv * scale))[0] - 0.5))[0]
        buf[i] = unpack(pack(x + x))[0]

    if seed_policy == 'keep_mod4':
        seed = keep

    tot = 0.0
    for v in buf:
        tot = unpack(pack(tot + v))[0]
    mean = unpack(pack(tot / unpack(pack(float(n)))[0]))[0]
    mx = 0.0
    for i in range(n):
        v = unpack(pack(buf[i] - mean))[0]
        buf[i] = v
        av = abs(v)
        if mx < av:
            mx = av
    sc = unpack(pack(row.amp / mx))[0]
    for i in range(n):
        buf[i] = unpack(pack(buf[i] * sc))[0]
    return buf, seed


def _run_ks_voices(voices, seed_policy, initial_seed, emit):
    pack = _F32.pack
    unpack = _F32.unpack
    seed = initial_seed & 0xffffffff
    for row in voices:
        buf, seed = _fill_ks_buffer(row, seed, seed_policy, initial_seed)
        n = row.n
        a, b, c, g = row.a, row.b, row.c, row.g
        prev_x = 0.0
        y = 0.0
        prev_f2 = 0.0
        idx = 0
        base_off = row.off
        for step in range(row.cnt):
            x0 = buf[idx]
            bx = unpack(pack(b * x0))[0]
            ap = unpack(pack(a * prev_x))[0]
            t = unpack(pack(bx + ap))[0]
            f2 = unpack(pack(t * g))[0]
            f10 = unpack(pack(c * f2))[0]
            f6 = unpack(pack(c * y))[0]
            y = unpack(pack(unpack(pack(f10 + prev_f2))[0] - f6))[0]
            emit(base_off, step, int(x0))
            buf[idx] = y
            prev_x = x0
            prev_f2 = f2
            idx += 1
            if idx >= n:
                idx = 0


def synthesize_ks_hal2(voices, total_frames, alloc_frames, seed_policy='carry', initial_seed=0):
    """Synthesize a mono HAL2 Karplus-Strong tune (IP22 5.3, IP26, IP28)."""
    acc = [0] * max(alloc_frames, total_frames)
    acc_len = len(acc)

    def emit(base_off, step, iv):
        pos = base_off + step
        if pos < acc_len:
            acc[pos] += iv << 8

    _run_ks_voices(voices, seed_policy, initial_seed, emit)
    out = []
    for v in acc[:total_frames]:
        s = (v >> 8) & 0xffff
        out.append(s - 0x10000 if s & 0x8000 else s)
    return out


def synthesize_ks_o2_stereo(voices, words, initial_seed=0x810443f0, apply_dac_gain=True):
    """Synthesize an interleaved stereo O2 (IP32) Karplus-Strong tune."""
    nw = ((words * 4 + 63) & ~63) // 4
    acc = [0] * nw

    def emit(base_word, step, iv):
        w = base_word + 2 * step
        if w < nw:
            shifted = iv << 8
            acc[w] += shifted
            if w + 1 < nw:
                acc[w + 1] += shifted

    _run_ks_voices(voices, 'keep_mod4', initial_seed, emit)
    gain = _O2_DAC_GAIN
    out = []
    for wd in acc:
        half = _clamp(_i32(wd) >> 8, -32768, 32767)
        if apply_dac_gain:
            scaled = _f32(float(half) * gain)
            out.append(_clamp(_round_half_away(scaled), -32768, 32767))
        else:
            out.append(half)
    return out


def stereo_to_mono(samples):
    return [int((samples[i] + samples[i + 1]) / 2) for i in range(0, len(samples) - 1, 2)]


def find_dsp56k_tables(rom):
    """Locate the DSP56001 chime program, sequence vectors, and X/Y chord frames."""
    sig_off = rom.find(DSP56K_SIG_BYTES)
    if sig_off < 0:
        return None
    max_scan = min(sig_off + 2048, len(rom) - (DSP56K_SEQ_WORDS + DSP56K_XY_WORDS) * 4)
    seq_off = None
    for off in range(sig_off, max_scan + 1, 4):
        if _BE_U32.unpack_from(rom, off)[0] == 0x0000000c and _BE_U32.unpack_from(rom, off + 4)[0] == 0x00000100:
            seq_off = off
            break
    if seq_off is None:
        return None

    xy_off = seq_off + DSP56K_SEQ_WORDS * 4
    seq_words = [_sign_extend_24(_BE_U32.unpack_from(rom, seq_off + i * 4)[0]) for i in range(DSP56K_SEQ_WORDS)]

    seq_starts = [5, 11, 17]
    s_idx = 0
    cursor = 5
    while cursor < DSP56K_SEQ_WORDS and s_idx < 3:
        seq_starts[s_idx] = cursor
        while cursor < DSP56K_SEQ_WORDS and seq_words[cursor] >= 0:
            cursor += 1
        cursor += 1
        s_idx += 1

    sequences = []
    for start in seq_starts:
        seq = []
        i = start
        while i < DSP56K_SEQ_WORDS and seq_words[i] >= 0:
            rel = seq_words[i] - DSP56K_TABLE_BASE_ADDR
            if rel < 0 or rel % DSP56K_FRAME_PAIRS != 0:
                return None
            frame_idx = rel // DSP56K_FRAME_PAIRS
            if frame_idx >= DSP56K_FRAME_COUNT:
                return None
            seq.append(frame_idx)
            i += 1
        if not seq:
            return None
        sequences.append(tuple(seq))

    frames = []
    for f in range(DSP56K_FRAME_COUNT):
        base = xy_off + f * DSP56K_FRAME_WORDS * 4
        phase_inc = []
        for v in range(4):
            hi = _BE_U32.unpack_from(rom, base + (v * 2) * 4)[0] & 0x00ffffff
            lo = _BE_U32.unpack_from(rom, base + (v * 2 + 1) * 4)[0] & 0x00ffffff
            phase_inc.append((hi << 24) | lo)
        seg_slopes = []
        seg_durations = []
        for e in range(3):
            e_base = base + (8 + e * 6) * 4
            slopes = tuple(_sign_extend_24(_BE_U32.unpack_from(rom, e_base + v * 4)[0]) for v in range(4))
            dur = _BE_U32.unpack_from(rom, e_base + 5 * 4)[0] & 0x00ffffff
            seg_slopes.append(slopes)
            seg_durations.append(dur)
        frames.append(Dsp56kFrame(tuple(phase_inc), tuple(seg_slopes), tuple(seg_durations)))

    return Dsp56kTables(sig_off, seq_off, tuple(sequences), tuple(frames))


def synthesize_dsp56k_sequence(tables, seq_idx):
    """Synthesize a DSP56001 sequence as 48 kHz mono 16-bit PCM."""
    sine = [math.sin(math.tau * i / 256.0) for i in range(256)]
    out = []
    phases = [0.0, 0.0, 0.0, 0.0]

    for frame_idx in tables.sequences[seq_idx]:
        frame = tables.frames[frame_idx]
        env = [0, 0, 0, 0]
        cps = [p / 4294967296.0 for p in frame.phase_inc]
        for seg in range(3):
            dur = frame.seg_durations[seg]
            slopes = frame.seg_slopes[seg]
            for _ in range(dur):
                total = 0.0
                for v in range(4):
                    ev = env[v] + slopes[v]
                    if ev < 0:
                        ev = 0
                    env[v] = ev
                    amp = ev / 8388608.0
                    pos = phases[v] * 256.0
                    idx0 = int(pos) & 255
                    idx1 = (idx0 + 1) & 255
                    frac = pos - math.floor(pos)
                    wave_val = sine[idx0] + (sine[idx1] - sine[idx0]) * frac
                    total += amp * wave_val
                    np = phases[v] + cps[v]
                    phases[v] = np - math.floor(np)
                scaled = _clamp(int(round(total * 16384.0)), -32768, 32767)
                out.append(scaled)
    return out


def resample_catmull_rom(pcm, in_rate, out_rate):
    """Resample mono signed 16-bit PCM using float32 Catmull-Rom cubic interpolation."""
    if in_rate == out_rate or not pcm:
        return list(pcm)
    out_rate_f = _f32(float(out_rate))
    h0 = h1 = h2 = h3 = 0.0
    acc = 0
    out = []
    pack = _F32.pack
    unpack = _F32.unpack
    for sample in pcm:
        h0, h1, h2, h3 = h1, h2, h3, unpack(pack(float(sample)))[0]
        while acc < out_rate:
            t = unpack(pack(unpack(pack(float(acc)))[0] / out_rate_f))[0]
            t2 = unpack(pack(t * t))[0]
            t3 = unpack(pack(t2 * t))[0]
            c0 = unpack(pack(2.0 * h1))[0]
            c1 = unpack(pack(unpack(pack(h2 - h0))[0] * t))[0]
            c2a = unpack(pack(unpack(pack(2.0 * h0))[0] - unpack(pack(5.0 * h1))[0]))[0]
            c2b = unpack(pack(c2a + unpack(pack(4.0 * h2))[0]))[0]
            c2 = unpack(pack(unpack(pack(c2b - h3))[0] * t2))[0]
            c3a = unpack(pack(unpack(pack(3.0 * h1))[0] - h0))[0]
            c3b = unpack(pack(c3a - unpack(pack(3.0 * h2))[0]))[0]
            c3 = unpack(pack(unpack(pack(c3b + h3))[0] * t3))[0]
            v = unpack(pack(0.5 * unpack(pack(unpack(pack(unpack(pack(c0 + c1))[0] + c2))[0] + c3))[0]))[0]
            out.append(_clamp(_round_half_away(v), -32768, 32767))
            acc += in_rate
        acc -= out_rate
    return out


def _find_ascii(buf, prefix, min_len=12, max_len=120):
    out = []
    pos = 0
    plen = len(prefix)
    while True:
        start = buf.find(prefix, pos)
        if start < 0:
            break
        end = start
        limit = min(len(buf), start + max_len)
        while end < limit and 0x20 <= buf[end] <= 0x7e:
            end += 1
        if end - start >= min_len:
            s = buf[start:end].decode('ascii', 'ignore').strip()
            if s and s not in out:
                out.append(s)
        pos = start + plen
    return out


def extract_banners(rom):
    banners = []
    for prefix in (
        b'SGI Version ',
        b'IRIX 6.5.x IP32prom',
        b'IRIX 6.3 IP32prom',
        b'IP32 PROM release ',
        b'Version 4D1-',
        b'PROM IP6 ',
    ):
        for s in _find_ascii(rom, prefix, 12, 120):
            if s not in banners:
                banners.append(s)
    for s in _find_ascii(rom, b'VERSION ', 10, 32):
        if len(s) > 8 and chr(s[8:9].encode('ascii')[0]).isdigit() and s not in banners:
            banners.append(s)
    return banners


def detect_family(rom, banners=None, catalog_row=None):
    """Detect SGI PROM family from catalog row, banner strings, or embedded markers."""
    if catalog_row and catalog_row.get('board'):
        board = str(catalog_row['board']).upper()
        for fam in ('IP35', 'IP32', 'IP30', 'IP28', 'IP26', 'IP24', 'IP22', 'IP20', 'IP17', 'IP15', 'IP12', 'IP6'):
            if fam in board:
                return fam
    if banners is None:
        banners = extract_banners(rom)
    joined = ' '.join(banners)
    for fam in ('IP35', 'IP32', 'IP30', 'IP28', 'IP26', 'IP24', 'IP22', 'IP20', 'IP17', 'IP15', 'IP12', 'IP6'):
        if fam in joined:
            return fam
    if 'LG1/GR2' in joined or 'GR1/GR2/LG1' in joined:
        return 'IP12'
    if b'IP32' in rom:
        return 'IP32'
    return None


def pick_primary_banner(banners, family):
    if not banners:
        return None
    if family == 'IP30' and len(banners) > 1:
        for b in banners:
            if 'Rev 4.17' in b or 'Rev 4.16' in b:
                return b
        return banners[-1]
    if family == 'IP32':
        for b in banners:
            if b.startswith('VERSION '):
                return b
    if family == 'IP6':
        for b in banners:
            if 'PROM IP6' in b:
                return b
    return banners[0]


def extract_revision(banner, catalog_row=None):
    if catalog_row and catalog_row.get('version'):
        ver = str(catalog_row['version'])
        if catalog_row.get('rev'):
            return '%s rev %s' % (ver, catalog_row['rev'])
        return ver
    if not banner:
        return None
    if banner.startswith('SGI Version '):
        rest = banner[len('SGI Version '):]
        cuts = [rest.find(tag) for tag in (' IP', ' R4X00', ' GR', ' LG') if rest.find(tag) >= 0]
        if cuts:
            rest = rest[:min(cuts)]
        return rest.strip().rstrip(',').strip() or None
    if banner.startswith('VERSION '):
        parts = banner[len('VERSION '):].split()
        return parts[0] if parts else None
    if 'IP32PROM-' in banner:
        return banner[banner.find('IP32PROM-'):]
    if banner.startswith('Version '):
        return banner[len('Version '):]
    return None


def _discover_ip22_synth_tunes(groups):
    g = next((x for x in groups if x[1] >= 30), None)
    if g is None:
        return None
    base = g[0]
    specs = (
        ('boot', 'boot', base, 7, 85000, 124200),
        ('shutdown', 'shutdown', base + 7 * 32, 5, 80000, 120200),
        ('error', 'error', base + 12 * 32, 18, 132300, 132300),
    )
    return [
        TuneSpec(tid, kind, 'Karplus-Strong (HAL2)', 44100, total, off, ('ks_hal2', off, nv, total, alloc, 'carry', 0))
        for tid, kind, off, nv, total, alloc in specs
    ]


def _append_bad_graphics(rom, groups, tunes):
    g = next((x for x in groups if x[1] >= 61), None)
    if g is None:
        return
    err_off = g[0] + (g[1] - 18) * 32
    try:
        read_ks_voices(rom, err_off, 18)
    except AssetError:
        return
    tunes.append(
        TuneSpec(
            'error', 'error', 'Karplus-Strong (HAL2)', 44100, 132300, err_off,
            ('ks_hal2', err_off, 18, 132300, 132300, 'reset', 0x41c60000),
        )
    )


def _discover_ip26_tunes(rom, groups):
    descs = find_tune_descriptors(rom, 0x98000000, 6)
    if descs is None:
        return None
    ids = ('boot-1', 'boot-2', 'boot-3', 'stop-1', 'stop-2', 'stop-3')
    tunes = []
    for i, d in enumerate(descs):
        kind = 'boot' if i < 3 else 'shutdown'
        tunes.append(
            TuneSpec(
                ids[i], kind, 'Karplus-Strong (HAL2)', 44100, d.total_frames, d.table_offset,
                ('ks_hal2', d.table_offset, d.nvoices, d.total_frames, d.alloc_frames, 'reset', 0x41c60000),
            )
        )
    _append_bad_graphics(rom, groups, tunes)
    return tunes


def _discover_ip28_tunes(rom, groups):
    descs = find_tune_descriptors(rom, 0xffffffff, 8)
    if descs is None:
        return None
    ids = ('boot-1', 'boot-2', 'boot-3', 'boot-4', 'stop-1', 'stop-2', 'stop-3', 'stop-4')
    tunes = []
    for i, d in enumerate(descs):
        kind = 'boot' if i < 4 else 'shutdown'
        tunes.append(
            TuneSpec(
                ids[i], kind, 'Karplus-Strong (HAL2)', 44100, d.total_frames, d.table_offset,
                ('ks_hal2', d.table_offset, d.nvoices, d.total_frames, d.alloc_frames, 'reset', 0x41c60000),
            )
        )
    _append_bad_graphics(rom, groups, tunes)
    return tunes


def _discover_ip32_tunes(rom, groups):
    g = next((x for x in groups if x[1] == 64), None)
    if g is None:
        return None
    base = g[0]
    tunes = []
    for tid, kind, rel, nv in _O2_LAYOUT:
        off = base + rel
        try:
            voices = read_ks_voices(rom, off, nv)
        except AssetError:
            return None
        last = voices[-1]
        words = last.off + last.cnt
        nw = ((words * 4 + 63) & ~63) // 4
        stereo_frames = nw // 2
        tunes.append(
            TuneSpec(
                tid, kind, 'Karplus-Strong (O2)', 34000, stereo_frames, off,
                ('ks_o2', off, nv, words, 0x810443f0, True),
            )
        )
    return tunes


def discover_tunes(rom, family=None):
    """Discover all extractable/synthesizable chimes in a normalized big-endian PROM image."""
    step_off = find_adpcm_step_table(rom)
    if step_off is not None:
        is_ip30 = family == 'IP30'
        streams = discover_adpcm_streams(rom, step_off, is_ip30=is_ip30)
        if streams:
            native_rate = 32000 if is_ip30 else 44100
            names = ('boot', 'shutdown', 'error')
            tunes = []
            for i, stream in enumerate(streams):
                tid = names[i] if i < len(names) else 'extra-%d' % i
                kind = names[i] if i < len(names) else 'extra'
                frames = stream.padded_sample_count if is_ip30 else stream.sample_count
                tunes.append(
                    TuneSpec(
                        tid, kind, '4-bit ADPCM', native_rate, frames, stream.data_offset,
                        ('adpcm', step_off, stream, is_ip30),
                    )
                )
            return '4-bit IMA-style ADPCM', tunes

    groups = find_ks_groups(rom, min_rows=4)
    if groups:
        if family == 'IP32':
            tunes = _discover_ip32_tunes(rom, groups)
            if tunes:
                return 'Karplus-Strong (O2 34 kHz)', tunes
        if family == 'IP28':
            tunes = _discover_ip28_tunes(rom, groups)
            if tunes:
                return 'Karplus-Strong (HAL2 44.1 kHz, 4 selectable)', tunes
        if family == 'IP26':
            tunes = _discover_ip26_tunes(rom, groups)
            if tunes:
                return 'Karplus-Strong (HAL2 44.1 kHz, 3 selectable)', tunes
        if family is None:
            for probe, label in (
                (_discover_ip32_tunes, 'Karplus-Strong (O2 34 kHz)'),
                (_discover_ip28_tunes, 'Karplus-Strong (HAL2 44.1 kHz, 4 selectable)'),
                (_discover_ip26_tunes, 'Karplus-Strong (HAL2 44.1 kHz, 3 selectable)'),
            ):
                tunes = probe(rom, groups)
                if tunes:
                    return label, tunes
        tunes = _discover_ip22_synth_tunes(groups)
        if tunes:
            return 'Karplus-Strong (HAL2 44.1 kHz)', tunes

    if family in ('IP12', 'IP20', None):
        tables = find_dsp56k_tables(rom)
        if tables is not None:
            names = ('boot', 'shutdown', 'error')
            tunes = [
                TuneSpec(
                    names[i], names[i], 'DSP56001 wavetable synth', DSP56K_NATIVE_RATE,
                    sum(tables.frames[fi].total_frames for fi in tables.sequences[i]),
                    tables.table_offset, ('dsp56k', tables, i),
                )
                for i in range(3)
            ]
            return 'DSP56001 wavetable synth (48 kHz)', tunes

    return None, []


def render_tune(rom, spec, adpcm_mode='prom', pad_ip30=False, target_rate=None, stereo_o2=False):
    """Render one TuneSpec into (samples, sample_rate, channels)."""
    tag = spec.source[0]
    channels = 1
    if tag == 'adpcm':
        _, step_off, stream, is_ip30 = spec.source
        samples = decode_adpcm_stream(rom, step_off, stream, mode=adpcm_mode, pad_to_dma=is_ip30 and pad_ip30)
    elif tag == 'ks_hal2':
        _, off, nv, total, alloc, policy, seed = spec.source
        voices = read_ks_voices(rom, off, nv)
        samples = synthesize_ks_hal2(voices, total, alloc, seed_policy=policy, initial_seed=seed)
    elif tag == 'ks_o2':
        _, off, nv, words, seed, gain = spec.source
        voices = read_ks_voices(rom, off, nv)
        raw = synthesize_ks_o2_stereo(voices, words, initial_seed=seed, apply_dac_gain=gain)
        if stereo_o2:
            samples = raw
            channels = 2
        else:
            samples = stereo_to_mono(raw)
    elif tag == 'dsp56k':
        _, tables, seq_idx = spec.source
        samples = synthesize_dsp56k_sequence(tables, seq_idx)
    else:
        raise AssetError('unknown tune source: %s' % tag)

    rate = spec.native_rate
    if target_rate and target_rate != rate and channels == 1:
        samples = resample_catmull_rom(samples, rate, target_rate)
        rate = target_rate
    return samples, rate, channels


def _select_segment(analysis):
    if 'ip32-flash' in analysis.containers:
        seg = next((s for s in analysis.segments if s.name == 'firmware'), None)
        if seg is None:
            raise AssetError('the O2 flash has no firmware segment')
        return seg
    if not analysis.segments:
        raise AssetError('image has no segments')
    return analysis.segments[0]


def extract(analysis, out, *, catalog_row=None, adpcm_mode='prom', pad_ip30=False, target_rate=None, stereo_o2=False):
    """Extract or synthesize all chimes under out/audio and write out/audio/chimes.json."""
    if analysis.byte_order != 'big':
        raise AssetError('no audio reader for byte order %s' % analysis.byte_order)
    seg = _select_segment(analysis)
    rom = seg.data
    banners = extract_banners(rom)
    family = detect_family(rom, banners=banners, catalog_row=catalog_row)
    banner = pick_primary_banner(banners, family)
    revision = extract_revision(banner, catalog_row=catalog_row)

    method, tunes = discover_tunes(rom, family=family)
    if not tunes:
        raise AssetError('no extractable audio chimes found for %s' % (family or 'image'))

    audio_dir = os.path.join(out, 'audio')
    os.makedirs(audio_dir, exist_ok=True)
    chimes = []
    for spec in tunes:
        samples, rate, channels = render_tune(
            rom, spec, adpcm_mode=adpcm_mode, pad_ip30=pad_ip30,
            target_rate=target_rate, stereo_o2=stereo_o2,
        )
        rel = 'audio/%s.wav' % spec.id
        data = write_wav(os.path.join(out, rel), samples, rate, channels=channels)
        sample_count = len(samples) // channels
        chimes.append({
            'id': spec.id,
            'kind': spec.kind,
            'file': rel,
            'sha256': hashlib.sha256(data).hexdigest(),
            'pcm_sha256': pcm_i16_sha256(samples),
            'sample_rate': rate,
            'channels': channels,
            'sample_count': sample_count,
            'duration_secs': round(sample_count / float(rate), 6),
            'method': spec.method,
            'family': family,
            'version': revision,
            'source_offset': '0x%x' % spec.source_offset,
        })

    manifest = {
        'format': 'promkit-chimes',
        'version': 1,
        'image': {
            'sha256': analysis.sha256,
            'family': family,
            'version': revision,
            'banner': banner,
            'segment': seg.name,
        },
        'method': method,
        'chimes': chimes,
    }
    manifest_path = os.path.join(audio_dir, 'chimes.json')
    with open(manifest_path, 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2)
        f.write('\n')
    return manifest_path, manifest
