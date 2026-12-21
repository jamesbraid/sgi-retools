#!/usr/bin/env python3
"""Synthetic unit tests for the PROM audio extractor and synthesizer (no SGI bytes).

Run: python3 tools/prom/tests/test_assets_audio.py
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
import wave

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from prom import cli  # noqa: E402
from prom.assets import AssetError, audio  # noqa: E402


def _build_adpcm_rom(streams, is_ip30=False, prefix=b''):
    buf = bytearray(prefix)
    while len(buf) < 0x100:
        buf.append(0)
    # Include a big-endian MIPS jr $ra so analyze() detects big byte order.
    buf[0xf0:0xf4] = b'\x03\xe0\x00\x08'
    for v in audio.ADPCM_INDEX_TABLE:
        buf += struct.pack('>i', v)
    step_off = len(buf)
    for v in audio.ADPCM_STEP_TABLE:
        buf += struct.pack('>i', v)
    if is_ip30:
        while len(buf) % 8:
            buf.append(0)
    else:
        while len(buf) < step_off + 364:
            buf.append(0)
    for s in streams:
        buf += s
        align = 8 if is_ip30 else 4
        while len(buf) % align:
            buf.append(0)
        buf += struct.pack('>I', len(s))
        if is_ip30:
            while len(buf) % 8:
                buf.append(0)
    buf += b'\xff' * 16
    return bytes(buf), step_off


def _pack_voice(n=64, cnt=12000, off=0, amp=10000.0, g=0.99, a=0.5, b=0.5, c=0.25):
    return struct.pack('>IIIfffff', n, cnt, off, amp, g, a, b, c)


def _build_dsp56k_rom():
    buf = bytearray(0x100)
    buf[0xf0:0xf4] = b'\x03\xe0\x00\x08'
    buf += audio.DSP56K_SIG_BYTES
    buf += b'\x00' * 16
    seq_words = [
        0x0000000c, 0x00000100, 0, 0, 0,
        0x1a, 0x1a + 13, 0xffffffff,
        0x1a + 26, 0xffffffff,
        0x1a + 39, 0x1a + 52, 0xffffffff,
    ]
    seq_words += [0] * (audio.DSP56K_SEQ_WORDS - len(seq_words))
    for w in seq_words:
        buf += struct.pack('>I', w & 0xffffffff)
    for f in range(audio.DSP56K_FRAME_COUNT):
        phase = 0x00010000 * (f + 1)
        words = [
            0, phase,
            0, phase * 2,
            0, 0,
            0, 0,
            # seg 0: attack
            0x040000, 0x020000, 0, 0, 0, 16,
            # seg 1: sustain
            0, 0, 0, 0, 0, 24,
            # seg 2: release (negative 24-bit slopes)
            0xfc0000, 0xfe0000, 0, 0, 0, 16,
        ]
        for w in words:
            buf += struct.pack('>I', w & 0xffffffff)
    buf += b'\x00' * (audio.DSP56K_XY_WORDS * 4)
    return bytes(buf)


class WavWriterTests(unittest.TestCase):
    def test_wav_roundtrip(self):
        samples = [0, 1000, -1000, 32767, -32768]
        raw = audio.wav_bytes(samples, 44100, channels=1)
        with wave.open(io.BytesIO(raw), 'rb') as wf:
            self.assertEqual(wf.getnchannels(), 1)
            self.assertEqual(wf.getsampwidth(), 2)
            self.assertEqual(wf.getframerate(), 44100)
            self.assertEqual(wf.getnframes(), len(samples))
            got = struct.unpack('<%dh' % len(samples), wf.readframes(len(samples)))
            self.assertEqual(list(got), samples)

    def test_stereo_to_mono(self):
        self.assertEqual(audio.stereo_to_mono([100, 100, -200, -100, 300, 300]), [100, -150, 300])


class AdpcmTests(unittest.TestCase):
    def test_find_discover_and_decode_both_modes(self):
        payload = bytes([0x12, 0x9a, 0x34, 0xbc]) * 1300
        rom, step_off = _build_adpcm_rom([payload], is_ip30=False)
        self.assertEqual(audio.find_adpcm_step_table(rom), step_off)
        streams = audio.discover_adpcm_streams(rom, step_off, is_ip30=False)
        self.assertEqual(len(streams), 1)
        self.assertEqual(streams[0].byte_len, len(payload))
        self.assertEqual(streams[0].sample_count, len(payload) * 2)

        prom_pcm = audio.decode_adpcm_stream(rom, step_off, streams[0], mode='prom')
        ima_pcm = audio.decode_adpcm_stream(rom, step_off, streams[0], mode='ima')
        self.assertEqual(len(prom_pcm), len(payload) * 2)
        self.assertEqual(len(ima_pcm), len(payload) * 2)
        self.assertTrue(all(-32768 <= s <= 32767 for s in prom_pcm))
        self.assertNotEqual(prom_pcm, ima_pcm)

    def test_ip30_padding_and_alignment(self):
        payload = bytes([0x5d]) * 5000
        rom, step_off = _build_adpcm_rom([payload], is_ip30=True)
        streams = audio.discover_adpcm_streams(rom, step_off, is_ip30=True)
        self.assertEqual(len(streams), 1)
        self.assertGreaterEqual(streams[0].padded_sample_count, streams[0].sample_count)
        pcm = audio.decode_adpcm_stream(rom, step_off, streams[0], pad_to_dma=True)
        self.assertEqual(len(pcm), streams[0].padded_sample_count)
        self.assertEqual(pcm[-1], 0)

    def test_invalid_mode_raises(self):
        payload = bytes([0x11]) * 5000
        rom, step_off = _build_adpcm_rom([payload])
        stream = audio.discover_adpcm_streams(rom, step_off)[0]
        with self.assertRaises(AssetError):
            audio.decode_adpcm_stream(rom, step_off, stream, mode='bogus')


class KarplusStrongTests(unittest.TestCase):
    def test_parse_and_find_groups(self):
        row = _pack_voice(n=60, cnt=12000, off=0)
        rom = b'\x00' * 16 + row * 5 + b'\xff' * 16
        groups = audio.find_ks_groups(rom, min_rows=4)
        self.assertEqual(groups, [(16, 5)])
        voices = audio.read_ks_voices(rom, 16, 5)
        self.assertEqual(len(voices), 5)
        self.assertEqual(voices[0].n, 60)

    def test_hal2_deterministic_and_bounded(self):
        voices = [audio.VoiceRow(50, 400, 0, 8000.0, 0.99, 0.5, 0.5, 0.1)]
        a = audio.synthesize_ks_hal2(voices, 400, 400, seed_policy='carry', initial_seed=0)
        b = audio.synthesize_ks_hal2(voices, 400, 400, seed_policy='carry', initial_seed=0)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 400)
        self.assertGreater(max(abs(s) for s in a), 0)

    def test_o2_stereo_matches_both_channels(self):
        voices = [audio.VoiceRow(40, 200, 0, 6000.0, 0.99, 0.5, 0.5, 0.0)]
        stereo = audio.synthesize_ks_o2_stereo(voices, 400, initial_seed=0x12345678, apply_dac_gain=True)
        self.assertGreaterEqual(len(stereo), 400)
        for i in range(0, len(stereo), 2):
            self.assertEqual(stereo[i], stereo[i + 1])

    def test_ip26_tune_descriptors(self):
        table_off = 0x200
        rom = bytearray(table_off + 64 * 32)
        for i in range(64):
            rom[table_off + i * 32:table_off + (i + 1) * 32] = _pack_voice(n=50, cnt=12000, off=0)
        desc_off = 0x40
        for i in range(6):
            struct.pack_into('>6I', rom, desc_off + i * 24, 0x98000000, table_off, 90000, 200, 80000, 5)
        descs = audio.find_tune_descriptors(bytes(rom), 0x98000000, 6)
        self.assertIsNotNone(descs)
        self.assertEqual(len(descs), 6)
        self.assertEqual(descs[0].table_offset, table_off)


class Dsp56kTests(unittest.TestCase):
    def test_find_and_synthesize(self):
        rom = _build_dsp56k_rom()
        tables = audio.find_dsp56k_tables(rom)
        self.assertIsNotNone(tables)
        self.assertEqual(tables.sequences, ((0, 1), (2,), (3, 4)))
        for seq_idx in range(3):
            pcm = audio.synthesize_dsp56k_sequence(tables, seq_idx)
            expected_len = sum(tables.frames[fi].total_frames for fi in tables.sequences[seq_idx])
            self.assertEqual(len(pcm), expected_len)
            self.assertGreater(max(abs(s) for s in pcm), 0)
            self.assertTrue(all(-32768 <= s <= 32767 for s in pcm))

    def test_resample_catmull_rom(self):
        pcm = [int(10000 * (i % 10 - 5) / 5) for i in range(200)]
        self.assertEqual(audio.resample_catmull_rom(pcm, 48000, 48000), pcm)
        out = audio.resample_catmull_rom(pcm, 48000, 44100)
        self.assertTrue(175 <= len(out) <= 195)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def test_promkit_audio_adpcm(self):
        payload = bytes([0x12, 0x9a]) * 2600
        rom, _ = _build_adpcm_rom([payload], prefix=b'SGI Version 5.1 IP24\x00')
        img = os.path.join(self.dir, 'synth_ip24.bin')
        out = os.path.join(self.dir, 'out')
        with open(img, 'wb') as f:
            f.write(rom)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = cli.main(['audio', img, '--out', out])
        self.assertEqual(rc, 0)
        manifest_path = stdout.getvalue().strip()
        self.assertTrue(os.path.isfile(manifest_path))
        with open(manifest_path, encoding='utf-8') as f:
            doc = json.load(f)
        self.assertEqual(doc['format'], 'promkit-chimes')
        self.assertEqual(doc['image']['family'], 'IP24')
        self.assertEqual(len(doc['chimes']), 1)
        chime = doc['chimes'][0]
        wav_path = os.path.join(out, chime['file'])
        self.assertTrue(os.path.isfile(wav_path))
        with open(wav_path, 'rb') as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), chime['sha256'])
        self.assertEqual(chime['sample_rate'], 44100)
        self.assertEqual(chime['sample_count'], len(payload) * 2)

    def test_promkit_audio_dsp56k(self):
        rom = _build_dsp56k_rom()
        img = os.path.join(self.dir, 'synth_ip20.bin')
        out = os.path.join(self.dir, 'out_dsp')
        with open(img, 'wb') as f:
            f.write(rom)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = cli.main(['audio', img, '--out', out])
        self.assertEqual(rc, 0)
        with open(stdout.getvalue().strip(), encoding='utf-8') as f:
            doc = json.load(f)
        self.assertEqual(len(doc['chimes']), 3)
        self.assertEqual([c['id'] for c in doc['chimes']], ['boot', 'shutdown', 'error'])
        self.assertEqual(doc['chimes'][0]['sample_rate'], 48000)


if __name__ == '__main__':
    unittest.main()
