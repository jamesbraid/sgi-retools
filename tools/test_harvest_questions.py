#!/usr/bin/env python3
"""Tests for the session-log question harvester."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harvest_questions as hq

Q = 'Which register offset does the PROM write to reset the ring, and is it a 64-bit store?'


def sent(ts, text, to='gr4-agent'):
    return {'timestamp': ts, 'message': {'content': [
        {'type': 'tool_use', 'name': 'SendMessage', 'input': {'to': to, 'message': text}}]}}


def received(ts, text):
    body = '<cross-session-message from="s1" from-name="peer">%s</cross-session-message>' % text
    return {'timestamp': ts, 'message': {'content': [
        {'type': 'tool_result', 'content': [{'type': 'text', 'text': body}]}]}}


class HarvestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def log(self, name, *entries):
        d = os.path.join(self.tmp.name, 'proj')
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, name), 'w') as f:
            for e in entries:
                f.write(json.dumps(e) + '\n')

    def test_keeps_questions_with_keyword_and_drops_the_rest(self):
        self.log('a.jsonl',
                 sent('2026-12-01T00:00:00Z', Q),
                 sent('2026-12-01T00:00:01Z', Q, to='a0123456789abcdef'),                # to a subagent
                 sent('2026-12-01T00:00:02Z', 'The register offset is 0x20, done. Nothing to ask here at all.'),
                 sent('2026-12-01T00:00:03Z', 'Is lunch ready? We could eat at noon, whenever you are free.'),
                 received('2026-12-02T00:00:00Z', 'Does the interrupt line stay asserted after reset?'),
                 {'timestamp': 'x', 'message': {'content': 'SendMessage but not json we parse'}})
        got = hq.harvest(self.tmp.name)
        self.assertEqual([r['text'] for r in got], [Q, 'Does the interrupt line stay asserted after reset?'])
        self.assertEqual(set(got[0]), {'id', 'ts', 'text'})

    def test_dedups_across_files_and_since_uses_first_sighting(self):
        self.log('a.jsonl', sent('2026-12-01T00:00:00Z', Q))
        self.log('b.jsonl', sent('2026-12-09T00:00:00Z', Q), received('2026-12-09T00:00:00Z', 'New: is DMA byte-swapped?'))
        got = hq.harvest(self.tmp.name)
        self.assertEqual([r['ts'][:10] for r in got], ['2026-12-01', '2026-12-09'])
        since = hq.harvest(self.tmp.name, '2026-12-05')
        self.assertEqual([r['text'] for r in since], ['New: is DMA byte-swapped?'])

    def test_untimestamped_message_takes_previous_stamp_then_mtime(self):
        bare = sent('', 'Does the FIFO reset clear the pending interrupt?')
        del bare['timestamp']
        bare2 = sent('', 'Is the DMA descriptor little-endian on this revision?')
        del bare2['timestamp']
        self.log('a.jsonl', {'timestamp': '2026-12-03T01:00:00Z', 'type': 'user'}, bare)
        self.log('b.jsonl', bare2)
        os.utime(os.path.join(self.tmp.name, 'proj', 'b.jsonl'), (1766000000, 1766000000))   # 2025-12-17
        got = {r['text'][:8]: r['ts'] for r in hq.harvest(self.tmp.name)}
        self.assertEqual(got, {'Does the': '2026-12-03T01:00:00Z', 'Is the D': '2025-12-17T19:33:20Z'})

    def test_since_skips_files_older_than_the_cutoff(self):
        self.log('old.jsonl', sent('2026-12-01T00:00:00Z', Q))
        os.utime(os.path.join(self.tmp.name, 'proj', 'old.jsonl'), (1764000000, 1764000000))   # 2025-11-24
        self.assertEqual(hq.harvest(self.tmp.name, '2026-12-01'), [])
        self.assertEqual(len(hq.harvest(self.tmp.name)), 1)

    def test_main_writes_file_and_prints_no_bodies(self):
        self.log('a.jsonl', sent('2026-12-01T00:00:00Z', Q))
        out = os.path.join(self.tmp.name, 'out.jsonl')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            hq.main(['--root', self.tmp.name, '-o', out])
        self.assertNotIn('register', buf.getvalue())
        with open(out) as f:
            self.assertEqual(json.loads(f.read())['text'], Q)


if __name__ == '__main__':
    unittest.main()
