#!/usr/bin/env python3
"""Collect candidate reverse-engineering questions from Claude Code session logs.

    retools/tools/re-run python3 retools/tools/harvest_questions.py -o questions.jsonl [--since 2026-12-06]

Walks ~/.claude/projects/**/*.jsonl for SendMessage calls to peers and <cross-session-message> blocks,
drops duplicates, and keeps messages with a question mark and a hardware keyword. Writes one JSON
object per line, {id, ts, text}, to -o. Message bodies are never printed; stdout gets counts only.
It only collects: classifying the questions and checking whether a page answers them is for agents.
--since DATE keeps messages first seen on or after DATE and skips files last modified before it, so a weekly
run reads only recent logs (a message first sent in a skipped file and sent again later looks new).
A message with no timestamp takes the nearest earlier one in its file, else the file's mtime.
"""
import argparse
import hashlib
import datetime
import json
import os
import re
import sys

CROSS = re.compile(r'<cross-session-message from="([^"]*)"(?: from-name="([^"]*)")?[^>]*>(.*?)</cross-session-message>',
                   re.S)
AGENT_ID = re.compile(r'a[0-9a-f]{10,}|main')    # SendMessage to a subagent or the main thread, not a peer
KEYWORD = re.compile(
    r'register|reset|interrupt|\birq\b|\bdma\b|descriptor|endian|byte.?order|\bprom\b|firmware|microcode|ucode'
    r'|\bpio\b|mmio|offset|bit\s?\d|\bfield|widget|\basic\b|bring-?up|revision|opcode|hardware|\bfifo\b|\bpci\b'
    r'|\bscsi\b|ioctl|irix', re.I)
MIN_SENT = 40
STAMP = re.compile(r'"timestamp":\s*"([^"]*)"')


def candidate(text):
    return '?' in text and KEYWORD.search(text) is not None


def blocks(entry):
    """The message bodies in one log entry."""
    content = (entry.get('message') or {}).get('content')
    if isinstance(content, str):
        content = [{'type': 'text', 'text': content}]
    if not isinstance(content, list):
        return
    for b in content:
        if not isinstance(b, dict):
            continue
        if b.get('type') == 'tool_use' and b.get('name') == 'SendMessage':
            args = b.get('input') or {}
            text = args.get('message')
            if (isinstance(text, str) and len(text) > MIN_SENT
                    and not AGENT_ID.fullmatch(str(args.get('to', '')))):
                yield text
        texts = []
        if b.get('type') == 'text':
            texts.append(b.get('text', ''))
        elif b.get('type') == 'tool_result':
            inner = b.get('content')
            if isinstance(inner, str):
                texts.append(inner)
            elif isinstance(inner, list):
                texts += [x.get('text', '') for x in inner if isinstance(x, dict)]
        for t in texts:
            for m in CROSS.finditer(t or ''):
                yield m.group(3).strip()


def harvest(root, since=None):
    """Candidate records {id, ts, text}, oldest first, one per distinct message."""
    first, kept = {}, {}
    for dirpath, _, names in os.walk(root):
        for name in sorted(names):
            if not name.endswith('.jsonl'):
                continue
            path = os.path.join(dirpath, name)
            try:
                mtime = datetime.datetime.fromtimestamp(os.stat(path).st_mtime, datetime.timezone.utc)
                f = open(path, errors='replace')
            except OSError:
                continue
            mtime = mtime.strftime('%Y-%m-%dT%H:%M:%SZ')
            if since and mtime[:10] < since:      # nothing in it can be newer than the file
                f.close()
                continue
            last = ''
            with f:
                for line in f:
                    if 'SendMessage' not in line and 'cross-session-message' not in line:
                        m = STAMP.search(line)
                        if m:
                            last = m.group(1)
                        continue
                    try:
                        entry = json.loads(line)
                    except ValueError:
                        continue
                    ts = entry.get('timestamp') or last or mtime
                    last = ts
                    for text in blocks(entry):
                        h = hashlib.sha1(text[:4000].encode()).hexdigest()
                        if h not in first or ts < first[h]:
                            first[h] = ts
                        if h not in kept and candidate(text):
                            kept[h] = text
    out = [{'id': h[:12], 'ts': first[h], 'text': t} for h, t in kept.items()
           if not since or first[h][:10] >= since]
    return sorted(out, key=lambda r: (r['ts'], r['id']))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('-o', '--output', required=True, help='JSONL file to write (bodies go here, not to stdout)')
    ap.add_argument('--since', metavar='DATE', help='only messages first seen on or after DATE (YYYY-MM-DD)')
    ap.add_argument('--root', default=os.path.expanduser('~/.claude/projects'),
                    help='session log directory (default: %(default)s)')
    args = ap.parse_args(argv)
    if args.since and not re.fullmatch(r'\d{4}-\d\d-\d\d', args.since):
        ap.error('--since wants YYYY-MM-DD')
    records = harvest(args.root, args.since)
    with open(args.output, 'w', encoding='utf-8') as f:
        for r in records:
            f.write(json.dumps(r) + '\n')
    print('%d candidate questions written to %s' % (len(records), args.output))


if __name__ == '__main__':
    main()
