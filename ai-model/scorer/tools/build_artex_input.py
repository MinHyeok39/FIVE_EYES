#!/usr/bin/env python3
"""Replay input A: 11/07 ARTEX rows. _raw/_time from the local snapshot, _cd/_indextime from the 11/24 Splunk export.

Rows are matched on (int(epoch), sha256(_raw)). Inside one key the raw text is identical, so _cd values are attached in
sorted order. Output: reports/j6/inputs/artex_20261107.csv (refuses to overwrite). Columns as the other replay files."""
import collections
import csv
import gzip
import hashlib
import json
import os
import sys

FEML = os.path.expanduser('~/fe-ml')
SNAP = os.path.join(FEML, 'data/j1/web_access_20261011_20261110.jsonl.gz')
CD = os.path.join(FEML, 'rt/replay/cd_artex_20261107.csv')
OUT = os.path.join(FEML, 'reports/j6/inputs/artex_20261107.csv')
LO, HI = 1794027029, 1794028942

if os.path.exists(OUT):
    sys.exit(f'refused: {OUT} exists')
snap = collections.defaultdict(list)
for line in gzip.open(SNAP, 'rt', encoding='utf-8'):
    s = json.loads(line)
    t = int(float(s['epoch']))
    if LO <= t < HI:
        snap[(t, hashlib.sha256(s['_raw'].encode()).hexdigest())].append(s)
cds = collections.defaultdict(list)
for r in csv.DictReader(open(CD, newline='', encoding='utf-8')):
    cds[(int(float(r['epoch'])), r['rawsha'])].append(r)
assert set(snap) == set(cds) and all(len(snap[k]) == len(cds[k]) for k in snap), 'snapshot and export differ'
rows = []
for k in snap:
    for s, c in zip(snap[k], sorted(cds[k], key=lambda r: (int(r['it']), r['cd']))):
        rows.append({'epoch': c['epoch'], 'it': c['it'], 'cd': c['cd'], 'host': s.get('host', ''), 'source': '', '_raw': s['_raw']})
rows.sort(key=lambda r: (int(r['it']), r['cd']))
assert len(rows) == 1691 and len({r['cd'] for r in rows}) == 1691
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'x', newline='', encoding='utf-8') as handle:
    w = csv.DictWriter(handle, fieldnames=['epoch', 'it', 'cd', 'host', 'source', '_raw'])
    w.writeheader()
    w.writerows(rows)
print(json.dumps({'rows': len(rows), 'keys': len(snap), 'out': OUT, 'sha256': hashlib.sha256(open(OUT, 'rb').read()).hexdigest()}))
