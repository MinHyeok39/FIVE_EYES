#!/usr/bin/env python3
"""Reference scores for the replay check (C1), written independently of the scorer package.

For every distinct (method, uri) among the replay rows (dummy rows excluded, j2_common.REX for parsing):
  risk_ref      : j4_final_test.py formula - DataFrame of j2_common.features_B/K, input ['uri'] + build_report b/k columns,
                  models/j4/m3_final.joblib, np.rint(100 * predict_proba[:, 1]).astype(int)
  risk_recorded : risk_N from reports/j4/final_test_risks.csv (R_test, T_artex, T_artex_ref) when the pair is there
Output: reports/j6/reference_scores.csv (refuses to overwrite) and a summary on stdout."""
import csv
import hashlib
import json
import os
import sys

FEML = os.path.expanduser('~/fe-ml')
sys.path.insert(0, os.path.join(FEML, 'scripts'))
import joblib  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from j2_common import REX, features_B, features_K  # noqa: E402

OUT = os.path.join(FEML, 'reports/j6/reference_scores.csv')
FILES = ['reports/j6/inputs/artex_20261107.csv', 'rt/replay/web_run1_20261119.csv', 'rt/replay/web_run2_20261119.csv',
         'rt/replay/web_run3_20261123.csv', 'rt/replay/web_run4_20261123.csv']
MODEL, BR, REC = 'models/j4/m3_final.joblib', 'data/j4/build_report.json', 'reports/j4/final_test_risks.csv'
EXPECT = {MODEL: 'db7c89100ff29bb2cee9545553ef0f9cfd531d7fdafc8b112f774c17ace7bc20',
          BR: '111e7487d2b3cc2a25b7283c249b4f49492ce70e1c7fd30ffcbecaffd1c51233',
          REC: '1d1ef0f98c2340748167c300fa3fd88b014810a60522f9934f9079349da4f1e0'}

os.chdir(FEML)
if os.path.exists(OUT):
    sys.exit(f'refused: {OUT} exists')
for p, h in EXPECT.items():
    assert hashlib.sha256(open(p, 'rb').read()).hexdigest() == h, p
pairs = {}
for f in FILES:
    for r in csv.DictReader(open(f, newline='', encoding='utf-8')):
        m = REX.match(r['_raw'])
        if not m:
            continue
        if m['c_ip'] == '127.0.0.1' and m['c_method'] == 'OPTIONS' and m['c_uri'] == '*':
            continue
        pairs.setdefault((m['c_method'], m['c_uri']), 0)
        pairs[(m['c_method'], m['c_uri'])] += 1
keys = sorted(pairs)
br = json.load(open(BR))
feats = br['b_columns'] + br['k_columns']
df = pd.DataFrame([{**features_B(m, u), **features_K(m, u)} for m, u in keys], columns=feats)
df.insert(0, 'uri', [u for _, u in keys])
model = joblib.load(MODEL)
ref = np.rint(100 * model.predict_proba(df[['uri'] + feats])[:, 1]).astype(int)
rec = {}
for r in csv.DictReader(open(REC, newline='')):
    if r['set'] in ('R_test', 'T_artex', 'T_artex_ref'):
        rec.setdefault((r['method'], r['uri']), set()).add(int(r['risk_N']))
assert all(len(v) == 1 for v in rec.values())
os.makedirs(os.path.dirname(OUT), exist_ok=True)
agree = with_rec = 0
with open(OUT, 'x', newline='', encoding='utf-8') as handle:
    w = csv.writer(handle)
    w.writerow(['method', 'uri', 'rows', 'risk_ref', 'risk_recorded'])
    for (m, u), r in zip(keys, ref):
        got = rec.get((m, u))
        val = next(iter(got)) if got else ''
        if got:
            with_rec += pairs[(m, u)]
            agree += pairs[(m, u)] * (int(r) == val)
        w.writerow([m, u, pairs[(m, u)], int(r), val])
print(json.dumps({'pairs': len(keys), 'rows': sum(pairs.values()), 'rows_with_record': with_rec,
                  'rows_ref_equals_record': agree, 'out': OUT, 'sha256': hashlib.sha256(open(OUT, 'rb').read()).hexdigest()}))
