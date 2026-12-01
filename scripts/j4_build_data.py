#!/usr/bin/env python3
"""J4-3a: build the J4 dataset (approved 2026-11-23, 2nd-stage decisions). Local only, no model.

Composition
  A_pub, B_syn        : J2 rows unchanged (data/j2/dataset.csv), J2 order kept (j2_id) so the J2 fit/cal/val split reproduces
  R_train             : real normal run 1, one row per request line (kk), lines already in B_syn dropped (expected 133)
  R_thr               : real normal run 2, rows as they are (790) - threshold set only
  T_artex, T_artex_ref, T_browser (89 minus id 184 = 88), T_hardneg (107), T_hardneg_hold (14) : J2 test rows unchanged
  R_test              : real normal 11/23 runs 3-4, rows as they are (2,010)
Keys: kk = method + j2 normalize(uri) (digits kept), kr = digits replaced (j2_build_data.line_key).
Leak gate (exit non-zero, dataset.csv not written): every row of A_pub, B_syn, R_train, R_thr against T_artex, T_artex_ref,
T_hardneg, T_hardneg_hold must share no request line under both keys; A_pub must share no line with any benign row.
Features: B/K from j2_common (method, uri only); recomputed for every row and compared with data/j2/features_BK.csv for J2 rows.
Outputs: data/j4/dataset.csv, data/j4/features_BK.csv, data/j4/build_report.json
"""
import collections, csv, json, os, sys
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
from j2_common import normalize, features_B, features_K, check_feature_names

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
OUT = 'data/j4'
for name in ('dataset.csv', 'features_BK.csv', 'build_report.json'):
    if os.path.exists(f'{OUT}/{name}'):
        sys.exit(f'refused: {OUT}/{name} exists')


def kk(method, uri):
    return method.upper() + ' ' + normalize(uri, digits=False)


def kr(method, uri):
    return method.upper() + ' ' + normalize(uri, digits=True)


# All CSV reads use newline='' (csv module requirement). Attempt 1 (14:13) omitted it and turned '\r\n' / '\r' inside 6 A_pub
# group strings into '\n', which changed the group order and the J2 split (files kept as data/j4/attempt1_1413_*).
j2 = list(csv.DictReader(open('data/j2/dataset.csv', newline='')))
verdict = {r['형태 ID']: r['판정(정상/정상 아님/보류)'] for r in csv.DictReader(open('data/j1/hardneg_review.csv', encoding='utf-8-sig', newline=''))}
real = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if r['excluded_reason'] == '']
assert len(real) == 3485

rows = []


def add(set_, group, label, type_, method, uri, src, run='', extra=None):
    rows.append(dict(set=set_, group=group, label=label, type=type_, method=method, uri=uri, src=src, run=run, **(extra or {})))


# J2 rows (order kept)
for r in j2:
    s = r['set']
    if s == 'T_hardneg_cand':
        s = {'정상': 'T_hardneg', '보류': 'T_hardneg_hold'}[verdict[r['group']]]
    if s == 'T_browser' and r['id'] == '184':
        continue                                   # reclassified 2026-11-10 (SQLi probe from the admin PC)
    if s == 'T_browser_ref':
        continue                                   # not in the J4 test list
    add(s, r['group'], int(r['label']), r['type'], r['method'], r['uri'], f"j2:{r['id']}")
# every J2 row kept must equal the J2 original in every column (set: only the T_hardneg_cand -> verdict mapping)
j2_by_id = {r['id']: r for r in j2}
col_diff = collections.Counter()
for r in rows:
    o = j2_by_id[r['src'][3:]]
    for c in ('group', 'type', 'method', 'uri'):
        col_diff[c] += r[c] != o[c]
    col_diff['label'] += str(r['label']) != o['label']
    col_diff['set'] += not (r['set'] == o['set'] or (o['set'] == 'T_hardneg_cand' and r['set'] in ('T_hardneg', 'T_hardneg_hold')))
J2_ROW_CHECK = dict(rows=len(rows), diff=dict(col_diff))
assert len(rows) == 12775 and not any(col_diff.values()), J2_ROW_CHECK
bsyn_kk = {kk(r['method'], r['uri']) for r in rows if r['set'] == 'B_syn'}

# real normal
seen, dropped_in_bsyn = set(), []
for r in real:
    if r['run'] != '1':
        continue
    k = kk(r['method'], r['uri'])
    if k in seen:
        continue
    seen.add(k)
    if k in bsyn_kk:
        dropped_in_bsyn.append(k)
        continue
    add('R_train', 'REAL|' + kr(r['method'], r['uri']), 0, '정상', r['method'], r['uri'], f"real:{r['row_id']}", r['run'])
for r in real:
    if r['run'] == '2':
        add('R_thr', 'REAL|' + kr(r['method'], r['uri']), 0, '정상', r['method'], r['uri'], f"real:{r['row_id']}", r['run'])
for r in real:
    if r['run'] in ('3', '4'):
        add('R_test', 'REAL|' + kr(r['method'], r['uri']), 0, '정상', r['method'], r['uri'], f"real:{r['row_id']}", r['run'])

N = collections.Counter(r['set'] for r in rows)
EXPECT = {'A_pub': 4761, 'B_syn': 6114, 'R_train': 133, 'R_thr': 790, 'R_test': 2010, 'T_artex': 498, 'T_artex_ref': 1193,
          'T_browser': 88, 'T_hardneg': 107, 'T_hardneg_hold': 14}
assert dict(N) == EXPECT, dict(N)
assert len(seen) == 147 and len(dropped_in_bsyn) == 14

# ---- flags used as fixed denominators (decided before any model run)
train_kk = {kk(r['method'], r['uri']) for r in rows if r['set'] in ('A_pub', 'B_syn', 'R_train')}
r19_kk = {kk(r['method'], r['uri']) for r in real if r['run'] in ('1', '2')}
for r in rows:
    k = kk(r['method'], r['uri'])
    r['kk'] = k
    r['in_train_kk'] = int(k in train_kk)
    r['in_r19_kk'] = int(k in r19_kk)
    r['quote'] = int("'" in normalize(r['uri']))

# ---- leak gate
GATE_SRC = ('A_pub', 'B_syn', 'R_train', 'R_thr')
GATE_TEST = ('T_artex', 'T_artex_ref', 'T_hardneg', 'T_hardneg_hold')
leak = {}
for name, f in (('digits_keep', kk), ('digits_replace', kr)):
    src = {f(r['method'], r['uri']) for r in rows if r['set'] in GATE_SRC}
    leak[name] = {t: sum(f(r['method'], r['uri']) in src for r in rows if r['set'] == t) for t in GATE_TEST}
    benign = {f(r['method'], r['uri']) for r in rows if r['label'] == 0}
    leak[name]['label_conflict_A_pub_vs_benign'] = sum(f(r['method'], r['uri']) in benign for r in rows if r['set'] == 'A_pub')
report = dict(sets=dict(N), j2_row_check=J2_ROW_CHECK, r_train_lines_run1=len(seen), r_train_dropped_already_in_b_syn=len(dropped_in_bsyn), leak_gate=leak,
              gate_sources=GATE_SRC, gate_tests=GATE_TEST)
print('leak gate:', json.dumps(leak, ensure_ascii=False), file=sys.stderr)
if any(v for per in leak.values() for v in per.values()):
    json.dump(report, open(f'{OUT}/build_report.failed.json', 'w'), ensure_ascii=False, indent=1)
    sys.exit('STOP: leak gate is not 0; dataset.csv not written')

# ---- denominators (fixed now)
def den(set_):
    rr = [r for r in rows if r['set'] == set_]
    return dict(rows=len(rr), unique_kk=len({r['kk'] for r in rr}),
                in_train=dict(rows=sum(r['in_train_kk'] for r in rr), unique=len({r['kk'] for r in rr if r['in_train_kk']})),
                not_in_train=dict(rows=sum(1 - r['in_train_kk'] for r in rr), unique=len({r['kk'] for r in rr if not r['in_train_kk']})),
                not_in_r19=dict(rows=sum(1 - r['in_r19_kk'] for r in rr), unique=len({r['kk'] for r in rr if not r['in_r19_kk']})),
                quote=dict(rows=sum(r['quote'] for r in rr), unique=len({r['kk'] for r in rr if r['quote']})))


report['denominators'] = {s: den(s) for s in ('R_test', 'T_browser', 'T_hardneg', 'T_hardneg_hold', 'T_artex', 'R_thr')}
d = report['denominators']
assert (d['R_test']['rows'], d['R_test']['unique_kk'], d['R_test']['not_in_train']['rows'], d['R_test']['not_in_train']['unique']) == (2010, 297, 302, 199), d['R_test']
assert (d['T_browser']['in_train']['rows'], d['T_browser']['not_in_train']['rows']) == (67, 21), d['T_browser']

# ---- features (method, uri only), compared with J2 features for J2 rows
b_cols, k_cols = list(features_B('GET', '/')), list(features_K('GET', '/'))
assert not check_feature_names(b_cols + k_cols)
fc = json.load(open('data/j2/feature_check.json'))
assert b_cols == fc['b_columns'] and k_cols == fc['k_columns']
j2f = {r['id']: r for r in csv.DictReader(open('data/j2/features_BK.csv', newline=''))}
mismatch = 0
for i, r in enumerate(rows, 1):
    r['id'] = i
    f = features_B(r['method'], r['uri'])
    f.update(features_K(r['method'], r['uri']))
    r['_f'] = f
    if r['src'].startswith('j2:'):
        old = j2f[r['src'][3:]]
        mismatch += any(str(f[c]) != old[c] and float(f[c]) != float(old[c]) for c in b_cols + k_cols)
report['feature_check'] = dict(n_b=len(b_cols), n_k=len(k_cols), j2_rows_compared=sum(r['src'].startswith('j2:') for r in rows), j2_rows_mismatch=mismatch)
assert mismatch == 0, mismatch

cols = ['id', 'set', 'group', 'label', 'type', 'method', 'uri', 'src', 'run', 'kk', 'in_train_kk', 'in_r19_kk', 'quote']
with open(f'{OUT}/dataset.csv', 'w', newline='') as handle:
    w = csv.DictWriter(handle, fieldnames=cols, extrasaction='ignore')
    w.writeheader()
    w.writerows(rows)
with open(f'{OUT}/features_BK.csv', 'w', newline='') as handle:
    w = csv.writer(handle)
    w.writerow(['id'] + b_cols + k_cols)
    for r in rows:
        w.writerow([r['id']] + [r['_f'][c] for c in b_cols + k_cols])
report['b_columns'], report['k_columns'] = b_cols, k_cols
json.dump(report, open(f'{OUT}/build_report.json', 'w'), ensure_ascii=False, indent=1)
print(json.dumps({k: report[k] for k in ('sets', 'r_train_lines_run1', 'r_train_dropped_already_in_b_syn', 'leak_gate', 'feature_check')}, ensure_ascii=False, indent=1),
      file=sys.stderr)
print(json.dumps(report['denominators'], ensure_ascii=False), file=sys.stderr)
