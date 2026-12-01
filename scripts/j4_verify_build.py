#!/usr/bin/env python3
"""J4-3a check: the four checks required after rebuilding data/j4 (team lead, 2026-11-23). Data and split indices only, no model.

1. every column of the 12,775 J2 rows equals data/j2/dataset.csv (group strings included; set only via the T_hardneg mapping)
2. fit / cal / val id sets of the J4 split equal the J2 split (same code and seed as j2_train_eval.py)
3. leak gate 0, label conflict 0, denominators equal the 2nd-stage values
4. against attempt 1 (data/j4/attempt1_1413_*): only the group cell of 6 rows differs; features and other files unchanged
Output: data/j4/verify_build.json ; exit 1 if any check fails.
"""
import csv, hashlib, json, os, sys
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold
from j2_common import SEED

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
res = {}
sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()

# 1. J2 rows, two readers (pandas raw, csv with newline='')
j4p = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
j2p = pd.read_csv('data/j2/dataset.csv', dtype=str, keep_default_na=False).set_index('id')
m = j4p[j4p['src'].str.startswith('j2:')]
ids = m['src'].str[3:]
diff1 = {}
for c in ('group', 'label', 'type', 'method', 'uri'):
    diff1[c] = int((m[c].to_numpy() != j2p.loc[ids, c].to_numpy()).sum())
o_set = j2p.loc[ids, 'set'].to_numpy()
diff1['set'] = int(sum(not (a == b or (b == 'T_hardneg_cand' and a in ('T_hardneg', 'T_hardneg_hold'))) for a, b in zip(m['set'].to_numpy(), o_set)))
j2c = {r['id']: r for r in csv.DictReader(open('data/j2/dataset.csv', newline=''))}
j4c = [r for r in csv.DictReader(open('data/j4/dataset.csv', newline='')) if r['src'].startswith('j2:')]
diff1_csv = sum(any(r[c] != j2c[r['src'][3:]][c] for c in ('group', 'label', 'type', 'method', 'uri')) for r in j4c)
res['1_j2_rows'] = dict(rows=len(m), diff_by_column_pandas=diff1, rows_diff_csv_module=diff1_csv,
                        ok=len(m) == 12775 and not any(diff1.values()) and diff1_csv == 0)

# 2. split id sets
j4p['j2_id'] = j4p['src'].map(lambda s: int(s[3:]) if s.startswith('j2:') else -1)
base = j4p[j4p['set'].isin(['B_syn', 'A_pub'])].sort_values('j2_id').reset_index(drop=True)
j2tr = j2p.reset_index()
j2tr = j2tr[j2tr['set'].isin(['B_syn', 'A_pub'])].reset_index(drop=True)


def split(frame, id_col):
    o = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(np.zeros(len(frame)), frame['label'].astype(int).to_numpy(),
                                                                                    frame['group'].to_numpy()))
    val_i, cal_i = o[0][1], o[1][1]
    fit_i = np.setdiff1d(np.arange(len(frame)), np.concatenate([val_i, cal_i]))
    ids = frame[id_col].astype(int).to_numpy()
    return {k: set(ids[v].tolist()) for k, v in (('fit', fit_i), ('cal', cal_i), ('val', val_i))}


s4, s2 = split(base, 'j2_id'), split(j2tr, 'id')
res['2_split'] = dict(sizes_j4={k: len(v) for k, v in s4.items()}, sizes_j2={k: len(v) for k, v in s2.items()},
                      same={k: s4[k] == s2[k] for k in s4}, ok=all(s4[k] == s2[k] for k in s4))

# 3. leak gate, label conflict, denominators (recomputed from the dataset flags)
br = json.load(open('data/j4/build_report.json'))
leak_ok = not any(v for per in br['leak_gate'].values() for v in per.values())


def den(s):
    g = j4p[j4p['set'] == s]
    f = lambda col, val: g[g[col] == val]
    return dict(rows=len(g), unique=g['kk'].nunique(), in_train=(len(f('in_train_kk', '1')), f('in_train_kk', '1')['kk'].nunique()),
                not_in_train=(len(f('in_train_kk', '0')), f('in_train_kk', '0')['kk'].nunique()),
                not_in_r19=(len(f('in_r19_kk', '0')), f('in_r19_kk', '0')['kk'].nunique()), quote=(len(f('quote', '1')), f('quote', '1')['kk'].nunique()))


EXPECT = {'R_test': dict(rows=2010, unique=297, in_train=(1708, 98), not_in_train=(302, 199), not_in_r19=(222, 152), quote=(24, 20)),
          'T_browser': dict(rows=88, unique=28, in_train=(67, 18), not_in_train=(21, 10), not_in_r19=(20, 9), quote=(1, 1))}
got = {s: den(s) for s in EXPECT}
res['3_gate_denominators'] = dict(leak_gate=br['leak_gate'], leak_ok=leak_ok, denominators=got,
                                  denominators_ok={s: got[s] == EXPECT[s] for s in EXPECT},
                                  ok=leak_ok and all(got[s] == EXPECT[s] for s in EXPECT))

# 4. against attempt 1
a1 = pd.read_csv('data/j4/attempt1_1413_dataset.csv', dtype=str, keep_default_na=False)
assert list(a1.columns) == list(j4p.columns[:len(a1.columns)]) and len(a1) == len(j4p)
cells = []
for c in a1.columns:
    d = np.nonzero(a1[c].to_numpy() != j4p[c].to_numpy())[0]
    cells += [(c, int(i)) for i in d]
changed_cols = sorted({c for c, _ in cells})
changed_src = sorted({j4p['src'].iloc[i] for _, i in cells})
br1 = json.load(open('data/j4/attempt1_1413_build_report.json'))
br_diff_keys = sorted(k for k in set(br) | set(br1) if br.get(k) != br1.get(k))
res['4_vs_attempt1'] = dict(changed_cells=len(cells), changed_columns=changed_cols, changed_rows_src=changed_src,
                            features_identical=sha('data/j4/features_BK.csv') == sha('data/j4/attempt1_1413_features_BK.csv'),
                            build_report_changed_keys=br_diff_keys,
                            ok=len(cells) == 6 and changed_cols == ['group'] and changed_src == [f'j2:{i}' for i in (8403, 8404, 8405, 8580, 8581, 8582)]
                            and sha('data/j4/features_BK.csv') == sha('data/j4/attempt1_1413_features_BK.csv') and br_diff_keys == ['j2_row_check'])
res['all_ok'] = all(v['ok'] for k, v in res.items() if isinstance(v, dict))
json.dump(res, open('data/j4/verify_build.json', 'w'), ensure_ascii=False, indent=1, default=str)
print(json.dumps(res, ensure_ascii=False, indent=1, default=str))
sys.exit(0 if res['all_ok'] else 1)
