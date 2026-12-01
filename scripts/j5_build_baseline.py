#!/usr/bin/env python3
"""J5-S0: baseline values for the explanation module (approved 2026-11-23). No explanation is computed here.

Reads models/j4/m3_final.joblib (read only, hash-checked) and the training data of the final model:
  benign training rows = J2 fit split B_syn rows + 11/19 real lines added to fit (label 0)
Writes models/j5/explain_baseline.json: feature order, the 500 chi2-selected char n-grams, sigmoid calibrator a/b,
delta_raw = 0.01 / (|a| * 0.38 * 0.62) (raw-score change worth one risk point at 38), medians of the six length-type hand features,
most common extension class / method among benign training rows, unit lists, model hash. Log: reports/j5/baseline_run_log.txt.
Run: systemd-run --user --scope -p MemoryMax=900M -p MemorySwapMax=0 nice -n 19 env OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
       .venv-ml/bin/python -I -B scripts/j5_build_baseline.py
Exit 9: MemAvailable < 1,400 MB at start.
"""
import os, sys, time


def mem_available_mb():
    for line in open('/proc/meminfo'):
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) // 1024
    return -1


MEM0 = mem_available_mb()
if MEM0 < 1400:
    print(f'STOP: MemAvailable {MEM0} MB < 1400 MB at start; nothing run', file=sys.stderr)
    sys.exit(9)

import collections, csv, hashlib, json, platform, resource
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
import numpy as np
import pandas as pd
import joblib, sklearn
from sklearn.model_selection import StratifiedGroupKFold
from j2_common import SEED, normalize, features_B, features_K

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
OUT_JSON, LOGP = 'models/j5/explain_baseline.json', 'reports/j5/baseline_run_log.txt'
for p in (OUT_JSON, 'models/j5/MODELS.sha256'):
    if os.path.exists(p):
        sys.exit(f'refused: {p} exists')
STARTED = time.time()
LOG = open(LOGP, 'a', buffering=1)


def log(msg):
    line = f'{time.strftime("%H:%M:%S")} +{time.time() - STARTED:6.1f}s rss_max={round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)}MB {msg}'
    print(line, file=sys.stderr, flush=True)
    LOG.write(line + '\n')


def sha256(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def check_manifest(man):
    for line in open(man):
        d, p = line.split(maxsplit=1)
        assert sha256(p.strip()) == d, f'hash mismatch {p.strip()}'


log(f'start mem_available_start={MEM0}MB')
for man in ('models/j4/MODELS_final.sha256', 'reports/j4/MANIFEST_final_check.sha256', 'data/j4/MANIFEST_build.sha256', 'reports/j5/MANIFEST_expected.sha256'):
    check_manifest(man)

br = json.load(open('data/j4/build_report.json'))
B_COLS, K_COLS = br['b_columns'], br['k_columns']
FEATS = B_COLS + K_COLS
cal = joblib.load('models/j4/m3_final.joblib')
assert len(cal.calibrated_classifiers_) == 1
cc = cal.calibrated_classifiers_[0]
calibrator = cc.calibrators[0]
pipe = getattr(cc.estimator, 'estimator', cc.estimator)
ct = pipe[0]
assert [t[0] for t in ct.transformers_ if t[0] != 'remainder'] == ['a', 'b'] and list(ct.transformers_[1][2]) == FEATS
a_pipe = ct.named_transformers_['a']
tfidf, sel = a_pipe.named_steps['tfidf'], a_pipe.named_steps['chi2']
ngrams = [str(g) for g in tfidf.get_feature_names_out()[sel.get_support()]]
assert len(ngrams) == 500
a_cal, b_cal = float(calibrator.a_), float(calibrator.b_)
delta = 0.01 / (abs(a_cal) * 0.38 * 0.62)
hgb = pipe[-1]
log(f'model read: ngrams={len(ngrams)} calibrator a={a_cal:.5f} b={b_cal:.5f} delta_raw={delta:.5f} hgb n_iter_={hgb.n_iter_}')

# benign training rows of the final model
ds = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
ds = ds[ds['set'].isin(['A_pub', 'B_syn'])].copy()          # test sets dropped here
fb = pd.read_csv('data/j4/features_BK.csv', dtype={'id': str})
df = ds.merge(fb, on='id', how='left', validate='1:1')
df['j2_id'] = df['src'].str[3:].astype(int)
base = df.sort_values('j2_id').reset_index(drop=True)
y = base['label'].astype(int).to_numpy()
outer = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(np.zeros(len(base)), y, base['group'].to_numpy()))
val_i, cal_i = outer[0][1], outer[1][1]
fit_i = np.setdiff1d(np.arange(len(base)), np.concatenate([val_i, cal_i]))
assert (len(fit_i), len(cal_i), len(val_i)) == (6525, 2175, 2175)
fit_df = base.iloc[fit_i]
kk_of = lambda m, u: m.upper() + ' ' + normalize(u, digits=False)
fit_kk = {kk_of(m, u) for m, u in zip(fit_df['method'], fit_df['uri'])}
real = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if r['excluded_reason'] == '' and r['run'] in ('1', '2')]
first = {}
for r in real:
    first.setdefault(kk_of(r['method'], r['uri']), r)
assert len(first) == 235
added = [r for k, r in first.items() if k not in fit_kk]
assert len(added) == 225
benign = pd.concat([fit_df.loc[fit_df['label'] == '0', FEATS],
                    pd.DataFrame([{**features_B(r['method'], r['uri']), **features_K(r['method'], r['uri'])} for r in added])[FEATS]],
                   ignore_index=True).astype(float)
log(f'benign training rows {len(benign)} (B_syn fit {int((fit_df["label"] == "0").sum())} + real lines {len(added)})')

MEDIAN = ['len_path', 'len_query', 'n_params', 'max_value_len', 'entropy', 'path_depth']
GROUPS = {'ext': [c for c in B_COLS if c.startswith('ext_')], 'method': [c for c in B_COLS if c.startswith('method_')]}
COUNT0 = [c for c in B_COLS if c not in MEDIAN and c not in GROUPS['ext'] and c not in GROUPS['method']]
assert len(COUNT0) == 22 and len(GROUPS['ext']) == 7 and len(GROUPS['method']) == 4
med = {c: float(benign[c].median()) for c in MEDIAN}
grp = {}
for g, cols in GROUPS.items():
    counts = benign[cols].sum().to_dict()
    grp[g] = dict(cols=cols, base=max(cols, key=lambda c: (counts[c], c)), counts={c: int(v) for c, v in counts.items()})
out = dict(model='models/j4/m3_final.joblib', model_sha256=sha256('models/j4/m3_final.joblib'), feats=FEATS, ngrams=ngrams,
           calibrator=dict(a=a_cal, b=b_cal), delta_raw=delta, delta_rule='0.01 / (|a| * 0.38 * 0.62)', hgb_n_iter=int(hgb.n_iter_),
           b_count0=COUNT0, b_median=med, b_groups={g: dict(cols=v['cols'], base=v['base']) for g, v in grp.items()},
           b_group_counts={g: v['counts'] for g, v in grp.items()}, k_cols=K_COLS,
           benign_rows=len(benign), benign_source='J2 fit split B_syn rows + 11/19 real lines added to the final fit (225)',
           meta=dict(python=platform.python_version(), sklearn=sklearn.__version__, created=time.strftime('%Y-%m-%d %H:%M:%S'),
                     script_sha256=sha256(os.path.abspath(__file__)), mem_available_start_mb=MEM0))
with open(OUT_JSON, 'x') as h:
    json.dump(out, h, ensure_ascii=False, indent=1)
log(f'wrote {OUT_JSON} medians={med} bases={ {g: v["base"] for g, v in grp.items()} }')
