#!/usr/bin/env python3
"""J4-6: threshold sensitivity of the new M3 (risk 25-40) from the 11/19 cross-scores and validation sets only (approved 2026-11-23).

Re-runs the five fold M3 models of j4_threshold_cv.py with the same code and seed (definitions copied, not changed), checks that
the out-of-fold (OOF) risks equal reports/j4/thrcv_lines.csv for all 235 lines, and keeps the fold models' risks on the J2
validation split (B_syn 1,223 rows, A_pub 952 rows), which the previous run reported only at the candidate thresholds.
Per threshold t in 25..40: lines >= t (of 235), row FPR (1,475 rows), per 10,000, B_syn validation FPR and A_pub validation recall
(mean and range over the five fold models), the normal lines just below / at-or-above t, and the margin to /customer/.
Also: spread of risk between the five fold models on validation rows (how much a score moves when the training data changes).
No test set is read. Outputs: reports/j4/thrsens_*.
Run under systemd-run (MemoryMax=900M, MemorySwapMax=0), nice 19, one thread. --smoke DIR writes only under DIR (20 iterations).
Exit 9: MemAvailable < 1,400 MB at start.
"""
import argparse, os, sys, time

ap = argparse.ArgumentParser()
ap.add_argument('--smoke', metavar='DIR')
args = ap.parse_args()


def mem_available_mb():
    for line in open('/proc/meminfo'):
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) // 1024
    return -1


MEM0 = mem_available_mb()
if MEM0 < 1400:
    print(f'STOP: MemAvailable {MEM0} MB < 1400 MB at start; nothing run', file=sys.stderr)
    sys.exit(9)

import collections, csv, functools, gc, hashlib, json, platform, random, resource
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
import numpy as np
import pandas as pd
import joblib, sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_selection import SelectKBest, chi2
from sklearn.frozen import FrozenEstimator
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from j2_common import SEED, FORBIDDEN, normalize, features_B, features_K, check_feature_names

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
SMOKE = bool(args.smoke)
OUT = args.smoke if SMOKE else 'reports/j4'
if SMOKE and os.path.abspath(OUT).startswith(os.path.expanduser('~/fe-ml')):
    sys.exit('refused: smoke output must be outside ~/fe-ml')
os.makedirs(OUT, mode=0o700, exist_ok=True)
NAMES = ['thrsens_run_log.txt', 'thrsens_table.csv', 'thrsens_val_risks.csv', 'thrsens_results.json', 'thrsens_meta.json']
if not SMOKE:
    for n in NAMES:
        if os.path.exists(f'{OUT}/{n}'):
            sys.exit(f'refused: {OUT}/{n} exists')
MAX_FEATURES, CHI2_K = 20000, 500
HGB_ITER = 20 if SMOKE else 200
A_CFG = ('char', (1, 4), False)
K = 5
T_RANGE = list(range(25, 41))
STARTED = time.time()
LOG = open(f'{OUT}/thrsens_run_log.txt', 'a', buffering=1)
TIMES = []


def rss_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def log(msg):
    line = f'{time.strftime("%H:%M:%S")} +{time.time() - STARTED:7.1f}s rss_max={rss_mb()}MB {msg}'
    print(line, file=sys.stderr, flush=True)
    LOG.write(line + '\n')


def sha256(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


log(f'start smoke={SMOKE} mem_available_start={MEM0}MB')
for man in ('data/j4/MANIFEST_build.sha256', 'reports/j4/MANIFEST_thrcv.sha256'):
    for line in open(man):
        digest, path = line.split(maxsplit=1)
        path = path.strip()
        assert sha256(path) == digest, f'hash mismatch {path}'

# ------------------------------------------------------------------------------------------------ same data and folds as j4_threshold_cv.py
ds = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
fb = pd.read_csv('data/j4/features_BK.csv', dtype={'id': str})
br = json.load(open('data/j4/build_report.json'))
FEATS = br['b_columns'] + br['k_columns']
MODEL_INPUT = ['uri'] + FEATS
assert not check_feature_names(FEATS) and not [c for c in MODEL_INPUT if c.lower() in FORBIDDEN]
df = ds[ds['set'].isin(['A_pub', 'B_syn'])].merge(fb, on='id', how='left', validate='1:1')
df['label'] = df['label'].astype(int)
df['j2_id'] = df['src'].str[3:].astype(int)
base = df.sort_values('j2_id').reset_index(drop=True)
y_base = base['label'].to_numpy()
outer = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(np.zeros(len(base)), y_base, base['group'].to_numpy()))
val_i, cal_i = outer[0][1], outer[1][1]
fit_i = np.setdiff1d(np.arange(len(base)), np.concatenate([val_i, cal_i]))
assert (len(fit_i), len(cal_i), len(val_i)) == (6525, 2175, 2175)
kr_of = lambda m, u: m.upper() + ' ' + normalize(u, digits=True)
kk_of = lambda m, u: m.upper() + ' ' + normalize(u, digits=False)
base['kk'] = [kk_of(m, u) for m, u in zip(base['method'], base['uri'])]
base['kr'] = [kr_of(m, u) for m, u in zip(base['method'], base['uri'])]
fit_df, cal_df, val_df = base.iloc[fit_i], base.iloc[cal_i], base.iloc[val_i]
bval, aval = val_df[val_df['set'] == 'B_syn'], val_df[val_df['set'] == 'A_pub']
assert (len(bval), len(aval)) == (1223, 952)

real = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if r['excluded_reason'] == '' and r['run'] in ('1', '2')]
assert len(real) == 1475
cnt = collections.Counter(kk_of(r['method'], r['uri']) for r in real)
first = {}
for r in real:
    first.setdefault(kk_of(r['method'], r['uri']), r)
lines = pd.DataFrame([dict(kk=k, method=r['method'], uri=r['uri'], kr=kr_of(r['method'], r['uri']), rows=cnt[k],
                           quote=int("'" in normalize(r['uri']))) for k, r in first.items()])
assert len(lines) == 235 and lines['kr'].nunique() == 187
feat = pd.DataFrame([{**features_B(m, u), **features_K(m, u)} for m, u in zip(lines['method'], lines['uri'])])
lines = pd.concat([lines, feat[FEATS]], axis=1)
lines['label'] = 0
gsize = lines.groupby('kr').size().to_dict()
order = sorted(gsize)
random.Random(SEED).shuffle(order)
fold_of_group, fold_lines = {}, [0] * K
for g in order:
    k = min(range(K), key=lambda i: (fold_lines[i], i))
    fold_of_group[g] = k
    fold_lines[k] += gsize[g]
lines['fold'] = lines['kr'].map(fold_of_group)
prev = pd.read_csv('reports/j4/thrcv_lines.csv', keep_default_na=False).set_index('kk')
assert (lines.set_index('kk')['fold'] == prev.loc[lines['kk'], 'fold'].to_numpy()).all(), 'fold assignment differs from thrcv'


def tfidf(a):
    analyzer, ngram, digits = a
    return TfidfVectorizer(analyzer=analyzer, ngram_range=ngram, min_df=2, max_features=MAX_FEATURES, sublinear_tf=True,
                           lowercase=False, dtype=np.float32, preprocessor=functools.partial(normalize, digits=digits))


def make_m3():
    return Pipeline([('cols', ColumnTransformer([('a', Pipeline([('tfidf', tfidf(A_CFG)), ('chi2', SelectKBest(chi2, k=CHI2_K))]), 'uri'),
                                                 ('b', 'passthrough', FEATS)], sparse_threshold=0)),
                     ('clf', HistGradientBoostingClassifier(max_iter=HGB_ITER, early_stopping=True, validation_fraction=0.1,
                                                            class_weight='balanced', random_state=SEED))])


def risk(cal, X):
    return np.rint(100 * cal.predict_proba(X[MODEL_INPUT])[:, 1]).astype(int)


# ------------------------------------------------------------------------------------------------ fold models (M3 only)
lines['oof'] = -1
vr = {'B_syn': np.zeros((K, len(bval)), dtype=int), 'A_pub': np.zeros((K, len(aval)), dtype=int)}
for k in range(K):
    held = lines[lines['fold'] == k]
    other = lines[lines['fold'] != k]
    fit_k = fit_df[~((fit_df['set'] == 'B_syn') & fit_df['kr'].isin(set(held['kr'])))]
    add = other[~other['kk'].isin(set(fit_k['kk']))]
    Xf = pd.concat([fit_k[MODEL_INPUT], add[MODEL_INPUT]], ignore_index=True)
    yf = np.concatenate([fit_k['label'].to_numpy(), add['label'].to_numpy()])
    t0 = time.time()
    m = make_m3()
    m.fit(Xf, yf)
    cal = CalibratedClassifierCV(FrozenEstimator(m), method='sigmoid')
    cal.fit(cal_df[MODEL_INPUT], cal_df['label'].to_numpy())
    TIMES.append(dict(label=f'fold{k} N-M3', n_fit=len(yf), seconds=round(time.time() - t0, 1), rss_max_mb=rss_mb()))
    log(f'fit fold{k} N-M3 n_fit={len(yf)} {TIMES[-1]["seconds"]}s')
    lines.loc[held.index, 'oof'] = risk(cal, held)
    vr['B_syn'][k] = risk(cal, bval)
    vr['A_pub'][k] = risk(cal, aval)
    del m, cal
    gc.collect()
same = (lines.set_index('kk')['oof'] == prev.loc[lines['kk'], 'oof_N-M3'].to_numpy())
REPRO = dict(lines=len(lines), oof_equal=int(same.sum()), ok=bool(same.all()))
log(f'reproducibility vs thrcv_lines.csv: {REPRO}')
if not SMOKE:
    assert REPRO['ok'], 'OOF risks differ from the previous run (thrcv_lines.csv)'

# ------------------------------------------------------------------------------------------------ table
s = lines['oof'].to_numpy()
wts = lines['rows'].to_numpy()
cust = lines.loc[lines['kk'] == 'GET /customer/']
assert len(cust) == 1
CUST = int(cust['oof'].iloc[0])
order_desc = lines.sort_values('oof', ascending=False)
table = []
for t in T_RANGE:
    fp = s >= t
    below = lines[lines['oof'] < t].sort_values(['oof', 'rows'], ascending=[False, False]).head(2)
    above = lines[lines['oof'] >= t].sort_values(['oof', 'rows'], ascending=[True, False]).head(2)
    b = [float(np.mean(vr['B_syn'][k] >= t)) for k in range(K)]
    a = [float(np.mean(vr['A_pub'][k] >= t)) for k in range(K)]
    table.append(dict(
        threshold=t, fp_lines=int(fp.sum()), line_fpr=float(fp.mean()), fp_rows=int(wts[fp].sum()), row_fpr=float(wts[fp].sum() / wts.sum()),
        per_10k=round(float(wts[fp].sum() / wts.sum()) * 10000, 1),
        b_syn_val_fp_rows_mean=float(np.mean([int((vr['B_syn'][k] >= t).sum()) for k in range(K)])),
        b_syn_val_fpr_mean=float(np.mean(b)), b_syn_val_fpr_min=float(min(b)), b_syn_val_fpr_max=float(max(b)),
        a_pub_val_recall_mean=float(np.mean(a)), a_pub_val_recall_min=float(min(a)), a_pub_val_recall_max=float(max(a)),
        a_pub_val_missed_mean=float(np.mean([int((vr['A_pub'][k] < t).sum()) for k in range(K)])),
        below_lines=' | '.join(f"{normalize(u)}({int(o)}, {int(n)}행)" for u, o, n in zip(below['uri'], below['oof'], below['rows'])),
        above_lines=' | '.join(f"{normalize(u)}({int(o)}, {int(n)}행)" for u, o, n in zip(above['uri'], above['oof'], above['rows'])),
        margin_to_customer=t - CUST))
with open(f'{OUT}/thrsens_table.csv', 'w', newline='') as h:
    w = csv.DictWriter(h, fieldnames=list(table[0]))
    w.writeheader()
    w.writerows(table)

# validation risks of the five fold models (row-level, for re-checking)
rows = []
for name, frame in (('B_syn', bval), ('A_pub', aval)):
    for i, j2_id in enumerate(frame['j2_id'].to_numpy()):
        rows.append(dict(set=name, j2_id=int(j2_id), **{f'fold{k}': int(vr[name][k][i]) for k in range(K)}))
pd.DataFrame(rows).to_csv(f'{OUT}/thrsens_val_risks.csv', index=False)

# spread between fold models (how much one row's risk moves when the training data changes by one fold)
spread = {}
for name in ('B_syn', 'A_pub'):
    r = vr[name]
    mean, rng = r.mean(axis=0), r.max(axis=0) - r.min(axis=0)
    for lo, hi in ((0, 100), (10, 50), (20, 40)):
        sel = (mean >= lo) & (mean <= hi)
        spread[f'{name} 평균 위험도 {lo}~{hi}'] = dict(rows=int(sel.sum()), **({} if not sel.any() else dict(
            range_median=float(np.median(rng[sel])), range_p75=float(np.percentile(rng[sel], 75)), range_p90=float(np.percentile(rng[sel], 90)),
            range_max=int(rng[sel].max()))))
top = [dict(kk=k, oof=int(o), rows=int(n), fold=int(f)) for k, o, n, f in zip(order_desc['kk'].head(12), order_desc['oof'].head(12),
                                                                           order_desc['rows'].head(12), order_desc['fold'].head(12))]

cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
cg_info = {}
for n in ('memory.peak', 'memory.max', 'memory.swap.max', 'memory.events'):
    try:
        cg_info[n] = open(f'/sys/fs/cgroup{cg}/{n}').read().strip()
    except OSError as e:
        cg_info[n] = f'unreadable: {e.__class__.__name__}'
events = dict(l.split() for l in cg_info.get('memory.events', '').splitlines() if len(l.split()) == 2)
json.dump(dict(smoke=SMOKE, reproducibility=REPRO, customer_oof=CUST, top_lines=top, table=table, fold_model_spread=spread,
               prototype_m3_reference='프로토타입 M3 기준점 83은 thrcv_candidates.csv 값을 그대로 쓴다(이번에 다시 계산하지 않음)'),
          open(f'{OUT}/thrsens_results.json', 'w'), ensure_ascii=False, indent=1)
json.dump(dict(smoke=SMOKE, python=platform.python_version(), sklearn=sklearn.__version__, seed=SEED, hgb_iter=HGB_ITER, mem_available_start_mb=MEM0,
               fits=TIMES, seconds=round(time.time() - STARTED, 1), peak_rss_mb=rss_mb(), cgroup=cg, cgroup_info=cg_info,
               oom=events.get('oom'), oom_kill=events.get('oom_kill'), script_sha256=sha256(os.path.abspath(__file__))),
          open(f'{OUT}/thrsens_meta.json', 'w'), ensure_ascii=False, indent=1)
log(f'done seconds={round(time.time() - STARTED, 1)} peak_rss={rss_mb()}MB memory.peak={cg_info.get("memory.peak")} oom_kill={events.get("oom_kill")}')
