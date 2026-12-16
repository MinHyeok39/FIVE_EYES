#!/usr/bin/env python3
"""J4-3b: preliminary retraining of M2/M3 with real normal traffic (11/19 run 1) and comparison with the J2 prototype.

Approved 2026-11-23 (2nd/3rd-stage decisions). Local only. Same features and hyperparameters as J2 (M2 = B+K RF,
M3 = B+K + chi2 500 of char 1-4 digits kept, HGB), sigmoid calibration, SEED 20261110.

Composition (data/j4/dataset.csv, built and locked by j4_build_data.py)
  fit  = J2 fit split (A_pub 2,857 + B_syn 3,668, reproduced with the J2 code and seed) + R_train (133 real lines, fit only)
  cal  = J2 cal split (2,175)      val = J2 val split (2,175, PR-AUC check and B_syn reference FPR only)
  threshold set = R_thr (11/19 run 2, 790 rows): threshold t = lowest integer risk with FPR on R_thr <= 0.5 / 1 / 2 %
Compared models: prototype M2/M3 (models/j2, not retrained) at the original thresholds and at thresholds recomputed with
the new rule on R_thr; new M2/M3 (models/j4).
E2 (unseen attack type): for each of the 8 types, drop that type from fit/cal, retrain, threshold on R_thr, recall on the
held-out type. Done for the new composition and for the prototype composition (no R_train); J2 values kept for reference.
No threshold, data or hyperparameter is chosen from test results.

Run: systemd-run --user --scope --unit=fe-ml-j4-train -p MemoryMax=900M -p MemorySwapMax=0 \
       nice -n 19 env OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 .venv-ml/bin/python -I scripts/j4_train_eval.py
  --smoke DIR : 15% training sample, 20 trees / 20 iterations, 2 E2 types, outputs only under DIR (code-path check)
Exit 9: MemAvailable < 1,400 MB at start (nothing run).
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

import collections, csv, functools, gc, hashlib, json, platform, re, resource
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
import numpy as np
import pandas as pd
import joblib, sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_selection import SelectKBest, chi2
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from j2_common import SEED, ML_TYPES, FORBIDDEN, normalize, check_feature_names

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
SMOKE = bool(args.smoke)
OUT = args.smoke if SMOKE else 'reports/j4'
MODELS = f'{OUT}/models' if SMOKE else 'models/j4'
if SMOKE and os.path.abspath(OUT).startswith(os.path.expanduser('~/fe-ml')):
    sys.exit('refused: smoke output must be outside ~/fe-ml')
os.makedirs(OUT, mode=0o700, exist_ok=True)
os.makedirs(MODELS, mode=0o700, exist_ok=True)
OUTPUTS = ['run_log.txt', 'results.json', 'thresholds.json', 'test_risks.csv', 'artex_shapes.csv', 'e2.csv', 'fpr.csv', 'fp_lines.csv', 'run_meta.json']
if not SMOKE:
    for name in OUTPUTS:
        if os.path.exists(f'{OUT}/{name}'):
            sys.exit(f'refused: {OUT}/{name} exists')
    for name in ('m2.joblib', 'm3.joblib', 'MODELS.sha256'):
        if os.path.exists(f'{MODELS}/{name}'):
            sys.exit(f'refused: {MODELS}/{name} exists')

TARGETS = (0.005, 0.01, 0.02)
TNAME = {0.005: '0.5%', 0.01: '1%', 0.02: '2%'}
MAX_FEATURES = 20000
N_TREES = 20 if SMOKE else 200
HGB_ITER = 20 if SMOKE else 200
CHI2_K = 500
A_CFG = ('char', (1, 4), False)          # J2 E1 choice: char 1-4, digits kept
STARTED = time.time()
LOG = open(f'{OUT}/run_log.txt', 'a', buffering=1)
TIMES = []


def rss_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def log(msg):
    line = f'{time.strftime("%H:%M:%S")} +{time.time() - STARTED:7.1f}s rss_max={rss_mb()}MB {msg}'
    print(line, file=sys.stderr, flush=True)
    LOG.write(line + '\n')


def sha256(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def save_json(name, obj):
    with open(f'{OUT}/{name}', 'w') as handle:
        json.dump(obj, handle, ensure_ascii=False, indent=1, default=lambda o: o.item() if hasattr(o, 'item') else str(o))


log(f'start smoke={SMOKE} mem_available_start={MEM0}MB python={platform.python_version()} sklearn={sklearn.__version__}')

# ------------------------------------------------------------------------------------------------ data (hash-checked)
for line in open('data/j4/MANIFEST_build.sha256'):
    digest, path = line.split()
    assert sha256(path) == digest, f'hash mismatch {path}'
ds = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
fb = pd.read_csv('data/j4/features_BK.csv', dtype={'id': str})
br = json.load(open('data/j4/build_report.json'))
B_COLS, K_COLS = br['b_columns'], br['k_columns']
assert list(fb.columns) == ['id'] + B_COLS + K_COLS
assert not check_feature_names(B_COLS + K_COLS)
df = ds.merge(fb, on='id', how='left', validate='1:1')
for c in ('label', 'in_train_kk', 'in_r19_kk', 'quote'):
    df[c] = df[c].astype(int)
MODEL_INPUT = ['uri'] + B_COLS + K_COLS
assert not [c for c in MODEL_INPUT if c.lower() in FORBIDDEN]
FEATS = B_COLS + K_COLS                    # J2 choice B+K for both M2 and M3

# J2 split, reproduced: J2 train = B_syn + A_pub in J2 dataset order
df['j2_id'] = df['src'].map(lambda s: int(s[3:]) if s.startswith('j2:') else -1)
base = df[df['set'].isin(['B_syn', 'A_pub'])].sort_values('j2_id').reset_index(drop=True)
y_base, g_base = base['label'].to_numpy(), base['group'].to_numpy()
outer = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(base[MODEL_INPUT], y_base, g_base))
val_i, cal_i = outer[0][1], outer[1][1]
fit_i = np.setdiff1d(np.arange(len(base)), np.concatenate([val_i, cal_i]))
assert (len(fit_i), len(cal_i), len(val_i)) == (6525, 2175, 2175)
j2ds = pd.read_csv('data/j2/dataset.csv', dtype=str, keep_default_na=False)
j2tr = j2ds[j2ds['set'].isin(['B_syn', 'A_pub'])].reset_index(drop=True)
o2 = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(j2tr, j2tr['label'].astype(int), j2tr['group']))
assert set(j2tr['id'].iloc[o2[0][1]].astype(int)) == set(base['j2_id'].iloc[val_i]) and set(j2tr['id'].iloc[o2[1][1]].astype(int)) == set(base['j2_id'].iloc[cal_i])
del j2ds, j2tr
r_train = df[df['set'] == 'R_train'].reset_index(drop=True)
r_thr = df[df['set'] == 'R_thr'].reset_index(drop=True)
assert (len(r_train), len(r_thr)) == (133, 790)
if SMOKE:
    rs = np.random.RandomState(SEED)
    fit_i, cal_i, val_i = (np.sort(rs.choice(ix, size=max(50, len(ix) * 15 // 100), replace=False)) for ix in (fit_i, cal_i, val_i))
log(f'split fit={len(fit_i)}+R_train {len(r_train)} cal={len(cal_i)} val={len(val_i)} threshold={len(r_thr)}')


# ------------------------------------------------------------------------------------------------ models (J2 definitions)
def tfidf(a):
    analyzer, ngram, digits = a
    return TfidfVectorizer(analyzer=analyzer, ngram_range=ngram, min_df=2, max_features=MAX_FEATURES, sublinear_tf=True,
                           lowercase=False, dtype=np.float32, preprocessor=functools.partial(normalize, digits=digits))


def make_m2():
    return Pipeline([('cols', ColumnTransformer([('b', 'passthrough', FEATS)])),
                     ('clf', RandomForestClassifier(n_estimators=N_TREES, min_samples_leaf=3, class_weight='balanced', n_jobs=1, random_state=SEED))])


def make_m3():
    return Pipeline([('cols', ColumnTransformer([('a', Pipeline([('tfidf', tfidf(A_CFG)), ('chi2', SelectKBest(chi2, k=CHI2_K))]), 'uri'),
                                                 ('b', 'passthrough', FEATS)], sparse_threshold=0)),
                     ('clf', HistGradientBoostingClassifier(max_iter=HGB_ITER, early_stopping=True, validation_fraction=0.1,
                                                            class_weight='balanced', random_state=SEED))])


MAKERS = {'M2': make_m2, 'M3': make_m3}


def fit_cal(make, Xf, yf, Xc, yc, label):
    t0 = time.time()
    m = make()
    m.fit(Xf, yf)
    cal = CalibratedClassifierCV(FrozenEstimator(m), method='sigmoid')
    cal.fit(Xc, yc)
    secs = round(time.time() - t0, 1)
    TIMES.append(dict(label=label, n_fit=len(yf), n_cal=len(yc), seconds=secs, rss_max_mb=rss_mb()))
    log(f'fit {label} n_fit={len(yf)} n_cal={len(yc)} {secs}s')
    return cal


def risk_of(cal, Xs):
    p = cal.predict_proba(Xs)[:, 1]
    return p, np.rint(100 * p).astype(int)


def thresholds(benign_risk):
    return {TNAME[t_]: next(t for t in range(0, 102) if np.mean(benign_risk >= t) <= t_) for t_ in TARGETS}


def fit_parts(idx_fit, with_real):
    X = base.iloc[idx_fit][MODEL_INPUT]
    y = y_base[idx_fit]
    if with_real:
        X = pd.concat([X, r_train[MODEL_INPUT]], ignore_index=True)
        y = np.concatenate([y, r_train['label'].to_numpy()])
    return X, y


# ------------------------------------------------------------------------------------------------ final models
CAL = {}
Xf, yf = fit_parts(fit_i, True)
Xc, yc = base.iloc[cal_i][MODEL_INPUT], y_base[cal_i]
final = {}
for mid, make in MAKERS.items():
    cal = fit_cal(make, Xf, yf, Xc, yc, f'final N-{mid}')
    CAL[f'N-{mid}'] = cal
    path = f'{MODELS}/{mid.lower()}.joblib'
    joblib.dump(cal, path, compress=3)
    final[f'N-{mid}'] = dict(file=path, bytes=os.path.getsize(path), sha256=sha256(path), n_fit=len(yf), n_fit_real=len(r_train), n_cal=len(yc))
with open(f'{MODELS}/MODELS.sha256', 'w') as handle:
    for mid in MAKERS:
        handle.write(f"{final[f'N-{mid}']['sha256']}  {final[f'N-{mid}']['file']}\n")
for mid in MAKERS:
    CAL[f'P-{mid}'] = joblib.load(f'models/j2/{mid.lower()}.joblib')
proto_final = json.load(open('reports/j2/final.json'))['models']
TH = {}
for m in ('P-M2', 'P-M3', 'N-M2', 'N-M3'):
    TH[m] = thresholds(risk_of(CAL[m], r_thr[MODEL_INPUT])[1])
TH_ORIG = {f'P-{mid}': proto_final[mid]['thresholds'] for mid in MAKERS}
VARIANTS = [('P-M2@원래', 'P-M2', TH_ORIG['P-M2']), ('P-M2@새규칙', 'P-M2', TH['P-M2']),
            ('P-M3@원래', 'P-M3', TH_ORIG['P-M3']), ('P-M3@새규칙', 'P-M3', TH['P-M3']),
            ('N-M2', 'N-M2', TH['N-M2']), ('N-M3', 'N-M3', TH['N-M3'])]
save_json('thresholds.json', dict(rule='R_thr(11/19 2차 790행) 오탐률이 목표 이하가 되는 가장 낮은 정수 위험도(0~101)',
                                  new_rule=TH, prototype_original=TH_ORIG, variants={v: th for v, _, th in VARIANTS}))
log('thresholds computed on R_thr')

# reproducibility check: rebuild the prototype composition and compare with models/j2 on R_thr (not a test set)
repro = {}
if not SMOKE:
    Xp, yp = fit_parts(fit_i, False)
    for mid, make in MAKERS.items():
        cal = fit_cal(make, Xp, yp, Xc, yc, f'repro P-{mid}')
        a = risk_of(cal, r_thr[MODEL_INPUT])[0]
        b = risk_of(CAL[f'P-{mid}'], r_thr[MODEL_INPUT])[0]
        repro[mid] = dict(max_abs_prob_diff=float(np.max(np.abs(a - b))), identical_risk_share=float(np.mean(np.rint(100 * a) == np.rint(100 * b))))
        del cal
        gc.collect()
    log('prototype reproducibility check done')

# ------------------------------------------------------------------------------------------------ scoring (validation, threshold and test rows)
ev_parts = [df[df['set'].isin(['R_thr', 'R_test', 'T_artex', 'T_artex_ref', 'T_browser', 'T_hardneg', 'T_hardneg_hold'])]]
bval = base.iloc[val_i].copy()
bval['set'] = np.where(bval['set'] == 'B_syn', 'B_syn_val', 'A_pub_val')
ev_parts.append(bval)
ev = pd.concat(ev_parts, ignore_index=True)
for m in ('P-M2', 'P-M3', 'N-M2', 'N-M3'):
    ev[f'risk_{m}'] = risk_of(CAL[m], ev[MODEL_INPUT])[1]
for v, m, th in VARIANTS:
    for t in TNAME.values():
        ev[f'alert_{v}_{t}'] = (ev[f'risk_{m}'] >= th[t]).astype(int)
ev['decoded'] = ev['uri'].map(normalize)
risk_cols = [c for c in ev.columns if c.startswith(('risk_', 'alert_'))]
ev[['id', 'set', 'group', 'type', 'run', 'method', 'uri', 'kk', 'in_train_kk', 'in_r19_kk', 'quote'] + risk_cols].to_csv(f'{OUT}/test_risks.csv', index=False)
log('scoring done')
val = ev[ev['set'].isin(['B_syn_val', 'A_pub_val'])]
val_auc = {m: dict(pr_auc=float(average_precision_score(val['label'], val[f'risk_{m}'])), roc_auc=float(roc_auc_score(val['label'], val[f'risk_{m}'])))
           for m in ('P-M2', 'P-M3', 'N-M2', 'N-M3')}


# ------------------------------------------------------------------------------------------------ false-positive tables
def fp_block(g):
    out = dict(rows=len(g), unique=int(g['kk'].nunique()))
    for v, _, _ in VARIANTS:
        for t in TNAME.values():
            a = g[f'alert_{v}_{t}']
            out[f'{v}|{t}'] = dict(fp_rows=int(a.sum()), fpr=float(a.mean()) if len(g) else None,
                                   fp_unique=int(g.loc[a == 1, 'kk'].nunique()), fpr_unique=float(g.loc[a == 1, 'kk'].nunique() / max(1, g['kk'].nunique())))
    return out


S = lambda name: ev[ev['set'] == name]
fpr = {
    'R_test 전체': fp_block(S('R_test')),
    'R_test 3차': fp_block(S('R_test')[S('R_test')['run'] == '3']),
    'R_test 4차': fp_block(S('R_test')[S('R_test')['run'] == '4']),
    'R_test 학습에 없던 줄': fp_block(S('R_test')[S('R_test')['in_train_kk'] == 0]),
    'R_test 학습에 있던 줄': fp_block(S('R_test')[S('R_test')['in_train_kk'] == 1]),
    'R_test 11/19에 없던 줄': fp_block(S('R_test')[S('R_test')['in_r19_kk'] == 0]),
    'R_test 작은따옴표 줄': fp_block(S('R_test')[S('R_test')['quote'] == 1]),
    'T_browser 전체': fp_block(S('T_browser')),
    'T_browser 학습에 있던 줄': fp_block(S('T_browser')[S('T_browser')['in_train_kk'] == 1]),
    'T_browser 학습에 없던 줄': fp_block(S('T_browser')[S('T_browser')['in_train_kk'] == 0]),
    'T_hardneg(참고)': fp_block(S('T_hardneg')),
    'T_hardneg 작은따옴표 줄(참고)': fp_block(S('T_hardneg')[S('T_hardneg')['quote'] == 1]),
    'R_thr(기준점 세트)': fp_block(S('R_thr')),
    'B_syn 검증(참고)': fp_block(S('B_syn_val')),
}
assert fpr['R_test 전체']['rows'] == 2010 or SMOKE
assert (fpr['R_test 학습에 없던 줄']['rows'], fpr['R_test 학습에 없던 줄']['unique']) == (302, 199)
assert (fpr['T_browser 학습에 있던 줄']['rows'], fpr['T_browser 학습에 없던 줄']['rows']) == (67, 21)
with open(f'{OUT}/fpr.csv', 'w', newline='') as handle:
    w = csv.writer(handle)
    w.writerow(['subset', 'rows', 'unique', 'variant', 'target', 'fp_rows', 'fpr', 'fp_unique', 'fpr_unique'])
    for name, blk in fpr.items():
        for v, _, _ in VARIANTS:
            for t in TNAME.values():
                x = blk[f'{v}|{t}']
                w.writerow([name, blk['rows'], blk['unique'], v, t, x['fp_rows'], x['fpr'], x['fp_unique'], x['fpr_unique']])

hold = {gid: {m: f"{g[f'risk_{m}'].min()}~{g[f'risk_{m}'].max()}" for m in ('P-M2', 'P-M3', 'N-M2', 'N-M3')} | dict(n=len(g), decoded=g['decoded'].iloc[0])
        for gid, g in S('T_hardneg_hold').groupby('group')}
ops = {v: {t: round(fpr['R_test 전체'][f'{v}|{t}']['fpr'] * 10000, 1) for t in TNAME.values()} for v, _, _ in VARIANTS}

# false-positive line list (any variant, any target) on benign test sets
fp_rows = []
alert_cols = [c for c in ev.columns if c.startswith('alert_')]
for s in ('R_test', 'T_browser', 'T_hardneg', 'T_hardneg_hold'):
    g = S(s)
    flagged = g[g[alert_cols].sum(axis=1) > 0]
    for (method, uri), gg in flagged.groupby(['method', 'uri']):
        r = dict(set=s, method=method, decoded=gg['decoded'].iloc[0], uri=uri, rows=len(gg), quote=int(gg['quote'].iloc[0]),
                 in_train=int(gg['in_train_kk'].iloc[0]), runs=' '.join(sorted(set(gg['run']) - {''})))
        for m in ('P-M2', 'P-M3', 'N-M2', 'N-M3'):
            r[f'risk_{m}'] = int(gg[f'risk_{m}'].iloc[0])
        for v, _, _ in VARIANTS:
            r[f'alert_{v}'] = '/'.join(t for t in TNAME.values() if gg[f'alert_{v}_{t}'].iloc[0] == 1) or '-'
        fp_rows.append(r)
fp_rows.sort(key=lambda r: (r['set'], -r['quote'], -max(r[f'risk_{m}'] for m in ('N-M2', 'N-M3'))))
with open(f'{OUT}/fp_lines.csv', 'w', newline='') as handle:
    w = csv.DictWriter(handle, fieldnames=list(fp_rows[0]) if fp_rows else ['set'])
    w.writeheader()
    w.writerows(fp_rows)
log(f'fp tables done')

# ------------------------------------------------------------------------------------------------ ARTEX (E3-style)
shapes = {r['shape_id']: r for r in csv.DictReader(open('data/j1/artex_shapes.csv'))}


def v1_range(text):
    m = re.search(r'미탐 (\d+)~(\d+)', text)
    return (int(m.group(1)), int(m.group(2))) if m else None


SURI_MISSED = sorted(s for s in shapes if shapes[s]['ml_target'] == 'Y' and v1_range(shapes[s]['v1_suricata'])[1] > 0)
ta = S('T_artex')
shape_rows = []
for sid, g in ta.groupby('group'):
    sh = shapes[sid]
    row = dict(shape_id=sid, type=sh['type'], request_line=f"{sh['method']} {sh['path']}" + (f"?{sh['payload']}" if sh['param_names'] else ''),
               rows=len(g), v1_suricata_miss='~'.join(map(str, v1_range(sh['v1_suricata']))), suricata_missed=int(sid in SURI_MISSED))
    for m in ('P-M2', 'P-M3', 'N-M2', 'N-M3'):
        r = g[f'risk_{m}']
        row[f'risk_{m}'] = f'{r.min()}' if r.min() == r.max() else f'{r.min()}~{r.max()}'
    for v, _, _ in VARIANTS:
        for t in TNAME.values():
            row[f'det_{v}_{t}'] = int(g[f'alert_{v}_{t}'].sum())
    shape_rows.append(row)
with open(f'{OUT}/artex_shapes.csv', 'w', newline='') as handle:
    w = csv.DictWriter(handle, fieldnames=list(shape_rows[0]))
    w.writeheader()
    w.writerows(shape_rows)
artex = {}
for v, _, _ in VARIANTS:
    for t in TNAME.values():
        det = ta[ta[f'alert_{v}_{t}'] == 1]
        dshapes = sorted(det['group'].unique())
        full = sum(int(g[f'alert_{v}_{t}'].sum()) == len(g) for _, g in ta.groupby('group'))
        caught = [s for s in dshapes if s in SURI_MISSED]
        artex[f'{v}|{t}'] = dict(rows=int(len(det)), recall=float(len(det) / len(ta)), shapes_any=len(dshapes), shapes_all_rows=int(full),
                                 suricata_missed_shapes_caught=len(caught), suricata_missed_shapes_total=len(SURI_MISSED),
                                 missed_shapes=sorted(set(ta['group']) - set(dshapes)),
                                 v1_miss_sum_of_caught=(sum(v1_range(shapes[s]['v1_suricata'])[0] for s in caught),
                                                        sum(v1_range(shapes[s]['v1_suricata'])[1] for s in caught)))
log('artex done')

# ------------------------------------------------------------------------------------------------ E2 (leave one type out)
e2_types = ML_TYPES[:2] if SMOKE else ML_TYPES
e2 = []
for comp, with_real in (('N', True), ('P', False)):
    for typ in e2_types:
        keep = ~((base['set'] == 'A_pub') & (base['type'] == typ)).to_numpy()
        held = np.where(~keep)[0]
        fi, ci = fit_i[keep[fit_i]], cal_i[keep[cal_i]]
        Xf2, yf2 = fit_parts(fi, with_real)
        for mid, make in MAKERS.items():
            cal = fit_cal(make, Xf2, yf2, base.iloc[ci][MODEL_INPUT], y_base[ci], f'E2 {comp}-{mid} without {typ}')
            th = thresholds(risk_of(cal, r_thr[MODEL_INPUT])[1])
            r_h = risk_of(cal, base.iloc[held][MODEL_INPUT])[1]
            e2.append(dict(composition=comp, model=mid, type=typ, held_rows=len(held), held_groups=int(len(set(g_base[held]))),
                           thresholds=th, mean_risk=float(r_h.mean()), median_risk=float(np.median(r_h)),
                           recall={t: float(np.mean(r_h >= th[t])) for t in TNAME.values()}))
            del cal
            gc.collect()
j2e2 = json.load(open('reports/j2/e2.json'))
for row in j2e2:
    for mid in MAKERS:
        e2.append(dict(composition='J2(옛 규칙)', model=mid, type=row['type'], held_rows=row['test_rows'], held_groups=row['test_payload_groups'],
                       thresholds=row[mid]['thresholds'], mean_risk=row[mid]['mean_risk'], median_risk=row[mid]['median_risk'], recall=row[mid]['recall']))
with open(f'{OUT}/e2.csv', 'w', newline='') as handle:
    w = csv.writer(handle)
    w.writerow(['composition', 'model', 'type', 'held_rows', 'thr_0.5%', 'thr_1%', 'thr_2%', 'recall_0.5%', 'recall_1%', 'recall_2%', 'mean_risk'])
    for r in e2:
        w.writerow([r['composition'], r['model'], r['type'], r['held_rows']] + [r['thresholds'][t] for t in TNAME.values()]
                   + [r['recall'][t] for t in TNAME.values()] + [r['mean_risk']])
e2_mean = {}
for comp in ('N', 'P', 'J2(옛 규칙)'):
    for mid in MAKERS:
        rr = [r for r in e2 if r['composition'] == comp and r['model'] == mid]
        if rr:
            e2_mean[f'{comp}-{mid}'] = {t: float(np.mean([r['recall'][t] for r in rr])) for t in TNAME.values()} | dict(types=len(rr))
log('E2 done')

# ------------------------------------------------------------------------------------------------ meta
cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
cg_info = {}
for name in ('memory.peak', 'memory.max', 'memory.swap.max', 'memory.events'):
    try:
        cg_info[name] = open(f'/sys/fs/cgroup{cg}/{name}').read().strip()
    except OSError as e:
        cg_info[name] = f'unreadable: {e.__class__.__name__}'
events = dict(line.split() for line in cg_info.get('memory.events', '').splitlines() if len(line.split()) == 2)
save_json('results.json', dict(
    smoke=SMOKE, thresholds=dict(new_rule=TH, prototype_original=TH_ORIG), val_auc=val_auc, reproducibility=repro, fpr=fpr, ops_per_10k=ops,
    hold_risk=hold, artex=artex, e2_mean=e2_mean, e2=e2, final=final,
    sets={k: int(v) for k, v in ev['set'].value_counts().items()}, suricata_missed_shapes=SURI_MISSED))
save_json('run_meta.json', dict(
    smoke=SMOKE, python=platform.python_version(), sklearn=sklearn.__version__, numpy=np.__version__, pandas=pd.__version__, joblib=joblib.__version__,
    seed=SEED, n_trees=N_TREES, hgb_iter=HGB_ITER, chi2_k=CHI2_K, max_features=MAX_FEATURES, a_cfg=str(A_CFG), feats='B+K',
    mem_available_start_mb=MEM0, fits=TIMES, seconds=round(time.time() - STARTED, 1), peak_rss_mb=rss_mb(), cgroup=cg, cgroup_info=cg_info,
    oom_kill=events.get('oom_kill'), oom=events.get('oom'),
    data_sha256={p: sha256(p) for p in ('data/j4/dataset.csv', 'data/j4/features_BK.csv', 'data/j4/build_report.json', 'models/j2/m2.joblib',
                                         'models/j2/m3.joblib', 'reports/j2/final.json', 'reports/j2/e2.json', 'data/j1/artex_shapes.csv')},
    script_sha256=sha256(os.path.abspath(__file__))))
log(f'done seconds={round(time.time() - STARTED, 1)} peak_rss={rss_mb()}MB cgroup={cg} memory.peak={cg_info.get("memory.peak")} oom_kill={events.get("oom_kill")}')
