#!/usr/bin/env python3
"""J4-8a: final new M3 (기준점_고정.json '적용_예정_모델') and score-scale check on the J2 validation split. No test set is read.

Approved 2026-11-23 (test-set evaluation approval). Kept in reports/j4 (approved write paths: data/j4, models/j4, reports/j4).
  fit = J2 fit split (6,525 rows) + 11/19 real normal lines (runs 1-2, 235 lines) not already in fit by kk (label 0)
  cal = J2 cal split (2,175 rows). Definitions, hyperparameters and SEED = models/j4/m3.joblib (checked by parameters).
Scale check: at the fixed thresholds 29 and 38, B_syn validation FPR (1,223 rows) and A_pub validation recall (952 rows) of the final
model must lie inside [min, max] of the five fold models in reports/j4/thrsens_table.csv (compared as row counts, bounds inclusive).
Outputs: models/j4/m3_final.joblib, models/j4/MODELS_final.sha256, reports/j4/final_scale_check.json, reports/j4/final_train_run_log.txt.
The test script (j4_final_test.py) refuses to run unless final_scale_check.json says pass.
Run: systemd-run --user --scope -p MemoryMax=900M -p MemorySwapMax=0 nice -n 19 env OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
       .venv-ml/bin/python -I reports/j4/j4_final_train.py
Exit 9: MemAvailable < 1,400 MB at start (nothing run).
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

import collections, csv, functools, gc, hashlib, json, platform, resource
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
OUT, MODELS = 'reports/j4', 'models/j4'
MODEL_PATH, MODEL_MAN, CHECK = f'{MODELS}/m3_final.joblib', f'{MODELS}/MODELS_final.sha256', f'{OUT}/final_scale_check.json'
for p in (MODEL_PATH, MODEL_MAN, CHECK, f'{OUT}/final_train_run_log.txt'):
    if os.path.exists(p):
        sys.exit(f'refused: {p} exists')
MAX_FEATURES, CHI2_K, HGB_ITER = 20000, 500, 200
A_CFG = ('char', (1, 4), False)
STARTED = time.time()
LOG = open(f'{OUT}/final_train_run_log.txt', 'a', buffering=1)


def rss_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def log(msg):
    line = f'{time.strftime("%H:%M:%S")} +{time.time() - STARTED:7.1f}s rss_max={rss_mb()}MB {msg}'
    print(line, file=sys.stderr, flush=True)
    LOG.write(line + '\n')


def sha256(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def check_manifest(man):
    for line in open(man):
        digest, path = line.split(maxsplit=1)
        assert sha256(path.strip()) == digest, f'hash mismatch {path.strip()}'


log(f'start mem_available_start={MEM0}MB')
for man in ('data/j4/MANIFEST_build.sha256', 'reports/j4/MANIFEST_thrfix.sha256', 'reports/j4/MANIFEST_thrsens.sha256', 'models/j4/MODELS.sha256'):
    check_manifest(man)
FIX = json.load(open('reports/j4/기준점_고정.json'))
T_MAIN, T_CMP = FIX['기준점']['기본'], FIX['기준점']['비교']
assert (T_MAIN, T_CMP) == (38, 29)
SENS = {int(r['threshold']): r for r in csv.DictReader(open('reports/j4/thrsens_table.csv', newline=''))}

# ------------------------------------------------------------------------------------------------ data (A_pub/B_syn and 11/19 real lines only)
ds = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
ds = ds[ds['set'].isin(['A_pub', 'B_syn'])].copy()          # test sets dropped here, never used
fb = pd.read_csv('data/j4/features_BK.csv', dtype={'id': str})
br = json.load(open('data/j4/build_report.json'))
FEATS = br['b_columns'] + br['k_columns']
MODEL_INPUT = ['uri'] + FEATS
assert not check_feature_names(FEATS) and not [c for c in MODEL_INPUT if c.lower() in FORBIDDEN]
df = ds.merge(fb, on='id', how='left', validate='1:1')
del ds, fb
df['label'] = df['label'].astype(int)
df['j2_id'] = df['src'].str[3:].astype(int)
base = df.sort_values('j2_id').reset_index(drop=True)
del df
y_base = base['label'].to_numpy()
outer = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(np.zeros(len(base)), y_base, base['group'].to_numpy()))
val_i, cal_i = outer[0][1], outer[1][1]
fit_i = np.setdiff1d(np.arange(len(base)), np.concatenate([val_i, cal_i]))
assert (len(fit_i), len(cal_i), len(val_i)) == (6525, 2175, 2175)
vb = json.load(open('data/j4/verify_build.json'))
assert vb['all_ok'] and vb['2_split']['ok']
kk_of = lambda m, u: m.upper() + ' ' + normalize(u, digits=False)
base['kk'] = [kk_of(m, u) for m, u in zip(base['method'], base['uri'])]
fit_df, cal_df, val_df = base.iloc[fit_i], base.iloc[cal_i], base.iloc[val_i]
bval, aval = val_df[val_df['set'] == 'B_syn'], val_df[val_df['set'] == 'A_pub']
assert (len(bval), len(aval)) == (1223, 952)

real = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if r['excluded_reason'] == '' and r['run'] in ('1', '2')]
assert len(real) == 1475
cnt = collections.Counter(kk_of(r['method'], r['uri']) for r in real)
first = {}
for r in real:
    first.setdefault(kk_of(r['method'], r['uri']), r)
lines = pd.DataFrame([dict(kk=k, method=r['method'], uri=r['uri'], rows=cnt[k]) for k, r in first.items()])
assert len(lines) == 235
feat = pd.DataFrame([{**features_B(m, u), **features_K(m, u)} for m, u in zip(lines['method'], lines['uri'])])
lines = pd.concat([lines, feat[FEATS]], axis=1)
lines['label'] = 0
add = lines[~lines['kk'].isin(set(fit_df['kk']))]
train_kk = set(fit_df['kk']) | set(lines['kk'])


# ------------------------------------------------------------------------------------------------ model (same definition as models/j4/m3.joblib)
def tfidf(a):
    analyzer, ngram, digits = a
    return TfidfVectorizer(analyzer=analyzer, ngram_range=ngram, min_df=2, max_features=MAX_FEATURES, sublinear_tf=True,
                           lowercase=False, dtype=np.float32, preprocessor=functools.partial(normalize, digits=digits))


def make_m3():
    return Pipeline([('cols', ColumnTransformer([('a', Pipeline([('tfidf', tfidf(A_CFG)), ('chi2', SelectKBest(chi2, k=CHI2_K))]), 'uri'),
                                                 ('b', 'passthrough', FEATS)], sparse_threshold=0)),
                     ('clf', HistGradientBoostingClassifier(max_iter=HGB_ITER, early_stopping=True, validation_fraction=0.1,
                                                            class_weight='balanced', random_state=SEED))])


def norm_params(est):
    out = {}
    for k, v in est.get_params(deep=True).items():
        if isinstance(v, functools.partial):
            v = ('partial', v.func.__name__, tuple(sorted(v.keywords.items())))
        elif hasattr(v, 'get_params'):
            v = type(v).__name__
        out[k] = repr(v)
    return out


saved = joblib.load('models/j4/m3.joblib').estimator.estimator
assert norm_params(saved) == norm_params(make_m3()), 'M3 definition differs from models/j4/m3.joblib'
del saved
gc.collect()

Xf = pd.concat([fit_df[MODEL_INPUT], add[MODEL_INPUT]], ignore_index=True)
yf = np.concatenate([fit_df['label'].to_numpy(), add['label'].to_numpy()])
t0 = time.time()
m = make_m3()
m.fit(Xf, yf)
cal = CalibratedClassifierCV(FrozenEstimator(m), method='sigmoid')
cal.fit(cal_df[MODEL_INPUT], cal_df['label'].to_numpy())
fit_seconds = round(time.time() - t0, 1)
log(f'fit final N-M3 n_fit={len(yf)} (J2 fit {len(fit_df)} + real lines {len(add)}) n_cal={len(cal_df)} {fit_seconds}s')
assert norm_params(cal.estimator.estimator) == norm_params(make_m3())
joblib.dump(cal, MODEL_PATH, compress=3)
with open(MODEL_MAN, 'x') as h:
    h.write(f'{sha256(MODEL_PATH)}  {MODEL_PATH}\n')
log(f'saved {MODEL_PATH} sha256={sha256(MODEL_PATH)}')


def risk(X):
    return np.rint(100 * cal.predict_proba(X[MODEL_INPUT])[:, 1]).astype(int)


# ------------------------------------------------------------------------------------------------ scale check (validation split only)
rb, ra = risk(bval), risk(aval)
check, ok = {}, True
for t in (T_CMP, T_MAIN):
    s = SENS[t]
    b_cnt, a_cnt = int((rb >= t).sum()), int((ra >= t).sum())
    b_lo, b_hi = round(float(s['b_syn_val_fpr_min']) * len(bval)), round(float(s['b_syn_val_fpr_max']) * len(bval))
    a_lo, a_hi = round(float(s['a_pub_val_recall_min']) * len(aval)), round(float(s['a_pub_val_recall_max']) * len(aval))
    b_ok, a_ok = b_lo <= b_cnt <= b_hi, a_lo <= a_cnt <= a_hi
    ok = ok and b_ok and a_ok
    check[str(t)] = dict(
        b_syn_val=dict(fp_rows=b_cnt, rows=len(bval), fpr=b_cnt / len(bval), fold_range_rows=[b_lo, b_hi],
                       fold_range=[float(s['b_syn_val_fpr_min']), float(s['b_syn_val_fpr_max'])], fold_mean=float(s['b_syn_val_fpr_mean']), inside=b_ok),
        a_pub_val=dict(detected_rows=a_cnt, rows=len(aval), recall=a_cnt / len(aval), fold_range_rows=[a_lo, a_hi],
                       fold_range=[float(s['a_pub_val_recall_min']), float(s['a_pub_val_recall_max'])], fold_mean=float(s['a_pub_val_recall_mean']), inside=a_ok))
log(f'scale check pass={ok} {json.dumps(check, ensure_ascii=False)}')

# information only (training data, in-sample): the final model's risks on the 235 real lines and its B_syn validation alerts
lr = risk(lines)
top_lines = [dict(kk=k, risk=int(r), rows=int(n)) for k, r, n in sorted(zip(lines['kk'], lr, lines['rows']), key=lambda x: -x[1])[:8]]
bsyn_alerts = [dict(j2_id=int(j), risk=int(r), decoded=normalize(u)) for j, r, u in zip(bval['j2_id'], rb, bval['uri']) if r >= T_CMP]

cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
cg_info = {}
for n in ('memory.peak', 'memory.max', 'memory.swap.max', 'memory.events'):
    try:
        cg_info[n] = open(f'/sys/fs/cgroup{cg}/{n}').read().strip()
    except OSError as e:
        cg_info[n] = f'unreadable: {e.__class__.__name__}'
events = dict(l.split() for l in cg_info.get('memory.events', '').splitlines() if len(l.split()) == 2)
with open(CHECK, 'x') as h:
    json.dump({'pass': ok, **dict(
        rule='묶음 모델 5개의 [최소, 최대] 안(행 수로 비교, 경계 포함)이면 통과. 하나라도 벗어나면 시험 세트를 읽지 않는다',
        thresholds=dict(main=T_MAIN, compare=T_CMP), check=check,
        model=dict(path=MODEL_PATH, sha256=sha256(MODEL_PATH), n_fit=len(yf), n_fit_j2=len(fit_df), real_lines_added=len(add),
                   real_lines_already_in_fit=len(lines) - len(add), n_cal=len(cal_df), fit_seconds=fit_seconds, train_kk=len(train_kk)),
        info_in_sample_real_lines_top=top_lines, info_b_syn_val_alerts_at_29=bsyn_alerts,
        meta=dict(python=platform.python_version(), sklearn=sklearn.__version__, seed=SEED, hgb_iter=HGB_ITER, mem_available_start_mb=MEM0,
                  mem_available_end_mb=mem_available_mb(), seconds=round(time.time() - STARTED, 1), peak_rss_mb=rss_mb(), cgroup=cg,
                  cgroup_info=cg_info, oom=events.get('oom'), oom_kill=events.get('oom_kill'), script_sha256=sha256(os.path.abspath(__file__))))},
        h, ensure_ascii=False, indent=1)
log(f'done pass={ok} seconds={round(time.time() - STARTED, 1)} memory.peak={cg_info.get("memory.peak")} oom_kill={events.get("oom_kill")}')
