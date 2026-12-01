#!/usr/bin/env python3
"""J4-5: threshold-rule revision by request-line group cross-scoring (approved 2026-11-23). Calculation and proposal only.

- 11/19 real normal (runs 1-2), one row per request line (kk): 235 lines, grouped by digit-replaced line (kr): 187 groups.
- 5 folds over the kr groups (shuffled with SEED, each group to the fold with the fewest lines so far).
- For each fold: fit = J2 fit split (A_pub + B_syn) minus B_syn rows whose kr is in the held-out fold, plus the real lines of
  the other folds (lines already in the fit set by kk are not added twice); cal = J2 cal split (unchanged). Train M2 and M3
  (same definitions as j4_train_eval.py), score the held-out lines -> every real line gets one out-of-fold (OOF) risk.
- Threshold candidates: lowest integer risk t with line-level FPR <= 1 / 2 / 5 % on the OOF risks (235 lines). For each:
  row-level FPR (1,475 rows, repetitions counted, OOF risk of the line), expected false alarms per 10,000 normal requests,
  B_syn validation FPR (J2 val split, 1,223 rows; mean and range over the 5 fold models), and A_pub validation recall (reference).
- Prototype M3 (models/j2, never trained on real normal): the same candidates from its risks on the 235 lines.
  Prototype M2 is listed for reference.
- No test set is used (11/23, T_artex, T_browser, T_hardneg are not read for scoring).
Run: systemd-run --user --scope --unit=fe-ml-j4-thrcv -p MemoryMax=900M -p MemorySwapMax=0 \
       nice -n 19 env OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 .venv-ml/bin/python -I scripts/j4_threshold_cv.py
  --smoke DIR : 20 trees / 20 iterations, outputs only under DIR. Exit 9: MemAvailable < 1,400 MB at start.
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
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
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
NAMES = ['thrcv_run_log.txt', 'thrcv_lines.csv', 'thrcv_candidates.csv', 'thrcv_results.json', 'thrcv_meta.json']
if not SMOKE:
    for n in NAMES:
        if os.path.exists(f'{OUT}/{n}'):
            sys.exit(f'refused: {OUT}/{n} exists')
TARGETS = (0.01, 0.02, 0.05)
TNAME = {0.01: '1%', 0.02: '2%', 0.05: '5%'}
MAX_FEATURES, CHI2_K = 20000, 500
N_TREES = 20 if SMOKE else 200
HGB_ITER = 20 if SMOKE else 200
A_CFG = ('char', (1, 4), False)
K = 5
STARTED = time.time()
LOG = open(f'{OUT}/thrcv_run_log.txt', 'a', buffering=1)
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

# ------------------------------------------------------------------------------------------------ base (J2 split), hash-checked
for line in open('data/j4/MANIFEST_build.sha256'):
    digest, path = line.split()
    assert sha256(path) == digest, f'hash mismatch {path}'
ds = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
fb = pd.read_csv('data/j4/features_BK.csv', dtype={'id': str})
br = json.load(open('data/j4/build_report.json'))
B_COLS, K_COLS = br['b_columns'], br['k_columns']
FEATS = B_COLS + K_COLS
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
vb = json.load(open('data/j4/verify_build.json'))
assert vb['all_ok'] and vb['2_split']['ok']
kr_of = lambda m, u: m.upper() + ' ' + normalize(u, digits=True)
kk_of = lambda m, u: m.upper() + ' ' + normalize(u, digits=False)
base['kk'] = [kk_of(m, u) for m, u in zip(base['method'], base['uri'])]
base['kr'] = [kr_of(m, u) for m, u in zip(base['method'], base['uri'])]
fit_df, cal_df, val_df = base.iloc[fit_i], base.iloc[cal_i], base.iloc[val_i]
bval, aval = val_df[val_df['set'] == 'B_syn'], val_df[val_df['set'] == 'A_pub']
assert (len(bval), len(aval)) == (1223, 952)

# ------------------------------------------------------------------------------------------------ 11/19 real normal lines
real = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if r['excluded_reason'] == '' and r['run'] in ('1', '2')]
assert len(real) == 1475
cnt = collections.Counter(kk_of(r['method'], r['uri']) for r in real)
first = {}
for r in real:
    first.setdefault(kk_of(r['method'], r['uri']), r)
lines = pd.DataFrame([dict(kk=k, method=r['method'], uri=r['uri'], kr=kr_of(r['method'], r['uri']), rows=cnt[k],
                           runs=' '.join(sorted({x['run'] for x in real if kk_of(x['method'], x['uri']) == k})),
                           quote=int("'" in normalize(r['uri']))) for k, r in first.items()])
assert len(lines) == 235 and lines['kr'].nunique() == 187 and lines['rows'].sum() == 1475
feat = pd.DataFrame([{**features_B(m, u), **features_K(m, u)} for m, u in zip(lines['method'], lines['uri'])])
lines = pd.concat([lines, feat[FEATS]], axis=1)
lines['label'] = 0

# folds over kr groups
gsize = lines.groupby('kr').size().to_dict()
order = sorted(gsize)
random.Random(SEED).shuffle(order)
fold_of_group, fold_lines = {}, [0] * K
for g in order:
    k = min(range(K), key=lambda i: (fold_lines[i], i))
    fold_of_group[g] = k
    fold_lines[k] += gsize[g]
lines['fold'] = lines['kr'].map(fold_of_group)
log(f'folds lines={fold_lines} groups={collections.Counter(fold_of_group.values())}')


# ------------------------------------------------------------------------------------------------ models (same as j4_train_eval.py)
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


def norm_params(est):
    out = {}
    for k, v in est.get_params(deep=True).items():
        if isinstance(v, functools.partial):
            v = ('partial', v.func.__name__, tuple(sorted(v.keywords.items())))
        elif hasattr(v, 'get_params'):
            v = type(v).__name__
        out[k] = repr(v)
    return out


if not SMOKE:   # definitions must equal the saved J4 models (models/j4)
    for mid in MAKERS:
        saved = joblib.load(f'models/j4/{mid.lower()}.joblib').estimator.estimator
        assert norm_params(saved) == norm_params(MAKERS[mid]()), f'{mid} definition differs from models/j4'


def fit_cal(make, Xf, yf, Xc, yc, label):
    t0 = time.time()
    m = make()
    m.fit(Xf, yf)
    cal = CalibratedClassifierCV(FrozenEstimator(m), method='sigmoid')
    cal.fit(Xc, yc)
    TIMES.append(dict(label=label, n_fit=len(yf), n_cal=len(yc), seconds=round(time.time() - t0, 1), rss_max_mb=rss_mb()))
    log(f'fit {label} n_fit={len(yf)} {TIMES[-1]["seconds"]}s')
    return cal


def risk(cal, X):
    return np.rint(100 * cal.predict_proba(X[MODEL_INPUT])[:, 1]).astype(int)


# ------------------------------------------------------------------------------------------------ cross-scoring
fold_info, bval_risk, aval_risk = [], collections.defaultdict(list), collections.defaultdict(list)
for mid in MAKERS:
    lines[f'oof_N-{mid}'] = -1
for k in range(K):
    held = lines[lines['fold'] == k]
    other = lines[lines['fold'] != k]
    held_kr = set(held['kr'])
    fit_k = fit_df[~((fit_df['set'] == 'B_syn') & fit_df['kr'].isin(held_kr))]
    add = other[~other['kk'].isin(set(fit_k['kk']))]
    Xf = pd.concat([fit_k[MODEL_INPUT], add[MODEL_INPUT]], ignore_index=True)
    yf = np.concatenate([fit_k['label'].to_numpy(), add['label'].to_numpy()])
    fold_info.append(dict(fold=k, held_lines=len(held), held_rows=int(held['rows'].sum()), held_groups=len(held_kr),
                          b_syn_fit_removed=int(len(fit_df) - len(fit_k)), real_lines_added=len(add),
                          real_lines_skipped_already_in_fit=len(other) - len(add), n_fit=len(yf)))
    for mid, make in MAKERS.items():
        cal = fit_cal(make, Xf, yf, cal_df[MODEL_INPUT], cal_df['label'].to_numpy(), f'fold{k} N-{mid}')
        lines.loc[held.index, f'oof_N-{mid}'] = risk(cal, held)
        bval_risk[f'N-{mid}'].append(risk(cal, bval))
        aval_risk[f'N-{mid}'].append(risk(cal, aval))
        del cal
        gc.collect()
assert all((lines[f'oof_N-{mid}'] >= 0).all() for mid in MAKERS)
for mid in MAKERS:
    p = joblib.load(f'models/j2/{mid.lower()}.joblib')
    lines[f'risk_P-{mid}'] = risk(p, lines)
    bval_risk[f'P-{mid}'] = [risk(p, bval)]
    aval_risk[f'P-{mid}'] = [risk(p, aval)]
log('cross-scoring done')

# ------------------------------------------------------------------------------------------------ candidates
SCORES = {'N-M3': 'oof_N-M3', 'P-M3': 'risk_P-M3', 'N-M2': 'oof_N-M2', 'P-M2': 'risk_P-M2'}
cands = []
w = lines['rows'].to_numpy()
for name, col in SCORES.items():
    s = lines[col].to_numpy()
    for t_ in TARGETS:
        t = next(t for t in range(0, 102) if np.mean(s >= t) <= t_)
        fp = s >= t
        row_fpr = float(w[fp].sum() / w.sum())
        b = [float(np.mean(r >= t)) for r in bval_risk[name]]
        a = [float(np.mean(r >= t)) for r in aval_risk[name]]
        cands.append(dict(model=name, target_line_fpr=TNAME[t_], threshold=t, fp_lines=int(fp.sum()), line_fpr=float(fp.mean()),
                          fp_rows=int(w[fp].sum()), row_fpr=row_fpr, per_10k=round(row_fpr * 10000, 1),
                          b_syn_val_fpr_mean=float(np.mean(b)), b_syn_val_fpr_min=float(min(b)), b_syn_val_fpr_max=float(max(b)),
                          a_pub_val_recall_mean=float(np.mean(a)), a_pub_val_recall_min=float(min(a)), a_pub_val_recall_max=float(max(a)),
                          fp_quote_lines=int((fp & (lines['quote'] == 1).to_numpy()).sum()),
                          fp_examples=' | '.join(f"{normalize(u)}({int(r)})" for u, r in sorted(zip(lines['uri'][fp], s[fp]), key=lambda x: -x[1])[:6])))
with open(f'{OUT}/thrcv_candidates.csv', 'w', newline='') as h:
    wr = csv.DictWriter(h, fieldnames=list(cands[0]))
    wr.writeheader()
    wr.writerows(cands)
keep = ['kk', 'kr', 'fold', 'rows', 'runs', 'quote', 'oof_N-M2', 'oof_N-M3', 'risk_P-M2', 'risk_P-M3']
lines[keep].sort_values(['fold', 'kk']).to_csv(f'{OUT}/thrcv_lines.csv', index=False)
dist = {name: dict(p50=float(np.percentile(lines[col], 50)), p90=float(np.percentile(lines[col], 90)), p95=float(np.percentile(lines[col], 95)),
                   p99=float(np.percentile(lines[col], 99)), max=int(lines[col].max())) for name, col in SCORES.items()}

# ------------------------------------------------------------------------------------------------ meta
cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
cg_info = {}
for n in ('memory.peak', 'memory.max', 'memory.swap.max', 'memory.events'):
    try:
        cg_info[n] = open(f'/sys/fs/cgroup{cg}/{n}').read().strip()
    except OSError as e:
        cg_info[n] = f'unreadable: {e.__class__.__name__}'
events = dict(l.split() for l in cg_info.get('memory.events', '').splitlines() if len(l.split()) == 2)
json.dump(dict(smoke=SMOKE, folds=fold_info, fold_lines=fold_lines, candidates=cands, line_risk_distribution=dist,
               lines=len(lines), rows=int(lines['rows'].sum()), groups=int(lines['kr'].nunique()),
               b_syn_val_rows=len(bval), a_pub_val_rows=len(aval)),
          open(f'{OUT}/thrcv_results.json', 'w'), ensure_ascii=False, indent=1)
json.dump(dict(smoke=SMOKE, python=platform.python_version(), sklearn=sklearn.__version__, seed=SEED, n_trees=N_TREES, hgb_iter=HGB_ITER,
               mem_available_start_mb=MEM0, fits=TIMES, seconds=round(time.time() - STARTED, 1), peak_rss_mb=rss_mb(), cgroup=cg,
               cgroup_info=cg_info, oom=events.get('oom'), oom_kill=events.get('oom_kill'),
               data_sha256={p: sha256(p) for p in ('data/j4/dataset.csv', 'data/j4/features_BK.csv', 'data/j4/real_normal_n1.csv',
                                                    'models/j2/m2.joblib', 'models/j2/m3.joblib', 'models/j4/m2.joblib', 'models/j4/m3.joblib')},
               script_sha256=sha256(os.path.abspath(__file__))),
          open(f'{OUT}/thrcv_meta.json', 'w'), ensure_ascii=False, indent=1)
log(f'done seconds={round(time.time() - STARTED, 1)} peak_rss={rss_mb()}MB memory.peak={cg_info.get("memory.peak")} oom_kill={events.get("oom_kill")}')
