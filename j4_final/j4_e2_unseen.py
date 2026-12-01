#!/usr/bin/env python3
"""J4-7: unseen attack type recall (E2) of the new M3 at the fixed thresholds 29 and 38, training data only (approved 2026-11-23).

Kept in reports/j4 because the approved write paths are data/j4, models/j4, reports/j4 (scripts/ is outside them).
Thresholds are read from reports/j4/기준점_고정.json (hash-checked against MANIFEST_thrfix.sha256). Nothing is chosen here.

For each of the 8 attack types (j2_common.ML_TYPES) and each model (M3; M2 as reference, same definitions as models/j4):
  fold models k = 0..4 (folds of j4_threshold_cv.py, checked against thrcv_lines.csv):
      fit = J2 fit - A_pub rows of the type - B_syn fit rows whose kr is in fold k + real lines of the other folds not already in fit (kk)
      cal = J2 cal - A_pub rows of the type
      -> out-of-fold (OOF) risks of the 235 real lines with the type excluded, and risks of all A_pub rows of the type
  full model:
      fit = J2 fit - A_pub rows of the type + all 235 real lines not already in fit (kk);  cal = J2 cal - A_pub rows of the type
      -> risks of all A_pub rows of the type (primary value of the selection rule in 기준점_고정.json)
  8 types x 2 models x 6 fits = 96 fits.
Recall of a type at t = share of that type's A_pub rows (fit + cal + val) with risk >= t.
Reference threshold per type: lowest integer t with line FPR <= 1 % on the type-excluded OOF risks (same rule as thrcv).
No test set is used: rows other than A_pub/B_syn are dropped right after reading data/j4/dataset.csv; 11/19 real lines are runs 1-2.

Run under systemd-run (MemoryMax=900M, MemorySwapMax=0), nice 19, one thread:
  .venv-ml/bin/python -I reports/j4/j4_e2_unseen.py --part P    (P = 1..4, two types each) -> reports/j4/e2u_part{P}.json
  .venv-ml/bin/python -I reports/j4/j4_e2_unseen.py --aggregate -> e2u_table.csv, e2u_held_risks.csv, e2u_oof_lines.csv, e2u_results.json
  .venv-ml/bin/python -I reports/j4/j4_e2_unseen.py --smoke     -> 20 trees/iterations, 1 type, folds 0-1 + full; writes nothing
Exit 9: MemAvailable < 1,400 MB at start of a part or smoke (nothing run).
"""
import argparse, os, sys, time

ap = argparse.ArgumentParser()
mode = ap.add_mutually_exclusive_group(required=True)
mode.add_argument('--part', type=int, choices=[1, 2, 3, 4])
mode.add_argument('--aggregate', action='store_true')
mode.add_argument('--smoke', action='store_true')
args = ap.parse_args()


def mem_available_mb():
    for line in open('/proc/meminfo'):
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) // 1024
    return -1


MEM0 = mem_available_mb()
if not args.aggregate and MEM0 < 1400:
    print(f'STOP: MemAvailable {MEM0} MB < 1400 MB at start; nothing run', file=sys.stderr)
    sys.exit(9)

import collections, csv, functools, gc, hashlib, json, platform, random, resource
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
import numpy as np
import pandas as pd

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
OUT = 'reports/j4'
SMOKE = args.smoke
STARTED = time.time()
SCRIPT = os.path.abspath(__file__)
LOGF = None if SMOKE else open(f'{OUT}/e2u_run_log.txt', 'a', buffering=1)


def rss_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def log(msg):
    line = f'{time.strftime("%H:%M:%S")} +{time.time() - STARTED:7.1f}s rss_max={rss_mb()}MB {msg}'
    print(line, file=sys.stderr, flush=True)
    if LOGF:
        LOGF.write(line + '\n')


def sha256(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def check_manifest(man):
    for line in open(man):
        digest, path = line.split(maxsplit=1)
        assert sha256(path.strip()) == digest, f'hash mismatch {path.strip()}'


from j2_common import SEED, ML_TYPES, FORBIDDEN, normalize, features_B, features_K, check_feature_names

check_manifest('reports/j4/MANIFEST_thrfix.sha256')
FIX = json.load(open('reports/j4/기준점_고정.json'))
T_MAIN, T_CMP = FIX['기준점']['기본'], FIX['기준점']['비교']
assert (T_MAIN, T_CMP) == (38, 29)
check_manifest('reports/j4/MANIFEST_thrcv.sha256')
M2_REF = [int(r['threshold']) for r in csv.DictReader(open('reports/j4/thrcv_candidates.csv', newline=''))
          if r['model'] == 'N-M2' and r['target_line_fpr'] == '1%']
assert M2_REF == [83]
T_OF = {'M3': [T_CMP, T_MAIN], 'M2': M2_REF}
PARTS = {1: ML_TYPES[0:2], 2: ML_TYPES[2:4], 3: ML_TYPES[4:6], 4: ML_TYPES[6:8]}
K = 5
OOF_TARGET = 0.01


def rule_threshold(s):
    return next(t for t in range(0, 102) if np.mean(s >= t) <= OOF_TARGET)


# ================================================================================================ aggregate (no training)
if args.aggregate:
    names = ['e2u_table.csv', 'e2u_held_risks.csv', 'e2u_oof_lines.csv', 'e2u_results.json']
    for n in names:
        if os.path.exists(f'{OUT}/{n}'):
            sys.exit(f'refused: {OUT}/{n} exists')
    me = sha256(SCRIPT)
    parts = [json.load(open(f'{OUT}/e2u_part{p}.json')) for p in PARTS]
    for p, part in zip(PARTS, parts):
        assert part['part'] == p and part['types'] == PARTS[p] and part['meta']['script_sha256'] == me, f'part {p} mismatch'
        assert part['meta']['oom_kill'] in ('0', None) and part['meta']['oom'] in ('0', None), f'part {p} oom'
    res = [r for part in parts for r in part['results']]
    assert [r['type'] for r in res] == ML_TYPES
    lines_kk = parts[0]['lines_kk']
    assert all(part['lines_kk'] == lines_kk for part in parts)
    table, held_rows, oof_cols = [], [], {}
    for r in res:
        typ = r['type']
        for mid in ('M3', 'M2'):
            m = r['models'][mid]
            full = np.array(m['full_risk'])
            folds = [np.array(x) for x in m['fold_risks']]
            oof = np.array(m['oof'])
            oof_cols[f'{mid}|{typ}'] = m['oof']
            t_rule = rule_threshold(oof)
            row = dict(model=f'N-{mid}', type=typ, held_rows=r['held_rows'], held_fit=r['held_split']['fit'], held_cal=r['held_split']['cal'],
                       held_val=r['held_split']['val'], n_fit_full=m['n_fit_full'], n_fit_folds='/'.join(map(str, m['n_fit_folds'])), n_cal=m['n_cal'],
                       rule_threshold_1pct=t_rule, full_mean_risk=round(float(full.mean()), 2), full_median_risk=float(np.median(full)))
            for tag, t in [(str(x), x) for x in T_OF[mid]] + [('rule', t_rule)]:
                fr = [float(np.mean(f >= t)) for f in folds]
                row.update({f'full_recall@{tag}': float(np.mean(full >= t)), f'fold_recall_mean@{tag}': float(np.mean(fr)),
                            f'fold_recall_min@{tag}': float(min(fr)), f'fold_recall_max@{tag}': float(max(fr)),
                            f'oof_fp_lines@{tag}': int((oof >= t).sum())})
            table.append(row)
        for i, j2 in enumerate(r['held_j2_ids']):
            d = dict(type=typ, j2_id=j2, split=r['held_split_rows'][i])
            for mid in ('M3', 'M2'):
                d.update({f'{mid}_fold{k}': r['models'][mid]['fold_risks'][k][i] for k in range(K)})
                d[f'{mid}_full'] = r['models'][mid]['full_risk'][i]
            held_rows.append(d)
    cols = []
    for row in table:
        cols += [c for c in row if c not in cols]
    with open(f'{OUT}/e2u_table.csv', 'w', newline='') as h:
        w = csv.DictWriter(h, fieldnames=cols)
        w.writeheader()
        w.writerows(table)
    pd.DataFrame(held_rows).to_csv(f'{OUT}/e2u_held_risks.csv', index=False)
    pd.DataFrame({'kk': lines_kk, 'fold': parts[0]['lines_fold'], 'rows': parts[0]['lines_rows'], **oof_cols}).to_csv(f'{OUT}/e2u_oof_lines.csv', index=False)
    m3 = [t for t in table if t['model'] == 'N-M3']
    summary = {}
    for t in (T_CMP, T_MAIN):
        summary[f'M3 full mean recall @{t}'] = float(np.mean([x[f'full_recall@{t}'] for x in m3]))
        summary[f'M3 fold-model mean recall @{t}'] = float(np.mean([x[f'fold_recall_mean@{t}'] for x in m3]))
    diff = summary[f'M3 full mean recall @{T_CMP}'] - summary[f'M3 full mean recall @{T_MAIN}']
    summary['M3 full mean recall diff (29 - 38)'] = diff
    summary['3%p condition (diff >= 0.03)'] = bool(diff >= 0.03)
    m2 = [t for t in table if t['model'] == 'N-M2']
    summary['M2 full mean recall @83 (reference)'] = float(np.mean([x['full_recall@83'] for x in m2]))
    json.dump(dict(fixed=dict(main=T_MAIN, compare=T_CMP, file='reports/j4/기준점_고정.json'), summary=summary, table=table,
                   parts=[dict(part=p['part'], types=p['types'], meta=p['meta']) for p in parts], fits=sum(len(p['meta']['fits']) for p in parts)),
              open(f'{OUT}/e2u_results.json', 'w'), ensure_ascii=False, indent=1)
    log(f'aggregate done fits={sum(len(p["meta"]["fits"]) for p in parts)} summary={summary}')
    sys.exit(0)

# ================================================================================================ training (part or smoke)
import joblib, sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_selection import SelectKBest, chi2
from sklearn.frozen import FrozenEstimator
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline

PART_OUT = None if SMOKE else f'{OUT}/e2u_part{args.part}.json'
if PART_OUT and os.path.exists(PART_OUT):
    sys.exit(f'refused: {PART_OUT} exists')
TYPES = ML_TYPES[:1] if SMOKE else PARTS[args.part]
FOLDS = [0, 1] if SMOKE else list(range(K))
MAX_FEATURES, CHI2_K = 20000, 500
N_TREES = 20 if SMOKE else 200
HGB_ITER = 20 if SMOKE else 200
A_CFG = ('char', (1, 4), False)
TIMES = []
log(f'start smoke={SMOKE} part={args.part} types={TYPES} mem_available_start={MEM0}MB')

# ------------------------------------------------------------------------------------------------ same data and folds as j4_threshold_cv.py
check_manifest('data/j4/MANIFEST_build.sha256')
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
kr_of = lambda m, u: m.upper() + ' ' + normalize(u, digits=True)
kk_of = lambda m, u: m.upper() + ' ' + normalize(u, digits=False)
base['kk'] = [kk_of(m, u) for m, u in zip(base['method'], base['uri'])]
base['kr'] = [kr_of(m, u) for m, u in zip(base['method'], base['uri'])]
split = np.empty(len(base), dtype=object)
split[fit_i], split[cal_i], split[val_i] = 'fit', 'cal', 'val'
base['split'] = split
fit_df, cal_df = base.iloc[fit_i], base.iloc[cal_i]
assert set(base.loc[base['set'] == 'A_pub', 'type']) == set(ML_TYPES)

real = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if r['excluded_reason'] == '' and r['run'] in ('1', '2')]
assert len(real) == 1475
cnt = collections.Counter(kk_of(r['method'], r['uri']) for r in real)
first = {}
for r in real:
    first.setdefault(kk_of(r['method'], r['uri']), r)
lines = pd.DataFrame([dict(kk=k, method=r['method'], uri=r['uri'], kr=kr_of(r['method'], r['uri']), rows=cnt[k]) for k, r in first.items()])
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
del prev


# ------------------------------------------------------------------------------------------------ models (same as j4_threshold_cv.py)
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


MAKERS = {'M3': make_m3, 'M2': make_m2}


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
    check_manifest('models/j4/MODELS.sha256')
    for mid in MAKERS:
        saved = joblib.load(f'models/j4/{mid.lower()}.joblib').estimator.estimator
        assert norm_params(saved) == norm_params(MAKERS[mid]()), f'{mid} definition differs from models/j4'
        del saved


def fit_cal(make, Xf, yf, Xc, yc, label):
    t0 = time.time()
    m = make()
    m.fit(Xf, yf)
    cal = CalibratedClassifierCV(FrozenEstimator(m), method='sigmoid')
    cal.fit(Xc, yc)
    TIMES.append(dict(label=label, n_fit=len(yf), n_cal=len(yc), seconds=round(time.time() - t0, 1), rss_max_mb=rss_mb(),
                      mem_available_mb=mem_available_mb()))
    log(f'fit {label} n_fit={len(yf)} n_cal={len(yc)} {TIMES[-1]["seconds"]}s')
    return cal


def risk(cal, X):
    return np.rint(100 * cal.predict_proba(X[MODEL_INPUT])[:, 1]).astype(int)


# ------------------------------------------------------------------------------------------------ leave one type out
results = []
for typ in TYPES:
    is_typ = ((base['set'] == 'A_pub') & (base['type'] == typ)).to_numpy()
    held_t = base[is_typ]
    fit_t = fit_df[~((fit_df['set'] == 'A_pub') & (fit_df['type'] == typ))]
    cal_t = cal_df[~((cal_df['set'] == 'A_pub') & (cal_df['type'] == typ))]
    assert len(held_t) > 0 and len(fit_df) - len(fit_t) + len(cal_df) - len(cal_t) <= len(held_t)
    out = dict(type=typ, held_rows=len(held_t), held_split={s: int((held_t['split'] == s).sum()) for s in ('fit', 'cal', 'val')},
               fit_removed=len(fit_df) - len(fit_t), cal_removed=len(cal_df) - len(cal_t),
               held_j2_ids=held_t['j2_id'].astype(int).tolist(), held_split_rows=held_t['split'].tolist(), models={})
    for mid, make in MAKERS.items():
        oof = np.full(len(lines), -1, dtype=int)
        fold_risks, n_fit_folds = [], []
        for k in FOLDS:
            held = lines[lines['fold'] == k]
            other = lines[lines['fold'] != k]
            fit_k = fit_t[~((fit_t['set'] == 'B_syn') & fit_t['kr'].isin(set(held['kr'])))]
            add = other[~other['kk'].isin(set(fit_k['kk']))]
            Xf = pd.concat([fit_k[MODEL_INPUT], add[MODEL_INPUT]], ignore_index=True)
            yf = np.concatenate([fit_k['label'].to_numpy(), add['label'].to_numpy()])
            cal = fit_cal(make, Xf, yf, cal_t[MODEL_INPUT], cal_t['label'].to_numpy(), f'{typ} fold{k} N-{mid}')
            oof[held.index.to_numpy()] = risk(cal, held)
            fold_risks.append(risk(cal, held_t).tolist())
            n_fit_folds.append(len(yf))
            del cal, Xf, yf
            gc.collect()
        add = lines[~lines['kk'].isin(set(fit_t['kk']))]
        Xf = pd.concat([fit_t[MODEL_INPUT], add[MODEL_INPUT]], ignore_index=True)
        yf = np.concatenate([fit_t['label'].to_numpy(), add['label'].to_numpy()])
        cal = fit_cal(make, Xf, yf, cal_t[MODEL_INPUT], cal_t['label'].to_numpy(), f'{typ} full N-{mid}')
        full_risk = risk(cal, held_t).tolist()
        del cal, Xf, yf
        gc.collect()
        if not SMOKE:
            assert (oof >= 0).all()
        out['models'][mid] = dict(n_fit_folds=n_fit_folds, n_fit_full=len(add) + len(fit_t), real_lines_added_full=len(add), n_cal=len(cal_t),
                                  oof=oof.tolist(), fold_risks=fold_risks, full_risk=full_risk)
    results.append(out)
    log(f'type done {typ} held_rows={len(held_t)} split={out["held_split"]} fit_removed={out["fit_removed"]} cal_removed={out["cal_removed"]}')

# ------------------------------------------------------------------------------------------------ meta and output
cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
cg_info = {}
for n in ('memory.peak', 'memory.max', 'memory.swap.max', 'memory.events'):
    try:
        cg_info[n] = open(f'/sys/fs/cgroup{cg}/{n}').read().strip()
    except OSError as e:
        cg_info[n] = f'unreadable: {e.__class__.__name__}'
events = dict(l.split() for l in cg_info.get('memory.events', '').splitlines() if len(l.split()) == 2)
meta = dict(smoke=SMOKE, part=args.part, python=platform.python_version(), sklearn=sklearn.__version__, seed=SEED, n_trees=N_TREES, hgb_iter=HGB_ITER,
            mem_available_start_mb=MEM0, mem_available_end_mb=mem_available_mb(), fits=TIMES, seconds=round(time.time() - STARTED, 1),
            peak_rss_mb=rss_mb(), cgroup=cg, cgroup_info=cg_info, oom=events.get('oom'), oom_kill=events.get('oom_kill'),
            started=time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(STARTED)), ended=time.strftime('%Y-%m-%d %H:%M:%S'),
            script_sha256=sha256(SCRIPT))
if SMOKE:
    log(f'smoke done fits={len(TIMES)} (no files written) memory.peak={cg_info.get("memory.peak")} oom_kill={events.get("oom_kill")}')
else:
    with open(PART_OUT, 'x') as h:
        json.dump(dict(part=args.part, types=TYPES, lines_kk=lines['kk'].tolist(), lines_fold=lines['fold'].astype(int).tolist(),
                       lines_rows=lines['rows'].astype(int).tolist(), results=results, meta=meta), h, ensure_ascii=False)
    log(f'part {args.part} done fits={len(TIMES)} seconds={meta["seconds"]} peak_rss={rss_mb()}MB memory.peak={cg_info.get("memory.peak")} '
        f'oom_kill={events.get("oom_kill")}')
