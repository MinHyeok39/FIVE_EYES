#!/usr/bin/env python3
"""J2-4: E1 comparison, final models (calibrated), alert thresholds, E2-E4, explanations, rule candidates. Local only.

Run (approved 2026-11-10):
  systemd-run --user --scope --unit=fe-ml-j2-train -p MemoryMax=900M -p MemorySwapMax=0 \
      nice -n 19 env OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 .venv-ml/bin/python -I scripts/j2_train_eval.py
  --smoke : tiny subsample, few trees, outputs under tmp/j2_smoke (code-path check only, numbers meaningless)

Inputs : data/j2/dataset.csv, data/j2/features_BK.csv, data/j2/feature_check.json, data/j1/hardneg_review.csv, data/j1/artex_shapes.csv
Outputs: reports/j2/*.json|csv, models/j2/m{1,2,3}.joblib + models/j2/MODELS.sha256
Model inputs: the normalized uri text (A) and B/K features computed from (method, uri) only. No excluded field reaches a model.
Training data: B_syn + A_pub only. Every T_* set is test-only.
"""
import argparse, collections, csv, functools, gc, hashlib, json, os, platform, re, resource, sys, time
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
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from j2_common import SEED, ML_TYPES, FORBIDDEN, normalize, features_B, features_K, check_feature_names

ap = argparse.ArgumentParser()
ap.add_argument('--smoke', action='store_true')
args = ap.parse_args()
os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
OUT = 'tmp/j2_smoke' if args.smoke else 'reports/j2'
MODELS = f'{OUT}/models' if args.smoke else 'models/j2'
os.makedirs(OUT, exist_ok=True)
os.makedirs(MODELS, exist_ok=True)
TARGETS = (0.005, 0.01, 0.02)                 # B_syn false-positive-rate targets for the alert threshold
TNAME = {0.005: '0.5%', 0.01: '1%', 0.02: '2%'}
MAX_FEATURES = 20000                          # reduced setting (memory option (a))
N_TREES = 20 if args.smoke else 200
HGB_ITER = 20 if args.smoke else 200
CHI2_K = 500
STARTED = time.time()
LOG = open(f'{OUT}/run_log.txt', 'a', buffering=1)


def rss_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def log(msg):
    line = f'{time.strftime("%H:%M:%S")} +{time.time() - STARTED:7.1f}s rss_max={rss_mb()}MB {msg}'
    print(line, file=sys.stderr, flush=True)
    LOG.write(line + '\n')


def save_json(name, obj):
    with open(f'{OUT}/{name}', 'w') as handle:
        json.dump(obj, handle, ensure_ascii=False, indent=1, default=lambda o: o.item() if hasattr(o, 'item') else str(o))


def sha256(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


log(f'start smoke={args.smoke} python={platform.python_version()} sklearn={sklearn.__version__} numpy={np.__version__}')

# ------------------------------------------------------------------------------------------------ data
ds = pd.read_csv('data/j2/dataset.csv', dtype=str, keep_default_na=False)
assert list(ds.columns) == ['id', 'set', 'group', 'label', 'type', 'method', 'uri', 'j1_no'], list(ds.columns)
fb = pd.read_csv('data/j2/features_BK.csv', dtype={'id': str})
fc = json.load(open('data/j2/feature_check.json'))
B_COLS, K_COLS = fc['b_columns'], fc['k_columns']
assert list(fb.columns) == ['id'] + B_COLS + K_COLS
assert not check_feature_names(B_COLS + K_COLS), 'excluded field in feature names'
df = ds.merge(fb, on='id', how='left', validate='1:1')
assert not df[B_COLS + K_COLS].isna().any().any()
df['label'] = df['label'].astype(int)
MODEL_INPUT = ['uri'] + B_COLS + K_COLS
assert not [c for c in MODEL_INPUT if c.lower() in FORBIDDEN]

review = list(csv.DictReader(open('data/j1/hardneg_review.csv', encoding='utf-8-sig')))
verdict = {}
for r in review:
    verdict.setdefault(r['형태 ID'], set()).add(r['판정(정상/정상 아님/보류)'])
assert all(len(v) == 1 for v in verdict.values()) and len(verdict) == 17
verdict = {k: v.pop() for k, v in verdict.items()}
hn = df['set'] == 'T_hardneg_cand'
df.loc[hn & df['group'].map(lambda g: verdict.get(g) == '정상'), 'set'] = 'T_hardneg'
df.loc[hn & df['group'].map(lambda g: verdict.get(g) == '보류'), 'set'] = 'T_hardneg_hold'
assert (df['set'] == 'T_hardneg_cand').sum() == 0
SET_N = df['set'].value_counts().to_dict()
log(f'sets {SET_N}')
assert SET_N.get('T_hardneg') == 107 and SET_N.get('T_hardneg_hold') == 14

train = df[df['set'].isin(['B_syn', 'A_pub'])].reset_index(drop=True)
if args.smoke:
    train = train.groupby('set', group_keys=False).sample(frac=0.15, random_state=SEED).reset_index(drop=True)
X, y, groups = train[MODEL_INPUT], train['label'].to_numpy(), train['group'].to_numpy()
is_static = train['uri'].str.split('?').str[0].str.rsplit('/', n=1).str[-1].str.contains(r'\.(?!php$)[a-z0-9]+$', regex=True)
log(f'train rows {len(train)} (attack {int(y.sum())}, benign {int((y == 0).sum())}), groups {len(set(groups))}')

# ------------------------------------------------------------------------------------------------ models
A_GRID = [('char', (1, 4)), ('char', (2, 5)), ('char_wb', (2, 5))]


def tfidf(a):
    analyzer, ngram, digits = a
    return TfidfVectorizer(analyzer=analyzer, ngram_range=ngram, min_df=2, max_features=MAX_FEATURES, sublinear_tf=True,
                           lowercase=False, dtype=np.float32, preprocessor=functools.partial(normalize, digits=digits))


def make_m1(a):
    return Pipeline([('cols', ColumnTransformer([('a', tfidf(a), 'uri')])),
                     ('clf', LogisticRegression(C=1.0, solver='liblinear', class_weight='balanced', max_iter=1000, random_state=SEED))])


def make_m2(cols):
    return Pipeline([('cols', ColumnTransformer([('b', 'passthrough', cols)])),
                     ('clf', RandomForestClassifier(n_estimators=N_TREES, min_samples_leaf=3, class_weight='balanced', n_jobs=1, random_state=SEED))])


def make_m3(cols, a):
    return Pipeline([('cols', ColumnTransformer([('a', Pipeline([('tfidf', tfidf(a)), ('chi2', SelectKBest(chi2, k=CHI2_K))]), 'uri'),
                                                 ('b', 'passthrough', cols)], sparse_threshold=0)),
                     ('clf', HistGradientBoostingClassifier(max_iter=HGB_ITER, early_stopping=True, validation_fraction=0.1,
                                                            class_weight='balanced', random_state=SEED))])


def a_name(a):
    return f'{a[0]} {a[1][0]}-{a[1][1]} digits={"replace" if a[2] else "keep"}'


def fit_cal(make, Xf, yf, Xc, yc):
    m = make()
    m.fit(Xf, yf)
    cal = CalibratedClassifierCV(FrozenEstimator(m), method='sigmoid')
    cal.fit(Xc, yc)
    return m, cal


def risk_of(cal, Xs):
    p = cal.predict_proba(Xs)[:, 1]
    return p, np.rint(100 * p).astype(int)


def thresholds(benign_risk):
    out = {}
    for t_ in TARGETS:
        out[t_] = next(t for t in range(0, 102) if np.mean(benign_risk >= t) <= t_)
    return out


def at(risk, labels, t):
    alert = risk >= t
    pos, neg = labels == 1, labels == 0
    tp, fp = int((alert & pos).sum()), int((alert & neg).sum())
    return dict(precision=tp / max(1, tp + fp), recall=tp / max(1, int(pos.sum())) if pos.any() else None,
                fpr=fp / max(1, int(neg.sum())) if neg.any() else None, alerts=int(alert.sum()))


# ------------------------------------------------------------------------------------------------ E1
outer = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(X, y, groups))
inner = []
for tr, te in outer:
    f_rel, c_rel = next(StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=SEED).split(X.iloc[tr], y[tr], groups[tr]))
    inner.append((tr[f_rel], tr[c_rel], te))
    assert not set(groups[tr[f_rel]]) & set(groups[te]) and not set(groups[tr[c_rel]]) & set(groups[te])
e1_rows = []


def run_e1(model_id, cfg_name, make):
    for k, (fi, ci, te) in enumerate(inner):
        t0 = time.time()
        m, cal = fit_cal(make, X.iloc[fi], y[fi], X.iloc[ci], y[ci])
        _, r_cal = risk_of(cal, X.iloc[ci])
        th = thresholds(r_cal[y[ci] == 0])
        p_te, r_te = risk_of(cal, X.iloc[te])
        row = dict(model=model_id, config=cfg_name, fold=k, n_fit=len(fi), n_cal=len(ci), n_test=len(te),
                   pr_auc=average_precision_score(y[te], p_te), roc_auc=roc_auc_score(y[te], p_te), seconds=round(time.time() - t0, 1))
        st = is_static.to_numpy()[te] & (y[te] == 0)
        for t_ in TARGETS:
            row[f'thr_{TNAME[t_]}'] = th[t_]
            for key, v in at(r_te, y[te], th[t_]).items():
                row[f'{key}_{TNAME[t_]}'] = v
            row[f'fpr_static_{TNAME[t_]}'] = float(np.mean(r_te[st] >= th[t_])) if st.any() else None
        e1_rows.append(row)
        del m, cal
        gc.collect()
        log(f'E1 {model_id} {cfg_name} fold{k} pr_auc={row["pr_auc"]:.4f} fpr1={row["fpr_1%"]:.4f} rec1={row["recall_1%"]:.4f} thr1={th[0.01]} {row["seconds"]}s')


def summarize(model_id):
    rows = [r for r in e1_rows if r['model'] == model_id]
    out = {}
    for cfg in dict.fromkeys(r['config'] for r in rows):
        rr = [r for r in rows if r['config'] == cfg]
        s = {}
        for key in rr[0]:
            if key in ('model', 'config', 'fold') or rr[0][key] is None:
                continue
            vals = np.array([r[key] for r in rr], dtype=float)
            s[key] = dict(mean=float(vals.mean()), std=float(vals.std(ddof=1)) if len(vals) > 1 else 0.0)
        out[cfg] = s
    return out


def choose(summary):
    # highest mean PR-AUC (4 decimals); tie -> lower mean test FPR at the 1% threshold; tie -> listed order
    order = list(summary)
    return sorted(order, key=lambda c: (-round(summary[c]['pr_auc']['mean'], 4), round(summary[c]['fpr_1%']['mean'], 6), order.index(c)))[0]


A_CONFIGS = [(an, ng, d) for an, ng in A_GRID for d in (False, True)]
for a in A_CONFIGS:
    run_e1('M1', a_name(a), functools.partial(make_m1, a))
s_m1 = summarize('M1')
best_a = next(a for a in A_CONFIGS if a_name(a) == choose(s_m1))
log(f'E1 M1 chosen: {a_name(best_a)}')
FEATS = {'B': B_COLS, 'B+K': B_COLS + K_COLS}
for name, cols in FEATS.items():
    run_e1('M2', name, functools.partial(make_m2, cols))
s_m2 = summarize('M2')
best_m2 = choose(s_m2)
for name, cols in FEATS.items():
    run_e1('M3', f'{name} + chi2{CHI2_K}({a_name(best_a)})', functools.partial(make_m3, cols, best_a))
s_m3 = summarize('M3')
best_m3 = choose(s_m3)
log(f'E1 chosen M2={best_m2} M3={best_m3}')
with open(f'{OUT}/e1_folds.csv', 'w', newline='') as handle:
    w = csv.DictWriter(handle, fieldnames=list(e1_rows[0]))
    w.writeheader()
    w.writerows(e1_rows)
save_json('e1_summary.json', dict(M1=s_m1, M2=s_m2, M3=s_m3, chosen=dict(M1=a_name(best_a), M2=best_m2, M3=best_m3),
                                  rule='PR-AUC 평균(소수 4자리) 최대, 같으면 1% 기준 시험 겹 오탐률 평균 최소, 같으면 나열 순서',
                                  folds=[dict(fit=len(f), cal=len(c), test=len(t)) for f, c, t in inner]))

# ------------------------------------------------------------------------------------------------ final models (60/20/20 by group)
val_i, cal_i = outer[0][1], outer[1][1]
fit_i = np.setdiff1d(np.arange(len(train)), np.concatenate([val_i, cal_i]))
assert not (set(groups[fit_i]) & set(groups[val_i])) and not (set(groups[fit_i]) & set(groups[cal_i])) and not (set(groups[cal_i]) & set(groups[val_i]))
MAKERS = {'M1': functools.partial(make_m1, best_a),
          'M2': functools.partial(make_m2, FEATS[best_m2]),
          'M3': functools.partial(make_m3, FEATS[best_m3.split(' + ')[0]], best_a)}
CFG = {'M1': a_name(best_a), 'M2': best_m2, 'M3': best_m3}
final, raw_models, TH, CAL = {}, {}, {}, {}
for mid, make in MAKERS.items():
    t0 = time.time()
    m, cal = fit_cal(make, X.iloc[fit_i], y[fit_i], X.iloc[cal_i], y[cal_i])
    fit_s = round(time.time() - t0, 1)
    p_v, r_v = risk_of(cal, X.iloc[val_i])
    th = thresholds(r_v[y[val_i] == 0])
    TH[mid] = th
    path = f'{MODELS}/{mid.lower()}.joblib'
    joblib.dump(cal, path, compress=3)
    st = is_static.to_numpy()[val_i] & (y[val_i] == 0)
    final[mid] = dict(config=CFG[mid], fit_seconds=fit_s, n_fit=len(fit_i), n_cal=len(cal_i), n_val=len(val_i),
                      val_pr_auc=average_precision_score(y[val_i], p_v), val_roc_auc=roc_auc_score(y[val_i], p_v),
                      thresholds={TNAME[t]: v for t, v in th.items()},
                      val_at={TNAME[t]: dict(at(r_v, y[val_i], v), fpr_static=float(np.mean(r_v[st] >= v))) for t, v in th.items()},
                      file=path, bytes=os.path.getsize(path), sha256=sha256(path))
    raw_models[mid], final[mid]['calibrator'] = m, dict(
        a=float(cal.calibrated_classifiers_[0].calibrators[0].a_), b=float(cal.calibrated_classifiers_[0].calibrators[0].b_))
    CAL[mid] = cal
    log(f'final {mid} {CFG[mid]} val_pr_auc={final[mid]["val_pr_auc"]:.4f} thresholds={final[mid]["thresholds"]} {fit_s}s')
with open(f'{MODELS}/MODELS.sha256', 'w') as handle:
    for mid in MAKERS:
        handle.write(f'{final[mid]["sha256"]}  {final[mid]["file"]}\n')

# latency (feature computation from (method, uri) + predict) and batch throughput
lat = {}
sample = df[df['set'].isin(['T_artex', 'T_browser'])].sample(n=min(200, int(df['set'].isin(['T_artex', 'T_browser']).sum())), random_state=SEED)
for mid in MAKERS:
    cal = CAL[mid]
    times = []
    for method, uri in zip(sample['method'], sample['uri']):
        t0 = time.perf_counter()
        f = features_B(method, uri)
        f.update(features_K(method, uri))
        one = pd.DataFrame([dict(uri=uri, **f)])[MODEL_INPUT]
        cal.predict_proba(one)
        times.append(time.perf_counter() - t0)
    t0 = time.perf_counter()
    cal.predict_proba(df[MODEL_INPUT].iloc[:2000])
    lat[mid] = dict(single_ms_median=1000 * float(np.median(times)), single_ms_p95=1000 * float(np.percentile(times, 95)),
                    batch_ms_per_row=1000 * (time.perf_counter() - t0) / min(2000, len(df)))
log(f'latency {lat}')
save_json('final.json', dict(models=final, latency=lat))

# ------------------------------------------------------------------------------------------------ risks for every test row
TEST_SETS = ['T_artex', 'T_artex_ref', 'T_browser', 'T_browser_ref', 'T_hardneg', 'T_hardneg_hold']
test = df[df['set'].isin(TEST_SETS)].copy()
for mid in MAKERS:
    test[f'risk_{mid}'] = risk_of(CAL[mid], test[MODEL_INPUT])[1]
    for t_ in TARGETS:
        test[f'alert_{mid}_{TNAME[t_]}'] = (test[f'risk_{mid}'] >= TH[mid][t_]).astype(int)
test[['id', 'set', 'group', 'type', 'method', 'uri'] + [c for c in test.columns if c.startswith(('risk_', 'alert_'))]].to_csv(
    f'{OUT}/test_risks.csv', index=False)

# ------------------------------------------------------------------------------------------------ M1 explanations
m1 = raw_models['M1']
vec = m1.named_steps['cols'].named_transformers_['a']
coef = m1.named_steps['clf'].coef_.ravel()
vocab = vec.get_feature_names_out()
order = np.argsort(-coef)
global_top = [dict(rank=i + 1, ngram=str(vocab[j]), weight=float(coef[j])) for i, j in enumerate(order[:30])]
M1_INTERCEPT = float(m1.named_steps['clf'].intercept_[0])


def m1_logit(uri):
    return round(float((vec.transform(pd.Series([uri])) @ coef)[0] + M1_INTERCEPT), 3)


def contrib(uris, k=5):
    Xv = vec.transform(pd.Series(list(uris)))
    out = []
    for i in range(Xv.shape[0]):
        row = Xv.getrow(i)
        c = row.data * coef[row.indices]
        idx = np.argsort(-c)[:k]
        out.append([(str(vocab[row.indices[j]]), round(float(c[j]), 3)) for j in idx if c[j] > 0])
    return out


# ------------------------------------------------------------------------------------------------ E3
shapes = {r['shape_id']: r for r in csv.DictReader(open('data/j1/artex_shapes.csv'))}


def v1_range(text):
    m = re.search(r'미탐 (\d+)~(\d+)', text)
    return (int(m.group(1)), int(m.group(2))) if m else None


V1_TYPE = {'SQLi': (32, 33), 'SSRF': (85, 87), 'SSTI': (135, 138), '민감 파일': (33, 36)}
ta = test[test['set'] == 'T_artex']
e3_shapes = []
for sid, g in ta.groupby('group'):
    sh = shapes[sid]
    rep_uri = g['uri'].value_counts().index[0]
    row = dict(shape_id=sid, type=sh['type'], request_line=f"{sh['method']} {sh['path']}" + (f"?{sh['payload']}" if sh['param_names'] else ''),
               rows=len(g), raw_uri_forms=int(g['uri'].nunique()), v1_suricata_miss=v1_range(sh['v1_suricata']),
               m1_top5=contrib([rep_uri])[0], m1_logit=m1_logit(rep_uri))
    for mid in MAKERS:
        r = g[f'risk_{mid}']
        row[f'risk_{mid}'] = f'{r.min()}' if r.min() == r.max() else f'{r.min()}~{r.max()}'
        for t_ in TARGETS:
            row[f'det_{mid}_{TNAME[t_]}'] = int(g[f'alert_{mid}_{TNAME[t_]}'].sum())
    e3_shapes.append(row)
e3_types = []
for typ in ['SQLi', 'SSRF', 'SSTI', '민감 파일']:
    g = ta[ta['type'] == typ]
    sh_ids = sorted(g['group'].unique())
    row = dict(type=typ, rows=len(g), shapes=len(sh_ids), v1_type_miss=V1_TYPE[typ],
               v1_shape_sum=(sum(v1_range(shapes[s]['v1_suricata'])[0] for s in sh_ids), sum(v1_range(shapes[s]['v1_suricata'])[1] for s in sh_ids)))
    for mid in MAKERS:
        r = g[f'risk_{mid}']
        row[f'risk_{mid}'] = dict(min=int(r.min()), p25=float(r.quantile(.25)), median=float(r.median()), p75=float(r.quantile(.75)), max=int(r.max()))
        for t_ in TARGETS:
            det = g[g[f'alert_{mid}_{TNAME[t_]}'] == 1]
            dshapes = sorted(det['group'].unique())
            row[f'{mid}_{TNAME[t_]}'] = dict(detected_rows=len(det), recall=len(det) / len(g), detected_shapes=len(dshapes),
                                             v1_miss_caught=(sum(v1_range(shapes[s]['v1_suricata'])[0] for s in dshapes),
                                                             sum(v1_range(shapes[s]['v1_suricata'])[1] for s in dshapes)))
    e3_types.append(row)
e3_total = {}
for mid in MAKERS:
    for t_ in TARGETS:
        det = ta[ta[f'alert_{mid}_{TNAME[t_]}'] == 1]
        e3_total[f'{mid}_{TNAME[t_]}'] = dict(detected_rows=len(det), recall=len(det) / len(ta), detected_shapes=int(det['group'].nunique()))
tr_ = test[test['set'] == 'T_artex_ref']
e3_ref = []
for (typ, sid), g in tr_.groupby(['type', 'group']):
    row = dict(type=typ, shape_id=sid, request_line=f"{shapes[sid]['method']} {shapes[sid]['path']}", rows=len(g))
    for mid in MAKERS:
        row[f'risk_{mid}'] = f'{g[f"risk_{mid}"].min()}~{g[f"risk_{mid}"].max()}'
        row[f'alert_{mid}_1%'] = int(g[f'alert_{mid}_1%'].sum())
    e3_ref.append(row)
save_json('e3.json', dict(types=e3_types, total=e3_total, shapes=e3_shapes, reference=e3_ref))
log('E3 done')

# ------------------------------------------------------------------------------------------------ E4
def bundle(u):
    return '쿼리 있음' if u.partition('?')[2] else '파라미터 없음'


test['bundle'] = test['uri'].map(bundle)
test['static'] = test['uri'].str.split('?').str[0].str.rsplit('/', n=1).str[-1].str.contains(r'\.(?!php$)[a-z0-9]+$', regex=True).map({True: '정적', False: '동적'})
e4 = {}
for s in ['T_browser', 'T_browser_ref', 'T_hardneg', 'T_hardneg_hold']:
    g = test[test['set'] == s]
    out = dict(rows=len(g), unique_lines=int(g[['method', 'uri']].drop_duplicates().shape[0]))
    for mid in MAKERS:
        for t_ in TARGETS:
            k = f'{mid}_{TNAME[t_]}'
            a_ = g[f'alert_{mid}_{TNAME[t_]}']
            out[k] = dict(fp=int(a_.sum()), fpr=float(a_.mean()))
            if s.startswith('T_browser'):
                for col in ('bundle', 'static'):
                    for val, gg in g.groupby(col):
                        out[k][f'{col}:{val}'] = dict(n=len(gg), fp=int(gg[f'alert_{mid}_{TNAME[t_]}'].sum()), fpr=float(gg[f'alert_{mid}_{TNAME[t_]}'].mean()))
                if s == 'T_browser_ref':
                    for val, gg in g.groupby('group'):
                        out[k][f'origin:{val}'] = dict(n=len(gg), fp=int(gg[f'alert_{mid}_{TNAME[t_]}'].sum()))
        out[f'risk_{mid}'] = dict(min=int(g[f'risk_{mid}'].min()), median=float(g[f'risk_{mid}'].median()), max=int(g[f'risk_{mid}'].max()))
    if s.startswith('T_hardneg'):
        out['per_uri'] = {gid: {f'risk_{mid}': f'{gg[f"risk_{mid}"].min()}~{gg[f"risk_{mid}"].max()}' for mid in MAKERS} | dict(n=len(gg), uri=gg['uri'].iloc[0])
                          for gid, gg in g.groupby('group')}
    if s == 'T_browser':
        out['bundle_n'] = g['bundle'].value_counts().to_dict()
        out['bundle_unique_lines'] = g.drop_duplicates(['method', 'uri'])['bundle'].value_counts().to_dict()
        out['bundle_static_n'] = {f'{a}/{b}': int(n) for (a, b), n in g.groupby(['bundle', 'static']).size().items()}
    e4[s] = out
fp_rows = []
for s in ['T_browser', 'T_browser_ref', 'T_hardneg', 'T_hardneg_hold']:
    g = test[test['set'] == s]
    flag = np.zeros(len(g), dtype=bool)
    for mid in MAKERS:
        for t_ in TARGETS:
            flag |= g[f'alert_{mid}_{TNAME[t_]}'].to_numpy() == 1
    for (method, uri), gg in g[flag].groupby(['method', 'uri']):
        r = dict(set=s, group=gg['group'].iloc[0], bundle=bundle(uri), static=gg['static'].iloc[0], method=method, uri=uri, decoded=normalize(uri),
                 count=len(gg), m1_top5=contrib([uri])[0], m1_logit=m1_logit(uri))
        for mid in MAKERS:
            r[f'risk_{mid}'] = int(gg[f'risk_{mid}'].iloc[0])
            r[f'alert_{mid}'] = '/'.join(TNAME[t] for t in TARGETS if gg[f'alert_{mid}_{TNAME[t]}'].iloc[0] == 1) or '-'
        fp_rows.append(r)
save_json('e4.json', dict(summary=e4, fp_lines=fp_rows))
log(f'E4 done, alert lines on benign/hold sets: {len(fp_rows)}')

# ------------------------------------------------------------------------------------------------ rule candidates (from training attacks only)
digits = best_a[2]
norm_text = lambda s: s.map(functools.partial(normalize, digits=digits))
apub_text = norm_text(train.loc[train['set'] == 'A_pub', 'uri'])
apub_type = train.loc[train['set'] == 'A_pub', 'type']
bsyn_text = norm_text(train.loc[train['set'] == 'B_syn', 'uri'])
real_norm = norm_text(test.loc[test['set'].isin(['T_browser', 'T_browser_ref', 'T_hardneg']), 'uri'])
hold_text = norm_text(test.loc[test['set'] == 'T_hardneg_hold', 'uri'])
artex_shape_text = {sid: normalize(g['uri'].value_counts().index[0], digits=digits) for sid, g in ta.groupby('group')}
cands = []
for j in order[:100]:
    gram = str(vocab[j])
    cov = {t: float(apub_text[apub_type == t].str.contains(gram, regex=False).mean()) for t in ML_TYPES if (apub_type == t).any()}
    best_t = max(cov, key=cov.get)
    cands.append(dict(ngram=gram, weight=float(coef[j]), type=best_t, coverage=cov[best_t],
                      real_benign=int(real_norm.str.contains(gram, regex=False).sum()), hold=int(hold_text.str.contains(gram, regex=False).sum()),
                      artex_shapes=sum(gram in t for t in artex_shape_text.values()), b_syn=int(bsyn_text.str.contains(gram, regex=False).sum()),
                      selected=bool(cov[best_t] >= 0.2 and real_norm.str.contains(gram, regex=False).sum() == 0)))
save_json('explain.json', dict(m1_config=a_name(best_a), m1_intercept=M1_INTERCEPT, global_top30=global_top, rule_pool='M1 양의 가중치 상위 100개',
                               rule_condition='유형별 학습 공격 커버리지 >= 20% 그리고 실제 정상(T_browser 113, T_hardneg 정상 107) 출현 0',
                               candidates=cands))
log(f'rule candidates selected {sum(c["selected"] for c in cands)} of {len(cands)}')

# ------------------------------------------------------------------------------------------------ E2 (leave one type out)
e2 = []
fit_set, cal_set, val_set = set(fit_i), set(cal_i), set(val_i)
for typ in ML_TYPES:
    keep = ~((train['set'] == 'A_pub') & (train['type'] == typ)).to_numpy()
    held = np.where(~keep)[0]
    fi = np.array([i for i in fit_i if keep[i]])
    ci = np.array([i for i in cal_i if keep[i]])
    vi = np.array([i for i in val_i if keep[i]])
    row = dict(type=typ, test_rows=len(held), test_payload_groups=int(len(set(groups[held]))), small_sample=typ == 'Log4j')
    for mid, make in MAKERS.items():
        t0 = time.time()
        m, cal = fit_cal(make, X.iloc[fi], y[fi], X.iloc[ci], y[ci])
        _, r_v = risk_of(cal, X.iloc[vi])
        th = thresholds(r_v[y[vi] == 0])
        _, r_h = risk_of(cal, X.iloc[held])
        row[mid] = dict(thresholds={TNAME[t]: v for t, v in th.items()}, mean_risk=float(r_h.mean()), median_risk=float(np.median(r_h)),
                        recall={TNAME[t]: float(np.mean(r_h >= v)) for t, v in th.items()}, seconds=round(time.time() - t0, 1))
        del m, cal
        gc.collect()
        log(f'E2 {typ} {mid} recall1={row[mid]["recall"]["1%"]:.3f} mean_risk={row[mid]["mean_risk"]:.1f}')
    e2.append(row)
save_json('e2.json', e2)

# ------------------------------------------------------------------------------------------------ meta
cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
cg_info = {}
for name in ('memory.peak', 'memory.max', 'memory.swap.max', 'memory.events'):
    try:
        cg_info[name] = open(f'/sys/fs/cgroup{cg}/{name}').read().strip()
    except OSError as e:
        cg_info[name] = f'unreadable: {e.__class__.__name__}'
M2_IMP = dict(sorted(zip(FEATS[best_m2], raw_models['M2'].named_steps['clf'].feature_importances_.tolist()), key=lambda kv: -kv[1])[:15])
save_json('final.json', dict(models=final, latency=lat, m2_top_importances=M2_IMP))
save_json('run_meta.json', dict(
    smoke=args.smoke, python=platform.python_version(), sklearn=sklearn.__version__, numpy=np.__version__, pandas=pd.__version__, joblib=joblib.__version__,
    seed=SEED, max_features=MAX_FEATURES, chi2_k=CHI2_K, n_trees=N_TREES, hgb_iter=HGB_ITER, targets=list(TNAME.values()),
    data_sha256={p: sha256(p) for p in ('data/j2/dataset.csv', 'data/j2/features_BK.csv', 'data/j1/hardneg_review.csv', 'data/j1/artex_shapes.csv')},
    sets=SET_N, train_rows=len(train), model_input_columns=MODEL_INPUT, forbidden_checked=list(FORBIDDEN),
    seconds=round(time.time() - STARTED, 1), peak_rss_mb=rss_mb(), cgroup=cg, cgroup_info=cg_info))
log(f'done cgroup={cg} {cg_info}')
