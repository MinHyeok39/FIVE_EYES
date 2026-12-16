#!/usr/bin/env python3
"""J4-8b: test-set evaluation of the final new M3 at the fixed thresholds 29 / 38 (approved 2026-11-23).

The threshold is chosen only by the rule in reports/j4/기준점_고정.json (approved worker interpretations included):
  candidate t : 11/23 real normal (R_test) lines by kk (297), a line is a false alarm if any of its rows has risk >= t,
                fp_lines / lines <= 0.01 (no rounding)
  both        -> 38, unless the unseen-type recall condition (e2u_results.json, 29 - 38 >= 0.03) holds -> 29
  one         -> that one;  none -> not adopted (reported)
Refuses to run unless reports/j4/final_scale_check.json (locked, hash-checked) says pass.
Other test sets (reported at 29 and 38; prototype M3 at 83 = thrcv 1 % candidate, reference only):
  T_artex (16 shapes, Suricata-missed shapes), T_artex_ref (per type/shape), T_browser (in / not in the final model's training lines),
  T_hardneg (reference), T_hardneg_hold (risks only). Lines of the form /service.php?q=...&topic=... are listed separately.
Nothing is changed from the results. All result files are written at the end.
Run: systemd-run --user --scope -p MemoryMax=900M -p MemorySwapMax=0 nice -n 19 env OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
       .venv-ml/bin/python -I reports/j4/j4_final_test.py
Exit 9: MemAvailable < 1,400 MB at start. Exit 3: scale check not passed (no test set read).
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

import collections, csv, hashlib, json, platform, re, resource
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
import numpy as np
import pandas as pd
import joblib, sklearn
from sklearn.model_selection import StratifiedGroupKFold
from j2_common import SEED, FORBIDDEN, ML_TYPES, normalize, check_feature_names

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
OUT = 'reports/j4'
NAMES = ['final_test_results.json', 'final_test_risks.csv', 'final_test_artex_shapes.csv', 'final_test_fp_lines.csv']
for n in NAMES:
    if os.path.exists(f'{OUT}/{n}'):
        sys.exit(f'refused: {OUT}/{n} exists')
STARTED = time.time()
LOG = open(f'{OUT}/final_test_run_log.txt', 'a', buffering=1)


def rss_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def log(msg):
    line = f'{time.strftime("%H:%M:%S")} +{time.time() - STARTED:7.1f}s rss_max={rss_mb()}MB {msg}'
    print(line, file=sys.stderr, flush=True)
    LOG.write(line + '\n')


def sha256(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def check_manifest(man):
    n = 0
    for line in open(man):
        digest, path = line.split(maxsplit=1)
        assert sha256(path.strip()) == digest, f'hash mismatch {path.strip()}'
        n += 1
    return n


log(f'start mem_available_start={MEM0}MB')
# ------------------------------------------------------------------------------------------------ gate: locked scale check must pass
check_manifest('reports/j4/MANIFEST_final_check.sha256')
CHECK = json.load(open('reports/j4/final_scale_check.json'))
if CHECK.get('pass') is not True:
    log('REFUSED: final_scale_check.json does not pass; no test set read')
    sys.exit(3)
for man in ('data/j4/MANIFEST_build.sha256', 'reports/j4/MANIFEST_thrfix.sha256', 'reports/j4/MANIFEST_e2u.sha256', 'reports/j4/MANIFEST_thrcv.sha256',
            'models/j4/MODELS_final.sha256', 'models/j2/MODELS.sha256', 'data/j1/MANIFEST_final.sha256'):
    check_manifest(man)
FIX = json.load(open('reports/j4/기준점_고정.json'))
T_MAIN, T_CMP = FIX['기준점']['기본'], FIX['기준점']['비교']
assert (T_MAIN, T_CMP) == (38, 29)
E2 = json.load(open('reports/j4/e2u_results.json'))['summary']
E2_DIFF = E2['M3 full mean recall diff (29 - 38)']
E2_COND = bool(E2_DIFF >= 0.03)
assert E2_COND == E2['3%p condition (diff >= 0.03)']
P_T = [int(r['threshold']) for r in csv.DictReader(open('reports/j4/thrcv_candidates.csv', newline='')) if r['model'] == 'P-M3' and r['target_line_fpr'] == '1%']
assert P_T == [83]
VARIANTS = [('N-M3@29', 'N', T_CMP), ('N-M3@38', 'N', T_MAIN), ('P-M3@83(참고)', 'P', 83)]
log(f'gate ok: scale check pass, thresholds {T_CMP}/{T_MAIN}, e2 diff={E2_DIFF:.4f} cond={E2_COND}')

# ------------------------------------------------------------------------------------------------ data
ds = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
fb = pd.read_csv('data/j4/features_BK.csv', dtype={'id': str})
br = json.load(open('data/j4/build_report.json'))
FEATS = br['b_columns'] + br['k_columns']
MODEL_INPUT = ['uri'] + FEATS
assert not check_feature_names(FEATS) and not [c for c in MODEL_INPUT if c.lower() in FORBIDDEN]
kk_of = lambda m, u: m.upper() + ' ' + normalize(u, digits=False)

# final model's training lines (kk): J2 fit split + 11/19 real lines (runs 1-2)
tr = ds[ds['set'].isin(['A_pub', 'B_syn'])].copy()
tr['j2_id'] = tr['src'].str[3:].astype(int)
tr = tr.sort_values('j2_id').reset_index(drop=True)
y_tr = tr['label'].astype(int).to_numpy()
outer = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(np.zeros(len(tr)), y_tr, tr['group'].to_numpy()))
val_i, cal_i = outer[0][1], outer[1][1]
fit_i = np.setdiff1d(np.arange(len(tr)), np.concatenate([val_i, cal_i]))
assert (len(fit_i), len(cal_i), len(val_i)) == (6525, 2175, 2175)
real = [r for r in csv.DictReader(open('data/j4/real_normal_n1.csv', newline='')) if r['excluded_reason'] == '' and r['run'] in ('1', '2')]
assert len(real) == 1475
r19_lines = {kk_of(r['method'], r['uri']) for r in real}
assert len(r19_lines) == 235
train_kk = {kk_of(m, u) for m, u in zip(tr['method'].iloc[fit_i], tr['uri'].iloc[fit_i])} | r19_lines
assert len(train_kk) == CHECK['model']['train_kk']
del tr

TEST_SETS = ['R_test', 'T_artex', 'T_artex_ref', 'T_browser', 'T_hardneg', 'T_hardneg_hold']
te = ds[ds['set'].isin(TEST_SETS)].merge(fb, on='id', how='left', validate='1:1')
del ds, fb
assert te[FEATS].notna().all().all()
EXPECT = {'R_test': 2010, 'T_artex': 498, 'T_artex_ref': 1193, 'T_browser': 88, 'T_hardneg': 107, 'T_hardneg_hold': 14}
assert te['set'].value_counts().to_dict() == EXPECT, te['set'].value_counts().to_dict()
for c in ('in_train_kk', 'in_r19_kk', 'quote'):
    te[c] = te[c].astype(int)
te['kk2'] = [kk_of(m, u) for m, u in zip(te['method'], te['uri'])]
assert (te['kk2'] == te['kk']).all()
te['in_final_train'] = te['kk'].isin(train_kk).astype(int)
te['decoded'] = te['uri'].map(normalize)
log(f'test rows read {len(te)}')

# ------------------------------------------------------------------------------------------------ scoring
MODEL = {'N': joblib.load('models/j4/m3_final.joblib'), 'P': joblib.load('models/j2/m3.joblib')}
for k, mdl in MODEL.items():
    te[f'risk_{k}'] = np.rint(100 * mdl.predict_proba(te[MODEL_INPUT])[:, 1]).astype(int)
for v, k, t in VARIANTS:
    te[f'alert_{v}'] = (te[f'risk_{k}'] >= t).astype(int)
log('scoring done')
S = lambda name: te[te['set'] == name]


def block(g):
    out = dict(rows=len(g), lines=int(g['kk'].nunique()))
    for v, _, _ in VARIANTS:
        la = g.groupby('kk')[f'alert_{v}'].max()
        fr = int(g[f'alert_{v}'].sum())
        out[v] = dict(fp_lines=int(la.sum()), line_fpr=float(la.mean()) if len(la) else None, fp_rows=fr,
                      row_fpr=fr / len(g) if len(g) else None, per_10k=round(fr / len(g) * 10000, 1) if len(g) else None)
    return out


# ------------------------------------------------------------------------------------------------ R_test and the fixed rule
rt = S('R_test')
assert (len(rt), rt['kk'].nunique()) == (2010, 297)
R = {'전체': block(rt), '3차': block(rt[rt['run'] == '3']), '4차': block(rt[rt['run'] == '4']),
     '최종 모델 학습에 있던 줄': block(rt[rt['in_final_train'] == 1]), '최종 모델 학습에 없던 줄': block(rt[rt['in_final_train'] == 0]),
     '11/19에 없던 줄': block(rt[rt['in_r19_kk'] == 0]), '작은따옴표 줄': block(rt[rt['quote'] == 1]),
     '(이전 기준) J4 1차 학습에 없던 줄': block(rt[rt['in_train_kk'] == 0])}
cand = {}
for v, k, t in VARIANTS[:2]:
    x = R['전체'][v]
    cand[t] = dict(fp_lines=x['fp_lines'], lines=R['전체']['lines'], line_fpr=x['line_fpr'], candidate=bool(x['fp_lines'] / R['전체']['lines'] <= 0.01))
if cand[T_CMP]['candidate'] and cand[T_MAIN]['candidate']:
    chosen = T_CMP if E2_COND else T_MAIN
    reason = f'둘 다 후보. 처음 보는 유형 재현율 차 {E2_DIFF * 100:.2f}%p ' + ('>= 3%p → 29' if E2_COND else '< 3%p → 38')
elif cand[T_MAIN]['candidate']:
    chosen, reason = T_MAIN, '38만 후보 → 38'
elif cand[T_CMP]['candidate']:
    chosen, reason = T_CMP, '29만 후보 → 29'
else:
    chosen, reason = None, '둘 다 후보 아님 → 채택하지 않음'
log(f'decision: candidates={ {t: c["candidate"] for t, c in cand.items()} } chosen={chosen} ({reason})')

# ------------------------------------------------------------------------------------------------ false-positive lines and the fold2 shape
def svc_q_topic(d):
    if not d.startswith('/service.php?'):
        return 0
    names = {p.split('=', 1)[0] for p in d.split('?', 1)[1].split('&')}
    return int('q' in names and 'topic' in names)


te['svc_q_topic'] = te['decoded'].map(svc_q_topic)
alert_cols = [f'alert_{v}' for v, _, _ in VARIANTS]
fp_lines = []
for s in ('R_test', 'T_browser', 'T_hardneg', 'T_hardneg_hold'):
    g = S(s)
    flagged = g[g[alert_cols].sum(axis=1) > 0]
    for k, gg in flagged.groupby('kk'):
        r = dict(set=s, kk=k, decoded=gg['decoded'].iloc[0], rows=len(gg), runs=' '.join(sorted(set(gg['run']) - {''})),
                 quote=int(gg['quote'].iloc[0]), in_final_train=int(gg['in_final_train'].iloc[0]), in_r19=int(gg['in_r19_kk'].iloc[0]),
                 svc_q_topic=int(gg['svc_q_topic'].iloc[0]), risk_N=f"{gg['risk_N'].min()}~{gg['risk_N'].max()}" if gg['risk_N'].nunique() > 1 else str(gg['risk_N'].iloc[0]),
                 risk_P=f"{gg['risk_P'].min()}~{gg['risk_P'].max()}" if gg['risk_P'].nunique() > 1 else str(gg['risk_P'].iloc[0]))
        for v, _, _ in VARIANTS:
            r[f'alert_rows_{v}'] = int(gg[f'alert_{v}'].sum())
        fp_lines.append(r)
fp_lines.sort(key=lambda r: (r['set'], -int(r['risk_N'].split('~')[-1])))
svc = {}
for s in ('R_test', 'T_browser', 'T_hardneg', 'T_hardneg_hold'):
    g = S(s)
    g = g[g['svc_q_topic'] == 1]
    svc[s] = dict(rows=len(g), lines=int(g['kk'].nunique()),
                  risk_N_max=int(g['risk_N'].max()) if len(g) else None, risk_N_median=float(g['risk_N'].median()) if len(g) else None,
                  alerted_lines={v: sorted(g.loc[g[f'alert_{v}'] == 1, 'decoded'].unique().tolist()) for v, _, _ in VARIANTS},
                  lines_detail=[dict(decoded=d, rows=int(len(x)), risk_N=int(x['risk_N'].max()), risk_P=int(x['risk_P'].max()),
                                     in_final_train=int(x['in_final_train'].iloc[0])) for d, x in g.groupby('decoded')])
svc_in_fp = [r for r in fp_lines if r['svc_q_topic'] == 1 and any(r[f'alert_rows_{v}'] for v, _, _ in VARIANTS[:2])]

# ------------------------------------------------------------------------------------------------ T_artex (16 shapes) and T_artex_ref
shapes = {r['shape_id']: r for r in csv.DictReader(open('data/j1/artex_shapes.csv', newline=''))}


def v1_range(text):
    m = re.search(r'미탐 (\d+)~(\d+)', text)
    return (int(m.group(1)), int(m.group(2))) if m else None


SURI_MISSED = sorted(s for s in shapes if shapes[s]['ml_target'] == 'Y' and v1_range(shapes[s]['v1_suricata'])[1] > 0)
ta = S('T_artex')
assert ta['group'].nunique() == 16 and len(SURI_MISSED) == 13 and set(SURI_MISSED) <= set(ta['group'])
assert set(ta['type']) <= set(ML_TYPES) and (ta['label'] == '1').all()
rng = lambda r: f'{r.min()}' if r.min() == r.max() else f'{r.min()}~{r.max()}'
shape_rows = []
for sid, g in ta.groupby('group'):
    sh = shapes[sid]
    row = dict(shape_id=sid, type=sh['type'], request_line=f"{sh['method']} {sh['path']}" + (f"?{sh['payload']}" if sh['param_names'] else ''),
               rows=len(g), suricata_missed=int(sid in SURI_MISSED), v1_suricata_miss='~'.join(map(str, v1_range(sh['v1_suricata']))),
               risk_N=rng(g['risk_N']), risk_P=rng(g['risk_P']))
    for v, _, _ in VARIANTS:
        row[f'det_rows_{v}'] = int(g[f'alert_{v}'].sum())
    shape_rows.append(row)
artex = {}
for v, _, _ in VARIANTS:
    det = ta[ta[f'alert_{v}'] == 1]
    dsh = sorted(det['group'].unique())
    caught = [s for s in dsh if s in SURI_MISSED]
    artex[v] = dict(rows=int(len(det)), total_rows=len(ta), recall=float(len(det) / len(ta)), shapes_any=len(dsh), shapes_total=16,
                    shapes_all_rows=int(sum(int(g[f'alert_{v}'].sum()) == len(g) for _, g in ta.groupby('group'))),
                    suricata_missed_shapes_alerted=len(caught), suricata_missed_shapes_total=len(SURI_MISSED),
                    shapes_missed=sorted(set(ta['group']) - set(dsh)), suricata_missed_not_alerted=sorted(set(SURI_MISSED) - set(caught)),
                    v1_miss_sum_of_alerted=(sum(v1_range(shapes[s]['v1_suricata'])[0] for s in caught), sum(v1_range(shapes[s]['v1_suricata'])[1] for s in caught)))
tref = S('T_artex_ref')
ref_rows = []
for (typ, sid), g in tref.groupby(['type', 'group']):
    row = dict(type=typ, shape_id=sid, request_line=f"{shapes[sid]['method']} {shapes[sid]['path']}" if sid in shapes else '', rows=len(g),
               label=','.join(sorted(set(g['label']))), risk_N=rng(g['risk_N']), risk_P=rng(g['risk_P']))
    for v, _, _ in VARIANTS:
        row[f'alert_rows_{v}'] = int(g[f'alert_{v}'].sum())
    ref_rows.append(row)
ref_total = {v: dict(alert_rows=int(tref[f'alert_{v}'].sum()), rows=len(tref), shapes_alerted=int(tref.loc[tref[f'alert_{v}'] == 1, 'group'].nunique()),
                     shapes=int(tref['group'].nunique())) for v, _, _ in VARIANTS}
ref_by_type = {typ: {v: f"{int(g[f'alert_{v}'].sum())}/{len(g)}" for v, _, _ in VARIANTS} for typ, g in tref.groupby('type')}

# ------------------------------------------------------------------------------------------------ T_browser, T_hardneg, T_hardneg_hold
tb = S('T_browser')
B = {'전체': block(tb), '최종 모델 학습에 있던 줄': block(tb[tb['in_final_train'] == 1]), '최종 모델 학습에 없던 줄': block(tb[tb['in_final_train'] == 0]),
     '(이전 기준) J4 1차 학습에 있던 줄': block(tb[tb['in_train_kk'] == 1]), '(이전 기준) J4 1차 학습에 없던 줄': block(tb[tb['in_train_kk'] == 0])}
th = S('T_hardneg')
H = {'전체(참고)': block(th), '작은따옴표 줄(참고)': block(th[th['quote'] == 1])}
hold = [dict(group=gid, rows=len(g), decoded=g['decoded'].iloc[0], risk_N=rng(g['risk_N']), risk_P=rng(g['risk_P'])) for gid, g in S('T_hardneg_hold').groupby('group')]
labels = {s: sorted(set(S(s)['label'])) for s in TEST_SETS}

# ------------------------------------------------------------------------------------------------ write (all at the end)
cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
cg_info = {}
for n in ('memory.peak', 'memory.max', 'memory.swap.max', 'memory.events'):
    try:
        cg_info[n] = open(f'/sys/fs/cgroup{cg}/{n}').read().strip()
    except OSError as e:
        cg_info[n] = f'unreadable: {e.__class__.__name__}'
events = dict(l.split() for l in cg_info.get('memory.events', '').splitlines() if len(l.split()) == 2)
cols = ['id', 'set', 'group', 'type', 'label', 'run', 'method', 'uri', 'decoded', 'kk', 'in_final_train', 'in_train_kk', 'in_r19_kk', 'quote', 'svc_q_topic',
        'risk_N', 'risk_P'] + alert_cols
te[cols].to_csv(f'{OUT}/final_test_risks.csv', index=False)
pd.DataFrame(shape_rows).to_csv(f'{OUT}/final_test_artex_shapes.csv', index=False)
pd.DataFrame(fp_lines if fp_lines else [dict(set='')]).to_csv(f'{OUT}/final_test_fp_lines.csv', index=False)
with open(f'{OUT}/final_test_results.json', 'x') as h:
    json.dump(dict(
        decision=dict(candidates=cand, e2_diff_29_minus_38=E2_DIFF, e2_condition=E2_COND, chosen=chosen, reason=reason, rule_file='reports/j4/기준점_고정.json'),
        variants=[dict(name=v, model=k, threshold=t) for v, k, t in VARIANTS], r_test=R, t_browser=B, t_hardneg=H, t_hardneg_hold=hold,
        artex=artex, artex_ref=dict(total=ref_total, by_type=ref_by_type, shapes=ref_rows), svc_q_topic=svc, svc_q_topic_in_fp=svc_in_fp,
        labels=labels, final_train_kk=len(train_kk),
        meta=dict(python=platform.python_version(), sklearn=sklearn.__version__, seed=SEED, mem_available_start_mb=MEM0, mem_available_end_mb=mem_available_mb(),
                  seconds=round(time.time() - STARTED, 1), peak_rss_mb=rss_mb(), cgroup=cg, cgroup_info=cg_info, oom=events.get('oom'),
                  oom_kill=events.get('oom_kill'), script_sha256=sha256(os.path.abspath(__file__)),
                  model_sha256={'N': sha256('models/j4/m3_final.joblib'), 'P': sha256('models/j2/m3.joblib')})),
        h, ensure_ascii=False, indent=1)
log(f'done chosen={chosen} seconds={round(time.time() - STARTED, 1)} memory.peak={cg_info.get("memory.peak")} oom_kill={events.get("oom_kill")}')
