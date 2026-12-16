#!/usr/bin/env python3
"""J5-S1/S2: verification of the explanation module scripts/j5_explain.py (approved 2026-11-23). Scores and threshold are not changed.

Rules come from reports/j5/expected_fixed.json (locked before any explanation was computed).
  V0  (a) module score from (method, uri) only == official score (stored features) for the J2 validation split (2,175) and all test rows (3,910)
      (b) the same scores == risk_N of reports/j4/final_test_risks.csv (3,910)
      (c) the same request explained twice gives the same line (V1, V2, masking and the first 200 timing requests)
      (d) hashes of j4 / v1 locks and j5 inputs unchanged before and after
      (e) every explained line has no control/format characters and every fragment taken from a request is <= 30 characters
  V1  ARTEX 16 shapes (representative URI = most frequent raw URI, ties -> lexicographic first), match rule of the fixed file, pass >= 14/16
  V2  11/23 top lines, T_hardneg alerts, hold H05 (table, no pass criterion)
  Masking cases (synthetic requests in the fixed file): sensitive names detected as listed, sensitive values absent from the line,
      *** shown when a sensitive value is the location or a masked fragment, no control characters, fragments <= 30
  Timing: every distinct (method, uri) of the validation split and the test sets with official risk >= 20, explained one by one
      (on-demand mode), first call excluded as warm-up; pass p95 <= 100 ms.
  RSS: judged on a separate service-like process (scripts/j5_explain.py CLI: model + baseline only) explaining the V1/V2/masking requests
      and the first 200 timing requests; pass <= 300 MB. The peak of this check process (which also holds 6,085 rows) is reported too.
Outputs (reports/j5): v0_check.json, v1_table.csv, v2_table.csv, mask_table.csv, timing.json, check_results.json, check_run_log.txt.
Run: systemd-run --user --scope -p MemoryMax=900M -p MemorySwapMax=0 nice -n 19 env OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
       .venv-ml/bin/python -I -B scripts/j5_explain_check.py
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

import collections, csv, hashlib, json, platform, resource, subprocess, unicodedata
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
import numpy as np
import pandas as pd
import sklearn
from sklearn.model_selection import StratifiedGroupKFold
from j2_common import SEED
from j5_explain import Explainer, THRESHOLD, is_sensitive, decode_value

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
OUT = 'reports/j5'
NAMES = ['v0_check.json', 'v1_table.csv', 'v2_table.csv', 'mask_table.csv', 'timing.json', 'check_results.json']
for n in NAMES:
    if os.path.exists(f'{OUT}/{n}'):
        sys.exit(f'refused: {OUT}/{n} exists')
STARTED = time.time()
LOG = open(f'{OUT}/check_run_log.txt', 'a', buffering=1)


def rss_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def log(msg):
    line = f'{time.strftime("%H:%M:%S")} +{time.time() - STARTED:7.1f}s rss_max={rss_mb()}MB {msg}'
    print(line, file=sys.stderr, flush=True)
    LOG.write(line + '\n')


def sha256(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def manifest_ok(man):
    n = ok = 0
    for line in open(man):
        d, p = line.split(maxsplit=1)
        n += 1
        ok += int(os.path.exists(p.strip()) and sha256(p.strip()) == d)
    return ok, n


LOCKS = ['reports/LOCK_v1.sha256', 'data/j1/MANIFEST_final.sha256', 'data/j2/MANIFEST.sha256', 'models/j2/MODELS.sha256', 'reports/j2/MANIFEST.sha256',
         'data/j4/MANIFEST.sha256', 'data/j4/MANIFEST_build.sha256', 'models/j4/MODELS.sha256', 'models/j4/MODELS_final.sha256',
         'reports/j4/MANIFEST.sha256', 'reports/j4/MANIFEST_thrcv.sha256', 'reports/j4/MANIFEST_thrsens.sha256', 'reports/j4/MANIFEST_thrfix.sha256',
         'reports/j4/MANIFEST_e2u.sha256', 'reports/j4/MANIFEST_final_check.sha256', 'reports/j4/MANIFEST_final_test.sha256',
         'reports/j4/MANIFEST_final_report.sha256', 'reports/j5/MANIFEST_expected.sha256', 'models/j5/MODELS.sha256']
log(f'start mem_available_start={MEM0}MB')
before = {m: manifest_ok(m) for m in LOCKS}
assert all(ok == n for ok, n in before.values()), before
EXP = json.load(open('reports/j5/expected_fixed.json'))
ex = Explainer()
assert ex.bl['model_sha256'] == sha256('models/j4/m3_final.joblib') == EXP['모델_sha256']
assert THRESHOLD == EXP['기준점'] == 38
log(f'explainer loaded delta_raw={ex.delta:.5f} ngrams={len(ex.ngrams)}')

# ------------------------------------------------------------------------------------------------ data: J2 validation split and test sets
ds = pd.read_csv('data/j4/dataset.csv', dtype=str, keep_default_na=False)
fb = pd.read_csv('data/j4/features_BK.csv', dtype={'id': str})
df = ds.merge(fb, on='id', how='left', validate='1:1')
del ds, fb
tr = df[df['set'].isin(['A_pub', 'B_syn'])].copy()
tr['j2_id'] = tr['src'].str[3:].astype(int)
tr = tr.sort_values('j2_id').reset_index(drop=True)
outer = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED).split(np.zeros(len(tr)), tr['label'].astype(int).to_numpy(), tr['group'].to_numpy()))
val = tr.iloc[outer[0][1]].copy()
assert len(val) == 2175
TEST_SETS = ['R_test', 'T_artex', 'T_artex_ref', 'T_browser', 'T_hardneg', 'T_hardneg_hold']
te = df[df['set'].isin(TEST_SETS)].copy()
assert len(te) == 3910
ev = pd.concat([val, te], ignore_index=True)
del df, tr

# ------------------------------------------------------------------------------------------------ V0 (a)(b)
official, module, feat_mismatch = [], [], 0
for s in range(0, len(ev), 500):
    chunk = ev.iloc[s:s + 500]
    official.append(ex.official(chunk))
    mod, off2 = ex.score_batch(list(zip(chunk['method'], chunk['uri'])))
    module.append(mod)
    recomputed = ex.frame(list(zip(chunk['method'], chunk['uri'])))[ex.feats].to_numpy(dtype=float)
    feat_mismatch += int((np.abs(recomputed - chunk[ex.feats].to_numpy(dtype=float)) > 1e-9).any(axis=1).sum())
ev['risk_official'] = np.concatenate(official)
ev['risk_module'] = np.concatenate(module)
v0a = dict(rows=len(ev), equal=int((ev['risk_official'] == ev['risk_module']).sum()), val_rows=len(val), test_rows=len(te),
           feature_rows_differing_from_stored=feat_mismatch)
prev = pd.read_csv('reports/j4/final_test_risks.csv', keep_default_na=False, dtype={'id': str})[['id', 'risk_N']]
m = ev[ev['set'].isin(TEST_SETS)].merge(prev, on='id', how='left', validate='1:1')
v0b = dict(rows=len(m), equal=int((m['risk_module'] == m['risk_N']).sum()))
log(f'V0a {v0a} V0b {v0b}')


def rep_uri(g):
    c = collections.Counter(zip(g['method'], g['uri']))
    return sorted(c.items(), key=lambda kv: (-kv[1], kv[0][1]))[0][0]


def matches(rule, top3):
    ids = set(rule.get('ids', []))
    chars = rule.get('a_contains_any', [])
    subs = [s.lower() for s in rule.get('a_substring_of', [])]
    mn = rule.get('a_min_len', 3)
    out = []
    for u in top3:
        uid = u['uid']
        ok = uid in ids
        if not ok and uid.startswith('A:'):
            ng = uid[2:]
            ok = any(ch in ng for ch in chars) or (len(ng) >= mn and any(ng in s for s in subs))
        out.append(ok)
    return out


def fmt_top(r, i):
    if i >= len(r['top3']):
        return ''
    u = r['top3'][i]
    return f"{u['uid']} (원점수 −{u['drop']:.2f}, 빼면 {u['risk_after']})"


lines_seen = {}
fmt_bad = dict(control=0, long_fragment=0, explained=0)


def explain(m_, u_):
    r = ex.explain(m_, u_, on_demand=True)
    lines_seen[(m_, u_)] = r['line']
    if r['computed']:
        fmt_bad['explained'] += 1
        fmt_bad['control'] += int(any(unicodedata.category(ch)[0] == 'C' for ch in r['line']))
        fmt_bad['long_fragment'] += int(any(len(f) > 30 for f in r['fragments']))
    return r


# ------------------------------------------------------------------------------------------------ V1
ta = ev[ev['set'] == 'T_artex']
v1_rows = []
for spec in EXP['V1']:
    g = ta[ta['group'] == spec['shape']]
    meth, uri = rep_uri(g)
    r = explain(meth, uri)
    mt = matches(spec, r['top3'])
    rank = next((i + 1 for i, ok in enumerate(mt) if ok), None)
    v1_rows.append(dict(shape=spec['shape'], request=spec['request'], rep_uri=uri, risk=r['risk'], expected=spec['expected'],
                        top1=fmt_top(r, 0), top2=fmt_top(r, 1), top3=fmt_top(r, 2), n_units=r.get('n_units'), n_eligible=r.get('n_eligible'),
                        match=int(rank is not None), match_rank=rank or '', judgment={1: '맞음', 2: '부분', 3: '부분'}.get(rank, '틀림'),
                        location=(r['location'] or {}).get('label', '특정 구간 없음'), joint_risk=r.get('joint_risk'), dispersed=int(bool(r.get('dispersed'))),
                        hard_only=int(bool(r.get('hard_only'))), line=r['line']))
v1_match = sum(x['match'] for x in v1_rows)
log(f'V1 match {v1_match}/16')

# ------------------------------------------------------------------------------------------------ V2
v2_rows = []
for spec in EXP['V2']:
    g = ev[(ev['set'] == spec['set']) & (ev['kk'] == spec['kk'])]
    assert len(g) > 0, spec
    meth, uri = rep_uri(g)
    r = explain(meth, uri)
    rule = spec.get('rule')
    if rule == 'hard_or_none':
        res = '예상대로' if (r.get('hard_only') or r.get('n_eligible') == 0) else '예상과 다름'
    elif rule == 'record_only':
        res = '기록만'
    else:
        mt = matches(spec, r['top3'])
        rank = next((i + 1 for i, ok in enumerate(mt) if ok), None)
        res = {1: '맞음', 2: '부분', 3: '부분'}.get(rank, '틀림')
    v2_rows.append(dict(set=spec['set'], kk=spec['kk'], rows=len(g), rep_uri=uri, risk=r['risk'], expected=spec['expected'], result=res,
                        top1=fmt_top(r, 0), top2=fmt_top(r, 1), top3=fmt_top(r, 2), location=(r['location'] or {}).get('label', '특정 구간 없음'),
                        joint_risk=r.get('joint_risk'), dispersed=int(bool(r.get('dispersed'))), hard_only=int(bool(r.get('hard_only'))), line=r['line']))
log('V2 done')

# ------------------------------------------------------------------------------------------------ masking cases
mask_rows = []
for case in EXP['가림_시험']:
    r = explain(case['method'], case['uri'])
    q = case['uri'].partition('?')[2]
    parts = [p.partition('=') for p in q.split('&')] if q else []
    sens_names = sorted(n.lower() for n, eq, v in parts if eq and is_sensitive(n))
    forms = [f for n, eq, v in parts if eq and v and is_sensitive(n) for f in decode_value(v) if len(f) >= 3]
    low = r['line'].lower()
    c0 = sens_names == sorted(case['sensitive'])
    c1 = all(f not in low for f in forms)
    loc_masked = bool(r.get('location') and r['location']['masked'])
    frag_masked = any('***' in f for f in r['fragments'])
    c2 = (not (loc_masked or frag_masked)) or ('***' in r['line'])
    c3 = not any(unicodedata.category(ch)[0] == 'C' for ch in r['line'])
    c4 = all(len(f) <= 30 for f in r['fragments'])
    mask_rows.append(dict(case=case['case'], uri=case['uri'], note=case['note'], risk=r['risk'], sensitive_expected=','.join(case['sensitive']),
                          sensitive_detected=','.join(sens_names), c0_names=int(c0), c1_value_absent=int(c1), location_masked=int(loc_masked),
                          fragment_masked=int(frag_masked), c2_mask_shown=int(c2), c3_no_control=int(c3), c4_len30=int(c4),
                          max_fragment_len=max((len(f) for f in r['fragments']), default=0), passed=int(c0 and c1 and c2 and c3 and c4), line=r['line']))
mask_pass = sum(x['passed'] for x in mask_rows)
log(f'masking {mask_pass}/{len(mask_rows)}')

# ------------------------------------------------------------------------------------------------ timing (in-process, one request at a time)
cand = ev[ev['risk_official'] >= 20].drop_duplicates(['method', 'uri']).sort_values(['method', 'uri'])
reqs = list(zip(cand['method'], cand['uri'], cand['risk_official']))
ex.explain(reqs[0][0], reqs[0][1], on_demand=True)          # warm-up (not timed)
times = []
for meth, uri, rk in reqs:
    t0 = time.perf_counter()
    explain(meth, uri)
    times.append(((time.perf_counter() - t0) * 1000, int(rk)))
ms = np.array([t for t, _ in times])
hi = np.array([t for t, k in times if k >= THRESHOLD])
lo = np.array([t for t, k in times if k < THRESHOLD])
pct = lambda a: dict(n=int(len(a)), p50=round(float(np.percentile(a, 50)), 2), p95=round(float(np.percentile(a, 95)), 2),
                     max=round(float(a.max()), 2), mean=round(float(a.mean()), 2)) if len(a) else dict(n=0)
timing = dict(all=pct(ms), risk_ge_38=pct(hi), risk_20_37=pct(lo), warmup_excluded=1)
log(f'timing {timing}')

# ------------------------------------------------------------------------------------------------ V0 (c) determinism
check_reqs = [(case['method'], case['uri']) for case in EXP['가림_시험']]
check_reqs += [rep_uri(ta[ta['group'] == spec['shape']]) for spec in EXP['V1']]
check_reqs += [rep_uri(ev[(ev['set'] == spec['set']) & (ev['kk'] == spec['kk'])]) for spec in EXP['V2']]
check_reqs += [(mm, uu) for mm, uu, _ in reqs[:200]]
same = sum(ex.explain(mm, uu, on_demand=True)['line'] == lines_seen[(mm, uu)] for mm, uu in check_reqs)
v0c = dict(requests=len(check_reqs), identical=int(same))

# ------------------------------------------------------------------------------------------------ RSS of a service-like process (CLI)
stdin = ''.join(f'{mm} {uu}\n' for mm, uu in check_reqs)
t0 = time.time()
cp = subprocess.run([sys.executable, '-I', '-B', os.path.abspath('scripts/j5_explain.py'), '--all', '--stats'], input=stdin, capture_output=True,
                    text=True, cwd=os.path.expanduser('~/fe-ml'), timeout=300)
child_stats = json.loads(cp.stderr.strip().splitlines()[-1]) if cp.returncode == 0 else dict(error=cp.stderr[-500:])
child_lines = cp.stdout.splitlines()
child_same = sum(a == lines_seen[k] for a, k in zip(child_lines, check_reqs))
service = dict(returncode=cp.returncode, requests=len(check_reqs), lines=len(child_lines), identical_to_in_process=int(child_same),
               stats=child_stats, children_ru_maxrss_mb=round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 1), seconds=round(time.time() - t0, 1))
log(f'service-like process {service}')

# ------------------------------------------------------------------------------------------------ V0 (d) and results
after = {m_: manifest_ok(m_) for m_ in LOCKS}
v0d = dict(before={k: f'{a}/{b}' for k, (a, b) in before.items()}, after={k: f'{a}/{b}' for k, (a, b) in after.items()},
           unchanged=all(after[k] == before[k] and after[k][0] == after[k][1] for k in LOCKS))
cg = open('/proc/self/cgroup').read().strip().split('::')[-1]
cg_info = {}
for n in ('memory.peak', 'memory.max', 'memory.swap.max', 'memory.events'):
    try:
        cg_info[n] = open(f'/sys/fs/cgroup{cg}/{n}').read().strip()
    except OSError as e:
        cg_info[n] = f'unreadable: {e.__class__.__name__}'
events = dict(l.split() for l in cg_info.get('memory.events', '').splitlines() if len(l.split()) == 2)
v0 = dict(a_module_vs_official=v0a, b_module_vs_final_test=v0b, c_determinism=v0c, d_hashes=v0d, e_format=fmt_bad)
v0_pass = (v0a['equal'] == v0a['rows'] and v0b['equal'] == v0b['rows'] and v0c['identical'] == v0c['requests'] and v0d['unchanged']
           and fmt_bad['control'] == 0 and fmt_bad['long_fragment'] == 0)
service_rss = child_stats.get('peak_rss_mb')
criteria = {
    'V0 100%': dict(value=f"a {v0a['equal']}/{v0a['rows']}, b {v0b['equal']}/{v0b['rows']}, c {v0c['identical']}/{v0c['requests']}, d {v0d['unchanged']}, "
                          f"e 제어문자 {fmt_bad['control']}·30자 초과 {fmt_bad['long_fragment']} (설명 {fmt_bad['explained']}건)", passed=bool(v0_pass)),
    'V1 >= 14/16': dict(value=f'{v1_match}/16', passed=v1_match >= 14),
    'p95 <= 100 ms': dict(value=timing['all'].get('p95'), passed=bool(timing['all'].get('p95') is not None and timing['all']['p95'] <= 100)),
    'RSS <= 300 MB (service-like process)': dict(value=service_rss, passed=bool(service_rss is not None and service_rss <= 300)),
    '가림 시험': dict(value=f'{mask_pass}/{len(mask_rows)}', passed=mask_pass == len(mask_rows)),
}
pd.DataFrame(v1_rows).to_csv(f'{OUT}/v1_table.csv', index=False)
pd.DataFrame(v2_rows).to_csv(f'{OUT}/v2_table.csv', index=False)
pd.DataFrame(mask_rows).to_csv(f'{OUT}/mask_table.csv', index=False)
json.dump(v0, open(f'{OUT}/v0_check.json', 'x'), ensure_ascii=False, indent=1)
json.dump(dict(in_process=timing, service_like=service, timed_requests=len(times), source='J2 검증 분할 + 시험 세트, 공식 위험도 20 이상, (method, uri) 중복 제거'),
          open(f'{OUT}/timing.json', 'x'), ensure_ascii=False, indent=1)
json.dump(dict(criteria=criteria, v1_match=v1_match, mask_pass=mask_pass,
               meta=dict(python=platform.python_version(), sklearn=sklearn.__version__, mem_available_start_mb=MEM0, mem_available_end_mb=mem_available_mb(),
                         seconds=round(time.time() - STARTED, 1), check_process_peak_rss_mb=rss_mb(), cgroup=cg, cgroup_info=cg_info,
                         oom=events.get('oom'), oom_kill=events.get('oom_kill'),
                         scripts_sha256={p: sha256(p) for p in ('scripts/j5_explain.py', 'scripts/j5_explain_check.py', 'scripts/j5_build_baseline.py')},
                         baseline_sha256=sha256('models/j5/explain_baseline.json'))),
          open(f'{OUT}/check_results.json', 'x'), ensure_ascii=False, indent=1)
log(f'done criteria={ {k: v["passed"] for k, v in criteria.items()} } seconds={round(time.time() - STARTED, 1)} memory.peak={cg_info.get("memory.peak")} '
    f'oom_kill={events.get("oom_kill")}')
