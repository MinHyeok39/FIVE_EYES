#!/usr/bin/env python3
"""J2 follow-up (team lead decision 2026-11-10): GET /search.php?q=' in T_browser is "정상 아님(SQLi 탐침)".

No retraining, no data change. Reads the saved risks (reports/j2/test_risks.csv) and thresholds (reports/j2/final.json),
recomputes the T_browser false-positive rates for the original 89 rows and the 88 rows after removing the probe, and
records the probe as an extra attack case (kept out of the Artex E3 totals).
Output: reports/j2/followup_reclass_20261110.json
"""
import csv, json, os

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
M, TH = ('M1', 'M2', 'M3'), ('0.5%', '1%', '2%')
PROBE_URI = "/search.php?q=%27"
fin = json.load(open('reports/j2/final.json'))
rows = [r for r in csv.DictReader(open('reports/j2/test_risks.csv')) if r['set'] == 'T_browser']
assert len(rows) == 89
probe = [r for r in rows if r['method'] == 'GET' and r['uri'] == PROBE_URI]
assert len(probe) == 1, probe
probe = probe[0]
labels = {r['no']: r for r in csv.DictReader(open('data/j1/labels.csv'))}
ds = {r['id']: r for r in csv.DictReader(open('data/j2/dataset.csv'))}
j1 = labels[ds[probe['id']]['j1_no']]


def bundle(u):
    return '쿼리 있음' if u.partition('?')[2] else '파라미터 없음'


def static(u):
    last = u.split('?')[0].rsplit('/', 1)[-1]
    return '정적' if '.' in last and not last.endswith('.php') else '동적'


def fpr(sub):
    out = dict(n=len(sub), unique_lines=len({(r['method'], r['uri']) for r in sub}))
    for m in M:
        for t in TH:
            fp = sum(int(r[f'alert_{m}_{t}']) for r in sub)
            out[f'{m}_{t}'] = dict(fp=fp, fpr=fp / len(sub))
    return out


result = {'원래 89건': {}, '변경 후 88건': {}}
for name, sub in (('원래 89건', rows), ('변경 후 88건', [r for r in rows if r is not probe])):
    result[name]['전체'] = fpr(sub)
    for b in ('파라미터 없음', '쿼리 있음'):
        result[name][b] = fpr([r for r in sub if bundle(r['uri']) == b])
    for s in ('정적', '동적'):
        result[name][s] = fpr([r for r in sub if static(r['uri']) == s])
extra = dict(분류='정상 아님(SQLi 탐침)', 사례='추가 공격 사례(관리 PC 수동 탐침)', dataset_id=probe['id'], j1_no=j1['no'], time_kst=j1['time_kst'],
             client_label='관리 PC', method=probe['method'], uri=probe['uri'], decoded="/search.php?q='",
             risk={m: int(probe[f'risk_{m}']) for m in M},
             threshold_1pct={m: fin['models'][m]['thresholds']['1%'] for m in M},
             detected_1pct={m: bool(int(probe[f'alert_{m}_1%'])) for m in M},
             detected={m: [t for t in TH if int(probe[f'alert_{m}_{t}'])] for m in M},
             note='Artex E3 집계에 합치지 않음. 모델·데이터 변경 없음. 결과를 본 뒤 바꾼 분류(11-10 팀장)')
json.dump(dict(t_browser_fpr=result, extra_attack_case=extra), open('reports/j2/followup_reclass_20261110.json', 'w'), ensure_ascii=False, indent=1)
print(json.dumps(extra, ensure_ascii=False))
for name, d in result.items():
    for k, v in d.items():
        print(name, k, v['n'], v['unique_lines'], ' | '.join(f"{m} " + '/'.join(str(v[f'{m}_{t}']['fp']) for t in TH) + f" ({100 * v[f'{m}_1%']['fpr']:.1f}%)" for m in M))
