#!/usr/bin/env python3
"""J2-5: turn reports/j2/*.json into CSV tables and Markdown table snippets for the J2 report. Local only, no training."""
import csv, json, os

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
R = 'reports/j2'
e1 = json.load(open(f'{R}/e1_summary.json'))
fin = json.load(open(f'{R}/final.json'))
e2 = json.load(open(f'{R}/e2.json'))
e3 = json.load(open(f'{R}/e3.json'))
e4 = json.load(open(f'{R}/e4.json'))
ex = json.load(open(f'{R}/explain.json'))
M = ('M1', 'M2', 'M3')
TH = ('0.5%', '1%', '2%')


def code(s):
    s = s.replace('\x00', '\\x00').replace('|', '\\|').replace(' ', '␠')
    return f'`` {s} ``' if '`' in s else f'`{s}`'


def pct(x, d=1):
    return '-' if x is None else f'{100 * x:.{d}f}%'


def ms(s, k, d=4, p=False):
    v = s[k]
    return f"{100 * v['mean']:.1f}% ± {100 * v['std']:.1f}" if p else f"{v['mean']:.{d}f} ± {v['std']:.{d}f}"


def write_csv(name, rows):
    with open(f'{R}/{name}', 'w', newline='', encoding='utf-8-sig') as handle:
        w = csv.DictWriter(handle, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


md = []
# E1
md += ['### E1', '', '| 모델 | 설정 | PR-AUC | ROC-AUC | 1% 기준값 | 정밀도 | 재현율 | 시험 겹 B_syn 오탐률 | 정적 오탐률 |', '|---|---|---|---|---|---|---|---|---|']
for m in M:
    for cfg, s in e1[m].items():
        mark = ' **(선택)**' if e1['chosen'][m] == cfg else ''
        md.append(f"| {m} | {cfg}{mark} | {ms(s, 'pr_auc')} | {ms(s, 'roc_auc')} | {s['thr_1%']['mean']:.1f} ± {s['thr_1%']['std']:.1f} | "
                  f"{ms(s, 'precision_1%', p=True)} | {ms(s, 'recall_1%', p=True)} | {ms(s, 'fpr_1%', p=True)} | {ms(s, 'fpr_static_1%', p=True)} |")
md += ['', f"선택 규칙: {e1['rule']}", '']
# final
md += ['### 최종 모델 (학습 6,525 / 보정 2,175 / 검증 2,175, 그룹 분리)', '',
       '| 모델 | 검증 PR-AUC | 기준값 0.5% / 1% / 2% | 1% 기준 검증 정밀도 / 재현율 / 오탐률 | 파일 크기 | SHA256 |', '|---|---|---|---|---|---|']
for m, d in fin['models'].items():
    v = d['val_at']['1%']
    md.append(f"| {m} | {d['val_pr_auc']:.4f} | {d['thresholds']['0.5%']} / {d['thresholds']['1%']} / {d['thresholds']['2%']} | "
              f"{pct(v['precision'])} / {pct(v['recall'])} / {pct(v['fpr'], 2)} | {d['bytes']:,} B | `{d['sha256'][:12]}…{d['sha256'][-6:]}` |")
md.append('')
# E3 types
md += ['### E3 유형별 (T_artex 본 시험 498건 = 16개 형태)', '',
       '| 유형 | Artex n (형태) | v1 Suricata 미탐(유형 단위) | v1 미탐(형태 범위 합) | ' + ' | '.join(f'{m} 탐지 1%' for m in M) + ' | ' +
       ' | '.join(f'{m} 위험도 최소/중앙/최대' for m in M) + ' |', '|' + '---|' * (4 + 2 * len(M))]
for t in e3['types']:
    det = ' | '.join(f"{t[f'{m}_1%']['detected_rows']} ({t[f'{m}_1%']['detected_shapes']}/{t['shapes']}형태)" for m in M)
    risk = ' | '.join(f"{t[f'risk_{m}']['min']}/{t[f'risk_{m}']['median']:.0f}/{t[f'risk_{m}']['max']}" for m in M)
    md.append(f"| {t['type']} | {t['rows']} ({t['shapes']}) | {t['v1_type_miss'][0]}~{t['v1_type_miss'][1]} | {t['v1_shape_sum'][0]}~{t['v1_shape_sum'][1]} | {det} | {risk} |")
tot = ' | '.join(f"{e3['total'][f'{m}_1%']['detected_rows']} ({e3['total'][f'{m}_1%']['detected_shapes']}/16형태)" for m in M)
md += [f"| **합계** | 498 (16) | 285~294 | {sum(t['v1_shape_sum'][0] for t in e3['types'])}~{sum(t['v1_shape_sum'][1] for t in e3['types'])} | {tot} | | | |", '']
md += ['기준값별 탐지 행 수(0.5% / 1% / 2%)와 "ML이 탐지한 형태의 v1 Suricata 미탐 범위 합"(**추정**):', '',
       '| 모델 | 0.5% | 1% | 2% |', '|---|---|---|---|']
for m in M:
    cells = []
    for th in TH:
        rows = e3['total'][f'{m}_{th}']['detected_rows']
        lo = sum(t[f'{m}_{th}']['v1_miss_caught'][0] for t in e3['types'])
        hi = sum(t[f'{m}_{th}']['v1_miss_caught'][1] for t in e3['types'])
        cells.append(f'{rows}건 ({pct(rows / 498)}), 미탐 중 {lo}~{hi}')
    md.append(f"| {m} | {' | '.join(cells)} |")
md.append('')
# E3 shapes
shape_rows = []
md += ['### E3 형태별 (16개)', '', '| 형태 | 유형 | 요청줄(디코딩) | 건수 | v1 미탐 | M1 위험도 | M2 위험도 | M3 위험도 | 1% 탐지 M1/M2/M3 | M1 기여 상위 n-gram |', '|---|---|---|---|---|---|---|---|---|---|']
for s in e3['shapes']:
    det = '/'.join('●' if s[f'det_{m}_1%'] == s['rows'] else ('◐' if s[f'det_{m}_1%'] else '○') for m in M)
    top = ' '.join(code(g) for g, _ in s['m1_top5'][:3])
    md.append(f"| {s['shape_id']} | {s['type']} | {code(s['request_line'])} | {s['rows']} | {s['v1_suricata_miss'][0]}~{s['v1_suricata_miss'][1]} | "
              f"{s['risk_M1']} | {s['risk_M2']} | {s['risk_M3']} | {det} | {top} |")
    shape_rows.append(dict(형태=s['shape_id'], 유형=s['type'], 요청줄=s['request_line'], 건수=s['rows'], 원래URI형태수=s['raw_uri_forms'],
                           v1_Suricata_미탐=f"{s['v1_suricata_miss'][0]}~{s['v1_suricata_miss'][1]}",
                           **{f'{m}_위험도': s[f'risk_{m}'] for m in M}, **{f'{m}_탐지_{th}': s[f'det_{m}_{th}'] for m in M for th in TH},
                           M1_logit=s['m1_logit'], M1_기여상위5=' '.join(f'{g}({c})' for g, c in s['m1_top5'])))
write_csv('e3_shapes.csv', shape_rows)
md += ['', '●: 모든 행 탐지, ○: 탐지 없음(1% 기준)', '']
md += ['### E3 참고 (ML 대상 아닌 13개 형태, 위험도만)', '', '| 형태 | 유형 | 요청줄 | 건수 | M1 | M2 | M3 |', '|---|---|---|---|---|---|---|']
for s in e3['reference']:
    md.append(f"| {s['shape_id']} | {s['type']} | {code(s['request_line'])} | {s['rows']} | {s['risk_M1'].split('~')[0]} | {s['risk_M2'].split('~')[0]} | {s['risk_M3'].split('~')[0]} |")
md.append('')
# E2
md += ['### E2 (유형 하나를 빼고 학습 → 그 유형의 A_pub 전체로 시험)', '',
       '| 빠진 유형 | 시험 행 (페이로드) | M1 재현율 0.5/1/2% | M2 재현율 0.5/1/2% | M3 재현율 0.5/1/2% | 평균 위험도 M1/M2/M3 |', '|---|---|---|---|---|---|']
for r in e2:
    cells = ' | '.join('/'.join(f"{100 * r[m]['recall'][th]:.0f}" for th in TH) + '%' for m in M)
    note = ' **표본 부족**' if r['small_sample'] else ''
    means = ' / '.join(format(r[m]['mean_risk'], '.0f') for m in M)
    md.append(f"| {r['type']}{note} | {r['test_rows']} ({r['test_payload_groups']}) | {cells} | {means} |")
md.append('')
# E4
S = e4['summary']
md += ['### E4 오탐률', '', '| 세트 | 묶음 | n | ' + ' | '.join(f'{m} 0.5/1/2%' for m in M) + ' |', '|---|---|---|---|---|---|']


def fp_cell(d, m, sub=None):
    vals = []
    for th in TH:
        x = d[f'{m}_{th}'] if sub is None else d[f'{m}_{th}'].get(sub)
        vals.append('-' if x is None else f"{x['fp']}")
    n = d['rows'] if sub is None else d[f'{m}_1%'][sub]['n']
    return '/'.join(vals) + f" ({pct(int(vals[1]) / n)})"


for s, label in (('T_browser', 'T_browser 본 시험'), ('T_browser_ref', 'T_browser 참고(B안 전)'), ('T_hardneg', 'T_hardneg(정상 판정)'), ('T_hardneg_hold', '보류(참고)')):
    d = S[s]
    md.append(f"| {label} | 전체 | {d['rows']} | " + ' | '.join(fp_cell(d, m) for m in M) + ' |')
    if s == 'T_browser':
        for sub in ('bundle:파라미터 없음', 'bundle:쿼리 있음', 'static:정적', 'static:동적'):
            md.append(f"| | {sub.split(':')[1]} | {d['M1_1%'][sub]['n']} | " + ' | '.join(fp_cell(d, m, sub) for m in M) + ' |')
md += ['', '칸: 기준값 0.5% / 1% / 2%에서 오탐 건수, 괄호는 1% 기준 오탐률', '']
fp_rows = []
md += ['### 오탐 목록 (정상·보류 세트에서 한 모델이라도 경보를 낸 요청줄)', '',
       '| 세트 | 요청줄(디코딩) | 건수 | M1 위험도(경보 기준) | M2 | M3 | M1 logit | M1 기여 상위 n-gram |', '|---|---|---|---|---|---|---|---|']
for r in e4['fp_lines']:
    md.append(f"| {r['set']} | {code(r['method'] + ' ' + r['decoded'])} | {r['count']} | {r['risk_M1']} ({r['alert_M1']}) | {r['risk_M2']} ({r['alert_M2']}) | "
              f"{r['risk_M3']} ({r['alert_M3']}) | {r['m1_logit']} | {' '.join(code(g) for g, _ in r['m1_top5'][:3]) or '(없음)'} |")
    fp_rows.append(dict(세트=r['set'], 묶음=r['bundle'], 정적=r['static'], 메서드=r['method'], URI=r['uri'], 디코딩=r['decoded'], 건수=r['count'],
                        **{f'{m}_위험도': r[f'risk_{m}'] for m in M}, **{f'{m}_경보기준': r[f'alert_{m}'] for m in M},
                        M1_logit=r['m1_logit'], M1_기여상위5=' '.join(f'{g}({c})' for g, c in r['m1_top5'])))
write_csv('e4_fp_lines.csv', fp_rows)
md.append('')
# explanations and rule candidates
md += ['### M1 전역 가중치 상위 30', '', ' '.join(f"{code(g['ngram'])}({g['weight']:.2f})" for g in ex['global_top30']), '',
       f"M1 절편(intercept) = {ex['m1_intercept']:.3f}", '']
cand_rows = []
for c in ex['candidates']:
    cand_rows.append(dict(후보=c['ngram'], 길이=len(c['ngram']), 관련유형=c['type'], 학습공격커버리지=round(c['coverage'], 4), 실제정상출현=c['real_benign'],
                          보류출현_참고=c['hold'], T_artex형태수_참고=c['artex_shapes'], B_syn출현_참고=c['b_syn'], M1가중치=round(c['weight'], 4), 선정=int(c['selected'])))
write_csv('rule_candidates.csv', cand_rows)
sel = [c for c in ex['candidates'] if c['selected']]
md += [f"### 룰 후보 (조건 충족 {len(sel)}개 중 3글자 이상 {sum(len(c['ngram']) >= 3 for c in sel)}개, 전체는 rule_candidates.csv)", '',
       '| 후보 문자열 | 관련 유형 | 학습 공격 커버리지 | 실제 정상 출현 | T_artex 출현 형태 수(참고) | B_syn 출현(참고) |', '|---|---|---|---|---|---|']
for c in sorted([c for c in sel if len(c['ngram']) >= 3], key=lambda c: (c['type'], -c['coverage'])):
    md.append(f"| {code(c['ngram'])} | {c['type']} | {pct(c['coverage'])} | {c['real_benign']} | {c['artex_shapes']} | {c['b_syn']} |")
open(f'{R}/tables.md', 'w').write('\n'.join(md) + '\n')
print('ok', len(md), 'lines')
