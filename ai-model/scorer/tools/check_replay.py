#!/usr/bin/env python3
"""Judge the replay test against reports/j6/재생시험_기준.json (C1-C9). Reads only; writes reports/j6/재생시험_결과.json."""
import csv
import hashlib
import json
import os
import re
import sys
import unicodedata

FEML = os.path.expanduser('~/fe-ml')
RT = os.path.join(FEML, 'rt')
sys.path.insert(0, os.path.join(RT, 'tests'))
from common import TICKETS, tickets_functions  # noqa: E402  (also puts scripts/ and rt/ on sys.path)
import j5_explain  # noqa: E402
from j2_common import REX  # noqa: E402
from scorer import record  # noqa: E402

os.chdir(FEML)
CRIT = 'reports/j6/재생시험_기준.json'
OUT = 'reports/j6/재생시험_결과.json'
R = 'reports/j6/replay'
DATA = {'A': ['reports/j6/inputs/artex_20261107.csv'],
        'B': ['rt/replay/web_run1_20261119.csv', 'rt/replay/web_run2_20261119.csv'],
        'C': ['rt/replay/web_run3_20261123.csv', 'rt/replay/web_run4_20261123.csv']}
DATA['C_fault'] = DATA['C']
EXCLUDED = {'A': 0, 'B': 215, 'C': 280, 'C_fault': 280}
CRASH = ('after_write', 'mid_write', 'after_cp_tmp', 'before_write')
HIDDEN = ('문자 조각', '퍼센트 인코딩', '이중 인코딩', '디코딩')
K_LABELS = set(j5_explain.K_LABEL.values())
MIB = 1 << 20


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def jl(path):
    good, bad = [], 0
    if not os.path.exists(path):
        return good, bad
    for line in open(path, encoding='utf-8'):
        try:
            good.append(json.loads(line))
        except ValueError:
            bad += 1
    return good, bad


assert open('reports/j6/재생시험_기준.sha256').read().split()[0] == sha(CRIT), 'criteria file changed'
crit = json.load(open(CRIT, encoding='utf-8'))
assert sha(TICKETS) == '1e53152f391bac3c05d509ee4d4cae63d7907af7b095fb8bb2ceda6bb02bbb8a', 'tickets.py changed'
make_key, KEY_PATTERN = tickets_functions()
ref = {}
for r in csv.DictReader(open('reports/j6/reference_scores.csv', newline='', encoding='utf-8')):
    ref[(r['method'], r['uri'])] = (int(r['risk_ref']), int(r['risk_recorded']) if r['risk_recorded'] else None)
rawsha = {r['cd']: r['rawsha'] for r in csv.DictReader(open('rt/replay/cd_artex_20261107.csv', newline=''))}


def load_inputs(files):
    rows = {}
    for f in files:
        for r in csv.DictReader(open(f, newline='', encoding='utf-8')):
            rows[r['cd']] = r
    return rows


def dataset(name):
    inp = load_inputs(DATA[name])
    recs, bad_lines = jl(f'{R}/{name}/out/web-risk.json')
    runs, bad_runs = jl(f'{R}/{name}/out/runs.json')
    launches = json.load(open(f'{R}/{name}/launches.json'))
    res = {'input_rows': len(inp), 'records': len(recs), 'invalid_output_lines': bad_lines, 'invalid_run_lines': bad_runs,
           'runs_lines': len(runs), 'launches': len(launches)}
    # C1 score
    c1 = {'checked': 0, 'by_recorded': 0, 'by_reference': 0, 'mismatch': 0, 'band_mismatch': 0, 'no_expectation': 0}
    for o in recs:
        if o['status'] != 'scored':
            continue
        p = record.parse(REX, inp[o['cd']]['_raw'])
        exp_ref, exp_rec = ref.get((p['method'], p['uri']), (None, None))
        expected = exp_rec if exp_rec is not None else exp_ref
        if expected is None:
            c1['no_expectation'] += 1
            continue
        c1['checked'] += 1
        c1['by_recorded' if exp_rec is not None else 'by_reference'] += 1
        c1['mismatch'] += o['risk'] != expected
        c1['band_mismatch'] += o['band'] != record.band(o['risk'])
    c1['pass'] = c1['mismatch'] == 0 and c1['band_mismatch'] == 0 and c1['no_expectation'] == 0 and c1['checked'] > 0
    res['C1'] = c1
    # C2 loss / duplicates / exclusion
    keys = [o['record_key'] for o in recs]
    rec_cds = {o['cd'] for o in recs}
    excl = set()
    for r in runs:
        excl.update(r.get('excluded_cds', []))
    dummy_ok = all(record.is_dummy(record.parse(REX, inp[cd]['_raw'])) for cd in excl if cd in inp)
    c2 = {'records': len(keys), 'unique_record_keys': len(set(keys)), 'excluded': len(excl), 'excluded_expected': EXCLUDED[name],
          'excluded_all_dummy': dummy_ok, 'union_equals_input': (rec_cds | excl) == set(inp), 'overlap_record_excluded': len(rec_cds & excl),
          'input = records + excluded': len(inp) == len(rec_cds) + len(excl),
          'scored': sum(o['status'] == 'scored' for o in recs), 'parse_fail': sum(o['status'] == 'parse_fail' for o in recs),
          'already_recorded_total': sum(r.get('already_recorded', 0) for r in runs)}
    c2['pass'] = (c2['records'] == c2['unique_record_keys'] and c2['excluded'] == c2['excluded_expected'] and dummy_ok
                  and c2['union_equals_input'] and c2['overlap_record_excluded'] == 0 and c2['input = records + excluded']
                  and all(k == f"fiveeyes_web:{o['cd']}" for k, o in zip(keys, recs)))
    res['C2'] = c2
    # C3 event_key
    bad_key = bad_pat = bad_sha = 0
    for o in recs:
        row = inp[o['cd']]
        bad_key += o['event_key'] != make_key('fiveeyes_web', row['epoch'], row['_raw'])
        bad_pat += not KEY_PATTERN.fullmatch(o['event_key'])
        if name == 'A':
            bad_sha += o['event_key'].rsplit('.', 1)[1] != rawsha[o['cd']]
    res['C3'] = {'mismatch_dashboard': bad_key, 'pattern_fail': bad_pat, 'splunk_rawsha_mismatch': bad_sha,
                 'pass': bad_key == 0 and bad_pat == 0 and bad_sha == 0 and len(recs) > 0}
    # C4 masking and limits on the output
    v = {'sensitive_not_masked': 0, 'secret_leak': 0, 'too_long': 0, 'flag_wrong': 0, 'control_chars': 0, 'sensitive_params_seen': 0}
    for o, line in ((o, json.dumps(o, ensure_ascii=False)) for o in recs if o['status'] == 'scored'):
        uri = record.parse(REX, inp[o['cd']]['_raw'])['uri']
        path0, _, query0 = uri.partition('?')
        for part in (o['query'] or '').split('&') if o['query'] else []:
            n, eq, val = part.partition('=')
            if eq and record.is_sensitive(n):
                v['sensitive_params_seen'] += 1
                v['sensitive_not_masked'] += val != '***'
        v['secret_leak'] += any(s in line for s in record.sensitive_values(query0))
        v['too_long'] += len(o['path']) > 512 or len(o['query']) > 2000
        v['flag_wrong'] += o['path_truncated'] != (len(record.strip_controls(path0)) > 512)
        v['flag_wrong'] += o['query_truncated'] != (len(record.strip_controls(record.mask_query(query0))) > 2000)
        v['control_chars'] += any(unicodedata.category(ch)[0] == 'C' for ch in o['path'] + o['query'])
    v['pass'] = all(v[k] == 0 for k in ('sensitive_not_masked', 'secret_leak', 'too_long', 'flag_wrong', 'control_chars'))
    res['C4_output'] = v
    # C9 evidence
    e = {'records_ge38': 0, 'with_evidence': 0, 'status': {}, 'bad_below_threshold': 0, 'too_many_items': 0, 'bad_kind': 0,
         'kind_string_mismatch': 0, 'hidden_text': 0, 'bad_note': 0, 'max_computed_per_run': 0, 'runs_over_cap': 0}
    for o in recs:
        if o['status'] != 'scored':
            continue
        if o['risk'] < 38:
            e['bad_below_threshold'] += o['evidence'] != [] or o['evidence_status'] != 'n/a'
            continue
        e['records_ge38'] += 1
        e['status'][o['evidence_status']] = e['status'].get(o['evidence_status'], 0) + 1
        ev, kinds = o['evidence'], o['evidence_kinds']
        if ev:
            e['with_evidence'] += 1
            e['bad_note'] += o['evidence_note'] != '참고용'
        else:
            e['bad_note'] += o['evidence_status'] not in ('none_shown', 'omitted', 'mismatch', 'error')
        e['too_many_items'] += len(ev) > 3 or len(ev) != len(kinds)
        e['bad_kind'] += any(k not in ('location', 'keyword', 'ext') for k in kinds)
        for text, k in zip(ev, kinds):
            e['hidden_text'] += any(h in text for h in HIDDEN)
            ok = (text in K_LABELS) if k == 'keyword' else text.startswith('확장자 종류: ') if k == 'ext' else \
                (text.startswith(('파일 이름 ', '경로 조각 ')) or ' 값 ' in text)
            e['kind_string_mismatch'] += not ok
    for r in runs:
        c = (r.get('evidence') or {}).get('computed', 0)
        e['max_computed_per_run'] = max(e['max_computed_per_run'], c)
        e['runs_over_cap'] += c > 200
    e['pass'] = all(e[k] == 0 for k in ('bad_below_threshold', 'too_many_items', 'bad_kind', 'kind_string_mismatch', 'hidden_text',
                                        'bad_note', 'runs_over_cap'))
    res['C9'] = e
    # C7 one line per run
    crashed = [i for i, l in enumerate(launches) if l.get('fault') in CRASH]
    c7 = {'launches': len(launches), 'runs_lines': len(runs), 'crash_injections': len(crashed),
          'crash_rc': [launches[i]['rc'] for i in crashed], 'all_have_status': all(r.get('status') for r in runs),
          'zero_event_ok_runs': sum(r['status'] == 'ok' and r['recorded'] == 0 for r in runs),
          'status_counts': {}}
    for r in runs:
        c7['status_counts'][r['status']] = c7['status_counts'].get(r['status'], 0) + 1
    c7['pass'] = (len(runs) == len(launches) - len(crashed) and c7['all_have_status'] and c7['zero_event_ok_runs'] > 0
                  and all(rc == 137 for rc in c7['crash_rc']))
    if crashed:     # the run line right after each crash says 'recovered'
        idx_map, j = {}, 0
        for i, l in enumerate(launches):
            if i in crashed:
                continue
            idx_map[i] = j
            j += 1
        after = [idx_map[i + 1] for i in crashed if i + 1 in idx_map]
        c7['recovered_after_each_crash'] = all('recovered' in runs[k] for k in after) and len(after) == len(crashed)
        c7['pass'] = c7['pass'] and c7['recovered_after_each_crash']
    res['C7'] = c7
    # C8 memory (run lines and the process rusage of every launch, crashed ones included)
    res['C8'] = {'max_peak_rss_mb': max((r.get('peak_rss_mb') or 0) for r in runs),
                 'max_child_maxrss_mb': max(l['child_maxrss_mb'] for l in launches),
                 'max_cgroup_memory_peak_mib': round(max((r.get('cgroup_memory_peak') or 0) for r in runs) / MIB, 1),
                 'oom_kill_nonzero': sum(1 for r in runs if r.get('oom_kill')),
                 'cgroup_peak_missing': sum(1 for r in runs if r.get('cgroup_memory_peak') is None)}
    m = res['C8']
    m['pass'] = (m['max_peak_rss_mb'] <= 400 and m['max_child_maxrss_mb'] <= 400 and m['max_cgroup_memory_peak_mib'] <= 400
                 and m['oom_kill_nonzero'] == 0 and m['cgroup_peak_missing'] == 0)
    secs = sorted(r['seconds'] for r in runs)
    res['resources'] = {'run_seconds_p50': secs[len(secs) // 2], 'run_seconds_max': secs[-1],
                        'launch_wall_total_s': round(sum(l['wall_s'] for l in launches), 1),
                        'lag_p95_s_max(simulated clock)': max((r.get('lag_p95_s') or 0) for r in runs)}
    return res, recs, runs, launches


def main():
    if os.path.exists(OUT):
        sys.exit(f'refused: {OUT} exists')
    out = {'criteria_sha256': sha(CRIT), 'datasets': {}}
    store = {}
    for name in ('A', 'B', 'C', 'C_fault'):
        res, recs, runs, launches = dataset(name)
        out['datasets'][name] = res
        store[name] = (recs, runs, launches)
    # C6: fault replay equals the clean replay, repair after the cut write, failures do not move the checkpoint
    clean = {o['record_key']: o['risk'] for o in store['C'][0]}
    fault = {o['record_key']: o['risk'] for o in store['C_fault'][0]}
    recs, runs, launches = store['C_fault']
    lines_after = {}
    j = 0
    for i, l in enumerate(launches):
        if l.get('fault') in CRASH:
            continue
        lines_after[i] = runs[j]
        j += 1
    checks = {}
    prev_ok_cp = None
    moved = []
    for i, l in enumerate(launches):
        r = lines_after.get(i)
        if r and r['status'] == 'ok' and 'cp_before' in r and prev_ok_cp is not None and launches[i - 1].get('fault'):
            moved.append(r['cp_before'] == prev_ok_cp)
        if r and r['status'] == 'ok' and 'cp_after' in r:
            prev_ok_cp = r['cp_after']
    fault_status = {l['kst']: (lines_after[i]['status'] if i in lines_after else f"crash rc={l['rc']}")
                    for i, l in enumerate(launches) if l.get('fault')}
    mid = next(i for i, l in enumerate(launches) if l.get('fault') == 'mid_write')
    checks = {'records_equal_clean_C': clean == fault, 'clean_records': len(clean), 'fault_records': len(fault),
              'invalid_output_lines': out['datasets']['C_fault']['invalid_output_lines'],
              'repair_after_cut_write': 'repair' in lines_after[mid + 1]['notes'],
              'uncommitted_recovered_notes': [n for r in runs for n in r['notes'] if n.startswith('uncommitted_recovered')],
              'checkpoint_not_moved_by_failures': all(moved) and len(moved) > 0, 'fault_runs': fault_status,
              'C1_C2_pass': out['datasets']['C_fault']['C1']['pass'] and out['datasets']['C_fault']['C2']['pass']}
    checks['pass'] = (checks['records_equal_clean_C'] and checks['invalid_output_lines'] == 1 and checks['repair_after_cut_write']
                      and checks['checkpoint_not_moved_by_failures'] and checks['C1_C2_pass']
                      and fault_status.get('11:33:05') == 'splunk_error' and fault_status.get('12:50:05') == 'locked'
                      and fault_status.get('12:52:05') == 'integrity_fail')
    out['C6'] = checks
    # C5 integrity cases
    cases = json.load(open(f'{R}/integrity/results.json'))
    c5 = []
    for c in cases:
        runs_c, _ = jl(f"{R}/integrity/{c['case']}/out/runs.json")
        err = open(f"{R}/integrity/{c['case']}/stderr.log", encoding='utf-8').read().splitlines()
        c5.append({'case': c['case'], 'rc': c['rc'], 'runs_lines': len(runs_c), 'status': [r['status'] for r in runs_c],
                   'err_level_line': any(l.startswith('<3>') for l in err), 'output_lines': c['output_lines'],
                   'checkpoint_unchanged': c['checkpoint_unchanged'], 'error': [r.get('error') for r in runs_c]})
    out['C5'] = {'cases': c5, 'pass': len(c5) == 5 and all(x['rc'] != 0 and x['status'] == ['integrity_fail'] and x['err_level_line']
                                                         and x['output_lines'] == 0 and x['checkpoint_unchanged'] for x in c5)}
    out['C5_journald(reference)'] = json.load(open(f'{R}/journald/result.json'))
    # C4 unit part is the unit test result (recorded separately); output part per dataset
    ds = out['datasets']
    verdict = {
        'C1': all(ds[n]['C1']['pass'] for n in ds),
        'C2': all(ds[n]['C2']['pass'] for n in ds) and sum(ds[n]['C2']['already_recorded_total'] for n in ('A', 'B', 'C')) > 0,
        'C3': all(ds[n]['C3']['pass'] for n in ds),
        'C4(output)': all(ds[n]['C4_output']['pass'] for n in ds),
        'C5': out['C5']['pass'],
        'C6': out['C6']['pass'],
        'C7': all(ds[n]['C7']['pass'] for n in ds),
        'C8': all(ds[n]['C8']['pass'] for n in ds),
        'C9': all(ds[n]['C9']['pass'] for n in ds)}
    integ_rss = [x for x in cases]
    verdict['C8'] = verdict['C8'] and all(x['child_maxrss_mb'] <= 400 for x in integ_rss)
    out['C8_integrity_child_maxrss_mb'] = max(x['child_maxrss_mb'] for x in integ_rss)
    out['verdict'] = verdict
    json.dump(out, open(OUT, 'x', encoding='utf-8'), ensure_ascii=False, indent=1)
    print(json.dumps(verdict, ensure_ascii=False))


if __name__ == '__main__':
    main()
