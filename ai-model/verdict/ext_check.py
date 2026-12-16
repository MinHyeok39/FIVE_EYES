#!/usr/bin/env python3
"""1단계 관찰 합격 판정 보조(2026-11-30 작성). sudo 없음, 조회·집계만. 규칙은 ext_rules.md.

  /usr/bin/python3 -I -B ext_check.py --ob1-json ~/fe-ml/tmp/ml1_observe/daily_YYYYmmdd_HHMMSS.json

구간 1 = 실행 시작 T0 이상 E1 이하. 판정은 OB1(daily_check.py). 여기서는 OB1이 내지 않는 목록만 보충한다.
구간 2 = 실행 시작 E1 초과 E2 이하(연장). daily_check.py와 같은 식으로 기준 9개를 센다.
종료 뒤 = E2 초과 ~ 지금. 참고(판정 밖).
soc_api 검색 2건(한 번에 하나, 사이 11초): A fiveeyes_ml 원문(OB1과 같은 식·범위), B fiveeyes_web 원문(색인 시각 [c1, E2)).
위험도·요청줄·근거 원문은 화면·요약 파일에 내지 않는다. 검색 결과와 다시 채점 결과는 작업 폴더(700)에만 두고 끝나면 지운다.
종료 코드: 0 집계를 끝냄 | 2 실행 불가
시험용: --offline DIR --now EPOCH (DIR/ml.csv: sourcetype,_raw / DIR/web.csv: cd,it,epoch,_raw, 검색·journal·/sys 생략)
"""
import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

FEML = '/home/five/fe-ml'
BASE = '/opt/fiveeyes-ml'
OBS = os.path.join(FEML, 'rt/observe')
HERE = os.path.dirname(os.path.abspath(__file__))
RUN = ['/usr/bin/python3', os.path.join(FEML, 'scripts/splunk_run.py')]
SPL_A = os.path.join(OBS, 'spl', 'ml_raw.spl')
RESCORE = os.path.join(OBS, 'rescore.py')
OBS_MANIFEST = '5acf8cbd0eb1345c1a840dfb529776edfbb751465eee1661db1cd454748ca3fc'
T0_FILE = os.path.join(FEML, 'tmp/ml1_install_20261125/T0.txt')
HOST = 'five-VMware-Virtual-Platform'
BUNDLE = '692cce69b07e33b6972e5907d8204d322d2d6216a38f018339a46b94f6727f95'
MODEL = 'db7c89100ff29bb2cee9545553ef0f9cfd531d7fdafc8b112f774c17ace7bc20'
VERSIONS = ('3.14.4', '1.9.1')
T0 = 1795597683               # 2026-11-25 18:08:03 KST
E1 = T0 + 72 * 3600           # 2026-11-28 18:08:03 KST
E2 = 1795888877               # 2026-11-29 03:01:17 KST (11/27 10:48 결정)
MIN_FREE_MB = 4000
THRESHOLD = 38
LATE, AHEAD = 86400, 300
RUN_GAP, STREAK, LAG_P95_MAX, RSS_MAX = 300, 1800, 120, 400
GAP = 11
SCORER_FAIL = ('integrity_fail', 'identity_fail', 'checkpoint_invalid', 'stuck', 'too_many_rows', 'write_error', 'error')
NOT_SCORER = ('ok', 'locked', 'splunk_error')
KNOWN = (('2026-11-25 18:34:06', '2026-11-25 19:12:08', '11/25 VM 멈춤'),
         ('2026-11-25 23:19:12', '2026-11-25 23:25:41', '11/25 VM 멈춤'),
         ('2026-11-27 01:40:05', '2026-11-27 10:33:19', '11/27 호스트 정지·ens37'))
KNOWN_TOL = 90
KST = timezone(timedelta(hours=9))
SEGS = ('1', '2', 'post')
SEG_NAME = {'1': '구간 1', '2': '구간 2', 'post': '종료 뒤'}
csv.field_size_limit(10 ** 7)


def kst(ts, fmt='%m-%d %H:%M:%S'):
    return datetime.fromtimestamp(ts, KST).strftime(fmt)


def ep(text):
    return int(datetime.strptime(text, '%Y-%m-%d %H:%M:%S').replace(tzinfo=KST).timestamp())


def sh(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    return p.returncode, p.stdout, p.stderr


def p95(values):
    if not values:
        return None
    v = sorted(values)
    return round(v[min(len(v) - 1, int(0.95 * (len(v) - 1) + 0.5))], 1)


def bucket(ts):
    if ts < T0:
        return None
    if ts <= E1:
        return '1'
    if ts <= E2:
        return '2'
    return 'post'


def known_label(x, y):
    for s, e, name in KNOWN:
        if x >= ep(s) - KNOWN_TOL and y <= ep(e) + KNOWN_TOL:
            return f'기존 기록({name})'
    return '새 간격'


def sha_file(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def journal_lines(args):
    _, out, _ = sh(['journalctl'] + args + ['--since', kst(T0, '%Y-%m-%d %H:%M:%S'), '--no-pager', '-o', 'short-unix'])
    for line in out.splitlines():
        m = re.match(r'^(\d+(?:\.\d+)?) ', line)
        if m:
            b = bucket(float(m.group(1)))
            if b:
                yield b, float(m.group(1)), line


def local_checks():
    L = {'timer': '/'.join(sh(['systemctl', c, 'fiveeyes-ml.timer'])[1].strip() for c in ('is-enabled', 'is-active')),
         'service': sh(['systemctl', 'is-failed', 'fiveeyes-ml.service'])[1].strip()}
    J = {b: {'runs': Counter(), 'mem': [], 'result': Counter(), 'exit': Counter(), 'err': 0, 'jump': 0, 'lockup': 0,
             'hang': 0, 'boots': []} for b in SEGS}
    last = None
    for b, ts, line in journal_lines(['-u', 'fiveeyes-ml.service']):
        m = re.match(r'^(\d+(?:\.\d+)?) \S+ \S+: \w+ run \S+ status=(\S+)', line)
        if m:
            J[b]['runs'][m.group(2)] += 1
            last = ts
        m = re.search(r'([\d.]+)([KMG]) memory peak', line)
        if m:
            J[b]['mem'].append(float(m.group(1)) * {'K': 1 / 1024, 'M': 1, 'G': 1024}[m.group(2)])
        m = re.search(r"Failed with result '([^']+)'", line)
        if m:
            J[b]['result'][m.group(1)] += 1
        m = re.search(r'Main process exited, code=(\w+), status=(\S+)', line)
        if m:
            J[b]['exit'][f'{m.group(1)}/{m.group(2)}'] += 1
    for b, ts, line in journal_lines(['-u', 'fiveeyes-ml.service', '-p', 'err']):
        J[b]['err'] += 1
    for b, ts, line in journal_lines(['_TRANSPORT=kernel']):
        if 'Detected Tx Unit Hang' in line:
            J[b]['hang'] += 1
        if 'soft lockup' in line:
            J[b]['lockup'] += 1
    for b, ts, line in journal_lines(['-t', 'chronyd']):
        if 'Forward time jump' in line:
            J[b]['jump'] += 1
    rc, out, _ = sh(['journalctl', '--list-boots', '--no-pager', '-o', 'json'])
    try:
        boots = json.loads(out) if rc == 0 else None
    except ValueError:
        boots = None
    if boots is not None:
        for bt in boots:
            first = int(bt['first_entry']) / 1e6
            b = bucket(first)
            if b:
                J[b]['boots'].append([str(bt.get('boot_id'))[:8], int(first)])
    L['boots_listed'] = None if boots is None else len(boots)
    L['journal_last'] = last
    L['journal'] = {b: {'runs': sum(j['runs'].values()), 'status': dict(j['runs']),
                        'mem_peak_mb': round(max(j['mem']), 1) if j['mem'] else None, 'result': dict(j['result']),
                        'exit': dict(j['exit']), 'err_lines': j['err'], 'time_jump': j['jump'], 'soft_lockup': j['lockup'],
                        'tx_hang': j['hang'], 'boots': j['boots']} for b, j in J.items()}
    rc, _, _ = sh(['sha256sum', '-c', '--quiet', 'MANIFEST.sha256'], cwd=BASE)
    L['opt_manifest_ok'] = rc == 0
    L['opt_bundle_ok'] = sha_file(os.path.join(BASE, 'MANIFEST.sha256')) == BUNDLE
    exp = json.load(open(os.path.join(BASE, 'expect.json'), encoding='utf-8'))
    L['opt_model_ok'] = exp['files']['model'] == MODEL
    s = os.statvfs('/')
    L['df_avail_mb'] = s.f_bavail * s.f_frsize // (1024 * 1024)
    L['to_index_stop_mb'] = L['df_avail_mb'] - MIN_FREE_MB

    def rd(name):
        try:
            return open(f'/sys/class/net/ens37/{name}').read().strip()
        except OSError:
            return None
    tx1 = rd('statistics/tx_packets')
    time.sleep(3)
    L['ens37'] = {'operstate': rd('operstate'), 'carrier_changes': rd('carrier_changes'), 'tx_packets_1': tx1,
                  'tx_packets_2': rd('statistics/tx_packets'), 'tx_errors': rd('statistics/tx_errors'),
                  'tx_dropped': rd('statistics/tx_dropped')}
    return L


def splunk_whoami():
    rc, out, err = sh(RUN + ['whoami'])
    ok = rc == 0 and '"soc_api"' in out and '["soc_reader"]' in out.replace(' ', '')
    print(f'검색 계정 whoami rc={rc} soc_api/soc_reader={ok}', flush=True)
    return ok


def splunk_search(name, spl, e, l, work):
    time.sleep(GAP)
    out = os.path.join(work, f'{name}.csv')
    t = time.strftime('%H:%M:%S')
    rc, _, err = sh(RUN + ['search', spl, '--earliest', str(int(e)), '--latest', str(int(l)), '--out', out])
    info = (err.strip().splitlines() or [''])[-1][:120]
    print(f'검색 {name} {t} E={kst(e)} L={kst(l)} rc={rc} {info}', flush=True)
    if rc != 0:
        return None
    return list(csv.DictReader(open(out, newline='', encoding='utf-8')))


def streaks_of(rt):
    streaks, cur = [], []
    for r in rt:
        if r.get('status') not in ('ok', 'locked'):
            cur.append(r)
            continue
        if cur and cur[-1]['run_started'] - cur[0]['run_started'] + 60 > STREAK:
            streaks.append((cur[0]['run_started'], cur[-1]['run_started'], len(cur)))
        cur = []
    if cur and cur[-1]['run_started'] - cur[0]['run_started'] + 60 > STREAK:
        streaks.append((cur[0]['run_started'], cur[-1]['run_started'], len(cur)))
    return streaks


def run_stats(runs, lo, hi, incl_lo, head_fixed, tail_default, streaks):
    rt = [r for r in runs if (r['run_started'] >= lo if incl_lo else r['run_started'] > lo) and r['run_started'] <= hi]
    st = Counter(str(r.get('status')) for r in rt)
    if head_fixed is not None:
        head = head_fixed
    else:
        prev = [r['run_started'] for r in runs if r['run_started'] <= lo]
        head = prev[-1] if prev else lo
    nxt = [r['run_started'] for r in runs if r['run_started'] > hi]
    tail = nxt[0] if nxt else tail_default
    times = [head] + [r['run_started'] for r in rt] + [tail]
    gaps = [[x, y, y - x, known_label(x, y), bool(x < lo or y > hi)] for x, y in zip(times, times[1:]) if y - x > RUN_GAP]
    notes = Counter()
    for r in rt:
        for n in r.get('notes') or []:
            notes[re.sub(r'=.*', '', str(n))] += 1
    return {
        'runs': len(rt), 'status': dict(st),
        'scorer_fail': sum(n for s, n in st.items() if s not in NOT_SCORER),
        'unknown_status': sum(n for s, n in st.items() if s not in NOT_SCORER + SCORER_FAIL),
        'external_fail': st['splunk_error'], 'locked': st['locked'],
        'fails': [[r['run_started'], str(r.get('status')), str(r.get('error') or '').split(':')[0][:40]]
                  for r in rt if r.get('status') not in ('ok', 'locked')],
        'gaps': gaps,
        'streaks': [list(s) for s in streaks if s[0] <= hi and s[1] >= lo],
        'rss_max': max([r.get('peak_rss_mb') or 0 for r in rt] or [0]),
        'cgroup_max_mb': round(max([(r.get('cgroup_memory_peak') or 0) / 1048576 for r in rt] or [0])),
        'oom': max([r.get('oom_kill') or 0 for r in rt] or [0]),
        'sums': {k: sum(r.get(k) or 0 for r in rt) for k in ('fetched', 'recorded', 'already_recorded', 'excluded_dummy', 'parse_fail')},
        'catchup': sum(1 for r in rt if len(r.get('windows') or []) >= 2),
        'recovered': [r['run_started'] for r in rt if r.get('recovered')],
        'stuck': st['stuck'], 'notes': dict(notes),
        'models': sorted({str(r.get('model_sha256')) for r in rt if r.get('model_sha256')}),
        'codes': sorted({str(r.get('code_sha256')) for r in rt if r.get('code_sha256')}),
        'python': sorted({str(r.get('python')) for r in rt if r.get('python')}),
        'sklearn': sorted({str(r.get('sklearn')) for r in rt if r.get('sklearn')}),
    }


def show_runs(tag, R, J):
    print(f'[{tag} 실행] {R["runs"]}회' + (f'(journal {J["runs"]}, 줄 시각 기준)' if J else '') +
          f' — ok {R["status"].get("ok", 0)}, 채점기 원인 실패 {R["scorer_fail"]}'
          + (f'(목록 밖 상태 {R["unknown_status"]})' if R['unknown_status'] else '') +
          f', 외부 원인(splunk_error) {R["external_fail"]}, locked {R["locked"]} | 30분 넘는 연속 실패 {len(R["streaks"])}'
          f' | 따라잡기(창 2개 이상) {R["catchup"]}회')
    for t, s, e in R['fails'][:40]:
        print(f'   실패 {kst(t)} {s} {e}')
    if len(R['fails']) > 40:
        print(f'   … 외 {len(R["fails"]) - 40}건(요약 파일에 전체)')
    for a, b, n in R['streaks']:
        print(f'   연속 실패 {kst(a)}~{kst(b)} {n}회 {round((b - a + 60) / 60)}분')
    print(f'[{tag} 간격] 300초 넘는 실행 간격 {len(R["gaps"])}건, 그중 새 간격 {sum(1 for g in R["gaps"] if g[3] == "새 간격")}건')
    for x, y, d, lab, span in R['gaps']:
        print(f'   {kst(x)} ~ {kst(y)} {d:,}초 {lab}' + (' (경계 걸침)' if span else ''))
    print(f'[{tag} 메모리] peak_rss 최대 {R["rss_max"]:.1f}MB(기준 {RSS_MAX}), cgroup 최대 {R["cgroup_max_mb"]}MB, oom_kill {R["oom"]}'
          + (f' | journal memory peak 최대 {J["mem_peak_mb"]}MB' if J else ''))
    print(f'[{tag} crashes] recovered 실행 {len(R["recovered"])}' + ''.join(f' {kst(t)}' for t in R['recovered'][:10]) +
          f' | stuck {R["stuck"]} | notes {R["notes"]}'
          + (f' | journal Failed {J["result"]} exit {J["exit"]} err 줄 {J["err_lines"]}' if J else ''))
    print(f'[{tag} 건수(실행 기록 합)] fetched {R["sums"]["fetched"]:,}, recorded {R["sums"]["recorded"]:,}, '
          f'already {R["sums"]["already_recorded"]:,}, 제외(dummy) {R["sums"]["excluded_dummy"]:,}, parse_fail {R["sums"]["parse_fail"]:,}')
    if J:
        print(f'[{tag} 표지] 시계 뜀 {J["time_jump"]}, soft lockup {J["soft_lockup"]}, Tx Unit Hang {J["tx_hang"]}, 부팅 {len(J["boots"])}'
              + ''.join(f' {b}@{kst(t)}' for b, t in J['boots']))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ob1-json', required=True)
    ap.add_argument('--offline')
    ap.add_argument('--now', type=int)
    a = ap.parse_args()
    if socket.gethostname() != HOST:
        print('STOP: hostname'); return 2
    now = a.now or int(time.time())
    stamp = datetime.fromtimestamp(now, KST).strftime('%Y%m%d_%H%M%S')
    outdir = a.offline or HERE
    work = os.path.join(outdir, f'work_{stamp}_{os.getpid()}')
    os.makedirs(work, mode=0o700)
    S = {'stamp': stamp, 't0': T0, 'e1': E1, 'e2': E2, 'now': now, 'offline': bool(a.offline)}
    try:
        return check(a, S, now, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
        S['work_removed'] = not os.path.exists(work)
        for n in range(1, 100):
            path = os.path.join(outdir, f'ext_{stamp}' + (f'_{n}' if n > 1 else '') + '.json')
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
                break
            except FileExistsError:
                continue
        with os.fdopen(fd, 'w') as h:
            json.dump(S, h, ensure_ascii=False, indent=1)
        print(f'요약 저장: {path}(건수만), 작업 폴더 지움 {S["work_removed"]}')


def check(a, S, now, work):
    print(f'== 관찰 판정 보조 {kst(now, "%Y-%m-%d %H:%M:%S")} KST | T0 {kst(T0, "%Y-%m-%d %H:%M:%S")} | E1 {kst(E1)} | E2 {kst(E2)}'
          + (' | 오프라인 시험' if a.offline else ''), flush=True)
    if E2 - E1 != 31994 or now <= E2:
        print('STOP: 구간 상수 또는 실행 시각(E2 뒤여야 함)'); return 2
    if not a.offline:
        line = open(T0_FILE, encoding='utf-8').read()
        m = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', line)
        if not m or ep(m.group(1)) != T0:
            print('STOP: T0 파일'); return 2
        rc, _, _ = sh(['sha256sum', '-c', '--quiet', 'rt/observe/MANIFEST.sha256'], cwd=FEML)
        if rc != 0 or sha_file(os.path.join(OBS, 'MANIFEST.sha256')) != OBS_MANIFEST:
            print('STOP: 점검 도구(rt/observe) 해시'); return 2
    ob1 = json.load(open(a.ob1_json, encoding='utf-8'))
    cov1 = ob1.get('coverage') or []
    if (ob1.get('t0') != T0 or ob1.get('end_ts') != E1 or ob1.get('now', 0) <= E2 or len(cov1) != 2 or not cov1[1] <= E1
            or (bool(ob1.get('offline')) and not a.offline)):
        print('STOP: OB1 요약이 72시간 판정(E2 뒤 실행)의 것이 아님'); return 2
    c1 = int(cov1[1])
    S.update(ob1_stamp=ob1.get('stamp'), ob1_coverage=cov1, coverage2=[c1, E2])
    print(f'OB1 요약 {ob1.get("stamp")}: 대조 구간 {kst(cov1[0])} ~ {kst(c1)} | 구간 2 대조 구간(색인 시각) {kst(c1)} ~ {kst(E2)}')

    L = None
    if not a.offline:
        L = local_checks()
        S['local'] = L
        print(f'[로컬] 타이머 {L["timer"]}, 서비스 {L["service"]} | 마지막 실행 {kst(L["journal_last"]) if L["journal_last"] else "없음"}'
              f' | /opt MANIFEST {"OK" if L["opt_manifest_ok"] else "FAIL"}, 묶음 ID {"일치" if L["opt_bundle_ok"] else "다름"}, '
              f'expect 모델 sha {"일치" if L["opt_model_ok"] else "다름"} | 부팅 목록 {L["boots_listed"]}')
    opt_ok = True if L is None else (L['opt_manifest_ok'] and L['opt_bundle_ok'] and L['opt_model_ok'])

    # ---- 검색 A: fiveeyes_ml (OB1과 같은 식·범위)
    if a.offline:
        ml_rows = list(csv.DictReader(open(os.path.join(a.offline, 'ml.csv'), newline='', encoding='utf-8')))
    else:
        if not splunk_whoami():
            print('STOP: 검색 계정'); return 2
        ml_rows = splunk_search('A_ml', SPL_A, T0 - LATE - 3600, now + 60, work)
        if ml_rows is None:
            print('STOP: 검색 A'); return 2
    runs, recs, bad = [], [], 0
    for r in ml_rows:
        try:
            obj = json.loads(r['_raw'])
        except (ValueError, KeyError):
            bad += 1
            continue
        (runs if r.get('sourcetype') == 'fiveeyes:ml:run' else recs).append(obj)
    runs.sort(key=lambda r: r['run_started'])
    cps = [r['cp_after'] for r in runs if r.get('cp_after') is not None]
    if not cps or max(cps) < E2:
        print(f'STOP: 가장 큰 체크포인트가 E2에 못 미침(runs {len(runs)})'); return 2
    S.update(rows_ml=len(ml_rows), unparsed=bad, cp_max=max(cps))

    # ---- 검색 B: fiveeyes_web (OB1과 같은 모양, 색인 시각 [c1, E2))
    if a.offline:
        web_rows = list(csv.DictReader(open(os.path.join(a.offline, 'web.csv'), newline='', encoding='utf-8')))
    else:
        spl_b = os.path.join(work, 'web.spl')
        with open(spl_b, 'w', encoding='utf-8') as h:
            h.write(f'search index=fiveeyes_web sourcetype=access_combined _index_earliest={c1} _index_latest={E2}\n'
                    '| eval cd=_cd, it=_indextime, epoch=_time\n| fields cd it epoch _raw\n')
        web_rows = splunk_search('B_web', spl_b, c1 - LATE - 720, E2 + AHEAD + 600, work)
        if web_rows is None:
            print('STOP: 검색 B'); return 2
    web = {}
    for r in web_rows:
        it = int(float(r['it']))
        if c1 <= it < E2:
            web[f'fiveeyes_web:{r["cd"]}'] = {'it': it, 'epoch': float(r['epoch']), 'raw': r['_raw']}

    # ---- 다시 채점(설치된 묶음 코드, /opt venv). 결과는 작업 폴더에만
    inp, outp = os.path.join(work, 'score_in.csv'), os.path.join(work, 'score_out.csv')
    with open(inp, 'w', newline='', encoding='utf-8') as h:
        w = csv.writer(h)
        w.writerow(['record_key', '_raw'])
        for k, v in web.items():
            w.writerow([k, v['raw']])
    cmd = ['systemd-run', '--user', '--scope', '-q', '-p', 'MemoryMax=400M', '-p', 'MemorySwapMax=0', 'nice', '-n', '19',
           'env', 'OMP_NUM_THREADS=1', 'OPENBLAS_NUM_THREADS=1', 'MKL_NUM_THREADS=1',
           os.path.join(BASE, 'venv/bin/python'), '-I', '-B', RESCORE, '--base', BASE, '--in', inp, '--out', outp]
    rc, out, err = sh(cmd)
    if rc != 0:
        print(f'STOP: 다시 채점 rc={rc} {err.strip()[-200:]}'); return 2
    resc = {r['record_key']: r for r in csv.DictReader(open(outp, newline='', encoding='utf-8'))}

    # ---- 실행 기록
    streaks = streaks_of([r for r in runs if T0 <= r['run_started'] <= now])
    R1 = run_stats(runs, T0, E1, True, T0, E1, streaks)
    R2 = run_stats(runs, E1, E2, False, None, E2, streaks)
    RP = run_stats(runs, E2, now, False, None, now, streaks)
    S.update(seg1=R1, seg2=R2, post=RP)
    JJ = L['journal'] if L else {b: None for b in SEGS}

    # ---- 구간 1 보충
    print('--- 구간 1 보충(판정은 OB1) ---')
    show_runs('구간 1', R1, JJ['1'])
    own = sorted([g[0], g[1]] for g in R1['gaps'] if not g[4])
    same = {'runs': ob1.get('runs') == R1['runs'], 'status': (ob1.get('status') or {}) == R1['status'],
            'gaps': sorted(ob1.get('gaps') or []) == own}
    S['ob1_same'] = same
    print(f'[구간 1 OB1 대조] 실행 수 {"같음" if same["runs"] else "다름"}, 상태별 수 {"같음" if same["status"] else "다름"}, '
          f'공백 목록 {"같음" if same["gaps"] else "다름"}(경계 걸침 제외)')

    # ---- 구간 2: 웹 = 채점 대조
    print('--- 구간 2(연장) ---')
    show_runs('구간 2', R2, JJ['2'])
    rk = Counter(x['record_key'] for x in recs)
    dups_all = sum(c - 1 for c in rk.values() if c > 1)
    ml_in = {}
    for x in recs:
        if c1 <= x['index_time'] < E2:
            ml_in[x['record_key']] = x
    dups_in = sum(rk[k] - 1 for k in ml_in if rk[k] > 1)
    dummy = {k for k, v in resc.items() if v['kind'] == 'dummy'}
    expected = set(web) - dummy
    missing = expected - set(ml_in)
    design = {k for k in missing if not (web[k]['it'] - LATE <= web[k]['epoch'] <= web[k]['it'] + AHEAD)}
    missing_real = missing - design
    extra = set(ml_in) - set(web)
    excl = {f'fiveeyes_web:{cd}' for r in runs for cd in (r.get('excluded_cds') or [])}
    dummy_vs_runs = len(dummy ^ (excl & set(web)))
    hours = Counter()
    for k in missing_real:
        hours[(kst(web[k]['it'], '%m-%d %H시'), '누락')] += 1
    for k in extra:
        hours[(kst(ml_in[k]['index_time'], '%m-%d %H시'), '남음')] += 1
    matched = expected & set(ml_in)
    match = total = 0
    kinds = Counter()
    for k in matched:
        total += 1
        v, x = resc[k], ml_in[k]
        kinds[v['kind']] += 1
        if v['kind'] == 'scored':
            match += (x.get('status') == 'scored' and x.get('risk') is not None and int(v['risk']) == int(x['risk']))
        else:
            match += (x.get('status') == 'parse_fail' and x.get('risk') is None)
    recs2 = [x for x in recs if c1 <= x['index_time'] < E2]
    overlap = sum(1 for x in recs2 if x['index_time'] < E1)
    ge38 = sum(1 for x in recs2 if x.get('risk') is not None and x['risk'] >= THRESHOLD)
    evs = Counter(str(x.get('evidence_status')) for x in recs2)
    lags = [x['lag_s'] for x in recs2 if x.get('lag_s') is not None]
    sys.path.insert(0, BASE)
    from scorer import record as R
    leak = 0
    for x in recs2:
        parts = (x.get('query') or '').split('&')
        for i, part in enumerate(parts):
            name, eq, val = part.partition('=')
            if eq and R.is_sensitive(name) and val != R.MASK:
                if x.get('query_truncated') and i == len(parts) - 1 and R.MASK.startswith(val):
                    continue
                leak += 1
                break
    models = set(R2['models']) | {str(x.get('model_sha256')) for x in recs2}
    codes = set(R2['codes']) | {str(x.get('code_sha256')) for x in recs2}
    hash_ok = (models <= {MODEL} and codes <= {BUNDLE} and set(R2['python']) <= {VERSIONS[0]}
               and set(R2['sklearn']) <= {VERSIONS[1]} and opt_ok)
    print(f'[구간 2 대조] 색인 시각 {kst(c1)} ~ {kst(E2)}: 웹 {len(web):,} = 채점 기록 {len(matched):,} + dummy {len(dummy):,} + '
          f'설계상 범위 밖 {len(design):,} + 누락 {len(missing_real):,} | fiveeyes_ml 기록 {len(ml_in):,} → 누락 {len(missing_real)}, '
          f'남는 기록 {len(extra)}, 중복 {dups_in}(지금까지 전체 {dups_all})' + (f', dummy 판정 차이 {dummy_vs_runs}' if dummy_vs_runs else ''))
    for (h, kind), n in sorted(hours.items())[:12]:
        print(f'   {h} {kind} {n}')
    print(f'[구간 2 점수] 다시 채점 대조 {match:,}/{total:,} 일치' + (f'({100 * match / total:.1f}%)' if total else '(대상 없음)') +
          f' | 채점 {kinds["scored"]:,}, parse_fail {kinds["parse_fail"]:,}')
    print(f'[구간 2 분포] 38점 이상 {ge38:,} / 전체 {len(recs2):,}(그중 OB1과 겹친 {kst(c1)}~{kst(E1)} 기록 {overlap}) | 근거 상태 ' +
          ' '.join(f'{k} {evs.get(k, 0)}' for k in ('n/a', 'ok', 'none_shown', 'omitted', 'mismatch', 'error')))
    print(f'[구간 2 지연] lag_s p95 {p95(lags)}초(기준 {LAG_P95_MAX}), 최대 {max(lags) if lags else None}초')
    print(f'[구간 2 민감] 가림 안 된 민감 값이 든 기록 {leak}')
    print(f'[구간 2 해시] model {len(models)}종({"일치" if models <= {MODEL} else "다름"}), code {len(codes)}종'
          f'({"일치" if codes <= {BUNDLE} else "다름"}), python {R2["python"]}, sklearn {R2["sklearn"]}')
    crit = [('채점기 원인 실패 0', R2['scorer_fail'] == 0),
            ('공백 0', not R2['gaps']),
            ('누락·남는 기록 0', not missing_real and not extra),
            ('중복 0', dups_all == 0),
            ('점수 일치 100%', total == 0 or match == total),
            (f'지연 p95≤{LAG_P95_MAX}초', not lags or p95(lags) <= LAG_P95_MAX),
            (f'RSS≤{RSS_MAX}MB·oom 0', R2['rss_max'] <= RSS_MAX and R2['oom'] == 0),
            ('해시 일치', hash_ok),
            ('민감 값 0', leak == 0)]
    bad_c = [n for n, ok in crit if not ok]
    print(f'구간 2 기준 대조: 기준 {len(crit)}개 중 {len(crit) - len(bad_c)}개 충족' + (f', 미충족: {", ".join(bad_c)}' if bad_c else '')
          + (' | 참고: 점수 대조 대상 0' if total == 0 else ''))
    S['seg2_web'] = dict(web=len(web), dummy=len(dummy), expected=len(expected), ml_in=len(ml_in), matched=len(matched),
                         missing=len(missing_real), missing_keys=sorted(missing_real)[:20], design_out=len(design),
                         extra=len(extra), extra_keys=sorted(extra)[:20], dup_in=dups_in, dup_all=dups_all,
                         dummy_vs_runs=dummy_vs_runs, score_match=match, score_total=total, kinds=dict(kinds), ge38=ge38,
                         records=len(recs2), overlap_ob1=overlap, evidence_status=dict(evs), lag_p95=p95(lags),
                         lag_max=max(lags) if lags else None, sensitive_leak=leak, models=len(models), codes=len(codes),
                         hash_ok=hash_ok, criteria={n: ok for n, ok in crit})

    # ---- 종료 뒤(참고)
    print('--- 종료 뒤 ~ 지금(참고, 판정 밖) ---')
    show_runs('종료 뒤', RP, JJ['post'])
    if L:
        e = L['ens37']
        print(f'[ens37 지금] operstate {e["operstate"]}, carrier_changes {e["carrier_changes"]}, tx_packets {e["tx_packets_1"]} → '
              f'{e["tx_packets_2"]}(3초 뒤), tx_errors {e["tx_errors"]}, tx_dropped {e["tx_dropped"]}')
        print(f'[디스크] 여유 {L["df_avail_mb"]:,}MB, 색인 중단({MIN_FREE_MB:,}MB)까지 {L["to_index_stop_mb"]:,}MB')
    return 0


if __name__ == '__main__':
    sys.exit(main())
