#!/usr/bin/env python3
"""1단계 72시간 관찰 — 일일 점검(sudo 없음). 2026-11-25 작성. 팀장이 아침마다 1회 실행한다.

  /usr/bin/python3 -I -B daily_check.py [--planned 2026-11-26T10:00/2026-11-26T10:20 ...]

순서:
  1. 로컬(Splunk 없음): 타이머·서비스 상태, journal 실행 줄(T0 이후), /opt 묶음 MANIFEST·모델 해시, df 여유.
  2. soc_api 검색 2건(scripts/splunk_run.py 그대로, 한 번에 하나, 사이 11초) — 계획 D8 "하루 2건":
       A fiveeyes_ml 실행 기록·웹 기록 원문(T0-25시간 ~ 지금)
       B fiveeyes_web 원문(대조 구간의 색인 시각, 채점기와 같은 조건)
  3. 대조: 누락·남는 기록·중복(index:_cd), 점수 일치(설치된 묶음 코드로 다시 채점, /opt venv, MemoryMax 400M),
     실행 실패(원인 구분)·공백(>5분)·연속 실패(>30분), 최대 RSS·oom, 해시, 건수 합계, 38점 이상 건수/전체(집계만),
     근거 상태별 건수, 지연 p95, 민감 값 가림.
  4. 72시간 합격 기준과 비교한 판정 한 줄. 요약(건수만)을 ~/fe-ml/tmp/ml1_observe/daily_*.json(0400)에 남긴다.
위험도 값은 화면·요약 파일에 내지 않는다. 원문·위험도가 든 검색 결과와 다시 채점한 결과는 작업 폴더(700)에만 두고 끝나면 지운다.
종료 코드: 0 점검을 끝냄(합격 여부는 판정 줄) | 2 실행 불가(검색·계정·다시 채점 실패 등)
시험용: --offline DIR --t0 EPOCH --now EPOCH (DIR/ml.csv: sourcetype,_raw / DIR/web.csv: cd,it,epoch,_raw, 검색·journal 생략)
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
HERE = os.path.dirname(os.path.abspath(__file__))
RUN = ['/usr/bin/python3', os.path.join(FEML, 'scripts/splunk_run.py')]
SPL_A = os.path.join(HERE, 'spl', 'ml_raw.spl')
OUT = os.path.join(FEML, 'tmp/ml1_observe')
T0_FILE = os.path.join(FEML, 'tmp/ml1_install_20261125/T0.txt')
HOST = 'five-VMware-Virtual-Platform'
BUNDLE = '692cce69b07e33b6972e5907d8204d322d2d6216a38f018339a46b94f6727f95'
MODEL = 'db7c89100ff29bb2cee9545553ef0f9cfd531d7fdafc8b112f774c17ace7bc20'
VERSIONS = ('3.14.4', '1.9.1')
MIN_FREE_MB = 4000            # S1(11/25 B07 반영): [diskUsage] minFreeSpace = 4000
THRESHOLD = 38
LATE, AHEAD, MARGIN = 86400, 300, 120
RUN_GAP, STREAK, LAG_P95_MAX, RSS_MAX, HOURS = 300, 1800, 120, 400, 72
GAP = 11
SCORER_FAIL = ('integrity_fail', 'identity_fail', 'checkpoint_invalid', 'stuck', 'too_many_rows', 'write_error', 'error')
KST = timezone(timedelta(hours=9))
csv.field_size_limit(10 ** 7)


def kst(ts, fmt='%m-%d %H:%M:%S'):
    return datetime.fromtimestamp(ts, KST).strftime(fmt)


def sh(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    return p.returncode, p.stdout, p.stderr


def p95(values):
    if not values:
        return None
    v = sorted(values)
    return round(v[min(len(v) - 1, int(0.95 * (len(v) - 1) + 0.5))], 1)


def read_t0():
    line = open(T0_FILE, encoding='utf-8').read()
    m = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', line)
    return int(datetime.strptime(m.group(1), '%Y-%m-%d %H:%M:%S').replace(tzinfo=KST).timestamp())


def local_checks(t0, offline):
    L = {}
    if not offline:
        L['timer'] = '/'.join(sh(['systemctl', c, 'fiveeyes-ml.timer'])[1].strip() for c in ('is-enabled', 'is-active'))
        L['service'] = sh(['systemctl', 'is-failed', 'fiveeyes-ml.service'])[1].strip()
        since = kst(t0, '%Y-%m-%d %H:%M:%S')
        _, out, _ = sh(['journalctl', '-u', 'fiveeyes-ml.service', '--since', since, '--no-pager', '-o', 'short-unix'])
        st, last, mem = Counter(), None, []
        for line in out.splitlines():
            m = re.match(r'^(\d+(?:\.\d+)?) \S+ \S+: \w+ run \S+ status=(\S+)', line)
            if m:
                st[m.group(2)] += 1
                last = float(m.group(1))
            m = re.search(r'([\d.]+)([KMG]) memory peak', line)
            if m:
                mem.append(float(m.group(1)) * {'K': 1 / 1024, 'M': 1, 'G': 1024}[m.group(2)])
        _, err, _ = sh(['journalctl', '-u', 'fiveeyes-ml.service', '--since', since, '--no-pager', '-p', 'err', '-o', 'cat'])
        L.update(journal_runs=sum(st.values()), journal_status=dict(st), journal_last=last,
                 journal_err_lines=sum(1 for x in err.splitlines() if x.strip() and not x.startswith('-- ')),
                 journal_mem_peak_mb=round(max(mem), 1) if mem else None)
    rc, _, _ = sh(['sha256sum', '-c', '--quiet', 'MANIFEST.sha256'], cwd=BASE)
    L['opt_manifest_ok'] = rc == 0
    L['opt_bundle_ok'] = hashlib.sha256(open(os.path.join(BASE, 'MANIFEST.sha256'), 'rb').read()).hexdigest() == BUNDLE
    exp = json.load(open(os.path.join(BASE, 'expect.json'), encoding='utf-8'))
    L['opt_model_ok'] = exp['files']['model'] == MODEL
    s = os.statvfs('/')
    L['df_avail_mb'] = s.f_bavail * s.f_frsize // (1024 * 1024)
    L['to_index_stop_mb'] = L['df_avail_mb'] - MIN_FREE_MB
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


def in_planned(a, b, planned):
    return any(a < pe and b > ps for ps, pe in planned)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--planned', action='append', default=[], help='계획한 중단(kill·재부팅) KST 구간 YYYY-mm-ddTHH:MM/YYYY-mm-ddTHH:MM')
    ap.add_argument('--offline')
    ap.add_argument('--t0', type=int)
    ap.add_argument('--now', type=int)
    a = ap.parse_args()
    if socket.gethostname() != HOST and not a.offline:
        print('STOP: hostname'); return 2
    now = a.now or int(time.time())
    t0 = a.t0 or read_t0()
    end_ts = min(now, t0 + HOURS * 3600)
    planned = []
    for p in a.planned:
        s, e = (int(datetime.strptime(x, '%Y-%m-%dT%H:%M').replace(tzinfo=KST).timestamp()) for x in p.split('/'))
        planned.append((s, e))
    stamp = datetime.fromtimestamp(now, KST).strftime('%Y%m%d_%H%M%S')
    outdir = a.offline or OUT                    # 시험(--offline)은 요약·작업 폴더를 그 폴더 안에 둔다
    os.makedirs(outdir, mode=0o700, exist_ok=True)
    work = os.path.join(outdir, f'work_{stamp}_{os.getpid()}')
    os.makedirs(work, mode=0o700)
    S = {'stamp': stamp, 't0': t0, 'now': now, 'end_ts': end_ts, 'offline': bool(a.offline), 'planned': a.planned}
    try:
        return check(a, S, t0, now, end_ts, planned, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
        S['work_removed'] = not os.path.exists(work)
        for n in range(1, 100):                  # 같은 초에 다시 실행해도 앞 요약을 덮지 않는다
            path = os.path.join(outdir, f'daily_{stamp}' + (f'_{n}' if n > 1 else '') + '.json')
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
                break
            except FileExistsError:
                continue
        with os.fdopen(fd, 'w') as h:
            json.dump(S, h, ensure_ascii=False, indent=1)
        print(f'요약 저장: {path}(건수만), 작업 폴더 지움 {S["work_removed"]}')


def check(a, S, t0, now, end_ts, planned, work):
    print(f'== AI 채점기 관찰 일일 점검 {kst(now, "%Y-%m-%d %H:%M:%S")} KST | T0 {kst(t0, "%Y-%m-%d %H:%M:%S")} | 경과 '
          f'{(now - t0) / 3600:.1f}h / {HOURS}h' + (' | 오프라인 시험' if a.offline else ''), flush=True)
    L = local_checks(t0, a.offline)
    S['local'] = L
    if not a.offline:
        print(f'[로컬] 타이머 {L["timer"]}, 서비스 {L["service"]} | journal 실행 {L["journal_runs"]}회 {L["journal_status"]} '
              f'err 줄 {L["journal_err_lines"]} | 마지막 실행 {kst(L["journal_last"]) if L["journal_last"] else "없음"} '
              f'| cgroup 최대 {L["journal_mem_peak_mb"]}MB')
    print(f'[로컬] /opt MANIFEST {"OK" if L["opt_manifest_ok"] else "FAIL"}, 묶음 ID {"일치" if L["opt_bundle_ok"] else "다름"}, '
          f'expect 모델 sha {"일치" if L["opt_model_ok"] else "다름"}')
    print(f'[디스크] 여유 {L["df_avail_mb"]:,}MB, 색인 중단({MIN_FREE_MB:,}MB)까지 {L["to_index_stop_mb"]:,}MB')

    # ---- 검색 A: fiveeyes_ml
    if a.offline:
        ml_rows = list(csv.DictReader(open(os.path.join(a.offline, 'ml.csv'), newline='', encoding='utf-8')))
    else:
        if not splunk_whoami():
            print('STOP: 검색 계정'); return 2
        ml_rows = splunk_search('A_ml', SPL_A, t0 - LATE - 3600, now + 60, work)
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
    init = [r for r in runs if 'initialized' in (r.get('notes') or [])]
    cps = [r['cp_after'] for r in runs if r.get('cp_after') is not None and r['run_started'] <= end_ts]
    if not init or not cps:
        print(f'STOP: 실행 기록에서 시작 체크포인트를 못 찾음(runs {len(runs)}, initialized {len(init)})'); return 2
    cov_s = init[0]['cp_after']
    cov_e = min(max(cps) - MARGIN, end_ts)
    S['coverage'] = [cov_s, cov_e]

    # ---- 검색 B: fiveeyes_web(채점기와 같은 조건, 대조 구간의 색인 시각)
    if a.offline:
        web_rows = list(csv.DictReader(open(os.path.join(a.offline, 'web.csv'), newline='', encoding='utf-8')))
    else:
        spl_b = os.path.join(work, 'web.spl')
        with open(spl_b, 'w', encoding='utf-8') as h:
            h.write(f'search index=fiveeyes_web sourcetype=access_combined _index_earliest={cov_s} _index_latest={cov_e}\n'
                    '| eval cd=_cd, it=_indextime, epoch=_time\n| fields cd it epoch _raw\n')
        web_rows = splunk_search('B_web', spl_b, cov_s - LATE - 720, cov_e + AHEAD + 600, work)
        if web_rows is None:
            print('STOP: 검색 B'); return 2
    web = {}
    for r in web_rows:
        it = int(float(r['it']))
        if cov_s <= it < cov_e:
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
           os.path.join(BASE, 'venv/bin/python'), '-I', '-B', os.path.join(HERE, 'rescore.py'), '--base', BASE, '--in', inp, '--out', outp]
    rc, out, err = sh(cmd)
    if rc != 0:
        print(f'STOP: 다시 채점 rc={rc} {err.strip()[-200:]}'); return 2
    resc = {r['record_key']: r for r in csv.DictReader(open(outp, newline='', encoding='utf-8'))}

    # ---- 실행 기록(T0 ~ end_ts)
    rt = [r for r in runs if t0 <= r['run_started'] <= end_ts]
    st = Counter(r['status'] for r in rt)
    scorer_fail = sum(st[s] for s in SCORER_FAIL)
    fails = [r for r in rt if r['status'] not in ('ok', 'locked')]
    streaks, cur = [], []
    for r in rt:
        if r['status'] not in ('ok', 'locked'):
            cur.append(r)
            continue
        if cur and cur[-1]['run_started'] - cur[0]['run_started'] + 60 > STREAK:
            streaks.append((cur[0]['run_started'], cur[-1]['run_started'], len(cur)))
        cur = []
    if cur and cur[-1]['run_started'] - cur[0]['run_started'] + 60 > STREAK:
        streaks.append((cur[0]['run_started'], cur[-1]['run_started'], len(cur)))
    times = [t0] + [r['run_started'] for r in rt]
    last_seen = max([times[-1]] + ([int(S['local']['journal_last'])] if S['local'].get('journal_last') else []))
    gaps = [(x, y) for x, y in zip(times, times[1:]) if y - x > RUN_GAP]
    if end_ts - last_seen > RUN_GAP:
        gaps.append((last_seen, end_ts))
    gaps_unplanned = [g for g in gaps if not in_planned(g[0], g[1], planned)]
    rss = [r.get('peak_rss_mb') or 0 for r in rt]
    cg = [(r.get('cgroup_memory_peak') or 0) / 1048576 for r in rt]
    oom = max([r.get('oom_kill') or 0 for r in rt] or [0])
    sums = {k: sum(r.get(k) or 0 for r in rt) for k in ('fetched', 'recorded', 'already_recorded', 'excluded_dummy', 'parse_fail')}
    catchup = sum(1 for r in rt if len(r.get('windows') or []) >= 2)
    excl = {f'fiveeyes_web:{cd}' for r in runs for cd in (r.get('excluded_cds') or [])}

    # ---- 웹 기록
    rk = Counter(x['record_key'] for x in recs)
    dups = sum(c - 1 for c in rk.values() if c > 1)
    ml_in = {}
    for x in recs:
        if cov_s <= x['index_time'] < cov_e:
            ml_in[x['record_key']] = x
    dummy = {k for k, v in resc.items() if v['kind'] == 'dummy'}
    expected = set(web) - dummy
    missing = expected - set(ml_in)
    design = {k for k in missing if not (web[k]['it'] - LATE <= web[k]['epoch'] <= web[k]['it'] + AHEAD)}
    missing_real = missing - design
    extra = set(ml_in) - set(web)
    dummy_vs_runs = len(dummy ^ (excl & set(web)))
    hours = Counter()
    for k in missing_real:
        hours[(kst(web[k]['it'], '%m-%d %H시'), '누락')] += 1
    for k in extra:
        hours[(kst(ml_in[k]['index_time'], '%m-%d %H시'), '남음')] += 1
    match = total = 0
    for k in expected & set(ml_in):
        total += 1
        v, x = resc[k], ml_in[k]
        if v['kind'] == 'scored':
            match += (x.get('status') == 'scored' and x.get('risk') is not None and int(v['risk']) == int(x['risk']))
        else:
            match += (x.get('status') == 'parse_fail' and x.get('risk') is None)
    recs_e = [x for x in recs if x['index_time'] < end_ts]
    ge38 = sum(1 for x in recs_e if x.get('risk') is not None and x['risk'] >= THRESHOLD)
    evs = Counter(x.get('evidence_status') for x in recs_e)
    lags = [x['lag_s'] for x in recs_e if x.get('lag_s') is not None]
    sys.path.insert(0, BASE)
    from scorer import record as R
    leak = 0
    for x in recs_e:
        parts = (x.get('query') or '').split('&')
        for i, part in enumerate(parts):
            name, eq, val = part.partition('=')
            if eq and R.is_sensitive(name) and val != R.MASK:
                if x.get('query_truncated') and i == len(parts) - 1 and R.MASK.startswith(val):
                    continue
                leak += 1
                break
    models = {r.get('model_sha256') for r in rt if r.get('model_sha256')} | {x.get('model_sha256') for x in recs_e}
    codes = {r.get('code_sha256') for r in rt if r.get('code_sha256')} | {x.get('code_sha256') for x in recs_e}
    pys = {r.get('python') for r in rt if r.get('python')}
    skl = {r.get('sklearn') for r in rt if r.get('sklearn')}
    hash_ok = (models <= {MODEL} and codes <= {BUNDLE} and pys <= {VERSIONS[0]} and skl <= {VERSIONS[1]}
               and S['local']['opt_manifest_ok'] and S['local']['opt_bundle_ok'] and S['local']['opt_model_ok'])

    # ---- 출력
    jr = S['local'].get('journal_runs')
    print(f'[실행] T0 이후 {len(rt)}회' + (f'(journal {jr})' if jr is not None else '') +
          f' — ok {st["ok"]}, 채점기 원인 실패 {scorer_fail}, 외부 원인(splunk_error) {st["splunk_error"]}, locked {st["locked"]}'
          + (f' | 실패 상세 {dict((s, st[s]) for s in SCORER_FAIL if st[s])}' if scorer_fail else ''))
    for r in fails[:5]:
        print(f'   실패 {kst(r["run_started"])} {r["status"]} {str(r.get("error") or "")[:80]}')
    print(f'[실행] 공백(>5분) {len(gaps)}' + (f'(계획 제외 {len(gaps) - len(gaps_unplanned)})' if planned else '') +
          ''.join(f' | {kst(x)}~{kst(y)} {round((y - x) / 60)}분' for x, y in gaps[:5]) +
          f' | 30분 넘는 연속 실패 {len(streaks)} | 따라잡기(창 2개 이상) {catchup}회')
    print(f'[메모리] peak_rss 최대 {max(rss or [0]):.1f}MB(기준 {RSS_MAX}), cgroup 최대 {max(cg or [0]):.0f}MB, oom_kill {oom}')
    print(f'[해시] model {len(models)}종({"일치" if models <= {MODEL} else "다름"}), code {len(codes)}종'
          f'({"일치" if codes <= {BUNDLE} else "다름"}), python {sorted(pys)}, sklearn {sorted(skl)}')
    print(f'[건수] fetched {sums["fetched"]:,}, recorded {sums["recorded"]:,}, already {sums["already_recorded"]:,}, '
          f'제외(dummy) {sums["excluded_dummy"]:,}, parse_fail {sums["parse_fail"]:,} | Splunk 웹 기록 {len(recs_e):,}'
          + (f' | 읽지 못한 줄 {bad}' if bad else ''))
    print(f'[누락] 대조 구간(색인 시각) {kst(cov_s)} ~ {kst(cov_e)}: fiveeyes_web {len(web):,}(dummy {len(dummy)} 제외 '
          f'{len(expected):,}) / fiveeyes_ml {len(ml_in):,} → 누락 {len(missing_real)}, 남는 기록 {len(extra)}, 중복 {dups}'
          + (f', 설계상 범위 밖 {len(design)}' if design else '') + (f', dummy 판정 차이 {dummy_vs_runs}' if dummy_vs_runs else ''))
    for (h, kind), n in sorted(hours.items())[:12]:
        print(f'   {h} {kind} {n}')
    print(f'[점수] 다시 채점 대조 {match:,}/{total:,} 일치' + (f'({100 * match / total:.1f}%)' if total else '(대상 없음)'))
    print(f'[분포] 38점 이상 {ge38:,} / 전체 {len(recs_e):,} | 근거 상태 ' +
          ' '.join(f'{k} {evs.get(k, 0)}' for k in ('n/a', 'ok', 'none_shown', 'omitted', 'mismatch', 'error')))
    print(f'[지연] lag_s p95 {p95(lags)}초(기준 {LAG_P95_MAX}), 최대 {max(lags) if lags else None}초')
    print(f'[민감] 가림 안 된 민감 값이 든 기록 {leak}')

    crit = [('채점기 원인 실패 0', scorer_fail == 0),
            ('공백 0', not gaps_unplanned),
            ('누락·남는 기록 0', not missing_real and not extra),
            ('중복 0', dups == 0),
            ('점수 일치 100%', total == 0 or match == total),
            (f'지연 p95≤{LAG_P95_MAX}초', not lags or p95(lags) <= LAG_P95_MAX),
            (f'RSS≤{RSS_MAX}MB·oom 0', max(rss or [0]) <= RSS_MAX and oom == 0),
            ('해시 일치', hash_ok),
            ('민감 값 0', leak == 0)]
    bad_c = [n for n, ok in crit if not ok]
    notes = []
    if st['splunk_error']:
        notes.append(f'splunk_error {st["splunk_error"]}회(누락 0이면 허용)')
    if streaks:
        notes.append(f'30분 넘는 연속 실패 {len(streaks)}건 → 원인 기록')
    if total == 0:
        notes.append('점수 대조 대상 0')
    head = '72시간 판정' if now >= t0 + HOURS * 3600 else f'중간 판정(T0+{(now - t0) / 3600:.0f}h)'
    verdict = ('합격' if not bad_c else '불합격') if head.startswith('72') else ('기준 충족' if not bad_c else '미충족 있음')
    print(f'{head}: {verdict} — 기준 {len(crit)}개 중 {len(crit) - len(bad_c)}개 충족'
          + (f', 미충족: {", ".join(bad_c)}' if bad_c else '') + (f' | 참고: {"; ".join(notes)}' if notes else '')
          + ' | 작업 기록으로 확인할 시험: 서비스 kill 1회·재부팅 1회·ARTEX 1회')

    S.update(runs=len(rt), status=dict(st), scorer_fail=scorer_fail, gaps=[[x, y] for x, y in gaps],
             gaps_unplanned=len(gaps_unplanned), streaks=streaks, rss_max=max(rss or [0]), cgroup_max_mb=round(max(cg or [0])),
             oom=oom, sums=sums, catchup=catchup, web=len(web), dummy=len(dummy), expected=len(expected), ml_in=len(ml_in),
             missing=len(missing_real), missing_keys=sorted(missing_real)[:20], design_out=len(design), extra=len(extra),
             dup=dups, dummy_vs_runs=dummy_vs_runs, score_match=match, score_total=total, ge38=ge38, records=len(recs_e),
             evidence_status=dict(evs), lag_p95=p95(lags), lag_max=max(lags) if lags else None, sensitive_leak=leak,
             models=len(models), codes=len(codes), python=sorted(pys), sklearn=sorted(skl), hash_ok=hash_ok,
             criteria={n: ok for n, ok in crit}, verdict=f'{head}: {verdict}', unparsed=bad)
    return 0


if __name__ == '__main__':
    sys.exit(main())
