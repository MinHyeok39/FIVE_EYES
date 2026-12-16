#!/usr/bin/env python3
"""Artex 3차 웹 접속 로그 추출. 팀장이 SIEM 셸에서 실행한다(이 세션은 실행하지 않음).

- 검색 1(내려받기, 1회): index=fiveeyes_web sourcetype=access_combined, 이벤트 시각 [START, END](END 초 포함).
  열은 운영 채점기 SPL과 같은 epoch, it, cd, host, _raw. score3.py --web 입력 형식(CSV)으로 쓴다.
- 검색 2(건수 확인, 1회): | tstats count where index=fiveeyes_web sourcetype=access_combined, 같은 구간.
- 내보낸 행 수와 tstats 건수가 같으면 성공이다. 어느 쪽이든 파일은 0400으로 잠그고 sha256을 <out>.sha256에 쓴다.
  건수가 다르면 종료 코드 4이고, 이 파일은 채점에 쓰지 않는다.
- 자격 증명은 five-eyes/backend/.env에서 읽고 화면·파일에 쓰지 않는다(splunk_run.py와 같은 방식, 같은 잠금 파일).
- 화면에는 행 수, 건수, sha256, 경로만 낸다. 요청줄은 찍지 않는다.

  /usr/bin/python3 -I extract3_web.py --start '2026-12-01 HH:MM:SS' --end '2026-12-01 HH:MM:SS' --out PATH.csv
  START = 정상 트래픽 시작 시각, END = Artex 끝 시각 + 5분 이상(score3.py의 Artex 구간 끝 +300초까지 들어가야 함). 시각은 KST.
실행 파이썬: 시스템 /usr/bin/python3(requests 있음, .venv-ml에는 없음).
종료 코드: 2 인자, 3 Splunk 오류·경고, 4 건수 다름, 5 출력 이미 있음.
"""
import argparse, csv, fcntl, hashlib, json, os, sys, time
from datetime import datetime, timedelta, timezone

import requests

ENV = '/home/five/five-eyes/backend/.env'
LOCK = os.path.expanduser('~/fe-ml/.splunk.lock')
TIMEOUT = 115                         # 역할 한도 120초보다 짧게
MAX_WINDOW = 6 * 3600
KST = timezone(timedelta(hours=9))
SPL_DATA = ('search index=fiveeyes_web sourcetype=access_combined'
            ' | eval epoch=_time, it=_indextime, cd=_cd | fields epoch it cd host _raw | sort 0 epoch cd')
SPL_COUNT = '| tstats count where index=fiveeyes_web sourcetype=access_combined'
COLS = ['epoch', 'it', 'cd', 'host', '_raw']


def stop(code, msg):
    print('멈춤:', msg, file=sys.stderr)
    sys.exit(code)


def env():
    values = {}
    with open(ENV) as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, value = line.split('=', 1)
                values[key] = value.strip().strip('"\'')
    return values


def session():
    v = env()
    s = requests.Session()
    s.trust_env = False
    s.verify = v.get('SPLUNK_CA_BUNDLE') or True
    s.headers['Authorization'] = 'Bearer ' + v['SPLUNK_TOKEN']
    return s, v['SPLUNK_URL'].rstrip('/')


def export(s, url, spl, earliest, latest):
    started = time.time()
    rows, bad = [], []
    with s.post(url + '/services/search/jobs/export', data={'search': spl, 'earliest_time': str(earliest), 'latest_time': str(latest),
                                                              'output_mode': 'json'}, stream=True, timeout=(5, TIMEOUT)) as r:
        if r.status_code != 200:
            stop(3, f'Splunk HTTP {r.status_code}')
        for line in r.iter_lines(decode_unicode=True):
            if time.time() - started > TIMEOUT:
                stop(3, f'{TIMEOUT}초 넘음, 연결 닫음')
            if not line or not line.strip():
                continue
            item = json.loads(line)
            bad += [m for m in (item.get('messages') or []) if m.get('type') in ('ERROR', 'FATAL', 'WARN')]
            if item.get('result') is not None and not item.get('preview'):
                rows.append(item['result'])
    if bad:
        for m in bad:
            print('SPLUNK', m.get('type'), str(m.get('text'))[:200], file=sys.stderr)
        stop(3, 'Splunk 경고·오류 메시지 있음')
    return rows, round(time.time() - started, 1)


def ptime(s):
    return int(datetime.strptime(s.strip(), '%Y-%m-%d %H:%M:%S').replace(tzinfo=KST).timestamp())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--start', required=True)
    ap.add_argument('--end', required=True)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    start, end = ptime(a.start), ptime(a.end)
    earliest, latest = start, end + 1                     # Splunk latest는 그 초를 넣지 않으므로 +1
    if not (0 < end - start <= MAX_WINDOW):
        stop(2, '구간 이상(끝이 시작보다 늦고 6시간 이하)')
    if end > time.time() + 60:
        stop(2, '끝 시각이 미래')
    out = os.path.abspath(os.path.expanduser(a.out))
    if os.path.exists(out) or os.path.exists(out + '.sha256'):
        stop(5, '출력 파일 이미 있음')
    os.makedirs(os.path.dirname(out), mode=0o700, exist_ok=True)
    with open(LOCK, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        s, url = session()
        rows, sec1 = export(s, url, SPL_DATA, earliest, latest)
        cnt, sec2 = export(s, url, SPL_COUNT, earliest, latest)
    count = int(cnt[0]['count']) if cnt else 0
    old = os.umask(0o077)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='') as h:
        w = csv.DictWriter(h, fieldnames=COLS, extrasaction='ignore')
        w.writeheader()
        for r in rows:
            w.writerow({k: ('|'.join(v) if isinstance(v, list) else v) for k, v in r.items() if k in COLS})
    digest = hashlib.sha256(open(out, 'rb').read()).hexdigest()
    fd = os.open(out + '.sha256', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    os.write(fd, f'{digest}  {out}\n'.encode())
    os.close(fd)
    os.umask(old)
    same = len(rows) == count
    print(json.dumps({'구간 KST': [a.start, a.end], '내보낸 행': len(rows), 'tstats 건수': count, '같음': same,
                      '초': [sec1, sec2], 'sha256': digest, '파일': out, '권한': oct(os.stat(out).st_mode & 0o777)}, ensure_ascii=False))
    sys.exit(0 if same else 4)


if __name__ == '__main__':
    main()
