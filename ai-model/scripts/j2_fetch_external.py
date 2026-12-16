#!/usr/bin/env python3
"""J2-1b/c: pin commits and download only the needed public payload files.

Network: codeload.github.com (first few KB of the tar.gz, to read the commit id from the git-archive pax header)
         and raw.githubusercontent.com (files at that commit). Any other host, including a redirect to one, is refused.
No api.github.com, no clone, no whole archive.
Rule (J2 plan 4-2, approved): per type 1-3 files from the candidate list in priority order, plain one-per-line lists,
files over 1 MB rejected. SSRF and Log4j fall back to README code blocks (approved option (가)) when no list file exists.
Writes data/external/<repo>@<commit12>/<path>, data/external/SOURCES.md, data/external/MANIFEST.sha256,
data/external/fetch_log.json. Payload extraction from README is done by j2_build_data.py, which records file and line.
"""
import datetime as dt, hashlib, json, os, re, sys, urllib.error, urllib.parse, urllib.request, zlib

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
OUT = 'data/external'
ALLOWED = {'codeload.github.com', 'raw.githubusercontent.com'}
UA = 'fe-ml-fetch/1.0'
MAX_BYTES = 1024 * 1024
REPOS = {'PATT': ('swisskyrepo', 'PayloadsAllTheThings'), 'SecLists': ('danielmiessler', 'SecLists')}
CANDIDATES = {
    'SQLi': [('SecLists', 'Fuzzing/SQLi/Generic-SQLi.txt'), ('PATT', 'SQL Injection/Intruder/Generic_Fuzz.txt'), ('PATT', 'SQL Injection/Intruder/Auth_Bypass.txt')],
    'XSS': [('PATT', 'XSS Injection/Intruders/IntrudersXSS.txt'), ('SecLists', 'Fuzzing/XSS/XSS-Jhaddix.txt'), ('SecLists', 'Fuzzing/XSS/human-friendly/XSS-Jhaddix.txt')],
    'LFI·경로 조작': [('SecLists', 'Fuzzing/LFI/LFI-Jhaddix.txt'), ('PATT', 'Directory Traversal/Intruder/directory_traversal.txt')],
    '명령 주입': [('PATT', 'Command Injection/Intruder/command-execution-unix.txt'), ('SecLists', 'Fuzzing/command-injection-commix.txt')],
    'SSTI': [('PATT', 'Server Side Template Injection/Intruder/ssti.fuzz'), ('SecLists', 'Fuzzing/template-engines-expression.txt')],
    '민감 파일': [('SecLists', 'Discovery/Web-Content/quickhits.txt')],
}
README_TYPES = {'SSRF': ('PATT', 'Server Side Request Forgery/README.md'), 'Log4j': None}


class Guard(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = urllib.parse.urlsplit(newurl).hostname
        if host not in ALLOWED:
            raise RuntimeError(f'STOP: redirect to non-allowed host {host}')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


opener = urllib.request.build_opener(Guard)
log = []


def get(url, limit=MAX_BYTES):
    host = urllib.parse.urlsplit(url).hostname
    if host not in ALLOWED:
        sys.exit(f'STOP: non-allowed host {host}')
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    try:
        with opener.open(req, timeout=30) as r:
            body = r.read(limit + 1)
            log.append(dict(url=url, status=r.status, bytes=len(body)))
            return r.status, body
    except urllib.error.HTTPError as e:
        log.append(dict(url=url, status=e.code, bytes=0))
        return e.code, b''


def pin(owner, repo):
    for ref in ('refs/heads/master', 'refs/heads/main'):
        url = f'https://codeload.github.com/{owner}/{repo}/tar.gz/{ref}'
        req = urllib.request.Request(url, headers={'User-Agent': UA})
        try:
            with opener.open(req, timeout=30) as r:
                d, raw, got = zlib.decompressobj(16 + zlib.MAX_WBITS), b'', 0
                while len(raw) < 2048 and got < 256 * 1024:
                    chunk = r.read(4096)
                    if not chunk:
                        break
                    got += len(chunk)
                    raw += d.decompress(chunk)
                log.append(dict(url=url, status=r.status, bytes=got, note='header only, connection closed'))
        except urllib.error.HTTPError as e:
            log.append(dict(url=url, status=e.code, bytes=0))
            continue
        m = re.search(rb'comment=([0-9a-f]{40})', raw[:2048])
        if not m:
            sys.exit(f'STOP: no commit id in archive header for {owner}/{repo}')
        return m.group(1).decode(), ref
    sys.exit(f'STOP: no master/main branch for {owner}/{repo}')


def raw_url(owner, repo, sha, path):
    return f'https://raw.githubusercontent.com/{owner}/{repo}/{sha}/' + urllib.parse.quote(path)


def save(key, sha, path, body):
    dest = os.path.join(OUT, f'{REPOS[key][1]}@{sha[:12]}', path)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, 'wb') as handle:
        handle.write(body)
    return dest


def main():
    os.makedirs(OUT, exist_ok=True)
    pins, sources = {}, []
    for key, (owner, repo) in REPOS.items():
        sha, ref = pin(owner, repo)
        status, body = get(raw_url(owner, repo, sha, 'LICENSE'))
        text = body.decode('utf-8', 'replace')
        if status != 200 or 'MIT License' not in text:
            sys.exit(f'STOP: {repo} LICENSE is not MIT (HTTP {status})')
        dest = save(key, sha, 'LICENSE', body)
        pins[key] = dict(owner=owner, repo=repo, ref=ref, commit=sha, license='MIT (LICENSE 파일 확인)')
        sources.append(dict(type='(라이선스)', repo=f'{owner}/{repo}', commit=sha, path='LICENSE', url=raw_url(owner, repo, sha, 'LICENSE'), bytes=len(body), dest=dest, kind='LICENSE'))

    chosen = {}
    for kind, cands in CANDIDATES.items():
        chosen[kind] = []
        for key, path in cands:
            if len(chosen[kind]) >= 3:
                break
            p = pins[key]
            url = raw_url(p['owner'], p['repo'], p['commit'], path)
            status, body = get(url)
            if status != 200:
                continue
            if len(body) > MAX_BYTES:
                log[-1]['note'] = 'over 1 MB, rejected'
                continue
            dest = save(key, p['commit'], path, body)
            chosen[kind].append(path)
            sources.append(dict(type=kind, repo=f"{p['owner']}/{p['repo']}", commit=p['commit'], path=path, url=url, bytes=len(body), dest=dest, kind='목록'))
        if not chosen[kind]:
            sys.exit(f'STOP: no list file found for {kind} under the approved candidates')

    # SSRF: list files linked from the folder README, else the README itself (option 가)
    p = pins['PATT']
    readme_path = README_TYPES['SSRF'][1]
    status, body = get(raw_url(p['owner'], p['repo'], p['commit'], readme_path))
    if status != 200:
        sys.exit('STOP: SSRF README not found')
    text = body.decode('utf-8', 'replace')
    folder = readme_path.rsplit('/', 1)[0]
    linked = sorted({urllib.parse.unquote(m) for m in re.findall(r'\]\((?:\./)?((?:Intruders?|Files)/[^)\s]+\.txt)\)', text)})
    ssrf_lists = []
    for rel in linked[:3]:
        path = f'{folder}/{rel}'
        url = raw_url(p['owner'], p['repo'], p['commit'], path)
        st, b = get(url)
        if st == 200 and len(b) <= MAX_BYTES:
            dest = save('PATT', p['commit'], path, b)
            ssrf_lists.append(path)
            sources.append(dict(type='SSRF', repo=f"{p['owner']}/{p['repo']}", commit=p['commit'], path=path, url=url, bytes=len(b), dest=dest, kind='목록'))
    if not ssrf_lists:
        dest = save('PATT', p['commit'], readme_path, body)
        sources.append(dict(type='SSRF', repo=f"{p['owner']}/{p['repo']}", commit=p['commit'], path=readme_path, url=raw_url(p['owner'], p['repo'], p['commit'], readme_path), bytes=len(body), dest=dest, kind='README(가)'))
    chosen['SSRF'] = ssrf_lists or [readme_path]

    # Log4j: find the page through the repository's own README links (raw only), then its list files or code blocks
    log4j_pages = []
    for index in ('README.md', 'CVE Exploits/README.md'):
        st, b = get(raw_url(p['owner'], p['repo'], p['commit'], index))
        if st != 200:
            continue
        base = index.rsplit('/', 1)[0] + '/' if '/' in index else ''
        for target in re.findall(r'\]\(([^)\s]+)\)', b.decode('utf-8', 'replace')):
            t = urllib.parse.unquote(target).lstrip('./')
            if re.search(r'log4', t, re.I) and not t.startswith('http'):
                log4j_pages.append(base + t)
    direct = 'CVE Exploits/Log4Shell.md'
    for path in dict.fromkeys(log4j_pages + [direct]):
        path = path.rstrip('/')
        if not path.endswith('.md') and not path.endswith('.txt'):
            path += '/README.md'
        st, b = get(raw_url(p['owner'], p['repo'], p['commit'], path))
        if st == 200 and len(b) <= MAX_BYTES:
            dest = save('PATT', p['commit'], path, b)
            kind = '목록' if path.endswith('.txt') else 'README(가)'
            sources.append(dict(type='Log4j', repo=f"{p['owner']}/{p['repo']}", commit=p['commit'], path=path, url=raw_url(p['owner'], p['repo'], p['commit'], path), bytes=len(b), dest=dest, kind=kind))
            chosen['Log4j'] = [path]
            break
    if 'Log4j' not in chosen:
        sys.exit('STOP: no Log4j page found through raw README links')

    now = dt.datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')
    with open(os.path.join(OUT, 'fetch_log.json'), 'w') as handle:
        json.dump(dict(fetched=now, pins=pins, chosen=chosen, requests=log), handle, ensure_ascii=False, indent=1)
    lines = ['# 공개 페이로드 출처 (J2)', '', f'- 받은 시각: {now}', '- 방법: codeload.github.com(tar.gz 앞부분의 커밋 id만 읽음), raw.githubusercontent.com(커밋 고정 경로). api.github.com·clone·전체 아카이브 없음', '']
    for key, pin_ in pins.items():
        lines.append(f"- `{pin_['owner']}/{pin_['repo']}` {pin_['ref']} → 커밋 `{pin_['commit']}`, 라이선스 {pin_['license']}")
    lines += ['', '| 유형 | 저장소 | 경로 | 종류 | 크기(B) | SHA256 | URL |', '|---|---|---|---|---|---|---|']
    for s in sources:
        h = hashlib.sha256(open(s['dest'], 'rb').read()).hexdigest()
        s['sha256'] = h
        lines.append(f"| {s['type']} | {s['repo']} | `{s['path']}` | {s['kind']} | {s['bytes']} | `{h[:12]}…{h[-6:]}` | {s['url']} |")
    with open(os.path.join(OUT, 'SOURCES.md'), 'w') as handle:
        handle.write('\n'.join(lines) + '\n')
    with open(os.path.join(OUT, 'sources.json'), 'w') as handle:
        json.dump(sources, handle, ensure_ascii=False, indent=1)
    print(json.dumps(dict(pins={k: v['commit'] for k, v in pins.items()}, chosen=chosen, requests=len(log),
                          hosts=sorted({urllib.parse.urlsplit(x['url']).hostname for x in log}),
                          not_found=[x['url'].split('/', 6)[-1] for x in log if x['status'] == 404]), ensure_ascii=False, indent=1), file=sys.stderr)


main()
