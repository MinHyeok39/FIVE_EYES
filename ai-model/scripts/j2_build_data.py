#!/usr/bin/env python3
"""J2-2: build B_syn, A_pub and the T_* test sets (reduced setting, approved 2026-11-10). Local only.

Inputs : data/j1/* (labels, snapshot, routes, browser split, hardneg review), data/external/* (public payloads),
         ~/fe-work/victim-update/latest file list at d731531 (git ls-tree only, for concrete static file names)
Outputs: data/j2/dataset.csv          id,set,group,label,type,method,uri,j1_no
         data/j2/payloads.csv         type,payload,repo,path,line,canonicalized,artex_dup  (provenance of every A_pub payload)
         data/j2/benign_vocab.txt     the benign vocabulary and confusing values used in B_syn
         data/j2/build_report.json    counts
Seed 20261110. Attack strings come only from the approved public files; nothing is invented here.

Fixed rule (approved 2026-11-10, A안): a training line (B_syn, A_pub) whose request line equals any test-set request line
(every T_* set) is excluded from training. Comparison key = method + URI decoded at most twice, lowercased, digit runs -> 0.
The rows are dropped when written, after generation, so the random sequence and every other row stay the same.
Leak check at the end: training vs test overlap must be 0 under both keys (digits kept, digits replaced); otherwise the
script exits non-zero before dataset.csv is written.
"""
import collections, csv, gzip, html, json, os, random, re, subprocess, sys
sys.path.insert(0, os.path.expanduser('~/fe-ml/scripts'))
from urllib.parse import unquote, unquote_plus, parse_qsl
from j2_common import SEED, REX, ML_TYPES, build_uri, normalize, norm_value

os.chdir(os.path.expanduser('~/fe-ml'))
os.umask(0o077)
OUT = 'data/j2'
os.makedirs(OUT, exist_ok=True)
rng = random.Random(SEED)
C = collections.Counter
CAP_PER_TYPE = 1400          # reduced setting: A_pub <= 8 x 1,400 = 11,200
B_GET_PARAM = 180            # unique lines per GET template with parameters
B_STATIC = 35                # per static file template
EXT = 'data/external'
sources = json.load(open(f'{EXT}/sources.json'))
report = {}

# ---------------------------------------------------------------- 1. J1 inputs
labels = {int(r['no']): r for r in csv.DictReader(open('data/j1/labels.csv'))}
snap = []
with gzip.open('data/j1/web_access_20261011_20261110.jsonl.gz', 'rt') as handle:
    for no, line in enumerate(handle, 1):
        m = REX.search(json.loads(line)['_raw'])
        snap.append((no, m.group('c_method'), m.group('c_uri')) if m else (no, None, None))
routes = list(csv.DictReader(open('data/j1/routes_params.csv')))
split = {int(r['no']): r for r in csv.DictReader(open('data/j1/browser_split.csv'))}
hard_rows = list(csv.DictReader(open('data/j1/hardneg_review.csv', encoding='utf-8-sig')))
shapes = {r['shape_id']: r for r in csv.DictReader(open('data/j1/artex_shapes.csv'))}

# ---------------------------------------------------------------- 2. T sets
rows = []


def add(set_, group, label, type_, method, uri, j1_no=''):
    rows.append(dict(set=set_, group=group, label=label, type=type_, method=method, uri=uri, j1_no=j1_no))


for no, method, uri in snap:
    lab = labels[no]
    if lab['label'] == 'Artex 공격':
        add('T_artex' if lab['type'] in ML_TYPES else 'T_artex_ref', lab['shape_id'], 1, lab['type'], method, uri, no)
    elif lab['label'] == '브라우저 정상 후보':
        add('T_browser' if split[no]['use'].startswith('본') else 'T_browser_ref', split[no]['origin'], 0, '정상', method, uri, no)
    elif lab['label'] == '오탐 시험 후보':
        add('T_hardneg_cand', lab['sub'], 0, '정상(판정 전)', method, uri, no)
t_lines = {(r['method'], normalize(r['uri'])) for r in rows}


def line_key(method, uri, digits):
    return method.upper() + ' ' + normalize(uri, digits=digits)


T_KEYS = {d: {line_key(r['method'], r['uri'], d) for r in rows} for d in (False, True)}   # rows holds only T_* sets here
# T_hardneg strings are kept out of B_syn: the value of each single-parameter URI (16 of 17), and the whole query of the
# two-parameter URI (H03 page=1&sort=name), so that ordinary values such as "1" stay usable.
hard_values, hard_queries, old_rule_values = set(), set(), set()
for r in rows:
    if r['set'] == 'T_hardneg_cand':
        pairs = parse_qsl(r['uri'].partition('?')[2], keep_blank_values=True)
        if len(pairs) == 1:
            hard_values.add(norm_value(pairs[0][1]))
        hard_queries.add(normalize('?' + r['uri'].partition('?')[2]))
        old_rule_values |= {norm_value(v) for _, v in pairs}   # the first (too broad) rule: every value of the 17 URIs
hard_lines = {normalize(r['uri']) for r in rows if r['set'] == 'T_hardneg_cand'}
report['hardneg_block'] = dict(values=sorted(hard_values), queries=len(hard_queries))
report['t_sets'] = dict(C(r['set'] for r in rows))

# Artex payloads (values of A01-A09, paths of A10-A16), normalized
artex_values, artex_paths = set(), set()
for r in rows:
    if r['set'] == 'T_artex':
        if r['type'] == '민감 파일':
            artex_paths.add(norm_value(r['uri'].split('?', 1)[0]))
        else:
            artex_values |= {norm_value(v) for _, v in parse_qsl(r['uri'].partition('?')[2], keep_blank_values=True)}
report['artex_payloads'] = dict(values=sorted(artex_values), paths=sorted(artex_paths))

# ---------------------------------------------------------------- 3. public payloads
SENSITIVE_RX = re.compile(r'(^|/)\.[^/]|(\.(bak|old|orig|swp|save|backup|zip|tar|tgz|gz|rar|7z|sql|dump)|~)$|(^|/)(web\.config|wp-config\.php[^/]*|config(uration)?\.[a-z]+[^/]*|settings\.[a-z]+|database\.[a-z]+|\.env[^/]*)$|server-status|server-info|phpinfo|(^|/)info\.php$', re.I)
URL_RX = re.compile(r'''(?:https?|gopher|file|dict|ftp|ldap|sftp|tftp|netdoc|jar)://(?:\[[0-9a-z:.%]*\])?[^\s'"<>`\\)\]]*''', re.I)
PLAIN = re.compile(r'[A-Za-z0-9 ]*')   # baseline fuzz values such as "1": no attack content, not labeled as attacks


def code_blocks(text):
    inside = False
    for i, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith('```'):
            inside = not inside
            continue
        if inside:
            yield i, line


def balanced_jndi(line):
    out, i = [], 0
    while True:
        i = line.find('${', i)
        if i < 0:
            return out
        depth, j = 0, i
        while j < len(line):
            if line.startswith('${', j):
                depth += 1
                j += 2
                continue
            if line[j] == '}':
                depth -= 1
                if depth == 0:
                    break
            j += 1
        frag = line[i:j + 1]
        if depth == 0 and 'jndi' in frag.lower().replace('${lower:', '').replace('}', '') or re.search(r'j.{0,20}n.{0,20}d.{0,20}i', frag, re.I) and depth == 0:
            out.append(frag)
        i = j + 1


def canonical(p):
    tags = []
    if re.search(r'&(lt|gt|quot|amp|#\d+|#x[0-9a-f]+);', p, re.I):
        p = html.unescape(p)
        tags.append('html')
    # decode printable-ASCII escapes once; %00-%1F, %7F and non-ASCII bytes (%C0%AE …) stay encoded (J4 encoding tests)
    q = re.sub(r'%([2-7][0-9a-fA-F])', lambda m: chr(int(m.group(1), 16)) if m.group(1).lower() != '7f' else m.group(0), p)
    if q != p:
        p = q
        tags.append('url')
    return p, '+'.join(tags)


payloads = []          # dicts: type, payload, repo, path, line, canonicalized
stats = collections.defaultdict(C)
plain_examples = collections.defaultdict(list)
for s in sources:
    if s['kind'] == 'LICENSE':
        continue
    text = open(s['dest'], 'rb').read().decode('utf-8', 'replace')
    kind = s['type']
    if s['kind'] == '목록':
        for i, line in enumerate(text.splitlines(), 1):
            line = line.rstrip('\r')
            if not line.strip() or re.match(r'^#(\s|$)', line):
                stats[kind]['skipped_blank_or_comment'] += 1
                continue
            if len(line) > 500:
                stats[kind]['skipped_over_500'] += 1
                continue
            p, tag = canonical(line)
            if kind == '민감 파일':
                p = '/' + p.lstrip('/')
                if not SENSITIVE_RX.search(p.split('?', 1)[0]):
                    stats[kind]['filtered_out_not_sensitive'] += 1
                    continue
            elif PLAIN.fullmatch(p):
                stats[kind]['skipped_plain_alnum'] += 1
                plain_examples[kind].append(dict(repo=s['repo'], path=s['path'], line=i, text=line))
                continue
            payloads.append(dict(type=kind, payload=p, repo=s['repo'], path=s['path'], line=i, canonicalized=tag))
    else:  # README (option 가)
        for i, line in code_blocks(text):
            found = URL_RX.findall(line) if kind == 'SSRF' else balanced_jndi(line)
            for p in found:
                p = p.rstrip('.,;')
                if len(p) < 10:
                    stats[kind]['skipped_too_short'] += 1
                    continue
                payloads.append(dict(type=kind, payload=p, repo=s['repo'], path=s['path'], line=i, canonicalized='readme'))
        if kind == 'Log4j':  # Log4Shell.md may keep payloads outside fences too; take inline `${...jndi...}`
            for i, line in enumerate(text.splitlines(), 1):
                for p in balanced_jndi(line):
                    payloads.append(dict(type=kind, payload=p, repo=s['repo'], path=s['path'], line=i, canonicalized='readme-inline'))
report['raw_payload_lines'] = dict(C(p['type'] for p in payloads))
report['skip_stats'] = {k: dict(v) for k, v in stats.items()}
report['plain_alnum_excluded'] = {k: v for k, v in plain_examples.items()}
report['canonicalized'] = {k: dict(C(p['canonicalized'] for p in payloads if p['type'] == k and p['canonicalized'])) for k in ML_TYPES}

# dedupe by normalized payload, drop Artex duplicates
unique, artex_dup, seen = collections.defaultdict(list), C(), set()
for p in payloads:
    key = (p['type'], norm_value(p['payload']))
    if not key[1] or key in seen:
        p['dup'] = True
        continue
    seen.add(key)
    p['dup'] = False
    is_artex = (key[1] in artex_paths) if p['type'] == '민감 파일' else (key[1] in artex_values)
    p['artex_dup'] = is_artex
    if is_artex:
        artex_dup[p['type']] += 1
        continue
    unique[p['type']].append(p)
report['artex_removed'] = {k: artex_dup.get(k, 0) for k in ML_TYPES}
report['unique_payloads_after_artex_removal'] = {k: len(unique[k]) for k in ML_TYPES}
report['small_sample_types'] = [k for k in ML_TYPES if len(unique[k]) < 50]
with open(f'{OUT}/payloads.csv', 'w', newline='') as handle:
    w = csv.DictWriter(handle, fieldnames=['type', 'payload', 'repo', 'path', 'line', 'canonicalized', 'duplicate', 'artex_dup', 'used'])
    w.writeheader()
    for p in payloads:
        w.writerow(dict(type=p['type'], payload=p['payload'], repo=p['repo'], path=p['path'], line=p['line'], canonicalized=p['canonicalized'],
                        duplicate=int(p['dup']), artex_dup=int(p.get('artex_dup', False)), used=''))

# ---------------------------------------------------------------- 4. templates and benign values
def git(*args):
    return subprocess.run(['git', '--no-optional-locks', '-C', os.path.expanduser('~/fe-work/victim-update/latest'), *args],
                          check=True, capture_output=True, text=True).stdout


static_files = sorted('/' + f[len('public/'):] for f in git('ls-tree', '-r', '--name-only', 'd731531', '--', 'public').split() if not f.endswith('.php'))
get_templates, plain_get, post_templates = {}, [], []
for r in routes:
    if r['source'] not in ('둘 다', '코드만') or r['static'] == 'Y':
        continue
    path = r['path_template']
    if r['method'] == 'POST':
        post_templates.append(path)
        continue
    params = set(r['code_get_params'].split()) | (set(r['code_included_params'].split()) - {'csrf'})
    if r['source'] == '둘 다' and path != '/':
        params |= {seg.split(':')[0] for seg in r['value_types'].split('; ') if seg and not seg.endswith(':artex')}
    params.discard('')
    if params and path != '/':
        get_templates[path] = sorted(params)
    else:
        plain_get.append(path)
report['templates'] = dict(get_with_params=len(get_templates), get_plain=len(plain_get), post=len(post_templates), static_files=len(static_files))

VOCAB_KO = ['활주로 점검', '탑승교', '수하물 처리', '보안검색대', '주차장 안내', '셔틀버스 시간표', '라운지 예약', '승강기 고장', '에스컬레이터 점검', '냉난방 설비',
            '조명 교체', '배수 펌프', '소방 설비 점검', '출입국 심사', '면세점 위치', '환승 안내', '탑승구 변경', '화물터미널', '관제탑 견학', '기상 관측',
            '제빙 작업', '견인차 배치', '유실물 센터', '의무실 위치', '수유실', '렌터카', '장기 주차', '단기 주차', '전기차 충전', '버스 정류장',
            '공항 철도', '체크인 카운터', '자동 출입국', '시설 보수 요청', '청소 일정', '공사 안내', '정비 보고서', '안전 교육', '협력사 공지', '입찰 공고']
VOCAB_EN = ['runway inspection', 'jet bridge', 'baggage claim', 'security checkpoint', 'parking lot', 'shuttle bus', 'lounge booking', 'elevator repair',
            'escalator check', 'HVAC maintenance', 'lighting replacement', 'drainage pump', 'fire alarm test', 'customs', 'duty free', 'transfer desk',
            'gate change', 'cargo terminal', 'control tower tour', 'weather report', 'de-icing', 'tug assignment', 'lost and found', 'first aid room',
            'car rental', 'long term parking', 'EV charging', 'airport railroad', 'check-in counter', 'facility request', 'cleaning schedule', 'work notice']
CONFUSING = ["D'Souza", "O'Neil", "Dell'Orto 라운지", "L'Aeroporto 카페", 'union station shuttle', 'select seat', 'order history', 'drop-off zone B',
             'update notice', 'insert card here', 'delete my booking', 'from ICN to GMP', 'where is gate 12', 'sleep pod', 'table service',
             '5*3', '3*4=12', '2+2', '10/2', 'temp>30', 'weight<20kg', '50% 할인', '100% refund', 'R&D 센터', 'Q&A', 'C# 교육', '#공항맛집',
             '[안내] 점검', '(주)한울공항', '"VIP" 라운지', '<긴급> 공지', 'admin office hours', 'script writer', 'select committee meeting', 'or gate 3']
ENUMS = {
    'category': ['notice', 'news', 'press', 'faq', 'event', '공지', '보도자료', 'facility', 'parking', 'service'],
    'kind': ['notice', 'news', 'video', 'post', 'guide', 'faq'], 'topic': ['parking', 'shuttle', 'lounge', 'baggage', 'transfer', '주차', '셔틀'],
    'group': ['public', 'staff', 'partner', 'guide', 'about'], 'status': ['open', 'closed', 'pending', 'in_progress', 'done', 'review'],
    'format': ['csv', 'json', 'xlsx', 'pdf'], 'dataset': ['passenger', 'cargo', 'flight', 'parking', 'noise', 'facility'],
    'direction': ['departure', 'arrival', 'outbound', 'inbound'], 'airport': ['GMP', 'ICN', 'CJU', 'PUS', 'CJJ', 'TAE', 'KWJ'],
    'facility': ['lounge', 'parking', 'pharmacy', 'bank', 'nursery', 'prayer-room', 'shower'], 'zone': ['A', 'B', 'C', 'P1', 'P2', 'P3', 'east', 'west'],
    'vehicle': ['car', 'bus', 'taxi', 'ev', 'van'], 'vehicle_type': ['compact', 'sedan', 'suv', 'ev', 'van'],
    'action': ['view', 'list', 'save', 'submit', 'cancel', 'approve', 'reply'], 'download': ['1', '0', 'csv'], 'acknowledge': ['1', 'yes'],
    'is_published': ['0', '1'], 'new': ['1'], 'quote': ['1', '2', 'standard', 'premium'], 'key': ['faq-parking', 'guide-01', 'notice-2026', 'shuttle-a'],
    'question_key': ['pet', 'school', 'city'], 'request_key': ['req-1001', 'req-2047', 'r20261105'],
}
INTS = {'id': (1, 5000), 'job_id': (1, 900), 'offer_id': (1, 300), 'company_id': (1, 120), 'facility_id': (1, 400), 'quantity': (1, 10),
        'minutes': (5, 240), 'page': (1, 40), 'year': (2016, 2026)}
DATES = {'date', 'visit_date', 'published_on', 'entry_at', 'exit_at'}
TEXTS = {'q', 'title', 'description', 'body', 'reply', 'report_text', 'review_note', 'display_name'}
USERS = ['kim.minsu', 'lee.jiwon', 'park_ops', 'facility01', 'ops.kim@haneul-airport.example', 'guest2026', 'choi.h']
NEXTS = ['/portal/', '/account/', '/account/reservations.php', '/customer/board.php?id=3', '/content.php?kind=notice', '/reservations/']


def value(name):
    if name in INTS:
        lo, hi = INTS[name]
        return str(rng.randint(lo, hi))
    if name in DATES:
        d = f'2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}'
        return d if rng.random() < 0.6 or name in ('date', 'published_on') else f'{d}T{rng.randint(5, 23):02d}:{rng.choice(["00", "15", "30", "45"])}'
    if name in TEXTS:
        r = rng.random()
        if r < 0.15:
            return rng.choice(CONFUSING)
        if r < 0.25:
            return rng.choice(USERS[4:5] + ['facility@haneul-airport.example', 'help.desk@example.com'])
        words = rng.sample(VOCAB_KO if rng.random() < 0.5 else VOCAB_EN, rng.randint(1, 2))
        return ' '.join(words)
    if name == 'username':
        return rng.choice(USERS)
    if name == 'next':
        return rng.choice(NEXTS)
    if name in ENUMS:
        return rng.choice(ENUMS[name])
    return rng.choice(VOCAB_EN).split()[0]


def style():
    return 'plus' if rng.random() < 0.5 else 'pct'


bsyn, rejected = {}, C()


def offer(method, path, pairs, group):
    if any(norm_value(v) in hard_values for _, v in pairs):
        rejected['hardneg_value'] += 1
        return False
    uri = build_uri(path, pairs, style())
    if normalize(uri) in hard_lines or ('?' in uri and normalize('?' + uri.partition('?')[2]) in hard_queries):
        rejected['hardneg_line_or_query'] += 1
        return False
    key = (method, uri)
    if key in bsyn:
        rejected['duplicate'] += 1
        return False
    bsyn[key] = group
    return True


for path, params in sorted(get_templates.items()):
    tries = 0
    target = B_GET_PARAM
    made = 0
    while made < target and tries < target * 6:
        tries += 1
        chosen = [p for p in params if rng.random() < 0.7] or [rng.choice(params)]
        made += offer('GET', path, [(p, value(p)) for p in chosen], f'GET {path}')
for path in plain_get:
    offer('GET', path, [], f'GET {path}')
for path in post_templates:
    offer('POST', path, [], f'POST {path}')
static_groups = collections.defaultdict(list)
for f in static_files:
    static_groups[re.sub(r'\d{4,}', '{n}', f)].append(f)
for tpl, files in sorted(static_groups.items()):
    made, tries = 0, 0
    while made < B_STATIC and tries < B_STATIC * 6:
        tries += 1
        f = rng.choice(files)
        r = rng.random()
        pairs = [] if r < 0.3 else [('v', str(rng.randint(1, 30)))] if r < 0.7 else [('v', '%08x' % rng.getrandbits(32))]
        made += offer('GET', f, pairs, f'GET {tpl}')
test_line_removed = collections.defaultdict(list)   # fixed rule: training lines equal to a test line are not written
kept_bsyn = {}
for (method, uri), group in bsyn.items():
    if line_key(method, uri, True) in T_KEYS[True]:
        test_line_removed['B_syn'].append(dict(group=group, method=method, uri=uri, key=line_key(method, uri, True)))
        continue
    kept_bsyn[(method, uri)] = group
    add('B_syn', group, 0, '정상', method, uri)
old_rule_hits = [u for (m, u) in kept_bsyn if any(norm_value(v) in old_rule_values for _, v in parse_qsl(u.partition('?')[2], keep_blank_values=True))]
report['b_syn'] = dict(rows_generated=len(bsyn), rows=len(kept_bsyn), groups_generated=len(set(bsyn.values())), groups=len(set(kept_bsyn.values())),
                       rejected=dict(rejected), removed_same_as_test_line=len(test_line_removed['B_syn']),
                       removed_unique_keys=len({x['key'] for x in test_line_removed['B_syn']}),
                       groups_emptied=sorted(set(bsyn.values()) - set(kept_bsyn.values())))
report['hardneg_block_rule'] = dict(
    before='오탐 후보 17개 URI에 나오는 모든 파라미터 값과 정규화 후 같은 값은 B_syn 생성에서 거부한다',
    after='파라미터가 하나인 오탐 후보 URI 16개의 값과 정규화 후 같은 값은 거부한다. 파라미터가 둘인 H03(page=1&sort=name)은 쿼리 전체가 같을 때만 '
          '거부한다. 17개 URI와 경로?쿼리 전체가 같은 줄도 거부한다',
    before_values=sorted(old_rule_values), after_values=sorted(hard_values),
    after_rejected_candidates=dict(hardneg_value=rejected.get('hardneg_value', 0), hardneg_line_or_query=rejected.get('hardneg_line_or_query', 0)),
    after_rows_with_blocked_value=sum(any(norm_value(v) in hard_values for _, v in parse_qsl(u.partition('?')[2], keep_blank_values=True)) for (m, u) in kept_bsyn),
    before_rule_would_drop_from_current_b_syn=len(old_rule_hits),
    before_rule_would_drop_by_value=dict(C(norm_value(v) for u in old_rule_hits for _, v in parse_qsl(u.partition('?')[2], keep_blank_values=True)
                                           if norm_value(v) in old_rule_values)))
with open(f'{OUT}/benign_vocab.txt', 'w') as handle:
    handle.write('# B_syn benign vocabulary (J2, seed 20261110)\n## ko\n' + '\n'.join(VOCAB_KO) + '\n## en\n' + '\n'.join(VOCAB_EN)
                 + '\n## confusing\n' + '\n'.join(CONFUSING) + '\n## users\n' + '\n'.join(USERS) + '\n## next\n' + '\n'.join(NEXTS)
                 + '\n## enums\n' + '\n'.join(f'{k}: {" | ".join(v)}' for k, v in ENUMS.items()) + '\n')

# ---------------------------------------------------------------- 5. A_pub
templates = sorted(get_templates.items())
DIRS = ['/portal', '/account', '/customer', '/assets', '/content-admin', '/legacy', '/files', '/reservations']
apub, used = {}, set()
for kind in ML_TYPES:
    pool = unique[kind]
    if not pool:
        continue
    if len(pool) > CAP_PER_TYPE:
        pool = rng.sample(pool, CAP_PER_TYPE)
        k = 1
    else:
        k = max(1, min(3, CAP_PER_TYPE // len(pool)))
    for p in pool:
        group = f'{kind}|{norm_value(p["payload"])}'
        placed = 0
        for _ in range(k * 4):
            if placed >= k:
                break
            if kind == '민감 파일':
                path = p['payload'].split('?', 1)[0]
                if rng.random() < 0.3:
                    path = rng.choice(DIRS) + path
                uri = build_uri(path, [], style())
            else:
                tpath, params = rng.choice(templates)
                slot = rng.choice(params)
                pairs = [(q, p['payload'] if q == slot else value(q)) for q in params if q == slot or rng.random() < 0.5]
                uri = build_uri(tpath, pairs, style())
            if ('GET', uri) in apub or ('GET', uri) in bsyn:
                continue
            apub[('GET', uri)] = (group, kind, p['payload'])
            placed += 1
kept_apub = 0
for (method, uri), (group, kind, payload) in apub.items():
    if line_key(method, uri, True) in T_KEYS[True]:
        test_line_removed['A_pub'].append(dict(group=group, method=method, uri=uri, key=line_key(method, uri, True)))
        continue
    used.add((kind, payload))
    kept_apub += 1
    add('A_pub', group, 1, kind, method, uri)
report['a_pub'] = dict(rows=kept_apub, by_type=dict(C(r['type'] for r in rows if r['set'] == 'A_pub')),
                       groups=len({r['group'] for r in rows if r['set'] == 'A_pub'}),
                       unique_payload_strings_used=len(used), removed_same_as_test_line=len(test_line_removed['A_pub']))
report['test_line_rule'] = dict(rule='시험 세트 요청줄과 같은 줄은 학습에서 제외. 비교 기준은 2회 디코딩, 소문자, 숫자 치환',
                                removed={k: len(v) for k, v in test_line_removed.items()},
                                removed_lines=sorted({x['key'] for v in test_line_removed.values() for x in v}))

# ---------------------------------------------------------------- 5b. leak check (must be 0 under both keys)
train_rows = [r for r in rows if r['set'] in ('B_syn', 'A_pub')]
test_sets = sorted({r['set'] for r in rows if r['set'].startswith('T_')})
leak = {}
for digits in (False, True):
    tk = {line_key(r['method'], r['uri'], digits) for r in train_rows}
    leak['digits_replace' if digits else 'digits_keep'] = {
        s: sum(line_key(r['method'], r['uri'], digits) in tk for r in rows if r['set'] == s) for s in test_sets}
report['leak_check'] = leak
print('leak check (test rows whose request line is also in training):', json.dumps(leak, ensure_ascii=False), file=sys.stderr)
if any(n for per_key in leak.values() for n in per_key.values()):
    json.dump(report, open(f'{OUT}/build_report.failed.json', 'w'), ensure_ascii=False, indent=1)
    sys.exit('STOP: training/test overlap is not 0; dataset.csv not written')

# ---------------------------------------------------------------- 6. write
for i, r in enumerate(rows, 1):
    r['id'] = i
with open(f'{OUT}/dataset.csv', 'w', newline='') as handle:
    w = csv.DictWriter(handle, fieldnames=['id', 'set', 'group', 'label', 'type', 'method', 'uri', 'j1_no'])
    w.writeheader()
    w.writerows(rows)
# mark used payloads
prov = list(csv.DictReader(open(f'{OUT}/payloads.csv')))
for r in prov:
    r['used'] = int((r['type'], r['payload']) in used)
with open(f'{OUT}/payloads.csv', 'w', newline='') as handle:
    w = csv.DictWriter(handle, fieldnames=list(prov[0]))
    w.writeheader()
    w.writerows(prov)
report['sets'] = dict(C(r['set'] for r in rows))
report['train_rows'] = report['sets'].get('B_syn', 0) + report['sets'].get('A_pub', 0)
json.dump(report, open(f'{OUT}/build_report.json', 'w'), ensure_ascii=False, indent=1)
print(json.dumps({k: report[k] for k in ('sets', 'train_rows', 'templates', 'b_syn', 'a_pub', 'test_line_rule', 'leak_check', 'artex_removed',
                                         'unique_payloads_after_artex_removal', 'small_sample_types', 'skip_stats', 'plain_alnum_excluded',
                                         'hardneg_block_rule')},
                 ensure_ascii=False, indent=1), file=sys.stderr)
