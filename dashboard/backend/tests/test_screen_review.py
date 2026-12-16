"""화면 점검 지적 반영(12/3), 항목별 시험. 실습망 주소는 설정과 기존 시험 도우미에서 읽어 쓴다."""
import dataclasses

import pytest
import yaml

from app import analytics, queries, settings_rules
from app.queries import CUBES, NORMALIZE, Filters, cube_query, event_query, group_rows
from app.settings_rules import RULES, ConfigError, load_rules, normalize, system_rule_of, web_system_rule_of
from test_daily_report import ARTEX, KALI, START, VICTIM, WAN, WINDOWS, build, by_id, cells, fw, ids, web
from test_reply_blocks import ESTIMATES, OUTSIDE, day_events

NAT = RULES.nat_unknown_ips[0]


# ── 2. 메인 KPI ─────────────────────────────────────────────────────────────────────────────────────────────────────
def alerts():
    """공격자 7건(Artex 5, Kali 2), 등록되지 않은 외부 1건, 출발지 불명(NAT) 3건, Victim 응답 4건, 그 밖의 내부 출발지 2건."""
    events = [ids(START + i, '1000101', 'CUSTOM WEB SQLi', ARTEX, VICTIM) for i in range(5)]
    events += [ids(START + 10 + i, '1000101', 'CUSTOM WEB SQLi', KALI, VICTIM) for i in range(2)]
    events += [ids(START + 20, '1000101', 'CUSTOM WEB SQLi', OUTSIDE, VICTIM)]
    events += [ids(START + 30 + i, '1000101', 'CUSTOM WEB SQLi', NAT, VICTIM) for i in range(3)]
    events += [ids(START + 40 + i, '2101201', 'GPL WEB_SERVER 403 Forbidden', VICTIM, ARTEX, sport='80', dport='40000') for i in range(4)]
    events += [ids(START + 50 + i, '1000101', 'CUSTOM WEB SQLi', WINDOWS, VICTIM) for i in range(2)]
    return events


def test_the_attack_card_names_the_gap_between_its_ips_part_and_the_ips_card():
    cards = analytics.kpi(group_rows('cube', alerts()), None, Filters(), ESTIMATES)['cards']
    sources = cards['attack_attempts']['ids_sources']
    assert sources == dict(total=17, attacker=8, nat_unknown=3, victim=4, other=2)
    assert sources['total'] == cards['ids_detections']['value'] and sources['attacker'] == cards['attack_attempts']['by_layer']['ids']
    assert sources['nat_unknown'] + sources['victim'] + sources['other'] == sources['total'] - sources['attacker']
    # 공격자 필터를 걸면 그 공격자의 경보만 남으므로 차이가 없다.
    only = analytics.kpi(group_rows('cube', alerts()), None, Filters(attacker='artex'), ESTIMATES)['cards']['attack_attempts']['ids_sources']
    assert only == dict(total=5, attacker=5, nat_unknown=0, victim=0, other=0)
    assert analytics.ids_sources([]) == dict(total=0, attacker=0, nat_unknown=0, victim=0, other=0)


@pytest.mark.parametrize('filters,blocks,reply', [(Filters(exclude_system=True), 15, 6), (Filters(), 15, 6), (Filters(attacker='artex'), 4, 0)])
def test_the_fw_block_card_counts_blocked_replies_the_way_the_firewall_screen_does(filters, blocks, reply):
    events = day_events()
    card = analytics.kpi(group_rows('cube', events), None, filters, ESTIMATES)['cards']['fw_block']
    screen = analytics.firewall(group_rows('fw_cube', events), filters)['reply_blocks']
    assert (card['value'], card['reply_blocks']) == (blocks, reply) == (screen['blocks'], screen['reply'])


def test_the_attackers_screen_says_web_requests():
    for f in (Filters(), Filters(exclude_snort=True), Filters(attacker='artex', exclude_snort=True)):
        labels = [s['label'] for s in analytics.funnel([], f)['steps']]
        assert labels[-1] == '웹 요청' and '웹 응답' not in labels


# ── 3. 방화벽 화면 ──────────────────────────────────────────────────────────────────────────────────────────────────
def test_blocked_replies_stay_out_of_the_port_ranking_and_in_every_other_count():
    events = day_events()
    f = Filters(exclude_system=True)
    view = analytics.firewall(group_rows('fw_cube', events), f)
    plain = analytics.firewall(group_rows('fw_cube', [dict(e, fw_scope=None, fw_peer=None, fw_peer_id=None) for e in events]), f)
    assert [(p['port'], p['service'], p['count']) for p in view['top_ports']] == [('80', 'http', 4), ('22', 'ssh', 3), ('47900', None, 2)]
    assert sum(p['count'] for p in plain['top_ports']) - sum(p['count'] for p in view['top_ports']) == view['reply_blocks']['reply'] == 6
    for key in ('interfaces', 'action_ratio', 'top_rules'):
        assert view[key] == plain[key], key
    assert view['reply_blocks']['blocks'] == plain['reply_blocks']['blocks'] == 15


def with_rules(tmp_path, change):
    data = yaml.safe_load((settings_rules.CONFIG_DIR / 'rules.yaml').read_text(encoding='utf-8'))
    change(data)
    (tmp_path / 'attackers.yaml').write_text((settings_rules.CONFIG_DIR / 'attackers.yaml').read_text(encoding='utf-8'), encoding='utf-8')
    (tmp_path / 'rules.yaml').write_text(yaml.safe_dump(data, allow_unicode=True), encoding='utf-8')
    return tmp_path


def test_rule_names_come_from_the_config(monkeypatch):
    # 12/3 17:10 팀장이 FW1 pfctl 출력에서 읽은 이름 5개. 원래 설명은 다섯 규칙 모두 있다(실습용 세 규칙은 17:2x FW1 규칙 화면에서 읽은 값).
    assert RULES.fw_rule_names == {
        '1793768613': '허용 · 공격자 → Victim HTTP(포트포워딩)', '1794969397': '허용 · 정상 트래픽 → Victim HTTP(포트포워딩)',
        '1000000103': '차단 · 기본 차단(들어오는 방향)', '1000000104': '차단 · 기본 차단(나가는 방향)', '1793670397': '허용 · 공격자 → FW1 WAN ICMP'}
    assert RULES.fw_rule_descriptions == {
        '1793768613': 'NAT FEV_WAN_TO_VICTIM_HTTP', '1794969397': 'NAT FEV_WAN_TO_VICTIM_HTTP_NORMAL', '1793670397': 'FEV_ATTACKERS_ICMP_TO_WAN',
        '1000000103': 'Default deny rule IPv4', '1000000104': 'Default deny rule IPv4'}
    assert set(RULES.fw_rule_descriptions) == set(RULES.fw_rule_names)
    rows = group_rows('fw_cube', day_events())
    assert [(r['tracker'], r['name'], r['description'], r['count']) for r in analytics.firewall(rows, Filters())['top_rules']] == [
        ('1000000103', '차단 · 기본 차단(들어오는 방향)', 'Default deny rule IPv4', 9), ('1000000104', '차단 · 기본 차단(나가는 방향)', 'Default deny rule IPv4', 6)]
    monkeypatch.setattr(analytics, 'RULES', dataclasses.replace(RULES, fw_rule_names={'1000000104': '시험 규칙'}, fw_rule_descriptions={'1000000103': '시험 설명'}))
    assert [(r['tracker'], r['name'], r['description']) for r in analytics.firewall(rows, Filters())['top_rules']] == [
        ('1000000103', None, '시험 설명'), ('1000000104', '시험 규칙', None)]


def test_rule_names_are_read_and_checked(tmp_path):
    names = {'1000000104': ' 시험 규칙 ', 77: '숫자 키', '1000000103': '', '1000000105': None}
    assert load_rules(with_rules(tmp_path, lambda d: d.update(firewall_rule_names=names))).fw_rule_names == {'1000000104': '시험 규칙', '77': '숫자 키'}
    assert load_rules(with_rules(tmp_path, lambda d: d.pop('firewall_rule_names'))).fw_rule_names == {}
    assert load_rules(with_rules(tmp_path, lambda d: d.update(firewall_rule_names=None))).fw_rule_names == {}
    # 이름과 pfSense 원래 설명을 같이 적는 꼴. 어느 쪽이든 비어 있으면 없는 것과 같다.
    both = {'1000000104': {'name': ' 시험 규칙 ', 'description': ' Default deny '}, '77': {'description': '설명만'}, '78': {'name': '이름만', 'description': ''}, '79': {}}
    read = load_rules(with_rules(tmp_path, lambda d: d.update(firewall_rule_names=both)))
    assert read.fw_rule_names == {'1000000104': '시험 규칙', '78': '이름만'} and read.fw_rule_descriptions == {'1000000104': 'Default deny', '77': '설명만'}


@pytest.mark.parametrize('names', [{'em0': '이름'}, {'12 34': '이름'}, {'1000000104': 'x' * 81}, {'1000000104': ['이름']}, ['1000000104'], '이름',
                                   {'1000000104': {'name': '이름', 'label': '모르는 칸'}}, {'1000000104': {'name': ['이름']}},
                                   {'1000000104': {'name': '이름', 'description': 'x' * 81}}, {'1000000104': {'name': '이름', 'description': {'text': '설명'}}}])
def test_bad_rule_names_are_refused(tmp_path, names):
    with pytest.raises(ConfigError):
        load_rules(with_rules(tmp_path, lambda d: d.update(firewall_rule_names=names)))


# ── 4. 웹 화면 ──────────────────────────────────────────────────────────────────────────────────────────────────────
LOOPBACK, WEB_RULE = '127.0.0.1', 'victim_self_options'


def request(t, src, method='GET', path='/', status='200'):
    return normalize(dict(index='fiveeyes_web', _time=str(t), sourcetype='access_combined', http_status=status, http_method=method, http_path=path,
                          _raw=f'{src} - - [07/Nov/2026:10:00:00 +0900] "{method} {path} HTTP/1.0" {status} 1'))


def web_day():
    """루프백의 OPTIONS * 5건, Artex 요청 3건(OPTIONS * 1건 포함), 시연 브라우저 요청 2건."""
    events = [request(START + i, LOOPBACK, 'OPTIONS', '*') for i in range(5)]
    events += [request(START + 10, ARTEX, 'OPTIONS', '*'), request(START + 11, ARTEX, 'GET', '/login.php'), request(START + 12, ARTEX, 'GET', '/x', '404')]
    events += [request(START + 20 + i, WINDOWS) for i in range(2)]
    return events


@pytest.mark.parametrize('src,method,path,rule', [
    (LOOPBACK, 'OPTIONS', '*', WEB_RULE), ('::1', 'OPTIONS', '*', WEB_RULE),
    (LOOPBACK, 'GET', '*', None), (LOOPBACK, 'OPTIONS', '/', None), (LOOPBACK, 'OPTIONS', '/*', None), (LOOPBACK, None, None, None),
    (ARTEX, 'OPTIONS', '*', None), (KALI, 'OPTIONS', '*', None), (NAT, 'OPTIONS', '*', None), (WINDOWS, 'OPTIONS', '*', None),
    (VICTIM, 'OPTIONS', '*', None), (OUTSIDE, 'OPTIONS', '*', None), (None, 'OPTIONS', '*', None),
])
def test_only_the_victims_own_options_star_is_system_traffic(src, method, path, rule):
    assert web_system_rule_of(src, method, path) == rule
    assert normalize(dict(index='fiveeyes_web', _time=str(START), sourcetype='access_combined', http_status='200', http_method=method, http_path=path,
                          _raw=f'{src or ""} - - "x" 200'))['system_rule'] == rule


def test_a_web_rule_never_hides_a_firewall_event_and_a_firewall_rule_never_a_web_request():
    assert system_rule_of(LOOPBACK, LOOPBACK, None, None, 'in') is None
    assert all(web_system_rule_of(src, 'GET', '/') is None for src in (LOOPBACK, VICTIM, WINDOWS))
    web_rules = [r for r in RULES.system_traffic if r.web]
    assert [(r.id, r.method, r.path, r.src) for r in web_rules] == [(WEB_RULE, ('OPTIONS',), ('*',), ('127.0.0.1/32', '::1/128'))]
    assert RULES.system_traffic[-1].id == WEB_RULE, 'added last: the firewall rules keep their order'


def test_the_search_side_has_the_same_rule():
    spl = queries._system_rule_spl()
    assert spl.startswith('case(index="fiveeyes_fw" AND NOT (')
    assert spl.endswith(',index="fiveeyes_web" AND NOT (' + ' OR '.join(f'n_src="{ip}"' for ip in settings_rules.all_attacker_ips()) + '),'
                        'case((cidrmatch("127.0.0.1/32",n_src) OR cidrmatch("::1/128",n_src)) AND (http_method="OPTIONS") AND (http_path="*"),"victim_self_options"))')
    assert spl in NORMALIZE
    # 웹 집계가 system_rule로 묶이므로 웹 화면에서도 '시스템 트래픽 제외'가 듣는다. 이벤트 탐색의 필터도 같은 값을 읽는다.
    assert CUBES['web_cube']['by'].split()[-1] == 'system_rule' and 'by http_status http_method http_path' in cube_query('web_cube')
    assert 'isnull(system_rule)' in event_query('fiveeyes_web', '', 50, 0, Filters(exclude_system=True))


def test_without_a_web_rule_the_search_is_what_it_was(monkeypatch):
    plain = dataclasses.replace(RULES, system_traffic=tuple(r for r in RULES.system_traffic if not r.web))
    monkeypatch.setattr(queries, 'RULES', plain)
    spl = queries._system_rule_spl()
    assert spl.startswith('if(index="fiveeyes_fw" AND NOT (') and spl.endswith(',null())') and 'fiveeyes_web' not in spl


def test_the_web_screen_and_every_count_leave_them_out_by_default():
    events = web_day()
    cube, web_rows = group_rows('cube', events), group_rows('web_cube', events)
    on, off = Filters(exclude_system=True), Filters()
    shown, everything = analytics.web(web_rows, on), analytics.web(web_rows, off)
    assert (shown['total'], everything['total']) == (5, 10)
    assert {r['status']: r['counts'] for r in shown['status_method']} == {'200': {'GET': 3, 'OPTIONS': 1}, '404': {'GET': 1, 'OPTIONS': 0}}
    assert next(r for r in everything['status_method'] if r['status'] == '200')['counts'] == {'GET': 3, 'OPTIONS': 6}
    assert {r['label']: r['total'] for r in shown['by_attacker']} == {'Artex': 3, '기타': 2}
    kpi_on, kpi_off = analytics.kpi(cube, None, on, ESTIMATES), analytics.kpi(cube, None, off, ESTIMATES)
    assert (kpi_on['total_events']['value'], kpi_off['total_events']['value'], kpi_on['excluded_system_events']) == (5, 10, 5)
    # 공격자의 OPTIONS *는 공격 관련 이벤트에 그대로 든다.
    assert kpi_on['cards']['attack_attempts'] == kpi_off['cards']['attack_attempts'] and kpi_on['cards']['attack_attempts']['by_layer']['web'] == 3
    step = lambda f: next(s['count'] for s in analytics.funnel(cube, f)['steps'] if s['id'] == 'web')
    assert (step(on), step(off)) == (5, 10)
    quality = analytics.data_quality(cube, [])
    assert quality['excluded_system'] == dict(total=5, rules=[dict(id=WEB_RULE, label='Victim 자신의 OPTIONS * 요청(루프백)', count=5)])
    assert next(s for s in quality['sources'] if s['id'] == 'web')['events'] == 10, '수신 건수는 그대로'
    others = analytics.attackers_view([], [], cube, ESTIMATES, START + 60)['other_sources']
    assert [(o['ip'], o['count']) for o in others] == [(WINDOWS, 2)]
    assert analytics.decorate(events[0])['system_rule_label'] == 'Victim 자신의 OPTIONS * 요청(루프백)'


def test_the_daily_report_counts_web_requests_the_same_way_and_says_so():
    report = build(web_day(), [])
    assert cells(by_id(report, 'detect'), '웹 요청')[2] == '5' and cells(by_id(report, 'detect'), '웹 4xx·5xx')[2] == '1'
    text = dict(report['appendix']['definitions'])['웹 요청']
    assert text.endswith('. 시스템 트래픽 규칙에 맞는 요청(Victim 자신의 OPTIONS * 요청(루프백))은 대시보드와 같이 뺀다')


@pytest.mark.parametrize('extra', [dict(dport=[80]), dict(proto=['tcp']), dict(dst=['127.0.0.1/32']), dict(action=['pass']), dict(dir=['in']),
                                   dict(method=['options']), dict(method=['OPTIONS *']), dict(path=['/a b']), dict(path=['']), dict(path=['x' * 201])])
def test_a_web_rule_takes_a_method_a_path_and_a_source_only(tmp_path, extra):
    with pytest.raises(ConfigError):
        load_rules(with_rules(tmp_path, lambda d: d['system_traffic'][-1].update(extra)))


def test_the_known_host_is_named_for_what_it_is():
    assert '정상 트래픽 VM' in RULES.known_hosts.values() and not any('J3' in label or '정상 사용자' in label for label in RULES.known_hosts.values())


# ── 10. 일일 보고서 ─────────────────────────────────────────────────────────────────────────────────────────────────
def report_text(report):
    """보고서에 실리는 모든 글자(표·문장·주석·수집 상태·부록)."""
    import json
    return json.dumps(report, ensure_ascii=False)


def test_the_collection_table_has_no_snort_row_on_a_day_without_snort():
    day = [fw(START + 3600, ARTEX, VICTIM), ids(START + 3700, '1000101', 'CUSTOM WEB SQLi', ARTEX, VICTIM), web(START + 7200, KALI)]
    rows = build(day, [])['collection']['devices']['rows']
    assert [r[0] for r in rows] == ['방화벽(pfSense)', 'Suricata', '웹(Apache)'] and [r[1] for r in rows] == ['1', '1', '1']
    # Snort가 돌던 날(11/12 이전)의 보고서에는 그날 받은 Snort 경보 행이 남는다.
    old = day + [ids(START + 3800, '3', '(http_inspect) x', ARTEX, WAN, gid='120', engine='snort')]
    rows = build(old, [])['collection']['devices']['rows']
    assert [r[0] for r in rows] == ['방화벽(pfSense)', 'Snort', 'Suricata', '웹(Apache)'] and rows[1][1] == '1'


def test_the_detection_table_and_the_signature_sentence_read_as_asked():
    day = [ids(START + i, '1000101', 'CUSTOM WEB SQLi', ARTEX, VICTIM) for i in range(3)] + [ids(START + 10, '1000305', 'CUSTOM WEB SSRF - cloud metadata address', ARTEX, VICTIM)]
    before = [ids(START - 86400 + i, '1000101', 'CUSTOM WEB SQLi', ARTEX, VICTIM) for i in range(2)]
    report = build(day, before)
    labels_ = [r[0] for r in by_id(report, 'detect')['tables'][0]['rows']]
    assert labels_[:3] == ['공격 관련 이벤트(대시보드 정의)', 'IPS 경보(대시보드 정의)', 'IPS 경보 — Suricata']
    assert by_id(report, 'top_signatures')['text'][1] == '전일에 없던 시그니처 1개: 1000305(SSRF, Artex).'
    text = report_text(report)
    assert '2중 전송' not in text and '신규 시그니처' not in text
