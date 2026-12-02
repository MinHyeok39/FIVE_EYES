import base64
import json
import re
from datetime import datetime, timedelta
import time
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from app import analytics, main
from app.queries import (BASE, CUBES, EXTRACT, FW_FIELDS, NORMALIZE, SNORT_DEDUP, Filters, cube_query, event_query, feed_query, filter_where,
                         group_rows, nat_rows_query, overview_queries, world_query)
from app.settings_rules import (CONFIG_DIR, ConfigError, KST, RULES, classify_source, classify_threat, load_rules, normalize, parse_filterlog,
                                service_name, severity_of, system_rule_of)

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}
NEW_APIS = ['/api/web', '/api/kpi', '/api/funnel', '/api/threat-types', '/api/timeseries', '/api/detections', '/api/firewall', '/api/attackers',
            '/api/attackers/kali/timeline', '/api/feed', '/api/data-quality']

# Real lines from fiveeyes_fw (2026-11-04/05).
V4_TCP_PASS = '2026-11-05T11:35:08+09:00 192.168.10.1 filterlog[38458]: 1,105,,1793692188,em1,match,pass,in,4,0x0,,64,35595,0,DF,6,tcp,60,192.168.20.10,192.168.10.10,47238,9997,0,S,4017015916,,64240,,mss;sackOK;TS;nop;wscale'
V4_UDP_BLOCK = '2026-11-05T11:28:02+09:00 192.168.10.1 filterlog[38458]: 1,6,,1000000103,em2,match,block,in,4,0x0,,128,24735,0,none,17,udp,68,192.168.30.130,100.100.100.100,56524,53,48'
V6_UDP_BLOCK = '2026-11-05T11:23:18+09:00 192.168.10.1 filterlog[38458]: 1,64,,11002,em0,match,block,in,6,0x00,0x6e86a,255,UDP,17,53,fe80::20c:29ff:febc:bf61,ff02::fb,5353,5353,53'
V6_OPTIONS = '2026-11-05T11:20:48+09:00 192.168.10.1 filterlog[38458]: 1,64,,11002,em0,match,block,in,6,0x00,0x00000,1,Options,0,36,fe80::bd8d:6b6:cf73:3a26,ff02::16,HBH,PADN,RTALERT,0x0000,'
V4_ICMP = '2026-11-04T14:19:18+09:00 192.168.10.1 filterlog[37058]: 1,6,,1000000103,em1,match,block,in,4,0x0,,64,29982,0,DF,1,icmp,84,192.168.20.10,8.8.8.8,request,4451,164'
V4_IGMP = '2026-11-04T13:41:41+09:00 192.168.10.1 filterlog[37058]: 1,6,,1000000103,em0,match,block,in,4,0x0,,1,55611,0,none,2,igmp,40,10.10.10.1,224.0.0.22,datalength=16 '


@pytest.fixture(autouse=True)
def clean_cache():
    main.result_cache.clear()
    main.inflight.clear()
    yield
    main.result_cache.clear()
    main.inflight.clear()


@pytest.fixture
def demo_client(monkeypatch):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    with TestClient(main.app) as c:
        yield c


@pytest.fixture
def live_client(monkeypatch):
    # Booted in DEMO so the lifespan needs no Splunk credentials, then switched to LIVE with a mocked Splunk.
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    with TestClient(main.app) as c:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        yield c


def splunk(handler):
    main.app.state.splunk = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url='https://splunk.test')


def sent_search(request):
    return parse_qs(request.content.decode())


def jsonl(rows):
    return '\n'.join(json.dumps({'preview': False, 'result': r}) for r in rows) + '\n'


# filterlog
@pytest.mark.parametrize('raw,expected', [
    (V4_TCP_PASS, dict(iface='em1', action='pass', direction='in', ipver='4', proto='tcp', src='192.168.20.10', dst='192.168.10.10', sport='47238', dport='9997', tracker='1793692188')),
    (V4_UDP_BLOCK, dict(iface='em2', action='block', ipver='4', proto='udp', src='192.168.30.130', dst='100.100.100.100', sport='56524', dport='53', tracker='1000000103')),
    (V6_UDP_BLOCK, dict(iface='em0', action='block', ipver='6', proto='udp', src='fe80::20c:29ff:febc:bf61', dst='ff02::fb', sport='5353', dport='5353')),
    (V6_OPTIONS, dict(iface='em0', ipver='6', proto='options', src='fe80::bd8d:6b6:cf73:3a26', dst='ff02::16', sport=None, dport=None)),
    (V4_ICMP, dict(ipver='4', proto='icmp', src='192.168.20.10', dst='8.8.8.8', sport=None, dport=None)),
    (V4_IGMP, dict(ipver='4', proto='igmp', src='10.10.10.1', dst='224.0.0.22', sport=None, dport=None)),
])
def test_filterlog_real_lines(raw, expected):
    parsed = parse_filterlog(raw)
    assert {k: parsed[k] for k in expected} == expected


def test_filterlog_reads_the_first_line_of_a_joined_event():
    # Real shape, 2026-11-04 09:22:09: two log lines in one _raw, with padding between them.
    other = '2026-11-04T09:22:10+09:00 192.168.10.1 filterlog[39696]: 1,6,,1000000103,em0,match,block,in,4,0x0,,1,1,0,none,17,udp,100,10.10.10.129,239.255.255.250,1900,1900,80'
    first = '2026-11-04T09:22:09+09:00 192.168.10.1 filterlog[39696]: 1,6,,1000000103,em0,match,block,in,4,0x0,,64,47484,0,DF,17,udp,67,10.10.10.100,1.1.1.1,33645,53,47'
    for padding in ('\\x00' * 40, '\x00' * 40):
        parsed = parse_filterlog(first + '\n' + padding + other)
        assert (parsed['src'], parsed['dst'], parsed['dport']) == ('10.10.10.100', '1.1.1.1', '53')
    assert '[^\\r\\n\\x00]*' in FW_FIELDS and '.*)$' not in FW_FIELDS


def test_filterlog_rejects_other_lines():
    assert parse_filterlog('192.168.20.1 - - "GET / HTTP/1.1" 200') is None


def test_web_log_cannot_forge_firewall_fields():
    assert 'if(index="fiveeyes_fw",split(fw_csv,","),null())' in FW_FIELDS
    row = normalize(dict(index='fiveeyes_web', _time='1', http_status='200', _raw='10.10.10.100 - - "GET /filterlog[1]:1,2,3,4,em0,x,block,in,4 HTTP/1.1" 200'))
    assert row['n_iface'] is None and row['n_action'] is None and row['n_src'] == '10.10.10.100'


def test_service_names():
    assert (service_name('80'), service_name(443), service_name('9997'), service_name('12345'), service_name(None)) == ('http', 'https', 'splunk-uf', None, None)


# System traffic
@pytest.mark.parametrize('src,dst,dport,proto,direction,rule', [
    ('fe80::1', 'ff02::16', None, 'options', 'in', 'ipv6_multicast_linklocal'),
    ('10.10.10.1', '224.0.0.252', '5355', 'udp', 'in', 'ipv4_multicast'),
    ('192.168.30.130', '192.168.30.1', '5353', 'udp', 'in', 'mdns'),
    ('192.168.20.10', '192.168.10.10', '9997', 'tcp', 'in', 'uf'),
    ('192.168.20.10', '192.168.20.1', '123', 'udp', 'in', 'ntp'),
    ('192.168.30.130', '100.100.100.100', '53', 'udp', 'in', 'tailscale_dns'),
    ('192.168.30.130', '192.168.30.1', '53', 'udp', 'in', 'windows_gateway_dns'),
    ('192.168.30.130', '192.168.30.255', '137', 'udp', 'in', 'windows_netbios'),
    ('192.168.30.130', '192.168.23.163', '137', 'udp', 'in', 'windows_netbios'),
    ('192.168.20.10', '1.1.1.1', '53', 'udp', 'in', 'victim_update'),
    ('192.168.20.10', '91.189.91.83', '80', 'tcp', 'out', 'victim_update'),
])
def test_system_rule_matches(src, dst, dport, proto, direction, rule):
    assert system_rule_of(src, dst, dport, proto, direction) == rule


@pytest.mark.parametrize('src,dst,dport,proto,direction', [
    ('10.10.10.100', '224.0.0.251', '5353', 'udp', 'in'),      # Attacker multicast
    ('10.10.10.100', '1.1.1.1', '53', 'udp', 'in'),            # Attacker DNS
    ('192.168.20.10', '10.10.10.100', '443', 'tcp', 'in'),     # Victim to attacker
    ('192.168.20.10', '10.10.10.128', '443', 'tcp', 'in'),     # Victim to the WAN address is no package update
    ('192.168.10.100', '224.0.0.251', '5353', 'udp', 'in'),    # Attacker past address
    ('10.10.10.1', '10.10.10.128', '80', 'tcp', 'in'),
    ('192.168.30.130', '192.168.30.1', '53', 'tcp', 'in'),     # The Windows DNS rule is udp only
    ('192.168.30.130', '192.168.30.1', '80', 'tcp', 'in'),
    ('192.168.30.130', '192.168.20.10', '80', 'tcp', 'in'),    # The demo browser reaching the Victim stays visible
])
def test_system_rule_never_hides(src, dst, dport, proto, direction):
    assert system_rule_of(src, dst, dport, proto, direction) is None


def test_http_inspect_candidate_is_classified_but_never_excluded():
    row = normalize(dict(index='fiveeyes_ids', _time='1', engine='snort', gid='120', sid='3', ids_action='alert', signature='(http_inspect) X', priority='3',
                         src_ip='192.200.0.106', src_port='80', dest_ip='10.10.10.101', dest_port='58756', proto='TCP', _raw='x'))
    assert row['candidate'] == 1 and row['system_rule'] is None and row['threat_type'] == 'Protocol Anomaly'
    assert 'candidate' in CUBES['sid_table']['by'] and 'candidate' not in filter_where(Filters(exclude_system=True))


# Threat types: every signature seen in 7 days, by expected group.
@pytest.mark.parametrize('name,signature', [
    ('SQL Injection', 'CUSTOM WEB SQLi - OR/AND tautology'), ('SQL Injection', 'ET WEB_SERVER Possible DROP SQL Injection Attempt'),
    ('SQL Injection', 'ET WEB_SERVER Possible MySQL SQLi Attempt Information Schema Access'), ('SQL Injection', 'TEST HTTP union raw'),
    ('XSS', 'CUSTOM WEB XSS - script tag'), ('XSS', 'ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt'),
    ('XSS', 'CUSTOM WEB XSS - iframe/object with javascript or data scheme'),
    ('Path Traversal / 민감 파일', 'CUSTOM WEB Directory Traversal'), ('Path Traversal / 민감 파일', 'CUSTOM WEB Sensitive File Access - /etc/passwd|shadow'),
    ('Path Traversal / 민감 파일', 'ET WEB_SERVER /etc/hosts Detected in URI'), ('Path Traversal / 민감 파일', 'CUSTOM WEB LFI - PHP wrapper (POST)'),
    ('Path Traversal / 민감 파일', 'ET WEB_SERVER Double Encoded Characters in URI (../)'),
    ('Brute Force', 'CUSTOM WEB Login Brute Force (10 POST/60s)'),
    ('Scan / Recon', 'CUSTOM SCAN SYN scan'), ('Scan / Recon', 'CUSTOM WEB URL Enumeration - many 404 responses'), ('Scan / Recon', 'CUSTOM WEB Scanner User-Agent'),
    ('RFI / Command Injection', 'CUSTOM WEB RFI - remote script in parameter (low confidence)'), ('RFI / Command Injection', 'ET WEB_SERVER Exploit Suspected PHP Injection Attack (cmd=)'),
    ('RFI / Command Injection', 'CUSTOM WEB Command Injection'), ('RFI / Command Injection', 'CUSTOM WEB Webshell Execution - cmd param to uploaded script'),
    ('Exploit (CVE)', 'ET EXPLOIT Apache log4j RCE Attempt (http ldap) (CVE-2021-44228)'), ('Exploit (CVE)', 'CUSTOM WEB Log4Shell - jndi lookup'),
    ('Protocol Anomaly', '(http_inspect) NO CONTENT-LENGTH OR TRANSFER-ENCODING IN HTTP RESPONSE'),
    ('SSRF', 'CUSTOM WEB SSRF - cloud metadata address'), ('SSRF', 'CUSTOM WEB SSRF - dangerous scheme in parameter'),
    ('SSTI', 'CUSTOM WEB Template Injection (SSTI)'),
    ('미분류', 'GPL WEB_SERVER 403 Forbidden'), ('Path Traversal / 민감 파일', 'ET WEB_SERVER WEB-PHP phpinfo access'), ('미분류', None),
])
def test_threat_classification(name, signature):
    assert classify_threat(signature) == name


def test_severity_priority_first_then_type_default():
    assert [severity_of(p, 'XSS') for p in ('1', '2', '3', '4')] == ['Critical', 'High', 'Medium', 'Low']
    assert severity_of(None, 'Exploit (CVE)') == 'Critical' and severity_of(None, '미분류') == 'Low'


def test_log4j_on_uf_path_is_flagged_as_suspected_false_positive():
    base = dict(index='fiveeyes_ids', _time='1', engine='suricata', ids_action='alert', gid='1', sid='2034649', proto='TCP', _raw='x',
                signature='ET EXPLOIT Apache log4j RCE Attempt (tcp ldap) (CVE-2021-44228)', priority='1')
    uf = normalize(dict(base, src_ip='192.168.20.10', src_port='50000', dest_ip='192.168.10.10', dest_port='9997'))
    back = normalize(dict(base, src_ip='192.168.10.10', src_port='9997', dest_ip='192.168.20.10', dest_port='50000'))
    attack = normalize(dict(base, src_ip='10.10.10.100', src_port='50000', dest_ip='192.168.20.10', dest_port='80'))
    assert (uf['fp'], back['fp'], attack['fp']) == (1, 1, 0)


# Attacker labels
def test_past_address_is_kali_only_until_its_end():
    until = RULES.attacker('kali').past_ips[0][1]
    assert classify_source('192.168.10.100', until) == ('kali', 'attacker')
    assert classify_source('192.168.10.100', until + 1) == ('unverified_internal', 'unverified_internal')


def test_source_classes():
    assert classify_source('10.10.10.100', 1) == ('kali', 'attacker')
    assert classify_source('10.10.10.101', 1) == ('artex', 'attacker')
    assert classify_source('192.168.20.1', 1) == ('nat_unknown', 'nat_unknown')
    assert classify_source('192.168.30.130', 1) == ('other', 'known_host')
    assert classify_source('192.168.20.20', 1) == ('other', 'internal')
    assert classify_source('8.8.8.8', 1) == ('other', 'external')
    assert classify_source('0.0.0.0', 1)[1] == 'internal'
    assert classify_source('::', 1)[1] == 'internal'
    assert classify_source(None, 1)[1] == 'unknown'


def test_attacker_config_has_no_hardcoded_duplicate():
    source = Path(main.__file__).with_name('queries.py').read_text(encoding='utf-8') + Path(main.__file__).with_name('analytics.py').read_text(encoding='utf-8')
    assert '10.10.10.100' not in source and '10.10.10.101' not in source
    assert '10.10.10.100' in NORMALIZE and '10.10.10.101' in NORMALIZE


# NAT estimate (all four conditions)
def alert(engine, when, src, dst, dport='80', sid='1000101', gid='1', sport='40000'):
    return dict(engine=engine, _time=str(when), src_ip=src, dest_ip=dst, dest_port=dport, sid=sid, gid=gid, src_port=sport)


HIDDEN = alert('suricata', 1000, '192.168.20.1', '192.168.20.10')


def test_nat_estimate_needs_every_condition():
    good = alert('snort', 1100, '10.10.10.100', '10.10.10.128')
    result = analytics.nat_estimates([HIDDEN, good])
    assert len(result['rows']) == 1
    assert result['rows'][0]['attacker_id'] == 'kali' and result['rows'][0]['label'] == '추정: Kali (교차 매칭)'
    assert '10.10.10.128:80' in result['rows'][0]['basis'] and '192.168.20.10:80' in result['rows'][0]['basis']


@pytest.mark.parametrize('snort', [
    alert('snort', 1000, '10.10.10.100', '192.168.20.10'),                # Destination is not the WAN address
    alert('snort', 1000, '10.10.10.100', '10.10.10.128', dport='443'),    # Different port
    alert('snort', 1000, '10.10.10.100', '10.10.10.128', sid='1000102'),  # Different SID
    alert('snort', 1000, '10.10.10.100', '10.10.10.128', gid='120'),      # Same SID number from another generator
    alert('snort', 1181, '10.10.10.100', '10.10.10.128'),                 # Outside the window
    alert('snort', 819, '10.10.10.100', '10.10.10.128'),
])
def test_nat_estimate_rejects(snort):
    result = analytics.nat_estimates([HIDDEN, snort])
    assert result['rows'] == [] and result['unmatched'] == 1


@pytest.mark.parametrize('delta', [180, -180])
def test_nat_estimate_window_boundary_is_inclusive(delta):
    assert len(analytics.nat_estimates([HIDDEN, alert('snort', 1000 + delta, '10.10.10.100', '10.10.10.128')])['rows']) == 1


def test_nat_estimate_two_snort_sources_stay_unknown():
    result = analytics.nat_estimates([HIDDEN, alert('snort', 1000, '10.10.10.100', '10.10.10.128'), alert('snort', 1000, '10.10.10.101', '10.10.10.128')])
    assert result['rows'] == [] and result['ambiguous'] == 1


def test_nat_estimate_hidden_alert_to_other_destination_is_not_matched():
    other = alert('suricata', 1000, '192.168.20.1', '192.168.20.99')
    assert analytics.nat_estimates([other, alert('snort', 1000, '10.10.10.100', '10.10.10.128')])['rows'] == []


def cube_row(**kw):
    row = dict(index='fiveeyes_ids', engine='suricata', n_iface='em1', n_action='alert', fw_direction='-', n_src='192.168.20.1', src_class='nat_unknown',
               attacker_id='nat_unknown', threat_type='SQL Injection', severity='Critical', system_rule='-', candidate='0', fp='0', status_class='-', parsed='1',
               to_victim='1', count='5', first_seen='10', last_seen='20')
    return {**row, **kw}


def fw_row(**kw):
    return cube_row(**{**dict(index='fiveeyes_fw', engine='-', n_iface='em0', n_action='block', fw_direction='in', n_src='10.10.10.100', src_class='attacker',
                              attacker_id='kali', threat_type='-', severity='-'), **kw})


def test_estimated_rows_are_not_added_to_active_attackers():
    rows = [cube_row(), fw_row(n_src='10.10.10.100', count='1')]
    estimate = analytics.nat_estimates([HIDDEN, alert('snort', 1000, '10.10.10.101', '10.10.10.128')])
    result = analytics.kpi(rows, [], Filters(exclude_system=True), estimate)
    assert result['cards']['active_attacker_ips']['value'] == 1
    assert result['estimated']['total'] == 1 and result['estimated']['by_attacker'] == {'artex': 1} and result['estimated']['estimated_ips'] == ['10.10.10.101']


def test_nat_unknown_is_never_an_attacker_or_other_source():
    rows = [cube_row(count='68'), fw_row(n_src='192.168.30.130', src_class='known_host', attacker_id='other', to_victim='1', count='3')]
    empty = analytics.nat_estimates([])
    kpi = analytics.kpi(rows, [], Filters(), empty)
    assert kpi['cards']['active_attacker_ips']['value'] == 0 and kpi['nat_unknown_events'] == 68
    view = analytics.attackers_view([], [], rows, empty, 100)
    assert [o['ip'] for o in view['other_sources']] == ['192.168.30.130']
    assert view['nat_unknown']['events'] == 68 and view['nat_unknown']['ips'] == ['192.168.20.1']


def test_normal_user_vm_label_comes_from_config_in_events_and_other_sources():
    # J3 normal-traffic VM (attackers.yaml known_hosts): only the label changes, it stays out of the attack counts.
    ip = '10.10.10.102'
    label = RULES.known_hosts[ip]
    assert label == '정상 사용자(J3)' and classify_source(ip, 1) == ('other', 'known_host') and ip in NORMALIZE
    passed = fw_row(n_src=ip, src_class='known_host', attacker_id='other', n_action='pass', n_dport='80', count='4')
    event = analytics.decorate(passed)
    assert event['src_label'] == label and f'{label} {ip}' in event['summary']
    view = analytics.attackers_view([], [], [passed], analytics.nat_estimates([]), 100)
    assert [(o['ip'], o['label'], o['count']) for o in view['other_sources']] == [(ip, label, 4)]
    card = analytics.kpi([passed], [], Filters(), analytics.nat_estimates([]))['cards']
    assert card['attack_attempts']['value'] == 0 and card['active_attacker_ips']['value'] == 0


def test_loopback_label_comes_from_config_and_stays_out_of_attack_counts():
    # Apache's own requests to itself (attackers.yaml known_hosts): only the label changes, it stays out of the attack counts.
    # A request the server was tricked into making to itself (SSRF) also comes from this address, so the label never says normal or internal.
    ip = '127.0.0.1'
    label = RULES.known_hosts[ip]
    assert label == 'Victim 자신(루프백)' and '정상' not in label and '내부' not in label
    assert classify_source(ip, 1) == ('other', 'known_host') and ip in NORMALIZE
    request = cube_row(index='fiveeyes_web', engine='-', n_iface='-', n_action='-', n_src=ip, n_dst='192.168.20.10', src_class='known_host',
                       attacker_id='other', threat_type='-', severity='-', status_class='2xx', http_method='OPTIONS', http_path='*', http_status='200', count='6')
    event = analytics.decorate(request)
    assert event['src_label'] == label and f'{label} {ip} → Victim' in event['summary']
    view = analytics.attackers_view([], [], [request], analytics.nat_estimates([]), 100)
    assert [(o['ip'], o['label'], o['count']) for o in view['other_sources']] == [(ip, label, 6)] and view['attacker_ips']['top'] == []
    card = analytics.kpi([request], [], Filters(), analytics.nat_estimates([]))['cards']
    assert card['attack_attempts']['value'] == 0 and card['active_attacker_ips']['value'] == 0
    steps = {s['id']: s['count'] for s in analytics.funnel([request], Filters())['steps']}
    assert steps['attack_attempts'] == 0 and steps['web'] == 6


# KPI and funnel
def test_attack_attempt_means_aimed_at_the_victim():
    dns = fw_row(to_victim='0', count='7687')
    web = fw_row(count='30')
    passed = fw_row(n_action='pass', count='5')
    card = analytics.kpi([dns, web, passed], [web], Filters(), analytics.nat_estimates([]))['cards']
    assert card['attack_attempts']['value'] == 35 and card['attack_attempts']['previous'] == 30 and card['attack_attempts']['delta'] == 5
    assert card['fw_block']['value'] == 7717


def test_exclude_system_hides_but_still_counts_excluded():
    noise = fw_row(n_src='192.168.20.10', src_class='known_host', attacker_id='other', system_rule='uf', n_action='block', count='100', to_victim='0')
    attack = fw_row(count='7')
    excluded = analytics.kpi([noise, attack], [], Filters(exclude_system=True), analytics.nat_estimates([]))
    shown = analytics.kpi([noise, attack], [], Filters(exclude_system=False), analytics.nat_estimates([]))
    assert excluded['cards']['fw_block']['value'] == 7 and excluded['excluded_system_events'] == 100
    assert shown['cards']['fw_block']['value'] == 107 and shown['excluded_system_events'] == 100


def test_ips_card_is_a_drop_verdict_and_never_claims_a_block():
    rows = [cube_row(n_action='Drop', count='47'), cube_row(n_action='wDrop', count='51')]
    card = analytics.kpi(rows, [], Filters(), analytics.nat_estimates([]))['cards']['ips_drop_verdict']
    assert card['value'] == 47 and 'Inline' in card['basis']
    assert RULES.actions['Drop']['label'] == 'Drop 판정' and RULES.actions['wDrop']['label'] == '차단 룰(미차단)' and RULES.actions['alert']['label'] == '경보만'
    assert 'Inline' in RULES.actions['Drop']['hint']


def test_funnel_attacker_toggle_reports_unattributed_nat_rows():
    rows = [cube_row(count='68'), cube_row(n_src='10.10.10.100', src_class='attacker', attacker_id='kali', count='1'),
            fw_row(count='30'), cube_row(index='fiveeyes_web', engine='-', status_class='2xx', n_src='192.168.20.1', count='9')]
    steps = {s['id']: s for s in analytics.funnel(rows, Filters(attacker='kali'))['steps']}
    assert steps['suricata']['count'] == 1 and steps['suricata']['unattributed'] == 68
    assert steps['attack_attempts']['count'] == 31 and steps['web']['unattributed'] == 9 and steps['web']['count'] == 0
    everyone = {s['id']: s for s in analytics.funnel(rows, Filters())['steps']}
    assert everyone['suricata']['count'] == 69 and 'unattributed' not in everyone['suricata'] and everyone['web']['status'] == {'2xx': 9}


def test_funnel_has_no_pass_rate():
    assert not any('rate' in key or 'ratio' in key for s in analytics.funnel([], Filters())['steps'] for key in s)


# Time buckets
def test_empty_buckets_are_zero_across_the_whole_window():
    rows = [dict(bucket='3600', threat_type='XSS', count='2'), dict(bucket='10800', threat_type='SQL Injection', count='3')]
    trend = analytics.fill_buckets(rows, 3700, 18000, 3600, 'threat_type')
    assert [b['t'] for b in trend['buckets']] == [3600, 7200, 10800, 14400, 18000]
    assert [b['total'] for b in trend['buckets']] == [2, 0, 3, 0, 0]
    assert trend['buckets'][1]['values'] == {'SQL Injection': 0, 'XSS': 0}
    assert analytics.fill_buckets([], 0, 120, 60, 'x')['buckets'][1] == dict(t=60, total=0, values={})


# Search layer
@pytest.mark.parametrize('name', sorted(CUBES))
def test_cube_keeps_null_groups_and_uses_allowed_indexes_only(name):
    query = cube_query(name, 300)
    by = CUBES[name]['by']
    assert f'fillnull value="-" {by} | stats count min(_time) as first_seen max(_time) as last_seen by {by}' in query
    assert set(re.findall(r'index=(\w+)', query)) <= {'fiveeyes_fw', 'fiveeyes_ids', 'fiveeyes_web'}
    assert SNORT_DEDUP in query or name in ('fw_cube', 'web_cube')


def all_generated_spl():
    filters = Filters(attacker='kali', iface='em0', engine='snort', action='Drop', type='XSS', src='10.10.10.100', dport=80, exclude_system=True)
    return [cube_query(n, 60, 80) for n in CUBES] + [event_query('all', 'x', 50, 0, filters), feed_query(filters), nat_rows_query(), world_query()]


def test_no_search_needs_more_than_the_search_capability():
    for query in all_generated_spl():
        for forbidden in ('index=_internal', 'index=_audit', 'index=fiveeyes_audit', '| rest', '| tstats', '| metadata', '| collect', '| outputlookup', '| delete', '| map '):
            assert forbidden not in query


def test_event_query_without_filters_is_unchanged():
    query = event_query('fiveeyes_ids', 'http_inspect', 50, 0)
    assert FW_FIELDS not in query and 'attacker_id' not in query
    assert query == event_query('fiveeyes_ids', 'http_inspect', 50, 0, Filters(), False)


def test_event_query_filters_run_after_parsing_and_keep_the_term_first():
    filters = Filters(attacker='kali', iface='em0', dport=80, exclude_system=True)
    query = event_query('all', '[120:3:', 50, 0, filters)
    where = ' | where mvcount(split(lower(_raw),lower("[120:3:")))>1'
    assert query.startswith(BASE + where + SNORT_DEDUP + EXTRACT + FW_FIELDS + NORMALIZE + ' | where attacker_id="kali" AND n_iface="em0" AND n_dport="80" AND isnull(system_rule)')
    for column in ('n_src', 'n_dport', 'attacker_id', 'threat_type', 'fw_tracker'):
        assert column in query.split('| table ')[1].split()


def test_other_attacker_filter_includes_unverified_internal():
    assert 'attacker_id="other" OR attacker_id="unverified_internal"' in filter_where(Filters(attacker='other'))


def test_world_query_only_maps_public_addresses():
    query = world_query()
    for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4'):
        assert f'cidrmatch("{cidr}",geo_ip)' in query
    assert query.index('NOT (') < query.index('iplocation') and 'fiveeyes_honeypot' in query
    assert 'fiveeyes_honeypot' not in ''.join(cube_query(n, 60) for n in CUBES)


def test_group_rows_matches_stats_shape():
    rows = [normalize(dict(index='fiveeyes_fw', _time=str(t), _raw=V4_UDP_BLOCK, interface='em2', fw_action='block', fw_direction='in')) for t in (100, 160)]
    grouped = group_rows('fw_cube', rows)
    assert len(grouped) == 1 and grouped[0]['count'] == 2 and grouped[0]['first_seen'] == 100 and grouped[0]['last_seen'] == 160
    assert grouped[0]['system_rule'] == 'tailscale_dns' and grouped[0]['n_dport'] == '53'


# Input validation: nothing reaches SPL unchecked.
@pytest.mark.parametrize('params', [
    dict(attacker='kali" | delete'), dict(attacker='nat_unknown'), dict(iface='em9'), dict(engine='zeek'), dict(action='drop"'), dict(type='XSS" OR 1=1'),
    dict(src='10.10.10.100" | delete'), dict(src='10.10.10.0/24'), dict(dport='70000'), dict(dport='80 | delete'), dict(range='1y'),
    dict(earliest='-7d', latest='now'), dict(earliest='1000'), dict(latest='1000'), dict(earliest='2000', latest='1000'),
    dict(earliest='1000', latest=str(1000 + 604801)), dict(earliest='0', latest=str(int(time.time()) + 4000)),
    dict(earliest='1000" | delete', latest='2000'),
])
@pytest.mark.parametrize('path', ['/api/kpi', '/api/events'])
def test_invalid_parameters_are_rejected_before_any_search(live_client, path, params):
    called = []
    splunk(lambda request: called.append(1) or httpx.Response(200, text=''))
    assert live_client.get(path, params=params, headers=AUTH).status_code == 422
    assert not called


def test_custom_range_reaches_splunk_as_integer_epochs(live_client):
    seen = []
    def handler(request):
        seen.append(sent_search(request))
        return httpx.Response(200, text='')
    splunk(handler)
    now = int(time.time())
    start, end = now - 7200, now - 3600
    body = live_client.get('/api/funnel', params=dict(earliest=str(start), latest=str(end)), headers=AUTH).json()
    assert body['earliest'] == start and body['latest'] == end
    assert seen and all(s['earliest_time'] == [str(start)] and s['latest_time'] == [str(end)] for s in seen)
    # Relative dates: a fixed date would pass the 30-day lookback limit as the calendar moves on.
    day = (datetime.now(KST) - timedelta(days=2)).strftime('%Y-%m-%d')
    iso = live_client.get('/api/funnel', params=dict(earliest=day + 'T10:00:00', latest=day + 'T11:00:00+09:00'), headers=AUTH).json()
    assert iso['latest'] - iso['earliest'] == 3600


def test_bucket_size_follows_the_period():
    assert (main.BUCKETS['1h'], main.BUCKETS['6h'], main.BUCKETS['24h'], main.BUCKETS['7d']) == (60, 300, 3600, 3600)
    assert (main.bucket_for(3600), main.bucket_for(21600), main.bucket_for(604800)) == (60, 300, 3600)


@pytest.mark.parametrize('path', NEW_APIS + ['/api/world'])
def test_new_apis_need_dashboard_auth(live_client, path):
    assert live_client.get(path).status_code == 401


# Condition 1: DEMO only under DEMO_MODE, a live failure is an error.
@pytest.mark.parametrize('path', NEW_APIS + ['/api/world'])
def test_demo_mode_responses_are_labelled_demo(demo_client, path):
    response = demo_client.get(path, headers=AUTH)
    assert response.status_code == 200 and response.json()['mode'] == 'DEMO'


@pytest.mark.parametrize('path', NEW_APIS)
@pytest.mark.parametrize('failure', [
    lambda r: httpx.Response(500, text='SECRET'), lambda r: httpx.Response(401, text='SECRET'), lambda r: httpx.Response(503, text='SECRET'),
    lambda r: httpx.Response(200, json={'messages': [{'type': 'ERROR', 'text': 'SECRET'}]}),
    lambda r: httpx.Response(200, json={'messages': [{'type': 'WARN', 'text': 'SECRET'}]}),
])
def test_live_failure_returns_error_and_never_demo(live_client, monkeypatch, path, failure):
    from app import demo
    def forbidden(*args, **kwargs):
        raise AssertionError('DEMO data used in LIVE mode')
    monkeypatch.setattr(demo, 'demo_dataset', forbidden)
    monkeypatch.setattr(demo, 'demo_parsed_events', forbidden)
    splunk(failure)
    response = live_client.get(path, headers=AUTH)
    assert response.status_code == 502
    assert 'SECRET' not in response.text and 'DEMO' not in response.text and 'demo' not in response.text


def test_live_network_failure_returns_error_and_never_demo(live_client):
    def broken(request):
        raise httpx.ConnectError('down')
    splunk(broken)
    response = live_client.get('/api/kpi', headers=AUTH)
    assert response.status_code == 502 and 'DEMO' not in response.text


@pytest.mark.parametrize('path', NEW_APIS)
def test_live_with_no_data_stays_live_and_empty(live_client, monkeypatch, path):
    from app import demo
    monkeypatch.setattr(demo, 'demo_dataset', lambda *a, **k: pytest.fail('DEMO data used'))
    splunk(lambda request: httpx.Response(200, text=''))
    body = live_client.get(path, headers=AUTH).json()
    assert body['mode'] == 'LIVE'
    assert '198.51.100.24' not in json.dumps(body)


def test_live_no_data_reports_missing_indexes(live_client):
    splunk(lambda request: httpx.Response(200, text=''))
    assert live_client.get('/api/kpi', headers=AUTH).json()['missing_indexes'] == ['fiveeyes_fw', 'fiveeyes_ids', 'fiveeyes_web']


def test_live_search_failure_is_not_cached(live_client):
    state = {'fail': True}
    def handler(request):
        return httpx.Response(500) if state['fail'] else httpx.Response(200, text='')
    splunk(handler)
    assert live_client.get('/api/funnel', headers=AUTH).status_code == 502
    state['fail'] = False
    assert live_client.get('/api/funnel', headers=AUTH).status_code == 200


# World
def test_world_is_sensor_offline_without_any_search(live_client):
    called = []
    splunk(lambda request: called.append(1) or httpx.Response(500))
    body = live_client.get('/api/world', headers=AUTH).json()
    assert body['status'] == 'sensor_offline' and body['points'] == [] and body['mode'] == 'LIVE' and not called


def test_world_with_zero_rows_stays_offline(live_client, monkeypatch):
    monkeypatch.setitem(RULES.world, 'enabled', True)
    splunk(lambda request: httpx.Response(200, text=''))
    assert live_client.get('/api/world', headers=AUTH).json()['status'] == 'sensor_offline'


# Condition 3: cache and shared searches
def test_cache_lasts_at_least_the_refresh_interval():
    assert main.CACHE_TTL_SECONDS >= 60


def test_screen_apis_share_one_cube_search(live_client):
    calls = []
    def handler(request):
        calls.append(sent_search(request)['search'][0])
        return httpx.Response(200, text='')
    splunk(handler)
    for path in ('/api/funnel', '/api/data-quality', '/api/funnel?exclude_system=false', '/api/funnel?attacker=kali&iface=em0&engine=snort&type=XSS&src=10.10.10.100'):
        assert live_client.get(path, headers=AUTH).status_code == 200
    # The data quality panel adds two small counts: the web lines and the IDS engine notices the dashboard leaves out.
    cube = [c for c in calls if not c.startswith('search index=fiveeyes_web NOT ') and not c.endswith('| where isnull(sid) | stats count min(_time) as first_seen max(_time) as last_seen by sourcetype')]
    assert len(cube) == 1 and len(calls) == 3


def test_every_search_sends_a_time_range(live_client):
    seen = []
    def handler(request):
        seen.append(sent_search(request))
        return httpx.Response(200, text='')
    splunk(handler)
    for path in NEW_APIS:
        live_client.get(path, headers=AUTH)
    assert seen and all(s.get('earliest_time') and s.get('latest_time') for s in seen)


def test_cache_is_bounded():
    assert main.CACHE_MAX_ENTRIES <= 256
    async def run():
        async def load():
            return []
        for i in range(main.CACHE_MAX_ENTRIES + 20):
            await main.cached(('k', i), load)
    import asyncio
    asyncio.run(run())
    assert len(main.result_cache) == main.CACHE_MAX_ENTRIES


def test_concurrent_requests_share_one_inflight_search():
    import asyncio
    calls = []
    async def run():
        async def load():
            calls.append(1)
            await asyncio.sleep(0.01)
            return ['row']
        return await asyncio.gather(*(main.cached(('same',), load) for _ in range(5)))
    assert asyncio.run(run()) == [['row']] * 5 and len(calls) == 1


# Decoration
def test_decorate_writes_a_readable_summary_without_changing_raw():
    row = normalize(dict(index='fiveeyes_ids', _time='1', engine='suricata', ids_action='Drop', gid='1', sid='1000101', proto='TCP', priority='1', _raw='RAW',
                         signature='CUSTOM WEB SQLi - OR/AND tautology', src_ip='10.10.10.100', src_port='5', dest_ip='192.168.20.10', dest_port='80'))
    shown = analytics.decorate(row)
    assert shown['_raw'] == 'RAW' and shown['action_label'] == 'Drop 판정' and 'Inline' in shown['action_hint'] and shown['service'] == 'http'
    assert shown['iface_label'] == 'DMZ(OPT1) · em1' and shown['src_label'] == 'Kali'
    assert shown['summary'] == 'Suricata 내부 IPS Drop 판정 · CUSTOM WEB SQLi - OR/AND tautology · Kali 10.10.10.100 → Victim:80'


def test_decorate_marks_nat_rows_and_attaches_estimate_only_when_matched():
    row = normalize(dict(index='fiveeyes_ids', _time='1000', engine='suricata', ids_action='alert', gid='1', sid='1000101', proto='TCP', _raw='x', signature='s',
                         src_ip='192.168.20.1', src_port='40000', dest_ip='192.168.20.10', dest_port='80'))
    assert analytics.decorate(row)['src_label'] == '출발지 불명(NAT 변환됨)' and analytics.decorate(row)['estimate'] is None
    estimate = analytics.nat_estimates([HIDDEN, alert('snort', 1000, '10.10.10.100', '10.10.10.128')])
    assert analytics.decorate(row, estimate)['estimate']['label'] == '추정: Kali (교차 매칭)'
    assert analytics.decorate(dict(row, sid='9'), estimate)['estimate'] is None


def test_events_parsed_view_keeps_the_live_rows(live_client):
    def handler(request):
        spl = sent_search(request)['search'][0]
        rows = [] if 'head 5001' in spl else [dict(epoch='5', index='fiveeyes_fw', _raw=V4_UDP_BLOCK, n_src='192.168.30.130', n_dst='100.100.100.100', n_dport='53', n_action='block', n_iface='em2', attacker_id='other')]
        return httpx.Response(200, text=jsonl(rows))
    splunk(handler)
    body = live_client.get('/api/events', params=dict(view='parsed', source='fiveeyes_fw'), headers=AUTH).json()
    row = body['rows'][0]
    assert body['mode'] == 'live' and row['service'] == 'dns' and row['iface_label'] == 'LAN(관리) · em2' and row['_time'] == '5'
    assert row['summary'] == '방화벽 block · Windows 시연 브라우저(LAN) 192.168.30.130 → 100.100.100.100:53'


# P1 additions: values the approved screen design needs.
def test_total_events_and_percent_change():
    rows, before = [fw_row(count='30'), cube_row(count='10')], [fw_row(count='8')]
    result = analytics.kpi(rows, before, Filters(), analytics.nat_estimates([]))
    assert result['total_events']['value'] == 40 and result['total_events']['previous'] == 8 and result['total_events']['delta_pct'] == 400.0
    assert analytics.kpi(rows, [], Filters(), analytics.nat_estimates([]))['total_events']['delta_pct'] is None


def test_fw_block_card_shows_victim_targeted_share():
    rows = [fw_row(to_victim='0', count='7687'), fw_row(to_victim='1', count='30'), fw_row(to_victim='1', n_action='pass', count='5')]
    card = analytics.kpi(rows, [], Filters(), analytics.nat_estimates([]))['cards']['fw_block']
    assert card['value'] == 7717 and card['victim_targeted'] == 30


def test_suricata_action_split_keeps_every_action_and_never_says_blocked():
    rows = [cube_row(n_action='Drop', count='47'), cube_row(n_action='alert', count='34')]
    split = analytics.kpi(rows, [], Filters(), analytics.nat_estimates([]))['suricata_actions']
    assert [(s['action'], s['label'], s['count']) for s in split] == [('Drop', 'Drop 판정', 47), ('wDrop', '차단 룰(미차단)', 0), ('alert', '경보만', 34)]


def test_layers_l1_to_l4_and_attacker_scope():
    rows = [fw_row(count='9'), cube_row(n_action='Drop', count='68'), cube_row(engine='snort', n_src='10.10.10.100', src_class='attacker', attacker_id='kali', count='4'),
            cube_row(index='fiveeyes_web', engine='-', status_class='4xx', n_src='10.10.10.100', src_class='attacker', attacker_id='kali', count='3'),
            cube_row(index='fiveeyes_web', engine='-', status_class='2xx', n_src='10.10.10.100', src_class='attacker', attacker_id='kali', count='50')]
    layers = {x['id']: x for x in analytics.funnel(rows, Filters())['layers']}
    assert [layers[k]['count'] for k in ('l1_block', 'l2_snort', 'l3_suricata', 'l3_drop', 'l4_web_error')] == [9, 4, 68, 68, 3]
    assert [x['layer'] for x in analytics.funnel(rows, Filters())['layers']] == ['L1', None, 'L2', 'L2', 'L3']   # Snort 줄은 번호 없음
    dashboard = analytics.funnel(rows, Filters(exclude_snort=True))['layers']                                  # 대시보드: Snort 줄 자체가 없다
    assert [(x['id'], x['layer']) for x in dashboard] == [('l1_block', 'L1'), ('l3_suricata', 'L2'), ('l3_drop', 'L2'), ('l4_web_error', 'L3')]
    kali = {x['id']: x for x in analytics.funnel(rows, Filters(attacker='kali'))['layers']}
    assert kali['l3_suricata']['count'] == 0 and kali['l3_suricata']['unattributed'] == 68 and kali['l4_web_error']['count'] == 3


def test_targets_split_victim_and_wan_address():
    assert normalize(dict(index='fiveeyes_fw', _time='1', _raw=V4_TCP_PASS))['target'] is None
    rows = [fw_row(target='wan_vip', count='98'), cube_row(target='victim', count='132'), cube_row(index='fiveeyes_web', engine='-', target='victim', count='496'), fw_row(target='-', to_victim='0', count='7')]
    result = {t['id']: t for t in analytics.funnel(rows, Filters())['targets']}
    assert result['victim']['ip'] == '192.168.20.10' and result['victim']['count'] == 628 and result['victim']['by_layer'] == {'fw': 0, 'ids': 132, 'web': 496}
    assert result['wan_vip']['ip'] == '10.10.10.128' and result['wan_vip']['count'] == 98 and result['wan_vip']['by_layer']['fw'] == 98
    scoped = {t['id']: t for t in analytics.funnel(rows, Filters(attacker='kali'))['targets']}
    assert scoped['wan_vip']['count'] == 98 and scoped['victim']['count'] == 0


@pytest.mark.parametrize('name,group,color', [
    ('Scan / Recon', 'recon', '#F8FAFC'), ('Protocol Anomaly', 'recon', '#F8FAFC'),
    ('SQL Injection', 'web', '#FACC15'), ('XSS', 'web', '#FACC15'), ('Path Traversal / 민감 파일', 'web', '#FACC15'), ('미분류', 'web', '#FACC15'),
    ('Brute Force', 'auth', '#4ADE80'), ('Exploit (CVE)', 'exploit', '#F43F5E'), ('RFI / Command Injection', 'exploit', '#F43F5E'),
])
def test_threat_type_group_mapping(name, group, color):
    assert RULES.group_of(name).id == group and RULES.group_of(name).color == color


def test_threat_groups_are_exactly_four_and_cover_every_type():
    assert len(RULES.threat_groups) == 4
    assert sorted(t for g in RULES.threat_groups for t in g.types) == sorted(RULES.threat_names)


def test_threat_type_payload_has_group_and_color():
    win = main.Window(0, 3600, 3600, 'x')
    result = analytics.threat_types([cube_row(count='5'), cube_row(threat_type='Brute Force', count='2')], [], Filters(), win)
    assert result['distribution'][0] == dict(type='SQL Injection', count=5, group='web', color='#FACC15')
    assert {g['id']: g['count'] for g in result['groups']} == {'recon': 0, 'web': 5, 'auth': 2, 'exploit': 0}


def test_path_map_has_only_real_paths_and_keeps_nat_apart():
    rows = [cube_row(n_action='Drop', count='68'),
            cube_row(engine='snort', n_src='10.10.10.100', src_class='attacker', attacker_id='kali', count='40'),
            cube_row(engine='snort', n_src='10.10.10.100', src_class='attacker', attacker_id='kali', threat_type='Brute Force', count='0'),
            cube_row(engine='suricata', n_src='192.168.30.130', src_class='known_host', attacker_id='other', count='50'),
            fw_row(n_action='pass', count='5'), fw_row(n_action='block', to_victim='0', count='7687')]
    paths = analytics.funnel(rows, Filters())['paths']
    assert {(p['source'], p['layer'], p['group'], p['count']) for p in paths['ids'] if p['count']} == {('nat_unknown', 'suricata', 'web', 68), ('kali', 'snort', 'web', 40)}
    assert paths['hops'] == [dict(source='kali', label='Kali', layer='fw_pass', count=5)]
    assert paths['not_shown_ids_events'] == 50 and not any(p['source'] == 'artex' for p in paths['ids'])
    assert next(p for p in paths['ids'] if p['source'] == 'nat_unknown')['drop_verdict'] == 68


def test_attacker_top5_uses_attack_evidence_and_keeps_nat_unranked():
    rows = [fw_row(to_victim='0', count='7687'), fw_row(to_victim='1', count='30'), cube_row(engine='snort', n_src='10.10.10.100', src_class='attacker', attacker_id='kali', count='40'),
            fw_row(n_src='192.168.10.100', to_victim='1', count='93'), fw_row(n_src='10.10.10.101', attacker_id='artex', to_victim='1', count='7'),
            cube_row(count='68'), cube_row(index='fiveeyes_web', engine='-', count='239')]
    view = analytics.attackers_view([], [], rows, analytics.nat_estimates([]), 100)['attacker_ips']
    assert [(t['ip'], t['label'], t['count']) for t in view['top']] == [('192.168.10.100', 'Kali · 수동 · 옛 주소', 93), ('10.10.10.100', 'Kali · 수동', 70), ('10.10.10.101', 'Artex · 자동', 7)]
    assert view['top'][1]['by_layer'] == {'fw': 30, 'ids': 40, 'web': 0}
    assert view['nat_row']['ranked'] is False and view['nat_row']['count'] == 307 and view['nat_row']['ips'] == ['192.168.20.1']
    assert '192.168.20.1' not in [t['ip'] for t in view['top']]


def test_timeseries_has_fixed_series_and_zero_buckets():
    win = main.Window(3600, 10800, 3600, 'x')
    rows = [dict(bucket='3600', index='fiveeyes_ids', engine='snort', n_iface='em0', n_action='alert', system_rule='-', attacker_id='kali', threat_type='XSS', n_src='10.10.10.100', count='2'),
            dict(bucket='10800', index='fiveeyes_web', engine='-', n_iface='-', n_action='-', system_rule='-', attacker_id='other', threat_type='-', n_src='192.168.30.130', count='4'),
            dict(bucket='3600', index='fiveeyes_fw', engine='-', n_iface='em0', n_action='block', system_rule='-', attacker_id='kali', threat_type='-', n_src='10.10.10.100', count='6'),
            dict(bucket='3600', index='fiveeyes_fw', engine='-', n_iface='em1', n_action='pass', system_rule='uf', attacker_id='other', threat_type='-', n_src='192.168.20.10', count='9')]
    result = analytics.timeseries(rows, Filters(exclude_system=True), win)
    assert result['detection']['series'] == ['snort', 'suricata', 'apache'] and result['firewall']['series'] == ['pass', 'block']
    assert [b['values'] for b in result['detection']['buckets']] == [dict(snort=2, suricata=0, apache=0), dict(snort=0, suricata=0, apache=0), dict(snort=0, suricata=0, apache=4)]
    assert result['firewall']['buckets'][0]['values'] == {'pass': 0, 'block': 6} and result['firewall']['buckets'][1]['total'] == 0
    assert analytics.timeseries(rows, Filters(exclude_system=False), win)['firewall']['buckets'][0]['values']['pass'] == 9


def test_world_returns_lab_location_only_as_a_marker(live_client):
    body = live_client.get('/api/world', headers=AUTH).json()
    assert body['lab'] == dict(label='FIVE_EYES', lat=37.5665, lon=126.978) and body['points'] == [] and body['status'] == 'sensor_offline'


# Config validation
def write_config(tmp_path, attackers=None, rules=None):
    people = yaml.safe_load((CONFIG_DIR / 'attackers.yaml').read_text(encoding='utf-8'))
    data = yaml.safe_load((CONFIG_DIR / 'rules.yaml').read_text(encoding='utf-8'))
    (attackers or (lambda d: None))(people)
    (rules or (lambda d: None))(data)
    (tmp_path / 'attackers.yaml').write_text(yaml.safe_dump(people, allow_unicode=True), encoding='utf-8')
    (tmp_path / 'rules.yaml').write_text(yaml.safe_dump(data, allow_unicode=True), encoding='utf-8')
    return tmp_path


def test_config_loads_decision_values():
    kali = RULES.attacker('kali')
    assert kali.past_ips[0][0] == '192.168.10.100' and RULES.attacker('artex').mode == 'automated' and kali.mode == 'manual'
    assert RULES.nat_unknown_ips == ('192.168.20.1',)
    assert RULES.interfaces == {'em0': 'WAN', 'em1': 'DMZ(OPT1)', 'em2': 'LAN(관리)', 'em3': 'SIEM(OPT2)'}
    assert load_rules() == RULES


@pytest.mark.parametrize('breaker', [
    dict(attackers=lambda d: d['attackers'][0].update(ip='not-an-ip')),
    dict(attackers=lambda d: d['attackers'][0].update(id='Bad Id"')),
    dict(attackers=lambda d: d['attackers'][1].update(id='artex')),
    dict(attackers=lambda d: d['attackers'][0].update(id='nat_unknown')),
    dict(attackers=lambda d: d['attackers'][1]['past_ips'][0].update(until='2026-10-30T17:05:48')),
    dict(rules=lambda d: d['system_traffic'][0].update(any=['ff02::/999'])),
    dict(rules=lambda d: d['system_traffic'][2].update(dport=[70000])),
    dict(rules=lambda d: d['threat_types'][0].update(patterns=['('])),
    dict(rules=lambda d: d['world'].update(index='x" | delete')),
    dict(rules=lambda d: d.pop('interfaces')),
    dict(rules=lambda d: d['threat_groups'][0]['types'].remove('Scan / Recon')),
    dict(rules=lambda d: d['threat_groups'][1]['types'].append('Scan / Recon')),
    dict(rules=lambda d: d['threat_groups'][0].update(color='white')),
    dict(rules=lambda d: d['world']['lab'].update(lat=200)),
    dict(rules=lambda d: d['world'].pop('lab')),
])
def test_invalid_config_is_rejected_at_startup(tmp_path, breaker):
    with pytest.raises(ConfigError):
        load_rules(write_config(tmp_path, **breaker))


def test_overview_cross_queries_are_untouched():
    query = overview_queries('1h')['ids_cross']
    assert 'by src_ip src_port' in query and 'n_src' not in query


@pytest.mark.parametrize('path', ['/', '/intro', '/console', '/console/events', '/console/attackers/kali'])
def test_client_routes_return_the_page_without_auth(demo_client, path):
    r = demo_client.get(path)
    assert r.status_code == 200 and 'spa-shell' in r.text


@pytest.mark.parametrize('path', ['/api/none', '/assets/none.js', '/login2', '/consolex', '/intro/x', '/console/../etc/passwd', '/.env'])
def test_other_paths_never_return_the_page(demo_client, path):
    r = demo_client.get(path)
    assert r.status_code == 404 and 'spa-shell' not in r.text


def test_filters_lists_only_values_the_api_accepts(demo_client):
    assert demo_client.get('/api/filters').status_code == 401
    body = demo_client.get('/api/filters', headers=AUTH).json()
    assert {a['id'] for a in body['attackers']} == set(RULES.attacker_ids)
    params = [('attacker', body['other_attacker'])] + [('attacker', a['id']) for a in body['attackers']]
    params += [('iface', i['id']) for i in body['interfaces']] + [('engine', e) for e in body['engines']]
    params += [('action', a['id']) for a in body['actions']] + [('type', t) for t in body['types']]
    for key, value in params:
        assert demo_client.get('/api/kpi', params={key: value}, headers=AUTH).status_code == 200, (key, value)


def test_only_assets_are_cached_long_term(demo_client):
    immutable = 'public, max-age=31536000, immutable'
    first = demo_client.get('/assets/app-abc123.js')
    assert first.status_code == 200 and first.headers['cache-control'] == immutable
    again = demo_client.get('/assets/app-abc123.js', headers={'If-None-Match': first.headers['etag']})
    assert again.status_code == 304 and again.headers['cache-control'] == immutable
    for path, headers in (('/', {}), ('/console/events', {}), ('/assets/none.js', {}), ('/api/filters', AUTH), ('/api/filters', {})):
        assert demo_client.get(path, headers=headers).headers['cache-control'] == 'no-store', path


def test_login_failure_does_not_trigger_a_browser_popup(demo_client):
    wrong = {'Authorization': 'Basic ' + base64.b64encode(b'analyst:wrong-password').decode()}
    for headers in ({}, wrong):
        r = demo_client.get('/api/health', headers=headers)
        assert r.status_code == 401 and r.json() == {'detail': 'Dashboard authentication required'}
        assert not r.headers['www-authenticate'].lower().startswith('basic')
    assert demo_client.get('/api/health', headers=AUTH).status_code == 200


@pytest.mark.parametrize('src,dst,dport,proto', [
    ('192.168.30.130', '192.168.20.10', '137', 'udp'),   # aimed at the Victim
    ('192.168.30.130', '10.10.10.128', '137', 'udp'),    # aimed at the WAN address
    ('192.168.30.130', '192.168.30.255', '137', 'tcp'),  # not the name service
    ('10.10.10.100', '192.168.30.255', '137', 'udp'),    # attacker address
    ('192.168.30.130', '10.10.10.129', '137', 'udp'),    # artex's old address
])
def test_netbios_rule_stays_narrow(src, dst, dport, proto):
    assert system_rule_of(src, dst, dport, proto, 'in') is None


def test_responses_are_gzipped_when_large_enough(demo_client):
    big = demo_client.get('/api/overview', headers={**AUTH, 'Accept-Encoding': 'gzip'})
    assert big.headers.get('content-encoding') == 'gzip' and big.json()['mode'] == 'demo'
    assert big.headers['cache-control'] == 'no-store'
    small = demo_client.get('/assets/app-abc123.js', headers={'Accept-Encoding': 'gzip'})
    assert 'content-encoding' not in small.headers and 'immutable' in small.headers['cache-control']


def _web_row(status, method, path, src, attacker='other', n=1, last=100):
    status_class = f'{status[0]}xx' if status != '-' else '-'
    return dict(http_status=status, http_method=method, http_path=path, n_src=src, attacker_id=attacker, status_class=status_class,
                engine='-', n_iface='-', n_action='-', threat_type='-', count=str(n), first_seen=str(last), last_seen=str(last))


def test_web_view_counts_from_rows():
    rows = [_web_row('200', 'GET', '/', '10.10.10.100', 'kali', 5), _web_row('404', 'GET', '/admin', '10.10.10.100', 'kali', 3, 200),
            _web_row('404', 'POST', '/admin', '192.168.20.1', 'nat_unknown', 2, 150), _web_row('-', '-', '-', '-', 'other', 1)]
    view = analytics.web(rows, Filters())
    assert view['total'] == 11 and view['methods'] == ['GET', 'POST', 'unknown']
    table = {r['status']: r for r in view['status_method']}
    assert table['404']['counts'] == {'GET': 3, 'POST': 2, 'unknown': 0} and table['unparsed']['total'] == 1
    assert view['top_uris'][0] == dict(path='/', count=5, errors=0) and view['top_uris'][1] == dict(path='/admin', count=5, errors=5)
    assert [(s['ip'], s['count'], s['last_seen']) for s in view['top_4xx_sources']] == [('10.10.10.100', 3, 200.0), ('192.168.20.1', 2, 150.0)]
    who = {r['label']: r['counts'] for r in view['by_attacker']}
    assert who['Kali'] == {'2xx': 5, '3xx': 0, '4xx': 3, '5xx': 0, 'unparsed': 0} and who['출발지 불명(NAT 변환됨)']['4xx'] == 2


def test_web_view_follows_filters():
    rows = [_web_row('200', 'GET', '/', '10.10.10.100', 'kali', 5), _web_row('404', 'GET', '/x', '10.10.10.101', 'artex', 3)]
    assert analytics.web(rows, Filters(attacker='kali'))['total'] == 5
    assert analytics.web(rows, Filters(src='10.10.10.101'))['total'] == 3
    assert analytics.web(rows, Filters(engine='snort'))['total'] == 0  # A web line has no engine, so it cannot match one.
    assert analytics.web(rows, Filters(exclude_system=True))['total'] == 8


def test_web_api_needs_auth_and_keeps_demo_label(demo_client):
    assert demo_client.get('/api/web').status_code == 401
    body = demo_client.get('/api/web?range=24h', headers=AUTH).json()
    assert body['mode'] == 'DEMO' and body['total'] > 0 and body['top_uris'][0]['path'] == '/login'


def test_filters_lists_every_threat_type_in_one_group(demo_client):
    body = demo_client.get('/api/filters', headers=AUTH).json()
    grouped = [t for g in body['threat_groups'] for t in g['types']]
    assert sorted(grouped) == sorted(body['types'])


def test_firewall_view_is_empty_under_filters_it_cannot_match():
    rows = [dict(n_iface='em0', n_action='block', system_rule='-', n_src='10.10.10.1', src_class='known_host', attacker_id='other', n_dport='80', n_proto='tcp', fw_tracker='1', count='3', first_seen='1', last_seen='2')]
    assert analytics.firewall(rows, Filters())['top_block_sources'][0]['count'] == 3
    for filters in (Filters(type='XSS'), Filters(engine='snort')):
        view = analytics.firewall(rows, filters)
        assert view['top_block_sources'] == [] and view['interfaces'] == [] and view['action_ratio']['all'] == {}


def _cube_row(index, src_class='attacker', attacker='kali', src='10.10.10.100', n=1, **extra):
    return dict(dict(index=index, src_class=src_class, attacker_id=attacker, n_src=src, candidate='0', to_victim='0', fw_direction='-', engine='-', n_action='-',
                     n_iface='-', threat_type='-', system_rule='-', status_class='-', target='-', count=str(n), first_seen='1', last_seen='2'), **extra)


ATTACK_CUBE = [
    _cube_row('fiveeyes_ids', n=24, engine='snort', n_action='alert', threat_type='XSS'),                         # Counts
    _cube_row('fiveeyes_fw', n=3, to_victim='1', fw_direction='in', n_action='pass'),                             # Counts
    _cube_row('fiveeyes_web', n=2, status_class='2xx'),                                                           # Counts
    _cube_row('fiveeyes_fw', n=50, to_victim='0', fw_direction='in', n_action='block'),                           # Kali's own DNS: noise
    _cube_row('fiveeyes_fw', n=9, src_class='known_host', attacker='other', src='192.168.30.130', to_victim='1', fw_direction='in', n_action='pass'),
    _cube_row('fiveeyes_web', n=7, src_class='nat_unknown', attacker='nat_unknown', src='192.168.20.1', status_class='4xx'),
    _cube_row('fiveeyes_web', n=5, src_class='known_host', attacker='other', src='192.168.30.130', status_class='4xx'),
    _cube_row('fiveeyes_web', n=1, status_class='5xx'),                                                           # Counts
    _cube_row('fiveeyes_ids', n=4, src_class='external', attacker='other', src='192.200.0.106', candidate='1', engine='snort', n_action='alert', threat_type='Protocol Anomaly'),
]


def test_attack_attempts_use_one_definition_everywhere():
    estimates = analytics.nat_estimates([])
    card = analytics.kpi(ATTACK_CUBE, [], Filters(), estimates)['cards']['attack_attempts']
    assert card['value'] == 30 and card['by_layer'] == dict(fw=3, ids=24, web=3)
    funnel = analytics.funnel(ATTACK_CUBE, Filters())
    assert next(s for s in funnel['steps'] if s['id'] == 'attack_attempts')['count'] == 30
    assert '방화벽' in card['basis'] and 'IPS' in card['basis'] and '웹' in card['basis']
    top = analytics.attacker_ip_top(ATTACK_CUBE)['top']
    assert [(t['ip'], t['count'], t['by_layer']) for t in top] == [('10.10.10.100', 30, dict(fw=3, ids=24, web=3))]


def test_active_ip_needs_an_attack_event():
    only_noise = [_cube_row('fiveeyes_fw', n=50, to_victim='0', fw_direction='in', n_action='block')]
    assert analytics.active_ips(only_noise) == set()
    assert analytics.active_ips(ATTACK_CUBE) == {'10.10.10.100'}


def test_l4_counts_every_source_and_says_so():
    layer = next(l for l in analytics.funnel(ATTACK_CUBE, Filters())['layers'] if l['id'] == 'l4_web_error')
    assert layer['count'] == 13 and layer['by_source'] == dict(attacker=1, nat_unknown=7, other=5) and '전체 출발지' in layer['label']
    scoped = next(l for l in analytics.funnel(ATTACK_CUBE, Filters(attacker='kali'))['layers'] if l['id'] == 'l4_web_error')
    assert scoped['count'] == 1 and scoped['by_source'] == dict(attacker=1, nat_unknown=0, other=0)


def test_attack_focus_rule_in_python_and_spl():
    keep = [_cube_row('fiveeyes_ids', src_class='nat_unknown', attacker='nat_unknown', src='192.168.20.1'), ATTACK_CUBE[1], ATTACK_CUBE[2]]
    drop = [ATTACK_CUBE[3], ATTACK_CUBE[4], ATTACK_CUBE[5], ATTACK_CUBE[6]]
    assert all(analytics.is_attack_related(r) for r in keep) and not any(analytics.is_attack_related(r) for r in drop)
    query = event_query('all', '', 20, 0, Filters(exclude_system=True), True, True)
    assert 'index="fiveeyes_ids" OR ((src_class="attacker"' in query and 'to_victim=1' in query
    assert query.index('index="fiveeyes_ids" OR ((src_class') < query.index('sort 0 -_time')
    assert 'to_victim=1' not in event_query('all', '', 20, 0, Filters(exclude_system=True), True, False).split('NORMALIZE')[0].split('sort 0')[1]


def test_events_focus_is_validated_and_keeps_only_attack_rows(demo_client):
    assert demo_client.get('/api/events?focus=bad', headers=AUTH).status_code == 422
    rows = demo_client.get('/api/events?focus=attack&limit=100', headers=AUTH).json()['rows']
    assert rows and all(analytics.is_attack_related(r) for r in rows)


def test_artex_old_address_counts_only_until_its_end():
    until = RULES.attacker('artex').past_ips[0][1]
    assert RULES.attacker('artex').past_ips[0][0] == '10.10.10.129'
    assert classify_source('10.10.10.129', until) == ('artex', 'attacker')
    assert classify_source('10.10.10.129', until + 1)[0] != 'artex'


@pytest.mark.parametrize('dst,dport,proto,action,rule', [
    ('23.214.168.124', '80', 'tcp', 'block', 'windows_web_external'),
    ('23.55.179.14', '443', 'tcp', 'block', 'windows_web_external'),
    ('23.214.168.124', '80', 'tcp', 'pass', None),      # Only blocks are hidden
    ('23.214.168.124', '80', 'tcp', None, None),
    ('192.168.20.10', '80', 'tcp', 'block', None),      # Demo traffic to the Victim
    ('10.10.10.128', '80', 'tcp', 'block', None),       # The WAN address
    ('23.214.168.124', '8080', 'tcp', 'block', None),
    ('23.214.168.124', '80', 'udp', 'block', None),
])
def test_windows_external_web_rule_only_hides_external_blocks(dst, dport, proto, action, rule):
    assert system_rule_of('192.168.30.130', dst, dport, proto, 'in', action) == rule


def test_windows_external_web_rule_keeps_other_sources_and_attackers():
    assert system_rule_of('192.168.30.131', '23.214.168.124', '80', 'tcp', 'in', 'block') is None
    assert system_rule_of('192.168.30.130', '10.10.10.100', '80', 'tcp', 'in', 'block') is None
    assert system_rule_of('10.10.10.100', '23.214.168.124', '80', 'tcp', 'in', 'block') is None


def test_action_condition_reaches_the_spl_rule():
    query = cube_query('fw_cube')
    rule = query[query.index('"windows_web_external"') - 400:query.index('"windows_web_external"')]
    assert 'n_action="block"' in rule
    assert query.index('n_action=case(') < query.index('eval system_rule=')


def _ids_event(src, dst, sport, dport, signature, attacker='other', epoch='1793757000', **extra):
    return dict(dict(index='fiveeyes_ids', engine='snort', _time=epoch, n_src=src, n_dst=dst, n_sport=sport, n_dport=dport, signature=signature, attacker_id=attacker, n_action='alert', sid='3', threat_type='미분류'), **extra)


def test_reply_alert_shows_the_other_side_as_actor():
    row = analytics.decorate(_ids_event('192.200.0.106', '10.10.10.101', '80', '58756', '(http_inspect) NO CONTENT-LENGTH'))
    assert row['actor']['label'] == 'Artex' and row['actor']['ip'] == '10.10.10.101' and row['actor']['server'] == '192.200.0.106' and row['actor']['service'] == 'http'
    assert '응답 방향' in row['summary'] and 'Artex 10.10.10.101' in row['summary'] and row['n_src'] == '192.200.0.106'


def test_many_404_from_the_victim_counts_as_reply_whatever_the_port():
    row = analytics.decorate(_ids_event('192.168.20.10', '10.10.10.100', '4444', '5555', 'CUSTOM WEB URL Enumeration - many 404 responses'))
    assert row['actor']['label'] == 'Kali'
    hidden = analytics.decorate(_ids_event('192.168.20.10', '192.168.20.1', '80', '40000', 'CUSTOM WEB URL Enumeration - many 404 responses'))
    assert hidden['actor']['label'] == '출발지 불명(NAT 변환됨)'


def test_reply_label_uses_an_old_address_only_inside_its_period():
    until = RULES.attacker('artex').past_ips[0][1]
    inside = analytics.decorate(_ids_event('192.200.0.106', '10.10.10.129', '80', '58756', 'x', epoch=str(until)))
    after = analytics.decorate(_ids_event('192.200.0.106', '10.10.10.129', '80', '58756', 'x', epoch=str(until + 1)))
    assert inside['actor']['label'] == 'Artex' and after['actor']['label'] != 'Artex'


@pytest.mark.parametrize('event', [
    _ids_event('10.10.10.100', '192.168.20.10', '80', '40000', 'CUSTOM WEB SQLi', attacker='kali'),   # An attacker's own source port
    _ids_event('192.168.30.130', '192.168.20.10', '50000', '80', 'CUSTOM WEB SQLi'),                  # Normal request direction
    _ids_event('192.200.0.106', '91.189.91.85', '80', '50000', 'x'),                                  # Destination outside the LAB
    dict(_ids_event('192.200.0.106', '10.10.10.101', '80', '50000', 'x'), index='fiveeyes_fw'),       # Not an IDS alert
])
def test_ordinary_events_have_no_actor(event):
    assert analytics.decorate(event)['actor'] is None


def test_log4j_on_the_forwarder_path_is_flagged_false_positive():
    fp = normalize(dict(index='fiveeyes_ids', _time='1793757000', engine='suricata', ids_action='alert', src_ip='192.168.20.10', dest_ip='192.168.10.10', src_port='50000', dest_port='9997', signature='ET EXPLOIT Apache log4j RCE Attempt', sid='2034649', gid='1'))
    other = normalize(dict(index='fiveeyes_ids', _time='1793757000', engine='suricata', ids_action='alert', src_ip='10.10.10.100', dest_ip='192.168.20.10', src_port='50000', dest_port='80', signature='ET EXPLOIT Apache log4j RCE Attempt', sid='2034649', gid='1'))
    assert fp['fp'] == 1 and other['fp'] == 0


def test_no_internal_key_in_user_facing_text():
    rows = [_web_row('200', 'GET', '/', '10.10.10.100', 'kali', 5)]
    funnel = analytics.funnel(rows, Filters(attacker='kali'))
    texts = [funnel['note']] + [x['basis'] for x in funnel['steps'] + funnel['layers']] + [x['label'] for x in funnel['steps'] + funnel['layers']] + list(analytics.KPI_BASIS.values())
    for word in ('unattributed', 'nat_unknown', 'src_class', 'attacker_id', 'wan_vip', 'n_src', 'fw_tracker'):
        assert not any(word in t for t in texts), word


@pytest.mark.parametrize('query', ['src=abc', 'attacker=x', 'iface=x', 'engine=x', 'action=x', 'type=x', 'earliest=1', 'earliest=x&latest=y', 'earliest=200&latest=100'])
def test_filter_errors_name_no_parameter(demo_client, query):
    detail = demo_client.get('/api/kpi?' + query, headers=AUTH).json()['detail']
    assert not re.search(r'\b(src|attacker|iface|engine|action|type|earliest|latest)\b', detail), detail


# Web index: only rules.yaml web_sourcetypes reach the dashboard (apache_error lines run 9 hours early, source "[Sat")
WEB_TERM = '(index=fiveeyes_web (sourcetype="access_combined"))'


def test_web_sourcetypes_come_from_config():
    from app.queries import INDEX_TERMS
    assert RULES.web_sourcetypes == ('access_combined',) and INDEX_TERMS['fiveeyes_web'] == WEB_TERM


@pytest.mark.parametrize('breaker', [
    dict(rules=lambda d: d.update(web_sourcetypes=[])),
    dict(rules=lambda d: d.update(web_sourcetypes=['access_combined" OR index=*'])),
    dict(rules=lambda d: d.pop('web_sourcetypes')),
])
def test_invalid_web_sourcetypes_are_rejected(tmp_path, breaker):
    with pytest.raises(ConfigError):
        load_rules(write_config(tmp_path, **breaker))


def every_dashboard_query():
    from app.queries import evidence_query
    queries = [BASE, *overview_queries('1h').values(), feed_query(Filters()), nat_rows_query()]
    queries += [cube_query(name, 300) for name in CUBES]
    queries += [event_query(source, term, 50, 0, Filters(), parsed, attack) for source in ('all', 'fiveeyes_fw', 'fiveeyes_ids', 'fiveeyes_web')
                for term in ('', 'php') for parsed in (False, True) for attack in (False, True)]
    queries.append(evidence_query([('fiveeyes_web', 900000, 'b' * 64), ('fiveeyes_ids', 1000, 'a' * 64)]))
    return queries


def test_every_web_search_reads_the_access_log_only():
    queries = every_dashboard_query()
    web = [q for q in queries if 'fiveeyes_web' in q]
    assert len(web) > 20
    for query in web:
        assert query.count('index=fiveeyes_web') == query.count('index=fiveeyes_web (sourcetype="access_combined")'), query[:200]
    assert event_query('fiveeyes_web', '', 50, 0).startswith('search ' + WEB_TERM + SNORT_DEDUP + EXTRACT)
    assert overview_queries('1h')['http'].startswith('search ' + WEB_TERM + EXTRACT)


def test_excluded_web_query_counts_the_rest_by_sourcetype():
    from app.queries import web_excluded_query
    assert web_excluded_query() == ('search index=fiveeyes_web NOT (sourcetype="access_combined")'
                                    ' | stats count min(_time) as first_seen max(_time) as last_seen by sourcetype')


def apache_error_row(**kw):
    return dict(dict(index='fiveeyes_web', sourcetype='apache_error', _time='1794000667',
                     _raw="[Sat Nov 07 04:51:07.843003 2026] [php:error] [pid 27:tid 27] [client 10.10.10.101:55326] script not found"), **kw)


def test_python_side_drops_other_web_sourcetypes_like_the_search():
    access = normalize(dict(index='fiveeyes_web', sourcetype='access_combined', _time='1794000667', http_status='404', http_method='GET',
                            _raw='10.10.10.101 - - [07/Nov/2026:13:51:07 +0900] "GET /phpinfo.php HTTP/1.1" 404 196'))
    error = normalize(apache_error_row())
    assert error['n_src'] == '[Sat' and error['src_class'] == 'unknown'
    for name in ('cube', 'web_cube', 'event_ts', 'attacker_minutes'):
        rows = group_rows(name, [access, error], 300)
        assert sum(int(r['count']) for r in rows) == 1, name
        assert all(r.get('n_src') != '[Sat' for r in rows)


def test_demo_web_rows_are_access_log_rows():
    from app.demo import raw_demo_events
    web = [r for r in raw_demo_events(int(time.time()), 3600) if r['index'] == 'fiveeyes_web']
    assert web and {r['sourcetype'] for r in web} == {'access_combined'}


def test_excluded_web_summary():
    summary = analytics.excluded_web([dict(sourcetype='apache_error', count='130')])
    assert summary == dict(total=130, sourcetypes=[dict(sourcetype='apache_error', count=130)],
                           text='130건(apache_error, 시간대 설정 오류로 시각이 9시간 이름)',      # 일일 보고서의 줄: 그대로
                           short_text='130건(apache_error)', reason='apache_error: 시간대 설정 오류로 시각이 9시간 이름', error=None)   # 화면: 짧은 줄 + 툴팁
    assert analytics.excluded_web([]) == dict(total=0, sourcetypes=[], text=None, short_text=None, reason=None, error=None)
    assert analytics.excluded_web(None, '조회 시간 초과')['text'] == '확인 실패 (조회 시간 초과)'
    assert analytics.excluded_web(None, '조회 시간 초과')['short_text'] == '확인 실패 (조회 시간 초과)'


def test_data_quality_shows_excluded_web_lines(live_client):
    seen = []
    def handler(request):
        spl = sent_search(request)['search'][0]
        seen.append(spl)
        if spl.startswith('search index=fiveeyes_web NOT '):
            return httpx.Response(200, text=jsonl([dict(sourcetype='apache_error', count='130', first_seen='1794000667', last_seen='1794002540')]))
        return httpx.Response(200, text=jsonl([]))
    splunk(handler)
    body = live_client.get('/api/data-quality', headers=AUTH).json()
    assert body['excluded_web']['total'] == 130 and 'apache_error' in body['excluded_web']['text'] and '9시간' in body['excluded_web']['text']
    assert len(seen) == 3


def test_data_quality_survives_a_failed_excluded_count(live_client):
    def handler(request):
        if sent_search(request)['search'][0].startswith('search index=fiveeyes_web NOT '):
            return httpx.Response(500)
        return httpx.Response(200, text=jsonl([]))
    splunk(handler)
    r = live_client.get('/api/data-quality', headers=AUTH)
    assert r.status_code == 200 and r.json()['excluded_web']['error'] and r.json()['excluded_web']['text'].startswith('확인 실패')


def test_demo_data_quality_has_no_excluded_web(demo_client):
    assert demo_client.get('/api/data-quality', headers=AUTH).json()['excluded_web'] == dict(total=0, sourcetypes=[], text=None, short_text=None, reason=None, error=None)


# P7-1 stage 4 commit B: the IDS engine notices left out of the counts get their own line, and a failure costs only that line.
def test_data_quality_counts_the_ids_engine_notices(live_client):
    def handler(request):
        spl = sent_search(request)['search'][0]
        if spl.endswith('| where isnull(sid) | stats count min(_time) as first_seen max(_time) as last_seen by sourcetype'):
            return httpx.Response(200, text=jsonl([dict(sourcetype='suricata:syslog', count='4', first_seen='1793955474', last_seen='1794450890'),
                                                   dict(sourcetype='snort:syslog', count='5', first_seen='1793955474', last_seen='1794459553')]))
        return httpx.Response(200, text=jsonl([]))
    splunk(handler)
    body = live_client.get('/api/data-quality', headers=AUTH).json()
    assert body['excluded_ids']['total'] == 9 and body['excluded_ids']['text'] == '9건 제외'


def test_data_quality_survives_a_failed_notice_count(live_client):
    def handler(request):
        if sent_search(request)['search'][0].endswith('by sourcetype') and 'isnull(sid)' in sent_search(request)['search'][0]:
            return httpx.Response(500)
        return httpx.Response(200, text=jsonl([]))
    splunk(handler)
    r = live_client.get('/api/data-quality', headers=AUTH)
    assert r.status_code == 200 and r.json()['excluded_ids']['text'].startswith('확인 실패')
