"""발표 캡처 수치 정리(12/2): 시스템 트래픽 규칙 둘, FW2 라벨, SSRF·SSTI 유형, 공격자 현황의 경보 출발지 나눔.
주소는 rules.yaml·attackers.yaml에 적힌 실습망 값을 설정에서 읽어 쓴다."""
import pytest

from app import analytics
from app.queries import Filters, NORMALIZE
from app.settings_rules import NAT_UNKNOWN, OTHER, RULES, classify_source, classify_threat, system_rule_of

FW2 = next(ip for ip, label in RULES.known_hosts.items() if label == '내부 방화벽(FW2)')
ARTEX = RULES.attacker('artex').ip
ROOT = '198.41.0.4'            # a.root-servers.net


def test_fw2_is_a_known_host_and_its_udp_dns_is_system_traffic():
    assert classify_source(FW2, 0) == (OTHER, 'known_host')
    assert system_rule_of(FW2, ROOT, '53', 'udp', 'in', 'block') == 'fw2_dns'
    assert system_rule_of(FW2, ROOT, '53', 'tcp', 'in', 'block') is None          # 53/udp만
    assert system_rule_of(FW2, ROOT, '443', 'udp', 'in', 'block') is None
    assert system_rule_of(RULES.siem, ROOT, '53', 'udp', 'in', 'block') is None    # 다른 출발지
    assert system_rule_of(FW2, ARTEX, '53', 'udp', 'in', 'block') is None          # 공격자 주소가 관련되면 제외하지 않는다


@pytest.mark.parametrize('dport', ['137', '138'])
def test_netbios_broadcasts_are_system_traffic_whoever_sends_them(dport):
    for src, dst in ((next(ip for ip, label in RULES.known_hosts.items() if label == 'Windows WAN 시도'), RULES.wan_vip.rsplit('.', 1)[0] + '.255'),
                     (RULES.siem, '255.255.255.255'), (FW2, RULES.victim.rsplit('.', 1)[0] + '.255')):
        assert system_rule_of(src, dst, dport, 'udp', 'in', 'block') == 'netbios_broadcast', (src, dst)
        assert system_rule_of(src, dst, dport, 'tcp', 'in', 'block') is None
    assert system_rule_of(RULES.siem, RULES.victim, dport, 'udp', 'in', 'block') is None       # 한 호스트로 보낸 것은 브로드캐스트가 아니다
    assert system_rule_of(RULES.siem, RULES.wan_vip, dport, 'udp', 'in', 'block') is None
    assert system_rule_of(ARTEX, RULES.wan_vip.rsplit('.', 1)[0] + '.255', dport, 'udp', 'in', 'block') is None   # 공격자 출발


def test_the_reply_packets_blocked_on_their_way_to_an_attacker_stay_visible():
    assert system_rule_of(RULES.wan_vip, ARTEX, '51234', 'tcp', 'out', 'block') is None
    assert RULES.reply_block.sources == (RULES.wan_vip,)


@pytest.mark.parametrize('name,signature', [
    ('SSRF', 'CUSTOM WEB SSRF - cloud metadata address'), ('SSRF', 'CUSTOM WEB SSRF - loopback address in parameter'),
    ('SSRF', 'CUSTOM WEB SSRF - private address or rebinding domain in parameter'), ('SSRF', 'CUSTOM WEB SSRF - dangerous scheme in parameter'),
    ('SSRF', 'CUSTOM WEB SSRF - cloud metadata address (POST)'), ('SSTI', 'CUSTOM WEB Template Injection (SSTI)'),
    ('Path Traversal / 민감 파일', 'GPL WEB_SERVER .htaccess access'), ('Path Traversal / 민감 파일', 'ET WEB_SERVER WEB-PHP phpinfo access'),
    ('미분류', 'GPL WEB_SERVER 403 Forbidden'), ('Protocol Anomaly', 'SURICATA HTTP unable to match response to request'),
    ('미분류', 'ET INFO access to a page'), ('Path Traversal / 민감 파일', 'CUSTOM WEB Sensitive File Access'),
    ('SQL Injection', 'CUSTOM WEB SQLi - UNION SELECT'), ('RFI / Command Injection', 'CUSTOM WEB Command Injection'),
])
def test_ssrf_and_ssti_are_types_of_their_own_and_nothing_else_moves(name, signature):
    assert classify_threat(signature) == name


def test_the_new_types_are_in_every_place_that_reads_the_rules():
    assert RULES.threat_names[-3:] == ('SSRF', 'SSTI', '미분류') or {'SSRF', 'SSTI'} <= set(RULES.threat_names)
    assert RULES.group_of('SSRF').id == RULES.group_of('SQL Injection').id == 'web'            # 경로 맵 묶음
    assert RULES.group_of('SSTI').id == RULES.group_of('RFI / Command Injection').id == 'exploit'
    assert '"SSRF"' in NORMALIZE and '"SSTI"' in NORMALIZE                                      # Splunk 쪽 분류(추이·분포·피드·인트로·일일 보고서가 읽는 threat_type)
    win = type('W', (), dict(earliest=0, latest=3600, span=3600))()
    cube = [dict(index='fiveeyes_ids', engine='suricata', threat_type=t, count=str(n)) for t, n in (('SSRF', 46), ('SSTI', 16), ('미분류', 35))]
    result = analytics.threat_types(cube, [], Filters(), win)
    assert [(d['type'], d['count'], d['group']) for d in result['distribution']] == [('SSRF', 46, 'web'), ('미분류', 35, 'web'), ('SSTI', 16, 'exploit')]


def ids(n, src, attacker_id, **extra):
    return dict(index='fiveeyes_ids', engine='suricata', n_src=src, attacker_id=attacker_id, count=str(n), **extra)


def test_alert_sources_add_up_to_every_alert():
    cube = [ids(736, ARTEX, 'artex'), ids(9, RULES.attacker('kali').ip, 'kali'), ids(18, RULES.victim, OTHER, ids_scope='server_response'),
            dict(index='fiveeyes_web', n_src=ARTEX, attacker_id='artex', count='212'), dict(index='fiveeyes_fw', n_src=FW2, attacker_id=OTHER, count='1402')]
    parts = analytics.alert_sources(cube)
    assert parts['total'] == 763 and parts['attackers'] == {'artex': 736, 'kali': 9} and parts['victim'] == 18 and parts['nat_unknown'] == 0 and parts['other'] == 0
    cube += [ids(4, RULES.nat_unknown_ips[0], NAT_UNKNOWN), ids(2, FW2, OTHER), ids(1, '203.0.113.9', OTHER)]
    parts = analytics.alert_sources(cube)
    assert (parts['nat_unknown'], parts['victim'], parts['other'], parts['total']) == (4, 18, 3, 770)
    assert sum(parts['attackers'].values()) + parts['nat_unknown'] + parts['victim'] + parts['other'] == parts['total']
    assert analytics.alert_sources([])['total'] == 0


def test_tooltips_and_the_daily_report_say_ips_alert_and_the_source_label_keeps_ids_ips():
    from app import daily_report, ticket_labels
    for text in (analytics.ATTACK_BASIS, analytics.KPI_BASIS['active_attacker_ips'], analytics.alert_sources([])['basis'], analytics.attacker_ip_top([])['basis']):
        assert 'IPS 경보' in text and 'IDS 경보' not in text
    source = open(daily_report.__file__, encoding='utf-8').read()
    assert 'IDS 경보' not in source and source.count('IPS 경보') == 10
    assert ticket_labels.INDEX['fiveeyes_ids'] == 'IDS/IPS'                                    # 이벤트 출처 이름은 그대로



# 화면 점검 지적(12/3): SSH 사전 경보 3개(SID 1000890·1000891·1000892)는 Brute Force, 요청 밀수(1000901)와 Suricata HTTP 파서
# 이벤트(2221010)는 Protocol Anomaly. 분류는 시그니처 이름으로 한다(rules.yaml threat_types). 그 밖의 이름은 그대로다.
@pytest.mark.parametrize('name,signature', [
    ('Brute Force', 'CUSTOM PRE-ALERT SSH near threshold'), ('Brute Force', 'CUSTOM PRE-ALERT SSH slow attempts'),
    ('Brute Force', 'CUSTOM PRE-ALERT SSH very slow attempts'),
    ('Protocol Anomaly', 'CUSTOM WEB Request Smuggling - CL + TE coexist'), ('Protocol Anomaly', 'SURICATA HTTP unable to match response to request'),
    ('미분류', 'GPL WEB_SERVER 403 Forbidden'), ('Path Traversal / 민감 파일', 'ET WEB_SERVER /etc/shadow Detected in URI'),
    ('SQL Injection', 'ET WEB_SERVER Possible SQL Injection UNION SELECT in HTTP Request Body'), ('SSRF', 'CUSTOM WEB SSRF - dangerous scheme in parameter'),
])
def test_ssh_pre_alerts_are_brute_force_and_http_parser_events_are_protocol_anomaly(name, signature):
    assert classify_threat(signature) == name


def test_the_two_types_keep_their_groups_and_reach_the_search():
    assert RULES.group_of('Brute Force').id == 'auth' and RULES.group_of('Protocol Anomaly').id == 'recon'
    assert 'PRE-ALERT SSH' in NORMALIZE and 'Request Smuggling' in NORMALIZE and 'HTTP unable to match response to request' in NORMALIZE
    # 7일(12/3 16:31까지) 경보 597건의 이름별 건수로 본 변화: 미분류 35 → 17건(403 Forbidden만 남음).
    week = [('GPL WEB_SERVER 403 Forbidden', 17), ('CUSTOM PRE-ALERT SSH very slow attempts', 11), ('CUSTOM PRE-ALERT SSH near threshold', 4),
            ('CUSTOM PRE-ALERT SSH slow attempts', 1), ('CUSTOM WEB Request Smuggling - CL + TE coexist', 1),
            ('SURICATA HTTP unable to match response to request', 1)]
    counts = {}
    for signature, n in week:
        counts[classify_threat(signature)] = counts.get(classify_threat(signature), 0) + n
    assert counts == {'미분류': 17, 'Brute Force': 16, 'Protocol Anomaly': 2}
