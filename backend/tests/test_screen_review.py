"""화면 점검 지적 반영(12/3), 항목별 시험. 실습망 주소는 설정과 기존 시험 도우미에서 읽어 쓴다."""
import dataclasses

import pytest
import yaml

from app import analytics, settings_rules
from app.queries import Filters, group_rows
from app.settings_rules import RULES, ConfigError, load_rules
from test_daily_report import ARTEX, KALI, START, VICTIM, WINDOWS, ids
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


def test_rule_names_come_from_the_config_and_none_is_filled_in_yet(monkeypatch):
    assert RULES.fw_rule_names == {}
    rows = group_rows('fw_cube', day_events())
    assert [(r['tracker'], r['name'], r['count']) for r in analytics.firewall(rows, Filters())['top_rules']] == [('1000000103', None, 9), ('1000000104', None, 6)]
    monkeypatch.setattr(analytics, 'RULES', dataclasses.replace(RULES, fw_rule_names={'1000000104': '시험 규칙'}))
    assert [(r['tracker'], r['name']) for r in analytics.firewall(rows, Filters())['top_rules']] == [('1000000103', None), ('1000000104', '시험 규칙')]


def test_rule_names_are_read_and_checked(tmp_path):
    names = {'1000000104': ' 시험 규칙 ', 77: '숫자 키', '1000000103': '', '1000000105': None}
    assert load_rules(with_rules(tmp_path, lambda d: d.update(firewall_rule_names=names))).fw_rule_names == {'1000000104': '시험 규칙', '77': '숫자 키'}
    assert load_rules(with_rules(tmp_path, lambda d: d.pop('firewall_rule_names'))).fw_rule_names == {}
    assert load_rules(with_rules(tmp_path, lambda d: d.update(firewall_rule_names=None))).fw_rule_names == {}


@pytest.mark.parametrize('names', [{'em0': '이름'}, {'12 34': '이름'}, {'1000000104': 'x' * 81}, {'1000000104': ['이름']}, {'1000000104': {'name': '이름'}}, ['1000000104'], '이름'])
def test_bad_rule_names_are_refused(tmp_path, names):
    with pytest.raises(ConfigError):
        load_rules(with_rules(tmp_path, lambda d: d.update(firewall_rule_names=names)))
