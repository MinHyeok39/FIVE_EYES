"""화면 점검 지적 반영(12/3), 항목별 시험. 실습망 주소는 설정과 기존 시험 도우미에서 읽어 쓴다."""
import pytest

from app import analytics
from app.queries import Filters, group_rows
from app.settings_rules import RULES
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
