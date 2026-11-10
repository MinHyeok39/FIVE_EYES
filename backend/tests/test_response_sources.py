"""Stage 6: reply alerts and traffic outside the lab are not listed as other sources, and a reply alert is credited to the other side."""
from app import analytics
from app.queries import CUBES, NORMALIZE, Filters, group_rows
from app.settings_rules import IDS_OUTSIDE, IDS_SERVER_RESPONSE, UNVERIFIED
from test_daily_report import ARTEX, KALI, OUTSIDE_SERVER, START, VICTIM, WAN, WINDOWS, fw, ids, web

MANY404 = 'CUSTOM WEB URL Enumeration - many 404 responses'
OLD_ARTEX, OLD_UNTIL = '10.10.10.129', 1793757493  # 2026-11-04 10:58:13 KST


def day_events():
    """A small 11/07: Artex attacks, the Victim's and the WAN address's replies, outside traffic, the WAN reply blocks."""
    events = [ids(START + i, '1000101', 'CUSTOM WEB SQLi', ARTEX, VICTIM) for i in range(5)]
    events += [ids(START + 10 + i, '1000602', MANY404, VICTIM, ARTEX, sport='41000') for i in range(7)]
    events += [ids(START + 20 + i, '1201', 'GPL WEB_SERVER 403 Forbidden', WAN, ARTEX, sport='80', engine='snort') for i in range(3)]
    events += [ids(START + 30 + i, '3', '(http_inspect) NO CONTENT-LENGTH', OUTSIDE_SERVER, ARTEX, sport='80', gid='120', engine='snort') for i in range(4)]
    events += [fw(START + 40 + i, WAN, ARTEX, action='block', dport='47900', direction='out') for i in range(6)]
    events += [fw(START + 50 + i, '203.0.113.9', VICTIM) for i in range(2)] + [web(START + 60, KALI)]
    return events


def test_reply_alert_names_its_other_side():
    reply = ids(START, '1000602', MANY404, VICTIM, ARTEX, sport='41000')
    assert (reply['ids_scope'], reply['ids_peer'], reply['ids_peer_id']) == (IDS_SERVER_RESPONSE, ARTEX, 'artex')
    for event in (ids(START, '1000101', 'CUSTOM WEB SQLi', ARTEX, VICTIM), ids(START, '3', 'x', OUTSIDE_SERVER, ARTEX, sport='80', gid='120')):
        assert event['ids_peer'] is None and event['ids_peer_id'] is None
    # An old address counts as the attacker only until its end, as everywhere else.
    assert ids(OLD_UNTIL, '1201', '403 Forbidden', VICTIM, OLD_ARTEX, sport='80')['ids_peer_id'] == 'artex'
    assert ids(OLD_UNTIL + 1, '1201', '403 Forbidden', VICTIM, OLD_ARTEX, sport='80')['ids_peer_id'] == UNVERIFIED


def test_reply_peer_spl_reads_the_destination_with_the_same_attacker_rule():
    assert ' | eval ids_peer=if(ids_scope="server_response",n_dst,null()), ids_peer_id=if(ids_scope="server_response",case(' in NORMALIZE
    peer = NORMALIZE.split(' | eval ids_peer=')[1]
    assert f'n_dst="{ARTEX}","artex"' in peer and f'n_dst="{OLD_ARTEX}" AND _time<=' in peer and 'n_src=' not in peer.split(' | ')[0]
    assert NORMALIZE.index(' | eval ids_scope=') < NORMALIZE.index(' | eval ids_peer=')


def test_other_sources_leave_out_replies_and_outside_traffic_and_count_them():
    cube = group_rows('cube', day_events())
    view = analytics.attackers_view([], [], cube, dict(rows=[], nat_total=0, ambiguous=0, unmatched=0, truncated=False), START + 3600)
    listed = {s['ip']: s['count'] for s in view['other_sources']}
    # The WAN address keeps its own firewall blocks; its reply alerts, the Victim's replies and the outside server are not listed.
    assert listed == {WAN: 6, '203.0.113.9': 2}
    assert view['other_sources_left_out'] == dict(outside=4, server_response=10, reply_block=0)


def test_dashboard_counts_are_the_same_with_the_split():
    # Same source, type and action as the many-404 replies; only ids_scope tells them apart.
    events = day_events() + [ids(START + 80 + i, '2009', 'ET SCAN something', VICTIM, ARTEX, sport='41000') for i in range(2)]
    split = group_rows('cube', events)
    merged = group_rows('cube', [dict(e, ids_scope=None) for e in events])
    assert len(split) > len(merged)
    f = Filters(exclude_system=True)
    estimates = dict(rows=[], nat_total=0, ambiguous=0, unmatched=0, truncated=False)
    assert analytics.kpi(split, split, f, estimates) == analytics.kpi(merged, merged, f, estimates)
    assert analytics.funnel(split, f) == analytics.funnel(merged, f)
    assert analytics.data_quality(split, []) == analytics.data_quality(merged, [])
    assert analytics.attacker_ip_top(split) == analytics.attacker_ip_top(merged)
    a = analytics.attackers_view([], [], split, estimates, START)
    b = analytics.attackers_view([], [], merged, estimates, START)
    assert a['profiles'] == b['profiles'] and a['attacker_ips'] == b['attacker_ips'] and a['nat_unknown'] == b['nat_unknown']


def test_signature_table_credits_a_reply_to_the_other_side():
    events = day_events() + [ids(START + 70, '2210054', 'SURICATA STREAM reassembly', VICTIM, WINDOWS, sport='80')]
    table = group_rows('sid_table', events)
    sigs = {s['sid']: s['attackers'] for s in analytics.signature_groups(analytics.select(table, Filters()))}
    assert sigs['1000602'] == {'응답 기반 · 상대 Artex': 7} and sigs['1201'] == {'응답 기반 · 상대 Artex': 3}
    assert sigs['2210054'] == {'응답 기반 · 상대 Windows 시연 브라우저(LAN)': 1}
    assert sigs['1000101'] == {'Artex': 5} and sigs['3'] == {'기타': 4}
