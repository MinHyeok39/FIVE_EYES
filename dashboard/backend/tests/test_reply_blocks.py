"""(나) Blocked reply packets (rules.yaml reply_block): a server's own reply blocked on its way out is named after the other side
and left out of the other sources; every firewall count stays as it is."""
import dataclasses

import pytest
import yaml

from app import analytics, daily_report as dr, queries, settings_rules
from app.queries import CUBES, FW_FIELDS, NORMALIZE, PARSED_TABLE, Filters, group_rows
from app.settings_rules import FW_REPLY_BLOCK, RULES, ConfigError, load_rules, parse_filterlog
from test_daily_report import ARTEX, KALI, START, VICTIM, WAN, WINDOWS, build, by_id, fw, ids, period

GATEWAY = '192.168.30.1'

OLD_ARTEX, OLD_UNTIL = '10.10.10.129', 1793757493  # 2026-11-04 10:58:13 KST
OUTSIDE = '203.0.113.9'
ESTIMATES = dict(rows=[], nat_total=0, ambiguous=0, unmatched=0, truncated=False)


def reply(t=START, dst=ARTEX, **kw):
    """The 11-07 shape: 10.10.10.128:80 -> Artex high port, ACK only, em0 out block, rule 1000000104."""
    return fw(t, kw.pop('src', WAN), dst, **dict(dict(action='block', dport='47900', direction='out', sport='80', flags='A', tracker='1000000104'), **kw))


def test_the_configured_rule():
    rule = RULES.reply_block
    assert (rule.interface, rule.direction, rule.action, rule.proto) == ('em0', 'out', 'block', 'tcp')
    assert rule.sources == (WAN,) and rule.source_ports == ('80', '443') and rule.no_tcp_flags == ('S',)
    assert rule.destinations == ('attacker', 'outside_lab')


@pytest.mark.parametrize('kw', [dict(), dict(sport='443'), dict(flags='PA'), dict(flags='FA'), dict(dst=OUTSIDE), dict(dst=KALI)])
def test_replies_that_match(kw):
    event = reply(**kw)
    assert event['fw_scope'] == FW_REPLY_BLOCK and event['fw_peer'] == kw.get('dst', ARTEX)
    assert event['fw_peer_id'] == {ARTEX: 'artex', KALI: 'kali', OUTSIDE: 'other'}[kw.get('dst', ARTEX)]


@pytest.mark.parametrize('kw', [
    dict(flags='S'), dict(flags='SA'), dict(flags=''),           # a SYN, or flags that cannot be read
    dict(sport='22'), dict(sport='40000'),                       # not a web service port
    dict(iface='em1'), dict(direction='in'), dict(action='pass'),
    dict(proto='udp'),
    dict(dst=VICTIM), dict(dst=WINDOWS), dict(dst='10.10.10.1'),  # inside the lab and not an attacker
    dict(src=VICTIM),                                            # not a configured source
])
def test_everything_else_does_not(kw):
    event = reply(**kw)
    assert event['fw_scope'] is None and event['fw_peer'] is None and event['fw_peer_id'] is None


@pytest.mark.parametrize('src', [ARTEX, KALI, OLD_ARTEX])
def test_an_event_from_an_attacker_never_matches(src, monkeypatch):
    # Even with the attacker's address configured as a source (the config check refuses it; this skips that check).
    monkeypatch.setattr(settings_rules, 'RULES', dataclasses.replace(RULES, reply_block=dataclasses.replace(RULES.reply_block, sources=(WAN, src))))
    for t in (OLD_UNTIL - 10, OLD_UNTIL + 10):
        assert settings_rules.fw_scope_of(parse_filterlog(reply(t, src=src, dst=OUTSIDE)['_raw']), t) is None
    assert settings_rules.fw_scope_of(parse_filterlog(reply(OLD_UNTIL, dst=OUTSIDE)['_raw']), OLD_UNTIL) == FW_REPLY_BLOCK
    # The SPL has the same exemption, read from the attacker list and not from the configured sources.
    spl = queries._fw_scope_spl()
    assert f'NOT (n_src="{ARTEX}" OR n_src="{KALI}" OR n_src="{OLD_ARTEX}"' in spl


def test_an_old_attacker_address_counts_only_until_its_end():
    before, after = reply(OLD_UNTIL, dst=OLD_ARTEX), reply(OLD_UNTIL + 1, dst=OLD_ARTEX)
    assert (before['fw_scope'], before['fw_peer_id']) == (FW_REPLY_BLOCK, 'artex')
    # Afterwards it is an unverified address inside the lab: neither an attacker nor outside.
    assert after['fw_scope'] is None


def test_the_rule_comes_from_the_config(monkeypatch):
    moved = dataclasses.replace(RULES, reply_block=dataclasses.replace(RULES.reply_block, interface='em1', destinations=('outside_lab',)))
    monkeypatch.setattr(settings_rules, 'RULES', moved)
    monkeypatch.setattr(queries, 'RULES', moved)
    at = lambda **kw: settings_rules.fw_scope_of(parse_filterlog(reply(**kw)['_raw']), START)
    assert at() is None and at(iface='em1') is None and at(iface='em1', dst=OUTSIDE) == FW_REPLY_BLOCK
    spl = queries._fw_scope_spl()
    assert 'n_iface="em1"' in spl and 'fw_peer_id="artex"' not in spl and 'NOT (cidrmatch("10.10.10.0/24",n_dst)' in spl


def write_rules(tmp_path, change):
    data = yaml.safe_load((settings_rules.CONFIG_DIR / 'rules.yaml').read_text(encoding='utf-8'))
    change(data['reply_block'])
    (tmp_path / 'attackers.yaml').write_text((settings_rules.CONFIG_DIR / 'attackers.yaml').read_text(encoding='utf-8'), encoding='utf-8')
    (tmp_path / 'rules.yaml').write_text(yaml.safe_dump(data, allow_unicode=True), encoding='utf-8')
    return tmp_path


@pytest.mark.parametrize('change', [
    lambda d: d.update(sources=[WAN, ARTEX]), lambda d: d.update(sources=[OLD_ARTEX]), lambda d: d.update(sources=[]),
    lambda d: d.update(interface='em9'), lambda d: d.update(direction='sideways'), lambda d: d.update(action='drop'),
    lambda d: d.update(proto='icmp'), lambda d: d.update(proto='udp'), lambda d: d.update(source_ports=[]),
    lambda d: d.update(source_ports=[70000]), lambda d: d.update(no_tcp_flags=['SYN']), lambda d: d.update(no_tcp_flags=['X']),
    lambda d: d.update(destinations=[]), lambda d: d.update(destinations=['victim']), lambda d: d.pop('interface'),
])
def test_invalid_reply_block_settings_are_refused(tmp_path, change):
    with pytest.raises(ConfigError):
        load_rules(write_rules(tmp_path, change))


def test_tcp_flags_are_read_from_their_column():
    assert parse_filterlog(reply()['_raw'])['tcpflags'] == 'A'
    v6 = 'filterlog[1]: 1,,,1000000104,em0,match,block,out,6,0x00,0x00000,64,tcp,6,40,fd00::1,2001:db8::9,80,47900,0,PA,1,1,1,,'
    assert parse_filterlog(v6)['tcpflags'] == 'PA'
    assert parse_filterlog(fw(START, WAN, ARTEX, proto='udp')['_raw'])['tcpflags'] is None
    assert '| eval fw_tcpflags=if(fw_proto="tcp",case(fw_ipver="4",mvindex(fw_p,23),fw_ipver="6",mvindex(fw_p,20)),null())' in FW_FIELDS
    assert FW_FIELDS.index('fw_tcpflags') < FW_FIELDS.index('| fields - fw_p fw_csv')


def test_spl_side():
    spl = queries._fw_scope_spl()
    for part in ('index="fiveeyes_fw"', 'n_iface="em0"', 'lower(fw_direction)="out"', 'lower(n_action)="block"', 'n_proto="tcp"',
                 f'(n_src="{WAN}")', '(n_sport="80" OR n_sport="443")', 'NOT match(fw_tcpflags,"[S]")', 'isnotnull(fw_tcpflags)',
                 '(fw_peer_id="artex" OR fw_peer_id="kali")', 'NOT (cidrmatch("10.10.10.0/24",n_dst) OR cidrmatch("192.168.0.0/16",n_dst))'):
        assert part in spl, part
    # fw_peer_id holds the destination's attacker id before the scope reads it, and only the scope's rows keep it.
    first = NORMALIZE.index(' | eval fw_peer_id=if(index="fiveeyes_fw",case(n_dst=')
    assert NORMALIZE.index(' | eval attacker_id=') < first < NORMALIZE.index(' | eval fw_scope=') < NORMALIZE.index(' | eval fw_peer=if(fw_scope="reply_block",n_dst,null()), fw_peer_id=if(fw_scope="reply_block",fw_peer_id,null())')


def test_which_searches_carry_the_scope():
    assert CUBES['cube']['by'].split()[-1] == 'fw_scope' and CUBES['fw_cube']['by'].split()[-3:] == ['fw_scope', 'fw_peer', 'fw_peer_id']
    assert all('fw_scope' not in spec['by'] for name, spec in CUBES.items() if name not in ('cube', 'fw_cube'))
    assert PARSED_TABLE.split()[-2:] == ['fw_scope', 'fw_peer_id']


def day_events():
    """11-07 in small: Artex attacks, the WAN address's blocked replies, its own blocks, and other blocks."""
    events = [fw(START + i, ARTEX, WAN, dport='80') for i in range(4)]
    events += [reply(START + 10 + i) for i in range(5)] + [reply(START + 20, dst=OUTSIDE)]
    events += [fw(START + 30 + i, WAN, ARTEX, action='block', dport='47900', direction='out') for i in range(2)]  # SYN: its own
    events += [fw(START + 40 + i, GATEWAY, VICTIM, dport='22') for i in range(3)]
    events += [ids(START + 50, '1000101', 'CUSTOM WEB SQLi', ARTEX, VICTIM)]
    return events


def test_counts_do_not_move():
    events = day_events()
    split, merged = group_rows('cube', events), group_rows('cube', [dict(e, fw_scope=None) for e in events])
    f = Filters(exclude_system=True)
    now, plain = analytics.kpi(split, split, f, ESTIMATES), analytics.kpi(merged, merged, f, ESTIMATES)
    # 12/3: the FW block card also says how many of its blocks are blocked replies. Every count stays as it is.
    assert now['cards']['fw_block'].pop('reply_blocks') == 6 and plain['cards']['fw_block'].pop('reply_blocks') == 0
    assert now == plain
    assert analytics.funnel(split, f) == analytics.funnel(merged, f)
    assert analytics.data_quality(split, []) == analytics.data_quality(merged, [])
    assert analytics.attacker_ip_top(split) == analytics.attacker_ip_top(merged)
    a, b = analytics.attackers_view([], [], split, ESTIMATES, START), analytics.attackers_view([], [], merged, ESTIMATES, START)
    assert a['profiles'] == b['profiles'] and a['attacker_ips'] == b['attacker_ips'] and a['nat_unknown'] == b['nat_unknown']
    fw_split = group_rows('fw_cube', events)
    fw_merged = group_rows('fw_cube', [dict(e, fw_scope=None, fw_peer=None, fw_peer_id=None) for e in events])
    x, y = analytics.firewall(fw_split, f), analytics.firewall(fw_merged, f)
    for key in ('interfaces', 'action_ratio', 'top_rules'):
        assert x[key] == y[key], key
    # 12/3: a blocked reply's destination port (the client's own port) is left out of the port ranking.
    ports = lambda view: [(p['port'], p['count']) for p in view['top_ports']]
    assert ports(x) == [('80', 4), ('22', 3), ('47900', 2)] and ports(y) == [('47900', 8), ('80', 4), ('22', 3)]
    assert x['reply_blocks'] == dict(blocks=15, reply=6) and y['reply_blocks'] == dict(blocks=15, reply=0)


def test_other_sources_leave_the_blocked_replies_out():
    view = analytics.attackers_view([], [], group_rows('cube', day_events()), ESTIMATES, START + 3600)
    assert {s['ip']: s['count'] for s in view['other_sources']} == {GATEWAY: 3, WAN: 2}
    assert view['other_sources_left_out'] == dict(outside=0, server_response=0, reply_block=6)


def test_firewall_screen_names_the_other_side():
    view = analytics.firewall(group_rows('fw_cube', day_events()), Filters(exclude_system=True))
    top = [(s['ip'], s['label'], s['count'], s.get('reply_block')) for s in view['top_block_sources']]
    assert top == [(WAN, '응답 패킷 차단 · 상대 Artex', 5, True), (ARTEX, 'Artex', 4, None), (GATEWAY, '기타', 3, None),
                   (WAN, '기타', 2, None), (WAN, '응답 패킷 차단 · 상대 기타', 1, True)]
    # An attacker filter selects by source, so the WAN address's replies are not Artex's blocks.
    assert analytics.firewall(group_rows('fw_cube', day_events()), Filters(attacker='artex'))['reply_blocks'] == dict(blocks=4, reply=0)


def test_events_screen_reads_the_way_the_packet_went():
    row = analytics.decorate(reply())
    assert row['src_label'] == '응답 패킷 차단 · 상대 Artex' and 'actor' in row and row['actor'] is None
    assert row['summary'] == f'방화벽 block · 응답 패킷 차단 · 상대 Artex {ARTEX}:47900 (기록 출발지 {WAN}:80)'
    own = analytics.decorate(fw(START, WAN, ARTEX, action='block', dport='47900', direction='out'))
    assert own['src_label'] == '기타' and own['summary'] == f'방화벽 block · 기타 {WAN} → {ARTEX}:47900'
    # The event search returns the scope and the other side for this.
    assert 'fw_scope fw_peer_id' in PARSED_TABLE


def report(day_events, compare_events=()):
    return build(day_events, list(compare_events), period())


def test_daily_report_firewall_sentence():
    fw_section = by_id(report(day_events()), 'fw')
    assert fw_section['text'][1] == '이 중 응답 패킷 차단 6건(상태 없는 응답, 공격 요청 차단 아님).'
    assert fw_section['text'][0].startswith('당일 방화벽 차단은 15건') and '응답 패킷 차단 · 상대 Artex' in fw_section['text'][2]
    # Blocks stay counted.
    assert next(r for r in fw_section['tables'][0]['rows'] if r[0] == '차단(block)')[2] == '15'
    # No sentence on a day without one.
    quiet = by_id(report([e for e in day_events() if e.get('fw_scope') is None]), 'fw')
    assert not any('응답 패킷 차단' in t for t in quiet['text'])


def test_daily_report_block_ranking_keeps_the_reply_apart():
    compare = [fw(START - 86400 + i, WAN, ARTEX, action='block', dport='47900', direction='out') for i in range(2)]
    section = by_id(report(day_events(), compare), 'top_blocks')
    rows = section['tables'][0]['rows']
    assert rows[0][1:] == [f'{WAN} (응답 패킷 차단 · 상대 Artex)', '5', '0', '+5', '신규']
    assert [r[1] for r in rows].count(f'{WAN} (기타)') == 1 and next(r for r in rows if r[1] == f'{WAN} (기타)')[5] != '신규'
    assert section['values']['rows'][0]['key'] == f'{WAN} 응답 패킷 차단'
    assert section['text'][0] == f'당일 1위는 {WAN}(응답 패킷 차단 · 상대 Artex) 5건이다.'
    # New sources are named by address once.
    assert section['text'][1] == f'신규 출발지 3개({WAN}, {ARTEX}, {GATEWAY}).'


def test_daily_report_defines_it():
    line = next(v for k, v in report(day_events())['appendix']['definitions'] if k == '응답 패킷 차단')
    assert line.startswith('WAN · em0에서 나가는 방향(out)으로 block된 SYN 없는 TCP 패킷 중 출발지 10.10.10.128·출발 포트 80·443이고 목적지가 공격자 주소 또는 실습망 밖인 것')
    assert '방화벽 차단 수에는 그대로 들어가고, 출발지가 공격자 주소인 이벤트는 넣지 않는다' in line


def test_unchanged_when_no_event_matches():
    # Same day without the replies: the firewall section and ranking read as before the change.
    events = [e for e in day_events() if e.get('fw_scope') is None]
    section = by_id(report(events), 'top_blocks')
    assert all('응답 패킷 차단' not in r[1] for r in section['tables'][0]['rows'])
    assert all(isinstance(v['key'], str) and ' ' not in v['key'] for v in section['values']['rows'])
    assert analytics.attackers_view([], [], group_rows('cube', events), ESTIMATES, START)['other_sources_left_out']['reply_block'] == 0
