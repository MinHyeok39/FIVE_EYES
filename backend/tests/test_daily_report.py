"""Daily SOC report (P6-7): values, windows, failures, collection state, ticket replay and the API. Fake Splunk rows only:
events are normalized and grouped by the same Python code the dashboard uses for DEMO data and parity checks."""
import base64
import json
import re
import time
from datetime import date, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from app import analytics, daily_report as dr, main
from app.queries import CUBES, NORMALIZE, cube_query, group_rows
from app.settings_rules import IDS_OUTSIDE, IDS_SERVER_RESPONSE, KST, RULES, ConfigError, ids_scope_of, load_rules, normalize
from app.tickets import TicketStore

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}
DAY = date(2026, 11, 7)
START = 1793977200  # 2026-11-07 00:00:00 KST
ARTEX, KALI, VICTIM, WAN, WINDOWS = '10.10.10.101', '10.10.10.100', '192.168.20.10', '10.10.10.128', '192.168.30.130'
OUTSIDE_SERVER = '192.200.0.106'
SPAN = 300


def fw(t, src, dst, action='block', dport='80', iface='em0', direction='in', sport='40000', flags='S', proto='tcp', tracker='1000000103'):
    tail = f',0,{flags}' if proto == 'tcp' else ',0'
    raw = f'filterlog[1]: 1,6,,{tracker},{iface},match,{action},{direction},4,0x0,,64,0,0,DF,{6 if proto == "tcp" else 17},{proto},60,{src},{dst},{sport},{dport}{tail}'
    return normalize(dict(index='fiveeyes_fw', _time=str(t), _raw=raw, sourcetype='pfsense:syslog'))


def ids(t, sid, signature, src, dst, sport='40000', dport='80', engine='suricata', gid='1', action='alert', priority='2'):
    return normalize(dict(index='fiveeyes_ids', _time=str(t), sourcetype=f'{engine}:syslog', engine=engine, gid=gid, sid=sid, signature=signature,
                          src_ip=src, src_port=sport, dest_ip=dst, dest_port=dport, ids_action=action, proto='TCP', priority=priority, _raw='x'))


def web(t, src, status='200'):
    return normalize(dict(index='fiveeyes_web', _time=str(t), sourcetype='access_combined', http_status=status, http_method='GET', http_path='/',
                          _raw=f'{src} - - [07/Nov/2026:10:00:00 +0900] "GET / HTTP/1.1" {status} 1'))


def cubes(events, start):
    """The four cube searches of one day, as main.report_rows would return them."""
    inside = [e for e in events if start <= float(e['_time']) < start + 86400]
    return {name: group_rows(name, inside, SPAN if CUBES[name].get('bucketed') else 0) for name in dr.CUBE_NAMES}


def data_for(day_events, compare_events, period, fail=(), excluded=()):
    day, compare = cubes(day_events, period.start), cubes(compare_events, period.compare_start)
    data = {}
    for side, values in (('day', day), ('compare', compare)):
        for name, rows in values.items():
            data[(side, name)] = dr.Result(None, 'Splunk search HTTP 500') if (side, name) in fail else dr.Result(rows)
    data[('day', 'web_excluded')] = dr.Result(None, 'Splunk search HTTP 500') if ('day', 'web_excluded') in fail else dr.Result(list(excluded))
    return data


def period(day=DAY, now=None, as_of=None):
    now = now or START + 3 * 86400
    return dr.make_period(day, now, now - 30 * 86400 + 60, as_of)


EMPTY_RECORDS = dict(tickets=[], history=[])


def build(day_events, compare_events, p=None, records=EMPTY_RECORDS, **kw):
    p = p or period()
    return dr.assemble(p, data_for(day_events, compare_events, p, **kw), records, 30, p.end + 3600, 'analyst', 'abc1234')


def by_id(report, sid):
    return next(s for s in report['sections'] if s['id'] == sid)


def cells(section, label):
    return next(r for r in section['tables'][0]['rows'] if r[0] == label)


# ids_scope: the one new field. It splits sid_table rows only, so no dashboard number moves.
@pytest.mark.parametrize('src,dst,sport,signature,attacker,scope', [
    (OUTSIDE_SERVER, ARTEX, '80', '(http_inspect) NO CONTENT-LENGTH', 'other', IDS_OUTSIDE),       # Artex's web traffic outside the lab
    (ARTEX, OUTSIDE_SERVER, '40000', '(http_inspect) x', 'artex', IDS_OUTSIDE),
    (VICTIM, ARTEX, '80', 'GPL WEB_SERVER 403 Forbidden', 'other', IDS_SERVER_RESPONSE),           # the Victim's reply
    (WAN, ARTEX, '80', 'GPL WEB_SERVER 403 Forbidden', 'other', IDS_SERVER_RESPONSE),              # seen before NAT
    (VICTIM, ARTEX, '41000', 'CUSTOM WEB URL Enumeration - many 404 responses', 'other', IDS_SERVER_RESPONSE),
    (ARTEX, VICTIM, '41000', 'CUSTOM WEB SQLi', 'artex', None),                                    # an attack request
    (VICTIM, '8.8.8.8', '41000', 'ET DNS', 'other', None),                                         # from the Victim, not a reply
    (None, VICTIM, None, 'x', 'other', None),
])
def test_ids_scope_rule(src, dst, sport, signature, attacker, scope):
    assert ids_scope_of(src, dst, sport, signature, attacker) == scope


def test_ids_scope_is_computed_for_ids_events_only():
    assert ids(1, '3', 'x', OUTSIDE_SERVER, ARTEX, sport='80', gid='120', engine='snort')['ids_scope'] == IDS_OUTSIDE
    assert fw(1, OUTSIDE_SERVER, ARTEX)['ids_scope'] is None and web(1, OUTSIDE_SERVER)['ids_scope'] is None


def test_ids_scope_spl_uses_the_configured_addresses_and_reply_rule():
    assert ' | eval ids_scope=if(index="fiveeyes_ids" AND isnotnull(n_src) AND isnotnull(n_dst),case(' in NORMALIZE
    for part in (f'n_src="{VICTIM}" OR n_src="{WAN}"', f'n_dst="{VICTIM}" OR n_dst="{WAN}"', '"outside"', '"server_response"',
                 'n_sport="80" OR n_sport="443"', 'cidrmatch("10.10.10.0/24",n_dst)', 'match(signature,"many 404")', 'NOT (attacker_id="artex" OR attacker_id="kali")'):
        assert part in NORMALIZE, part
    # The attacker exemption reads attacker_id, which must already exist.
    assert NORMALIZE.index(' | eval attacker_id=') < NORMALIZE.index(' | eval ids_scope=')


def test_only_the_signature_and_main_cubes_group_by_ids_scope():
    # sid_table: the report's Top 5 and the reply label; cube: the attackers screen's other sources (stage 6).
    assert CUBES['sid_table']['by'].split()[-3:] == ['ids_scope', 'ids_peer', 'ids_peer_id'] and CUBES['cube']['by'].split()[-2:] == ['ids_scope', 'fw_scope']
    assert all('ids_scope' not in spec['by'] for name, spec in CUBES.items() if name not in ('sid_table', 'cube'))
    assert all('ids_peer' not in spec['by'] for name, spec in CUBES.items() if name != 'sid_table')
    assert 'by ' + CUBES['sid_table']['by'] in cube_query('sid_table')


def test_detections_screen_is_the_same_with_or_without_the_split():
    # Same source, destination and SID; only the source port makes one a reply, so only ids_scope tells the rows apart.
    events = [ids(START + i, '1201', 'GPL WEB_SERVER 403 Forbidden', VICTIM, ARTEX, sport='80') for i in range(3)]
    events += [ids(START + 10 + i, '1201', 'GPL WEB_SERVER 403 Forbidden', VICTIM, ARTEX, sport='41000') for i in range(2)]
    split = group_rows('sid_table', events)
    merged = group_rows('sid_table', [dict(e, ids_scope=None, ids_peer=None, ids_peer_id=None) for e in events])
    assert len(split) > len(merged)
    win = main.Window(START, START + 86400, 3600, 'k')
    a = analytics.detections(split, [], [], [], dr.FILTERS, win)
    b = analytics.detections(merged, [], [], [], dr.FILTERS, win)
    strip = lambda sigs: [{k: v for k, v in s.items() if k != 'attackers'} for s in sigs]
    assert strip(a['signatures']) == strip(b['signatures'])
    # Stage 6: only the source label of the reply alerts changes, to the other side.
    assert a['signatures'][0]['attackers'] == {'응답 기반 · 상대 Artex': 3, 'Victim': 2} and b['signatures'][0]['attackers'] == {'Victim': 5}


def test_full_rankings_keep_the_dashboard_top_lists():
    events = [fw(START + i, f'10.10.10.{i % 7 + 1}', VICTIM) for i in range(40)]
    rows = group_rows('fw_cube', events)
    view = analytics.firewall(rows, dr.FILTERS)
    assert view['top_block_sources'] == analytics.block_sources(analytics.select(rows, dr.FILTERS))[:analytics.TOP]
    cube = group_rows('cube', [web(START + i, KALI) for i in range(3)] + [web(START + i, '203.0.113.9') for i in range(5)])
    assert analytics.attacker_ip_top(cube)['top'] == analytics.attacker_ip_ranking(cube)[:5]


# Windows: KST midnight, today, limits
def test_a_past_day_is_kst_midnight_to_midnight_and_compares_with_the_day_before():
    p = period()
    assert (p.start, p.end, p.compare_start, p.compare_end) == (START, START + 86400, START - 86400, START)
    assert datetime.fromtimestamp(p.start, KST).isoformat() == '2026-11-07T00:00:00+09:00'
    assert not p.today and p.compare_label == '전일' and p.compare_day == date(2026, 11, 6)


def test_default_day_is_yesterday_in_kst():
    # 2026-11-08 00:30 KST is still 11-07 in UTC; the report goes by KST.
    assert dr.default_day(START + 86400 + 1800) == DAY
    assert dr.default_day(START + 86400 - 1) == date(2026, 11, 6)


def test_today_is_cut_at_as_of_and_so_is_the_day_before():
    now = START + 14 * 3600 + 30
    p = period(DAY, now=now)
    assert p.today and (p.start, p.end) == (START, now) and (p.compare_start, p.compare_end) == (START - 86400, now - 86400)
    assert p.compare_label == '전일 동시간대'
    fixed = period(DAY, now=now, as_of=now - 120)
    assert (fixed.end, fixed.compare_end) == (now - 120, now - 120 - 86400)


@pytest.mark.parametrize('as_of', [START, START - 5, START + 14 * 3600 + 31])
def test_as_of_outside_today_is_refused(as_of):
    with pytest.raises(dr.ReportError) as error:
        period(DAY, now=START + 14 * 3600 + 30, as_of=as_of)
    assert error.value.status == 422


def test_as_of_is_ignored_for_a_past_day():
    assert period(DAY, as_of=START + 5).end == START + 86400


def test_future_day_and_a_day_past_the_lookback_are_refused():
    now = START + 3 * 86400
    with pytest.raises(dr.ReportError, match='미래'):
        period(date(2026, 11, 11), now=now)
    # The previous day must start inside what the role may search (30 days, less the margin).
    oldest = date(2026, 11, 10) - timedelta(days=28)
    period(oldest, now=now)
    with pytest.raises(dr.ReportError, match='30일'):
        period(oldest - timedelta(days=1), now=now)


def test_fetch_sends_kst_midnight_epochs_and_5_minute_buckets_for_gaps():
    import asyncio
    calls = []
    async def load(name, earliest, latest, span):
        calls.append((name, earliest, latest, span))
        return []
    asyncio.run(dr.fetch(load, period()))
    assert sorted(calls) == sorted([(n, START, START + 86400, SPAN if n == 'event_ts' else 0) for n in dr.CUBE_NAMES]
                                   + [(n, START - 86400, START, SPAN if n == 'event_ts' else 0) for n in dr.CUBE_NAMES]
                                   + [('web_excluded', START, START + 86400, 0)])


def test_an_event_at_23_59_59_belongs_to_that_day_and_00_00_00_to_the_next():
    events = [fw(START + 86400 - 1, ARTEX, VICTIM), fw(START + 86400, ARTEX, VICTIM), fw(START, ARTEX, VICTIM), fw(START - 1, ARTEX, VICTIM)]
    report = build(events, events)
    assert by_id(report, 'fw')['values']['block']['value'] == 2      # 11-07 00:00:00 and 23:59:59
    assert by_id(report, 'fw')['values']['block']['previous'] == 1   # 11-06 23:59:59 only; 11-07 00:00:00 is not the day before


# 1-1 and 1-2: change, percentage, failures
def test_change_and_percentage_follow_the_dashboard_rule():
    assert dr.change(15, 12, 10) == dict(value=15, previous=12, delta=3, pct=25.0)
    assert dr.change(15, 9, 10)['pct'] is None and dr.change(15, 9, 10)['delta'] == 6
    assert dr.change(5, None, 10) == dict(value=5, previous=None, delta=None, pct=None)
    assert dr.pct_text(None) == '비교 불가' and dr.pct_text(-12.5) == '-12.5%' and dr.pct_text(0.0) == '0.0%' and dr.signed(-3) == '-3' and dr.signed(4) == '+4'


def test_dashboard_and_report_share_the_comparison_minimum():
    deltatext = (Path(__file__).resolve().parents[2] / 'frontend' / 'src' / 'lib' / 'format.js').read_text(encoding='utf-8')
    assert f'card.previous < {RULES.daily_report.compare_min_count}' in deltatext


def test_firewall_table_counts_after_noise_and_says_what_was_left_out():
    day = [fw(START + i, ARTEX, VICTIM) for i in range(12)] + [fw(START + 100 + i, WINDOWS, '100.100.100.100', action='pass', dport='53', iface='em2') for i in range(4)]
    day += [fw(START + 200 + i, '203.0.113.5', VICTIM, action='pass') for i in range(3)]
    before = [fw(START - 86400 + i, ARTEX, VICTIM) for i in range(15)]
    section = by_id(build(day, before), 'fw')
    assert cells(section, '차단(block)') == ['차단(block)', '15', '12', '-3', '-20.0%']
    assert cells(section, '허용(pass)')[1:4] == ['0', '3', '+3'] and cells(section, '허용(pass)')[4] == '비교 불가'
    assert cells(section, '총 이벤트')[2] == '15'
    assert section['notes'][0] == '잡음 제외 전 총 19건 중 4건 제외(시스템 트래픽 규칙)'
    assert section['text'][0] == '당일 방화벽 차단은 12건으로 전일(15건) 대비 3건 감소했다.'
    assert section['text'][1] == f'차단의 100%(12건)는 {ARTEX}(Artex)에서 발생했다.'
    assert (dr.share(2523, 2531), dr.share(1, 2000), dr.share(56, 58), dr.share(5, 5), dr.share(0, 5), dr.share(1, 0)) == ('99.7%', '0.1%', '97%', '100%', '0%', '0%')
    assert section['text'][2] == '허용의 100%(3건)는 WAN · em0에서 기록됐다.'


def test_a_failed_search_is_a_failure_never_zero():
    day = [fw(START + i, ARTEX, VICTIM) for i in range(3)]
    report = build(day, day, fail={('day', 'cube'), ('compare', 'fw_cube')})
    for sid in ('detect', 'top_attackers'):
        assert by_id(report, sid)['failed'] == '조회 실패(Splunk search HTTP 500)' and by_id(report, sid)['tables'] == []
    assert set(report['failed']) == {'1-2. 탐지·웹', '2-1. 공격 출발지 IP'}
    fw_section = by_id(report, 'fw')
    assert fw_section['failed'] is None and cells(fw_section, '차단(block)') == ['차단(block)', '조회 실패', '3', '—', '비교 불가']
    assert any('전일 조회 실패' in n for n in fw_section['notes']) and '전일 조회 실패' in fw_section['text'][0]
    assert by_id(report, 'top_blocks')['tables'][0]['rows'][0][3:] == ['조회 실패', '—', '비교 불가']
    assert report['compare_failed'] == ['fw_cube']
    assert any(l['text'] == '장비별 수신 건수: 조회 실패(Splunk search HTTP 500)' for l in report['collection']['lines'])


def test_detection_table_uses_kpi_and_funnel_values():
    day = [ids(START + i, '1000101', 'CUSTOM WEB SQLi', ARTEX, VICTIM, action='Drop') for i in range(4)]
    day += [ids(START + 10 + i, '1000602', 'CUSTOM WEB URL Enumeration - many 404 responses', VICTIM, ARTEX, sport='80') for i in range(6)]
    day += [web(START + 20 + i, ARTEX, '404') for i in range(5)] + [web(START + 30, '203.0.113.7')]
    p = period()
    report = build(day, [], p)
    section = by_id(report, 'detect')
    rows = {r[0]: r for r in section['tables'][0]['rows']}
    assert rows['공격 관련 이벤트(대시보드 정의)'][2] == '10'         # 4 IDS + 5 web from Artex + 1 web from an external source; the replies are not attempts
    assert rows['IPS 경보(대시보드 정의)'][2] == '10'
    assert rows['Suricata Drop 판정'][2] == '4' and rows['웹 요청'][2] == '6' and rows['웹 4xx·5xx'][2] == '5'
    assert 'IPS 경보 — Snort' not in rows and not any('Snort 행' in n for n in section['notes'])
    assert section['notes'][0] == '이 중 실습망 밖 HTTP 통신 경보 0건(시그니처 Top 5에서 제외), 응답 기반 탐지(Victim 응답) 6건'
    # Same numbers as the dashboard's own functions on the same rows.
    cube = cubes(day, p.start)['cube']
    kpi = analytics.kpi(cube, None, dr.FILTERS, dr.NO_ESTIMATES)['cards']
    assert section['values']['attack_attempts']['value'] == kpi['attack_attempts']['value']
    assert 'Victim 응답' not in ''.join(section['text'])


def test_snort_row_shows_when_either_day_has_snort():
    snort = [ids(START - 86400 + 5, '3', '(http_inspect) x', ARTEX, WAN, gid='120', engine='snort')]
    section = by_id(build([], snort), 'detect')
    assert cells(section, 'IPS 경보 — Snort')[1:3] == ['1', '0'] and any(n.startswith('Snort 행') for n in section['notes'])
    assert section['values']['snort_shown'] is True


def test_quality_period_warns_only_on_listed_days():
    assert by_id(build([], [], period(date(2026, 11, 4))), 'fw')['notes'][-2:] == [
        '대상일 2026-11-04: 이 날 방화벽 건수에는 중복 수신분이 포함돼 있음(원인 미확인)',
        '전일 2026-11-03: 이 날 방화벽 건수에는 중복 수신분이 포함돼 있음(원인 미확인)']
    assert by_id(build([], [], period(date(2026, 11, 5))), 'fw')['notes'][-1] == '전일 2026-11-04: 이 날 방화벽 건수에는 중복 수신분이 포함돼 있음(원인 미확인)'
    assert not any('중복' in n for n in by_id(build([], []), 'fw')['notes'])


# 2 Top 5
def test_rank_remarks_new_rise_fall_and_failed_comparison():
    today = [dict(ip=ip, count=n) for ip, n in (('a', 9), ('b', 7), ('c', 5), ('d', 3))]
    before = [dict(ip=ip, count=n) for ip, n in (('b', 8), ('a', 6), ('d', 1))]
    rows, values = dr.rank_rows(today, before, lambda x: x['ip'], lambda x: x['ip'])
    assert [r[5] for r in rows] == ['순위 상승(2위→1위)', '순위 하락(1위→2위)', '신규', '순위 하락(3위→4위)']
    same, _ = dr.rank_rows(today[:2], [dict(ip='a', count=1), dict(ip='b', count=1)], lambda x: x['ip'], lambda x: x['ip'])
    assert [r[5] for r in same] == ['—', '—']
    assert rows[0][2:5] == ['9', '6', '+3'] and [v['key'] for v in dr.new_items(values)] == ['c']
    failed, _ = dr.rank_rows(today, None, lambda x: x['ip'], lambda x: x['ip'])
    assert failed[0][3:] == ['조회 실패', '—', '비교 불가']


def test_attacker_top5_ranks_attack_evidence_and_keeps_nat_apart():
    day = [web(START + i, ARTEX) for i in range(5)] + [web(START + 10 + i, KALI) for i in range(2)]
    day += [ids(START + 20 + i, '1000101', 'CUSTOM WEB SQLi', '192.168.20.1', VICTIM) for i in range(3)]
    before = [web(START - 86400 + i, KALI) for i in range(4)]
    section = by_id(build(day, before), 'top_attackers')
    rows = section['tables'][0]['rows']
    assert rows[0] == ['1', f'{ARTEX} (Artex · 자동)', '5', '0', '+5', '신규']
    assert rows[1] == ['2', f'{KALI} (Kali · 수동)', '2', '4', '-2', '순위 하락(1위→2위)']
    assert section['notes'][0].startswith('출발지 불명(NAT): 당일 3건, 전일 0건') and '192.168.20.1' in section['notes'][0]
    assert section['text'] == [f'당일 1위는 {ARTEX}(Artex · 자동) 5건이다.', f'신규 출발지 1개({ARTEX}).']


def test_signature_top5_leaves_out_outside_traffic_and_marks_replies():
    many404 = 'CUSTOM WEB URL Enumeration - many 404 responses'
    day = [ids(START + i, '3', '(http_inspect) NO CONTENT-LENGTH', OUTSIDE_SERVER, ARTEX, sport='80', gid='120', engine='snort') for i in range(9)]
    day += [ids(START + 20 + i, '1000602', many404, VICTIM, ARTEX, sport='80') for i in range(6)]
    day += [ids(START + 40 + i, '1201', 'GPL WEB_SERVER 403 Forbidden', VICTIM, ARTEX, sport='80') for i in range(2)]
    day += [ids(START + 50 + i, '1201', 'GPL WEB_SERVER 403 Forbidden', ARTEX, VICTIM) for i in range(3)]
    day += [ids(START + 60, '2010', 'ET EXPLOIT log4j CVE-2021-44228', VICTIM, '192.168.10.10', sport='9997', dport='40000')]
    section = by_id(build(day, []), 'top_signatures')
    rows = section['tables'][0]['rows']
    assert [r[1] for r in rows] == [f'1000602 {many404} (Suricata)', '1201 GPL WEB_SERVER 403 Forbidden (Suricata)', '2010 ET EXPLOIT log4j CVE-2021-44228 (Suricata)']
    assert rows[0][5] == '신규 · 응답 기반' and rows[1][5] == '신규 · 응답 기반 2건' and rows[2][5] == '신규 · 오탐 의심'
    assert section['notes'][0].startswith('실습망 밖 HTTP 통신 경보 9건 제외(120:3 9건)')
    assert section['values']['outside'] == {'120:3': 9}
    # The Victim is the recorded source of a reply, never named as who raised it.
    assert section['text'][1] == ('전일에 없던 시그니처 3개: 1000602(Scan / Recon, 응답 기반), 1201(미분류, Artex, 응답 기반 2건), '
                                  '2010(Exploit (CVE), Victim).')
    assert by_id(build(day, []), 'detect')['values']['outside'] == 9


def test_block_top5_is_after_noise():
    day = [fw(START + i, '203.0.113.5', VICTIM) for i in range(3)] + [fw(START + 10 + i, WINDOWS, '100.100.100.100', dport='53', iface='em2') for i in range(9)]
    rows = by_id(build(day, []), 'top_blocks')['tables'][0]['rows']
    assert [r[1] for r in rows] == ['203.0.113.5 (기타)']


# Header: collection state
def ts_events(minutes_with_data, index='fiveeyes_fw'):
    return [(fw if index == 'fiveeyes_fw' else lambda t, *_: web(t, KALI))(START + m * 60, ARTEX, VICTIM) for m in minutes_with_data]


def lines(report, level=None):
    return [l['text'] for l in report['collection']['lines'] if level in (None, l['level'])]


def test_one_empty_bucket_is_not_a_gap_two_are():
    one = ts_events([600, 601, 610, 615])        # 10:00 .. 10:15, bucket 10:05 empty
    assert not any(t.startswith('수집 공백') for t in lines(build(one, [])))
    two = ts_events([600, 601, 615, 616])        # buckets 10:05 and 10:10 empty
    gaps = [t for t in lines(build(two, []), 'warning') if t.startswith('수집 공백')]
    assert gaps == ['수집 공백 10:01:00 ~ 10:15:00(14.0분): 방화벽·IPS syslog 수신 없음']


def test_before_first_and_after_last_receipt_are_information_only():
    report = build(ts_events([549, 1070]), [])
    info = lines(report, 'info')
    assert '가동 구간 09:09:00 ~ 17:50:00(방화벽·IPS 첫 수신 ~ 마지막 수신)' in info
    assert '미가동 00:00:00 ~ 09:09:00(첫 수신 전, 정보)' in info and '미가동 17:50:00 ~ 24:00:00(마지막 수신 후, 정보)' in info
    assert not any('미가동' in t for t in lines(report, 'warning'))


def test_no_syslog_all_day_and_ids_or_web_alone_are_not_gaps():
    nothing = build([web(START + 3600, KALI)], [])
    assert lines(nothing, 'warning') == ['종일 수신 없음(VM 정지 가능성)']
    fw_only = build(ts_events(range(600, 701)), [])
    assert 'IPS 경보 없음(정보, 공백 아님)' in lines(fw_only, 'info') and '웹 요청 없음(정보, 공백 아님)' in lines(fw_only, 'info')
    # 100 minutes without the IDS or the web while the firewall keeps sending: no warning.
    assert not any(t.startswith('수집 공백') for t in lines(fw_only))


def test_web_quiet_stretch_and_web_outside_the_run_window_are_information():
    events = ts_events(range(540, 600)) + [web(START + 290 * 60, KALI), web(START + 545 * 60, KALI), web(START + 590 * 60, KALI)]
    info = lines(build(events, []), 'info')
    assert '가동 구간 밖 웹 요청 1건(access_combined, 5분 구간 기준, 정보)' in info
    assert any(t.startswith('웹 요청 없는 구간 2개, 가장 긴 구간 04:50:00 ~ 09:05:00') for t in info)


def test_today_shows_time_since_the_last_receipt():
    now = START + 15 * 3600
    report = build(ts_events([600, 610]), [], period(DAY, now=now))
    assert '마지막 수신 후 290.0분(작성 기준 시각 15:00:00까지, 정보)' in lines(report, 'info')
    assert not any('24:00:00' in t for t in lines(report))
    assert report['header'][1] == ['집계 범위', '2026-11-07 00:00:00 ~ 15:00:00(작성 기준 시각) (KST)']


def test_compare_day_and_excluded_web_lines():
    before = [fw(START - 86400 + m * 60, ARTEX, VICTIM) for m in (540, 541, 600, 601, 1000)]
    report = build(ts_events([600]), before, excluded=[dict(sourcetype='apache_error', count='130')])
    info = lines(report, 'info')
    assert '웹 인덱스에서 제외한 sourcetype 130건(apache_error, 시간대 설정 오류로 시각이 9시간 이름)' in info
    assert info[-1] == '전일(2026-11-06): 가동 09:00:00 ~ 16:40:00, 수집 공백 2건(합계 458.0분)'  # 09:01~10:00 59분 + 10:01~16:40 399분
    failed = build(ts_events([600]), before, fail={('day', 'web_excluded'), ('compare', 'event_ts')})
    assert '웹 인덱스에서 제외한 sourcetype: 조회 실패(Splunk search HTTP 500)' in lines(failed)
    assert lines(failed)[-1] == '전일(2026-11-06) 수집 상태: 조회 실패(Splunk search HTTP 500)'


def test_device_table_comes_from_the_data_quality_function():
    report = build([fw(START + 3600, ARTEX, VICTIM), web(START + 7200, KALI)], [])
    rows = report['collection']['devices']['rows']
    # 12/3: no Snort row on a day without a Snort alert (Snort stopped); before that the second row was ['Snort', '0', '—', '없음'].
    assert rows[0] == ['방화벽(pfSense)', '1', '100.0%', '01:00:00'] and rows[1] == ['Suricata', '0', '—', '없음'] and rows[2][:2] == ['웹(Apache)', '1']
    assert len(rows) == 3


# 3 Tickets: replayed from the history
def at(hour, minute=0, day=DAY):
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=KST).isoformat(timespec='seconds')


def ticket(id, created, **fields):
    base = dict(id=id, title=f'{id} 제목', severity='high', verdict='pending', status='new', assignee='', created_at=created)
    return dict(base, **fields)


def history(*entries):
    return [dict(id=i, ticket_id=t, at=a, actor='analyst', action=action, from_value=f, to_value=to, note=note)
            for i, (t, a, action, f, to, note) in enumerate(entries, 1)]


PREV = DAY - timedelta(days=1)


def records():
    tickets = [ticket('FE-1', at(10, day=PREV), status='closed', verdict='true_positive', title='새 제목'),
               ticket('FE-2', at(11), status='escalated', verdict='true_positive'),
               ticket('FE-3', at(12), status='closed', verdict='benign'),
               ticket('FE-4', at(9, day=DAY + timedelta(days=1)))]
    entries = history(
        ('FE-1', at(10, day=PREV), 'create', None, 'new', 'FE-1 제목'),
        ('FE-1', at(10, 5, day=PREV), 'status', 'new', 'investigating', None),
        ('FE-1', at(9), 'field', 'pending', 'true_positive', 'verdict'),
        ('FE-1', at(9, 30), 'close', 'investigating', 'closed', '조치 완료'),
        ('FE-1', at(10, day=DAY + timedelta(days=1)), 'field', 'FE-1 제목', '새 제목', 'title'),   # after the day: undone
        ('FE-2', at(11), 'create', None, 'new', 'FE-2 제목'),
        ('FE-2', at(11, 10), 'status', 'new', 'investigating', None),
        ('FE-2', at(11, 20), 'field', 'pending', 'true_positive', 'verdict'),
        ('FE-2', at(11, 30), 'escalate', 'investigating', 'escalated', '판단 요청'),
        ('FE-3', at(12), 'create', None, 'new', 'FE-3 제목'),
        ('FE-3', at(12, 5), 'status', 'new', 'investigating', None),
        ('FE-3', at(12, 10), 'field', 'pending', 'benign', 'verdict'),
        ('FE-3', at(13), 'close', 'investigating', 'closed', 'FE-2와 중복'),
        ('FE-3', at(14), 'reopen', 'closed', 'investigating', '재확인'),
        ('FE-3', at(15), 'close', 'investigating', 'closed', 'FE-2와 중복'),
        ('FE-1', at(9, day=DAY + timedelta(days=2)), 'report_export', None, 'pdf', None))
    return dict(tickets=[t for t in tickets if t['created_at'] < at(0, day=DAY + timedelta(days=1))], history=entries)


def test_ticket_counts_are_the_state_at_the_end_of_the_day():
    section = by_id(build([], [], records=records()), 'tickets')
    rows = {r[0]: r for r in section['tables'][0]['rows']}
    # P6-8 관제 종결: escalated counts as SOC-closed at its escalation time. FE-1 자체 종결(09:30), FE-2 CERT 이관(11:30),
    # FE-3 reopen→자체 종결(15:00). So 관제 종결 3 = CERT 이관 1 + 자체 종결 2.
    assert rows['신규 생성'][1:] == ['1', '2', '+1'] and rows['관제 종결'][1:] == ['0', '3', '+3']
    assert rows['└ CERT 이관'][1:] == ['0', '1', '+1'] and rows['└ 자체 종결'][1:] == ['0', '2', '+2']
    # FE-2 is SOC-closed (escalated), so it is no longer "미종결"; end-of-day 관제 미종결 is 0 on the day.
    assert rows['하루 종료 시점 관제 미종결(상태별 합계)'][1:] == ['1 (분석 중 1)', '0', '-1']
    assert rows['이관 회신 대기 / 기준(30분) 초과'][1:] == ['0 / 0', '1 / 1', '+1 / +1']
    # FE-1 23h30m(84600s) + FE-2 30m(1800s) + FE-3 reopen→last close 3h(10800s). 관제 종결 평균 97200/3 = 32400s = 9시간.
    assert rows['평균 처리 시간(그날 관제 종결 건)'][1:] == ['—', '9시간', '—']
    listed = section['tables'][1]['rows']
    assert [r[0] for r in listed] == ['FE-1', 'FE-2', 'FE-3']
    assert listed[0][1] == 'FE-1 제목' and listed[0][3] == '정탐' and listed[0][4] == '종결'
    assert listed[2][6] == '종결 사유 "중복"(통계에는 포함)' and listed[1][6] == '—'


def test_ticket_state_before_a_change_and_a_reply_ends_the_wait():
    data = records()
    data['history'].append(dict(id=99, ticket_id='FE-2', at=at(11, 40), actor='analyst', action='cert_reply', from_value=None, to_value='회신', note=None))
    rows = {r[0]: r for r in by_id(build([], [], records=data), 'tickets')['tables'][0]['rows']}
    assert rows['이관 회신 대기 / 기준(30분) 초과'][2] == '0 / 0'
    state = dr.state_at(data['tickets'][0], [h for h in data['history'] if h['ticket_id'] == 'FE-1'], datetime.fromisoformat(at(9, 10)))
    assert state['status'] == 'investigating' and state['verdict'] == 'true_positive' and state['title'] == 'FE-1 제목'


def test_ticket_day_reconstructs_soc_close_at_the_end_moment():
    # P6-8: the daily report's end-of-day view uses soc_close(as_of=end). A ticket escalated on DAY is SOC-open the day
    # before (전날 23:59:59 → 미종결) and SOC-closed as CERT 이관 on the day itself (당일 23:59:59 → 관제 종결).
    epoch = lambda d, h: int(datetime(d.year, d.month, d.day, h, tzinfo=KST).timestamp())
    NEXT = DAY + timedelta(days=1)
    recs = dict(tickets=[ticket('FE-9', at(10, day=PREV), status='escalated', verdict='true_positive')],
                history=history(('FE-9', at(10, day=PREV), 'create', None, 'new', None),
                                ('FE-9', at(10, 5, day=PREV), 'status', 'new', 'investigating', None),
                                ('FE-9', at(11, 30), 'escalate', 'investigating', 'escalated', '요청')))
    prev = dr.ticket_day(recs, epoch(PREV, 0), epoch(DAY, 0), 30)   # reconstruct at PREV end (= DAY 00:00)
    day = dr.ticket_day(recs, epoch(DAY, 0), epoch(NEXT, 0), 30)    # reconstruct at DAY end (= NEXT 00:00)
    assert prev['open_total'] == 1 and prev['soc_closed'] == 0 and prev['cert_escalated'] == 0
    assert day['open_total'] == 0 and day['soc_closed'] == 1 and day['cert_escalated'] == 1


def test_ticket_store_failure_is_its_own_section_failure():
    p = period()
    report = dr.assemble(p, data_for([], [], p), None, 30, p.end, 'analyst', None, store_error='티켓 저장소를 사용할 수 없음')
    assert by_id(report, 'tickets')['failed'] == '조회 실패(티켓 저장소를 사용할 수 없음)'
    assert report['appendix']['generation'][2] == ['앱 버전', '확인 불가']


def test_day_records_reads_tickets_created_before_the_moment(tmp_path):
    store = TicketStore(tmp_path)
    store.migrate()
    made = store.create(dict(title='t', severity='low'), [], 'analyst')['ticket']
    assert store.day_records(made['created_at'])['tickets'] == []
    later = (datetime.fromisoformat(made['created_at']) + timedelta(seconds=1)).isoformat(timespec='seconds')
    found = store.day_records(later)
    assert [t['id'] for t in found['tickets']] == [made['id']] and [h['action'] for h in found['history']] == ['create']


# Whole report
def test_header_and_appendix():
    report = build([], [])
    assert report['header'][:3] == [['대상일', '2026-11-07 (토)'], ['집계 범위', '2026-11-07 00:00:00 ~ 23:59:59 (KST)'],
                                     ['비교 대상', '전일 2026-11-06 00:00:00 ~ 23:59:59 (KST)']]
    assert ['작성 계정', 'analyst (공용 계정)'] in report['header'] and ['적용 필터', '시스템 트래픽 제외(대시보드 기본값과 같음)'] in report['header']
    definitions = dict(report['appendix']['definitions'])
    assert definitions['웹 오류 로그'] == '웹 오류 로그(apache_error)는 시각이 9시간 이르게 저장되므로, 지난 날짜의 제외 건수가 나중에 늘 수 있다. 웹 요청 수에는 영향 없음'
    assert definitions['공격 관련 이벤트'] == analytics.ATTACK_BASIS and '5분 구간' in definitions['수집 공백 판정']
    assert report['id'] == 'DR-20261107' and report['appendix']['generation'][2][1].startswith('abc1234 ')
    assert [s['id'] for s in report['sections']] == ['fw', 'detect', 'top_attackers', 'top_signatures', 'top_blocks', 'tickets']
    json.dumps(report)


# The number, the time of making and the body's hash (2026-12-03): the number is the target day's, so every copy of a day
# carries the same one; when a copy was made is a line of its own; the hash tells whether two copies say the same.
MADE = START + 2 * 86400  # 2026-11-09 00:00:00 KST


def made_at(generated_at, day_events=(), account='analyst', version='abc1234', p=None, records=EMPTY_RECORDS):
    p = p or period()
    return dr.assemble(p, data_for(list(day_events), [], p), records, 30, generated_at, account, version)


def test_report_number_is_the_target_day_whenever_the_copy_is_made():
    first, later = made_at(MADE), made_at(MADE + 4321)
    assert first['id'] == later['id'] == dr.report_id(DAY) == 'DR-20261107'
    assert first['appendix']['generation'][0] == ['보고서 ID', 'DR-20261107']
    assert dr.report_id(date(2026, 1, 5)) == 'DR-20260105'
    # today's report carries today's number as well; its window and its time of making tell its copies apart
    now = START + 10 * 3600
    today = period(DAY, now)
    assert today.today and dr.assemble(today, data_for([], [], today), EMPTY_RECORDS, 30, now, 'analyst', 'abc1234')['id'] == 'DR-20261107'


def test_time_of_making_is_its_own_line_at_the_head():
    first, later = made_at(MADE), made_at(MADE + 4321)
    assert [name for name, _ in first['header']] == ['대상일', '집계 범위', '비교 대상', '생성 시각', '작성 계정', '데이터 출처', '적용 필터']
    assert ['생성 시각', '2026-11-09 00:00:00 (KST)'] in first['header'] and ['생성 시각', '2026-11-09 01:12:01 (KST)'] in later['header']
    assert first['appendix']['generation'][1] == ['생성 시각', '2026-11-09 00:00:00 (KST)']
    assert [name for name, _ in first['appendix']['generation']] == ['보고서 ID', '생성 시각', '앱 버전']
    assert (first['generated_at'], later['generated_at']) == (MADE, MADE + 4321)
    assert '20261109' not in first['id'] and '000000' not in first['id']


def test_body_hash_leaves_out_the_time_of_making_and_nothing_else():
    events = [fw(START + 3600 + i, ARTEX, VICTIM) for i in range(4)]
    first, later = made_at(MADE, events), made_at(MADE + 4321, events)
    digits = dr.body_hash(first)
    assert re.fullmatch(r'[0-9a-f]{8}', digits) and dr.body_hash(later) == digits
    assert dr.body_hash(first, '') == digits and dr.body_hash(first, None) == digits
    # anything else a copy says changes the digits: a count, the comment, the account, the app version, the day
    assert dr.body_hash(made_at(MADE, events[:3])) != digits
    assert dr.body_hash(first, '의견') != digits and dr.body_hash(first, '의견') == dr.body_hash(later, '의견')
    assert dr.body_hash(made_at(MADE, events, account='other')) != digits
    assert dr.body_hash(made_at(MADE, events, version='def5678')) != digits
    other_day = period(DAY - timedelta(days=1))
    assert dr.body_hash(made_at(MADE, events, p=other_day)) != digits
    assert len({digits, dr.body_hash(first, '의견'), dr.body_hash(made_at(MADE, events[:3]))}) == 3


def test_body_hash_reads_the_report_without_changing_it():
    report = made_at(MADE, [fw(START + 3600, ARTEX, VICTIM)], records=records())
    before = json.dumps(report, ensure_ascii=False, sort_keys=True)
    assert dr.body_hash(report, 'x') == dr.body_hash(json.loads(before), 'x'), 'the same digits from the JSON the API sends'
    assert json.dumps(report, ensure_ascii=False, sort_keys=True) == before
    assert ['생성 시각', '2026-11-09 00:00:00 (KST)'] in report['header'] and report['generated_at'] == MADE


def test_no_sentence_guesses_a_cause_or_says_victim_reply_for_outside_traffic():
    day = [ids(START + i, '3', '(http_inspect) x', OUTSIDE_SERVER, ARTEX, sport='80', gid='120', engine='snort') for i in range(3)]
    text = json.dumps(build(day, []), ensure_ascii=False)
    for word in ('때문', '원인은', '추정', '포트포워딩'):
        assert word not in text
    assert 'Victim 응답' not in by_id(build(day, []), 'top_signatures')['notes'][0]


# Settings
def write_rules(tmp_path, change):
    from app.settings_rules import CONFIG_DIR
    data = yaml.safe_load((CONFIG_DIR / 'rules.yaml').read_text(encoding='utf-8'))
    change(data['daily_report'])
    (tmp_path / 'attackers.yaml').write_text((CONFIG_DIR / 'attackers.yaml').read_text(encoding='utf-8'), encoding='utf-8')
    (tmp_path / 'rules.yaml').write_text(yaml.safe_dump(data, allow_unicode=True), encoding='utf-8')
    return tmp_path


def test_daily_report_settings():
    rules = RULES.daily_report
    assert (rules.gap_bucket_seconds, rules.gap_min_buckets, rules.compare_min_count) == (300, 2, 10)
    assert rules.quality_periods[0].id == 'fw_duplicate' and rules.quality_periods[0].dates == ('2026-11-03', '2026-11-04')


@pytest.mark.parametrize('change', [
    lambda d: d.update(gap_bucket_seconds=7), lambda d: d.update(gap_bucket_seconds=7200), lambda d: d.update(gap_min_buckets=0),
    lambda d: d.update(compare_min_count=0), lambda d: d['quality_periods'][0].update(dates=['2026-13-01']),
    lambda d: d['quality_periods'][0].update(section='web'), lambda d: d['quality_periods'][0].update(text=' '),
    lambda d: d['quality_periods'][0].update(id='Bad Id'), lambda d: d.pop('gap_min_buckets'),
])
def test_invalid_daily_report_settings_are_refused(tmp_path, change):
    with pytest.raises(ConfigError):
        load_rules(write_rules(tmp_path, change))


# App version and service log
def git_dir(tmp_path, head, loose=None, packed=None):
    git = tmp_path / '.git'
    (git / 'refs' / 'heads').mkdir(parents=True)
    (git / 'HEAD').write_text(head)
    if loose:
        (git / 'refs' / 'heads' / 'main').write_text(loose + '\n')
    if packed:
        (git / 'packed-refs').write_text(f'# pack-refs with: peeled\n{packed} refs/heads/main\n')
    return tmp_path


SHA = 'ea9ffcb' + '0' * 33


def test_app_version_is_read_from_git_files(tmp_path):
    assert main.read_app_version(git_dir(tmp_path / 'a', 'ref: refs/heads/main\n', loose=SHA)) == 'ea9ffcb'
    assert main.read_app_version(git_dir(tmp_path / 'b', 'ref: refs/heads/main\n', packed=SHA)) == 'ea9ffcb'
    assert main.read_app_version(git_dir(tmp_path / 'c', SHA + '\n')) == 'ea9ffcb'
    assert main.read_app_version(git_dir(tmp_path / 'd', 'ref: refs/heads/main\n')) is None
    assert main.read_app_version(tmp_path / 'none') is None


def test_app_info_lines_reach_the_service_log(capsys):
    assert main.log.level == 20 and main.log.handlers
    main.log.info('daily report test line')
    assert 'INFO:     five_eyes: daily report test line' in capsys.readouterr().err


# API
@pytest.fixture(autouse=True)
def clean_cache():
    main.result_cache.clear()
    main.inflight.clear()
    yield
    main.result_cache.clear()
    main.inflight.clear()


@pytest.fixture
def live_client(monkeypatch, tmp_path):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    monkeypatch.setattr(main.settings, 'soc_data_dir', str(tmp_path))
    with TestClient(main.app) as c:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        yield c


def yesterday():
    return dr.default_day(int(time.time()))


def fake_splunk(day, events_by_day, calls):
    """Answers each search with the rows of the cube it asks for, from the events of the day it covers."""
    def handler(request):
        sent = parse_qs(request.content.decode())
        spl, earliest = sent['search'][0], int(sent['earliest_time'][0])
        calls.append((spl, earliest, int(sent['latest_time'][0])))
        if spl.startswith('search index=fiveeyes_web NOT '):
            rows = []
        else:
            name = next(n for n in dr.CUBE_NAMES if spl.endswith('by ' + CUBES[n]['by']))
            span = int(re.search(r'floor\(_time/(\d+)\)', spl).group(1)) if CUBES[name].get('bucketed') else 0
            rows = group_rows(name, events_by_day.get(earliest, []), span)
        return httpx.Response(200, text='\n'.join(json.dumps({'preview': False, 'result': r}) for r in rows) + '\n')
    main.app.state.splunk = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url='https://splunk.test')


def test_preview_api_runs_nine_searches_on_kst_days(live_client):
    day = yesterday()
    start = dr.day_start(day)
    calls = []
    fake_splunk(day, {start: [fw(start + 3600 * i, ARTEX, VICTIM) for i in range(3)], start - 86400: [fw(start - 3600, ARTEX, VICTIM)]}, calls)
    body = live_client.get(f'/api/reports/daily?date={day.isoformat()}', headers=AUTH)
    assert body.status_code == 200, body.text
    report = body.json()
    assert len(calls) == 9 and {(e, l) for _, e, l in calls} == {(start, start + 86400), (start - 86400, start)}
    assert report['as_of'] == start + 86400 and report['today'] is False and report['failed'] == []
    assert by_id(report, 'fw')['values']['block'] == dict(value=3, previous=1, delta=2, pct=None)
    assert by_id(report, 'tickets')['failed'] is None


def test_report_cache_shares_cubes_with_the_dashboard_but_not_buckets(live_client):
    day = yesterday()
    start = dr.day_start(day)
    calls = []
    fake_splunk(day, {}, calls)
    window = dict(earliest=str(start), latest=str(start + 86400))
    assert live_client.get('/api/funnel', params=window, headers=AUTH).status_code == 200
    assert live_client.get('/api/timeseries', params=window, headers=AUTH).status_code == 200
    assert live_client.get(f'/api/reports/daily?date={day.isoformat()}', headers=AUTH).status_code == 200
    day_searches = [spl for spl, e, _ in calls if e == start]
    assert sum(spl.endswith('by ' + CUBES['cube']['by']) for spl in day_searches) == 1          # shared with the dashboard
    buckets = sorted(re.search(r'floor\(_time/(\d+)\)', spl).group(1) for spl in day_searches if spl.endswith('by ' + CUBES['event_ts']['by']))
    assert buckets == ['300', '3600']                                                           # never mixed up


def test_preview_failure_marks_only_its_tables(live_client):
    day = yesterday()
    def handler(request):
        spl = parse_qs(request.content.decode())['search'][0]
        if spl.endswith('by ' + CUBES['sid_table']['by']):
            return httpx.Response(500)
        return httpx.Response(200, text='')
    main.app.state.splunk = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url='https://splunk.test')
    report = live_client.get(f'/api/reports/daily?date={day.isoformat()}', headers=AUTH).json()
    assert report['failed'] == ['2-2. 탐지 시그니처'] and by_id(report, 'top_signatures')['failed'] == '조회 실패(Splunk search HTTP 500)'
    assert by_id(report, 'detect')['failed'] is None and by_id(report, 'detect')['values']['outside'] is None


@pytest.mark.parametrize('query,status', [('date=2026-1-07', 422), ('date=2026-02-30', 422), ('', 422), ('date=2099-01-01', 422), ('date=2020-01-01', 422)])
def test_preview_refuses_bad_dates_before_any_search(live_client, query, status):
    calls = []
    fake_splunk(None, {}, calls)
    assert live_client.get(f'/api/reports/daily?{query}', headers=AUTH).status_code == status
    assert calls == []


def test_preview_needs_auth_and_refuses_demo(live_client, monkeypatch):
    path = f'/api/reports/daily?date={yesterday().isoformat()}'
    assert live_client.get(path).status_code == 401
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    answer = live_client.get(path, headers=AUTH)
    assert answer.status_code == 409 and '데모' in answer.json()['detail']


def test_preview_reads_tickets_without_writing(live_client, monkeypatch):
    from app import tickets
    store = main.app.state.tickets
    # Made 5 seconds ago: the window ends at the request second, and its end is exclusive.
    monkeypatch.setattr(tickets, 'now_kst', lambda: datetime.fromtimestamp(time.time() - 5, KST).isoformat(timespec='seconds'))
    store.create(dict(title='오늘 티켓', severity='low'), [], 'analyst')
    before = store.day_records('9999-12-31T00:00:00+09:00')
    fake_splunk(None, {}, [])
    today = dr.report_day(int(time.time()))
    report = live_client.get(f'/api/reports/daily?date={today.isoformat()}', headers=AUTH).json()
    assert report['today'] is True and report['compare_label'] == '전일 동시간대'
    assert by_id(report, 'tickets')['values']['created']['value'] == 1
    assert store.day_records('9999-12-31T00:00:00+09:00') == before


# P7-1 stage 4 commit B: IDS engine start and stop notices (no SID) leave the report's numbers, like the dashboard's.
def ids_notice(t, raw, sourcetype='suricata:syslog'):
    return normalize(dict(index='fiveeyes_ids', _time=str(t), sourcetype=sourcetype, engine=sourcetype.split(':')[0], ids_action='alert', _raw=raw))


def test_engine_notices_do_not_move_the_report():
    day = [ids(START + i, '1000101', 'CUSTOM WEB SQLi', ARTEX, VICTIM, action='Drop') for i in range(4)]
    notices = [ids_notice(START + 100, 'SuricataStartup[89532]: INFO [Suricata] START for OPT1_IPS_suricata(55378_em1)...'),
               ids_notice(START + 100, 'SnortStartup[66822]: INFO [Snort] START for WAN_IDS(em0)...', 'snort:syslog'),
               ids_notice(START + 200, 'snort[66822]: *** Caught Term-Signal', 'snort:syslog')]
    p = period()
    plain, noisy = build(day, [], p), build(day + notices, [], p)
    for section in ('detect', 'top_signatures', 'top_attackers'):
        assert by_id(noisy, section) == by_id(plain, section), section
    rows = {r[0]: r for r in by_id(noisy, 'detect')['tables'][0]['rows']}
    assert rows['IPS 경보(대시보드 정의)'][2] == '4' and 'IPS 경보 — Snort' not in rows
