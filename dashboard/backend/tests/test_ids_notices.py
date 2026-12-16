"""P7-1 stage 4 commit B: IDS lines without a SID (engine start and stop notices) leave the detection counts, the Top
lists and the alerts, and are counted for the data quality panel instead. Event screens still list every line."""
import re

from app import analytics
from app.alerts import is_alert_row
from app.queries import (CUBES, EXTRACT, Filters, FW_FIELDS, IDS_NOTICE_OUT, NORMALIZE, PARSED_FULL, PARSED_IDS, SNORT_DEDUP, cube_query, event_query,
                         feed_query, group_rows, ids_notice_query, is_ids_notice)
from app.settings_rules import normalize

# The lines seen on 11-12 (start, all four days) and Snort's stop at 12:39:13.
NOTICES = [
    '2026-11-12T09:14:50+09:00 192.168.20.1 SuricataStartup[89532]: INFO [Suricata] START for OPT1_IPS_suricata(55378_em1)...',
    '2026-11-12T09:14:50+09:00 192.168.20.1 SnortStartup[66822]: INFO [Snort] START for WAN_IDS(em0)...',
    '2026-11-12T12:39:13+09:00 192.168.20.1 snort[66822]: *** Caught Term-Signal',
]
ALERT = '2026-11-12T11:51:00+09:00 192.168.20.1 suricata[5094]: [wDrop] [1:1000101:5] CUSTOM WEB SQLi - OR/AND tautology [Classification: Web Application Attack] [Priority: 1] {TCP} 10.10.10.101:35344 -> 192.168.20.10:80'
REGEXES = [r.replace('(?<', '(?P<') for r in re.findall(r'rex field=_raw "((?:[^"\\]|\\.)*)"', EXTRACT)]
IDS_HEADER, IDS_PRIORITY = REGEXES[1], REGEXES[3]


def fields(raw):
    out = {}
    for regex in (IDS_HEADER, IDS_PRIORITY):
        m = re.search(regex, raw)
        if m:
            out.update({k: v for k, v in m.groupdict().items() if v is not None})
    return out


def test_notice_lines_have_no_sid_and_an_alert_does():
    for raw in NOTICES:
        assert 'parsed_sid' not in fields(raw) and 'priority' not in fields(raw), raw
    assert fields(ALERT)['parsed_sid'] == '1000101' and fields(ALERT)['priority'] == '1'


def test_every_count_base_leaves_them_out_right_after_parsing():
    assert IDS_NOTICE_OUT == ' | where NOT (index="fiveeyes_ids" AND isnull(sid))'
    assert PARSED_FULL.endswith(SNORT_DEDUP + EXTRACT + IDS_NOTICE_OUT + FW_FIELDS + NORMALIZE)
    assert PARSED_IDS == 'search index=fiveeyes_ids' + SNORT_DEDUP + EXTRACT + IDS_NOTICE_OUT + FW_FIELDS + NORMALIZE
    for name, spec in CUBES.items():
        reads_ids = spec['base'] in (PARSED_FULL, PARSED_IDS)
        assert (IDS_NOTICE_OUT in cube_query(name, 300)) == reads_ids, name
    assert {n for n, spec in CUBES.items() if spec['base'] not in (PARSED_FULL, PARSED_IDS)} == {'fw_cube', 'web_cube'}, 'firewall and web only'
    assert IDS_NOTICE_OUT in feed_query(Filters())


def test_event_screens_still_list_the_notice_lines():
    for source in ('all', 'fiveeyes_ids'):
        assert IDS_NOTICE_OUT not in event_query(source, '', 50, 0)
        assert IDS_NOTICE_OUT not in event_query(source, '', 50, 0, parsed=True)


def test_python_side_skips_them_the_same_way():
    notice = normalize(dict(index='fiveeyes_ids', _time='1794450000', sourcetype='snort:syslog', engine='snort', ids_action='alert', _raw=NOTICES[2]))
    alert = normalize(dict(index='fiveeyes_ids', _time='1794450001', sourcetype='suricata:syslog', engine='suricata', gid='1', sid='1000101',
                           signature='CUSTOM WEB SQLi', src_ip='10.10.10.101', src_port='35344', dest_ip='192.168.20.10', dest_port='80',
                           ids_action='wDrop', proto='TCP', priority='1', _raw=ALERT))
    assert is_ids_notice(notice) and not is_ids_notice(alert)
    for name in ('cube', 'sid_table', 'ids_ts', 'event_ts'):
        assert sum(r['count'] for r in group_rows(name, [notice, alert], 300)) == 1, name
    assert [s['sid_label'] for s in analytics.signature_groups(group_rows('sid_table', [notice, alert]))] == ['1000101'], 'no "(-) -" row'


def test_they_are_never_alerts():
    for raw in NOTICES:
        assert not is_alert_row(dict(sid_label='-', n_src='-', minute='1794450000', priority=fields(raw).get('priority')))


def test_the_count_query_reads_only_sidless_ids_lines():
    q = ids_notice_query()
    assert q == ('search index=fiveeyes_ids' + SNORT_DEDUP + EXTRACT + ' | where isnull(sid)'
                 ' | stats count min(_time) as first_seen max(_time) as last_seen by sourcetype')


def test_data_quality_line_text():
    rows = [dict(sourcetype='suricata:syslog', count='4', last_seen='1794450890'), dict(sourcetype='snort:syslog', count='5', last_seen='1794459553')]
    out = analytics.excluded_ids_notices(rows)
    assert out['total'] == 9 and out['text'] == '9건 제외' and out['last_seen'] == 1794459553.0
    assert out['sourcetypes'] == [dict(sourcetype='snort:syslog', count=5), dict(sourcetype='suricata:syslog', count=4)]
    assert analytics.excluded_ids_notices([])['text'] is None
    assert analytics.excluded_ids_notices(None, 'Splunk search HTTP 500')['text'] == '확인 실패 (Splunk search HTTP 500)'
