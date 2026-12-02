"""AI 웹 위험도(실시간 연동 2단계) 검색문과 판정 순수 함수.

시험 기준: ~/fe-notes/ml2_시험기준_20261125.json(D1·P1~P4·P6·P7·P9·X3·X4, F7·F10). fixture는 1단계 계획서 6-1 형식의
합성 자료이고(tests/fixtures/ml), 기대 label은 판정 표를 보고 손으로 적은 값이다(구현으로 계산하지 않음).
"""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import queries_ml as q
from app.main import SPLUNK_MAX_LOOKBACK_SECONDS, SPLUNK_MAX_WINDOW_SECONDS

FIXTURES = Path(__file__).parent / 'fixtures' / 'ml'
EXPECTED = json.loads((FIXTURES / 'expected_labels.json').read_text(encoding='utf-8'))
IDS_ROWS = json.loads((FIXTURES / 'ids_synth.json').read_text(encoding='utf-8'))
NOW = EXPECTED['now']
CFG = SimpleNamespace(**EXPECTED['cfg'])


def fixture_records():
    """jsonl 한 줄 = 채점기 기록(H2 27키). 검색 A 응답처럼 바꾼다: null은 뺌, 숫자는 문자열, 참·거짓은 true/false,
    배열(evidence, evidence_kinds)은 다중값(1개면 문자열)."""
    rows = {}
    for line in (FIXTURES / 'webrisk_synth.jsonl').read_text(encoding='utf-8').splitlines():
        record = json.loads(line)
        name = record.pop('_fixture')
        row = {}
        for k, v in record.items():
            if v is None:
                continue
            if isinstance(v, list):
                if v:
                    row[k] = v if len(v) > 1 else v[0]
            elif isinstance(v, bool):
                row[k] = 'true' if v else 'false'
            else:
                row[k] = str(v)
        rows[name] = row
    return rows


def run_labels(ids_rows=IDS_ROWS, now=NOW, cfg=CFG):
    names = EXPECTED['keys']
    parsed = [q.parse_web_key(k) for k in names.values()]
    search, skipped = q.plan_lookup(parsed, now, cfg)
    rows = fixture_records()
    by_key = {r['event_key']: q.normalize_record(r) for r in rows.values() if r['event_key'] in search}
    pairing = q.pairing_from(cfg)
    targets, early = q.pair_targets(by_key, now, cfg, pairing)
    windows, overflow = q.limit_windows(pairing, targets)
    items = q.assemble(parsed, by_key, ids_rows if windows else None, now, cfg, pairing, skipped, overflow, early, checked_at=now)
    return {name: items[key] for name, key in names.items()}, windows


def test_limits_match_the_search_function():
    assert q.WINDOW_SECONDS == SPLUNK_MAX_WINDOW_SECONDS
    assert q.LOOKBACK_SECONDS == SPLUNK_MAX_LOOKBACK_SECONDS


def test_every_fixture_key_gets_the_hand_written_label():
    items, _ = run_labels()
    got = {name: item['label'] for name, item in items.items()}
    assert got == EXPECTED['labels']


def test_alert_counts_match_the_fixture():
    items, _ = run_labels()
    for name, count in EXPECTED['ids_count'].items():
        assert items[name]['ids']['count'] == count, name
        assert items[name]['ids']['unit'] == 'source'


def test_branches_are_only_the_two_suspect_labels():
    items, _ = run_labels()
    for item in items.values():
        expected = {'suspect_unpaired': 'unpaired', 'suspect_paired': 'paired'}.get(item['label'])
        assert item['branch'] == expected


@pytest.mark.parametrize('risk,band', [(0, 'low'), (29, 'low'), (30, 'ref'), (37, 'ref'), (38, 'suspect'), (100, 'suspect')])
def test_band_boundaries(risk, band):
    record = {'schema': CFG.schema, 'status': 'scored', 'risk': str(risk), 'band': band, 'threshold': '38', 'model_sha256': CFG.model_sha256}
    assert q.record_check(record, CFG) == (band, risk)


def test_model_mismatch_keeps_the_score_but_no_branch():
    items, _ = run_labels()
    for name in ('r10_model_other', 'r11_threshold40'):
        item = items[name]
        assert item['label'] == 'model_mismatch' and item['risk'] == 60 and item['model_ok'] is False
        assert item['branch'] is None and 'ids' not in item and item['evidence'] == []


def test_unset_model_hash_never_shows_a_branch():
    cfg = SimpleNamespace(**dict(EXPECTED['cfg'], model_sha256=None))
    items, windows = run_labels(cfg=cfg)
    assert not windows
    assert {i['label'] for i in items.values()} & {'suspect_unpaired', 'suspect_paired', 'low', 'ref'} == set()


def test_format_mismatch_hides_the_score():
    items, _ = run_labels()
    for name in ('r12_schema2', 'r13_band_wrong', 'r14_risk_101'):
        assert items[name]['label'] == 'format_mismatch' and items[name]['risk'] is None and 'evidence' not in items[name]


@pytest.mark.parametrize('offset,found', [(-60, True), (60, True), (-61, False), (61, False), (0, True)])
def test_pairing_window_edges(offset, found):
    pairing = q.SourcePairing(window=60, settle=30)
    rows = [{'pair_src': '10.10.10.101', 'sec': str(1000 + offset), 'count': '1'}]
    assert pairing.classify('10.10.10.101', 1000, rows)['state'] == ('found' if found else 'none')


def test_other_sources_are_not_counted():
    pairing = q.SourcePairing()
    rows = [{'pair_src': '10.10.10.100', 'sec': '1000', 'count': '9'}]
    assert pairing.classify('10.10.10.101', 1000, rows) == {'state': 'none', 'count': 0, 'unit': 'source'}


def test_pairing_search_keeps_only_suricata_alerts_and_credits_replies_to_the_peer():
    spl = q.SourcePairing().query([('10.10.10.101', 100, 221)])
    assert spl.startswith('search index=fiveeyes_ids sourcetype="suricata:syslog" ((earliest=100 latest=221 "10.10.10.101"))')
    assert '| where engine="suricata" AND isnotnull(sid) AND isnull(system_rule)' in spl
    assert '| eval pair_src=if(ids_scope="server_response",n_dst,n_src)' in spl
    assert '| where in(pair_src,"10.10.10.101")' in spl
    assert spl.endswith('| eval sec=floor(_time) | stats count by pair_src sec')


def test_not_yet_due_is_pending_and_not_searched():
    pairing = q.SourcePairing(window=60, settle=30)
    assert not pairing.due(1000, 1089) and pairing.due(1000, 1090)
    items, windows = run_labels()
    assert items['r08_pending_ids']['label'] == 'suspect_pending'
    assert all(src != '10.10.10.101' or b < NOW - 80 for src, a, b in windows)


def test_failed_pairing_search_never_says_unpaired():
    items, _ = run_labels(ids_rows='error')
    labels = {i['label'] for i in items.values()}
    assert 'suspect_unpaired' not in labels and 'suspect_paired' not in labels
    assert items['r07_unpaired_quiet']['label'] == 'suspect_unknown'


def test_windows_merge_per_source_and_respect_the_clause_limit():
    pairing = q.SourcePairing(window=60, settle=30)
    merged = pairing.windows([('10.10.10.1', 1000), ('10.10.10.1', 1100), ('10.10.10.1', 2000), ('10.10.10.2', 1000)])
    assert sorted(merged) == [('10.10.10.1', 940, 1161), ('10.10.10.1', 1940, 2061), ('10.10.10.2', 940, 1061)]
    targets = {f'k{i}': ('10.10.10.1', 10_000 + i * 1000) for i in range(60)}
    kept, overflow = q.limit_windows(pairing, targets)
    assert len(kept) == q.MAX_PAIR_CLAUSES and len(overflow) == 10
    assert overflow == {f'k{i}' for i in range(10)}  # 가장 오래된 창이 빠진다
    spl = pairing.query(kept)
    assert spl.count('(earliest=') == q.MAX_PAIR_CLAUSES
    print('SPL 길이(절 50개):', len(spl))


def test_lookup_plan_skips_before_coverage_and_out_of_range():
    now, cfg = 10_000_000, SimpleNamespace(coverage_start=9_000_000)
    keys = [('a', 8_999_999), ('b', 9_000_000), ('c', now - 100)]
    search, skipped = q.plan_lookup(keys, now, cfg)
    assert skipped == {'a': 'not_covered'} and search == {'b': 9_000_000, 'c': now - 100}
    far = [('x', now - 20 * 86400), ('y', now - 10), ('z', now - 30 * 86400 + 59)]
    search, skipped = q.plan_lookup(far, now, SimpleNamespace(coverage_start=None))
    assert search == {'y': now - 10} and skipped == {'x': 'out_of_range', 'z': 'out_of_range'}
    # 30일 한도와 T0 전이 함께 맞으면 30일 한도가 앞선다(우선순위는 11/25 구현 때 정함, 작업 기록 참고)
    _, skipped = q.plan_lookup([('old', now - 30 * 86400)], now, SimpleNamespace(coverage_start=now - 86400))
    assert skipped == {'old': 'out_of_range'}


@pytest.mark.parametrize('key', [
    'v1.fiveeyes_ids.1795400000.' + 'a' * 64, 'v1.fiveeyes_web.1795400000.' + 'A' * 64, 'v1.fiveeyes_web.x.' + 'a' * 64,
    'v1.fiveeyes_web.1795400000.' + 'a' * 63, '"or 1=1', ''])
def test_only_web_event_keys_are_accepted(key):
    with pytest.raises(ValueError):
        q.parse_web_key(key)


def test_record_query_reads_each_second_and_quotes_keys():
    a, b = 'v1.fiveeyes_web.100.' + 'a' * 64, 'v1.fiveeyes_web.105.' + 'b' * 64
    spl = q.record_query({a: 100, b: 105})
    assert spl.startswith('search index=fiveeyes_ml sourcetype="fiveeyes:ml:webrisk" ((earliest=100 latest=101) OR (earliest=105 latest=106))')
    assert f'| where in(event_key,"{a}","{b}")' in spl
    assert '| spath output=evidence path=evidence{}' in spl and '| dedup event_key | head 3 |' in spl
    assert q.record_window({a: 100, b: 105}) == (100, 106)


def test_clean_text_drops_control_and_direction_characters():
    text = 'a‮b‎c\x00d\x1fe\x7ff⁦g'
    assert q.clean_text(text) == 'abcdefg'


@pytest.mark.parametrize('value,expected', [
    ('가' * 30, '가' * 30), ('가' * 31, '가' * 30 + '…'), ('x' * 200, 'x' * 30 + '…'), ('😀' * 31, '😀' * 30 + '…')])
def test_evidence_is_cut_at_thirty_characters(value, expected):
    assert q.evidence_items([value]) == [expected]


def test_hostile_evidence_is_text_only_and_at_most_three():
    items, _ = run_labels()
    evidence = items['r15_evidence_hostile']['evidence']
    assert len(evidence) == 3
    assert evidence[0] == '<script>alert(1)</script>'  # 이스케이프는 화면(React 텍스트 노드)이 한다
    assert evidence[2] == 'javascript:alert(1)'
    assert items['r18_none_shown']['evidence'] == [] and items['r18_none_shown']['evidence_status'] == 'none_shown'


def test_evidence_accepts_a_json_string_and_a_single_value():
    assert q.evidence_items('["A", "B"]') == ['A', 'B']
    assert q.evidence_items('SQL 구문') == ['SQL 구문']
    assert q.evidence_items(None) == [] and q.evidence_items('') == []


def test_masked_query_and_request_text():
    items, _ = run_labels()
    assert items['r04_paired_plus60']['request'] == 'GET /fixture/r04_paired_plus60.php'
    assert 'password' not in json.dumps(items)  # 응답에는 query 자체를 싣지 않는다(티켓 스냅숏에서만 가린 값 저장)


def test_summary_and_source_queries_count_only_the_configured_model():
    spl = q.summary_query([('10.10.10.101', 100, 200), ('10.10.10.100', 150, 300)], CFG)
    assert '((src="10.10.10.101" earliest=100 latest=200) OR (src="10.10.10.100" earliest=150 latest=300))' in spl
    assert f'model_sha256="{CFG.model_sha256}"' in spl and 'schema="fe-ml-webrisk/1"' in spl and '| where risk>=38' in spl
    assert q.summary_range([('a', 100, 200), ('b', 150, 300)]) == (100, 300)
    spl = q.source_query('10.10.10.101', 100, 200, CFG)
    assert spl.count('src="10.10.10.101" earliest=100 latest=200') == 2 and f'| head {q.SOURCE_RECENT}' in spl


def test_source_query_counts_and_table_read_the_same_events():
    """건수(stats)와 표(append)가 같은 글(source_events)을 쓴다. search는 양쪽에 한 번씩이다: 한 번 더 쓰면 검색어가 된다."""
    key = 'v1.fiveeyes_web.1795400000.' + 'a' * 64
    for exclude in ((), (key,)):
        events = q.source_events('203.0.113.7', 100, 200, CFG, exclude)
        spl = q.source_query('203.0.113.7', 100, 200, CFG, exclude)
        assert spl.startswith(events + ' | stats count by bucket | eval row_type="count" | append [' + events + ' | where bucket="suspect" | sort 0 -_time')
        assert spl.count(events) == 2 and spl.count('search ') == 2 and 'search search' not in spl
        assert events.startswith(q.BASE + ' src="203.0.113.7" earliest=100 latest=200') and events.endswith(' | sort 0 -scored_at | dedup event_key keepempty=true')
        assert events.count(f'| where isnull(event_key) OR NOT in(event_key,"{key}")') == len(exclude)
    assert q.source_query('203.0.113.7', 100, 200, CFG) == q.source_query('203.0.113.7', 100, 200, CFG, ())


@pytest.mark.parametrize('value,clean', [('10.10.10.1', '10.10.10.1'), (' 10.10.10.1 ', '10.10.10.1'), ('::1', '::1'),
                                         ('10.10.10.256', None), ('"x" OR 1=1', None), ('', None), (None, None)])
def test_addresses_are_checked_before_they_enter_a_search(value, clean):
    assert q.clean_ip(value) == clean


# H2(11/25 설치 세션 메모)의 기록 키 27개와 순서. occurrence는 없고 기록의 유일 키는 record_key다.
H2_KEYS = ('schema', 'record_key', 'cd', 'event_key', 'event_time', 'event_time_kst', 'index_time', 'host', 'status', 'src', 'method',
           'path', 'path_truncated', 'query', 'query_truncated', 'risk', 'band', 'threshold', 'evidence', 'evidence_kinds', 'evidence_note',
           'evidence_status', 'model_sha256', 'code_sha256', 'run_id', 'scored_at', 'lag_s')


def test_fixture_records_have_the_h2_keys_and_no_occurrence():
    for line in (FIXTURES / 'webrisk_synth.jsonl').read_text(encoding='utf-8').splitlines():
        record = json.loads(line)
        record.pop('_fixture')
        assert tuple(record) == H2_KEYS
        assert len(record['evidence_kinds']) == len(record['evidence'])
        assert record['evidence_note'] == ('참고용' if record['evidence'] else None)
    assert 'occurrence' not in q.RECORD_FIELDS and set(q.RECORD_FIELDS) <= set(H2_KEYS)
    assert 'occurrence' not in q.record_query({'v1.fiveeyes_web.100.' + 'a' * 64: 100})


def test_a_null_written_as_text_reads_as_missing():
    row = {'schema': 'fe-ml-webrisk/1', 'status': 'parse_fail', 'src': 'null', 'method': 'null', 'path': 'null', 'query': 'null',
           'risk': 'null', 'band': 'null', 'event_time': '100', 'evidence_status': 'n/a', 'threshold': '38'}
    record = q.normalize_record(row)
    assert [record[f] for f in ('src', 'method', 'path', 'query', 'risk', 'band')] == [None] * 6
    item = q.item_for('k', 100, record, None, 200, CFG)
    assert item['label'] == 'parse_fail' and item['request'] == '' and item['src'] is None
    assert q.normalize_record({'path': '/null', 'query': 'q=null'})['path'] == '/null'  # 값 전체가 null 글자일 때만


@pytest.mark.parametrize('query,masked', [
    ('q=1&password=hunter2', 'q=1&password=***'),
    ('api_key=a&sessionid=b&Authorization=c&monkey=d', 'api_key=***&sessionid=***&Authorization=***&monkey=***'),
    ('pass%77ord=x&pass%2577ord=y', 'pass%77ord=***&pass%2577ord=***'),  # 이름은 URL 디코딩을 2번까지
    ('pass%252577ord=z', 'pass%252577ord=z'),                            # 3번째 디코딩은 하지 않는다(채점기와 같음)
    ('token&page=2', 'token&page=2'),                                    # =이 없으면 그대로
    ('password=***', 'password=***'), ('', '')])
def test_mask_query_follows_the_scorer_rule(query, masked):
    assert q.mask_query(query) == masked
