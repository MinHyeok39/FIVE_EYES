"""AI 웹 위험도 API(/api/ml/*). 시험 기준 ~/fe-notes/ml2_시험기준_20261125.json D2·D6·P4·P10·S1~S3·S6·S7, F8.

main.py에 연결하기 전이라 시험용 앱에 라우터만 올린다. Splunk 호출은 main.search()를 그대로 쓰고 응답은 MockTransport가 준다.
기간 검사(check_search_range)는 fixture의 '지금'으로 고정한다(실제 날짜가 지나도 시험이 깨지지 않게).
"""
import asyncio
import base64
import json
import re
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import main, ml_routes
from app import queries_ml as q
from app.tickets import TicketError, TicketStore, make_event_key, snapshot_event

FIXTURES = Path(__file__).parent / 'fixtures' / 'ml'
EXPECTED = json.loads((FIXTURES / 'expected_labels.json').read_text(encoding='utf-8'))
IDS_ROWS = json.loads((FIXTURES / 'ids_synth.json').read_text(encoding='utf-8'))
NOW = EXPECTED['now']
PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}


def splunk_rows():
    rows = {}
    for line in (FIXTURES / 'webrisk_synth.jsonl').read_text(encoding='utf-8').splitlines():
        record = json.loads(line)
        record.pop('_fixture')
        row = {k: (v if isinstance(v, list) else str(v).lower() if isinstance(v, bool) else str(v))
               for k, v in record.items() if v is not None and v != []}  # Splunk 응답처럼: null은 뺌, 참·거짓은 true/false
        rows[record['event_key']] = row
    return rows


class FakeSplunk:
    """검색 A(fiveeyes_ml 키 조회)·B(Suricata 짝짓기)·요약·출발지 기록을 답한다."""
    def __init__(self):
        self.records = splunk_rows()
        self.calls, self.fail_ids, self.fail_ml, self.delay, self.ids_flood = [], None, None, 0, 0
        self.active = self.peak = 0
        self.summary_counts = {}
        self.source_records = None    # 같은 출발지 AI 기록을 기록 목록으로 계산할 때만(아래 source_rows)
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle), base_url='https://splunk.test')

    def source_rows(self, spl):
        """source_query의 답을 self.source_records로 계산한다. 검색 명령(search) 뒤, 첫 | 앞의 낱말은 Splunk처럼 읽는다:
        이름=값은 필드 조건이고, 그 밖의 낱말은 기록 본문(_raw)에 있어야 하는 검색어다. 그래서 'search search index=…'로
        시작하는 검색은 본문에 search가 든 기록만 찾는다(12/2 운영 Splunk에서 본 동작)."""
        head, tail = spl.split(' | append [', 1)

        def events(text):
            words = text.split(' | ', 1)[0].split()
            assert words[0] == 'search', words[0]
            terms = [w for w in words[1:] if '=' not in w]
            src = re.search(r'src="([^"]+)"', text).group(1)
            left_out = set(re.findall(r'"(v1\.fiveeyes_web\.[^"]+)"', text.split(' | eval bucket=', 1)[0]))
            latest = {}
            for record in sorted(self.source_records, key=lambda r: -float(r['scored_at'])):
                if record['src'] == src and all(t in record['_raw'] for t in terms) and record['event_key'] not in left_out:
                    latest.setdefault(record['event_key'], record)
            return list(latest.values())

        threshold = int(re.search(r'risk>=(\d+)', spl).group(1))
        bucket = lambda r: 'suspect' if int(r['risk']) >= threshold else 'low'
        counts = {}
        for record in events(head):
            counts[bucket(record)] = counts.get(bucket(record), 0) + 1
        recent = sorted((r for r in events(tail) if bucket(r) == 'suspect'), key=lambda r: -int(r['event_time']))[:20]
        return ([dict(row_type='count', bucket=name, count=str(n)) for name, n in counts.items()]
                + [dict(row_type='recent', event_key=r['event_key'], event_time=r['event_time'], method='GET', path=r['path'], risk=r['risk']) for r in recent])

    async def handle(self, request):
        spl = parse_qs(request.content.decode())['search'][0]
        self.calls.append(spl)
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            if spl.startswith('search index=fiveeyes_ids'):
                if self.fail_ids:
                    return httpx.Response(self.fail_ids)
                if self.ids_flood:
                    return self.lines([IDS_ROWS[0]] * self.ids_flood)
                wanted = set(re.findall(r'"([0-9a-fA-F:.]+)"', spl.split('| where in(pair_src,')[1].split(')')[0]))
                return self.lines([r for r in IDS_ROWS if r['pair_src'] in wanted])
            if self.fail_ml:
                return httpx.Response(self.fail_ml)
            if '| append [' in spl and self.source_records is not None:
                return self.lines(self.source_rows(spl))
            if '| append [' in spl:
                return self.lines([dict(row_type='count', bucket='suspect', count='2'), dict(row_type='count', bucket='low', count='9'),
                                   dict(row_type='recent', event_key='k', event_time='1795399000', method='GET', path='/a‮.php',
                                        risk='70', evidence=['<script>', 'x' * 40])])
            if '| stats count by src' in spl:
                srcs = re.findall(r'\(src="([^"]+)" earliest=', spl)
                return self.lines([dict(src=s, count=str(self.summary_counts.get(s, 0))) for s in srcs])
            keys = set(re.findall(r'"(v1\.fiveeyes_web\.[^"]+)"', spl))
            return self.lines([self.records[k] for k in keys if k in self.records])
        finally:
            self.active -= 1

    @staticmethod
    def lines(rows):
        return httpx.Response(200, text='\n'.join(json.dumps(dict(preview=False, result=r)) for r in rows))


class Tickets:
    def __init__(self, detail):
        self.detail = detail

    def get(self, ticket_id):
        if ticket_id != 'FE-20261122-001':
            raise TicketError(404, '티켓이 없습니다', 'not_found')
        return self.detail


def make_cfg(**over):
    return SimpleNamespace(**dict(EXPECTED['cfg'], **{'enabled': True, **over}))


@pytest.fixture
def ml(monkeypatch):
    state = SimpleNamespace(cfg=make_cfg(), demo=False, tickets=Tickets({'events': []}))
    fake = FakeSplunk()
    original = main.check_search_range
    monkeypatch.setattr(main, 'check_search_range', lambda e, l, now=None: original(e, l, NOW))
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    main.app.state.splunk = fake.client
    main.result_cache.clear()
    app = FastAPI()
    app.add_exception_handler(TicketError, main.ticket_error)
    app.include_router(ml_routes.create_router(main.analyst, main.search, main.cached, lambda: state.cfg, lambda: state.demo,
                                               lambda: state.tickets, now=lambda: NOW))
    with TestClient(app) as client:
        client.fake, client.state = fake, state
        yield client
    main.result_cache.clear()


def all_keys():
    return ','.join(EXPECTED['keys'].values())


def test_constants_match_main():
    assert ml_routes.SOURCE_RANGES == {k: main.SECONDS[k] for k in ('24h', '7d')}


def test_meta_reads_no_splunk_and_carries_the_numbers(ml):
    body = ml.get('/api/ml/meta', headers=AUTH).json()
    assert body['enabled'] is True and body['mode'] == 'live' and body['threshold'] == 38 and body['reference_min'] == 30
    assert body['pairing'] == {'name': 'source', 'version': 'source-60-v1', 'unit': 'source'}
    assert body['model_short'] == EXPECTED['cfg']['model_sha256'][:8] and body['coverage_start'] == EXPECTED['cfg']['coverage_start']
    assert ml.fake.calls == []


def test_D2_labels_through_the_api_match_the_fixture(ml):
    body = ml.get('/api/ml/web-risk', params={'keys': all_keys()}, headers=AUTH).json()
    names = {v: k for k, v in EXPECTED['keys'].items()}
    assert {names[k]: i['label'] for k, i in body['items'].items()} == EXPECTED['labels']
    assert body['pairing']['version'] == 'source-60-v1' and body['mode'] == 'live' and body['notes']
    item = body['items'][EXPECTED['keys']['r04_paired_plus60']]
    assert item['ids'] == {'state': 'found', 'count': 2, 'unit': 'source', 'checked_at': NOW}


def test_S1_S2_two_searches_then_cache(ml):
    ml.get('/api/ml/web-risk', params={'keys': all_keys()}, headers=AUTH)
    assert len(ml.fake.calls) == 2
    assert ml.fake.calls[0].startswith('search index=fiveeyes_ml') and ml.fake.calls[1].startswith('search index=fiveeyes_ids')
    ml.get('/api/ml/web-risk', params={'keys': all_keys()}, headers=AUTH)
    assert len(ml.fake.calls) == 2


def test_S1_no_suspect_means_one_search_and_skipped_keys_none(ml):
    k = EXPECTED['keys']
    ml.get('/api/ml/web-risk', params={'keys': ','.join([k['r01_low29'], k['r02_ref30']])}, headers=AUTH)
    assert len(ml.fake.calls) == 1
    body = ml.get('/api/ml/web-risk', params={'keys': ','.join([k['k03_before_t0'], k['k04_older_30d']])}, headers=AUTH).json()
    assert len(ml.fake.calls) == 1
    assert {i['label'] for i in body['items'].values()} == {'not_covered', 'out_of_range'}


@pytest.mark.parametrize('status', [500, 403])
def test_P4_pairing_failure_is_unknown_never_unpaired(ml, status):
    ml.fake.fail_ids = status
    body = ml.get('/api/ml/web-risk', params={'keys': all_keys()}, headers=AUTH).json()
    labels = [i['label'] for i in body['items'].values()]
    assert 'suspect_unpaired' not in labels and 'suspect_paired' not in labels and 'suspect_unknown' in labels


def test_P4_too_many_pairing_rows_is_unknown(ml, monkeypatch):
    monkeypatch.setattr(main, 'SEARCH_MAX_ROWS', 30)  # 검색 A(18행)는 통과, 검색 B만 넘게
    ml.fake.ids_flood = 31
    body = ml.get('/api/ml/web-risk', params={'keys': all_keys()}, headers=AUTH)
    labels = [i['label'] for i in body.json()['items'].values()]
    assert 'suspect_unpaired' not in labels and 'suspect_unknown' in labels


def test_record_search_failure_fails_the_ai_request_only(ml):
    ml.fake.fail_ml = 500
    response = ml.get('/api/ml/web-risk', params={'keys': all_keys()}, headers=AUTH)
    assert response.status_code == 502


@pytest.mark.parametrize('keys', [
    ','.join(f'v1.fiveeyes_web.{1795390000 + i}.' + 'a' * 64 for i in range(51)),
    'v1.fiveeyes_ids.1795390000.' + 'a' * 64, 'not-a-key', ''])
def test_S6_bad_keys_are_refused(ml, keys):
    assert ml.get('/api/ml/web-risk', params={'keys': keys}, headers=AUTH).status_code == 422
    assert ml.fake.calls == []


@pytest.mark.parametrize('path', ['/api/ml/meta', '/api/ml/web-risk?keys=x', '/api/ml/source?src=10.10.10.1',
                                  '/api/ml/source-summary?src=10.10.10.1&earliest=1&latest=2',
                                  '/api/ml/tickets/FE-20261122-001/source-summary'])
def test_S7_authentication_is_required(ml, path):
    assert ml.get(path).status_code == 401


def test_F8_disabled_turns_off_live_lookups_only(ml):
    ml.state.cfg = make_cfg(enabled=False)
    assert ml.get('/api/ml/meta', headers=AUTH).json()['enabled'] is False
    for path in ('/api/ml/web-risk?keys=' + EXPECTED['keys']['r01_low29'], '/api/ml/source?src=10.10.10.1',
                 '/api/ml/source-summary?src=10.10.10.1&earliest=1795390000&latest=1795399000',
                 '/api/ml/tickets/FE-20261122-001/source-summary'):
        response = ml.get(path, headers=AUTH)
        assert response.status_code == 404 and response.json()['code'] == 'ml_disabled', path
    assert ml.fake.calls == []


def test_D6_demo_calls_no_splunk(ml):
    ml.state.demo = True
    assert ml.get('/api/ml/web-risk', params={'keys': all_keys()}, headers=AUTH).json() == {'mode': 'demo', 'items': {}}
    assert ml.get('/api/ml/meta', headers=AUTH).json()['mode'] == 'demo'
    assert ml.get('/api/ml/source', params={'src': '10.10.10.1'}, headers=AUTH).json()['mode'] == 'demo'
    assert ml.fake.calls == []


def test_S3_ai_searches_run_one_at_a_time(ml, monkeypatch):
    monkeypatch.setattr(ml_routes, 'ml_gate', asyncio.Semaphore(1))  # 이 시험의 이벤트 루프에서 새로
    monkeypatch.setattr(main, 'gate', asyncio.Semaphore(main.MAX_CONCURRENT_SEARCHES))
    ml.fake.delay = 0.05
    k = EXPECTED['keys']

    async def run():
        transport = httpx.ASGITransport(app=ml.app)
        async with httpx.AsyncClient(transport=transport, base_url='http://t') as client:
            groups = [[k['r01_low29']], [k['r02_ref30']], [k['r03_ref37']], [k['r09_parse_fail']]]
            await asyncio.gather(*(client.get('/api/ml/web-risk', params={'keys': g[0]}, headers=AUTH) for g in groups))

    asyncio.run(run())
    assert len(ml.fake.calls) == 4 and ml.fake.peak == 1


def test_source_summary_one_search_for_all_sources(ml):
    ml.fake.summary_counts = {'10.10.10.101': 7}
    body = ml.get('/api/ml/source-summary', params={'src': '10.10.10.101,10.10.10.100', 'earliest': 1795390001, 'latest': 1795399999},
                  headers=AUTH).json()
    assert body['counts'] == {'10.10.10.101': 7, '10.10.10.100': 0}
    assert len(ml.fake.calls) == 1 and 'earliest=1795389960 latest=1795400040' in ml.fake.calls[0]


@pytest.mark.parametrize('params', [
    {'src': '10.10.10.999', 'earliest': 1795390000, 'latest': 1795399000},
    {'src': ','.join(f'10.10.10.{i}' for i in range(11)), 'earliest': 1795390000, 'latest': 1795399000},
    {'src': '10.10.10.1', 'earliest': 1795399000, 'latest': 1795390000},
    {'src': '10.10.10.1', 'earliest': 1795390000, 'latest': NOW + 3600},
    {'src': '10.10.10.1', 'earliest': NOW - 20 * 86400, 'latest': NOW}])
def test_source_summary_refuses_bad_input(ml, params):
    assert ml.get('/api/ml/source-summary', params=params, headers=AUTH).status_code == 422


def test_P10_ids_ticket_summary_uses_the_ticket_evidence_times(ml):
    ml.state.tickets = Tickets({'events': [
        dict(index='fiveeyes_ids', src='10.10.10.101', event_time='2026-11-22T10:00:00+09:00', detail={}),
        dict(index='fiveeyes_ids', src='10.10.10.101', event_time='2026-11-22T10:05:00+09:00', detail={}),
        dict(index='fiveeyes_ids', src='192.168.20.10', event_time='2026-11-22T10:01:00+09:00',
             detail={'actor': {'ip': '10.10.10.100', 'server': '192.168.20.10'}}),
        dict(index='fiveeyes_web', src='10.10.10.105', event_time='2026-11-22T10:02:00+09:00', detail={}),
    ]})
    ml.fake.summary_counts = {'10.10.10.101': 4, '10.10.10.100': 1}
    body = ml.get('/api/ml/tickets/FE-20261122-001/source-summary', headers=AUTH).json()
    assert body['counts'] == {'10.10.10.100': 1, '10.10.10.101': 4}
    t0 = 1795309200  # 2026-11-22 10:00:00 KST
    assert body['spans'] == [dict(src='10.10.10.100', earliest=t0 + 60 - 60, latest=t0 + 60 + 61),
                             dict(src='10.10.10.101', earliest=t0 - 60, latest=t0 + 300 + 61)]
    assert ml.get('/api/ml/tickets/FE-20261122-999/source-summary', headers=AUTH).status_code == 404


def test_P10_with_a_real_ticket_store(ml, tmp_path):
    """가짜가 아닌 TicketStore.get() 모양 그대로(event_index → index, detail은 JSON에서 읽은 dict)."""
    store = TicketStore(tmp_path)
    store.migrate()
    row = {'_time': 1795309200, 'index': 'fiveeyes_ids', 'sourcetype': 'suricata', '_raw': 'r1', 'engine': 'suricata', 'n_src': '10.10.10.101',
           'n_dst': '192.168.20.10', 'signature': 's'}
    web = dict(row, index='fiveeyes_web', sourcetype='web', _raw='w1', n_src='10.10.10.105', engine=None)
    events = [snapshot_event(make_event_key(r['index'], r['_time'], r['_raw']), r) for r in (row, web)]
    ticket_id = store.create(dict(title='t', severity='low'), events, 'analyst')['ticket']['id']
    ml.state.tickets = store
    ml.fake.summary_counts = {'10.10.10.101': 2}
    body = ml.get(f'/api/ml/tickets/{ticket_id}/source-summary', headers=AUTH).json()
    assert body['counts'] == {'10.10.10.101': 2} and body['spans'] == [dict(src='10.10.10.101', earliest=1795309200 - 60, latest=1795309200 + 61)]


def test_ticket_without_ids_evidence_needs_no_search(ml):
    body = ml.get('/api/ml/tickets/FE-20261122-001/source-summary', headers=AUTH).json()
    assert body['counts'] == {} and ml.fake.calls == []


def test_same_source_record_is_text_only(ml):
    body = ml.get('/api/ml/source', params={'src': '10.10.10.101', 'range': '7d'}, headers=AUTH).json()
    assert body['counts'] == {'suspect': 2, 'low': 9} and body['range'] == '7d' and body['latest'] - body['earliest'] == 604800
    assert body['recent'] == [dict(event_key='k', event_time=1795399000, request='GET /a.php', risk=70, evidence=['<script>', 'x' * 30 + '…'])]
    assert ml.get('/api/ml/source', params={'src': '10.10.10.101', 'range': '30d'}, headers=AUTH).status_code == 422
    assert ml.get('/api/ml/source', params={'src': 'x'}, headers=AUTH).status_code == 422


def test_verify_ml_uses_the_same_cache_as_the_screen(ml):
    ml.get('/api/ml/web-risk', params={'keys': all_keys()}, headers=AUTH)
    calls = len(ml.fake.calls)
    verify = ml_routes.make_verify_ml(main.search, main.cached, lambda: ml.state.cfg, now=lambda: NOW)
    checked = asyncio.run(verify(list(EXPECTED['keys'].values())))
    assert len(ml.fake.calls) == calls
    item, snapshot = checked[EXPECTED['keys']['r07_unpaired_quiet']]
    assert item['label'] == 'suspect_unpaired' and snapshot['label'] == 'suspect_unpaired' and snapshot['pairing_version'] == 'source-60-v1'


# ---- 같은 출발지 AI 기록: 건수와 표가 같은 조건, 지금 보고 있는 기록은 둘 다에서 뺀다 ---------------------------------------
# 고친 문제(12/2 운영에서 확인): 표를 만드는 append 안의 검색이 'search search index=…'로 시작해 두 번째 search가 검색어가 됐다.
# 본문에 search가 든 기록만 표에 나와, 건수는 1인데 표는 0행이었다.

SAME_SRC = '203.0.113.7'


def ai_record(n, risk, path='/login.php', src=SAME_SRC, scored=0):
    key = f'v1.fiveeyes_web.{1795390000 + n}.{n:064x}'
    return dict(event_key=key, src=src, event_time=str(1795390000 + n), scored_at=str(1795390040 + n + scored), risk=str(risk), path=path,
                _raw=json.dumps(dict(event_key=key, src=src, path=path, risk=risk)))


def same_source(ml, **params):
    return ml.get('/api/ml/source', params=dict(src=SAME_SRC, range='7d', **params), headers=AUTH)


def test_same_source_count_and_table_agree_for_a_record_without_the_word_search(ml):
    one = ai_record(1, 70)
    assert 'search' not in one['_raw']
    ml.fake.source_records = [one, ai_record(2, 12), ai_record(3, 90, src='203.0.113.8')]
    body = same_source(ml).json()
    assert body['counts'] == {'suspect': 1, 'low': 1} and body['excluded'] == 0
    assert [r['event_key'] for r in body['recent']] == [one['event_key']]          # 건수 1이면 표도 1행


def test_a_second_search_word_in_the_table_search_is_what_emptied_the_table(ml):
    """재현: 고치기 전의 검색문 꼴('append [search search index=…')이면 건수는 1인데 표는 0행이다."""
    cfg = ml.state.cfg
    fixed = q.source_query(SAME_SRC, NOW - 600, NOW, cfg)
    broken = fixed.replace(' | append [search ', ' | append [search search ')
    assert broken != fixed and 'search search' not in fixed
    plain, with_word = ai_record(1, 70), ai_record(2, 80, path='/search.php')
    ml.fake.source_records = [plain]
    rows = ml.fake.source_rows(broken)
    assert [r['count'] for r in rows if r['row_type'] == 'count'] == ['1'] and not [r for r in rows if r['row_type'] == 'recent']
    ml.fake.source_records = [plain, with_word]
    rows = ml.fake.source_rows(broken)                                             # 운영에서 본 것: search가 든 기록만 표에 남는다
    assert [r['event_key'] for r in rows if r['row_type'] == 'recent'] == [with_word['event_key']]
    rows = ml.fake.source_rows(fixed)
    assert [r['event_key'] for r in rows if r['row_type'] == 'recent'] == [with_word['event_key'], plain['event_key']]


def test_the_record_on_screen_is_left_out_of_the_count_and_the_table(ml):
    mine, other = ai_record(1, 70), ai_record(2, 55)
    ml.fake.source_records = [mine, other]
    body = same_source(ml, exclude=mine['event_key']).json()
    assert body['counts'] == {'suspect': 1} and body['excluded'] == 1
    assert [r['event_key'] for r in body['recent']] == [other['event_key']]
    ml.fake.source_records = [mine]                                                # 지금 보는 기록뿐이면 건수도 표도 0: 화면은 '다른 기록 없음'
    main.result_cache.clear()
    body = same_source(ml, exclude=mine['event_key']).json()
    assert body['counts'] == {} and body['recent'] == [] and body['excluded'] == 1


def test_an_event_scored_twice_is_one_row_and_one_count(ml):
    first, again = ai_record(1, 70), ai_record(1, 70, scored=500)
    assert first['event_key'] == again['event_key']
    ml.fake.source_records = [first, again]
    body = same_source(ml).json()
    assert body['counts'] == {'suspect': 1} and len(body['recent']) == 1


def test_exclude_takes_web_keys_only_and_is_part_of_the_cache_key(ml):
    a, b = ai_record(1, 70), ai_record(2, 60)
    ml.fake.source_records = [a, b]
    assert same_source(ml, exclude='x').status_code == 422
    assert same_source(ml, exclude=a['event_key'].replace('fiveeyes_web', 'fiveeyes_ids')).status_code == 422
    assert same_source(ml, exclude=','.join(ai_record(n, 1)['event_key'] for n in range(q.MAX_KEYS + 1))).status_code == 422
    assert ml.fake.calls == []                                                     # 거부된 요청은 검색하지 않는다
    same_source(ml)
    same_source(ml, exclude=f"{a['event_key']},{b['event_key']}")
    same_source(ml, exclude=f"{b['event_key']},{a['event_key']}")                  # 순서만 다른 요청은 같은 검색
    assert len(ml.fake.calls) == 2
    assert ml.fake.calls[1].count(f'NOT in(event_key,"{a["event_key"]}","{b["event_key"]}")') == 2   # 건수 쪽과 표 쪽 모두

