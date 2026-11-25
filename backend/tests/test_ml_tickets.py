"""AI 미탐 의심 티켓(실시간 연동 2단계 C5). 시험 기준 ~/fe-notes/ml2_시험기준_20261125.json K1·K2·K5·K6·K9·P11, X8.

운영 앱(main.app)에 가짜 Splunk를 붙인다. 가짜는 SPL을 보고 세 검색(웹 근거 재조회, fiveeyes_ml 검색 A, IDS 짝짓기 검색 B)에
따로 답한다. 설정은 main.RULES의 ml만 바꾼다(rules.yaml 파일은 그대로, 끔이 기본).
"""
import base64
import dataclasses
import hashlib
import json
import re
import shutil
import sqlite3
import time
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main, queries_ml, ticket_labels
from app.tickets import MIGRATIONS_DIR, TicketStore, make_event_key

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}
WRITE = {**AUTH, 'X-FE-Request': '1'}
KALI = '10.10.10.100'
MODEL = 'ab' * 32
WEB_KEY = re.compile(r'v1\.fiveeyes_web\.\d+\.[0-9a-f]{64}')


def web_row(n, epoch):
    raw = f'{KALI} - - [25/Nov/2026:10:00:{n:02d} +0900] "GET /search.php?q={n}&password=hunter2 HTTP/1.1" 200 512 "-" "curl/8"'
    return dict(_raw=raw, index='fiveeyes_web', epoch=str(epoch), sourcetype='apache:access', host='victim', n_src=KALI,
                n_dst='192.168.20.10', n_dport='80', n_proto='tcp', n_action='200')


def ids_row(n, epoch):
    raw = f'2026-11-25T10:00:00+09:00 suricata[1]: [1:1000101:5] CUSTOM WEB SQLi {KALI}:{35000 + n} -> 192.168.20.10:80'
    return dict(_raw=raw, index='fiveeyes_ids', epoch=str(epoch), sourcetype='suricata:syslog', engine='suricata', sid='1000101',
                signature='CUSTOM WEB SQLi', n_src=KALI, n_dst='192.168.20.10', n_dport='80', n_proto='tcp', n_action='Drop',
                threat_type='SQL Injection')


def key_of(r):
    return make_event_key(r['index'], r['epoch'], r['_raw'])


def record(r, risk=54, model=MODEL, **over):
    band = 'suspect' if risk >= 38 else 'ref' if risk >= 30 else 'low'
    base = dict(event_key=key_of(r), record_key='fiveeyes_web:3:41', event_time=r['epoch'], scored_at=str(int(r['epoch']) + 60),
                src=KALI, method='GET', path='/search.php', query='q=1&password=hunter2', status='scored', risk=str(risk), band=band,
                threshold='38', evidence=['path:/search.php', 'kw:union select', 'x' * 40], evidence_status='ok',
                model_sha256=model, code_sha256='c' * 64, schema='fe-ml-webrisk/1')
    return dict(base, **over)


class FakeSplunk:
    def __init__(self):
        now = int(time.time())
        self.web = [web_row(n, now - 600 - n) for n in range(6)]
        self.ids = [ids_row(n, now - 700 - n) for n in range(3)]
        self.records = {key_of(r): record(r) for r in self.web}
        self.alerts = []          # 검색 B 결과(같은 출발지 경보). 비면 ① 미탐 의심
        self.calls = []
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle), base_url='https://splunk.test')

    def kinds(self):
        return ['ml' if 'index=fiveeyes_ml' in spl else 'pair' if 'pair_src' in spl else 'evidence' for spl in self.calls]

    def handle(self, request):
        spl = parse_qs(request.content.decode())['search'][0]
        self.calls.append(spl)
        if 'index=fiveeyes_ml' in spl:
            rows = [self.records[k] for k in WEB_KEY.findall(spl) if k in self.records]
        elif 'pair_src' in spl:
            rows = self.alerts
        else:
            hashes = set(re.findall(r'evidence_sha="([0-9a-f]{64})"', spl))
            rows = [r for r in self.web + self.ids if hashlib.sha256(r['_raw'].encode()).hexdigest() in hashes]
        return httpx.Response(200, text='\n'.join(json.dumps(dict(preview=False, result=dict(r))) for r in rows))


def enable(monkeypatch, **over):
    ml = dataclasses.replace(main.RULES.ml, **{'enabled': True, 'model_sha256': MODEL, 'coverage_start': 0, **over})
    monkeypatch.setattr(main, 'RULES', dataclasses.replace(main.RULES, ml=ml))


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    monkeypatch.setattr(main.settings, 'soc_data_dir', str(tmp_path))
    main.result_cache.clear()
    with TestClient(main.app) as c:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        c.splunk = FakeSplunk()
        main.app.state.splunk = c.splunk.client
        c.db = tmp_path / 'soc.db'
        enable(monkeypatch)
        yield c
    main.result_cache.clear()


def ai_body(c, n=0, **extra):
    return dict(event_keys=[key_of(c.splunk.web[n])], title='AI 미탐 의심 · GET /search.php', severity='medium', assignee='시험담당',
                ai_suspect=True, **extra)


def create_ai(c, n=0):
    r = c.post('/api/tickets', headers=WRITE, json=ai_body(c, n))
    assert r.status_code == 201, r.text
    return r.json()


def count(c, table):
    conn = sqlite3.connect(c.db)
    try:
        return conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
    finally:
        conn.close()


def test_K1_ai_ticket_keeps_origin_score_and_history_together(api):
    body = create_ai(api)
    ticket, scores = body['ticket'], body['ai_scores']
    assert ticket['origin'] == 'ai_suspect' and ticket['severity'] == 'medium' and ticket['primary_src'] == KALI
    assert len(body['events']) == 1 and len(scores) == 1
    score = scores[0]
    assert score['event_key'] == key_of(api.splunk.web[0]) and score['label'] == 'suspect_unpaired' and score['risk'] == 54
    assert score['band'] == 'suspect' and score['threshold'] == 38 and score['ids_state'] == 'none' and score['ids_count'] == 0
    assert score['ids_unit'] == 'source' and score['pairing_version'] == 'source-60-v1' and score['model_sha256'] == MODEL
    assert score['evidence'] == ['path:/search.php', 'kw:union select', 'x' * 30 + '…'] and score['attached_by'] == 'analyst'
    actions = [h['action'] for h in body['history']]
    assert actions == ['create', 'attach_event', 'attach_ai_score']
    assert len({h['at'] for h in body['history']}) == 1
    assert body['history'][2]['text'] == '미탐 의심(경보 없는 출발지) · AI 위험도 54(참고용)'
    assert ticket_labels.ACTION['attach_ai_score'] == 'AI 위험도 기록(참고용)'


def test_X8_the_stored_query_never_keeps_a_secret(api):
    body = create_ai(api)
    assert body['ai_scores'][0]['query'] == 'q=1&password=***'
    conn = sqlite3.connect(api.db)
    stored = conn.execute('SELECT * FROM ticket_ai_scores').fetchall() + conn.execute("SELECT note FROM ticket_history WHERE action='attach_ai_score'").fetchall()
    conn.close()
    assert 'hunter2' not in json.dumps(body['ai_scores']) and 'hunter2' not in repr(stored)  # 웹 원문(ticket_events)은 기존대로


def test_K1_a_failed_score_insert_leaves_nothing(tmp_path):
    store = TicketStore(tmp_path)
    store.migrate()
    event = dict(event_key='v1.fiveeyes_web.1.' + 'a' * 64, event_index='fiveeyes_web', sourcetype='w', event_time='2026-11-25T10:00:00+09:00',
                 engine=None, action=None, src=KALI, dst=None, dport=None, proto=None, signature=None, sid=None, threat_type=None,
                 raw_excerpt='r', occurrences=1, detail_json='{}')
    bad = dict(event_key=event['event_key'], event_time=event['event_time'], record_key=None, src=KALI, method='GET', path='/', query='',
               risk=101, band='suspect', label='suspect_unpaired', threshold=38, evidence_json='[]', evidence_status=None, ids_state='none',
               ids_count=0, ids_unit='source', ids_checked_at=None, pairing_version='source-60-v1', model_sha256=MODEL, code_sha256=None,
               scored_at=None)
    with pytest.raises(sqlite3.IntegrityError):
        store.create(dict(title='t', severity='medium'), [event], 'analyst', [bad])
    conn = sqlite3.connect(store.path)
    try:
        assert [conn.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0] for t in
                ('tickets', 'ticket_events', 'ticket_history', 'ticket_ai_scores', 'ticket_sequence')] == [0, 0, 0, 0, 0]
    finally:
        conn.close()


@pytest.mark.parametrize('case', ['paired', 'no_record', 'reference'])
def test_K2_no_unpaired_score_saves_nothing_and_uses_no_number(api, case):
    web = api.splunk.web[0]
    if case == 'paired':
        api.splunk.alerts = [dict(pair_src=KALI, sec=str(int(web['epoch']) + 10), count='2')]
    elif case == 'no_record':
        api.splunk.records.pop(key_of(web))
    else:
        api.splunk.records[key_of(web)] = record(web, risk=33)
    r = api.post('/api/tickets', headers=WRITE, json=ai_body(api))
    assert r.status_code == 409 and r.json()['code'] == 'ai_not_found'
    assert 'evidence' not in api.splunk.kinds()  # 웹 원문 재조회 전에 거절
    assert [count(api, t) for t in ('tickets', 'ticket_events', 'ticket_ai_scores', 'ticket_sequence')] == [0, 0, 0, 0]
    later = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.ids[0])], title='t', severity='low'))
    assert later.json()['ticket']['id'].endswith('-001')


def test_K9_model_mismatch_is_refused(api):
    web = api.splunk.web[0]
    api.splunk.records[key_of(web)] = record(web, model='cd' * 32)
    r = api.post('/api/tickets', headers=WRITE, json=ai_body(api))
    assert r.status_code == 409 and r.json()['code'] == 'ai_model_mismatch'
    assert count(api, 'tickets') == 0 and count(api, 'ticket_sequence') == 0
    # 한 근거라도 모델이 다르면 전체 거절(다른 근거가 ①이어도)
    second = api.splunk.web[1]
    body = ai_body(api)
    body['event_keys'].append(key_of(second))
    r = api.post('/api/tickets', headers=WRITE, json=body)
    assert r.status_code == 409 and r.json()['code'] == 'ai_model_mismatch' and count(api, 'tickets') == 0


def test_ai_ticket_evidence_is_web_only(api):
    body = ai_body(api)
    body['event_keys'].append(key_of(api.splunk.ids[0]))
    r = api.post('/api/tickets', headers=WRITE, json=body)
    assert r.status_code == 422 and r.json()['code'] == 'ai_web_only' and api.splunk.calls == []


def test_F8_off_refuses_ai_tickets_but_not_network_ones(api, monkeypatch):
    enable(monkeypatch, enabled=False)
    r = api.post('/api/tickets', headers=WRITE, json=ai_body(api))
    assert r.status_code == 404 and r.json()['code'] == 'ml_disabled' and api.splunk.calls == []
    ok = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.web[0])], title='웹', severity='low'))
    assert ok.status_code == 201 and 'origin' not in ok.json()['ticket'] and 'ai_scores' not in ok.json()


def test_the_client_cannot_send_scores(api):
    r = api.post('/api/tickets', headers=WRITE, json=ai_body(api, risk=99))
    assert r.status_code == 422 and count(api, 'tickets') == 0


def start(c, tid):
    assert c.post(f'/api/tickets/{tid}/status', headers=WRITE, json=dict(status='investigating')).status_code == 200


def test_K5_block_request_waits_for_a_true_positive_verdict(api):
    tid = create_ai(api)['ticket']['id']
    start(api, tid)
    request = dict(target=KALI, reason='AI 미탐 의심 티켓 · 정탐 판정 뒤 차단 요청')
    r = api.post(f'/api/tickets/{tid}/response-requests', headers=WRITE, json=request)
    assert r.status_code == 409 and r.json()['code'] == 'ai_verdict_required'
    for verdict in ('false_positive', 'benign'):
        assert api.patch(f'/api/tickets/{tid}', headers=WRITE, json=dict(verdict=verdict)).status_code == 200
        assert api.post(f'/api/tickets/{tid}/response-requests', headers=WRITE, json=request).status_code == 409
    assert api.patch(f'/api/tickets/{tid}', headers=WRITE, json=dict(verdict='true_positive')).status_code == 200
    r = api.post(f'/api/tickets/{tid}/response-requests', headers=WRITE, json=request)
    assert r.status_code == 201 and r.json()['ticket']['status'] == 'response_requested'


def test_K6_network_tickets_still_request_blocks_before_a_verdict(api):
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.ids[0])], title='IDS', severity='high', assignee='시험담당'))
    tid = r.json()['ticket']['id']
    start(api, tid)
    r = api.post(f'/api/tickets/{tid}/response-requests', headers=WRITE, json=dict(target=KALI, reason='공격 출발지'))
    assert r.status_code == 201
    assert 'fiveeyes_ml' not in ' '.join(api.splunk.calls)


def test_adding_evidence_to_an_ai_ticket_adds_its_score(api):
    tid = create_ai(api)['ticket']['id']
    second = api.splunk.web[1]
    api.splunk.alerts = [dict(pair_src=KALI, sec=str(int(second['epoch']) + 5), count='3')]
    main.result_cache.clear()
    r = api.post(f'/api/tickets/{tid}/events', headers=WRITE, json=dict(event_keys=[key_of(second)]))
    assert r.status_code == 200
    scores = r.json()['ai_scores']
    assert [s['label'] for s in scores] == ['suspect_unpaired', 'suspect_paired'] and scores[1]['ids_count'] == 3
    # 웹이 아닌 근거는 점수 없이 붙는다
    r = api.post(f'/api/tickets/{tid}/events', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.ids[0])]))
    assert r.status_code == 200 and len(r.json()['ai_scores']) == 2 and len(r.json()['events']) == 3


def test_F8_off_still_lets_evidence_be_added_without_scores(api, monkeypatch):
    tid = create_ai(api)['ticket']['id']
    enable(monkeypatch, enabled=False)
    calls = len(api.splunk.calls)
    r = api.post(f'/api/tickets/{tid}/events', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.web[2])]))
    assert r.status_code == 200 and len(r.json()['ai_scores']) == 1 and len(r.json()['events']) == 2
    assert 'ml' not in api.splunk.kinds()[calls:]


def test_evidence_on_network_tickets_reads_no_ai(api):
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.ids[0])], title='IDS', severity='high'))
    tid = r.json()['ticket']['id']
    r = api.post(f'/api/tickets/{tid}/events', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.web[0])]))
    assert r.status_code == 200 and 'ai_scores' not in r.json() and 'ml' not in api.splunk.kinds()


def test_P11_stored_scores_do_not_follow_later_changes(api, monkeypatch):
    body = create_ai(api)
    tid, before = body['ticket']['id'], body['ai_scores']
    web = api.splunk.web[0]
    api.splunk.records[key_of(web)] = record(web, risk=90)
    api.splunk.alerts = [dict(pair_src=KALI, sec=str(int(web['epoch'])), count='9')]
    enable(monkeypatch, pair_seconds=90)
    main.result_cache.clear()
    after = api.get(f'/api/tickets/{tid}', headers=AUTH).json()['ai_scores']
    assert after == before and after[0]['pairing_version'] == 'source-60-v1' and after[0]['risk'] == 54


# ---- K6: 0004 뒤에도 네트워크·MDR 티켓 응답은 0004 전과 같다(ml이 꺼져 있어도 켜져 있어도) -----------------------

TIME = re.compile(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d')


def stable(value):
    """시각은 실행마다 달라지므로 자리만 남긴다."""
    if isinstance(value, dict):
        return {k: stable(v) for k, v in value.items() if k != 'elapsed_seconds'}
    if isinstance(value, list):
        return [stable(v) for v in value]
    if isinstance(value, str) and TIME.match(value):
        return 'T'
    return value


def store_at(folder, versions):
    migrations = folder / 'migrations'
    migrations.mkdir(parents=True)
    for path in sorted(MIGRATIONS_DIR.glob('*.sql')):
        if int(path.name[:4]) in versions:
            shutil.copy(path, migrations / path.name)
    store = TicketStore(folder / 'data', migrations)
    store.migrate()
    return store


def network_event():
    return dict(event_key='v1.fiveeyes_ids.1795400000.' + 'b' * 64, event_index='fiveeyes_ids', sourcetype='suricata:syslog',
                event_time='2026-11-25T10:00:00+09:00', engine='suricata', action='Drop', src=KALI, dst='192.168.20.10', dport='80',
                proto='tcp', signature='CUSTOM WEB SQLi', sid='1000101', threat_type='SQL Injection', raw_excerpt='r', occurrences=1,
                detail_json='{"actor": null}')


MDR_ALERT = dict(detected_at='2026-11-25T09:00:00+09:00', host_name='victim-pc', vendor_severity='high', detection_name='Mimikatz',
                 file_sha256=None, console_url=None, note=None)


def walk(store):
    """네트워크 티켓 하나를 대응 요청·종결까지, MDR 티켓 하나를 만든다. 공개 메서드만."""
    a = store.create(dict(title='IDS', severity='high', assignee='담당', primary_src=KALI), [network_event()], 'analyst')['ticket']['id']
    store.set_status(a, 'investigating', '', 'analyst')
    store.add_response_request(a, 'ip_block', KALI, '공격 출발지', False, 'analyst')
    store.patch(a, dict(verdict='true_positive'), 'analyst')
    store.comment(a, '메모', 'analyst')
    b = store.create_mdr(dict(title='MDR', assignee='담당'), [MDR_ALERT], 'analyst')['ticket']['id']
    return [store.get(a), store.get(b), store.list(), store.stats()]


def test_K6_network_and_mdr_responses_match_a_v3_database(tmp_path):
    v3 = walk(store_at(tmp_path / 'v3', {1, 2, 3}))
    v4 = walk(store_at(tmp_path / 'v4', {1, 2, 3, 4}))
    assert stable(v4) == stable(v3)
    assert 'origin' not in json.dumps(v4) and 'ai_scores' not in json.dumps(v4)


def test_history_label_for_scores_is_plain_text():
    entry = dict(action='attach_ai_score', from_value=None, to_value='v1.fiveeyes_web.1.' + 'a' * 64, note='참고 · AI 위험도 33(참고용)')
    assert ticket_labels.history_text(entry, {}) == '참고 · AI 위험도 33(참고용)'
    assert set(ticket_labels.AI_LABEL) == set(queries_ml.SNAPSHOT_LABELS)
