"""N3-1 MDR(fiveeyes_mdr) 검증 탐지 백엔드 시험.

필수(승인 완료 기준): 중복 409 · 다른 티켓 경고 · 형식 거부 · 재조회 실패 시 저장 안 함 ·
네트워크 집계에 MDR 행 미포함 · 재확인 시 DB 기록 없음. 실데이터는 쓰지 않는다(합성 값만).
"""
import base64
import hashlib
import json
import re
import time
from datetime import datetime, timedelta
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main, queries_mdr
from app.settings_rules import KST
from app.tickets import is_mdr_event, mdr_reconcile, mdr_title_default, snapshot_mdr_detection, MDR_KEY_PREFIX

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}
WRITE = {**AUTH, 'X-FE-Request': '1'}

KEY1 = 'a' * 64
KEY2 = 'b' * 64
SHA_A = '1' * 64


def mdr_row(key, host='TESTHOST1', epoch=None, severity_name='high', tactic='Defense Evasion',
            technique_id='T1055', detection='Falcon synthetic detection', blocked=True, sha=None):
    """합성 fiveeyes_mdr 행(Splunk가 돌려줄 모양). epoch는 search()가 _time으로 되돌리는 숫자."""
    return dict(detection_key=key, epoch=str(int(epoch if epoch is not None else time.time() - 3600)),
                created_timestamp='2026-11-12T06:40:37Z', updated_timestamp='2026-11-12T06:41:00Z',
                hostname=host, severity='70', severity_name=severity_name, confidence='80',
                tactic=tactic, tactic_id='TA0005', technique=detection, technique_id=technique_id,
                detection_name=detection, blocked='true' if blocked else 'false',
                pattern_disposition='2048', status='new', objective='Falcon Detection', scenario='x',
                product='epp', platform='Windows', file_sha256=sha)


class FakeMdrSplunk:
    """fiveeyes_mdr 쿼리(키 재조회·목록·재확인)와 네트워크 근거 쿼리를 둘 다 답한다."""
    def __init__(self):
        self.mdr = {}      # detection_key -> row
        self.calls = []
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle), base_url='https://splunk.test')

    def handle(self, request):
        spl = parse_qs(request.content.decode())['search'][0]
        self.calls.append(spl)
        if f'index={queries_mdr.MDR_INDEX}' in spl:
            keys = set(re.findall(r'detection_key="([0-9a-fA-F]{64})"', spl))
            pairs = set(re.findall(r'hostname="([^"]+)" AND file_sha256="([0-9a-f]+)"', spl))
            if keys:
                found = [r for k, r in self.mdr.items() if k in keys]
            elif pairs:
                found = [r for r in self.mdr.values() if (r.get('hostname'), (r.get('file_sha256') or '').lower()) in pairs]
            else:
                found = list(self.mdr.values())
            return httpx.Response(200, text='\n'.join(json.dumps(dict(preview=False, result=r)) for r in found))
        return httpx.Response(200, text='')  # 네트워크 근거 쿼리는 이 시험에서 쓰지 않음


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    monkeypatch.setattr(main.settings, 'soc_data_dir', str(tmp_path))
    main.result_cache.clear()
    with TestClient(main.app) as c:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        c.splunk = FakeMdrSplunk()
        main.app.state.splunk = c.splunk.client
        yield c
    main.result_cache.clear()


def create_ticket(c, keys, **extra):
    return c.post('/api/tickets/mdr-detections', headers=WRITE, json=dict(detection_keys=keys, **extra))


# ---- 순수 함수 / SPL ----

def test_spl_is_fiveeyes_mdr_only_and_escapes_values():
    spl = queries_mdr.detections_query(host='TESTHOST1', severity_name='high', blocked='true', tactic='A"B')
    assert spl.startswith(f'search index={queries_mdr.MDR_INDEX} sourcetype={queries_mdr.MDR_SOURCETYPE}')
    assert 'fiveeyes_fw' not in spl and 'fiveeyes_ids' not in spl and 'fiveeyes_web' not in spl
    assert 'lower(tactic)="a\\"b"' in spl     # 소문자 비교 + _q(json.dumps) 이스케이프 유지
    assert spl.rstrip().endswith('| eval epoch=_time')


def test_filters_are_case_insensitive_but_escaped():
    # 단말·전술·심각도·blocked 모두 소문자 비교로 생성(실데이터 'SSLC2'·'Malware' 대응). 값은 _q로 이스케이프.
    spl = queries_mdr.detections_query(host='SSLC2', severity_name='Low', blocked='false', tactic='Malware')
    assert 'lower(hostname)="sslc2"' in spl
    assert 'lower(tactic)="malware"' in spl
    assert 'lower(severity_name)="low"' in spl
    assert 'lower(tostring(blocked))="false"' in spl
    # 이스케이프 유지
    assert 'lower(tactic)="a\\"b"' in queries_mdr.detections_query(tactic='A"B')


def test_reconcile_matches_host_case_insensitively():
    base = datetime(2026, 11, 12, 15, 40, 37, tzinfo=KST)
    alerts = [dict(id=1, host_name='TESTHOST1', file_sha256=SHA_A, detected_at=base.isoformat())]
    rows = [dict(hostname='testhost1', file_sha256=SHA_A.upper(), _time=base.timestamp() + 5)]  # 대소문자 뒤섞임
    out = mdr_reconcile(alerts, rows)
    assert out[0]['verdict'] == 'match'


def test_detection_label_tactic_via_technique():
    from app.tickets import mdr_detection_label
    assert mdr_detection_label('Malware', 'Malicious File', 'SampleTemplateDetection') == 'Malware via Malicious File'
    assert mdr_detection_label('', '', 'SampleTemplateDetection') == 'SampleTemplateDetection'


def test_decorate_mdr_keeps_only_allow_list():
    row = dict(mdr_row(KEY1), device_id='SHOULD_DROP', local_ip='10.0.0.1', agent_id='AID_DROP')
    out = queries_mdr.decorate_mdr(row)
    assert out['detection_key'] == KEY1 and out['hostname'] == 'TESTHOST1'
    for leaked in ('device_id', 'local_ip', 'agent_id'):
        assert leaked not in out


def test_is_mdr_event_only_by_index():
    assert is_mdr_event({'event_index': 'fiveeyes_mdr'})
    assert not is_mdr_event({'event_index': 'fiveeyes_ids'})
    assert not is_mdr_event({'event_key': MDR_KEY_PREFIX + KEY1})  # 접두어로 판별하지 않는다


def test_snapshot_shapes_a_ticket_events_row():
    # search()가 epoch→_time으로 바꾼 뒤의 행을 흉내낸다(_time 숫자).
    snap = snapshot_mdr_detection(KEY1, dict(mdr_row(KEY1), _time=1760000000))
    assert snap['event_index'] == 'fiveeyes_mdr' and snap['event_key'] == MDR_KEY_PREFIX + KEY1
    assert snap['src'] is None and snap['sid'] is None  # 네트워크 열은 비움
    assert json.loads(snap['detail_json'])['detection_key'] == KEY1


def test_title_default():
    assert mdr_title_default('TESTHOST1', 'Malware') == 'TESTHOST1 · Malware'


# ---- 라우트: 생성·중복·교차·형식·재조회 실패 ----

def test_create_mdr_detection_ticket(api):
    api.splunk.mdr = {KEY1: mdr_row(KEY1, severity_name='high')}
    r = create_ticket(api, [KEY1])
    assert r.status_code == 201, r.text
    tid = r.json()['ticket']['id']
    body = api.get(f'/api/tickets/{tid}', headers=AUTH).json()
    assert body['ticket']['source'] == 'mdr'
    # 제목 기본값 = '<단말> · <tactic> via <technique>'
    assert body['ticket']['title'] == 'TESTHOST1 · Defense Evasion via Falcon synthetic detection'
    assert body['ticket']['severity'] == 'high'
    assert len(body['mdr_detections']) == 1 and body['events'] == []  # MDR은 mdr_detections로만


def test_duplicate_on_same_ticket_is_409(api):
    api.splunk.mdr = {KEY1: mdr_row(KEY1)}
    tid = create_ticket(api, [KEY1]).json()['ticket']['id']
    r = api.post(f'/api/tickets/{tid}/mdr-detections', headers=WRITE, json=dict(detection_keys=[KEY1]))
    assert r.status_code == 409 and r.json()['code'] == 'already_attached'


def test_same_detection_on_another_ticket_warns_with_link(api):
    api.splunk.mdr = {KEY1: mdr_row(KEY1)}
    first = create_ticket(api, [KEY1]).json()['ticket']['id']
    second = create_ticket(api, [KEY2] if False else [KEY1])  # 같은 탐지를 또 다른 티켓으로
    # 생성 경로에서도 교차 중복을 막고 그 티켓을 알려 준다
    assert second.status_code == 409
    assert second.json()['code'] == 'on_other_ticket'
    assert second.json()['ticket_id'] == first


def test_add_same_detection_to_another_existing_ticket_warns(api):
    api.splunk.mdr = {KEY1: mdr_row(KEY1), KEY2: mdr_row(KEY2)}
    owner = create_ticket(api, [KEY1]).json()['ticket']['id']
    other = create_ticket(api, [KEY2]).json()['ticket']['id']
    r = api.post(f'/api/tickets/{other}/mdr-detections', headers=WRITE, json=dict(detection_keys=[KEY1]))
    assert r.status_code == 409 and r.json()['code'] == 'on_other_ticket' and r.json()['ticket_id'] == owner


def test_bad_detection_key_is_rejected(api):
    r = create_ticket(api, ['not-hex'])
    assert r.status_code == 422
    r2 = api.get('/api/mdr/detections/zzz', headers=AUTH)
    assert r2.status_code == 422


def test_bad_filter_values_rejected(api):
    assert api.get('/api/mdr/detections?severity=bogus', headers=AUTH).status_code == 422
    assert api.get('/api/mdr/detections?blocked=maybe', headers=AUTH).status_code == 422
    assert api.get('/api/mdr/detections?range=99d', headers=AUTH).status_code == 422
    assert api.get('/api/mdr/detections?host=bad_host!', headers=AUTH).status_code == 422


def test_requery_miss_stores_nothing(api):
    api.splunk.mdr = {}  # Splunk에 해당 탐지 없음(0건)
    before = api.get('/api/tickets', headers=AUTH).json()
    r = create_ticket(api, [KEY1])
    assert r.status_code == 409 and r.json()['code'] == 'mdr_not_found'
    after = api.get('/api/tickets', headers=AUTH).json()
    assert after['total'] == before['total']  # 티켓이 만들어지지 않았다


# ---- 네트워크 집계에 MDR 미포함 ----

def test_mdr_row_never_appears_as_network_evidence(api):
    api.splunk.mdr = {KEY1: mdr_row(KEY1)}
    tid = create_ticket(api, [KEY1]).json()['ticket']['id']
    body = api.get(f'/api/tickets/{tid}', headers=AUTH).json()
    # 네트워크 근거 리스트(events)에는 없고, MD 보고서 '근거 이벤트'도 0건
    assert body['events'] == [] and len(body['mdr_detections']) == 1
    md = api.get(f'/api/tickets/{tid}/report?format=md', headers=AUTH).text
    assert '## 2. 근거 이벤트 (0건)' in md
    assert '시스템 확인(Splunk)' in md


# ---- 근거 재확인: 판정 + DB 미기록 ----

def test_reconcile_verdicts_pure():
    base = datetime(2026, 11, 12, 15, 40, 37, tzinfo=KST)
    alerts = [
        dict(id=1, host_name='TESTHOST1', file_sha256=SHA_A, detected_at=base.isoformat()),
        dict(id=2, host_name='TESTHOST1', file_sha256=SHA_A, detected_at=base.isoformat()),
        dict(id=3, host_name='HOSTX', file_sha256='2' * 64, detected_at=base.isoformat()),
        dict(id=4, host_name='TESTHOST1', file_sha256=None, detected_at=base.isoformat()),
    ]
    rows = [
        dict(hostname='TESTHOST1', file_sha256=SHA_A, _time=base.timestamp() + 30),       # 일치(±3분 이내)
    ]
    # id=2는 같은 쌍이지만 600초 차이 행만 있을 때 time_diff가 나오도록 별도 케이스로 확인
    out = {r['id']: r for r in mdr_reconcile(alerts, rows)}
    assert out[1]['verdict'] == 'match' and abs(out[1]['diff_seconds']) <= 180
    assert out[3]['verdict'] == 'absent' and out[3]['reason'] == 'not_found'
    assert out[4]['verdict'] == 'absent' and out[4]['reason'] == 'no_sha'
    far = mdr_reconcile([alerts[0]], [dict(hostname='TESTHOST1', file_sha256=SHA_A, _time=base.timestamp() + 600)])
    assert far[0]['verdict'] == 'time_diff' and far[0]['diff_seconds'] == 600


def test_reconcile_endpoint_writes_nothing(api):
    # 수동 MDR 기록이 있는 티켓 생성(담당자 입력 경로)
    detected = (datetime.now(KST) - timedelta(hours=2)).isoformat(timespec='seconds')
    r = api.post('/api/tickets/mdr', headers=WRITE, json=dict(
        title='단말 의심', mdr_alerts=[dict(detected_at=detected, host_name='TESTHOST1',
                                           vendor_severity='high', detection_name='Suspicious', file_sha256=SHA_A)]))
    assert r.status_code == 201, r.text
    tid = r.json()['ticket']['id']
    epoch = datetime.fromisoformat(detected).timestamp() + 20
    api.splunk.mdr = {KEY1: mdr_row(KEY1, host='TESTHOST1', epoch=epoch, sha=SHA_A)}
    before = api.get(f'/api/tickets/{tid}', headers=AUTH).json()
    rec = api.get(f'/api/tickets/{tid}/mdr-reconcile', headers=AUTH)
    assert rec.status_code == 200, rec.text
    results = rec.json()['results']
    assert len(results) == 1 and results[0]['verdict'] == 'match'
    after = api.get(f'/api/tickets/{tid}', headers=AUTH).json()
    # DB 미기록: 이력 건수·갱신 시각·기록 수 모두 그대로
    assert len(after['history']) == len(before['history'])
    assert after['ticket']['updated_at'] == before['ticket']['updated_at']
    assert len(after['mdr_alerts']) == len(before['mdr_alerts']) == 1


def test_copy_db_counts_unchanged_and_no_new_migration(tmp_path):
    """사본 DB로 새 코드 적용 전후 건수 확인. MDR은 ticket_events 재사용이라 MDR용 마이그레이션은 없다 → 사본에서도 schema_version 그대로."""
    import shutil
    from app.tickets import TicketStore
    d1 = tmp_path / 'orig'
    s = TicketStore(str(d1))
    s.migrate()
    version = s.schema_version()
    detected = (datetime.now(KST) - timedelta(hours=1)).isoformat(timespec='seconds')
    s.create_mdr(dict(title='수동'), [dict(detected_at=detected, host_name='TESTHOST1', vendor_severity='high',
                                          detection_name='manual', file_sha256=SHA_A, console_url=None, note=None)], 'analyst')
    snap = snapshot_mdr_detection(KEY1, dict(mdr_row(KEY1), _time=time.time() - 3600))
    s.create_mdr_from_detections({}, [snap], 'analyst')

    def counts(store):
        with store._read() as c:
            return {t: c.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0]
                    for t in ('tickets', 'ticket_events', 'ticket_mdr_alerts', 'ticket_history')}

    before = counts(s)
    assert before['ticket_events'] == 1 and before['ticket_mdr_alerts'] == 1 and before['tickets'] == 2
    d2 = tmp_path / 'copy'
    shutil.copytree(d1, d2)  # 사본(WAL 포함 전체 복사)
    s2 = TicketStore(str(d2))
    s2.migrate()
    assert s2.schema_version() == version  # 새 마이그레이션 없음 → 그대로
    assert counts(s2) == before            # 적용 전후 건수 동일


def test_reconcile_single_splunk_call(api):
    detected = (datetime.now(KST) - timedelta(hours=2)).isoformat(timespec='seconds')
    tid = api.post('/api/tickets/mdr', headers=WRITE, json=dict(
        title='다건', mdr_alerts=[
            dict(detected_at=detected, host_name='TESTHOST1', vendor_severity='high', detection_name='A', file_sha256=SHA_A),
            dict(detected_at=detected, host_name='TESTHOST2', vendor_severity='low', detection_name='B', file_sha256='2' * 64),
        ])).json()['ticket']['id']
    api.splunk.calls.clear()
    api.splunk.mdr = {KEY1: mdr_row(KEY1, host='TESTHOST1', sha=SHA_A)}
    api.get(f'/api/tickets/{tid}/mdr-reconcile', headers=AUTH)
    assert len(api.splunk.calls) == 1  # 기록마다 검색하지 않고 한 번만


# ---- 차단 칸: 정책이 꺼져 조치하지 않은 탐지(pattern_disposition의 256 자리)는 차단이 아니다 (2026-12-03) ----
# 근거: 2026-12-02 12:08:11 탐지의 콘솔 표기 'Policy disabled - Process not killed'(272 = 16 + 256). 공식 문서로는 미확인.
# 수집기 코드와 Splunk에 든 값은 그대로다. 화면(frontend/src/lib/mdrDetections.js)과 티켓 보고서가 같은 규칙으로 가려 쓴다.

@pytest.mark.parametrize('blocked,disposition,state,text', [
    ('true', '272', 'policy_disabled', '탐지만(정책 꺼짐)'),   # 종료 조치 + 정책 꺼짐
    ('true', '16', 'blocked', '차단'),                          # 종료 조치
    ('false', '0', 'detect_only', '탐지만'),
    ('true', '2304', 'policy_disabled', '탐지만(정책 꺼짐)'),  # 2048 + 256
    ('true', '2048', 'blocked', '차단'),
    ('true', 272, 'policy_disabled', '탐지만(정책 꺼짐)'),     # 숫자로 와도 같다
    (True, ' 272 ', 'policy_disabled', '탐지만(정책 꺼짐)'),
    ('True', '528', 'blocked', '차단'),                         # 512 + 16: 256 자리 없음
    ('true', None, 'blocked', '차단'),                          # 숫자를 읽을 수 없으면 blocked 값만으로
    ('true', '', 'blocked', '차단'),
    ('true', 'x', 'blocked', '차단'),
    ('true', '-272', 'blocked', '차단'),
    ('true', '272.5', 'blocked', '차단'),
    ('false', '256', 'detect_only', '탐지만'),                  # blocked가 거짓이면 숫자와 무관
    (None, '272', 'detect_only', '탐지만'),
])
def test_block_column_tells_a_switched_off_policy_from_a_block(blocked, disposition, state, text):
    from app import ticket_labels as labels
    detail = dict(blocked=blocked, pattern_disposition=disposition)
    assert labels.mdr_block_state(detail) == state and labels.mdr_block_text(detail) == text
    assert labels.mdr_block_text(dict(blocked=blocked)) == ('차단' if str(blocked).lower() == 'true' else '탐지만')   # 숫자 없는 옛 기록


def test_screen_searches_already_carry_the_disposition_number(api):
    for spl in (queries_mdr.detections_query(), queries_mdr.detection_detail_query(KEY1), queries_mdr.detections_by_keys_query([KEY1])):
        assert re.search(r'\| fields [^|]*\bblocked pattern_disposition\b', spl)
    api.splunk.mdr = {KEY1: dict(mdr_row(KEY1), pattern_disposition='272')}
    row = api.get('/api/mdr/detections', headers=AUTH).json()['rows'][0]
    assert (row['blocked'], row['pattern_disposition']) == ('true', '272')   # 저장값은 그대로 나가고, 화면이 가려 쓴다
    assert api.get(f'/api/mdr/detections/{KEY1}', headers=AUTH).json()['detection']['pattern_disposition'] == '272'


def test_ticket_report_block_column_in_both_formats(api):
    import io
    from pypdf import PdfReader
    key3 = 'c' * 64
    api.splunk.mdr = {KEY1: dict(mdr_row(KEY1, detection='First synthetic'), pattern_disposition='272'),
                      KEY2: dict(mdr_row(KEY2, detection='Second synthetic'), pattern_disposition='16'),
                      key3: dict(mdr_row(key3, detection='Third synthetic', blocked=False), pattern_disposition='0')}
    made = create_ticket(api, [KEY1, KEY2, key3])
    assert made.status_code == 201, made.text
    tid = made.json()['ticket']['id']
    stored = {d['detail']['detection_name']: d['detail'] for d in api.get(f'/api/tickets/{tid}', headers=AUTH).json()['mdr_detections']}
    assert {name: (d['blocked'], d['pattern_disposition']) for name, d in stored.items()} == {
        'First synthetic': ('true', '272'), 'Second synthetic': ('true', '16'), 'Third synthetic': ('false', '0')}
    md = api.get(f'/api/tickets/{tid}/report', params=dict(format='md'), headers=AUTH)
    assert md.status_code == 200, md.text
    column = {name: line.rstrip(' |').rsplit('| ', 1)[1] for line in md.text.splitlines() for name in stored if line.startswith('|') and f'| {name} |' in line}
    assert column == {'First synthetic': '탐지만(정책 꺼짐)', 'Second synthetic': '차단', 'Third synthetic': '탐지만'}
    pdf = api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH)
    assert pdf.status_code == 200
    text = re.sub(r'\s+', '', ''.join(page.extract_text() for page in PdfReader(io.BytesIO(pdf.content)).pages))
    assert 'Firstsynthetic탐지만(정책꺼짐)' in text and 'Secondsynthetic차단' in text and 'Thirdsynthetic탐지만' in text
