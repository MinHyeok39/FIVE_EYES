"""/api/ml/*를 운영 앱(main.app)에 연결한 뒤의 동작. 시험 기준 D5·D6, F8(끔이 기본).

배포 설정(rules.yaml)은 C12부터 켜져 있다. 끈 경우와 켠 경우 모두 main.RULES의 ml만 바꿔서 본다(rules.yaml 파일은 그대로).
"""
import base64
import dataclasses
import json
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}
KEY = 'v1.fiveeyes_web.{}.' + 'a' * 64


class Splunk:
    def __init__(self):
        self.calls = []
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle), base_url='https://splunk.test')

    def handle(self, request):
        spl = parse_qs(request.content.decode())['search'][0]
        self.calls.append(spl)
        if 'index=fiveeyes_ml' in spl:
            return httpx.Response(500)  # AI 쪽만 실패
        return httpx.Response(200, text='')


@pytest.fixture
def app(monkeypatch, tmp_path):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    monkeypatch.setattr(main.settings, 'soc_data_dir', str(tmp_path))
    main.result_cache.clear()
    with TestClient(main.app) as c:
        monkeypatch.setattr(main.settings, 'demo_mode', False)
        c.splunk = Splunk()
        main.app.state.splunk = c.splunk.client
        yield c
    main.result_cache.clear()


def enable(monkeypatch, **over):
    ml = dataclasses.replace(main.RULES.ml, enabled=True, model_sha256='ab' * 32, coverage_start=0, **over)
    monkeypatch.setattr(main, 'RULES', dataclasses.replace(main.RULES, ml=ml))


def disable(monkeypatch):
    monkeypatch.setattr(main, 'RULES', dataclasses.replace(main.RULES, ml=dataclasses.replace(main.RULES.ml, enabled=False)))


def test_off_by_default_and_reads_no_splunk(app, monkeypatch):
    disable(monkeypatch)  # 배포 설정이 켜져 있어 끈 상태를 직접 만든다
    meta = app.get('/api/ml/meta', headers=AUTH).json()
    assert meta['enabled'] is False and meta['mode'] == 'live' and meta['pairing']['name'] == 'source'
    response = app.get('/api/ml/web-risk', params={'keys': KEY.format(int(main.time.time()) - 600)}, headers=AUTH)
    assert response.status_code == 404 and response.json()['code'] == 'ml_disabled'
    assert app.splunk.calls == []


def test_D5_ai_failure_leaves_the_event_list_alone(app, monkeypatch):
    before = app.get('/api/events', params={'source': 'fiveeyes_web', 'range': '1h'}, headers=AUTH)
    enable(monkeypatch)
    main.result_cache.clear()
    after = app.get('/api/events', params={'source': 'fiveeyes_web', 'range': '1h'}, headers=AUTH)
    assert before.status_code == after.status_code == 200 and before.json()['rows'] == after.json()['rows']
    ai = app.get('/api/ml/web-risk', params={'keys': KEY.format(int(main.time.time()) - 600)}, headers=AUTH)
    assert ai.status_code == 502
    assert not any('fiveeyes_ml' in spl for spl in app.splunk.calls[:2])  # 이벤트 목록 검색에는 AI가 섞이지 않는다


def test_D6_demo_reads_no_splunk(app, monkeypatch):
    enable(monkeypatch)
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    assert app.get('/api/ml/meta', headers=AUTH).json()['mode'] == 'demo'
    body = app.get('/api/ml/web-risk', params={'keys': KEY.format(int(main.time.time()) - 600)}, headers=AUTH).json()
    assert body == {'mode': 'demo', 'items': {}} and app.splunk.calls == []


def test_routes_need_login(app):
    assert app.get('/api/ml/meta').status_code == 401
