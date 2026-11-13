import json

from collectors.falcon_alerts.config import Config
from collectors.falcon_alerts.transport import HttpTransport


class FakeHttp(HttpTransport):
    """_send만 가로채 실제 네트워크 없이 토큰 발급을 흉내 낸다."""

    def __init__(self, cfg, clock):
        super().__init__(cfg, clock=clock)
        self.sends = 0

    def _send(self, req, context):
        self.sends += 1
        return json.dumps({"access_token": "faketoken", "expires_in": 1800}), {}


def test_token_issued_once_until_near_expiry():
    now = [1000.0]
    cfg = Config(client_id="id", client_secret="secret", token_skew=120)
    t = FakeHttp(cfg, clock=lambda: now[0])

    t.ensure_token()
    assert t.sends == 1
    # 같은 시각 재호출 → 재발급 없음
    t.ensure_token()
    assert t.sends == 1

    # 만료(1000+1800=2800) 직전, skew 밖이면 아직 재발급 안 함
    now[0] = 2800 - 120 - 1
    t.ensure_token()
    assert t.sends == 1

    # skew 안으로 들어오면 재발급
    now[0] = 2800 - 120 + 1
    t.ensure_token()
    assert t.sends == 2


def test_auth_header_has_bearer():
    cfg = Config(client_id="id", client_secret="secret")
    t = FakeHttp(cfg, clock=lambda: 0.0)
    t.ensure_token()
    headers = t._auth_headers()
    assert headers["Authorization"] == "Bearer faketoken"
