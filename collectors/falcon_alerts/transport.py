"""Falcon Alerts API 통신 계층(읽기 전용)과 fixtures 대체 계층.

전송 계층은 '정책'을 모른다: 타입이 있는 예외만 던지고, 재시도·백오프는 collector가 한다.
실제 호출은 HttpTransport만 한다. FixtureTransport는 가짜 파일을 읽어 같은 인터페이스를 흉내 낸다.

엔드포인트는 공개 자료 기준(미검증):
  토큰    POST {base}/oauth2/token            (client_credentials)
  조회    GET  {base}/alerts/queries/alerts/v2 (filter=FQL, sort, limit, offset)
  상세    POST {base}/alerts/entities/alerts/v2 (body: {"composite_ids": [...]})
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

QUERY_PATH = "/alerts/queries/alerts/v2"
ENTITIES_PATH = "/alerts/entities/alerts/v2"
TOKEN_PATH = "/oauth2/token"


class TransportError(Exception):
    """기본 전송 오류."""


class AuthError(TransportError):
    """인증 실패(401/403). 재시도하지 않는다."""


class RateLimited(TransportError):
    """429. retry_after 초 뒤 재시도."""

    def __init__(self, retry_after: float):
        super().__init__(f"rate limited, retry after {retry_after}s")
        self.retry_after = retry_after


class TransientError(TransportError):
    """5xx·네트워크 오류. 백오프 후 재시도 가능."""


class HttpTransport:
    def __init__(self, cfg, clock=time.time):
        self.cfg = cfg
        self._clock = clock
        self._token: str | None = None
        self._token_expiry: float = 0.0

    # ---- 토큰 ----
    def _need_token(self) -> bool:
        return self._token is None or self._clock() >= (self._token_expiry - self.cfg.token_skew)

    def ensure_token(self) -> None:
        if not self._need_token():
            return
        data = urllib.parse.urlencode({
            "client_id": self.cfg.client_id or "",
            "client_secret": self.cfg.client_secret or "",
        }).encode("ascii")
        req = urllib.request.Request(
            self.cfg.base_url.rstrip("/") + TOKEN_PATH,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": self.cfg.user_agent,
            },
        )
        body, _ = self._send(req, context="token")
        payload = json.loads(body)
        token = payload.get("access_token")
        if not token:
            raise AuthError("토큰 응답에 access_token이 없습니다")
        self._token = token
        expires_in = payload.get("expires_in") or 1800
        self._token_expiry = self._clock() + float(expires_in)

    def _auth_headers(self) -> dict:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
            "User-Agent": self.cfg.user_agent,
        }

    # ---- 조회/상세 ----
    def query_ids(self, fql: str, sort: str, limit: int, offset: int) -> dict:
        self.ensure_token()
        params = urllib.parse.urlencode({"filter": fql, "sort": sort, "limit": limit, "offset": offset})
        url = self.cfg.base_url.rstrip("/") + QUERY_PATH + "?" + params
        req = urllib.request.Request(url, method="GET", headers=self._auth_headers())
        body, _ = self._send(req, context="query")
        payload = json.loads(body)
        pagination = (payload.get("meta") or {}).get("pagination") or {}
        return {"ids": payload.get("resources") or [], "total": int(pagination.get("total") or 0)}

    def get_entities(self, ids: list[str]) -> list[dict]:
        if not ids:
            return []
        self.ensure_token()
        data = json.dumps({"composite_ids": ids}).encode("utf-8")
        headers = self._auth_headers()
        headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.cfg.base_url.rstrip("/") + ENTITIES_PATH, data=data, method="POST", headers=headers)
        body, _ = self._send(req, context="entities")
        payload = json.loads(body)
        return payload.get("resources") or []

    # ---- 저수준 전송: 타입 있는 예외로만 번역 ----
    def _send(self, req, context: str):
        try:
            with urllib.request.urlopen(req, timeout=self.cfg.request_timeout) as resp:
                return resp.read().decode("utf-8"), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            retry_after = _retry_after(exc.headers)
            if exc.code == 429:
                raise RateLimited(retry_after if retry_after is not None else self.cfg.backoff_cap) from None
            if exc.code in (401, 403):
                # 토큰이 만료·무효일 수 있으니 다음 시도에서 재발급하도록 비운다.
                self._token = None
                raise AuthError(f"{context} 인증 실패 HTTP {exc.code}") from None
            if 500 <= exc.code < 600:
                raise TransientError(f"{context} HTTP {exc.code}") from None
            raise TransportError(f"{context} HTTP {exc.code}") from None
        except (urllib.error.URLError, TimeoutError) as exc:
            raise TransientError(f"{context} 네트워크 오류: {exc.reason if hasattr(exc, 'reason') else exc}") from None


def _retry_after(headers, now: float | None = None) -> float | None:
    """429 응답에서 재시도까지 대기할 '초'를 돌려준다.

    - X-RateLimit-RetryAfter: 밀리초 단위 epoch 시각(실제 API 확인값) → (값/1000 - 현재초)로 환산.
    - Retry-After: 표준 HTTP. 초 단위 정수만 해석(HTTP-date 형식은 지원 안 함 → None).
    둘 다 없거나 해석 불가면 None(호출부가 기본 백오프 상한을 쓴다).
    """
    if headers is None:
        return None
    clock = time.time() if now is None else now

    raw = headers.get("X-RateLimit-RetryAfter")
    if raw:
        try:
            epoch_ms = float(raw)
            return max(0.0, epoch_ms / 1000.0 - clock)
        except ValueError:
            pass

    raw = headers.get("Retry-After")
    if raw:
        try:
            return max(0.0, float(raw))
        except ValueError:
            return None
    return None


class FixtureTransport:
    """가짜 응답 디렉터리를 읽어 같은 인터페이스를 제공한다(키 없이 끝까지 시험).

    디렉터리 구성:
      ids.json     : composite_id 문자열 목록(조회 결과 순서대로)
      alerts.json  : 전체 알림 객체 목록(각 객체에 composite_id 포함)
    """

    def __init__(self, directory: str):
        self.dir = Path(directory)
        self._ids = json.loads((self.dir / "ids.json").read_text(encoding="utf-8"))
        alerts = json.loads((self.dir / "alerts.json").read_text(encoding="utf-8"))
        self._alerts = {str(a.get("composite_id") or a.get("id")): a for a in alerts}
        self.token_calls = 0

    def ensure_token(self) -> None:
        self.token_calls += 1

    def query_ids(self, fql: str, sort: str, limit: int, offset: int) -> dict:
        page = self._ids[offset:offset + limit]
        return {"ids": page, "total": len(self._ids)}

    def get_entities(self, ids: list[str]) -> list[dict]:
        return [self._alerts[i] for i in ids if i in self._alerts]
