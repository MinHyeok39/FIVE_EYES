from collectors.falcon_alerts.transport import _retry_after


def test_xratelimit_retryafter_is_epoch_milliseconds():
    # X-RateLimit-RetryAfter는 '밀리초 단위 epoch 시각'. (값/1000 - 현재초)로 대기초를 구한다.
    now = 1_700_000_000.0
    headers = {"X-RateLimit-RetryAfter": str(int((now + 5) * 1000))}  # 5초 뒤(ms epoch)
    wait = _retry_after(headers, now=now)
    assert abs(wait - 5.0) < 0.01


def test_xratelimit_retryafter_past_clamps_to_zero():
    now = 1_700_000_000.0
    headers = {"X-RateLimit-RetryAfter": str(int((now - 10) * 1000))}  # 이미 지난 시각
    assert _retry_after(headers, now=now) == 0.0


def test_xratelimit_not_mistaken_for_seconds():
    # 초로 오해하면 거대한 대기(ms 값 그대로)가 된다 — 회귀 방지.
    now = 1_700_000_000.0
    headers = {"X-RateLimit-RetryAfter": str(int((now + 3) * 1000))}
    assert _retry_after(headers, now=now) < 60  # 상식적인 대기초


def test_retry_after_standard_seconds():
    # 표준 Retry-After는 초 단위 정수.
    assert _retry_after({"Retry-After": "12"}, now=0.0) == 12.0


def test_retry_after_prefers_xratelimit_over_standard():
    now = 1_700_000_000.0
    headers = {"X-RateLimit-RetryAfter": str(int((now + 2) * 1000)), "Retry-After": "999"}
    assert abs(_retry_after(headers, now=now) - 2.0) < 0.01


def test_retry_after_missing_or_unparseable():
    assert _retry_after(None) is None
    assert _retry_after({}) is None
    assert _retry_after({"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}) is None
