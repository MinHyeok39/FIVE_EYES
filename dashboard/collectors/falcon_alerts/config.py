"""설정. 값은 환경변수나 systemd 자격증명 디렉터리에서만 온다. 비밀은 저장소에 없다."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# CrowdStrike Falcon 콘솔은 US-2. 엔드포인트는 공개 자료 기준(미검증)이며 설정으로 뺀다.
DEFAULT_BASE_URL = "https://api.us-2.crowdstrike.com"
DEFAULT_OUTPUT = "/var/log/fiveeyes-mdr/falcon-alerts.json"
DEFAULT_CHECKPOINT = "/var/lib/fiveeyes-mdr/checkpoint.json"


class ConfigError(Exception):
    """설정이 수집을 하기에 충분하지 않다."""


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _credential(name: str, file_env: str, cred_name: str) -> str | None:
    """비밀값 읽기 우선순위: 직접 환경변수 > *_FILE 경로 > systemd CREDENTIALS_DIRECTORY/<cred_name>.

    값 자체는 반환만 하고 어디에도 기록하지 않는다.
    """
    direct = _env(name)
    if direct:
        return direct
    path = _env(file_env)
    if not path:
        cred_dir = _env("CREDENTIALS_DIRECTORY")
        if cred_dir:
            candidate = Path(cred_dir) / cred_name
            path = str(candidate) if candidate.exists() else None
    if path:
        try:
            text = Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigError(f"자격증명 파일을 읽을 수 없습니다: {file_env}") from exc
        return text or None
    return None


@dataclass
class Config:
    client_id: str | None
    client_secret: str | None
    base_url: str = DEFAULT_BASE_URL
    output_path: str = DEFAULT_OUTPUT
    checkpoint_path: str = DEFAULT_CHECKPOINT
    poll_interval: int = 60
    page_limit: int = 100          # queries/alerts/v2 기본 100 (공개 자료 기준)
    entities_batch: int = 100      # 한 번에 상세 조회할 composite_id 수
    cmdline_max: int = 512         # 명령줄 저장 길이 상한
    description_max: int = 2000
    token_skew: int = 120          # 만료 이 초 전에 갱신
    request_timeout: int = 30
    max_retries: int = 5
    backoff_base: float = 2.0
    backoff_cap: float = 60.0
    user_agent: str = "fiveeyes-mdr-collector/0.1 (+soc)"
    # FQL: product 'epp'(Falcon EPP) + 마지막 체크포인트 이후 갱신분만. {since}는 updated_timestamp(UTC ISO).
    fql_template: str = "product:'epp'+updated_timestamp:>'{since}'"
    # 체크포인트가 없을 때 처음 가져올 범위(일). 팀장 요청대로 30일. 환경변수 MDR_INITIAL_LOOKBACK_DAYS로 재정의.
    initial_lookback_days: int = 30
    # 조회 하한의 겹침 여유(초). 마지막 성공 조회 시작에서 이만큼 앞부터 다시 본다(늦게 보이는 알림 대비).
    # 주기 + API 반영 지연보다 커야 한다. 환경변수 MDR_SINCE_OVERLAP으로 재정의.
    since_overlap: int = 180

    def has_credentials(self) -> bool:
        return bool(self.client_id and self.client_secret)


def load_config(**overrides) -> Config:
    """환경변수에서 설정을 만든다. 숫자 환경변수는 범위를 가볍게 검증한다."""
    def num(name: str, current, cast):
        raw = _env(name)
        if raw is None:
            return current
        try:
            return cast(raw)
        except ValueError as exc:
            raise ConfigError(f"{name} 값이 숫자가 아닙니다") from exc

    cfg = Config(
        client_id=_credential("FALCON_CLIENT_ID", "FALCON_CLIENT_ID_FILE", "falcon_client_id"),
        client_secret=_credential("FALCON_CLIENT_SECRET", "FALCON_CLIENT_SECRET_FILE", "falcon_client_secret"),
        base_url=_env("FALCON_BASE_URL", DEFAULT_BASE_URL),
        output_path=_env("MDR_OUTPUT_PATH", DEFAULT_OUTPUT),
        checkpoint_path=_env("MDR_CHECKPOINT_PATH", DEFAULT_CHECKPOINT),
    )
    cfg.poll_interval = num("MDR_POLL_INTERVAL", cfg.poll_interval, int)
    cfg.page_limit = num("MDR_PAGE_LIMIT", cfg.page_limit, int)
    cfg.initial_lookback_days = num("MDR_INITIAL_LOOKBACK_DAYS", cfg.initial_lookback_days, int)
    cfg.since_overlap = num("MDR_SINCE_OVERLAP", cfg.since_overlap, int)
    for key, value in overrides.items():
        setattr(cfg, key, value)
    if cfg.poll_interval < 10:
        raise ConfigError("MDR_POLL_INTERVAL은 10초 이상이어야 합니다")
    if not (1 <= cfg.page_limit <= 10000):
        raise ConfigError("MDR_PAGE_LIMIT은 1~10000 범위여야 합니다")
    if not (0 <= cfg.since_overlap <= 86400):
        raise ConfigError("MDR_SINCE_OVERLAP은 0~86400초 범위여야 합니다")
    return cfg
