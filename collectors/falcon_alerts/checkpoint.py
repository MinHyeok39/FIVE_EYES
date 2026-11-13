"""체크포인트: 마지막으로 처리한 updated_timestamp와 최근 detection_key들.

재시작해도 이어서 수집하고, updated_timestamp가 같은 경계의 중복을 거른다.
파일은 원자적으로 쓰고 소유자만 읽도록 0600으로 만든다.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

# 경계 타임스탬프에서 중복을 거르기 위해 유지하는 최근 키의 최대 개수.
MAX_SEEN_KEYS = 2000


class Checkpoint:
    def __init__(self, since: str | None = None, seen_keys: list[str] | None = None):
        self.since = since
        # 순서 유지 + 빠른 조회를 위해 dict를 집합처럼 쓴다.
        self._seen: dict[str, None] = dict.fromkeys(seen_keys or [])

    def seen(self, key: str) -> bool:
        return key in self._seen

    def mark(self, key: str, updated_timestamp: str | None) -> None:
        self._seen[key] = None
        if updated_timestamp and (self.since is None or updated_timestamp > self.since):
            self.since = updated_timestamp
        while len(self._seen) > MAX_SEEN_KEYS:
            # 가장 오래 전에 넣은 키부터 버린다(경계 밖이라 다시 올 일이 적다).
            self._seen.pop(next(iter(self._seen)))

    def to_dict(self) -> dict:
        return {"since": self.since, "seen_keys": list(self._seen.keys())}


def load(path: str) -> Checkpoint:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return Checkpoint()
    if not isinstance(data, dict):
        return Checkpoint()
    return Checkpoint(since=data.get("since"), seen_keys=data.get("seen_keys") or [])


def save(path: str, checkpoint: Checkpoint) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    payload = json.dumps(checkpoint.to_dict(), ensure_ascii=False)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        pass
    os.replace(tmp, target)
