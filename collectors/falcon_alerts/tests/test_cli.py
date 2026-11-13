import json
from pathlib import Path

from collectors.falcon_alerts.__main__ import main

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "basic"


def test_cli_fixtures_once(tmp_path, monkeypatch):
    # 환경에 실제 키가 있어도 fixtures 모드엔 영향 없음
    out = tmp_path / "out.json"
    cp = tmp_path / "cp.json"
    rc = main([
        "--fixtures", str(FIX), "--once",
        "--output", str(out), "--checkpoint", str(cp), "--no-fsync",
    ])
    assert rc == 0
    lines = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 5
    blob = out.read_text(encoding="utf-8")
    assert "ldt:" not in blob and "labuser" not in blob


def test_cli_idle_without_credentials(tmp_path, monkeypatch):
    # 키·fixtures 둘 다 없음 → 유휴 종료(0), 출력 파일 만들지 않음
    for var in ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_CLIENT_ID_FILE",
                "FALCON_CLIENT_SECRET_FILE", "CREDENTIALS_DIRECTORY"):
        monkeypatch.delenv(var, raising=False)
    out = tmp_path / "out.json"
    rc = main(["--once", "--output", str(out), "--checkpoint", str(tmp_path / "cp.json")])
    assert rc == 0
    assert not out.exists()
