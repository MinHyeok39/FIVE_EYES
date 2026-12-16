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


def test_cli_field_paths_prints_paths_without_values(tmp_path, capsys):
    out = tmp_path / "out.json"
    rc = main(["--fixtures", str(FIX), "--field-paths",
               "--output", str(out), "--checkpoint", str(tmp_path / "cp.json")])
    assert rc == 0
    captured = capsys.readouterr().out
    lines = [x for x in captured.splitlines() if x.strip()]
    # 경로는 나오고
    assert "device.hostname" in lines
    assert "pattern_disposition_details.process_blocked" in lines
    assert "mitre_attack[].technique_id" in lines
    # 값은 어디에도 없어야 하고, 적재 파일도 만들지 않는다.
    for value in ("SSLC2", "labuser", "ldt:", "192.0.2.51"):
        assert value not in captured
    assert not out.exists()


def test_cli_field_paths_requires_credentials(tmp_path, monkeypatch, capsys):
    # 점검 모드는 키 없으면 '조용한 rc0'가 아니라 오류+rc≠0으로 끝나야 한다.
    for var in ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_CLIENT_ID_FILE",
                "FALCON_CLIENT_SECRET_FILE", "CREDENTIALS_DIRECTORY"):
        monkeypatch.delenv(var, raising=False)
    out = tmp_path / "out.json"
    rc = main(["--field-paths", "--output", str(out), "--checkpoint", str(tmp_path / "cp.json")])
    assert rc == 2
    captured = capsys.readouterr()
    assert "자격증명" in captured.err or "자격증명" in captured.out
    assert not out.exists()


def test_cli_field_paths_errors_on_query_failure(tmp_path, monkeypatch, capsys):
    # 키는 있으나 조회/인증이 실패하면 rc≠0과 오류 메시지(조용히 넘어가지 않음).
    monkeypatch.setenv("FALCON_CLIENT_ID", "dummy-id-not-real")
    monkeypatch.setenv("FALCON_CLIENT_SECRET", "dummy-secret-not-real")

    def boom(self, *args, **kwargs):
        raise RuntimeError("조회 실패 시뮬레이션")

    monkeypatch.setattr(
        "collectors.falcon_alerts.collector.Collector.sample_field_paths", boom)
    out = tmp_path / "out.json"
    rc = main(["--field-paths", "--output", str(out), "--checkpoint", str(tmp_path / "cp.json")])
    assert rc == 1
    captured = capsys.readouterr()
    assert "점검 실패" in captured.err or "점검 실패" in captured.out
    assert not out.exists()


def test_cli_idle_without_credentials(tmp_path, monkeypatch):
    # 키·fixtures 둘 다 없음 → 유휴 종료(0), 출력 파일 만들지 않음
    for var in ("FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_CLIENT_ID_FILE",
                "FALCON_CLIENT_SECRET_FILE", "CREDENTIALS_DIRECTORY"):
        monkeypatch.delenv(var, raising=False)
    out = tmp_path / "out.json"
    rc = main(["--once", "--output", str(out), "--checkpoint", str(tmp_path / "cp.json")])
    assert rc == 0
    assert not out.exists()
