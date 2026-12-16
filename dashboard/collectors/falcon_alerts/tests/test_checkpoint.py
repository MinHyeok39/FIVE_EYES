import json
import os
import stat

from collectors.falcon_alerts import checkpoint as cp_mod


def test_roundtrip(tmp_path):
    path = str(tmp_path / "cp.json")
    cp = cp_mod.Checkpoint()
    cp.mark("k1", "2026-11-13T07:00:00Z")
    cp.mark("k2", "2026-11-13T08:00:00Z")
    cp_mod.save(path, cp)
    loaded = cp_mod.load(path)
    assert loaded.since == "2026-11-13T08:00:00Z"
    assert loaded.seen("k1") and loaded.seen("k2")


def test_since_only_advances(tmp_path):
    cp = cp_mod.Checkpoint(since="2026-11-13T08:00:00Z")
    cp.mark("k", "2026-11-13T07:00:00Z")  # 더 과거
    assert cp.since == "2026-11-13T08:00:00Z"


def test_missing_file_is_empty():
    cp = cp_mod.load("/nonexistent/definitely/not/here.json")
    assert cp.since is None
    assert not cp.seen("x")


def test_file_mode_is_600(tmp_path):
    path = str(tmp_path / "cp.json")
    cp_mod.save(path, cp_mod.Checkpoint(since="2026-11-13T00:00:00Z"))
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600, oct(mode)


def test_seen_keys_bounded(tmp_path):
    cp = cp_mod.Checkpoint()
    for i in range(cp_mod.MAX_SEEN_KEYS + 500):
        cp.mark(f"k{i}", "2026-11-13T00:00:00Z")
    assert len(cp.to_dict()["seen_keys"]) <= cp_mod.MAX_SEEN_KEYS
    # 최신 키는 남아 있다
    assert cp.seen(f"k{cp_mod.MAX_SEEN_KEYS + 499}")


def test_corrupt_file_is_empty(tmp_path):
    path = tmp_path / "cp.json"
    path.write_text("not json{{", encoding="utf-8")
    cp = cp_mod.load(str(path))
    assert cp.since is None
