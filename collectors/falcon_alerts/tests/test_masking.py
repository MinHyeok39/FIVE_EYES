from collectors.falcon_alerts.masking import mask_user_paths, redact_secrets, truncate


def test_mask_windows_user_folder():
    assert mask_user_paths(r"C:\Users\labuser\Downloads\x.ps1") == r"C:\Users\***\Downloads\x.ps1"


def test_mask_windows_user_folder_case_insensitive_drive():
    assert mask_user_paths(r"d:\users\Bob\file") == r"d:\users\***\file"


def test_mask_unix_home():
    assert mask_user_paths("/home/admin/tools/mimi.exe") == "/home/***/tools/mimi.exe"


def test_mask_mac_users():
    assert mask_user_paths("/Users/jane/Library") == "/Users/***/Library"


def test_mask_device_users_path():
    src = r"\Device\HarddiskVolume3\Users\labuser\Downloads"
    assert mask_user_paths(src) == r"\Device\HarddiskVolume3\Users\***\Downloads"


def test_mask_none_passthrough():
    assert mask_user_paths(None) is None
    assert mask_user_paths("") == ""


def test_redact_bearer():
    out = redact_secrets("Authorization: Bearer eyJabc.def.ghi")
    assert "eyJabc" not in out
    assert "[REDACTED]" in out


def test_redact_access_token_json():
    out = redact_secrets('{"access_token": "supersecretvalue", "expires_in": 1800}')
    assert "supersecretvalue" not in out
    assert "1800" in out  # 비밀 아닌 값은 남는다


def test_redact_client_secret():
    out = redact_secrets("client_secret=abcd1234secret")
    assert "abcd1234secret" not in out


def test_truncate():
    assert truncate("abcdef", 3).startswith("abc")
    assert truncate("abcdef", 3).endswith("[truncated]")
    assert truncate("ab", 3) == "ab"
    assert truncate(None, 3) is None
