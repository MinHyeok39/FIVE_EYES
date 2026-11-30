"""rules.yaml ml 구역(AI 웹 위험도 2단계) 검사. 끔이 기본이고, 켜려면 모델 해시와 채점 시작 시각(T0)이 있어야 한다."""
from datetime import datetime

import pytest
import yaml

from app import settings_rules
from app.settings_rules import KST, ConfigError, MlRules, load_rules

MODEL = 'ab' * 32
SHIPPED_MODEL = 'db7c89100ff29bb2cee9545553ef0f9cfd531d7fdafc8b112f774c17ace7bc20'  # H3: 1단계 설치 묶음의 모델 파일 해시
T0 = int(datetime(2026, 11, 25, 18, 8, 3, tzinfo=KST).timestamp())  # H4: 채점 시작(SIEM 시각, 11/25 설치 세션)


def write_rules(tmp_path, change):
    data = yaml.safe_load((settings_rules.CONFIG_DIR / 'rules.yaml').read_text(encoding='utf-8'))
    change(data)
    (tmp_path / 'attackers.yaml').write_text((settings_rules.CONFIG_DIR / 'attackers.yaml').read_text(encoding='utf-8'), encoding='utf-8')
    (tmp_path / 'rules.yaml').write_text(yaml.safe_dump(data, allow_unicode=True), encoding='utf-8')
    return tmp_path


def ml(tmp_path, **over):
    return load_rules(write_rules(tmp_path, lambda d: d['ml'].update(over))).ml


def test_the_shipped_config_is_on_with_the_decided_numbers():
    rules = settings_rules.RULES.ml
    assert rules == MlRules(enabled=True, schema='fe-ml-webrisk/1', model_sha256=SHIPPED_MODEL, threshold=38, reference_min=30,
                            pairing='source', pair_seconds=60, settle_seconds=30, pending_seconds=300, coverage_start=T0)


def test_a_missing_block_means_off(tmp_path):
    rules = load_rules(write_rules(tmp_path, lambda d: d.pop('ml'))).ml
    assert rules.enabled is False and rules.model_sha256 is None


def test_enabled_needs_the_model_and_t0(tmp_path):
    with pytest.raises(ConfigError, match='model_sha256 and coverage_start'):
        ml(tmp_path, enabled=True, model_sha256=None)  # 배포 설정에 모델 해시가 있어 빈 값을 직접 준다
    with pytest.raises(ConfigError, match='model_sha256 and coverage_start'):
        ml(tmp_path, enabled=True, model_sha256=MODEL, coverage_start=None)  # 배포 설정에 T0가 있어 빈 값을 직접 준다
    rules = ml(tmp_path, enabled=True, model_sha256=MODEL, coverage_start='2026-11-25T14:30:00')
    assert rules.enabled is True and rules.model_sha256 == MODEL
    from datetime import datetime
    assert rules.coverage_start == int(datetime(2026, 11, 25, 14, 30, tzinfo=KST).timestamp())  # 시각만 쓰면 KST


@pytest.mark.parametrize('over', [
    dict(enabled='yes'), dict(schema='webrisk'), dict(model_sha256='AB' * 32), dict(model_sha256='ab' * 31),
    dict(threshold=0), dict(threshold=101), dict(threshold=True), dict(threshold=38.5), dict(reference_min=38),
    dict(pairing='request'), dict(pair_seconds=0), dict(settle_seconds=601), dict(pending_seconds=30),
    dict(coverage_start='not a time')])
def test_bad_values_stop_the_start(tmp_path, over):
    with pytest.raises(ConfigError):
        ml(tmp_path, **over)
