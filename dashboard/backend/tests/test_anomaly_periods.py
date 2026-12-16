"""P7-2 4th round, plan A: a known anomaly period (FW1 promiscuous mode) is shaded on the dashboard's time charts and named on
the data quality line; no count changes and nothing is deleted. Its dates and text live in rules.yaml, not in code."""
import base64
from datetime import date, datetime, timedelta

import pytest
import yaml
from fastapi.testclient import TestClient

from app import analytics, daily_report, main
from app.settings_rules import CONFIG_DIR, KST, RULES, ConfigError, load_rules

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization': 'Basic ' + base64.b64encode(('analyst:' + PASSWORD).encode()).decode()}
TEXT = '11/11 16시~11/12 16:16 FW1 무차별 모드로 DMZ 내부 트래픽이 섞임(STREAM 경보·FW1 차단 증가)'
at = lambda *parts: int(datetime(2026, *parts, tzinfo=KST).timestamp())


@pytest.fixture
def demo_client(monkeypatch):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    with TestClient(main.app) as c:
        yield c


def test_the_period_and_its_words_come_from_rules_yaml():
    [period] = RULES.anomaly_periods
    assert (period.id, period.label, period.text) == ('fw1_promiscuous', 'FW1 무차별 모드', TEXT)
    assert (period.start, period.end) == (at(11, 11, 16, 0), at(11, 12, 16, 16))
    assert RULES.snort_stopped == at(11, 12, 12, 39, 13) and analytics.SNORT_STOPPED == '11/12 12:39'
    for source in ('analytics.py', 'main.py'):
        text = (CONFIG_DIR.parent / 'app' / source).read_text(encoding='utf-8')
        assert '16:16' not in text and '12:39' not in text, source


def write_rules(tmp_path, change):
    data = yaml.safe_load((CONFIG_DIR / 'rules.yaml').read_text(encoding='utf-8'))
    change(data)
    (tmp_path / 'attackers.yaml').write_text((CONFIG_DIR / 'attackers.yaml').read_text(encoding='utf-8'), encoding='utf-8')
    (tmp_path / 'rules.yaml').write_text(yaml.safe_dump(data, allow_unicode=True), encoding='utf-8')
    return tmp_path


@pytest.mark.parametrize('change', [
    lambda d: d['anomaly_periods'][0].update(end='2026-11-11T15:00:00+09:00'),  # ends before it starts
    lambda d: d['anomaly_periods'][0].update(text=' '),
    lambda d: d['anomaly_periods'][0].update(id='Bad Id'),
    lambda d: d['anomaly_periods'][0].update(start='11/11 16시'),
    lambda d: d['anomaly_periods'][0].pop('label'),
])
def test_a_broken_period_is_refused(tmp_path, change):
    with pytest.raises(ConfigError):
        load_rules(write_rules(tmp_path, change))


def test_no_periods_and_no_stop_time_are_allowed(tmp_path):
    rules = load_rules(write_rules(tmp_path, lambda d: (d.pop('anomaly_periods'), d.pop('snort_stopped'))))
    assert rules.anomaly_periods == () and rules.snort_stopped is None


def test_only_windows_that_overlap_the_period_name_it():
    assert analytics.anomalies_in(at(11, 11, 10), at(11, 11, 16)) == []        # ends where the period starts
    assert analytics.anomalies_in(at(11, 12, 16, 16), at(11, 12, 18)) == []    # starts where it ends
    [named] = analytics.anomalies_in(at(11, 12, 16), at(11, 12, 17))
    assert named['text'] == TEXT and named['label'] == 'FW1 무차별 모드'
    assert analytics.anomalies_in(at(11, 5, 10), at(11, 12, 10))[0]['id'] == 'fw1_promiscuous'


def test_the_data_quality_line_is_added_and_no_count_changes():
    rows = [dict(index='fiveeyes_ids', engine='suricata', src_class='attacker', count='5', last_seen='20', parsed='1')]
    plain = analytics.data_quality(rows, [], leave_out_snort=True)
    named = analytics.data_quality(rows, [], leave_out_snort=True, anomalies=analytics.anomalies_in(at(11, 12, 0), at(11, 12, 23)))
    assert named.pop('anomalies')[0]['text'] == TEXT and named == plain
    assert 'anomalies' not in analytics.data_quality(rows, [])  # the daily report's call


def test_the_filters_answer_lists_the_period_for_the_charts(demo_client):
    body = demo_client.get('/api/filters', headers=AUTH).json()
    assert body['anomaly_periods'] == [dict(id='fw1_promiscuous', label='FW1 무차별 모드', start=at(11, 11, 16), end=at(11, 12, 16, 16), text=TEXT)]


def test_the_daily_report_of_those_days_gets_one_line_under_the_firewall_section():
    def notes(day):
        start = daily_report.day_start(day)
        period = daily_report.Period(day, False, start, start + 86400, start - 86400, start)
        return daily_report.quality_notes('fw', period)
    assert notes(date(2026, 11, 11)) == [f'대상일 2026-11-11: {TEXT}']
    assert notes(date(2026, 11, 12)) == [f'대상일 2026-11-12: {TEXT}', f'전일 2026-11-11: {TEXT}']
    assert notes(date(2026, 11, 13)) == [f'전일 2026-11-12: {TEXT}']
    assert notes(date(2026, 11, 10)) == []


def test_the_definition_table_lists_a_quality_period_only_for_reports_it_covers():
    # P7-2 5th round: the "알려진 데이터 품질 기간" definition row is scoped like the per-section note — the report day or its
    # comparison day (전일) must fall in the period. A report clear of every period says 없음.
    def quality_def(day):
        start = daily_report.day_start(day)
        period = daily_report.Period(day, False, start, start + 86400, start - 86400, start)
        return dict(daily_report.definitions(30, period))['알려진 데이터 품질 기간']
    assert 'fw1_promiscuous' in quality_def(date(2026, 11, 11)) and TEXT in quality_def(date(2026, 11, 11))
    assert 'fw1_promiscuous' in quality_def(date(2026, 11, 12))
    assert 'fw1_promiscuous' in quality_def(date(2026, 11, 13))  # only the comparison day (11/12) overlaps
    clear = quality_def(date(2026, 11, 7))
    assert clear.startswith('없음') and 'fw1_promiscuous' not in clear and 'fw_duplicate' not in clear
