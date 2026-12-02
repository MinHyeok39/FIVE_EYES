"""화면·보고서 문구의 IPS 표기(12/2): IDS로 남는 것은 인덱스 이름 'IDS/IPS'와 'Snort 경계 IDS'뿐이다."""
import re
from pathlib import Path

from app import ticket_labels

APP = Path(__file__).resolve().parents[1] / 'app'
IDS_NEXT_TO_KOREAN = re.compile(r'IDS ?[가-힣]|· ?IDS')


def source(name):
    return (APP / name).read_text(encoding='utf-8')


def test_ai_labels_of_the_ticket_report_say_ips():
    assert ticket_labels.AI_LABEL['suspect_pending'] == 'IPS 확인 중'
    assert ticket_labels.AI_LABEL['suspect_unknown'] == 'IPS 확인 불가'
    assert ticket_labels.INDEX['fiveeyes_ids'] == 'IDS/IPS'          # 인덱스 이름은 그대로


def test_report_and_data_quality_texts_say_ips():
    for name in ('daily_report.py', 'analytics.py', 'ticket_labels.py', 'ticket_report.py'):
        assert not IDS_NEXT_TO_KOREAN.search(source(name)), name
    daily = source('daily_report.py')
    assert daily.count('방화벽·IPS') == 5 and 'IPS만 없으면 "경보 없음"' in daily
    assert 'IDS/IPS Suricata 단일화' in daily                          # Snort 행 설명은 그대로
    quality = source('analytics.py')
    assert 'IPS는 경보가 있을 때만 기록되므로 경보가 없다고 수신이 끊긴 것은 아님' in quality
    assert "'Snort 경계 IDS'" in quality                              # 엔진 이름은 그대로
