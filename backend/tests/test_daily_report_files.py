"""Daily SOC report files: Markdown and PDF from one structure, the download API, and the service log record."""
import hashlib
import io
import json
import re
import time
from datetime import date, timedelta
from urllib.parse import unquote

import pytest
from pypdf import PdfReader

from app import daily_report as dr, daily_report_render as render, main
from test_daily_report import (ARTEX, AUTH, KALI, OUTSIDE_SERVER, START, VICTIM, build, by_id, fake_splunk, fw, ids, records, web,
                               yesterday)
from test_daily_report import clean_cache, live_client  # noqa: F401  (fixtures)

WRITE = {**AUTH, 'X-FE-Request': '1'}


def sample(comment_records=None, **kw):
    day = [fw(START + 9 * 3600 + i * 60, ARTEX, VICTIM) for i in range(12)] + [fw(START + 10 * 3600 + i, '203.0.113.5', VICTIM) for i in range(3)]
    day += [ids(START + 10 * 3600 + i, '1000602', 'CUSTOM WEB URL Enumeration - many 404 responses', VICTIM, ARTEX, sport='80') for i in range(7)]
    day += [ids(START + 11 * 3600 + i, '3', '(http_inspect) NO CONTENT-LENGTH', OUTSIDE_SERVER, ARTEX, sport='80', gid='120', engine='snort') for i in range(4)]
    day += [web(START + 12 * 3600 + i, ARTEX, '404') for i in range(5)] + [web(START + 12 * 3600 + 30, KALI)]
    before = [fw(START - 86400 + 9 * 3600 + i, ARTEX, VICTIM) for i in range(15)]
    return build(day, before, records=comment_records or records(), **kw)


def pdf_text(content):
    return '\n'.join(page.extract_text() for page in PdfReader(io.BytesIO(content)).pages)


def flat(text):
    return re.sub(r'\s+', '', text)


# Markdown
def test_markdown_has_every_part_in_order():
    md = render.render_markdown(sample())
    order = ['**문서 등급: 내부용**', '# FIVE_EYES 일일 관제 보고서 2026-11-07', '## 수집 상태', '## 1. 이벤트 발생 건수', '### 1-1. 방화벽', '### 1-2. 탐지·웹',
             '## 2. Top 5', '### 2-1. 공격 출발지 IP', '### 2-2. 탐지 시그니처', '### 2-3. 방화벽 차단 출발지', '## 3. 티켓 현황', '#### 대상일 티켓 목록 (3건)',
             '## 4. 특이사항·관제 의견', '## 부록', '### 지표 정의', '### 생성 정보']
    positions = [md.index(part) for part in order]
    assert positions == sorted(positions)
    assert '> 특이사항 없음' not in md and '\n\n특이사항 없음\n\n' in md
    assert '| 차단(block) | 15 | 15 | 0 | 0.0% |' in md
    assert '| 1 | 1000602 CUSTOM WEB URL Enumeration - many 404 responses (Suricata) | 7 | 0 | +7 | 신규 · 응답 기반 |' in md
    assert '실습망 밖 HTTP 통신 경보 4건 제외(120:3 4건)' in md
    assert '웹 오류 로그(apache_error)는 시각이 9시간 이르게 저장되므로, 지난 날짜의 제외 건수가 나중에 늘 수 있다. 웹 요청 수에는 영향 없음' in md


def test_markdown_neutralizes_structure_in_free_text():
    hostile = '첫 줄\n# 제목처럼\n| a | b |\n<script>x</script>\n[링크](http://x)\n```\n- 목록'
    data = records()
    data['tickets'][1]['title'] = '제목 | 파이프 <img src=x>'
    data['history'] = [h for h in data['history'] if not (h['ticket_id'] == 'FE-2' and h['action'] == 'field' and h['note'] == 'title')]
    md = render.render_markdown(sample(data), hostile)
    comment = md.split('## 4. 특이사항·관제 의견\n\n')[1].split('\n\n## 부록')[0]
    assert comment.splitlines()[0] == '> 첫 줄'
    assert '> \\# 제목처럼' in comment and '\\<script>' in comment and ']\\(http' in comment and '> \\- 목록' in comment
    assert not re.search(r'^#', comment, re.M) and not re.search(r'(?<!\\)<(script|img)', md)
    assert '| FE-2 | 제목 \\| 파이프 \\<img src=x> |' in md


def test_comment_is_trimmed_to_the_limit():
    md = render.render_markdown(sample(), '가' * (dr.COMMENT_MAX + 50))
    assert '가' * dr.COMMENT_MAX in md and '가' * (dr.COMMENT_MAX + 1) not in md


def test_failed_section_says_so_in_both_formats():
    report = sample(fail={('day', 'sid_table')})
    md = render.render_markdown(report)
    assert '### 2-2. 탐지 시그니처\n\n**조회 실패(Splunk search HTTP 500)** — 이 표는 만들지 못했다.' in md
    assert '조회실패(Splunksearch HTTP500)—이표는만들지못했다.'.replace(' ', '') in flat(pdf_text(render.render_pdf(report)))


def test_file_names():
    assert render.file_name('2026-11-06', 'md') == ('FIVE_EYES-일일관제보고서-2026-11-06.md', 'FIVE_EYES-daily-report-2026-11-06.md')


# PDF
def test_pdf_holds_the_same_key_values_as_the_markdown():
    report = sample()
    content = render.render_pdf(report, '관제 의견 한 줄')
    assert content.startswith(b'%PDF-') and b'NotoSansKR' in content
    text = flat(pdf_text(content))
    for value in ('FIVE_EYES일일관제보고서2026-11-07', '차단(block)15150', '10.10.10.101(Artex·자동)', '1000602CUSTOMWEBURL',
                  '실습망밖HTTP통신경보4건제외(120:34건)', '신규생성12+1', '관제의견한줄', report['id'], '웹오류로그(apache_error)는시각이9시간이르게저장되므로'):
        assert value in text, value
    md = flat(render.render_markdown(report, '관제 의견 한 줄'))
    for value in ('|차단(block)|15|15|0|0.0%|', '관제의견한줄', report['id']):
        assert value in md


def test_pdf_repeats_the_head_row_on_a_long_table():
    data = dict(tickets=[], history=[])
    for i in range(70):
        tid, at = f'FE-20261107-{i:03d}', f'2026-11-07T10:{i % 60:02d}:00+09:00'
        data['tickets'].append(dict(id=tid, title=f'티켓 {i}', severity='low', verdict='pending', status='new', assignee='', created_at=at))
        data['history'].append(dict(id=i + 1, ticket_id=tid, at=at, actor='analyst', action='create', from_value=None, to_value='new', note=''))
    reader = PdfReader(io.BytesIO(render.render_pdf(sample(data))))
    pages = [flat(p.extract_text()) for p in reader.pages]
    holding = [i for i, page in enumerate(pages) if 'FE-20261107-0' in page]
    assert len(holding) >= 2 and all('ID제목심각도판정상태담당비고' in pages[i] for i in holding)


def test_pdf_and_markdown_hold_no_secret(monkeypatch):
    monkeypatch.setattr(main.settings, 'splunk_token', 'tok-SECRET-1234567890')
    monkeypatch.setattr(main.settings, 'dashboard_password', 'pw-SECRET-0987654321')
    report = sample()
    blobs = [render.render_pdf(report), render.render_markdown(report).encode(), json.dumps(report, ensure_ascii=False).encode()]
    for blob in blobs:
        assert b'SECRET' not in blob and b'splunk_token' not in blob.lower()


# Download API
def download(client, day, fmt='md', headers=WRITE, **body):
    return client.post('/api/reports/daily', json=dict(date=day.isoformat(), format=fmt, **body), headers=headers)


def test_download_needs_the_request_header_and_refuses_demo(live_client, monkeypatch):
    fake_splunk(None, {}, [])
    day = yesterday()
    refused = download(live_client, day, headers=AUTH)
    assert refused.status_code == 403 and refused.json()['code'] == 'csrf'
    assert download(live_client, day, headers={**WRITE, 'Origin': 'https://evil.example'}).status_code == 403
    assert download(live_client, day, headers={'X-FE-Request': '1'}).status_code == 401
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    assert download(live_client, day).status_code == 409


@pytest.mark.parametrize('body', [dict(format='doc'), dict(comment='x' * (dr.COMMENT_MAX + 1)), dict(extra=1), dict(as_of=-1), dict(date='2026/11/07')])
def test_download_refuses_bad_bodies(live_client, body):
    calls = []
    fake_splunk(None, {}, calls)
    request = {**dict(date=yesterday().isoformat(), format='md'), **body}
    assert live_client.post('/api/reports/daily', json=request, headers=WRITE).status_code == 422
    assert calls == []


def test_markdown_download_logs_a_record_without_the_comment(live_client, capsys):
    day = yesterday()
    start = dr.day_start(day)
    fake_splunk(day, {start: [fw(start + 3600, ARTEX, VICTIM)]}, [])
    capsys.readouterr()
    answer = download(live_client, day, comment='내부 메모 비밀 문구 7Q')
    assert answer.status_code == 200 and answer.headers['content-type'] == 'text/markdown; charset=utf-8'
    disposition = answer.headers['content-disposition']
    assert f'filename="FIVE_EYES-daily-report-{day}.md"' in disposition
    assert unquote(disposition.split("filename*=UTF-8''")[1]) == f'FIVE_EYES-일일관제보고서-{day}.md'
    assert '내부 메모 비밀 문구 7Q' in answer.text
    err = capsys.readouterr().err
    record = [line for line in err.splitlines() if 'daily report id=' in line]
    assert len(record) == 1 and '7Q' not in err and '내부 메모' not in err
    assert f'date={day} format=md' in record[0] and f'window={start}-{start + 86400}' in record[0]
    assert record[0].endswith('sha256=' + hashlib.sha256(answer.content).hexdigest())


def test_pdf_download_and_its_failure(live_client, monkeypatch, capsys):
    fake_splunk(None, {}, [])
    day = yesterday()
    answer = download(live_client, day, 'pdf')
    assert answer.status_code == 200 and answer.headers['content-type'] == 'application/pdf' and answer.content.startswith(b'%PDF-')
    def broken(*_):
        raise RuntimeError('font')
    monkeypatch.setattr(render, 'render_pdf', broken)
    capsys.readouterr()
    failed = download(live_client, day, 'pdf')
    assert failed.status_code == 503 and failed.json()['detail'] == 'PDF 생성 실패 — Markdown으로 받아 주세요'
    assert 'daily report id=' not in capsys.readouterr().err


def test_a_past_day_download_reuses_the_preview_searches(live_client):
    calls = []
    fake_splunk(None, {}, calls)
    day = yesterday()
    assert live_client.get(f'/api/reports/daily?date={day}', headers=AUTH).status_code == 200
    assert download(live_client, day, as_of=12345).status_code == 200   # as_of means nothing for a past day
    assert len(calls) == 9


def test_today_download_uses_the_preview_window(live_client, capsys):
    calls = []
    fake_splunk(None, {}, calls)
    today = dr.report_day(int(time.time()))
    preview = live_client.get(f'/api/reports/daily?date={today}', headers=AUTH).json()
    capsys.readouterr()
    answer = download(live_client, today, as_of=preview['as_of'])
    assert answer.status_code == 200
    assert f"window={preview['earliest']}-{preview['as_of']}" in capsys.readouterr().err
    assert len(calls) == 9                                               # same window, so the cached searches
    assert download(live_client, today, as_of=preview['earliest'] - 10).status_code == 422
    assert download(live_client, today, as_of=int(time.time()) + 600).status_code == 422
