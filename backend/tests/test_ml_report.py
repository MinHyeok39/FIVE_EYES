"""침해사고 보고서(12/5 앞 이름 이관 보고서)의 AI 위험도(참고용) 구획(실시간 연동 2단계 C6). 시험 기준 X6·X7·X8.

AI 미탐 의심 티켓에만 구획이 생기고, 다른 티켓의 보고서 값과 출력은 0004 전과 같다.
가짜 Splunk와 티켓 만드는 도우미는 test_ml_tickets.py 것을 쓴다.
"""
import io
import re

import pypdf

from app import ticket_report
from test_ml_tickets import AUTH, KALI, WRITE, ai_body, api, key_of, record  # noqa: F401  (api는 fixture)

HOSTILE_PATH = '/a](javascript:alert(1))|<b>굵게</b>|<font color="red">빨강</font> & x'


def ai_ticket(c, path=HOSTILE_PATH, **over):
    web = c.splunk.web[0]
    c.splunk.records[key_of(web)] = record(web, path=path, **{'evidence': ['kw:<script>', 'path:a|b', '](javascript:x)'], **over})
    r = c.post('/api/tickets', headers=WRITE, json=ai_body(c))
    assert r.status_code == 201, r.text
    return r.json()['ticket']['id']


def markdown(c, tid):
    r = c.get(f'/api/tickets/{tid}/report', params=dict(format='md'), headers=AUTH)
    assert r.status_code == 200
    return r.text


def section(text):
    return text.split('## AI 위험도(참고용)', 1)[1].split('\n## ', 1)[0]


def test_X6_markdown_keeps_the_table_and_shows_markup_as_text(api):
    text = markdown(api, ai_ticket(api))
    part = section(text)
    rows = [line for line in part.splitlines() if line.startswith('| ')]
    assert len(rows) == 3  # 머리 + 구분 줄 + 1행
    for line in rows:
        assert len(re.findall(r'(?<!\\)\|', line)) == 9  # 8칸
    assert '](' not in part and re.search(r'(?<!\\)<[A-Za-z/]', part) is None  # 링크·태그가 살아나지 않는다
    assert ']\\(javascript:alert(1))' in part and ']\\(javascript:x)' in part
    assert '\\<b>굵게\\</b>' in part and '미탐 의심(경보 없는 출발지)' in part and '0건(출발지 단위)' in part
    assert '참고용' in part and '요청 단위 대조가 아닙니다' in part and 'source-60-v1' in part


def test_X8_report_shows_no_secret(api):
    tid = ai_ticket(api, path='/login.php')
    text = markdown(api, tid)
    assert 'password=***' in section(text) and 'hunter2' not in section(text)


def test_X7_pdf_prints_markup_as_text(api):
    # 칸 안에서 줄이 바뀌면 옆 칸 글자와 섞여 읽히므로 한 줄에 드는 짧은 값으로 본다.
    tid = ai_ticket(api, path='/<font>&x', query='', evidence=['kw:<b>&'])
    r = api.get(f'/api/tickets/{tid}/report', params=dict(format='pdf'), headers=AUTH)
    assert r.status_code == 200 and r.content.startswith(b'%PDF-')
    joined = re.sub(r'\s+', '', ''.join(page.extract_text() for page in pypdf.PdfReader(io.BytesIO(r.content)).pages))
    assert 'AI위험도(참고용)(1건)' in joined and 'GET/<font>&x' in joined and 'kw:<b>&' in joined


def test_other_tickets_get_no_ai_section(api):
    r = api.post('/api/tickets', headers=WRITE, json=dict(event_keys=[key_of(api.splunk.ids[0])], title='IDS', severity='high'))
    tid = r.json()['ticket']['id']
    text = markdown(api, tid)
    assert 'AI 위험도' not in text
    detail = api.get(f'/api/tickets/{tid}', headers=AUTH).json()
    values = ticket_report.build_report(detail, detail['ticket']['updated_at'])
    assert not any(name.startswith('ai_') for name in values)


def test_ai_rows_show_the_stored_values():
    score = dict(event_time='2026-11-25T10:00:00+09:00', method='GET', path='/p', query='q=' + 'x' * 300, risk=41, label='suspect_pending',
                 ids_state='pending', ids_count=None, ids_unit='source', evidence=['a', 'b'], model_sha256='ab' * 32, scored_at=None)
    (row,) = ticket_report.ai_rows([score])
    assert row[1].startswith('GET /p?q=') and row[1].endswith('…') and len(row[1]) == ticket_report.AI_REQUEST_MAX + 1
    assert row[2:] == (41, 'IPS 확인 중', '확인 중', 'a · b', 'abababab', '—')
    reference = dict(score, label='ref', ids_state=None, ids_unit=None, evidence=[])
    assert ticket_report.ai_rows([reference])[0][3:6] == ('참고', '—', '—')
