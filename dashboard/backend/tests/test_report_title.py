"""티켓 보고서의 문서 제목(2026-12-05 팀장 지시): '이관 보고서' → '침해사고 보고서'.

Markdown 첫 제목, PDF 본문 제목, PDF 문서 속성(뷰어 창·탭 제목, 인쇄 머리)이 모두 새 제목이다.
12/5 둘째 지시: 내려받는 파일 이름도 '…-침해사고보고서.md/pdf'다. 'CERT 이관' 메뉴·상태명은 그대로다.
가짜 Splunk와 티켓 만드는 도우미는 test_tickets.py 것을 쓴다.
"""
import io
import re
from urllib.parse import quote as url_quote

import pypdf

from app import ticket_report
from test_tickets import AUTH, api, at_status, create  # noqa: F401  (api는 fixture)


def get(c, tid, fmt):
    r = c.get(f'/api/tickets/{tid}/report', params=dict(format=fmt), headers=AUTH)
    assert r.status_code == 200, r.text
    return r


def test_the_title_is_one_value_both_formats_use():
    assert ticket_report.REPORT_TITLE == '침해사고 보고서'


def test_markdown_starts_with_the_new_title_and_has_no_old_one(api):
    tid = create(api)
    text = get(api, tid, 'md').text
    headings = [line for line in text.splitlines() if line.startswith('# ')]
    assert headings == [f'# 침해사고 보고서 {tid}']
    assert '이관 보고서' not in text


def test_pdf_heading_and_document_title_are_the_new_title(api):
    tid = create(api)
    content = get(api, tid, 'pdf').content
    reader = pypdf.PdfReader(io.BytesIO(content))
    assert reader.metadata.title == f'침해사고 보고서 {tid}', 'the viewer window, its tab and the print header show this'
    first = re.sub(r'\s+', '', reader.pages[0].extract_text())
    assert f'침해사고보고서{tid}' in first and '이관보고서' not in first


def test_file_names_follow_the_title_and_the_cert_wording_stays(api):
    tid = at_status(api, 'response_requested')
    for fmt in ('md', 'pdf'):
        header = get(api, tid, fmt).headers['content-disposition']
        assert header == f'''attachment; filename="{tid}-report.{fmt}"; filename*=UTF-8''{url_quote(f'{tid}-침해사고보고서.{fmt}')}''', 'plain fallback unchanged'
        assert url_quote('이관보고서') not in header
    assert ticket_report.REPORT_FILE_STEM == '침해사고보고서'
    text = get(api, tid, 'md').text
    assert '이관 사유' in text and '## 6. CERT 응답' in text
