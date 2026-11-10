"""Escalation report as PDF, from the same values as the Markdown report.

The fonts are bundled, so nothing is fetched while running. reportlab is imported when a PDF is asked for,
so a problem with it costs the PDF download and nothing else.
"""
import io
import re
import threading
from pathlib import Path
from xml.sax.saxutils import escape

from .ticket_report import NO_RECORD, REPLY_TIME_LABEL

FONT_DIR = Path(__file__).resolve().parents[1] / 'assets' / 'fonts'
REGULAR, BOLD = 'NotoSansKR', 'NotoSansKR-Bold'
INK, MUTED, RULE, HEAD_BG = '#111827', '#4B5563', '#9CA3AF', '#E5E7EB'
# Everything but tab and line breaks: a log line may hold control characters the page cannot draw.
CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
# reportlab keeps font and layout state in shared objects, and a PDF takes about a second anyway.
render_lock = threading.Lock()

# Evidence table widths in points at 7.5 pt. Fixed so an address, a time or a SID is never cut: IPv4 is at most 56.2 pt
# plus 5 pt cell padding (measured 2026-11-06). The signature takes what is left. The index column is left out of the
# PDF only: each raw log below names its index, and the Markdown keeps the column.
EVENT_WIDTHS = {'시각': 56, '엔진': 35, '동작': 38, '출발지': 62, '목적지': 62, '포트': 26, '프로토콜': 33, 'SID': 35, '유형': 46, '동일 원문': 24}
EVENT_FLEX = '시그니처'
EVENT_LEFT_OUT = ('인덱스',)
CELL_PADDING = 2.5
LINE_ENDS = re.compile(r'\r\n|\r|\n')
BREAK_AFTER = re.compile(r'(?<=[ ,])')


def _text(value, empty='—'):
    """Paragraph reads a small markup language, so every value is escaped: a log line stays text."""
    text = CONTROL.sub(' ', str(value)).strip() if value not in (None, '') else ''
    return escape(text).replace('\n', '<br/>') if text else empty


def without_blank_lines(text):
    """PDF summary only: blank lines are dropped. The Markdown keeps the text as written."""
    return '\n'.join(line for line in LINE_ENDS.split(text or '') if line.strip())


def event_columns(headers, rows, width):
    """(headers, rows, widths) of the PDF evidence table: fixed widths, the signature gets the rest."""
    keep = [i for i, name in enumerate(headers) if name not in EVENT_LEFT_OUT]
    fixed = sum(EVENT_WIDTHS[headers[i]] for i in keep if headers[i] != EVENT_FLEX)
    widths = [width - fixed if headers[i] == EVENT_FLEX else EVENT_WIDTHS[headers[i]] for i in keep]
    return [headers[i] for i in keep], [[row[i] for i in keep] for row in rows], widths


def _fit(text, measure, limit):
    """Longest prefix of text no wider than limit, at least one character."""
    low, high = 1, len(text)
    while low < high:
        middle = (low + high + 1) // 2
        if measure(text[:middle]) <= limit:
            low = middle
        else:
            high = middle - 1
    return low


def wrap_log(text, measure, limit):
    """Lines no wider than limit, broken only after a space or a comma, so an address or a CSV field stays whole.
    A run with neither that is still too wide is cut by character, as a last resort."""
    lines = []
    for source in LINE_ENDS.split(CONTROL.sub(' ', text).replace('\t', ' ')):
        line = ''
        for piece in BREAK_AFTER.split(source):
            if not piece:
                continue
            if measure((line + piece).rstrip(' ')) <= limit:
                line += piece
                continue
            if line.strip():
                lines.append(line.rstrip(' '))
            line = piece.lstrip(' ')
            while line.rstrip(' ') and measure(line.rstrip(' ')) > limit:
                cut = _fit(line, measure, limit)
                lines.append(line[:cut])
                line = line[cut:]
        lines.append(line.rstrip(' '))
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def render_pdf(report):
    with render_lock:
        return _render(report)


def _render(report):
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen import canvas
    from reportlab.platypus import BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer, Table, TableStyle

    if REGULAR not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont(REGULAR, FONT_DIR / 'NotoSansKR-Regular.ttf'))
        pdfmetrics.registerFont(TTFont(BOLD, FONT_DIR / 'NotoSansKR-Bold.ttf'))

    def style(name, size, font=REGULAR, color=INK, before=0, after=0, leading=None, wrap='CJK'):
        return ParagraphStyle(name, fontName=font, fontSize=size, leading=leading or size * 1.45, textColor=colors.HexColor(color), alignment=TA_LEFT,
                              spaceBefore=before, spaceAfter=after, wordWrap=wrap, splitLongWords=1)

    title = style('title', 17, BOLD, after=3 * mm)
    h1 = style('h1', 12, BOLD, before=5 * mm, after=2 * mm)
    h2 = style('h2', 9.5, BOLD, before=3 * mm, after=1 * mm)
    body = style('body', 9, after=1 * mm)
    grade = style('grade', 9, BOLD, after=2 * mm)
    cell = style('cell', 7.5, leading=10)
    head = style('head', 7.5, BOLD, leading=10)
    # Breaks at spaces only (CJK breaks anywhere, which cut addresses and times); a word too long for its cell is still split.
    event_cell = style('event_cell', 7.5, leading=10, wrap=None)
    event_head = style('event_head', 7.5, BOLD, leading=10, wrap=None)
    # Lines are already wrapped by wrap_log, so the paragraph never chooses a break itself.
    log = style('log', 7.5, leading=10.5, color=MUTED, wrap=None)
    width = A4[0] - 30 * mm

    def log_lines(text):
        lines = wrap_log(text or '', lambda s: pdfmetrics.stringWidth(s, REGULAR, log.fontSize), width - 1)
        return '<br/>'.join(escape(line) for line in lines) or '—'

    def table(headers, rows, ratios, styles=(cell, head)):
        total = sum(ratios)
        data = [[Paragraph(_text(h), styles[1]) for h in headers]] + [[Paragraph(_text(v), styles[0]) for v in row] for row in rows]
        # repeatRows: the head on every page. splitInRow: a long cell continues on the next page instead of failing the file.
        built = Table(data, colWidths=[width * r / total for r in ratios], repeatRows=1, splitInRow=1)
        built.setStyle(TableStyle([('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor(RULE)), ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor(HEAD_BG)),
                                   ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LEFTPADDING', (0, 0), (-1, -1), CELL_PADDING), ('RIGHTPADDING', (0, 0), (-1, -1), CELL_PADDING),
                                   ('TOPPADDING', (0, 0), (-1, -1), 2), ('BOTTOMPADDING', (0, 0), (-1, -1), 3)]))
        return built

    def block(value, empty='미입력'):
        return Paragraph(_text(value, empty), body)

    flow = [Paragraph(f"문서 등급: {_text(report['grade'])}", grade),
            Paragraph(f"이관 보고서 {_text(report['ticket_id'])}", title),
            Paragraph(f"작성 시각: {_text(report['generated_at'])}", body),
            Paragraph(f"처리 계정: {_text(report['account'])}", body),
            Paragraph(f"현재 상태: {_text(report['status'])}", body),
            Paragraph('1. 사고 개요', h1)]
    flow += [Paragraph(f'{_text(name)}: {_text(value)}', body) for name, value in report['overview']]
    flow += [Paragraph('요약', h2), block(without_blank_lines(report['summary'])), Paragraph('이관 사유', h2), block(report['escalation_reason'], '이관 전'),
             Paragraph(f"2. 근거 이벤트 ({len(report['events'])}건)", h1)]
    if report['events']:
        headers, rows, widths = event_columns(report['event_headers'], report['events'], width)
        flow.append(table(headers, rows, widths, (event_cell, event_head)))
        flow.append(Paragraph('원본 로그 (티켓에 저장된 부분)', h2))
        for entry in report['raw_logs']:
            note = ' · 앞부분만 저장됨' if entry['truncated'] else ''
            flow += [Paragraph(f"{_text(entry['time'])} · {_text(entry['index'])}{note}", cell), Paragraph(log_lines(entry['text']), log), Spacer(1, 1.5 * mm)]
    else:
        flow.append(block(None, '없음'))
    flow += [Paragraph('3. 판정·공격 결과', h1), Paragraph(f"판정: {_text(report['verdict'])}", body), Paragraph(f"공격 결과: {_text(report['attack_result'])}", body),
             Paragraph('4. 1차 조치(차단 요청)', h1), block(report['request_note'])]
    flow.append(table(report['request_headers'], report['requests'], (16, 40, 22, 12, 22, 26)) if report['requests'] else block(None, '없음'))
    flow += [Paragraph('5. 권고 조치', h1), block(report['recommendation']), Paragraph('6. CERT 응답', h1), Paragraph('접수 확인', h2)]
    ack, reply = report['cert_ack'], report['cert_reply']
    flow += [Paragraph(f'{_text(name)}: {_text(value, NO_RECORD)}', body) for name, value in ack] if ack else [block(None, NO_RECORD)]
    flow.append(Paragraph('회신', h2))
    flow += [Paragraph(f"{REPLY_TIME_LABEL}: {_text(reply['at'])}", body), block(reply['text'])] if reply else [block(None, NO_RECORD)]
    flow += [Paragraph('7. 처리 이력', h1), table(report['history_headers'], report['history'], (24, 12, 16, 68)), Paragraph('부록. 근거 이벤트 키', h1)]
    flow.append(table(report['key_headers'], report['keys'], (22, 16, 82)) if report['keys'] else block(None, '없음'))

    class NumberedCanvas(canvas.Canvas):
        """Holds finished pages back until the end, because "of N" is only known then."""
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.pages = []

        def showPage(self):
            self.pages.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self.pages)
            for page in self.pages:
                self.__dict__.update(page)
                self.setFont(REGULAR, 8)
                self.setFillColor(colors.HexColor(MUTED))
                self.drawRightString(A4[0] - 15 * mm, 9 * mm, f'{self._pageNumber} / {total}')
                super().showPage()
            super().save()

    def header(pdf, _):
        pdf.saveState()
        pdf.setFont(REGULAR, 8)
        pdf.setFillColor(colors.HexColor(MUTED))
        pdf.drawString(15 * mm, A4[1] - 11 * mm, f"{report['grade']} · {report['ticket_id']}")
        pdf.drawRightString(A4[0] - 15 * mm, A4[1] - 11 * mm, f"작성 {report['generated_at']}")
        pdf.setStrokeColor(colors.HexColor(RULE))
        pdf.line(15 * mm, A4[1] - 13 * mm, A4[0] - 15 * mm, A4[1] - 13 * mm)
        pdf.restoreState()

    output = io.BytesIO()
    document = BaseDocTemplate(output, pagesize=A4, title=f"이관 보고서 {report['ticket_id']}", author='', subject=report['grade'])
    frame = Frame(15 * mm, 15 * mm, width, A4[1] - 30 * mm, leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    document.addPageTemplates([PageTemplate(id='page', frames=[frame], onPage=header)])
    document.build(flow, canvasmaker=NumberedCanvas)
    return output.getvalue()
