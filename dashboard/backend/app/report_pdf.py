"""PDF building blocks shared by the reports: bundled fonts, escaping, paragraph styles, tables, log wrapping,
the page header and "page N / total".

The fonts are bundled, so nothing is fetched while running. reportlab is imported when a PDF is asked for,
so a problem with it costs the PDF download and nothing else.
"""
import io
import re
import threading
from pathlib import Path
from types import SimpleNamespace
from xml.sax.saxutils import escape

FONT_DIR = Path(__file__).resolve().parents[1] / 'assets' / 'fonts'
REGULAR, BOLD = 'NotoSansKR', 'NotoSansKR-Bold'
INK, MUTED, RULE, HEAD_BG = '#111827', '#4B5563', '#9CA3AF', '#E5E7EB'
# Everything but tab and line breaks: a log line may hold control characters the page cannot draw.
CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
CELL_PADDING = 2.5
LINE_ENDS = re.compile(r'\r\n|\r|\n')
BREAK_AFTER = re.compile(r'(?<=[ ,])')
# reportlab keeps font and layout state in shared objects, and a PDF takes about a second anyway.
render_lock = threading.Lock()


def text(value, empty='—'):
    """Paragraph reads a small markup language, so every value is escaped: a log line stays text."""
    plain = CONTROL.sub(' ', str(value)).strip() if value not in (None, '') else ''
    return escape(plain).replace('\n', '<br/>') if plain else empty


def without_blank_lines(value):
    """Blank lines are dropped. Used for the escalation summary in the PDF only; the Markdown keeps the text as written."""
    return '\n'.join(line for line in LINE_ENDS.split(value or '') if line.strip())


def _fit(value, measure, limit):
    """Longest prefix of value no wider than limit, at least one character."""
    low, high = 1, len(value)
    while low < high:
        middle = (low + high + 1) // 2
        if measure(value[:middle]) <= limit:
            low = middle
        else:
            high = middle - 1
    return low


def wrap_log(value, measure, limit):
    """Lines no wider than limit, broken only after a space or a comma, so an address or a CSV field stays whole.
    A run with neither that is still too wide is cut by character, as a last resort."""
    lines = []
    for source in LINE_ENDS.split(CONTROL.sub(' ', value).replace('\t', ' ')):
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


def kit():
    """reportlab pieces with the bundled fonts registered, on an A4 page with 15 mm margins."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

    if REGULAR not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont(REGULAR, FONT_DIR / 'NotoSansKR-Regular.ttf'))
        pdfmetrics.registerFont(TTFont(BOLD, FONT_DIR / 'NotoSansKR-Bold.ttf'))
    width = A4[0] - 30 * mm

    def style(name, size, font=REGULAR, color=INK, before=0, after=0, leading=None, wrap='CJK'):
        return ParagraphStyle(name, fontName=font, fontSize=size, leading=leading or size * 1.45, textColor=colors.HexColor(color), alignment=TA_LEFT,
                              spaceBefore=before, spaceAfter=after, wordWrap=wrap, splitLongWords=1)

    def table(headers, rows, ratios, styles):
        """styles is (cell, head). Column widths are width * ratio / sum(ratios)."""
        total = sum(ratios)
        data = [[Paragraph(text(h), styles[1]) for h in headers]] + [[Paragraph(text(v), styles[0]) for v in row] for row in rows]
        # repeatRows: the head on every page. splitInRow: a long cell continues on the next page instead of failing the file.
        built = Table(data, colWidths=[width * r / total for r in ratios], repeatRows=1, splitInRow=1)
        built.setStyle(TableStyle([('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor(RULE)), ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor(HEAD_BG)),
                                   ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LEFTPADDING', (0, 0), (-1, -1), CELL_PADDING), ('RIGHTPADDING', (0, 0), (-1, -1), CELL_PADDING),
                                   ('TOPPADDING', (0, 0), (-1, -1), 2), ('BOTTOMPADDING', (0, 0), (-1, -1), 3)]))
        return built

    def log_lines(value, size):
        """A log as escaped lines joined by <br/>, wrapped by wrap_log at the full page width."""
        lines = wrap_log(value or '', lambda s: pdfmetrics.stringWidth(s, REGULAR, size), width - 1)
        return '<br/>'.join(escape(line) for line in lines) or '—'

    return SimpleNamespace(mm=mm, width=width, Paragraph=Paragraph, Spacer=Spacer, style=style, table=table, log_lines=log_lines)


def build(flow, title, subject, header_left, header_right):
    """The finished PDF: every page gets the header line and "N / total"."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas
    from reportlab.platypus import BaseDocTemplate, Frame, PageTemplate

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
        pdf.drawString(15 * mm, A4[1] - 11 * mm, header_left)
        pdf.drawRightString(A4[0] - 15 * mm, A4[1] - 11 * mm, header_right)
        pdf.setStrokeColor(colors.HexColor(RULE))
        pdf.line(15 * mm, A4[1] - 13 * mm, A4[0] - 15 * mm, A4[1] - 13 * mm)
        pdf.restoreState()

    output = io.BytesIO()
    width = A4[0] - 30 * mm
    document = BaseDocTemplate(output, pagesize=A4, title=title, author='', subject=subject)
    frame = Frame(15 * mm, 15 * mm, width, A4[1] - 30 * mm, leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    document.addPageTemplates([PageTemplate(id='page', frames=[frame], onPage=header)])
    document.build(flow, canvasmaker=NumberedCanvas)
    return output.getvalue()
