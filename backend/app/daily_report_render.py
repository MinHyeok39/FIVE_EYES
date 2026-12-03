"""Daily SOC report as Markdown and PDF, from the one structure daily_report.assemble builds.

Escaping follows the escalation report: Markdown structure from free text or log-derived text is neutralized, and every
PDF value goes through report_pdf.text. The comment is the analyst's own text and appears in the file only.
"""
from . import daily_report as dr
from .report_pdf import BOLD, MUTED, build, kit, render_lock, text as _text
from .ticket_report import inline, quote, table as md_table

LEVELS = dict(warning='경고', info='정보')
COMMENT_TITLE = '4. 특이사항·관제 의견'


def clean_comment(comment):
    return (comment or '').strip()[:dr.COMMENT_MAX]


def generation_rows(report, comment=''):
    """The 생성 정보 lines of a file: what assemble gives, then the body's hash as the file's last line. The comment is part
    of the body, so the hash is worked out here, where the comment is known."""
    return report['appendix']['generation'] + [[dr.HASH_LABEL, f'{dr.body_hash(report, clean_comment(comment))} ({dr.HASH_NOTE})']]


def file_name(day, export_format):
    return f'FIVE_EYES-일일관제보고서-{day}.{export_format}', f'FIVE_EYES-daily-report-{day}.{export_format}'


def _chapters(report):
    """(chapter heading or None, section) in order; the heading only where a new chapter starts."""
    current = None
    for item in report['sections']:
        heading = item['chapter'] if item['chapter'] != current else None
        current = item['chapter']
        yield heading, item


def render_markdown(report, comment=''):
    parts = [f"**문서 등급: {report['grade']}**", f"# {report['title']} {report['date']}",
             '\n'.join(f'- {name}: {inline(value)}' for name, value in report['header']), '## 수집 상태']
    status = report['collection']
    parts.append('\n'.join(f"- [{LEVELS[line['level']]}] {inline(line['text'])}" for line in status['lines']))
    if status['devices']:
        parts.append(md_table(status['devices']['headers'], status['devices']['rows']))
    for heading, item in _chapters(report):
        if heading and heading != item['title']:
            parts.append(f'## {heading}')
        parts.append(f"{'##' if heading == item['title'] else '###'} {item['title']}")
        if item['failed']:
            parts.append(f"**{inline(item['failed'])}** — 이 표는 만들지 못했다.")
        for t in item['tables']:
            if t['caption']:
                parts.append(f"#### {inline(t['caption'])}")
            parts.append(md_table(t['headers'], t['rows']) if t['rows'] else '없음')
        if item['notes']:
            parts.append('\n'.join(f'- {inline(n)}' for n in item['notes']))
        if item['text']:
            parts.append(inline(' '.join(item['text'])))
    parts += [f'## {COMMENT_TITLE}', quote(clean_comment(comment), dr.NO_COMMENT), '## 부록', '### 지표 정의',
              md_table(('항목', '정의'), report['appendix']['definitions']), '### 생성 정보',
              '\n'.join(f'- {name}: {inline(value)}' for name, value in generation_rows(report, comment))]
    return '\n\n'.join(parts) + '\n'


# Column ratios by table header, so a table keeps its shape in every report.
RATIOS = {
    dr.CHANGE_HEADERS: (44, 14, 14, 13, 15),
    dr.RANK_HEADERS: (7, 52, 10, 10, 9, 28),
    dr.TICKET_HEADERS: (40, 22, 22, 16),
    dr.TICKET_LIST_HEADERS: (19, 31, 10, 10, 11, 9, 16),
    dr.DEVICE_HEADERS: (34, 20, 20, 26),
    ('항목', '정의'): (24, 76),
}


def render_pdf(report, comment=''):
    with render_lock:
        return _render(report, comment)


def _render(report, comment):
    from reportlab.platypus import KeepTogether
    k = kit()
    mm, Paragraph, Spacer, style = k.mm, k.Paragraph, k.Spacer, k.style
    # Breaks at spaces only: CJK breaking would cut an address or a time in two. A word too long for its place is still split.
    title = style('title', 17, BOLD, after=3 * mm, wrap=None)
    h1 = style('h1', 12, BOLD, before=5 * mm, after=2 * mm, wrap=None)
    h2 = style('h2', 10, BOLD, before=3.5 * mm, after=1.5 * mm, wrap=None)
    h3 = style('h3', 9, BOLD, before=2 * mm, after=1 * mm, wrap=None)
    body = style('body', 9, after=1 * mm, wrap=None)
    note = style('note', 8, color=MUTED, after=0.6 * mm, wrap=None)
    warning = style('warning', 8.5, BOLD, after=0.6 * mm, wrap=None)
    grade = style('grade', 9, BOLD, after=2 * mm, wrap=None)
    cells = (style('cell', 7.5, leading=10, wrap=None), style('head', 7.5, BOLD, leading=10, wrap=None))

    def table(t):
        return k.table(t['headers'], t['rows'], RATIOS[tuple(t['headers'])], cells)

    flow = [Paragraph(f"문서 등급: {_text(report['grade'])}", grade), Paragraph(f"{_text(report['title'])} {_text(report['date'])}", title)]
    flow += [Paragraph(f'{_text(name)}: {_text(value)}', body) for name, value in report['header']]
    flow.append(Paragraph('수집 상태', h1))
    status = report['collection']
    for line in status['lines']:
        flow.append(Paragraph(f"[{LEVELS[line['level']]}] {_text(line['text'])}", warning if line['level'] == 'warning' else note))
    if status['devices']:
        flow += [Spacer(1, 1.5 * mm), table(status['devices'])]
    for heading, item in _chapters(report):
        if heading and heading != item['title']:
            flow.append(Paragraph(_text(heading), h1))
        # A section moves to the next page whole rather than leaving its title or a lone head row behind.
        part = [Paragraph(_text(item['title']), h1 if heading == item['title'] else h2)]
        if item['failed']:
            part.append(Paragraph(f"{_text(item['failed'])} — 이 표는 만들지 못했다.", warning))
        for t in item['tables']:
            if t['caption']:
                part.append(Paragraph(_text(t['caption']), h3))
            part.append(table(t) if t['rows'] else Paragraph('없음', body))
        if item['notes']:
            part.append(Spacer(1, 1 * mm))
            part += [Paragraph('· ' + _text(n), note) for n in item['notes']]
        if item['text']:
            part.append(Paragraph(_text(' '.join(item['text'])), body))
        flow.append(KeepTogether(part))
    flow += [Paragraph(COMMENT_TITLE, h1), Paragraph(_text(clean_comment(comment), dr.NO_COMMENT), body),
             Paragraph('부록', h1), Paragraph('지표 정의', h2), table(dict(headers=['항목', '정의'], rows=report['appendix']['definitions'])),
             Paragraph('생성 정보', h2)]
    flow += [Paragraph(f'{_text(name)}: {_text(value)}', body) for name, value in generation_rows(report, comment)]
    return build(flow, title=f"{report['title']} {report['date']}", subject=report['grade'],
                 header_left=f"{report['grade']} · {report['title']} {report['date']}", header_right=f"{report['id']}")
