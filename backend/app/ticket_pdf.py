"""Escalation report as PDF, from the same values as the Markdown report. Shared PDF pieces live in report_pdf."""
from .report_pdf import (BOLD, CELL_PADDING, FONT_DIR, MUTED, REGULAR, build, kit, render_lock, text as _text,  # noqa: F401
                         without_blank_lines, wrap_log)
from .ticket_report import NO_RECORD, REPLY_TIME_LABEL, REPORT_TITLE

# Evidence table widths in points at 7.5 pt. Fixed so an address, a time or a SID is never cut: IPv4 is at most 56.2 pt
# plus 5 pt cell padding (measured 2026-11-06). The signature takes what is left. The index column is left out of the
# PDF only: each raw log below names its index, and the Markdown keeps the column.
EVENT_WIDTHS = {'시각': 56, '엔진': 35, '동작': 38, '출발지': 62, '목적지': 62, '포트': 26, '프로토콜': 33, 'SID': 35, '유형': 46, '동일 원문': 24}
EVENT_FLEX = '시그니처'
EVENT_LEFT_OUT = ('인덱스',)


def event_columns(headers, rows, width):
    """(headers, rows, widths) of the PDF evidence table: fixed widths, the signature gets the rest."""
    keep = [i for i, name in enumerate(headers) if name not in EVENT_LEFT_OUT]
    fixed = sum(EVENT_WIDTHS[headers[i]] for i in keep if headers[i] != EVENT_FLEX)
    widths = [width - fixed if headers[i] == EVENT_FLEX else EVENT_WIDTHS[headers[i]] for i in keep]
    return [headers[i] for i in keep], [[row[i] for i in keep] for row in rows], widths


def render_pdf(report):
    with render_lock:
        return _render(report)


def _render(report):
    k = kit()
    mm, Paragraph, Spacer, style = k.mm, k.Paragraph, k.Spacer, k.style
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

    def table(headers, rows, ratios, styles=(cell, head)):
        return k.table(headers, rows, ratios, styles)

    def block(value, empty='미입력'):
        return Paragraph(_text(value, empty), body)

    flow = [Paragraph(f"문서 등급: {_text(report['grade'])}", grade),
            Paragraph(f"{REPORT_TITLE} {_text(report['ticket_id'])}", title),
            Paragraph(f"작성 시각: {_text(report['generated_at'])}", body),
            Paragraph(f"처리 계정: {_text(report['account'])}", body),
            Paragraph(f"현재 상태: {_text(report['status'])}", body),
            Paragraph('1. 사고 개요', h1)]
    flow += [Paragraph(f'{_text(name)}: {_text(value)}', body) for name, value in report['overview']]
    flow += [Paragraph('요약', h2), block(without_blank_lines(report['summary'])), Paragraph('이관 사유', h2), block(report['escalation_reason'], '이관 전'),
             Paragraph(f"2. 근거 이벤트 ({len(report['events'])}건)", h1)]
    if report['events']:
        headers, rows, widths = event_columns(report['event_headers'], report['events'], k.width)
        flow.append(table(headers, rows, widths, (event_cell, event_head)))
        flow.append(Paragraph('원본 로그 (티켓에 저장된 부분)', h2))
        for entry in report['raw_logs']:
            note = ' · 앞부분만 저장됨' if entry['truncated'] else ''
            flow += [Paragraph(f"{_text(entry['time'])} · {_text(entry['index'])}{note}", cell), Paragraph(k.log_lines(entry['text'], log.fontSize), log),
                     Spacer(1, 1.5 * mm)]
    else:
        flow.append(block(None, '없음'))
    if 'ai_scores' in report:
        # 표 칸 폭(합 = 본문 폭 비율). 요청이 가장 길고, 모델은 앞 8자만이다.
        flow += [Paragraph(f"AI 위험도(참고용) ({len(report['ai_scores'])}건)", h1), block(f"탐지 경로: {report['ai_origin']}"),
                 block(report['ai_note']), block(f"짝짓기 방식: {', '.join(report['ai_versions'])}")]
        flow.append(table(report['ai_headers'], report['ai_scores'], (18, 40, 9, 18, 15, 30, 10, 18), (event_cell, event_head))
                    if report['ai_scores'] else block(None, '없음'))
    if report['mdr_verified']:
        flow += [Paragraph(f"단말 탐지(MDR) · 시스템 확인(Splunk) ({len(report['mdr_verified'])}건)", h1), block(report['mdr_verified_note']),
                 table(report['mdr_verified_headers'], report['mdr_verified'], (16, 14, 12, 18, 16, 30, 10), (event_cell, event_head))]
    if report['mdr_alerts']:
        # The console link is dropped from the PDF only (long URLs break the fixed width); the Markdown keeps the column.
        headers = report['mdr_headers'][:5]
        rows = [row[:5] for row in report['mdr_alerts']]
        flow += [Paragraph(f"단말 탐지(MDR) · 담당자 입력 ({len(rows)}건)", h1), block(report['mdr_note']),
                 table(headers, rows, (20, 16, 14, 34, 42), (event_cell, event_head))]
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
    return build(flow, title=f"{REPORT_TITLE} {report['ticket_id']}", subject=report['grade'],
                 header_left=f"{report['grade']} · {report['ticket_id']}", header_right=f"작성 {report['generated_at']}")
