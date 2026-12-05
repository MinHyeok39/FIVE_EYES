"""Escalation report: one set of values, rendered to each format, so the formats cannot disagree."""
import re
from datetime import datetime

from . import ticket_labels as labels

DOCUMENT_GRADE = '내부용'
# 문서 제목(2026-12-05 팀장 지시): '이관 보고서' → '침해사고 보고서'. Markdown·PDF(본문 제목·문서 속성)가 같이 쓴다.
# 버튼·안내 문구와 내려받는 파일 이름('{티켓}-침해사고보고서.md/pdf')도 같은 이름이다(12/5 둘째 지시). 'CERT 이관' 메뉴·상태명은 그대로다.
REPORT_TITLE = '침해사고 보고서'
REPORT_FILE_STEM = REPORT_TITLE.replace(' ', '')
ACCOUNT_NOTE = '공용'
REQUEST_STATE_NOTE = '보고서 작성 시각 기준 상태입니다.'
HISTORY_VALUE_MAX = 300
NO_RECORD = '기록 없음'
# The reply API stores the moment it was recorded, which is not when the mail arrived.
REPLY_TIME_LABEL = '회신 기록 시각'
# AI 위험도(실시간 연동 2단계): AI 미탐 의심 티켓에만 구획이 생긴다. 다른 티켓의 보고서는 그대로다.
AI_REQUEST_MAX = 200
AI_NOTE = ('AI 위험도는 공격 가능성 점수(참고용)이며 심각도가 아닙니다. 경보 대조는 같은 출발지 기준 추정이며 요청 단위 대조가 아닙니다. '
           '티켓에 저장한 값이며 보고서를 만들 때 다시 조회하지 않았습니다. 근거는 위치·키워드만 보여 주며 민감 값은 ***입니다.')
AI_ORIGIN_TEXT = 'AI 미탐 의심(같은 출발지 IPS 경보 없음, 참고용 점수)'


def _short(text):
    return text if len(text) <= HISTORY_VALUE_MAX else text[:HISTORY_VALUE_MAX] + '…'


def _seconds_between(earlier, later):
    return (datetime.fromisoformat(later) - datetime.fromisoformat(earlier)).total_seconds()


def _ai_pairing(score):
    state = score.get('ids_state')
    if state is None:
        return '—'
    unit = '출발지 단위' if score.get('ids_unit') == 'source' else '요청 단위'
    if state in ('none', 'found'):
        return f"{score.get('ids_count') or 0}건({unit})"
    return labels.AI_IDS_STATE.get(state, state)


def _ai_request(score):
    text = ' '.join(v for v in (score.get('method'), score.get('path')) if v)
    if score.get('query'):
        text += '?' + score['query']
    return text if len(text) <= AI_REQUEST_MAX else text[:AI_REQUEST_MAX] + '…'


def ai_rows(scores):
    """ticket_ai_scores 스냅숏 → 보고서 표. 값은 저장된 그대로(점수·판정·짝짓기 방식을 다시 계산하지 않는다)."""
    return [(labels.kst_text(s['event_time']), _ai_request(s), s['risk'], labels.AI_LABEL.get(s['label'], s['label']), _ai_pairing(s),
             ' · '.join(s.get('evidence') or []) or '—', (s.get('model_sha256') or '')[:8] or '—', labels.kst_text(s.get('scored_at')))
            for s in scores]


def build_report(record, generated_at):
    """Plain values only. Escaping belongs to each renderer."""
    t, events, requests, history = record['ticket'], record['events'], record['response_requests'], record['history']
    mdr = record.get('mdr_alerts') or []
    verified = record.get('mdr_detections') or []
    event_min = min((e['event_time'] for e in events), default=None)
    mdr_min = min((m['detected_at'] for m in mdr), default=None)
    first_seen = min([ts for ts in (event_min, mdr_min) if ts], default=None)
    # When the earliest detection is an analyst-entered MDR time, the overview says so: it is not a system-verified time.
    first_seen_from_mdr = first_seen is not None and first_seen == mdr_min and (event_min is None or mdr_min <= event_min)
    first_seen_label = labels.kst_text(first_seen) + (' (담당자 입력)' if first_seen_from_mdr else '') if first_seen else labels.kst_text(None)
    ack = f"{t['cert_ack_by']} · {labels.kst_text(t['cert_ack_at'])}" + (f" · {t['cert_ack_note']}" if t['cert_ack_note'] else '') if t.get('cert_ack_at') else None
    by_key = {e['event_key']: e for e in events}
    return dict(
        grade=DOCUMENT_GRADE, ticket_id=t['id'], generated_at=labels.kst_text(generated_at), account=ACCOUNT_NOTE, status=labels.STATUS[t['status']],
        overview=[('제목', t['title']), ('심각도', labels.SEVERITY[t['severity']]), ('대표 출발지', t['primary_src']), ('대표 목적지', t['primary_dst']),
                  ('공격자 라벨', t['attacker_label']), ('담당', t['assignee']),
                  ('최초 탐지 시각', first_seen_label),
                  ('접수까지 걸린 시간', labels.duration_text(_seconds_between(first_seen, t['created_at'])) if first_seen else None),
                  ('접수 시각', labels.kst_text(t['created_at'])), ('갱신 시각', labels.kst_text(t['updated_at'])), ('이관 시각', labels.kst_text(t.get('escalated_at'))), ('CERT 접수 확인', ack), ('종결 시각', labels.kst_text(t['closed_at']))],
        summary=t['summary'], escalation_reason=t['escalation_reason'],
        event_headers=('시각', '인덱스', '엔진', '동작', '출발지', '목적지', '포트', '프로토콜', '시그니처', 'SID', '유형', '동일 원문'),
        events=[(labels.kst_text(e['event_time']), e['index'], labels.ENGINE.get(e['engine'], e['engine']), e['detail'].get('action_label') or e['action'], e['src'], e['dst'], e['dport'], e['proto'],
                 e['signature'], e['sid'], e['threat_type'], e['occurrences']) for e in events],
        raw_logs=[dict(time=labels.kst_text(e['event_time']), index=e['index'], text=e['raw_excerpt'], truncated=bool(e['detail'].get('raw_truncated'))) for e in events],
        mdr_note='담당자 입력 · Falcon 콘솔 기준 · 시스템 검증 안 됨',
        mdr_headers=('탐지 시각', '단말', '심각도', '탐지명', 'SHA256', '콘솔'),
        mdr_alerts=[(labels.kst_text(m['detected_at']), m['host_name'], labels.MDR_SEVERITY.get(m['vendor_severity'], m['vendor_severity']),
                     m['detection_name'], m['file_sha256'] or '—', m['console_url'] or '—') for m in mdr],
        mdr_verified_note='시스템 확인(Splunk) · CrowdStrike Falcon · 수집기가 적재한 fiveeyes_mdr에서 서버가 재조회',
        mdr_verified_headers=('탐지 시각', '단말', '심각도', '전술', '기법', '탐지명', '차단'),
        mdr_verified=[(labels.kst_text(e['event_time']), e['detail'].get('hostname'),
                       labels.MDR_SEVERITY.get((e['detail'].get('severity_name') or '').lower(), e['detail'].get('severity_name')),
                       e['detail'].get('tactic'), e['detail'].get('technique_id') or e['detail'].get('technique'),
                       e['detail'].get('detection_name') or e['signature'],
                       labels.mdr_block_text(e['detail'])) for e in verified],
        verdict=labels.VERDICT[t['verdict']], attack_result=labels.ATTACK[t['attack_success']],
        request_note=REQUEST_STATE_NOTE, request_headers=('대상', '요청 사유', '요청 시각', '처리 결과', '처리 시각', '처리 메모'),
        requests=[(r['target'], r['reason'], labels.kst_text(r['requested_at']), labels.REQUEST[r['status']], labels.kst_text(r['handled_at']), r['note']) for r in requests],
        recommendation=t['recommendation'],
        cert_ack=[('담당자', t['cert_ack_by']), ('접수 시각', labels.kst_text(t['cert_ack_at'])), ('메모', t['cert_ack_note'])] if t.get('cert_ack_at') else None,
        cert_reply=dict(at=labels.kst_text(t['cert_reply_at']), text=t['cert_reply']) if t.get('cert_reply_at') else None,
        history_headers=('시각', '계정', '동작', '내용'),
        history=[(labels.kst_text(h['at']), h['actor'], labels.ACTION.get(h['action'], h['action']), _short(labels.history_text(h, by_key))) for h in history],
        key_headers=('시각', '인덱스', 'event_key'),
        keys=[(labels.kst_text(e['event_time']), e['index'], e['event_key']) for e in events],
        **_ai_values(t, record),
    )


def _ai_values(ticket, record):
    """AI 미탐 의심 티켓만 값이 있다. 다른 티켓은 빈 dict라 보고서 값·출력이 0004 전과 같다."""
    if ticket.get('origin') != 'ai_suspect':
        return {}
    scores = record.get('ai_scores') or []
    return dict(ai_origin=AI_ORIGIN_TEXT, ai_note=AI_NOTE, ai_versions=sorted({s['pairing_version'] for s in scores}),
                ai_headers=('웹 이벤트 시각', '요청', 'AI 위험도', '구분', '같은 출발지 경보', '근거(참고용)', '모델', '채점 시각'),
                ai_scores=ai_rows(scores))


# Markdown. Log lines and free text can come from an attacker, so what would change the document's structure is
# neutralized, and nothing else: ordinary punctuation and [brackets] stay exactly as written.
TAG_START = re.compile(r'<(?=[A-Za-z/!?])')
LINK_TARGET = re.compile(r'\]\(')
LINE_START_MARK = re.compile(r'^(#{1,6}(?:\s|$)|[-+*](?:\s|$)|\d+[.)](?:\s|$)|>)')


def _neutralize(text):
    return LINK_TARGET.sub(r']\\(', TAG_START.sub(r'\\<', text))


def inline(value, empty='—'):
    """One line inside a list item."""
    text = ' '.join(str(value).split()) if value not in (None, '') else ''
    return _neutralize(text) if text else empty


def cell(value):
    return inline(value).replace('|', '\\|')


def quote(value, empty='미입력'):
    """Free text keeps its line breaks, inside a block quote."""
    if not (value or '').strip():
        return empty
    lines = [LINE_START_MARK.sub(r'\\\1', _neutralize(line.strip())) for line in str(value).strip().splitlines()]
    return '\n>\n'.join('> ' + line for line in lines)


def fenced(text):
    """The fence is always longer than any backtick run in the log, so a log line cannot close it."""
    longest = max((len(run) for run in re.findall(r'`+', text)), default=0)
    fence = '`' * max(3, longest + 1)
    return f'{fence}text\n{text}\n{fence}'


def table(headers, rows):
    lines = ['| ' + ' | '.join(headers) + ' |', '|' + ' --- |' * len(headers)]
    lines += ['| ' + ' | '.join(cell(value) for value in row) + ' |' for row in rows]
    return '\n'.join(lines)


def render_markdown(report):
    parts = [
        f"**문서 등급: {report['grade']}**",
        f"# {REPORT_TITLE} {report['ticket_id']}",
        f"- 작성 시각: {report['generated_at']}\n- 처리 계정: {report['account']}\n- 현재 상태: {report['status']}",
        '## 1. 사고 개요',
        '\n'.join(f'- {name}: {inline(value)}' for name, value in report['overview']),
        '### 요약', quote(report['summary']),
        '### 이관 사유', quote(report['escalation_reason'], '이관 전'),
        f"## 2. 근거 이벤트 ({len(report['events'])}건)",
    ]
    if report['events']:
        parts.append(table(report['event_headers'], report['events']))
        parts.append('### 원본 로그 (티켓에 저장된 부분)')
        for log in report['raw_logs']:
            parts.append(f"{log['time']} · {inline(log['index'])}" + (' · 앞부분만 저장됨' if log['truncated'] else ''))
            parts.append(fenced(log['text']))
    else:
        parts.append('없음')
    if 'ai_scores' in report:
        parts += [f"## AI 위험도(참고용) ({len(report['ai_scores'])}건)", f"- 탐지 경로: {inline(report['ai_origin'])}",
                  inline(report['ai_note']), f"- 짝짓기 방식: {inline(', '.join(report['ai_versions']))}",
                  table(report['ai_headers'], report['ai_scores']) if report['ai_scores'] else '없음']
    if report['mdr_verified']:
        parts += [f"## 단말 탐지(MDR) · 시스템 확인(Splunk) ({len(report['mdr_verified'])}건)", report['mdr_verified_note'],
                  table(report['mdr_verified_headers'], report['mdr_verified'])]
    if report['mdr_alerts']:
        parts += [f"## 단말 탐지(MDR) · 담당자 입력 ({len(report['mdr_alerts'])}건)", report['mdr_note'], table(report['mdr_headers'], report['mdr_alerts'])]
    ack, reply = report['cert_ack'], report['cert_reply']
    parts += ['## 3. 판정·공격 결과', f"- 판정: {report['verdict']}\n- 공격 결과: {report['attack_result']}",
              '## 4. 1차 조치(차단 요청)', report['request_note'],
              table(report['request_headers'], report['requests']) if report['requests'] else '없음',
              '## 5. 권고 조치', quote(report['recommendation']),
              '## 6. CERT 응답',
              '### 접수 확인', '\n'.join(f'- {name}: {inline(value, NO_RECORD)}' for name, value in ack) if ack else NO_RECORD,
              '### 회신', f"- {REPLY_TIME_LABEL}: {reply['at']}\n\n{quote(reply['text'])}" if reply else NO_RECORD,
              '## 7. 처리 이력', table(report['history_headers'], report['history']),
              '## 부록. 근거 이벤트 키', table(report['key_headers'], report['keys']) if report['keys'] else '없음']
    return '\n\n'.join(parts) + '\n'
