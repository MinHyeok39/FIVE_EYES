"""Escalation report as Markdown. Log lines and free text come from attackers and analysts, so nothing they wrote may become Markdown structure."""
import re

from .tickets import STATUS_LABELS

SEVERITY = dict(critical='Critical', high='High', medium='Medium', low='Low')
VERDICT = dict(pending='확인 중', true_positive='정탐', false_positive='오탐', benign='정상 행위')
ATTACK = dict(unknown='미확인', blocked='차단됨', attempted='시도만', succeeded='성공')
REQUEST = dict(requested='처리 대기', done='완료', rejected='거절')
ACTION = dict(create='생성', status='상태 변경', field='항목 변경', comment='메모', attach_event='근거 추가', response_request='차단 요청',
              response_update='차단 요청 처리', escalate='CERT 이관', cert_reply='CERT 회신', close='종결', reopen='재개', report_export='보고서 내보내기')
INLINE_SPECIAL = re.compile(r'([\\`*_{}\[\]<>()#+!|~])')
HISTORY_VALUE_MAX = 200


def inline(value, empty='—'):
    """One line of text inside a table cell or list item."""
    text = ' '.join(str(value).split()) if value not in (None, '') else ''
    return INLINE_SPECIAL.sub(r'\\\1', text) if text else empty


def quote(value, empty='미입력'):
    """Free text keeps its line breaks, inside a block quote."""
    if not (value or '').strip():
        return empty
    lines = []
    for line in str(value).strip().splitlines():
        escaped = INLINE_SPECIAL.sub(r'\\\1', line.strip())
        lines.append('> ' + re.sub(r'^(-|\d+\.)', r'\\\1', escaped))
    return '\n>\n'.join(lines)


def fenced(text):
    """The fence is always longer than any backtick run in the log, so a log line cannot close it."""
    longest = max((len(run) for run in re.findall(r'`+', text)), default=0)
    fence = '`' * max(3, longest + 1)
    return f'{fence}text\n{text}\n{fence}'


def table(headers, rows):
    lines = ['| ' + ' | '.join(headers) + ' |', '|' + ' --- |' * len(headers)]
    lines += ['| ' + ' | '.join(inline(cell) for cell in row) + ' |' for row in rows]
    return '\n'.join(lines)


def short(value):
    text = str(value) if value not in (None, '') else ''
    return text if len(text) <= HISTORY_VALUE_MAX else text[:HISTORY_VALUE_MAX] + '…'


def render(record, generated_at):
    t, events, requests, history = record['ticket'], record['events'], record['response_requests'], record['history']
    parts = [
        f"# 이관 보고서 {inline(t['id'])}",
        f"- 작성 시각: {inline(generated_at)} (KST)\n- 처리 계정: 공용\n- 현재 상태: {STATUS_LABELS[t['status']]}",
        '## 1. 사고 개요',
        '\n'.join([f"- 제목: {inline(t['title'])}", f"- 심각도: {SEVERITY[t['severity']]}", f"- 대표 출발지: {inline(t['primary_src'])}",
                   f"- 대표 목적지: {inline(t['primary_dst'])}", f"- 공격자 라벨: {inline(t['attacker_label'])}", f"- 담당: {inline(t['assignee'])}",
                   f"- 접수: {inline(t['created_at'])}", f"- 갱신: {inline(t['updated_at'])}", f"- 종결: {inline(t['closed_at'])}"]),
        '### 요약', quote(t['summary']),
        '### 이관 사유', quote(t['escalation_reason'], '이관 전'),
        f'## 2. 근거 이벤트 ({len(events)}건)',
    ]
    if events:
        parts.append(table(['시각', '인덱스', '엔진', '동작', '출발지', '목적지', '포트', '프로토콜', '시그니처', 'SID', '유형', '동일 원문'],
                           [(e['event_time'], e['index'], e['engine'], e['action'], e['src'], e['dst'], e['dport'], e['proto'], e['signature'], e['sid'], e['threat_type'], e['occurrences']) for e in events]))
        parts.append('### 원본 로그 (티켓에 저장된 부분)')
        for e in events:
            parts.append(f"{inline(e['event_time'])} · {inline(e['index'])}" + (' · 앞부분만 저장됨' if e['detail'].get('raw_truncated') else ''))
            parts.append(fenced(e['raw_excerpt']))
    else:
        parts.append('없음')
    parts += ['## 3. 판정·공격 결과', f"- 판정: {VERDICT[t['verdict']]}\n- 공격 결과: {ATTACK[t['attack_success']]}", '## 4. 1차 조치(차단 요청)']
    parts.append(table(['대상', '요청 사유', '요청 시각', '처리 결과', '처리 시각', '처리 메모'],
                       [(r['target'], r['reason'], r['requested_at'], REQUEST[r['status']], r['handled_at'], r['note']) for r in requests]) if requests else '없음')
    parts += ['## 5. 권고 조치', quote(t['recommendation']), '## 6. 처리 이력',
              table(['시각', '계정', '동작', '변경 전', '변경 후', '메모'],
                    [(h['at'], h['actor'], ACTION[h['action']], short(h['from_value']), short(h['to_value']), short(h['note'])) for h in history])]
    return '\n\n'.join(parts) + '\n'
