"""Daily SOC report (P6-7): one set of values built from the dashboard's own searches and functions.

The JSON preview, the Markdown file and the PDF are all rendered from this one structure, so they cannot disagree with
each other, nor with the dashboard's custom range for the same day. Every sentence is a template filled with numbers:
no guessed cause, no external service. A failed search is shown as a failure, never as 0.
"""
import asyncio
import hashlib
import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime, time as dtime, timedelta

from . import analytics
from . import ticket_labels as labels
from .queries import Filters
from .settings_rules import IDS_OUTSIDE, IDS_SERVER_RESPONSE, KST, RULES
from .tickets import soc_close

# P6-8: from this date the ticket chapter and its definition use 관제 종결 (SOC close) = escalation time or close time.
SOC_CLOSE_FROM = date(2026, 11, 13)

DAY = 86400
# Shift basis (decision 2): the KST hour a report day starts. A code constant until a shift schedule exists.
DAY_START_HOUR = 0
FILTERS = Filters(exclude_system=True)
NO_ESTIMATES = dict(rows=[], nat_total=0, ambiguous=0, unmatched=0, truncated=False)
GRADE, TITLE = '내부용', 'FIVE_EYES 일일 관제 보고서'
SOURCES = 'fiveeyes_fw · fiveeyes_ids · fiveeyes_web(access_combined) · 티켓 저장소'
FILTER_TEXT = '시스템 트래픽 제외(대시보드 기본값과 같음)'
ACCOUNT_NOTE = '공용 계정'
FAILED = '조회 실패'
NOT_COMPARABLE = '비교 불가'
COMMENT_MAX = 2000
NO_COMMENT = '특이사항 없음'
# One number for one target day (report_id); when a copy was made is a line of its own, and the body's hash leaves it out.
GENERATED_LABEL = '생성 시각'
HASH_LABEL = '본문 해시'
HASH_NOTE = '생성 시각을 뺀 본문의 SHA-256 앞 8자'
HASH_LENGTH = 8
SYSLOG = ('fiveeyes_fw', 'fiveeyes_ids')
TOP = 5
WEEKDAYS = '월화수목금토일'
CUBE_NAMES = ('cube', 'fw_cube', 'sid_table', 'event_ts')
SNORT_NOTE = 'Snort 행: 2026-11-10 IDS/IPS Suricata 단일화 결정 전 병행 운영 기간의 Snort 경보. 전일·당일 중 하루라도 Snort 경보가 있을 때만 표시'
OUTSIDE_TEXT = '실습망 밖 HTTP 통신 경보'
RESPONSE_TEXT = '응답 기반 탐지(Victim 응답)'
REPLY_BLOCK_TEXT = '응답 패킷 차단'
# Same words as the firewall screen (frontend lib/format.js replyBlockNote).
REPLY_BLOCK_NOTE = '이 중 응답 패킷 차단 {n:,}건(상태 없는 응답, 공격 요청 차단 아님)'
CHANGE_HEADERS = ('항목', '전일', '당일', '증감(건)', '증감률')
RANK_HEADERS = ('순위', '항목', '당일', '전일', '증감', '비고')
TICKET_HEADERS = ('항목', '전일', '당일', '증감')
TICKET_LIST_HEADERS = ('ID', '제목', '심각도', '판정', '상태', '담당', '비고')
DEVICE_HEADERS = ('장비', '수신 건수', '파싱률', '마지막 수신·경보')
DUPLICATE_WORD = '중복'


class ReportError(Exception):
    """A request the report refuses, with the status and Korean message the route returns."""
    def __init__(self, status, detail):
        super().__init__(detail)
        self.status, self.detail = status, detail


# Dates and windows
@dataclass(frozen=True)
class Period:
    day: date
    today: bool
    start: int
    end: int  # exclusive; for today, the as_of moment
    compare_start: int
    compare_end: int

    @property
    def compare_day(self):
        return self.day - timedelta(days=1)

    @property
    def compare_label(self):
        return '전일 동시간대' if self.today else '전일'


def day_start(day):
    return int(datetime.combine(day, dtime(DAY_START_HOUR), KST).timestamp())


def report_day(now):
    """The report day that holds the moment now."""
    return (datetime.fromtimestamp(now, KST) - timedelta(hours=DAY_START_HOUR)).date()


def default_day(now):
    """Decision 1: yesterday, the last finished day."""
    return report_day(now) - timedelta(days=1)


def make_period(day, now, earliest_allowed, as_of=None):
    """Target and comparison windows. earliest_allowed: the oldest start Splunk lets this role search, already less a margin.
    Today runs from 00:00 to as_of (or now) and is compared with the previous day cut at the same time."""
    today = report_day(now)
    if day > today:
        raise ReportError(422, '미래 날짜로는 보고서를 만들 수 없습니다')
    start = day_start(day)
    if day == today:
        if as_of is not None and not start < as_of <= now:
            raise ReportError(422, '기준 시각(as_of)은 오늘 시작 이후, 현재 이전이어야 합니다')
        end = now if as_of is None else as_of
        if end <= start:
            raise ReportError(422, '오늘은 아직 집계할 시간이 없습니다')
    else:
        end = start + DAY
    if start - DAY < earliest_allowed:
        raise ReportError(422, '전일이 Splunk 조회 가능 기간(30일) 밖이라 이 날짜로는 만들 수 없습니다')
    return Period(day, day == today, start, end, start - DAY, end - DAY)


# Searches
@dataclass(frozen=True)
class Result:
    rows: list | None
    error: str | None = None

    @property
    def ok(self):
        return self.error is None


async def fetch(load, period):
    """The report's searches, as (side, name) -> Result. load(name, earliest, latest, span) is main.report_rows; a failure
    there carries a detail (HTTPException) and becomes that table's failure. Anything else is a bug and is raised."""
    span = RULES.daily_report.gap_bucket_seconds
    jobs = {}
    for side, start, end in (('day', period.start, period.end), ('compare', period.compare_start, period.compare_end)):
        for name in CUBE_NAMES:
            jobs[(side, name)] = load(name, start, end, span if name == 'event_ts' else 0)
    jobs[('day', 'web_excluded')] = load('web_excluded', period.start, period.end, 0)
    results = await asyncio.gather(*jobs.values(), return_exceptions=True)
    data = {}
    for key, result in zip(jobs, results):
        if isinstance(result, BaseException):
            if getattr(result, 'detail', None) is None:
                raise result
            data[key] = Result(None, str(result.detail))
        else:
            data[key] = Result(result)
    return data


# Formatting
def num(value):
    return '—' if value is None else f'{value:,}'


def signed(value):
    if value is None:
        return '—'
    return f'+{value:,}' if value > 0 else f'{value:,}'


def pct_text(value):
    if value is None:
        return NOT_COMPARABLE
    return '0.0%' if value == 0 else f'{value:+.1f}%'


def clock(epoch):
    return datetime.fromtimestamp(epoch, KST).strftime('%H:%M:%S')


def stamp(epoch):
    return datetime.fromtimestamp(epoch, KST).strftime('%Y-%m-%d %H:%M:%S')


def minutes(seconds):
    return f'{seconds / 60:.1f}분'


def day_text(day):
    return f'{day.isoformat()} ({WEEKDAYS[day.weekday()]})'


def span_text(start, end, today):
    """end is exclusive: a whole day reads 00:00:00 ~ 23:59:59."""
    last = clock(end) + '(작성 기준 시각)' if today else clock(end - 1)
    return f'{stamp(start)} ~ {last} (KST)'


def topic(word):
    """은/는 after a Korean word, by its last syllable."""
    last = word.rstrip()[-1:]
    return '은' if '가' <= last <= '힣' and (ord(last) - 0xAC00) % 28 else '는'


def change(value, previous, minimum):
    """previous None: the comparison day failed. A percentage only from minimum up, as on the dashboard cards."""
    if value is None or previous is None:
        return dict(value=value, previous=previous, delta=None, pct=None)
    delta = value - previous
    return dict(value=value, previous=previous, delta=delta, pct=round(delta / previous * 100, 1) if previous >= minimum else None)


def change_row(label, ch, compare_ok):
    return [label, num(ch['previous']) if compare_ok else FAILED, num(ch['value']), signed(ch['delta']), pct_text(ch['pct'])]


def compare_sentence(subject, ch, compare_label):
    value, previous, delta = ch['value'], ch['previous'], ch['delta']
    head = f'당일 {subject}{topic(subject)} {value:,}건'
    if previous is None:
        return f'{head}이다({compare_label} 조회 실패).'
    if delta == 0:
        return f'{head}으로 {compare_label}({previous:,}건)과 같다.'
    return f'{head}으로 {compare_label}({previous:,}건) 대비 {abs(delta):,}건 {"증가" if delta > 0 else "감소"}했다.'


def share(part, whole):
    """Percent text. Never rounded to 100% or 0% when it is not: 2,523 of 2,531 reads 99.7%."""
    if not whole:
        return '0%'
    value = part / whole * 100
    rounded = round(value)
    if (rounded == 100 and part < whole) or (rounded == 0 and part > 0):
        return f'{value:.1f}%'
    return f'{rounded}%'


def section(id, chapter, title, tables=(), notes=(), text=(), failed=None, values=None):
    return dict(id=id, chapter=chapter, title=title, tables=list(tables), notes=list(notes), text=list(text), failed=failed, values=values or {})


def table(headers, rows, caption=None):
    return dict(caption=caption, headers=list(headers), rows=[list(r) for r in rows])


def failure(result):
    return f'{FAILED}({result.error})'


# 1-1 Firewall: the firewall screen's action ratio after system traffic is left out
def firewall_section(day, compare, period, minimum):
    chapter, title = '1. 이벤트 발생 건수', '1-1. 방화벽'
    notes = quality_notes('fw', period)
    if not day.ok:
        return section('fw', chapter, title, notes=notes, failed=failure(day))
    now = analytics.firewall(day.rows, FILTERS)
    before = analytics.firewall(compare.rows, FILTERS) if compare.ok else None
    def counts(view):
        kept, every = view['action_ratio']['excluding_system'], view['action_ratio']['all']
        return dict(total=sum(kept.values()), block=kept.get('block', 0), pass_=kept.get('pass', 0), all=sum(every.values()))
    a, b = counts(now), counts(before) if before else None
    ch = {k: change(a[k], b[k] if b else None, minimum) for k in a}
    rows = [change_row('총 이벤트', ch['total'], compare.ok), change_row('차단(block)', ch['block'], compare.ok), change_row('허용(pass)', ch['pass_'], compare.ok)]
    notes = [f'잡음 제외 전 총 {a["all"]:,}건 중 {a["all"] - a["total"]:,}건 제외(시스템 트래픽 규칙)'] + notes
    if not compare.ok:
        notes.append(f'{period.compare_label} {failure(compare)}: 증감을 계산하지 않음')
    text = [compare_sentence('방화벽 차단', ch['block'], period.compare_label)]
    if now['reply_blocks']['reply']:
        text.append(f'{REPLY_BLOCK_NOTE.format(n=now["reply_blocks"]["reply"])}.')
    blocked = sorted(analytics.block_sources(analytics.select(day.rows, FILTERS)), key=lambda x: (-x['count'], x['ip']))
    if a['block'] and blocked:
        top = blocked[0]
        text.append(f'차단의 {share(top["count"], a["block"])}({top["count"]:,}건)는 {top["ip"]}({top["label"]})에서 발생했다.')
    passed = sorted(((i['label'], i['actions'].get('pass', 0)) for i in now['interfaces']), key=lambda x: (-x[1], x[0]))
    if a['pass_'] and passed and passed[0][1]:
        text.append(f'허용의 {share(passed[0][1], a["pass_"])}({passed[0][1]:,}건)는 {passed[0][0]}에서 기록됐다.')
    values = {k.rstrip('_'): v for k, v in ch.items()}
    return section('fw', chapter, title, [table(CHANGE_HEADERS, rows)], notes, text, values=values)


def quality_notes(section_id, period):
    """Known data quality periods (rules.yaml): a warning only, the numbers stay as the dashboard shows them."""
    notes = []
    for item in RULES.daily_report.quality_periods:
        if item.section != section_id:
            continue
        for name, day in (('대상일', period.day), (period.compare_label, period.compare_day)):
            if day.isoformat() in item.dates:
                notes.append(f'{name} {day.isoformat()}: {item.text}')
    return notes


# 1-2 Detection and web: the KPI cards and the funnel
def ids_scope_counts(rows):
    outside, response = Counter(), 0
    for row in analytics.select(rows, FILTERS):
        if row.get('ids_scope') == IDS_OUTSIDE:
            outside[analytics.sid_label(row.get('gid'), row.get('sid'))] += analytics.count(row)
        elif row.get('ids_scope') == IDS_SERVER_RESPONSE:
            response += analytics.count(row)
    return outside, response


def detection_section(day, compare, sid_day, period, minimum):
    chapter, title = '1. 이벤트 발생 건수', '1-2. 탐지·웹'
    if not day.ok:
        return section('detect', chapter, title, failed=failure(day))
    def counts(rows):
        cards = analytics.kpi(rows, None, FILTERS, NO_ESTIMATES)['cards']
        funnel = analytics.funnel(rows, FILTERS)
        step = {s['id']: s['count'] for s in funnel['steps']}
        layer = {l['id']: l['count'] for l in funnel['layers']}
        return dict(attack_attempts=cards['attack_attempts']['value'], ids=cards['ids_detections']['value'], suricata=step['suricata'],
                    snort=step['snort'], drop=cards['ips_drop_verdict']['value'], web=step['web'], web_error=layer['l4_web_error'])
    a = counts(day.rows)
    b = counts(compare.rows) if compare.ok else None
    ch = {k: change(a[k], b[k] if b else None, minimum) for k in a}
    show_snort = a['snort'] > 0 or bool(b and b['snort'] > 0)
    labels_ = [('attack_attempts', '공격 관련 이벤트(대시보드 정의)'), ('ids', 'IPS 경보(대시보드 정의)'), ('suricata', 'IPS 경보 — Suricata')]
    labels_ += [('snort', 'IPS 경보 — Snort')] if show_snort else []
    labels_ += [('drop', 'Suricata Drop 판정'), ('web', '웹 요청'), ('web_error', '웹 4xx·5xx')]
    rows = [change_row(label, ch[key], compare.ok) for key, label in labels_]
    notes = []
    if sid_day.ok:
        outside, response = ids_scope_counts(sid_day.rows)
        notes.append(f'이 중 {OUTSIDE_TEXT} {sum(outside.values()):,}건(시그니처 Top 5에서 제외), {RESPONSE_TEXT} {response:,}건')
    else:
        outside, response = None, None
        notes.append(f'{OUTSIDE_TEXT}·{RESPONSE_TEXT} 건수: {failure(sid_day)}')
    if show_snort:
        notes.append(SNORT_NOTE)
    if not compare.ok:
        notes.append(f'{period.compare_label} {failure(compare)}: 증감을 계산하지 않음')
    ids_line = f'IPS 경보 {a["ids"]:,}건 중 Suricata {a["suricata"]:,}건' + (f', Snort {a["snort"]:,}건' if show_snort else '') + '이다.'
    text = [compare_sentence('공격 관련 이벤트', ch['attack_attempts'], period.compare_label), ids_line,
            f'웹 요청 {a["web"]:,}건 중 4xx·5xx 응답은 {a["web_error"]:,}건이다.']
    values = dict(ch, snort_shown=show_snort, outside=None if outside is None else sum(outside.values()), server_response=response)
    return section('detect', chapter, title, [table(CHANGE_HEADERS, rows)], notes, text, values=values)


# 2 Top 5
def rank_rows(items, previous, key, label_of, remarks_of=lambda item: []):
    """previous None: the comparison day failed. Ranks are compared with the previous day's whole ranking."""
    prev_rank = {key(item): i for i, item in enumerate(previous or [], 1)}
    prev_count = {key(item): item['count'] for item in previous or []}
    rows, values = [], []
    for rank, item in enumerate(items[:TOP], 1):
        k = key(item)
        before = None if previous is None else prev_count.get(k, 0)
        notes = []
        if previous is None:
            notes.append(NOT_COMPARABLE)
        elif before == 0:
            notes.append('신규')
        elif prev_rank[k] != rank:
            notes.append(f'순위 {"상승" if prev_rank[k] > rank else "하락"}({prev_rank[k]}위→{rank}위)')
        notes += remarks_of(item)
        delta = None if before is None else item['count'] - before
        rows.append([str(rank), label_of(item), num(item['count']), FAILED if previous is None else num(before), signed(delta), ' · '.join(notes) or '—'])
        values.append(dict(key=list(k) if isinstance(k, tuple) else k, count=item['count'], previous=before, delta=delta, remarks=notes))
    return rows, values


def new_items(values):
    return [v for v in values if v['previous'] == 0]


def attacker_section(day, compare, period):
    chapter, title = '2. Top 5', '2-1. 공격 출발지 IP'
    if not day.ok:
        return section('top_attackers', chapter, title, failed=failure(day))
    items = analytics.attacker_ip_ranking(day.rows)
    previous = analytics.attacker_ip_ranking(compare.rows) if compare.ok else None
    rows, values = rank_rows(items, previous, lambda x: x['ip'], lambda x: f'{x["ip"]} ({x["label"]})')
    nat = analytics.nat_row(day.rows)
    nat_before = analytics.nat_row(compare.rows)['count'] if compare.ok else None
    notes = [f'출발지 불명(NAT): 당일 {nat["count"]:,}건, {period.compare_label} {num(nat_before) if compare.ok else FAILED}건. 공격자를 구분할 수 없어 순위에서 뺌'
             + (f'(주소 {", ".join(nat["ips"])})' if nat['ips'] else '')]
    text = []
    if items:
        text.append(f'당일 1위는 {items[0]["ip"]}({items[0]["label"]}) {items[0]["count"]:,}건이다.')
        fresh = new_items(values)
        if fresh:
            text.append(f'신규 출발지 {len(fresh)}개({", ".join(v["key"] for v in fresh)}).')
    else:
        text.append('당일 공격 관련 이벤트 출발지가 없다.')
    return section('top_attackers', chapter, title, [table(RANK_HEADERS, rows)], notes, text,
                   values=dict(rows=values, nat=nat['count'], nat_previous=nat_before))


def signature_ranking(rows):
    """Signatures without the alerts of traffic outside the lab (decision 4), ties in a fixed order. Each item also counts
    its reply-based and suspected false positive alerts, shown as the dashboard's badges."""
    kept = [r for r in analytics.select(rows, FILTERS) if r.get('ids_scope') != IDS_OUTSIDE]
    response, actors = Counter(), defaultdict(Counter)
    for row in kept:
        key = (row['engine'], row['gid'], row['sid'])
        if row.get('ids_scope') == IDS_SERVER_RESPONSE:
            response[key] += analytics.count(row)
        else:
            actors[key][analytics.attacker_label(row['attacker_id'], row.get('n_src'))] += analytics.count(row)
    items = analytics.signature_groups(kept)
    for item in items:
        key = (item['engine'], item['gid'], item['sid'])
        item['response'], item['actors'] = response[key], dict(actors[key])
    return sorted(items, key=lambda x: (-x['count'], x['engine'], x['sid_label']))


def badges(item):
    out = []
    for n, name in ((item['response'], '응답 기반'), (item['false_positive_suspect'], '오탐 의심')):
        if n:
            out.append(name if n == item['count'] else f'{name} {n:,}건')
    return out


def signature_label(item):
    return f'{item["sid_label"]} {item["message"]} ({labels.ENGINE.get(item["engine"], item["engine"])})'


def signature_section(day, compare, period):
    chapter, title = '2. Top 5', '2-2. 탐지 시그니처'
    if not day.ok:
        return section('top_signatures', chapter, title, failed=failure(day))
    items = signature_ranking(day.rows)
    previous = signature_ranking(compare.rows) if compare.ok else None
    rows, values = rank_rows(items, previous, lambda x: (x['engine'], x['gid'], x['sid']), signature_label, badges)
    outside, _ = ids_scope_counts(day.rows)
    listed = ', '.join(f'{sid} {n:,}건' for sid, n in sorted(outside.items(), key=lambda x: (-x[1], x[0])))
    notes = [f'{OUTSIDE_TEXT} {sum(outside.values()):,}건 제외' + (f'({listed})' if listed else '') + '. 출발지·목적지 어느 쪽도 Victim·WAN 주소가 아닌 경보',
             '비고의 "응답 기반"은 Victim·WAN의 응답에서 난 경보, "오탐 의심"은 대시보드의 같은 표시(일부만 해당하면 건수)']
    text = []
    if items:
        top = items[0]
        text.append(f'당일 1위는 {signature_label(top)} {top["count"]:,}건이다.')
        fresh = [item for item, v in zip(items[:TOP], values) if v['previous'] == 0]
        if fresh:
            text.append(f'전일에 없던 시그니처 {len(fresh)}개: ' + ', '.join(f'{i["sid_label"]}({i["type"]}, {top_attacker(i)})' for i in fresh) + '.')
    else:
        text.append('당일 시그니처 경보가 없다.')
    return section('top_signatures', chapter, title, [table(RANK_HEADERS, rows)], notes, text,
                   values=dict(rows=values, outside=dict(outside)))


def top_attacker(item):
    """Who raised a signature. A reply-based alert's recorded source is the server, so it is never named as the actor."""
    if item['response'] == item['count']:
        return '응답 기반'
    actor = max(item['actors'].items(), key=lambda x: (x[1], x[0]))[0] if item['actors'] else '—'
    return f'{actor}, 응답 기반 {item["response"]:,}건' if item['response'] else actor


def block_section(day, compare, period):
    chapter, title = '2. Top 5', '2-3. 방화벽 차단 출발지'
    if not day.ok:
        return section('top_blocks', chapter, title, failed=failure(day))
    rank = lambda rows: sorted(analytics.block_sources(analytics.select(rows, FILTERS)), key=lambda x: (-x['count'], x['ip']))
    items = rank(day.rows)
    previous = rank(compare.rows) if compare.ok else None
    # A blocked reply packet is its own entry beside its address's own blocks.
    key = lambda x: f'{x["ip"]} {REPLY_BLOCK_TEXT}' if x.get('reply_block') else x['ip']
    rows, values = rank_rows(items, previous, key, lambda x: f'{x["ip"]} ({x["label"]})')
    text = [f'당일 1위는 {items[0]["ip"]}({items[0]["label"]}) {items[0]["count"]:,}건이다.'] if items else ['당일 차단 이벤트가 없다(잡음 제외 후).']
    fresh = list(dict.fromkeys(item['ip'] for item, value in zip(items, values) if value['previous'] == 0))
    if fresh:
        text.append(f'신규 출발지 {len(fresh)}개({", ".join(fresh)}).')
    return section('top_blocks', chapter, title, [table(RANK_HEADERS, rows)], ['잡음(시스템 트래픽) 제외 후'], text, values=dict(rows=values))


# 3 Tickets: each ticket as it stood at the end of the day, replayed from its append-only history
STATUS_ACTIONS = ('create', 'status', 'escalate', 'close', 'reopen')
LISTED_FIELDS = ('title', 'severity', 'verdict', 'assignee')


def when(text):
    return datetime.fromisoformat(text)


def state_at(ticket, history, moment):
    """Status and listed fields of one ticket at moment, from its history (oldest first). A field changed after moment
    is put back to the value it had before that change."""
    status = escalated_at = close_reason = None
    replied = False
    for entry in history:
        if when(entry['at']) >= moment:
            break
        action = entry['action']
        if action in STATUS_ACTIONS:
            status = entry['to_value']
        if action == 'escalate':
            escalated_at, replied = when(entry['at']), False
        elif action == 'cert_reply':
            replied = True
        elif action == 'close':
            close_reason = entry['note']
        elif action == 'reopen':
            close_reason = None
    fields = {}
    for name in LISTED_FIELDS:
        later = next((e for e in history if e['action'] == 'field' and e['note'] == name and when(e['at']) >= moment), None)
        fields[name] = later['from_value'] if later else ticket[name]
    return dict(status=status, escalated_at=escalated_at, replied=replied, close_reason=close_reason, **fields)


def ticket_day(records, start, end, wait_minutes):
    s, e = datetime.fromtimestamp(start, KST), datetime.fromtimestamp(end, KST)
    as_of = e.isoformat(timespec='seconds')  # the end-of-day (or as-of) moment, shared with soc_close
    by_ticket = defaultdict(list)
    for entry in records['history']:
        by_ticket[entry['ticket_id']].append(entry)
    tickets = [t for t in records['tickets'] if when(t['created_at']) < e]
    in_day = lambda dt: s <= dt < e
    open_by, waiting, overdue, listed, durations = Counter(), 0, 0, [], []
    cert_escalated = self_closed = 0
    for ticket in tickets:
        history = by_ticket[ticket['id']]
        state = state_at(ticket, history, e)
        soc = soc_close(ticket, history, as_of=as_of)  # 관제 종결 as it stood at end of day — the one definition
        if soc['soc_open']:
            open_by[state['status']] += 1  # SOC-open never includes escalated (that is SOC-closed)
        if state['status'] == 'escalated' and not state['replied']:
            waiting += 1
            overdue += (e - state['escalated_at']).total_seconds() > wait_minutes * 60
        if soc['soc_close_kind'] and in_day(when(soc['soc_closed_at'])):  # SOC-closed that day, by escalation or close
            durations.append(soc['soc_duration_sec'])
            if soc['soc_close_kind'] == 'escalated':
                cert_escalated += 1
            else:
                self_closed += 1
        if any(in_day(when(h['at'])) and h['action'] != 'report_export' for h in history):
            listed.append((ticket, state))
    return dict(created=sum(in_day(when(t['created_at'])) for t in tickets),
                soc_closed=cert_escalated + self_closed, cert_escalated=cert_escalated, self_closed=self_closed,
                open_total=sum(open_by.values()), open_by=dict(open_by), waiting=waiting, overdue=overdue,
                avg_close_seconds=round(sum(durations) / len(durations)) if durations else None, listed=listed)


def open_text(day):
    parts = [f'{labels.STATUS[s]} {day["open_by"][s]}' for s in ('new', 'investigating', 'response_requested', 'escalated') if day['open_by'].get(s)]
    return f'{day["open_total"]}' + (f' ({" · ".join(parts)})' if parts else '')


def duration_delta(now, before):
    if now is None or before is None:
        return '—'
    delta = now - before
    return '0' if delta == 0 else ('+' if delta > 0 else '-') + labels.duration_text(abs(delta))


def ticket_section(records, period, wait_minutes, store_error=None):
    chapter = title = '3. 티켓 현황'
    if store_error:
        return section('tickets', chapter, title, failed=f'{FAILED}({store_error})')
    a = ticket_day(records, period.start, period.end, wait_minutes)
    b = ticket_day(records, period.compare_start, period.compare_end, wait_minutes)
    end_label = '작성 시각 기준 관제 미종결(상태별 합계)' if period.today else '하루 종료 시점 관제 미종결(상태별 합계)'
    row = lambda label, key: [label, num(b[key]), num(a[key]), signed(a[key] - b[key])]
    rows = [row('신규 생성', 'created'), row('관제 종결', 'soc_closed'), row('└ CERT 이관', 'cert_escalated'), row('└ 자체 종결', 'self_closed'),
            [end_label, open_text(b), open_text(a), signed(a['open_total'] - b['open_total'])],
            [f'이관 회신 대기 / 기준({wait_minutes}분) 초과', f'{b["waiting"]} / {b["overdue"]}', f'{a["waiting"]} / {a["overdue"]}',
             f'{signed(a["waiting"] - b["waiting"])} / {signed(a["overdue"] - b["overdue"])}'],
            ['평균 처리 시간(그날 관제 종결 건)', duration(b['avg_close_seconds']), duration(a['avg_close_seconds']), duration_delta(a['avg_close_seconds'], b['avg_close_seconds'])]]
    listed = []
    for ticket, state in a['listed']:
        duplicate = state['status'] == 'closed' and DUPLICATE_WORD in (state['close_reason'] or '')
        listed.append([ticket['id'], state['title'], labels.SEVERITY.get(state['severity'], state['severity']), labels.VERDICT.get(state['verdict'], state['verdict']),
                       labels.STATUS.get(state['status'], state['status']), state['assignee'] or '—', '종결 사유 "중복"(통계에는 포함)' if duplicate else '—'])
    moment = '작성 기준 시각' if period.today else '하루 종료 시점(23:59:59)'
    notes = [f'상태와 목록의 값은 {moment} 기준이며 처리 이력에서 재구성했다. 목록은 대상일에 생성되거나 변경된 티켓(보고서 내보내기만 있는 날은 제외)']
    tables = [table(TICKET_HEADERS, rows), table(TICKET_LIST_HEADERS, listed, caption=f'대상일 티켓 목록 ({len(listed)}건)')]
    values = {k: dict(value=a[k], previous=b[k]) for k in ('created', 'soc_closed', 'cert_escalated', 'self_closed', 'open_total', 'waiting', 'overdue', 'avg_close_seconds')}
    values.update(open_by=a['open_by'], open_by_previous=b['open_by'], listed=[t['id'] for t, _ in a['listed']])
    return section('tickets', chapter, title, tables, notes, values=values)


def duration(seconds):
    return '—' if seconds is None else labels.duration_text(seconds)


# Header: collection state
def bucket_bounds(rows):
    """{bucket: (first_seen, last_seen)} of event_ts rows."""
    out = {}
    for row in rows:
        b = int(float(row['bucket']))
        first, last = float(row['first_seen']), float(row['last_seen'])
        old = out.get(b)
        out[b] = (min(old[0], first), max(old[1], last)) if old else (first, last)
    return out


def empty_runs(bounds, span, min_buckets):
    """Runs of at least min_buckets empty buckets between the first and the last bucket that has data, as
    (last receipt before, first receipt after)."""
    present = sorted(bounds)
    runs = []
    for before, after in zip(present, present[1:]):
        if (after - before) // span - 1 >= min_buckets:
            runs.append((bounds[before][1], bounds[after][0]))
    return runs


def collection(period, day_cube, day_ts, compare_ts, excluded):
    rules = RULES.daily_report
    lines = []
    devices = None
    if day_cube.ok:
        quality = analytics.data_quality(day_cube.rows, [])
        # No Snort row (2026-12-03): Snort stopped (rules.yaml snort_stopped), and a row of "0 · 없음" read like a broken sensor.
        # A day that does hold Snort alerts, from before it stopped, keeps its row.
        shown = [s for s in quality['sources'] if s['id'] != analytics.LEFT_OUT_ENGINE or s['events']]
        devices = table(DEVICE_HEADERS, [[s['label'], num(s['events']), f'{s["parse_rate"] * 100:.1f}%' if s['parse_rate'] is not None else '—',
                                          clock(s['last_seen']) if s['last_seen'] else '없음'] for s in shown])
    else:
        lines.append(dict(level='warning', text=f'장비별 수신 건수: {failure(day_cube)}'))
    run = None
    if not day_ts.ok:
        lines.append(dict(level='warning', text=f'수집 공백 판정: {failure(day_ts)}'))
    else:
        syslog = [r for r in day_ts.rows if r.get('index') in SYSLOG]
        web = [r for r in day_ts.rows if r.get('index') == 'fiveeyes_web']
        if not syslog:
            whole = '작성 시각까지 방화벽·IPS 수신 없음' if period.today else '종일 수신 없음'
            lines.append(dict(level='warning', text=f'{whole}(VM 정지 가능성)'))
        else:
            bounds = bucket_bounds(syslog)
            first, last = min(b[0] for b in bounds.values()), max(b[1] for b in bounds.values())
            run = dict(first=first, last=last)
            lines.append(dict(level='info', text=f'가동 구간 {clock(first)} ~ {clock(last)}(방화벽·IPS 첫 수신 ~ 마지막 수신)'))
            gaps = empty_runs(bounds, rules.gap_bucket_seconds, rules.gap_min_buckets)
            for before, after in gaps:
                lines.append(dict(level='warning', text=f'수집 공백 {clock(before)} ~ {clock(after)}({minutes(after - before)}): 방화벽·IPS syslog 수신 없음'))
            if first > period.start:
                lines.append(dict(level='info', text=f'미가동 {clock(period.start)} ~ {clock(first)}(첫 수신 전, 정보)'))
            if period.today:
                lines.append(dict(level='info', text=f'마지막 수신 후 {minutes(period.end - last)}(작성 기준 시각 {clock(period.end)}까지, 정보)'))
            elif last < period.end - 1:
                lines.append(dict(level='info', text=f'미가동 {clock(last)} ~ 24:00:00(마지막 수신 후, 정보)'))
            if not any(r.get('index') == 'fiveeyes_ids' for r in syslog):
                lines.append(dict(level='info', text='IPS 경보 없음(정보, 공백 아님)'))
            outside = sum(analytics.count(r) for r in web if float(r['last_seen']) < first or float(r['first_seen']) > last)
            lines.append(dict(level='info', text=f'가동 구간 밖 웹 요청 {outside:,}건(access_combined, 5분 구간 기준, 정보)'))
            run.update(gaps=[dict(last=b, resume=a) for b, a in gaps], web_outside=outside)
        if not web:
            lines.append(dict(level='info', text='웹 요청 없음(정보, 공백 아님)'))
        else:
            quiet = empty_runs(bucket_bounds(web), rules.gap_bucket_seconds, rules.gap_min_buckets)
            if quiet:
                b, a = max(quiet, key=lambda x: (x[1] - x[0], -x[0]))
                lines.append(dict(level='info', text=f'웹 요청 없는 구간 {len(quiet)}개, 가장 긴 구간 {clock(b)} ~ {clock(a)}({minutes(a - b)})(정보, 공백 아님)'))
    if excluded.ok:
        left_out = analytics.excluded_web(excluded.rows)
        if left_out['total']:
            lines.append(dict(level='info', text=f'웹 인덱스에서 제외한 sourcetype {left_out["text"]}'))
    else:
        lines.append(dict(level='info', text=f'웹 인덱스에서 제외한 sourcetype: {failure(excluded)}'))
    lines.append(dict(level='info', text=compare_line(period, compare_ts)))
    return dict(lines=lines, devices=devices, run=run)


def compare_line(period, result):
    name = f'{period.compare_label}({period.compare_day.isoformat()})'
    if not result.ok:
        return f'{name} 수집 상태: {failure(result)}'
    syslog = [r for r in result.rows if r.get('index') in SYSLOG]
    if not syslog:
        return f'{name}: 방화벽·IPS 수신 없음'
    rules = RULES.daily_report
    bounds = bucket_bounds(syslog)
    gaps = empty_runs(bounds, rules.gap_bucket_seconds, rules.gap_min_buckets)
    first, last = min(b[0] for b in bounds.values()), max(b[1] for b in bounds.values())
    tail = f', 수집 공백 {len(gaps)}건(합계 {minutes(sum(a - b for b, a in gaps))})' if gaps else ', 수집 공백 없음'
    return f'{name}: 가동 {clock(first)} ~ {clock(last)}{tail}'


# Appendix
def reply_block_definition():
    rule = RULES.reply_block
    flags = ('SYN 없는 ' if rule.no_tcp_flags == ('S',) else f'플래그 {"·".join(rule.no_tcp_flags)} 없는 ') if rule.no_tcp_flags else ''
    ends = ' 또는 '.join({'attacker': '공격자 주소', 'outside_lab': '실습망 밖'}[d] for d in rule.destinations)
    return (f'{analytics.iface_label(rule.interface)}에서 나가는 방향({rule.direction})으로 {rule.action}된 {flags}{rule.proto.upper()} 패킷 중 '
            f'출발지 {", ".join(rule.sources)}·출발 포트 {"·".join(rule.source_ports)}이고 목적지가 {ends}인 것(서버의 응답 패킷). '
            '상태 없는 응답이며 공격 요청 차단이 아니다. 방화벽 차단 수에는 그대로 들어가고, 출발지가 공격자 주소인 이벤트는 넣지 않는다. '
            '차단 출발지 표에는 "응답 패킷 차단 · 상대 …"로 표시')


def web_left_out_text():
    """Which web requests the report's counts leave out as system traffic (rules.yaml system_traffic rules with method or path)."""
    labels_ = [rule.label for rule in RULES.system_traffic if rule.web]
    return f'. 시스템 트래픽 규칙에 맞는 요청({", ".join(labels_)})은 대시보드와 같이 뺀다' if labels_ else ''


def definitions(wait_minutes, period):
    minimum = RULES.daily_report.compare_min_count
    rules = RULES.daily_report
    # Only the data quality periods this report's day or its comparison day falls in — the same scope as the per-section
    # note (quality_notes), so a report clear of every period (e.g. 11/07) does not list one (P7-2 5th round).
    days = {period.day.isoformat(), period.compare_day.isoformat()}
    shown = [p for p in rules.quality_periods if days & set(p.dates)]
    periods = '; '.join(f'{p.id}({", ".join(p.dates)}): {p.text}' for p in shown) or '없음'
    basis = {s[0]: s[2] for s in analytics.FUNNEL_STEPS}
    return [
        ['하루', f'KST {DAY_START_HOUR:02d}:00:00 ~ 23:59:59. 오늘을 고르면 00:00 ~ 작성 기준 시각이고, 전일도 같은 시각까지 자른다(동시간대 비교)'],
        ['방화벽 총 이벤트·차단·허용', '시스템 트래픽(잡음) 규칙에 맞는 이벤트를 뺀 방화벽 로그 건수. 대시보드 방화벽 화면과 같은 기준'],
        ['공격 관련 이벤트', analytics.ATTACK_BASIS],
        ['IPS 경보', analytics.KPI_BASIS['ids_detections']],
        ['IPS 경보 — Suricata·Snort', f'Suricata: {basis["suricata"]}. Snort: {basis["snort"]}'],
        ['Suricata Drop 판정', analytics.KPI_BASIS['ips_drop_verdict']],
        ['웹 요청', 'Victim Apache 접근 로그(sourcetype access_combined) 건수. 상태 코드와 무관' + web_left_out_text()],
        ['웹 4xx·5xx', next(l['basis'] for l in analytics.funnel([], FILTERS)['layers'] if l['id'] == 'l4_web_error')],
        [OUTSIDE_TEXT, '출발지·목적지 어느 쪽도 Victim(192.168.20.10)·pfSense WAN(10.10.10.128)이 아닌 IPS 경보. 시그니처 Top 5에서 빼고 건수를 표 아래에 적는다. IPS 경보 합계에는 대시보드와 같이 들어간다'],
        [REPLY_BLOCK_TEXT, reply_block_definition()],
        [RESPONSE_TEXT, '서버 응답에서 난 IPS 경보(출발 포트 80·443이고 목적지가 실습망, 또는 시그니처 "many 404")로 기록 출발지가 Victim·WAN인 것. 공격 관련 이벤트에는 들지 않고, 시그니처 Top 5에는 남기고 비고에 "응답 기반"으로 표시'],
        ['증감률', f'전일(또는 전일 동시간대)이 {minimum}건 미만이거나 조회에 실패하면 "{NOT_COMPARABLE}". 대시보드 카드와 같은 규칙'],
        ['Top 5', '당일 건수로 정렬(같으면 주소·SID 순). "신규"는 전일 0건, 순위 변동은 전일 전체 순위와 비교. 출발지 불명(NAT)은 공격자를 구분할 수 없어 순위에서 빼고 따로 적는다'],
        ['수집 공백 판정', f'{rules.gap_bucket_seconds // 60}분 구간으로 나눠, 방화벽·IPS syslog가 둘 다 없는 구간이 {rules.gap_min_buckets}개 이상 이어지면 공백(경고). '
                      '첫 수신 전·마지막 수신 후는 미가동(정보). IPS만 없으면 "경보 없음", 웹은 "요청 없음"(경고 아님). 하루 내내 둘 다 없으면 "종일 수신 없음"'],
        ['알려진 데이터 품질 기간', f'{periods}. 숫자는 고치지 않고 해당 표 아래에 경고만 적는다'],
        ['웹 오류 로그', '웹 오류 로그(apache_error)는 시각이 9시간 이르게 저장되므로, 지난 날짜의 제외 건수가 나중에 늘 수 있다. 웹 요청 수에는 영향 없음'],
        ['티켓', f'상태·관제 미종결·이관 회신 대기는 처리 이력으로 재구성한 하루 종료 시점(오늘은 작성 기준 시각) 값. 이관 회신 기준은 {wait_minutes}분. '
                f'평균 처리 시간은 그날 관제 종결한 티켓의 (관제 종결 시각 − 생성) 평균. 종결 사유에 "{DUPLICATE_WORD}"이 들어간 티켓은 목록에 표시만 하고 통계에는 포함.'
                + (' 2026-11-13부터 관제 종결 = CERT 이관 시각(이관 건) 또는 종결 시각(이관 없이 종결).' if period.day >= SOC_CLOSE_FROM else '')],
    ]


# The whole report
def report_id(day):
    """The report's number is its target day's: the preview, the Markdown file and the PDF of one day carry the same one,
    however often and whenever they are made."""
    return f'DR-{day:%Y%m%d}'


def body_hash(report, comment=''):
    """The first digits of the sha256 of what a copy says, less when it was made (generated_at and the GENERATED_LABEL
    lines). Two copies of one day with the same values and the same comment show the same digits; any other value, the
    account, the app version or the comment changes them. From the structure, so both file formats show the same digits."""
    body = {name: value for name, value in report.items() if name != 'generated_at'}
    body['header'] = [row for row in report['header'] if row[0] != GENERATED_LABEL]
    body['appendix'] = {**report['appendix'], 'generation': [row for row in report['appendix']['generation'] if row[0] != GENERATED_LABEL]}
    text = json.dumps([body, comment or ''], ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(text.encode('utf-8')).hexdigest()[:HASH_LENGTH]


def assemble(period, data, records, wait_minutes, generated_at, account, app_version, store_error=None):
    """Plain values for every renderer. data: fetch() output; records: TicketStore.day_records() or None with store_error."""
    minimum = RULES.daily_report.compare_min_count
    get = lambda side, name: data[(side, name)]
    sections = [
        firewall_section(get('day', 'fw_cube'), get('compare', 'fw_cube'), period, minimum),
        detection_section(get('day', 'cube'), get('compare', 'cube'), get('day', 'sid_table'), period, minimum),
        attacker_section(get('day', 'cube'), get('compare', 'cube'), period),
        signature_section(get('day', 'sid_table'), get('compare', 'sid_table'), period),
        block_section(get('day', 'fw_cube'), get('compare', 'fw_cube'), period),
        ticket_section(records, period, wait_minutes, store_error),
    ]
    status = collection(period, get('day', 'cube'), get('day', 'event_ts'), get('compare', 'event_ts'), get('day', 'web_excluded'))
    number, made = report_id(period.day), f'{stamp(generated_at)} (KST)'
    compare_failed = [name for name in CUBE_NAMES if not get('compare', name).ok]
    failed = [s['title'] for s in sections if s['failed']]
    return dict(
        id=number, grade=GRADE, title=TITLE, date=period.day.isoformat(), today=period.today, as_of=period.end,
        earliest=period.start, latest=period.end, compare_earliest=period.compare_start, compare_latest=period.compare_end,
        compare_label=period.compare_label, generated_at=generated_at,
        header=[['대상일', day_text(period.day)], ['집계 범위', span_text(period.start, period.end, period.today)],
                ['비교 대상', f'{period.compare_label} ' + span_text(period.compare_start, period.compare_end, period.today)],
                [GENERATED_LABEL, made], ['작성 계정', f'{account} ({ACCOUNT_NOTE})'],
                ['데이터 출처', SOURCES], ['적용 필터', FILTER_TEXT]],
        collection=status, sections=sections, failed=failed, compare_failed=compare_failed,
        appendix=dict(definitions=definitions(wait_minutes, period),
                      generation=[['보고서 ID', number], [GENERATED_LABEL, made],
                                  ['앱 버전', f'{app_version} (서비스 시작 시점 커밋, 작업 트리 변경 여부는 알 수 없음)' if app_version else '확인 불가']]),
    )


async def build(load, period, records_loader, wait_minutes, generated_at, account, app_version):
    """records_loader: a callable returning day_records(), or raising with a message when the ticket store is unavailable."""
    data = await fetch(load, period)
    try:
        records, store_error = await records_loader(datetime.fromtimestamp(period.end, KST).isoformat(timespec='seconds')), None
    except LookupError as error:
        records, store_error = None, str(error)
    return assemble(period, data, records, wait_minutes, generated_at, account, app_version, store_error)
