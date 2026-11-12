"""Real-time alerts (P7-1 stage 4, plan section 6): one poller for all tabs, alerts kept in memory only.

The poller searches Splunk every 30 s, but only while someone asked /api/alerts in the last 2 minutes; nobody watching
means no search at all. It reads by index time (_indextime) from a checkpoint, so an event that arrives late is still
read once. Browsers ask /api/alerts?since=<seq> every 10 s and get only what changed; they never reach Splunk.
Nothing is written to the ticket database. A restart empties the list (decision E-2).
"""
import asyncio
import hashlib
import logging
import time
from collections import OrderedDict
from datetime import datetime

from .analytics import action_label
from .queries import ALERT_ROW_LIMIT, alert_query
from .settings_rules import KST, NAT_UNKNOWN, RULES

log = logging.getLogger('five_eyes.alerts')

INTERVAL_SECONDS = 30
IDLE_SECONDS = 120          # a poll runs only if /api/alerts was asked within this time
LATE_SECONDS = 300          # L: event time allowance before the checkpoint (kept at 300 s, 11-12; measured lag max 3 s)
INDEX_LAG_SECONDS = 10      # an event just received may not be searchable yet
CATCH_UP_SECONDS = 600      # after a pause the poller reads at most the last 10 minutes
KEEP = 200                  # alerts kept in memory (decision E-2)
GAPS_KEPT = 20
REQUEST_CHARS = 200         # the "request" column: the alert's raw line, cut here; the detail screen shows it whole
DELAY_NOTE = '30초마다 확인 · 최대 약 1분 지연'  # 11-12 wording (team lead)
ENGINE_LABEL = 'Suricata 내부 IPS'
NAT_LABEL = '출발지 불명(NAT)'
ACTIONS = (('Drop', 'drop_n'), ('wDrop', 'wdrop_n'), ('alert', 'alert_n'))


def clock_text(epoch):
    return datetime.fromtimestamp(epoch, KST).strftime('%H:%M')


def _int(value, default=0):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _real(value):
    return None if value in (None, '', '-') else str(value)


def source_label(attacker_id, src):
    if attacker_id == NAT_UNKNOWN:
        return NAT_LABEL
    attacker = RULES.attacker(attacker_id)
    if attacker:
        return attacker.name
    return RULES.known_hosts.get(src) or '기타'


def target_label(dst):
    if dst == RULES.wan_vip:
        return 'pfSense WAN(NAT 이전)'
    return RULES.known_hosts.get(dst) or ''


def is_alert_row(row):
    """The Python side of the query's where: a row outside it is dropped even if a search ever returned one."""
    return (str(row.get('priority')) in ('1', '2') and _real(row.get('sid_label')) is not None
            and _real(row.get('n_src')) is not None and row.get('minute') not in (None, ''))


class AlertStore:
    """The last KEEP alerts by update order. One alert is one (SID, source, minute) group; a later poll that finds more
    events of the same group adds to it (x N grows) and gives it a new seq, so browsers asking since= get the change."""

    def __init__(self, keep=KEEP):
        self.keep = keep
        self.items = OrderedDict()
        self.seq = 0
        self.gaps = []

    @staticmethod
    def key_of(row):
        return f'{row["sid_label"]}|{row["n_src"]}|{_int(row["minute"])}'

    @staticmethod
    def id_of(key):
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def get(self, alert_id):
        return next((a for a in self.items.values() if a['id'] == alert_id), None)

    def upsert(self, row, round_no, toast):
        """Returns 'new' or 'updated'."""
        key = self.key_of(row)
        self.seq += 1
        count = _int(row.get('count'), 1)
        actions = {name: _int(row.get(field)) for name, field in ACTIONS}
        sample_time = _float(row.get('sample_time'))
        current = self.items.get(key)
        if current is None:
            alert = dict(id=self.id_of(key), created_seq=self.seq, count=0, first_seen=None, last_seen=None,
                         actions={name: 0 for name, _ in ACTIONS}, sample_time=0.0, sample_raw='', ports=set())
            self.items[key] = alert
            state = 'new'
        else:
            alert = current
            self.items.move_to_end(key)
            state = 'updated'
        first, last = _float(row.get('first_seen')), _float(row.get('last_seen'))
        alert['count'] += count
        alert['first_seen'] = first if alert['first_seen'] is None else min(alert['first_seen'], first)
        alert['last_seen'] = last if alert['last_seen'] is None else max(alert['last_seen'], last)
        for name in alert['actions']:
            alert['actions'][name] += actions[name]
        if _real(row.get('src_port')):
            alert['ports'].add(str(row['src_port']))
        many_ports = _int(row.get('src_ports')) > 1 or len(alert['ports']) > 1
        if sample_time >= alert['sample_time']:
            alert.update(sample_time=sample_time, sample_raw=str(row.get('sample_raw') or ''), src_port=_real(row.get('src_port')),
                         dest_ip=_real(row.get('dest_ip')), dest_port=_real(row.get('dest_port')))
        attacker_id = _real(row.get('attacker_id'))
        alert.update(seq=self.seq, round=round_no, toast=toast, minute=_int(row['minute']), sid_label=str(row['sid_label']),
                     gid=_real(row.get('gid')), sid=_real(row.get('sid')), signature=_real(row.get('signature')),
                     priority=str(row.get('priority')), severity=_real(row.get('severity')), threat_type=_real(row.get('threat_type')),
                     fp=str(row.get('fp')) == '1' or alert.get('fp', False), src=str(row['n_src']), attacker_id=attacker_id,
                     many_ports=many_ports)
        while len(self.items) > self.keep:
            self.items.popitem(last=False)
        return state

    def gap(self, kind, start, end):
        """A stretch the poller did not read: kind 'idle' (nobody asked) or 'failed' (Splunk kept failing)."""
        self.seq += 1
        word = '쉼' if kind == 'idle' else '실패'
        self.gaps.append(dict(seq=self.seq, kind=kind, start=int(start), end=int(end),
                              text=f'경보 조회 {word} {clock_text(start)}~{clock_text(end)}'))
        del self.gaps[:-GAPS_KEPT]

    @staticmethod
    def public(alert):
        """What a browser gets: display fields only. The raw line is cut to REQUEST_CHARS and stays text (the screen never
        reads it as HTML)."""
        raw = alert['sample_raw']
        return dict(
            id=alert['id'], seq=alert['seq'], created_seq=alert['created_seq'], round=alert['round'], toast=alert['toast'],
            time=alert['last_seen'], first_seen=alert['first_seen'], last_seen=alert['last_seen'], count=alert['count'],
            engine='suricata', engine_label=ENGINE_LABEL, sid_label=alert['sid_label'], gid=alert['gid'], sid=alert['sid'],
            signature=alert['signature'], threat_type=alert['threat_type'], severity=alert['severity'], priority=alert['priority'],
            src=alert['src'], src_port=alert['src_port'], many_ports=alert['many_ports'], src_label=source_label(alert['attacker_id'], alert['src']),
            dest_ip=alert['dest_ip'], dest_port=alert['dest_port'], dest_label=target_label(alert['dest_ip']),
            actions=[dict(id=name, label=action_label(name), count=n) for name, n in alert['actions'].items() if n],
            fp=alert['fp'], request=raw[:REQUEST_CHARS] if raw else None, request_cut=len(raw) > REQUEST_CHARS)

    def since(self, seq):
        return [self.public(a) for a in sorted(self.items.values(), key=lambda a: a['seq']) if a['seq'] > seq]


class AlertPoller:
    """search(spl, earliest, latest) is main.search: the app's 3-search gate, timeout and row limit apply to the poller too."""

    def __init__(self, search, store=None, clock=time.time):
        self.search = search
        self.store = store or AlertStore()
        self.clock = clock
        self.cp = None
        self.last_request = None
        self.wake = asyncio.Event()
        self.round = 0
        self.failing = False
        self.state = 'starting'
        self.error = None
        self.last_ok_at = None
        self.last_error_at = None
        self.truncated = False
        self.polls = 0
        self.search_seconds = 0.0

    def active(self, now=None):
        now = self.clock() if now is None else now
        return self.last_request is not None and now - self.last_request <= IDLE_SECONDS

    def touch(self):
        """A browser asked. After a pause the poller runs at once instead of at its next tick."""
        idle = not self.active()
        self.last_request = self.clock()
        if idle:
            self.wake.set()

    async def run(self):
        while True:
            if self.active():
                await self.poll_once()
            self.wake.clear()
            try:
                await asyncio.wait_for(self.wake.wait(), timeout=INTERVAL_SECONDS)
            except TimeoutError:
                pass

    async def poll_once(self):
        now = int(self.clock())
        quiet = False
        if self.cp is None:
            # Just started: the last 10 minutes go to the list only, no toasts.
            self.cp, quiet = now - CATCH_UP_SECONDS, True
        elif self.cp < now - CATCH_UP_SECONDS:
            # Back after a pause (nobody asked) or after failing for over 10 minutes: skip to the last 10 minutes and say so.
            self.store.gap('failed' if self.failing else 'idle', self.cp, now - CATCH_UP_SECONDS)
            self.cp, quiet = now - CATCH_UP_SECONDS, True
        start, latest = self.cp, now - INDEX_LAG_SECONDS
        if latest <= start:
            return
        started = time.monotonic()
        try:
            rows = await self.search(alert_query(start, latest), start - LATE_SECONDS, now + 60)
        except Exception as error:  # Any failure is a state on the screen, never a dead poller.
            seconds = time.monotonic() - started
            self.polls += 1
            self.search_seconds += seconds
            self.failing, self.state, self.last_error_at = True, 'failed', now
            self.error = str(getattr(error, 'detail', None) or type(error).__name__)
            log.warning('alerts poll %d failed: %.3fs, index %d..%d: %s', self.polls, seconds, start, latest, self.error)
            return
        seconds = time.monotonic() - started
        self.polls += 1
        self.search_seconds += seconds
        self.round += 1
        self.truncated = len(rows) > ALERT_ROW_LIMIT
        kept = [r for r in rows[:ALERT_ROW_LIMIT] if is_alert_row(r)]
        counts = {'new': 0, 'updated': 0}
        for row in sorted(kept, key=lambda r: _int(r['minute'])):
            counts[self.store.upsert(row, self.round, toast=not quiet)] += 1
        self.cp = latest
        self.failing, self.state, self.error, self.last_ok_at = False, 'ok', None, now
        log.info('alerts poll %d ok: %.3fs, rows %d, new %d, updated %d%s, index %d..%d, total %.1fs', self.polls, seconds,
                 len(rows), counts['new'], counts['updated'], ', cut at 500' if self.truncated else '', start, latest, self.search_seconds)

    def snapshot(self, since=0):
        status = dict(state=self.state, error=self.error, last_ok_at=self.last_ok_at, last_error_at=self.last_error_at,
                      interval=INTERVAL_SECONDS, delay_note=DELAY_NOTE, truncated=self.truncated,
                      gaps=[g for g in self.store.gaps if g['seq'] > since], keep=KEEP)
        if self.state == 'failed':
            status['text'] = f'경보 조회 실패 ({self.error})'
        elif self.truncated:
            status['text'] = '경보 과다, 앞부분 생략'
        elif self.state == 'starting':
            status['text'] = '경보 조회 준비 중'
        return dict(mode='LIVE', seq=self.store.seq, alerts=self.store.since(since), status=status)
