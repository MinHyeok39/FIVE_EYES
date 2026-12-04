import asyncio
import ipaddress
import json
import logging
import re
import secrets
import sqlite3
import ssl
import sys
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic_settings import BaseSettings, SettingsConfigDict

from . import analytics, daily_routes
from .alerts import AlertPoller
from .queries import (CUBES, FEED_LIMIT, INDEXES, NAT_ROW_LIMIT, Filters, cube_query, event_query, evidence_query, feed_query, ids_notice_query,
                      nat_rows_query, overview_queries, web_excluded_query, world_query)
from .settings_rules import KST, OTHER, RULES
from .ticket_routes import create_router
from . import queries_mdr, queries_ml
from . import ml_routes
from .tickets import TicketDbError, TicketError, TicketStore, make_event_key, mdr_reconcile, parse_event_key, snapshot_mdr_detection

log = logging.getLogger('five_eyes')


class _Stderr(logging.StreamHandler):
    """Writes to the current sys.stderr, which systemd sends to the service log. Looked up on each write, so a test runner's
    replaced stderr is followed."""
    @property
    def stream(self):
        return sys.stderr

    @stream.setter
    def stream(self, value):
        pass


# uvicorn sets up its own loggers only, so without this INFO lines from this app (the daily report record) would be dropped.
if not log.handlers:
    _handler = _Stderr()
    _handler.setFormatter(logging.Formatter('%(levelname)s:     %(name)s: %(message)s'))
    log.addHandler(_handler)
    log.setLevel(logging.INFO)

REPO_DIR = Path(__file__).resolve().parents[2]


def read_app_version(repo=REPO_DIR):
    """Short commit hash of the checked out code, read from .git once at start. No git command: the service has a
    read-only home and no reason to run one. None when it cannot be read; uncommitted changes cannot be seen this way."""
    try:
        git = repo / '.git'
        head = (git / 'HEAD').read_text(encoding='ascii').strip()
        sha = head
        if head.startswith('ref: '):
            ref = head[5:]
            loose = git / ref
            if loose.is_file():
                sha = loose.read_text(encoding='ascii').strip()
            else:
                packed = (git / 'packed-refs').read_text(encoding='ascii').splitlines()
                sha = next((line.split(' ', 1)[0] for line in packed if line.endswith(' ' + ref)), '')
        return sha[:7] if re.fullmatch(r'[0-9a-f]{40}', sha) else None
    except (OSError, UnicodeError):
        return None


APP_VERSION = read_app_version()

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env', extra='ignore')
    splunk_url: str = 'https://100.99.159.9:8089'
    splunk_token: str = ''
    splunk_username: str = ''
    splunk_password: str = ''
    splunk_ca_bundle: str = ''
    demo_mode: bool = False
    dashboard_username: str = 'analyst'
    dashboard_password: str = ''
    cors_origins: str = 'http://localhost:5173,http://127.0.0.1:5173'
    frontend_dist: str = ''
    splunk_search_timeout_seconds: float = 60
    soc_data_dir: str = '/var/lib/five-eyes-soc'
    escalation_wait_minutes: int = 30

settings = Settings()
MAX_CONCURRENT_SEARCHES = 3
gate = asyncio.Semaphore(MAX_CONCURRENT_SEARCHES)
cache = {}

def open_ticket_store():
    """A database problem disables tickets only; the read-only monitoring screens keep working."""
    try:
        store = TicketStore(settings.soc_data_dir, wait_minutes=settings.escalation_wait_minutes)
        store.migrate()
        return store
    except (OSError, sqlite3.Error, TicketDbError) as error:
        log.error('ticket store unavailable at %s: %s', settings.soc_data_dir, error)
        return None

@asynccontextmanager
async def lifespan(app):
    parsed = urlparse(settings.splunk_url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.query or parsed.fragment or parsed.path not in ('','/'):
        raise RuntimeError('SPLUNK_URL must be an HTTPS origin without credentials')
    if not settings.dashboard_password or len(settings.dashboard_password) < 8:
        raise RuntimeError('Set DASHBOARD_PASSWORD to at least 8 characters')
    if not settings.demo_mode and not (settings.splunk_token or (settings.splunk_username and settings.splunk_password)):
        raise RuntimeError('Set server-side Splunk credentials, or explicitly enable DEMO_MODE')
    app.state.tickets = open_ticket_store()
    verify = ssl.create_default_context(cafile=settings.splunk_ca_bundle or None)
    headers = {'Authorization': 'Bearer ' + settings.splunk_token} if settings.splunk_token else {}
    auth = None if settings.splunk_token else httpx.BasicAuth(settings.splunk_username, settings.splunk_password)
    async with httpx.AsyncClient(base_url=settings.splunk_url.rstrip('/'), verify=verify, headers=headers,
                                auth=auth, timeout=httpx.Timeout(settings.splunk_search_timeout_seconds + 5, connect=5), trust_env=False) as client:
        app.state.splunk = client
        # Real-time alerts (stage 4): one poller for every tab. It searches only while /api/alerts is being asked.
        app.state.alerts = None if settings.demo_mode else AlertPoller(search)
        task = asyncio.create_task(app.state.alerts.run()) if app.state.alerts else None
        try:
            yield
        finally:
            if task:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

app = FastAPI(title='FIVE_EYES SOC', lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins.split(','),
                   allow_credentials=True, allow_methods=['GET'], allow_headers=['Authorization'])
app.add_middleware(GZipMiddleware, minimum_size=1024)

@app.exception_handler(TicketError)
async def ticket_error(request, error):
    body = dict(detail=error.detail, code=error.code)
    if getattr(error, 'extra', None):
        body.update(error.extra)
    return JSONResponse(body, status_code=error.status)

@app.exception_handler(sqlite3.Error)
async def ticket_db_error(request, error):
    log.error('ticket store error: %s', error)
    return JSONResponse(dict(detail='티켓 저장소 오류입니다. 변경은 저장되지 않았습니다', code='store_error'), status_code=503)

async def analyst(request: Request):
    import base64
    try:
        scheme, value = request.headers.get('authorization', '').split(' ', 1)
        if scheme.lower() != 'basic':
            raise ValueError()
        username, password = base64.b64decode(value, validate=True).decode().split(':', 1)
        valid = secrets.compare_digest(username.encode(), settings.dashboard_username.encode()) & secrets.compare_digest(password.encode(), settings.dashboard_password.encode())
        if not valid:
            raise ValueError()
        return username
    except (ValueError, UnicodeError):
        # Not the Basic scheme: a browser answers that challenge with its own login popup, on top of the app's form.
        # Clients that send Basic credentials up front are unaffected.
        raise HTTPException(401, 'Dashboard authentication required', headers={'WWW-Authenticate': 'FiveEyes-Login realm="FIVE_EYES"'})

@app.middleware('http')
async def security_headers(request, call_next):
    response = await call_next(request)
    # Vite puts a content hash in every /assets file name, so a new build always gets a new URL.
    immutable = request.url.path.startswith('/assets/') and response.status_code in (200, 304)
    response.headers['Cache-Control'] = 'public, max-age=31536000, immutable' if immutable else 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response

# Mirror the soc_reader role limits (srchTimeWin, srchTimeEarliest). Splunk clips a wider request without an error,
# so a clipped range would look like a quiet period. The app refuses it first.
SPLUNK_MAX_WINDOW_SECONDS = 14 * 86400
SPLUNK_MAX_LOOKBACK_SECONDS = 30 * 86400
# The clock moves between deciding to compare and the search itself; the search must not then trip the limit.
COMPARE_MARGIN_SECONDS = 60
# Largest answer any one search may return: NAT_ROW_LIMIT + 1 is how the NAT estimate detects truncation.
# A cut aggregate would give wrong totals, so going over fails instead of returning part of the rows.
# Leaving the block in search() closes the export connection, and Splunk ends and removes the job at once (checked on Splunk 9.4.0).
SEARCH_MAX_ROWS = NAT_ROW_LIMIT + 1

def check_search_range(earliest, latest, now=None):
    now = int(time.time()) if now is None else now
    if latest - earliest > SPLUNK_MAX_WINDOW_SECONDS:
        raise HTTPException(422, '한 번에 조회할 수 있는 기간은 최대 14일입니다')
    if earliest < now - SPLUNK_MAX_LOOKBACK_SECONDS:
        raise HTTPException(422, '조회 시작 시각은 현재부터 30일 이내여야 합니다')

async def search(spl, earliest, latest):
    check_search_range(int(earliest), int(latest))
    async with gate:
        # The clock starts after the gate: waiting for a free search slot is not Splunk being slow.
        try:
            async with asyncio.timeout(settings.splunk_search_timeout_seconds):
                async with app.state.splunk.stream('POST', '/services/search/jobs/export', data={
                    'search': spl, 'earliest_time': str(earliest), 'latest_time': str(latest), 'output_mode': 'json',
                }) as r:
                    if r.status_code in (401, 403):
                        raise HTTPException(502, 'Splunk authentication or search role denied')
                    if r.status_code != 200:
                        raise HTTPException(502, f'Splunk search HTTP {r.status_code}')
                    rows, size = [], 0
                    async for line in r.aiter_lines():
                        size += len(line)
                        if size > 8_000_000:
                            raise HTTPException(502, 'Splunk response exceeds safety limit; shorten time range')
                        if not line.strip():
                            continue
                        item = json.loads(line)
                        if any(m.get('type') in ('ERROR', 'FATAL', 'WARN') for m in item.get('messages', [])):
                            raise HTTPException(502, 'Splunk reported an incomplete search; inspect server search logs')
                        if item.get('result') is not None and not item.get('preview'):
                            row = item['result']
                            # _time has special display formatting in Splunk exports; use a numeric alias.
                            if 'epoch' in row:
                                row['_time'] = row.pop('epoch')
                            rows.append(row)
                            if len(rows) > SEARCH_MAX_ROWS:
                                raise HTTPException(413, f'결과가 너무 많습니다 (상한 {SEARCH_MAX_ROWS:,}행). 기간을 줄여 주세요')
                    return rows
        except HTTPException:
            raise
        except (TimeoutError, httpx.ReadTimeout, httpx.WriteTimeout):
            raise HTTPException(504, f'조회 시간 초과 ({settings.splunk_search_timeout_seconds:g}초). 기간을 줄이거나 다시 시도하세요')
        except (httpx.HTTPError, ValueError):
            raise HTTPException(502, 'Splunk TLS/network/response failure; verify route, CA and 8089')

Range = Literal['1h', '6h', '24h', '7d']
Source = Literal['all', 'fiveeyes_fw', 'fiveeyes_ids', 'fiveeyes_web']
SECONDS = {'1h':3600, '6h':21600, '24h':86400, '7d':604800}
SPANS = {'1h':'5m', '6h':'15m', '24h':'1h', '7d':'6h'}
BUCKETS = {'1h':60, '6h':300, '24h':3600, '7d':3600}
MAX_CUSTOM_SECONDS = SECONDS['7d']
# Never shorter than the 60 s auto refresh, so a refresh cycle cannot add Splunk load beyond one search per key.
CACHE_TTL_SECONDS = 60
CACHE_MAX_ENTRIES = 128
result_cache = OrderedDict()
inflight = {}

@dataclass(frozen=True)
class Window:
    earliest: int
    latest: int
    span: int
    key: str

def bucket_for(seconds):
    return 60 if seconds <= 7200 else 300 if seconds <= 43200 else 3600

TIME_NAMES = {'earliest': '시작', 'latest': '종료'}

def parse_time(value, name):
    """Only an integer epoch ever reaches Splunk. A time without an offset is read as KST."""
    text = value.strip()
    try:
        if text.isdigit():
            return int(text)
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise HTTPException(422, f'{TIME_NAMES[name]} 시각 형식이 올바르지 않습니다')
    return int((parsed if parsed.tzinfo else parsed.replace(tzinfo=KST)).timestamp())

def make_window(range, earliest, latest):
    now = int(time.time())
    if bool(earliest) != bool(latest):
        raise HTTPException(422, '시작과 종료 시각은 함께 지정해야 합니다')
    if earliest:
        start, end = parse_time(earliest, 'earliest'), parse_time(latest, 'latest')
        if start >= end:
            raise HTTPException(422, '시작 시각은 종료 시각보다 앞이어야 합니다')
        if end > now + 300:
            raise HTTPException(422, '종료 시각이 현재 시각보다 뒤입니다')
        if end - start > MAX_CUSTOM_SECONDS:
            raise HTTPException(422, '사용자 지정 기간은 최대 7일입니다')
        check_search_range(start, end, now)
        return Window(start, end, bucket_for(end - start), f'{start}-{end}')
    return Window(now - SECONDS[range], now, BUCKETS[range], range)

def make_filters(attacker='', iface='', engine='', action='', type='', src='', dport=0, exclude_system=False, exclude_snort=False):
    if attacker and attacker not in (*RULES.attacker_ids, OTHER):
        raise HTTPException(422, '허용되지 않은 공격자 값입니다')
    if iface and iface not in RULES.interfaces:
        raise HTTPException(422, '허용되지 않은 인터페이스 값입니다')
    if engine and engine not in RULES.engine_interfaces:
        raise HTTPException(422, '허용되지 않은 엔진 값입니다')
    if action and action not in RULES.actions:
        raise HTTPException(422, '허용되지 않은 동작 값입니다')
    if type and type not in RULES.threat_names:
        raise HTTPException(422, '허용되지 않은 공격 유형 값입니다')
    if src:
        try:
            src = str(ipaddress.ip_address(src))
        except ValueError:
            raise HTTPException(422, '출발지는 IP 주소여야 합니다')
    return Filters(attacker=attacker, iface=iface, engine=engine, action=action, type=type, src=src, dport=dport, exclude_system=exclude_system,
                   exclude_snort=exclude_snort)

@dataclass(frozen=True)
class View:
    window: Window
    filters: Filters

def view_params(range: Range = '24h', earliest: str | None = Query(None, max_length=40), latest: str | None = Query(None, max_length=40),
                exclude_system: bool = True, attacker: str = Query('', max_length=40), iface: str = Query('', max_length=8),
                engine: str = Query('', max_length=16), action: str = Query('', max_length=16), type: str = Query('', max_length=60),
                src: str = Query('', max_length=45), dport: int = Query(0, ge=0, le=65535)):
    # Snort is left out of every dashboard answer (Suricata only since rules.yaml snort_stopped). The daily report does not come through here.
    return View(make_window(range, earliest, latest), make_filters(attacker, iface, engine, action, type, src, dport, exclude_system, exclude_snort=True))

async def cached(key, load):
    """One search per key across concurrent requests. Results stay in memory only; failures are never cached."""
    entry = result_cache.get(key)
    if entry and time.monotonic() - entry[0] < CACHE_TTL_SECONDS:
        result_cache.move_to_end(key)
        return entry[1]
    task = inflight.get(key)
    if task is None or task.done():
        task = asyncio.ensure_future(load())
        inflight[key] = task
        def finished(done, key=key):
            if inflight.get(key) is done:
                inflight.pop(key, None)
        task.add_done_callback(finished)
    rows = await asyncio.shield(task)
    result_cache[key] = (time.monotonic(), rows)
    result_cache.move_to_end(key)
    while len(result_cache) > CACHE_MAX_ENTRIES:
        result_cache.popitem(last=False)
    return rows

async def dataset(name, window, spl, dport=0, span=0):
    """DEMO rows only when DEMO_MODE is on. A live failure raises and never falls back to DEMO data.
    span is in the key of a bucketed search only: the daily report reads one day in 5-minute buckets, the dashboard in hours."""
    if settings.demo_mode:
        from .demo import demo_dataset
        return demo_dataset(name, window)
    return await cached((name, window.key, dport, span), lambda: search(spl, window.earliest, window.latest))

def cube_data(name, window, dport=0):
    span = window.span if name != 'attacker_minutes' else 60
    return dataset(name, window, cube_query(name, span, dport), dport, span if CUBES[name].get('bucketed') else 0)

async def report_rows(name, earliest, latest, span=0):
    """One daily report search. The window key is the dashboard's custom range key, so a day already open on the dashboard
    shares its cached cube searches. span is given for the bucketed event_ts only."""
    window = Window(earliest, latest, span or bucket_for(latest - earliest), f'{earliest}-{latest}')
    if name == 'web_excluded':
        return await dataset('web_excluded', window, web_excluded_query())
    return await cube_data(name, window)

def previous_window(window):
    length = window.latest - window.earliest
    return Window(window.earliest - length, window.earliest, window.span, 'prev:' + window.key)

async def estimates_for(window):
    rows = await dataset('nat_rows', window, nat_rows_query())
    result = analytics.nat_estimates(rows[:NAT_ROW_LIMIT])
    result['truncated'] = len(rows) > NAT_ROW_LIMIT
    return result

def envelope(view, **payload):
    """mode is DEMO only under DEMO_MODE. It is never derived from a search result."""
    return dict(mode='DEMO' if settings.demo_mode else 'LIVE', generated_at=int(time.time()), earliest=view.window.earliest,
                latest=view.window.latest, **payload)

def missing_from(rows):
    return [i for i in INDEXES if i not in {r.get('index') for r in rows}]

def with_event_keys(rows):
    """DEMO rows get no key: they do not exist in Splunk, so they can never become ticket evidence."""
    if settings.demo_mode:
        return rows
    return [dict(r, event_key=make_event_key(r['index'], r['_time'], r['_raw'])) if r.get('_raw') and r.get('index') in INDEXES and r.get('_time') else r for r in rows]

async def verified_events(keys):
    """Read ticket evidence back from Splunk in one search. Returns (key, decorated row) or refuses the whole request."""
    parsed = [parse_event_key(key, INDEXES) for key in keys]
    seconds = [second for _, second, _ in parsed]
    rows = await cached(('evidence', tuple(sorted(keys))), lambda: search(evidence_query(parsed), min(seconds), max(seconds) + 1))
    found = {}
    for row in rows:
        if row.get('_raw') and row.get('_time') and row.get('index') in INDEXES:
            found[make_event_key(row['index'], row['_time'], row['_raw'])] = row
    missing = [key for key in keys if key not in found]
    if missing:
        raise TicketError(409, f'근거 이벤트 {len(missing)}건을 Splunk에서 확인하지 못해 저장하지 않았습니다', 'evidence_not_found')
    return [(key, analytics.decorate(found[key])) for key in keys]

# ---- MDR(fiveeyes_mdr) 전용 경로. 네트워크 집계와 분리. 공용 search()/cached()만 재사용.
MDR_RANGE_SECONDS = queries_mdr.RANGE_SECONDS  # 24h/7d/14d (한 번에 ≤14일, 최근 30일 안)
MDR_KEY_RE = re.compile(r'^[0-9a-fA-F]{64}$')
TICKET_ID_RE = re.compile(r'^FE-\d{8}-\d{3,6}$')

async def verify_mdr(detection_keys):
    """detection_key(64-hex)들을 Splunk fiveeyes_mdr에서 재조회. (key, row) 목록, 또는 전체 거부(저장 안 함).
    창은 최대 14일(최근). 한 건이라도 못 찾으면 아무것도 저장하지 않게 409로 막는다."""
    keys = list(dict.fromkeys(detection_keys))
    now = int(time.time())
    earliest, latest = now - SPLUNK_MAX_WINDOW_SECONDS, now
    rows = await cached(('mdr-verify', tuple(sorted(keys))), lambda: search(queries_mdr.detections_by_keys_query(keys), earliest, latest))
    found = {r['detection_key']: r for r in rows if r.get('detection_key') and r.get('_time') is not None}
    missing = [k for k in keys if k not in found]
    if missing:
        raise TicketError(409, f'단말 탐지 {len(missing)}건을 Splunk(fiveeyes_mdr)에서 확인하지 못해 저장하지 않았습니다', 'mdr_not_found')
    return [(k, found[k]) for k in keys]

def _mdr_window(range):
    if range not in queries_mdr.RANGES:
        raise HTTPException(422, '허용되지 않은 기간입니다 (24h·7d·14d)')
    now = int(time.time())
    earliest, latest = now - MDR_RANGE_SECONDS[range], now
    check_search_range(earliest, latest, now)
    return earliest, latest, now

def _tickets_or_503():
    tickets = app.state.tickets
    if tickets is None:
        raise TicketError(503, '티켓 저장소를 사용할 수 없습니다. 서비스 로그와 SOC_DATA_DIR을 확인하세요', 'store_unavailable')
    return tickets

@app.get('/api/mdr/detections', dependencies=[Depends(analyst)])
async def mdr_detections(range: str = Query('24h', max_length=8), host: str = Query('', max_length=63),
                         severity: str = Query('', max_length=16), blocked: str = Query('all', max_length=8),
                         tactic: str = Query('', max_length=queries_mdr.TACTIC_MAX),
                         limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=4900)):
    """MDR 단말 탐지 목록. 고정 SPL + 검증된 값만 _q() 리터럴. 응답은 허용 필드만."""
    earliest, latest, now = _mdr_window(range)
    if host and not queries_mdr.HOST.fullmatch(host):
        raise HTTPException(422, '단말 이름은 영문·숫자·하이픈 1~63자여야 합니다')
    if severity and severity not in queries_mdr.SEVERITY_NAMES:
        raise HTTPException(422, '허용되지 않은 심각도입니다')
    if blocked not in queries_mdr.BLOCKED_VALUES:
        raise HTTPException(422, '허용되지 않은 차단 값입니다 (true·false·all)')
    if settings.demo_mode:
        return {'mode': 'demo', 'rows': [], 'has_more': False, 'offset': offset, 'generated_at': now}
    spl = queries_mdr.detections_query(host or None, severity or None, blocked, tactic or None, limit, offset)
    rows = await search(spl, earliest, latest)
    page = await _with_linked_tickets([queries_mdr.decorate_mdr(r) for r in rows[offset:offset + limit]])
    return {'mode': 'live', 'rows': page, 'has_more': len(rows) > offset + limit, 'offset': offset, 'generated_at': now,
            'window_note': '최근 ' + range + ' · 집계는 선택 기간 기준'}

@app.get('/api/mdr/summary', dependencies=[Depends(analyst)])
async def mdr_summary(view: View = Depends(view_params)):
    """Dashboard 단말 탐지(MDR) 칸(2026-12-04): the Dashboard's period (1h·24h·7d or its own range), searched once and kept
    for 60 s like the other searches. The attacker and the other filters are network fields and do not apply here."""
    if settings.demo_mode:
        return envelope(view, value=None, total=None, hosts=None, levels={}, tone='', note='DEMO 모드에서는 단말 탐지를 조회하지 않습니다')
    rows = await cached(('mdr-summary', view.window.key),
                        lambda: search(queries_mdr.summary_query(), view.window.earliest, view.window.latest))
    return envelope(view, **queries_mdr.summary_of(rows))

@app.get('/api/mdr/detections/{detection_key}', dependencies=[Depends(analyst)])
async def mdr_detection_detail(detection_key: str, range: str = Query('14d', max_length=8)):
    """단건 상세. detection_key 64-hex. 응답은 허용 필드만."""
    if not MDR_KEY_RE.fullmatch(detection_key):
        raise HTTPException(422, 'detection_key는 64자리 16진수여야 합니다')
    earliest, latest, now = _mdr_window(range)
    if settings.demo_mode:
        raise HTTPException(404, '데모 모드에서는 MDR 탐지를 조회하지 않습니다')
    rows = await search(queries_mdr.detection_detail_query(detection_key), earliest, latest)
    if not rows:
        raise HTTPException(404, '해당 탐지를 Splunk(fiveeyes_mdr)에서 찾지 못했습니다')
    detection = (await _with_linked_tickets([queries_mdr.decorate_mdr(rows[0])]))[0]
    return {'mode': 'live', 'detection': detection, 'generated_at': now}

@app.get('/api/mdr/detections/{detection_key}/similar-tickets', dependencies=[Depends(analyst)])
async def mdr_similar_tickets(detection_key: str):
    """D8 (2026-11-19): asked before [티켓 생성]. MDR tickets made from another detection of the same host and detection name
    (rules.yaml tickets.mdr_similar_days). Only a warning: creating stays allowed. The detection is read back the way the
    create call reads it (verify_mdr, same cache key), so the create right after this does not search Splunk again."""
    if not MDR_KEY_RE.fullmatch(detection_key):
        raise HTTPException(422, 'detection_key는 64자리 16진수여야 합니다')
    tickets = _tickets_or_503()
    days = RULES.tickets.mdr_similar_days
    if settings.demo_mode:
        return {'mode': 'demo', 'days': days, 'candidates': [], 'linked': []}
    (_, row), = await verify_mdr([detection_key])
    detection = snapshot_mdr_detection(detection_key, row)
    candidates = await asyncio.to_thread(tickets.similar_mdr_tickets, detection, days)
    linked = (await asyncio.to_thread(tickets.tickets_for_mdr_keys, [detection_key])).get(detection_key, [])
    return {'mode': 'live', 'days': days, 'detection_time': detection['event_time'], 'candidates': candidates, 'linked': linked}

async def _with_linked_tickets(rows):
    """D8: each row gets tickets=[{id, status, title}] it is already on (one database query per page, no Splunk search).
    Without a ticket store the rows go out unchanged: the screen then shows no link and leaves the buttons to the server's 409."""
    store = app.state.tickets
    if store is None or not rows:
        return rows
    linked = await asyncio.to_thread(store.tickets_for_mdr_keys, [r.get('detection_key') for r in rows])
    return [dict(r, tickets=linked.get(r.get('detection_key'), [])) for r in rows]

@app.get('/api/tickets/{ticket_id}/mdr-reconcile', dependencies=[Depends(analyst)])
async def mdr_reconcile_endpoint(ticket_id: str):
    """근거 재확인(읽기 전용). 버튼 클릭 시에만. 티켓의 수동 MDR 기록 전체를 SPL 1회로 조회. DB 미기록.
    판정: 단말+SHA256 일치 여부, 시각 차이는 초 단위."""
    if not TICKET_ID_RE.fullmatch(ticket_id):
        raise HTTPException(422, '티켓 번호 형식이 올바르지 않습니다')
    tickets = _tickets_or_503()
    record = await asyncio.to_thread(tickets.get, ticket_id)  # 없는 티켓이면 404
    alerts = record['mdr_alerts']
    pairs = [(a['host_name'], a['file_sha256']) for a in alerts if a.get('file_sha256')]
    now = int(time.time())
    if settings.demo_mode or not pairs:
        return {'mode': 'demo' if settings.demo_mode else 'live', 'results': mdr_reconcile(alerts, []), 'generated_at': now}
    earliest, latest = now - SPLUNK_MAX_WINDOW_SECONDS, now
    rows = await search(queries_mdr.reconcile_query(pairs), earliest, latest)
    return {'mode': 'live', 'results': mdr_reconcile(alerts, rows), 'generated_at': now,
            'window_note': '최근 14일 fiveeyes_mdr에서 단말+SHA256 대조'}

@app.get('/api/health', dependencies=[Depends(analyst)])
async def health():
    if settings.demo_mode:
        return {'mode':'demo', 'authenticated_search':False}
    result = await search('| makeresults | eval connected="yes" | table connected', int(time.time())-60, int(time.time()))
    return {'mode':'live', 'authenticated_search':result == [{'connected':'yes'}]}

@app.get('/api/overview', dependencies=[Depends(analyst)])
async def overview(range: Range = '24h'):
    now = int(time.time())
    if settings.demo_mode:
        from .demo import overview_demo
        return overview_demo(range, now)
    entry = cache.get(range)
    if entry and time.monotonic()-entry[0] < CACHE_TTL_SECONDS:
        return entry[1]
    queries = overview_queries(SPANS[range])
    results = await asyncio.gather(*(search(q, now-SECONDS[range], now) for q in queries.values()))
    data = dict(zip(queries, results))
    data.update(mode='live', generated_at=now, earliest=now-SECONDS[range], latest=now, range=range)
    data['missing_indexes'] = [i for i in INDEXES if i not in {r['index'] for r in data['sources']}]
    cache[range] = (time.monotonic(), data)
    return data

def ml_config():
    """rules.yaml ml(시험에서 바꿔 끼운다)."""
    return RULES.ml

@app.get('/api/events', dependencies=[Depends(analyst)])
async def events(range: Range = '24h', source: Source = 'all', q: str = Query('', max_length=200),
                 limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=4900),
                 earliest: str | None = Query(None, max_length=40), latest: str | None = Query(None, max_length=40),
                 view: Literal['raw', 'parsed'] = 'raw', focus: Literal['', 'attack'] = '', exclude_system: bool = False, attacker: str = Query('', max_length=40),
                 iface: str = Query('', max_length=8), engine: str = Query('', max_length=16), action: str = Query('', max_length=16),
                 type: str = Query('', max_length=60), src: str = Query('', max_length=45), dport: int = Query(0, ge=0, le=65535),
                 ai: Literal['', 'suspect'] = ''):
    now = int(time.time())
    window = make_window(range, earliest, latest)
    # The event list leaves Snort out by default like every dashboard count; the lines stay in Splunk as they are.
    filters = make_filters(attacker, iface, engine, action, type, src, dport, exclude_system, exclude_snort=True)
    attack_only = focus == 'attack'
    parsed = view == 'parsed' or attack_only or filters.active()
    ai_base = None
    if ai:
        # AI 위험도 문턱 이상(2026-12-04): Dashboard AI 의심 요청 칸과 같은 기준(현재 모델로 채점된 웹 요청, risk>=문턱, 선택 기간,
        # 공격자 필터)의 웹 요청만. 공격자 필터는 칸과 같은 규칙(ml_routes.attacker_sources)으로 기록 쪽에서 걸고 행 쪽에서는 다시 걸지
        # 않는다. 나머지 필터·검색어·쪽 나누기·한도는 그대로다.
        if source not in ('all', 'fiveeyes_web'):
            raise HTTPException(422, 'AI 위험도 조건은 Apache 웹 요청에만 씁니다')
        if settings.demo_mode:
            return {'mode': 'demo', 'rows': [], 'has_more': False, 'offset': offset, 'generated_at': now,
                    'window_note': 'DEMO 모드에서는 AI 기록을 조회하지 않습니다'}
        cfg = ml_config()
        if not cfg.enabled:
            raise TicketError(404, 'AI 위험도 표시가 꺼져 있습니다', 'ml_disabled')
        source, parsed = 'fiveeyes_web', True
        ai_base = queries_ml.suspect_web_base(cfg, *ml_routes.attacker_sources(filters.attacker))
        filters = replace(filters, attacker='')
    if settings.demo_mode:
        from .demo import demo_events, demo_parsed_events
        if parsed:
            rows = [r for r in demo_parsed_events(window) if (source == 'all' or r['index'] == source) and q.lower() in r['_raw'].lower() and analytics.matches(r, filters) and (not attack_only or analytics.is_attack_related(r))]
        else:
            rows = demo_events(now, SECONDS[range])
            rows = [r for r in rows if (source == 'all' or r['index'] == source) and q.lower() in r['_raw'].lower() and not analytics.is_left_out_engine(r, filters)]
        selected = rows[offset:offset+limit+1]
    else:
        selected = await search(event_query(source, q, limit, offset, filters, parsed, attack_only, base=ai_base), window.earliest, window.latest)
    page = selected[:limit]
    if parsed:
        estimates = await estimates_for(window)
        page = [analytics.decorate(r, estimates) for r in page]
    page = with_event_keys(page)
    return {'mode':'demo' if settings.demo_mode else 'live', 'rows':page,
            'has_more':len(selected)>limit and offset+limit<=4900, 'offset':offset, 'generated_at':now,
            'window_note':'최신 5,000건까지 탐색 가능. 집계는 전체 선택 기간 기준.'}

@app.get('/api/kpi', dependencies=[Depends(analyst)])
async def kpi(view: View = Depends(view_params), compare: bool = True):
    dport = view.filters.dport
    previous = previous_window(view.window)
    # A previous period past the lookback limit would be clipped by Splunk and look quiet. The current values are still
    # good, so only the comparison is given up: delta_pct=None shows as 비교 불가, like a previous period under 10 events.
    # compare=false (the Dashboard's number cells, 2026-12-04, which show no change against the previous period) skips that
    # search altogether: one cube search less on every 60 s refresh. The intro still asks with the comparison.
    comparable = compare and previous.earliest >= int(time.time()) - SPLUNK_MAX_LOOKBACK_SECONDS + COMPARE_MARGIN_SECONDS
    async def previous_rows():
        return await cube_data('cube', previous, dport) if comparable else None
    current, before, estimates = await asyncio.gather(cube_data('cube', view.window, dport), previous_rows(), estimates_for(view.window))
    return envelope(view, previous_earliest=previous.earliest if comparable else None, missing_indexes=missing_from(current),
                    **analytics.kpi(current, before, view.filters, estimates))

@app.get('/api/funnel', dependencies=[Depends(analyst)])
async def funnel(view: View = Depends(view_params)):
    rows = await cube_data('cube', view.window, view.filters.dport)
    return envelope(view, missing_indexes=missing_from(rows), **analytics.funnel(rows, view.filters))

@app.get('/api/threat-types', dependencies=[Depends(analyst)])
async def threat_types(view: View = Depends(view_params)):
    cube, ids_ts = await asyncio.gather(cube_data('cube', view.window, view.filters.dport), cube_data('ids_ts', view.window, view.filters.dport))
    return envelope(view, **analytics.threat_types(cube, ids_ts, view.filters, view.window))

@app.get('/api/detections', dependencies=[Depends(analyst)])
async def detections(view: View = Depends(view_params)):
    queries = overview_queries(SPANS['24h'])
    async def none():
        return []
    # Snort ↔ Suricata cross detection needs Snort: with Snort left out, its two searches are not run at all.
    cross_jobs = ((none(), none()) if view.filters.exclude_snort else
                  (dataset('ids_cross', view.window, queries['ids_cross']), dataset('ids_cross_summary', view.window, queries['ids_cross_summary'])))
    table, ids_ts, cross, summary = await asyncio.gather(
        cube_data('sid_table', view.window, view.filters.dport), cube_data('ids_ts', view.window, view.filters.dport), *cross_jobs)
    return envelope(view, **analytics.detections(table, ids_ts, cross, summary, view.filters, view.window))

@app.get('/api/timeseries', dependencies=[Depends(analyst)])
async def timeseries(view: View = Depends(view_params)):
    rows = await cube_data('event_ts', view.window, view.filters.dport)
    return envelope(view, **analytics.timeseries(rows, view.filters, view.window))

@app.get('/api/firewall', dependencies=[Depends(analyst)])
async def firewall(view: View = Depends(view_params)):
    rows = await cube_data('fw_cube', view.window, view.filters.dport)
    return envelope(view, **analytics.firewall(rows, view.filters))

@app.get('/api/web', dependencies=[Depends(analyst)])
async def web(view: View = Depends(view_params)):
    rows = await cube_data('web_cube', view.window, view.filters.dport)
    return envelope(view, **analytics.web(rows, view.filters))

@app.get('/api/attackers', dependencies=[Depends(analyst)])
async def attackers(view: View = Depends(view_params)):
    profile, minutes, cube, estimates = await asyncio.gather(
        cube_data('attacker_profile', view.window), cube_data('attacker_minutes', view.window),
        cube_data('cube', view.window), estimates_for(view.window))
    return envelope(view, **analytics.attackers_view(profile, minutes, cube, estimates, int(time.time()), exclude_snort=view.filters.exclude_snort))

@app.get('/api/attackers/{attacker_id}/timeline', dependencies=[Depends(analyst)])
async def attacker_timeline(attacker_id: str, view: View = Depends(view_params)):
    if attacker_id not in (*RULES.attacker_ids, OTHER):
        raise HTTPException(404, '알 수 없는 공격자')
    rows = analytics.select(await cube_data('attacker_minutes', view.window), Filters(exclude_snort=view.filters.exclude_snort))
    allowed = (OTHER, analytics.UNVERIFIED) if attacker_id == OTHER else (attacker_id,)
    points = sorted((dict(t=int(float(r['bucket'])), type=analytics.real(r['threat_type']), index=r['index'], count=analytics.count(r))
                     for r in rows if r['attacker_id'] in allowed), key=lambda p: p['t'])
    return envelope(view, attacker=attacker_id, span=60, points=points)

@app.get('/api/feed', dependencies=[Depends(analyst)])
async def feed(view: View = Depends(view_params)):
    filters = view.filters
    estimates = await estimates_for(view.window)
    if settings.demo_mode:
        from .demo import demo_parsed_events
        rows = [r for r in demo_parsed_events(view.window) if r['index'] == 'fiveeyes_ids' and analytics.matches(r, filters)][:FEED_LIMIT]
    else:
        key = ('feed', view.window.key, filters)
        rows = await cached(key, lambda: search(feed_query(filters), view.window.earliest, view.window.latest))
    return envelope(view, title='공격 피드', rows=with_event_keys([analytics.decorate(r, estimates) for r in rows]))

@app.get('/api/world', dependencies=[Depends(analyst)])
async def world(view: View = Depends(view_params)):
    lab = RULES.world.get('lab')
    offline = dict(status='sensor_offline', sensor=RULES.world.get('sensor'), lab=lab, points=[])
    if settings.demo_mode or not RULES.world.get('enabled'):
        return envelope(view, reason='센서 비활성' if not settings.demo_mode else 'DEMO 모드에는 World 데이터 없음', **offline)
    rows = await cached(('world', view.window.key), lambda: search(world_query(), view.window.earliest, view.window.latest))
    if not rows:
        # A role without this index also returns 0 rows without an error.
        return envelope(view, reason='센서 데이터 0건(인덱스 또는 soc_reader 권한 확인)', **offline)
    return envelope(view, status='online', sensor=RULES.world.get('sensor'), lab=lab, points=rows)

@app.get('/api/filters', dependencies=[Depends(analyst)])
async def filters():
    """Allowed filter values for the filter bar, from the same rules make_filters validates against. No Splunk search."""
    return dict(attackers=[dict(id=a.id, name=a.name, label=a.label) for a in RULES.attackers], other_attacker=OTHER,
                interfaces=[dict(id=k, label=analytics.iface_label(k)) for k in RULES.interfaces],
                engines=[e for e in RULES.engine_interfaces if e != analytics.LEFT_OUT_ENGINE],
                actions=[dict(id=k, label=v.get('label') or k, hint=v.get('hint')) for k, v in RULES.actions.items()],
                types=list(RULES.threat_names),
                threat_groups=[dict(id=g.id, label=g.label, color=g.color, types=list(g.types)) for g in RULES.threat_groups],
                # Known anomaly periods (rules.yaml): the time charts shade the part of them they show. No search.
                anomaly_periods=[dict(id=p.id, label=p.label, start=p.start, end=p.end, text=p.text) for p in RULES.anomaly_periods])

async def excluded_web(window):
    """(rows, error) for the web lines the dashboard leaves out. A failure here costs this one line, not the panel."""
    if settings.demo_mode:
        return [], None
    try:
        return await dataset('web_excluded', window, web_excluded_query()), None
    except HTTPException as error:
        return None, str(error.detail)

async def ids_notices(window):
    """(rows, error) for the IDS engine notices left out of the counts. A failure costs this one line, not the panel."""
    if settings.demo_mode:
        return [], None
    try:
        return await dataset('ids_notices', window, ids_notice_query()), None
    except HTTPException as error:
        return None, str(error.detail)

@app.get('/api/data-quality', dependencies=[Depends(analyst)])
async def data_quality(view: View = Depends(view_params)):
    rows, (excluded, excluded_error), (notices, notices_error) = await asyncio.gather(
        cube_data('cube', view.window), excluded_web(view.window), ids_notices(view.window))
    return envelope(view, **analytics.data_quality(rows, missing_from(rows), excluded, excluded_error, notices, notices_error,
                                                   leave_out_snort=view.filters.exclude_snort,
                                                   anomalies=analytics.anomalies_in(view.window.earliest, view.window.latest)))

ALERT_ID = re.compile(r'[0-9a-f]{16}')

@app.get('/api/alerts', dependencies=[Depends(analyst)])
async def alerts(since: int = Query(0, ge=0)):
    """Alerts changed after seq since, from memory: this route never searches Splunk. Asking it keeps the poller running."""
    if settings.demo_mode:
        return dict(mode='DEMO', seq=0, alerts=[], status=dict(state='demo', text='DEMO 모드: 경보 없음', gaps=[]))
    poller = getattr(app.state, 'alerts', None)
    if poller is None:
        return dict(mode='LIVE', seq=0, alerts=[], status=dict(state='failed', text='경보 조회 실패 (조회기 없음)', gaps=[]))
    poller.touch()
    return poller.snapshot(since)

@app.get('/api/alerts/{alert_id}/event', dependencies=[Depends(analyst)])
async def alert_event(alert_id: str):
    """The alert's latest event, read back from Splunk (one search, cached) as an event detail row with its ticket key."""
    poller = getattr(app.state, 'alerts', None)
    alert = poller.store.get(alert_id) if poller and ALERT_ID.fullmatch(alert_id) else None
    if alert is None or not alert['sample_raw']:
        raise HTTPException(404, '경보가 목록에 없습니다(최근 200건만 보관, 재시작하면 비워짐)')
    key = make_event_key('fiveeyes_ids', alert['sample_time'], alert['sample_raw'])
    try:
        [(_, row)] = await verified_events([key])
    except TicketError:
        raise HTTPException(404, '경보의 대표 이벤트를 Splunk에서 다시 찾지 못했습니다')
    return dict(row=dict(row, event_key=key))

app.include_router(create_router(analyst, verified_events, verify_mdr, parse_time, lambda: settings.demo_mode,
                                 ml_routes.make_verify_ml(search, cached, lambda: RULES.ml)))
app.include_router(daily_routes.create_router(analyst, report_rows, lambda: settings.demo_mode, lambda: settings.escalation_wait_minutes,
                                              APP_VERSION, SPLUNK_MAX_LOOKBACK_SECONDS - COMPARE_MARGIN_SECONDS))
# AI 웹 위험도(실시간 연동 2단계) 전용 경로 /api/ml/*. 공용 search()/cached()만 재사용하고 rules.yaml ml.enabled로 끈다.
app.include_router(ml_routes.create_router(analyst, search, cached, lambda: RULES.ml, lambda: settings.demo_mode, _tickets_or_503,
                                          view_params=view_params))

DIST = Path(settings.frontend_dist) if settings.frontend_dist else Path(__file__).resolve().parents[2] / 'frontend' / 'dist'
if DIST.exists():
    app.mount('/assets', StaticFiles(directory=DIST/'assets'), name='assets')
    # Client routes only. An unknown /api or /assets path stays a 404 instead of returning the page.
    @app.get('/')
    @app.get('/intro')
    @app.get('/console')
    @app.get('/console/{rest:path}')
    async def index():
        return FileResponse(DIST/'index.html')
