import asyncio
import json
import secrets
import ssl
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic_settings import BaseSettings, SettingsConfigDict

from .queries import INDEXES, event_query, overview_queries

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

settings = Settings()
gate = asyncio.Semaphore(3)
cache = {}

@asynccontextmanager
async def lifespan(app):
    parsed = urlparse(settings.splunk_url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.query or parsed.fragment or parsed.path not in ('','/'):
        raise RuntimeError('SPLUNK_URL must be an HTTPS origin without credentials')
    if not settings.dashboard_password or len(settings.dashboard_password) < 8:
        raise RuntimeError('Set DASHBOARD_PASSWORD to at least 8 characters')
    if not settings.demo_mode and not (settings.splunk_token or (settings.splunk_username and settings.splunk_password)):
        raise RuntimeError('Set server-side Splunk credentials, or explicitly enable DEMO_MODE')
    verify = ssl.create_default_context(cafile=settings.splunk_ca_bundle or None)
    headers = {'Authorization': 'Bearer ' + settings.splunk_token} if settings.splunk_token else {}
    auth = None if settings.splunk_token else httpx.BasicAuth(settings.splunk_username, settings.splunk_password)
    async with httpx.AsyncClient(base_url=settings.splunk_url.rstrip('/'), verify=verify, headers=headers,
                                auth=auth, timeout=httpx.Timeout(45, connect=5), trust_env=False) as client:
        app.state.splunk = client
        yield

app = FastAPI(title='FIVE_EYES SOC', lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins.split(','),
                   allow_credentials=True, allow_methods=['GET'], allow_headers=['Authorization'])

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
    except (ValueError, UnicodeError):
        raise HTTPException(401, 'Dashboard authentication required', headers={'WWW-Authenticate': 'Basic realm="FIVE_EYES"'})

@app.middleware('http')
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response

async def search(spl, earliest, latest):
    async with gate:
        try:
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
                return rows
        except HTTPException:
            raise
        except (httpx.HTTPError, ValueError):
            raise HTTPException(502, 'Splunk TLS/network/response failure; verify route, CA and 8089')

Range = Literal['1h', '6h', '24h', '7d']
Source = Literal['all', 'fiveeyes_fw', 'fiveeyes_ids', 'fiveeyes_web']
SECONDS = {'1h':3600, '6h':21600, '24h':86400, '7d':604800}
SPANS = {'1h':'5m', '6h':'15m', '24h':'1h', '7d':'6h'}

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
    if entry and time.monotonic()-entry[0] < 25:
        return entry[1]
    queries = overview_queries(SPANS[range])
    results = await asyncio.gather(*(search(q, now-SECONDS[range], now) for q in queries.values()))
    data = dict(zip(queries, results))
    data.update(mode='live', generated_at=now, earliest=now-SECONDS[range], latest=now, range=range)
    data['missing_indexes'] = [i for i in INDEXES if i not in {r['index'] for r in data['sources']}]
    cache[range] = (time.monotonic(), data)
    return data

@app.get('/api/events', dependencies=[Depends(analyst)])
async def events(range: Range = '24h', source: Source = 'all', q: str = Query('', max_length=200),
                 limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=4900)):
    now = int(time.time())
    if settings.demo_mode:
        from .demo import demo_events
        rows = demo_events(now, SECONDS[range])
        rows = [r for r in rows if (source == 'all' or r['index'] == source) and q.lower() in r['_raw'].lower()]
        selected = rows[offset:offset+limit+1]
    else:
        selected = await search(event_query(source, q, limit, offset), now-SECONDS[range], now)
    return {'mode':'demo' if settings.demo_mode else 'live', 'rows':selected[:limit],
            'has_more':len(selected)>limit and offset+limit<=4900, 'offset':offset, 'generated_at':now,
            'window_note':'최신 5,000건까지 탐색 가능. 집계는 전체 선택 기간 기준.'}

DIST = Path(__file__).resolve().parents[2] / 'frontend' / 'dist'
if DIST.exists():
    app.mount('/assets', StaticFiles(directory=DIST/'assets'), name='assets')
    @app.get('/')
    async def index():
        return FileResponse(DIST/'index.html')
