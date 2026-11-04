"""Run from backend with its venv: python ../scripts/check_splunk.py. No secrets printed."""
import asyncio
import json
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'backend'))
from app.main import app, lifespan, search, settings
from app.queries import INDEXES

async def run():
    if settings.demo_mode:
        raise SystemExit('DEMO_MODE is enabled. Disable it for an actual connection check.')
    async with lifespan(app):
        now=int(time.time())
        probe=await search('| makeresults | eval connected="yes" | table connected',now-60,now)
        print('Authenticated search:',probe==[{'connected':'yes'}])
        for index in INDEXES:
            rows=await search('search index='+index+' | stats count latest(_time) as last_seen',now-86400,now)
            print(index,json.dumps(rows))
        print('A zero count means no visible events, not proof of index permission.')

try:
    asyncio.run(run())
except Exception as exc:
    print('Connection failed:',getattr(exc,'detail',type(exc).__name__))
    sys.exit(1)
