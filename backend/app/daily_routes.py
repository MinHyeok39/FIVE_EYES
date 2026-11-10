"""Daily SOC report API. The values come from daily_report; this file only checks the request and reads the ticket store."""
import time
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool

from . import daily_report

DATE_PATTERN = r'^\d{4}-\d{2}-\d{2}$'


def parse_day(text):
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise HTTPException(422, '날짜 형식이 올바르지 않습니다(YYYY-MM-DD)')


def create_router(analyst, load, is_demo, wait_minutes, app_version, lookback_seconds):
    """load: main.report_rows. lookback_seconds: how far back a search may start, already less the safety margin."""
    router = APIRouter(prefix='/api/reports')

    def no_demo():
        # DEMO rows must never leave the system looking like a real day's report.
        if is_demo():
            raise HTTPException(409, '데모 모드에서는 일일 보고서를 만들지 않습니다')

    def period_for(day, as_of=None):
        now = int(time.time())
        try:
            return daily_report.make_period(day, now, now - lookback_seconds, as_of), now
        except daily_report.ReportError as error:
            raise HTTPException(error.status, error.detail)

    def records_loader(request):
        async def read(until):
            store = request.app.state.tickets
            if store is None:
                raise LookupError('티켓 저장소를 사용할 수 없음')
            return await run_in_threadpool(store.day_records, until)
        return read

    async def make(request, day, actor, as_of=None):
        period, now = period_for(day, as_of)
        return await daily_report.build(load, period, records_loader(request), wait_minutes(), now, actor, app_version)

    @router.get('/daily')
    async def preview(request: Request, date: str = Query(..., pattern=DATE_PATTERN), actor: str = Depends(analyst)):
        """The values the preview shows. as_of in the answer is the end of the target window; for today the download sends
        it back, so the file holds the same window as the preview."""
        no_demo()
        return await make(request, parse_day(date), actor)

    return router
