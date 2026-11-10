"""Daily SOC report API. The values come from daily_report; this file only checks the request and reads the ticket store."""
import hashlib
import logging
import time
from datetime import date
from typing import Annotated, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from . import daily_report, daily_report_render
from .ticket_routes import REPORT_TYPES, require_same_origin

log = logging.getLogger('five_eyes')
DATE_PATTERN = r'^\d{4}-\d{2}-\d{2}$'


class DailyReportRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    date: Annotated[str, StringConstraints(pattern=DATE_PATTERN)]
    format: Literal['md', 'pdf']
    comment: Annotated[str, StringConstraints(max_length=daily_report.COMMENT_MAX)] = ''
    # The preview's window end. Only for today, so the file holds the window the preview showed.
    as_of: int | None = Field(None, ge=0)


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

    @router.post('/daily')
    async def download(request: Request, body: DailyReportRequest, actor: str = Depends(analyst)):
        """The file. Nothing is stored (decision 3): the service log keeps what was made and the file's sha256,
        never the comment."""
        require_same_origin(request)
        no_demo()
        day = parse_day(body.date)
        report = await make(request, day, actor, body.as_of if day == daily_report.report_day(int(time.time())) else None)
        if body.format == 'md':
            content = daily_report_render.render_markdown(report, body.comment).encode('utf-8')
        else:
            try:
                content = await run_in_threadpool(daily_report_render.render_pdf, report, body.comment)
            except Exception:
                log.exception('daily report PDF failed date=%s', body.date)
                raise HTTPException(503, 'PDF 생성 실패 — Markdown으로 받아 주세요')
        log.info('daily report id=%s date=%s format=%s generated_at=%s window=%s-%s sha256=%s', report['id'], report['date'], body.format,
                 daily_report.stamp(report['generated_at']), report['earliest'], report['latest'], hashlib.sha256(content).hexdigest())
        korean, plain = daily_report_render.file_name(report['date'], body.format)
        # A header holds Latin-1 only: the Korean name goes in filename*, with a plain fallback.
        return Response(content, media_type=REPORT_TYPES[body.format],
                        headers={'Content-Disposition': f"""attachment; filename="{plain}"; filename*=UTF-8''{quote(korean)}"""})

    return router
