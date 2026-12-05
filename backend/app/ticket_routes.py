"""Ticket API. Single shared login: the actor in history is the authenticated account name."""
import ipaddress
import logging
from typing import Annotated, Literal
from urllib.parse import quote, urlparse

from fastapi import APIRouter, Depends, Path, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from . import ticket_pdf, ticket_report
from .tickets import (AI_ORIGIN, AI_UNPAIRED, MAX_EVENTS_PER_REQUEST, MAX_MDR_ALERTS_PER_REQUEST, MAX_MDR_DETECTIONS_PER_REQUEST, KEY_PATTERN, TicketError,
                      epoch_to_kst, event_defaults, now_kst, snapshot_event, snapshot_mdr_detection)

log = logging.getLogger('five_eyes')
REPORT_TYPES = dict(md='text/markdown; charset=utf-8', pdf='application/pdf')
AI_WEB_INDEX = 'fiveeyes_web'

Severity = Literal['critical', 'high', 'medium', 'low']
VendorSeverity = Literal['critical', 'high', 'medium', 'low', 'informational']
Source = Literal['network', 'mdr']
Verdict = Literal['pending', 'true_positive', 'false_positive', 'benign']
Status = Literal['new', 'investigating', 'response_requested', 'escalated', 'closed']
SocKind = Literal['escalated', 'closed']  # 관제 종결 구분: CERT 이관 / 이관 없이 종결. See tickets.soc_close.
AttackResult = Literal['unknown', 'blocked', 'attempted', 'succeeded', 'not_applicable']
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Assignee = Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)]
Label = Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)]
Summary = Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)]
Long = Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)]
LongRequired = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)]
ReasonRequired = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
EventKey = Annotated[str, StringConstraints(pattern=KEY_PATTERN.pattern, max_length=160)]
EventKeys = Annotated[list[EventKey], Field(min_length=1, max_length=MAX_EVENTS_PER_REQUEST)]
TicketId = Annotated[str, Path(pattern=r'^FE-\d{8}-\d{3,6}$')]


class Body(BaseModel):
    model_config = ConfigDict(extra='forbid')


def _ip_or_none(value):
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError('IP 주소여야 합니다')


class TicketCreate(Body):
    event_keys: EventKeys
    title: Title
    severity: Severity
    summary: Summary = ''
    assignee: Assignee = ''
    recommendation: Long | None = None
    primary_src: str | None = Field(None, max_length=45)
    primary_dst: str | None = Field(None, max_length=45)
    attacker_label: Label | None = None
    # AI 미탐 의심 티켓(2단계). 화면은 이 표시만 보내고 점수는 보내지 않는다: 서버가 fiveeyes_ml을 다시 읽는다.
    ai_suspect: bool = False
    _addresses = field_validator('primary_src', 'primary_dst')(_ip_or_none)


class TicketPatch(Body):
    title: Title | None = None
    summary: Summary | None = None
    severity: Severity | None = None
    verdict: Verdict | None = None
    assignee: Assignee | None = None
    attack_success: AttackResult | None = None
    recommendation: Long | None = None


class StatusChange(Body):
    status: Status
    note: Reason = ''


class Comment(Body):
    text: LongRequired


class EventAdd(Body):
    event_keys: EventKeys


# Structural limits only (length, charset where fixed); the semantic checks (future time, SHA256 hex, console domain)
# live in tickets.normalize_mdr_alert so every refusal is one Korean TicketError with a code.
HostName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=63)]
DetectionName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
DetectedAt = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=40)]
Sha256 = Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)]
ConsoleUrl = Annotated[str, StringConstraints(strip_whitespace=True, max_length=400)]
MdrNote = Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)]


class MdrAlert(Body):
    detected_at: DetectedAt
    host_name: HostName
    vendor_severity: VendorSeverity
    detection_name: DetectionName
    file_sha256: Sha256 | None = None
    console_url: ConsoleUrl | None = None
    note: MdrNote | None = None


MdrAlerts = Annotated[list[MdrAlert], Field(min_length=1, max_length=MAX_MDR_ALERTS_PER_REQUEST)]


class MdrTicketCreate(Body):
    title: Title
    severity: Severity | None = None  # defaults to the first alert's vendor severity; the analyst may override
    summary: Summary = ''
    assignee: Assignee = ''
    recommendation: Long | None = None
    mdr_alerts: MdrAlerts


class MdrAlertAdd(Body):
    mdr_alerts: MdrAlerts


# N3: Splunk 검증 MDR 탐지(detection_key만 받고 서버가 재조회). 네트워크 event_key와 별개.
DetectionKey = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r'^[0-9a-fA-F]{64}$')]
DetectionKeys = Annotated[list[DetectionKey], Field(min_length=1, max_length=MAX_MDR_DETECTIONS_PER_REQUEST)]


class MdrDetectionTicketCreate(Body):
    detection_keys: DetectionKeys
    title: Title | None = None          # 기본값 '<단말> · <탐지명>'(서버). 분석가가 덮어쓸 수 있음
    severity: Severity | None = None    # 기본값 vendor 심각도(informational→low)
    summary: Summary = ''
    assignee: Assignee = ''
    recommendation: Long | None = None


class MdrDetectionAdd(Body):
    detection_keys: DetectionKeys


class ResponseRequestCreate(Body):
    type: Literal['ip_block'] = 'ip_block'
    target: str = Field(max_length=45)
    reason: ReasonRequired
    confirm_internal: bool = False


class ResponseRequestUpdate(Body):
    status: Literal['done', 'rejected']
    note: Reason = ''


# An empty reason is a refused transition (409), so these two accept it here and the store decides.
class ReasonBody(Body):
    reason: Reason = ''


class ReopenBody(Body):
    reason: Reason = ''
    assignee: Assignee | None = None  # D5: only for a ticket without an assignee; the store checks it against the roster


class CertReply(Body):
    text: LongRequired


class CertAck(Body):
    received_by: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    received_at: str | None = Field(None, max_length=40)
    note: Reason = ''


def require_same_origin(request: Request):
    """Credentials travel in a header the page sets, not a cookie, so this is a second layer: a cross-site page
    cannot set the custom header without a CORS preflight, and a browser's Origin must match the host it reached."""
    if request.headers.get('x-fe-request') != '1':
        raise TicketError(403, '허용되지 않은 요청입니다', 'csrf')
    origin = request.headers.get('origin')
    if origin is not None and urlparse(origin).netloc != request.headers.get('host'):
        raise TicketError(403, '허용되지 않은 출처의 요청입니다', 'csrf')
    if request.headers.get('sec-fetch-site') in ('cross-site', 'same-site'):
        raise TicketError(403, '허용되지 않은 출처의 요청입니다', 'csrf')


def create_router(analyst, verify_events, verify_mdr, parse_time, is_demo, verify_ml=None):
    """verify_ml: ml_routes.make_verify_ml 결과(AI 미탐 의심 티켓). 없으면 AI 티켓은 404 ml_disabled."""
    router = APIRouter(prefix='/api')

    def store(request: Request):
        current = request.app.state.tickets
        if current is None:
            raise TicketError(503, '티켓 저장소를 사용할 수 없습니다. 서비스 로그와 SOC_DATA_DIR을 확인하세요', 'store_unavailable')
        return current

    def no_demo():
        if is_demo():
            raise TicketError(409, '데모 모드에서는 티켓을 기록하지 않습니다', 'demo_mode')

    async def writer(request: Request, actor: str = Depends(analyst)):
        require_same_origin(request)
        no_demo()
        return actor

    async def snapshots(keys):
        """Backend-verified rows only: nothing the client sent except the keys reaches the table."""
        rows = await verify_events(list(dict.fromkeys(keys)))
        return [(snapshot_event(key, row), row) for key, row in rows]

    async def mdr_snapshots(detection_keys):
        """MDR 검증 탐지: 클라이언트가 보낸 건 detection_key뿐. 서버가 Splunk에서 재조회한 값만 표에 들어간다."""
        rows = await verify_mdr(list(dict.fromkeys(detection_keys)))
        return [snapshot_mdr_detection(key, row) for key, row in rows]

    async def ai_scores(keys, creating):
        """AI 점수 스냅숏. 서버가 fiveeyes_ml을 다시 읽고 다시 판정한 값만 저장한다(화면이 보낸 점수는 없다).
        creating: 새 AI 티켓이면 근거는 웹 이벤트만이고, 모델 불일치(K9)·미탐 의심 없음(K2)은 저장 전에 거절한다.
        근거 추가 때는 웹이 아닌 근거·꺼진 설정(F8)이면 점수 없이 근거만 붙는다."""
        keys = list(dict.fromkeys(keys))
        web = [k for k in keys if KEY_PATTERN.fullmatch(k).group(1) == AI_WEB_INDEX]
        if creating and len(web) != len(keys):
            raise TicketError(422, 'AI 미탐 의심 티켓의 근거는 웹 이벤트만 넣을 수 있습니다', 'ai_web_only')
        if not web:
            return None
        try:
            if verify_ml is None:
                raise TicketError(404, 'AI 위험도 표시가 꺼져 있습니다', 'ml_disabled')
            checked = await verify_ml(web)
        except TicketError as error:
            if not creating and error.code == 'ml_disabled':
                return None
            raise
        labels = [item['label'] for item, _ in checked.values()]
        if creating and 'model_mismatch' in labels:
            raise TicketError(409, '채점 모델이 설정과 다른 기록입니다. AI 미탐 의심 티켓을 만들 수 없습니다', 'ai_model_mismatch')
        if creating and AI_UNPAIRED not in labels:  # 웹 원문 재조회(Splunk) 전에 거절. 저장소도 같은 검사를 한다
            raise TicketError(409, '미탐 의심(경보 없는 출발지) 기록이 없습니다. 화면을 새로 고친 뒤 다시 확인하세요', 'ai_not_found')
        return [snapshot for _, snapshot in checked.values() if snapshot]

    @router.get('/tickets')
    def list_tickets(status: Status | None = None, severity: Severity | None = None, verdict: Verdict | None = None,
                     source: Source | None = None, soc_kind: SocKind | None = None, assignee: str | None = Query(None, max_length=64), q: str = Query('', max_length=200),
                     earliest: str | None = Query(None, max_length=40), latest: str | None = Query(None, max_length=40),
                     limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=100000),
                     _: str = Depends(analyst), tickets=Depends(store)):
        since = epoch_to_kst(parse_time(earliest, 'earliest')) if earliest else None
        until = epoch_to_kst(parse_time(latest, 'latest')) if latest else None
        return tickets.list(status, severity, verdict, assignee, q, since, until, limit, offset, source=source, soc_kind=soc_kind)

    @router.post('/tickets', status_code=201)
    async def create_ticket(body: TicketCreate, actor: str = Depends(writer), tickets=Depends(store)):
        scores = (await ai_scores(body.event_keys, creating=True) or []) if body.ai_suspect else None
        verified = await snapshots(body.event_keys)
        fields = {**event_defaults(verified[0][1]), **body.model_dump(exclude={'event_keys', 'ai_suspect'}, exclude_none=True)}
        if scores is None:
            return await run_in_threadpool(tickets.create, fields, [s for s, _ in verified], actor)
        return await run_in_threadpool(tickets.create, fields, [s for s, _ in verified], actor, scores)

    @router.post('/tickets/mdr', status_code=201)
    async def create_mdr_ticket(body: MdrTicketCreate, actor: str = Depends(writer), tickets=Depends(store)):
        """An endpoint-detection ticket. event_key is never required here, and no Splunk search runs: the backend
        sends nothing to CrowdStrike or SK쉴더스. The network create path (POST /tickets) is untouched."""
        fields = body.model_dump(exclude={'mdr_alerts'}, exclude_none=True)
        return await run_in_threadpool(tickets.create_mdr, fields, [a.model_dump() for a in body.mdr_alerts], actor)

    @router.post('/tickets/{ticket_id}/mdr-alerts')
    async def add_mdr_alerts(ticket_id: TicketId, body: MdrAlertAdd, actor: str = Depends(writer), tickets=Depends(store)):
        return await run_in_threadpool(tickets.add_mdr_alerts, ticket_id, [a.model_dump() for a in body.mdr_alerts], actor)

    @router.post('/tickets/mdr-detections', status_code=201)
    async def create_mdr_detection_ticket(body: MdrDetectionTicketCreate, actor: str = Depends(writer), tickets=Depends(store)):
        """Splunk 검증 MDR 탐지로 새 티켓(source=mdr). 클라이언트는 detection_key만 보낸다 → 서버가 재조회·확인한 값만 저장."""
        detections = await mdr_snapshots(body.detection_keys)
        fields = body.model_dump(exclude={'detection_keys'}, exclude_none=True)
        return await run_in_threadpool(tickets.create_mdr_from_detections, fields, detections, actor)

    @router.post('/tickets/{ticket_id}/mdr-detections')
    async def add_mdr_detections(ticket_id: TicketId, body: MdrDetectionAdd, actor: str = Depends(writer), tickets=Depends(store)):
        """기존 티켓에 Splunk 검증 MDR 탐지 추가. 없는 티켓은 Splunk 재조회 전에 404."""
        await run_in_threadpool(tickets.get, ticket_id)  # an unknown ticket needs no Splunk search
        detections = await mdr_snapshots(body.detection_keys)
        return await run_in_threadpool(tickets.attach_mdr_detections, ticket_id, detections, actor)

    @router.get('/tickets/assignees')
    def assignee_roster(_: str = Depends(analyst), tickets=Depends(store)):
        """D5: the roster the screen offers ({configured, assignees, error}). Before /tickets/{ticket_id} so the name is not read as an id."""
        roster = tickets.assignee_roster()
        return dict(configured=roster['configured'], assignees=roster['names'], error=roster['error'])

    @router.get('/escalations')
    def escalations(_: str = Depends(analyst), tickets=Depends(store)):
        return tickets.escalations()

    @router.get('/tickets/stats')
    def ticket_stats(_: str = Depends(analyst), tickets=Depends(store)):
        return tickets.stats()

    @router.get('/tickets/{ticket_id}')
    def get_ticket(ticket_id: TicketId, _: str = Depends(analyst), tickets=Depends(store)):
        return tickets.get(ticket_id)

    @router.patch('/tickets/{ticket_id}')
    def patch_ticket(ticket_id: TicketId, body: TicketPatch, actor: str = Depends(writer), tickets=Depends(store)):
        return tickets.patch(ticket_id, body.model_dump(exclude_none=True), actor)

    @router.post('/tickets/{ticket_id}/status')
    def change_status(ticket_id: TicketId, body: StatusChange, actor: str = Depends(writer), tickets=Depends(store)):
        return tickets.set_status(ticket_id, body.status, body.note, actor)

    @router.post('/tickets/{ticket_id}/comments')
    def add_comment(ticket_id: TicketId, body: Comment, actor: str = Depends(writer), tickets=Depends(store)):
        return tickets.comment(ticket_id, body.text, actor)

    @router.post('/tickets/{ticket_id}/events')
    async def add_events(ticket_id: TicketId, body: EventAdd, actor: str = Depends(writer), tickets=Depends(store)):
        current = await run_in_threadpool(tickets.get, ticket_id)  # an unknown ticket needs no Splunk search
        verified = await snapshots(body.event_keys)
        if current['ticket'].get('origin') != AI_ORIGIN:
            return await run_in_threadpool(tickets.attach, ticket_id, [s for s, _ in verified], actor)
        scores = await ai_scores(body.event_keys, creating=False)
        return await run_in_threadpool(tickets.attach, ticket_id, [s for s, _ in verified], actor, scores)

    @router.post('/tickets/{ticket_id}/response-requests', status_code=201)
    def add_response_request(ticket_id: TicketId, body: ResponseRequestCreate, actor: str = Depends(writer), tickets=Depends(store)):
        return tickets.add_response_request(ticket_id, body.type, body.target, body.reason, body.confirm_internal, actor)

    @router.patch('/response-requests/{request_id}')
    def update_response_request(request_id: Annotated[int, Path(ge=1)], body: ResponseRequestUpdate, actor: str = Depends(writer), tickets=Depends(store)):
        return tickets.update_response_request(request_id, body.status, body.note, actor)

    @router.post('/tickets/{ticket_id}/escalate')
    def escalate(ticket_id: TicketId, body: ReasonBody, actor: str = Depends(writer), tickets=Depends(store)):
        return tickets.escalate(ticket_id, body.reason, actor)

    @router.post('/tickets/{ticket_id}/cert-reply')
    def cert_reply(ticket_id: TicketId, body: CertReply, actor: str = Depends(writer), tickets=Depends(store)):
        return tickets.record_cert_reply(ticket_id, body.text, actor)

    @router.post('/tickets/{ticket_id}/cert-ack')
    def cert_ack(ticket_id: TicketId, body: CertAck, actor: str = Depends(writer), tickets=Depends(store)):
        received_at = epoch_to_kst(parse_time(body.received_at, 'earliest')) if body.received_at else None
        return tickets.record_cert_ack(ticket_id, body.received_by, received_at, body.note, actor)

    @router.post('/tickets/{ticket_id}/close')
    def close(ticket_id: TicketId, body: ReasonBody, actor: str = Depends(writer), tickets=Depends(store)):
        return tickets.close(ticket_id, body.reason, actor)

    @router.post('/tickets/{ticket_id}/reopen')
    def reopen(ticket_id: TicketId, body: ReopenBody, actor: str = Depends(writer), tickets=Depends(store)):
        return tickets.reopen(ticket_id, body.reason, actor, body.assignee)

    @router.get('/tickets/{ticket_id}/report')
    def report(ticket_id: TicketId, format: Literal['md', 'pdf'] = 'md', actor: str = Depends(analyst), tickets=Depends(store)):
        """A plain GET the page fetches with its header. Each export is recorded because the file leaves this system."""
        no_demo()
        values = ticket_report.build_report(tickets.get(ticket_id), now_kst())
        if format == 'md':
            content = ticket_report.render_markdown(values)
        else:
            try:
                content = ticket_pdf.render_pdf(values)
            except Exception:
                log.exception('PDF report failed for %s', ticket_id)
                raise TicketError(503, 'PDF 생성 실패 — Markdown으로 받아 주세요', 'pdf_failed')
        tickets.record_report_export(ticket_id, format, actor)
        # A header holds Latin-1 only: the Korean name goes in filename*, with a plain fallback.
        name = quote(f'{ticket_id}-{ticket_report.REPORT_FILE_STEM}.{format}')
        return Response(content, media_type=REPORT_TYPES[format],
                        headers={'Content-Disposition': f"""attachment; filename="{ticket_id}-report.{format}"; filename*=UTF-8''{name}"""})

    return router

