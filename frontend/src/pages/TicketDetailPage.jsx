import {useCallback, useEffect, useRef, useState} from 'react';
import {ArrowLeft} from 'lucide-react';
import {apiDownload, apiSend} from '../api';
import EventTable from '../components/EventTable';
import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import ReportMenu from '../components/ReportMenu';
import {RequestBadge, SeverityBadge, StatusBadge} from '../components/TicketBadges';
import {useConsole} from '../lib/console';
import {navigate} from '../lib/router';
import {ATTACK_RESULTS, HISTORY_ACTIONS, SEVERITIES, STAGES, STATUSES, VERDICTS, escalationBanner, kstText, reachedStages, reportName, reportUrl, ticketRules} from '../lib/tickets';
import {useApi} from '../lib/useApi';

function Stages({ticket, history}) {
  const reached = reachedStages(ticket, history);
  return (
    <ol className="ticket-stages" aria-label="처리 단계">
      {STAGES.map(stage => {
        const state = stage === ticket.status ? 'current' : reached.has(stage) ? 'done' : 'waiting';
        return <li key={stage} className={state} aria-current={state === 'current' ? 'step' : undefined}>{STATUSES[stage].label}</li>;
      })}
    </ol>
  );
}

function BasicPanel({ticket, rules, run}) {
  const [title, setTitle] = useState(ticket.title), [summary, setSummary] = useState(ticket.summary);
  const [severity, setSeverity] = useState(ticket.severity), [assignee, setAssignee] = useState(ticket.assignee);
  useEffect(() => { setTitle(ticket.title); setSummary(ticket.summary); setSeverity(ticket.severity); setAssignee(ticket.assignee); }, [ticket.updated_at]);
  const changes = {};
  if (title.trim() !== ticket.title) changes.title = title;
  if (summary.trim() !== ticket.summary) changes.summary = summary;
  if (severity !== ticket.severity) changes.severity = severity;
  if (assignee.trim() !== ticket.assignee) changes.assignee = assignee;
  const save = e => { e.preventDefault(); run(send => send('PATCH', '', changes)); };
  return (
    <Panel title="기본 정보">
      <form className="ticket-form" onSubmit={save}>
        <label className="form-field">제목<input required disabled={!rules.editable} maxLength={200} value={title} onChange={e => setTitle(e.target.value)} /></label>
        <div className="form-row">
          <label className="form-field">심각도
            <select disabled={!rules.editable} value={severity} onChange={e => setSeverity(e.target.value)}>{Object.entries(SEVERITIES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select>
          </label>
          <label className="form-field">담당<input disabled={!rules.editable} maxLength={64} value={assignee} onChange={e => setAssignee(e.target.value)} /></label>
        </div>
        <label className="form-field">요약<textarea rows={3} disabled={!rules.editable} maxLength={2000} value={summary} onChange={e => setSummary(e.target.value)} /></label>
        <p className="form-note">출발지 <span className="mono">{ticket.primary_src || '—'}</span> → 목적지 <span className="mono">{ticket.primary_dst || '—'}</span>{ticket.attacker_label && ` · ${ticket.attacker_label}`}</p>
        <p className="form-note">생성 {kstText(ticket.created_at)} · {ticket.created_by}</p>
        {rules.editable && <div className="form-actions"><button className="primary" disabled={!Object.keys(changes).length || !title.trim()}>저장</button></div>}
      </form>
    </Panel>
  );
}

function VerdictPanel({ticket, rules, run}) {
  const [verdict, setVerdict] = useState(ticket.verdict), [attack, setAttack] = useState(ticket.attack_success);
  const [recommendation, setRecommendation] = useState(ticket.recommendation || ''), [memo, setMemo] = useState('');
  useEffect(() => { setVerdict(ticket.verdict); setAttack(ticket.attack_success); setRecommendation(ticket.recommendation || ''); }, [ticket.updated_at]);
  const changes = {};
  if (verdict !== ticket.verdict) changes.verdict = verdict;
  if (attack !== ticket.attack_success) changes.attack_success = attack;
  if (recommendation.trim() !== (ticket.recommendation || '')) changes.recommendation = recommendation;
  const hasChanges = Object.keys(changes).length > 0;
  async function save(e) {
    e.preventDefault();
    const done = await run(async send => {
      if (hasChanges) await send('PATCH', '', changes);
      if (memo.trim()) await send('POST', '/comments', {text: memo});
    });
    if (done) setMemo('');
  }
  return (
    <Panel title="판정">
      <form className="ticket-form" onSubmit={save}>
        <div className="form-row">
          <label className="form-field">판정
            <select disabled={!rules.editable || rules.verdictLocked} value={verdict} onChange={e => setVerdict(e.target.value)}>{Object.entries(VERDICTS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select>
          </label>
          <label className="form-field">공격 결과
            <select disabled={!rules.editable} value={attack} onChange={e => setAttack(e.target.value)}>{Object.entries(ATTACK_RESULTS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select>
          </label>
        </div>
        {rules.verdictLocked && <p className="form-note">CERT 이관 중에는 판정을 바꿀 수 없습니다.</p>}
        <label className="form-field">권고 조치 <span className="muted">이관 보고서에 들어갑니다</span><textarea rows={2} disabled={!rules.editable} maxLength={4000} value={recommendation} onChange={e => setRecommendation(e.target.value)} /></label>
        <label className="form-field">근거 메모<textarea rows={2} maxLength={4000} value={memo} onChange={e => setMemo(e.target.value)} placeholder={rules.editable ? '판정 근거를 남깁니다' : '종결된 티켓에는 메모만 추가할 수 있습니다'} /></label>
        <div className="form-actions"><button className="primary" disabled={!hasChanges && !memo.trim()}>저장</button></div>
      </form>
    </Panel>
  );
}

function ResponsePanel({requests, rules, ticket, run, auth}) {
  const [target, setTarget] = useState(''), [reason, setReason] = useState(''), [warning, setWarning] = useState('');
  const [notes, setNotes] = useState({});
  useEffect(() => setWarning(''), [target]);
  async function request(confirmInternal) {
    setWarning('');
    try {
      await apiSend(`/api/tickets/${ticket.id}/response-requests`, auth, 'POST', {target: target.trim(), reason, confirm_internal: confirmInternal});
      setTarget('');
      setReason('');
      await run(async () => {});
    } catch (err) {
      if (err.code === 'confirm_internal') setWarning(err.message);
      else run(() => { throw err; });
    }
  }
  const handle = (id, status) => run(async () => {
    await apiSend(`/api/response-requests/${id}`, auth, 'PATCH', {status, note: notes[id] || ''});
  });
  return (
    <Panel title="1차 대응 요청" subtitle="기록만 합니다. 실제 차단은 pfSense에서 사람이 합니다">
      {requests.length > 0 && (
        <ul className="request-list">
          {requests.map(r => (
            <li key={r.id}>
              <div className="request-head"><span className="mono">{r.target}</span><RequestBadge value={r.status} /><span className="muted mono">{kstText(r.requested_at)}</span></div>
              <p>{r.reason}</p>
              {r.status === 'requested' ? (
                <div className="request-actions">
                  <input aria-label={`요청 ${r.id} 처리 메모`} maxLength={2000} placeholder="처리 메모 (선택)" value={notes[r.id] || ''} onChange={e => setNotes({...notes, [r.id]: e.target.value})} />
                  <button onClick={() => handle(r.id, 'done')}>완료</button>
                  <button onClick={() => handle(r.id, 'rejected')}>거절</button>
                </div>
              ) : <p className="form-note">{kstText(r.handled_at)} · {r.handled_by}{r.note && ` · ${r.note}`}</p>}
            </li>
          ))}
        </ul>
      )}
      {rules.requestBlock ? <p className="form-note">{rules.requestBlock}</p> : (
        <form className="ticket-form" onSubmit={e => { e.preventDefault(); request(false); }}>
          <label className="form-field">차단 요청 IP<input className="mono" required maxLength={45} value={target} onChange={e => setTarget(e.target.value)} placeholder={ticket.primary_src || '10.10.10.100'} /></label>
          <label className="form-field">사유<textarea rows={2} required maxLength={2000} value={reason} onChange={e => setReason(e.target.value)} /></label>
          {warning && <div className="warning" role="alert">{warning}</div>}
          <div className="form-actions">
            {warning ? <button type="button" className="danger" onClick={() => request(true)}>내부 주소임을 확인하고 요청</button> : <button className="primary" disabled={!target.trim() || !reason.trim()}>차단 요청 기록</button>}
          </div>
        </form>
      )}
    </Panel>
  );
}

/** Saves first, then makes the report, so the report shows the ticket as escalated. A failed report does not undo the escalation. */
function EscalateDialog({ticket, reason, onClose}) {
  const {auth, search, showToast, ticketsChanged} = useConsole();
  const [busy, setBusy] = useState(''), [error, setError] = useState('');
  const first = useRef(null);
  useEffect(() => {
    first.current?.focus();
    const onKey = e => { if (e.key === 'Escape' && !busy) onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [busy, onClose]);

  async function escalate(format) {
    setBusy(format || 'only');
    setError('');
    try {
      await apiSend(`/api/tickets/${ticket.id}/escalate`, auth, 'POST', {reason});
    } catch (err) {
      setError(err.message);
      setBusy('');
      return;
    }
    let text = `${ticket.id} CERT 이관 완료`, tone = 'ok';
    if (format) {
      try {
        await apiDownload(reportUrl(ticket.id, format), auth, reportName(ticket.id, format));
      } catch {
        text += ' · 보고서 생성 실패 — 이관 현황에서 다시 받아 주세요';
        tone = 'warn';
      }
    }
    ticketsChanged();
    showToast(text, tone);
    const params = new URLSearchParams(search);
    params.set('highlight', ticket.id);
    navigate(`/console/escalations?${params}`);
  }

  return (
    <div className="modal-backdrop" onClick={() => { if (!busy) onClose(); }}>
      <section role="dialog" aria-modal="true" aria-label="CERT 이관 확인" className="modal ticket-modal" onClick={e => e.stopPropagation()}>
        <div className="modal-head"><h2>CERT 이관 <span className="mono muted">{ticket.id}</span></h2></div>
        <h3 className="ticket-sub">이관 사유</h3>
        <p className="ticket-text">{reason}</p>
        <div className="warning">이관 후에는 판정을 바꿀 수 없습니다.</div>
        {error && <p className="load-error" role="alert">{error}</p>}
        <div className="form-actions dialog-actions">
          <button ref={first} className="primary" disabled={Boolean(busy)} onClick={() => escalate('md')}>{busy === 'md' ? '처리 중…' : 'MD로 받고 이관'}</button>
          <button className="primary" disabled={Boolean(busy)} onClick={() => escalate('pdf')}>{busy === 'pdf' ? '처리 중…' : 'PDF로 받고 이관'}</button>
          <button disabled={Boolean(busy)} onClick={() => escalate(null)}>{busy === 'only' ? '처리 중…' : '이관만'}</button>
          <button disabled={Boolean(busy)} onClick={onClose}>취소</button>
        </div>
      </section>
    </div>
  );
}

function AckForm({ticket, run}) {
  const [by, setBy] = useState(ticket.cert_ack_by || ''), [when, setWhen] = useState(''), [note, setNote] = useState('');
  useEffect(() => { setBy(ticket.cert_ack_by || ''); setWhen(''); setNote(''); }, [ticket.cert_ack_at]);
  return (
    <form className="ticket-form" onSubmit={e => { e.preventDefault(); run(send => send('POST', '/cert-ack', {received_by: by, received_at: when || null, note})); }}>
      <div className="form-row">
        <label className="form-field">접수자<input required maxLength={64} value={by} onChange={e => setBy(e.target.value)} /></label>
        <label className="form-field">접수 시각 <span className="muted">KST, 비우면 현재</span><input type="datetime-local" value={when} onChange={e => setWhen(e.target.value)} /></label>
      </div>
      <label className="form-field">메모 <span className="muted">선택</span><input maxLength={2000} value={note} onChange={e => setNote(e.target.value)} /></label>
      <div className="form-actions"><button disabled={!by.trim()}>CERT 접수 확인</button></div>
    </form>
  );
}

const CERT_STEPS = [['ack_wait', '이관'], ['acked', '접수 확인'], ['replied', '회신 수신']];

function CertSteps({ticket}) {
  const done = {ack_wait: Boolean(ticket.escalated_at), acked: Boolean(ticket.cert_ack_at), replied: Boolean(ticket.cert_reply_at)};
  return (
    <ol className="cert-steps" aria-label="이관 진행">
      {CERT_STEPS.map(([key, label]) => <li key={key} className={done[key] ? 'done' : ''}>{label}</li>)}
    </ol>
  );
}

function CertPanel({ticket, rules, run, reload}) {
  const [reason, setReason] = useState(''), [reply, setReply] = useState(ticket.cert_reply || ''), [confirming, setConfirming] = useState(false);
  useEffect(() => setReply(ticket.cert_reply || ''), [ticket.cert_reply]);
  const close = useCallback(() => setConfirming(false), []);
  return (
    <Panel title="CERT 이관" action={<ReportMenu ticketId={ticket.id} onDownloaded={reload} />}>
      {ticket.escalated_at && <CertSteps ticket={ticket} />}
      {ticket.escalation_reason ? <><h3 className="ticket-sub">이관 사유</h3><p className="ticket-text">{ticket.escalation_reason}</p></> : rules.escalateBlock && <p className="form-note">{rules.escalateBlock}</p>}
      {ticket.cert_ack_at && (
        <>
          <h3 className="ticket-sub">CERT 접수 확인</h3>
          <p className="ticket-text">{ticket.cert_ack_by} · {kstText(ticket.cert_ack_at)}{ticket.cert_ack_note && ` · ${ticket.cert_ack_note}`}</p>
        </>
      )}
      {!rules.escalateBlock && (
        <form className="ticket-form" onSubmit={e => { e.preventDefault(); if (reason.trim()) setConfirming(true); }}>
          <label className="form-field">이관 사유<textarea rows={2} required maxLength={2000} value={reason} onChange={e => setReason(e.target.value)} /></label>
          <div className="form-actions"><button className="primary" disabled={!reason.trim()}>CERT 이관</button></div>
        </form>
      )}
      {confirming && <EscalateDialog ticket={ticket} reason={reason.trim()} onClose={close} />}
      {rules.canAck && <AckForm ticket={ticket} run={run} />}
      {rules.canRecordReply ? (
        <form className="ticket-form" onSubmit={e => { e.preventDefault(); run(send => send('POST', '/cert-reply', {text: reply})); }}>
          <label className="form-field">CERT 회신 <span className="muted">외부에서 받은 회신을 기록 (선택)</span><textarea rows={3} maxLength={4000} value={reply} onChange={e => setReply(e.target.value)} /></label>
          <div className="form-actions"><button className="primary" disabled={!reply.trim() || reply.trim() === (ticket.cert_reply || '')}>회신 기록</button></div>
        </form>
      ) : ticket.cert_reply && <><h3 className="ticket-sub">CERT 회신</h3><p className="ticket-text">{ticket.cert_reply}</p></>}
    </Panel>
  );
}

function ClosePanel({ticket, rules, run}) {
  const [reason, setReason] = useState('');
  const send = path => e => { e.preventDefault(); run(call => call('POST', path, {reason})).then(ok => { if (ok) setReason(''); }); };
  if (rules.canReopen) {
    return (
      <Panel title="종결됨">
        <p className="ticket-text">{ticket.close_reason}</p>
        <p className="form-note">{kstText(ticket.closed_at)}</p>
        <form className="ticket-form" onSubmit={send('/reopen')}>
          <label className="form-field">재개 사유<textarea rows={2} required maxLength={2000} value={reason} onChange={e => setReason(e.target.value)} /></label>
          <div className="form-actions"><button disabled={!reason.trim()}>재개</button></div>
        </form>
      </Panel>
    );
  }
  return (
    <Panel title="종결">
      {rules.closeBlock ? <p className="form-note">{rules.closeBlock}</p> : (
        <form className="ticket-form" onSubmit={send('/close')}>
          <label className="form-field">종결 사유<textarea rows={2} required maxLength={2000} value={reason} onChange={e => setReason(e.target.value)} /></label>
          <div className="form-actions"><button className="primary" disabled={!reason.trim()}>종결</button></div>
        </form>
      )}
    </Panel>
  );
}

function Timeline({history}) {
  return (
    <ol className="ticket-timeline">
      {history.map(h => (
        <li key={h.id}>
          <div className="timeline-head"><span className="mono">{kstText(h.at)}</span><b>{HISTORY_ACTIONS[h.action] || h.action}</b><span className="muted">{h.actor}</span></div>
          {h.text && <p className="timeline-note">{h.text}</p>}
        </li>
      ))}
    </ol>
  );
}

function TicketBody({data, ticketId, onDetail, reload, setError}) {
  const {auth} = useConsole();
  const {ticket, events, history, response_requests: requests, escalation} = data;
  const rules = ticketRules(ticket, requests);
  const banner = escalationBanner(escalation, ticket.status);
  const base = `/api/tickets/${ticketId}`;
  /** Runs a change, then shows the record as stored. Returns whether it worked. */
  async function run(change) {
    setError('');
    try {
      await change((method, path, body) => apiSend(base + path, auth, method, body));
      reload();
      return true;
    } catch (err) {
      setError(err.message);
      reload();
      return false;
    }
  }
  return (
    <>
      {banner && <div className={banner.overdue ? 'warning' : 'notice'} role="status">{banner.text}{banner.overdue && ` · 기준 ${escalation.wait_minutes}분 초과`}</div>}
      <Panel title={ticket.id} subtitle={ticket.title} action={<span className="badge-group"><SeverityBadge value={ticket.severity} /><StatusBadge value={ticket.status} /></span>}>
        <Stages ticket={ticket} history={history} />
        {rules.canStart && <div className="form-actions"><button className="primary" onClick={() => run(send => send('POST', '/status', {status: 'investigating'}))}>분석 시작</button></div>}
      </Panel>
      <div className="ticket-grid">
        <div className="col">
          <Panel title="근거 이벤트" subtitle={`${events.length}건 · 티켓에 저장된 스냅샷`}>
            <EventTable rows={events.map(e => e.detail)} onDetail={r => onDetail(r, null, {evidence: true})} />
          </Panel>
          <Panel title="타임라인" subtitle={`${history.length}건 · 처리 계정 공용`}><Timeline history={history} /></Panel>
        </div>
        <div className="col">
          <BasicPanel ticket={ticket} rules={rules} run={run} />
          <VerdictPanel ticket={ticket} rules={rules} run={run} />
          <ResponsePanel requests={requests} rules={rules} ticket={ticket} run={run} auth={auth} />
          <CertPanel ticket={ticket} rules={rules} run={run} reload={reload} />
          <ClosePanel ticket={ticket} rules={rules} run={run} />
        </div>
      </div>
    </>
  );
}

export default function TicketDetailPage({ticketId, onDetail}) {
  const {auth, search, tick, ticketTick, ticketsChanged} = useConsole();
  const [version, setVersion] = useState(0), [error, setError] = useState('');
  const state = useApi(`/api/tickets/${ticketId}`, auth, `${tick}-${ticketTick}-${version}`);
  const reload = () => { setVersion(v => v + 1); ticketsChanged(); };
  return (
    <>
      <Link className="panel-link back-link" to={'/console/tickets' + search}><ArrowLeft size={14} strokeWidth={1.5} />티켓 목록</Link>
      {error && <div className="error" role="alert">{error}</div>}
      <Load state={state}>{d => <TicketBody data={d} ticketId={ticketId} onDetail={onDetail} reload={reload} setError={setError} />}</Load>
    </>
  );
}
