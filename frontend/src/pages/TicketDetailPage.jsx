import {useEffect, useState} from 'react';
import {ArrowLeft} from 'lucide-react';
import {apiSend} from '../api';
import CertCard from '../components/CertCard';
import EventTable from '../components/EventTable';
import Link from '../components/Link';
import MdrCard from '../components/MdrCard';
import Panel, {Load} from '../components/Panel';
import ResponsePanel from '../components/ResponsePanel';
import {SeverityBadge, StatusBadge} from '../components/TicketBadges';
import {useConsole} from '../lib/console';
import {num} from '../lib/format';
import {ATTACK_RESULTS, HISTORY_ACTIONS, REPLY_TIME_LABEL, SEVERITIES, STATUSES, VERDICTS, escalationsHref, kstText, listStatus, reachedStages, socCloseStageText, ticketRules} from '../lib/tickets';
import {evidenceEmptyNotice} from '../lib/mdr';
import {useApi} from '../lib/useApi';

// 접수 → 분석 → 대응 요청 → 이관·종결 (P6-8). A skipped 대응 요청 stays visibly skipped; the last step carries the
// 관제 종결 result·time·소요. The CERT 기준 초과 note is no longer here — it lives on the CERT 이관 현황 screen.
const FLOW = ['new', 'investigating', 'response_requested'];
function Stages({ticket, history}) {
  const reached = reachedStages(ticket, history);
  const socClosed = Boolean(ticket.soc_close_kind);
  const finalText = socCloseStageText(ticket);
  return (
    <ol className="ticket-stages" aria-label="처리 단계">
      {FLOW.map(stage => {
        const state = !socClosed && stage === ticket.status ? 'current' : reached.has(stage) ? 'done' : 'waiting';
        return <li key={stage} className={state} aria-current={state === 'current' ? 'step' : undefined}>{STATUSES[stage].label}</li>;
      })}
      <li className={socClosed ? 'done' : 'waiting'}>이관·종결{finalText && <small className="stage-note">{finalText}</small>}</li>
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

function ClosePanel({ticket, rules, run, search}) {
  const [reason, setReason] = useState('');
  const send = path => e => { e.preventDefault(); run(call => call('POST', path, {reason})).then(ok => { if (ok) setReason(''); }); };
  if (rules.canReopen) {
    return (
      <Panel title={ticket.soc_close_kind === 'escalated' ? 'CERT 완료' : '종결됨'}>
        <p className="ticket-text">{ticket.close_reason}</p>
        <p className="form-note">{kstText(ticket.closed_at)}</p>
        <form className="ticket-form" onSubmit={send('/reopen')}>
          <label className="form-field">재개 사유<textarea rows={2} required maxLength={2000} value={reason} onChange={e => setReason(e.target.value)} /></label>
          <div className="form-actions"><button disabled={!reason.trim()}>재개</button></div>
        </form>
      </Panel>
    );
  }
  if (ticket.status === 'escalated') {
    // 이관 건의 마무리(CERT 완료)는 CERT 이관 현황에서만 한다 (P6-8 T-3). 상세에는 종결 버튼을 두지 않는다.
    return <Panel title="CERT 완료"><p className="form-note">CERT 이관 건의 마무리는 <Link to={escalationsHref(ticket.id, search)}>CERT 이관 현황</Link>에서 처리합니다.</p></Panel>;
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
          <div className="timeline-head">{h.action === 'cert_reply' && <small className="muted">{REPLY_TIME_LABEL}</small>}<span className="mono">{kstText(h.at)}</span><b>{HISTORY_ACTIONS[h.action] || h.action}</b><span className="muted">{h.actor}</span></div>
          {h.text && <p className="timeline-note">{h.text}</p>}
        </li>
      ))}
    </ol>
  );
}

function TicketBody({data, ticketId, onDetail, reload, setError}) {
  const {auth, search} = useConsole();
  const {ticket, events, mdr_alerts: mdrAlerts = [], mdr_detections: mdrDetections = [], history, response_requests: requests, escalation} = data;
  const rules = ticketRules(ticket, requests);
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
      <Panel title={ticket.id} subtitle={ticket.title} action={<span className="badge-group"><SeverityBadge value={ticket.severity} /><StatusBadge value={listStatus(ticket)} /></span>}>
        <Stages ticket={ticket} history={history} />
        {rules.canStart && <div className="form-actions"><button className="primary" onClick={() => run(send => send('POST', '/status', {status: 'investigating'}))}>분석 시작</button></div>}
      </Panel>
      <Panel title="근거 이벤트" subtitle={`${num(events.length)}건 · 티켓에 저장된 스냅샷`}>
        {events.length
          ? <EventTable rows={events.map(e => e.detail)} onDetail={r => onDetail(r, null, {evidence: true})} />
          : <p className="empty small">{evidenceEmptyNotice(ticket)}</p>}
      </Panel>
      <MdrCard ticketId={ticketId} detections={mdrDetections} alerts={mdrAlerts} editable={rules.editable} reload={reload} />
      <div className="ticket-grid">
        <BasicPanel ticket={ticket} rules={rules} run={run} />
        <VerdictPanel ticket={ticket} rules={rules} run={run} />
        <ResponsePanel requests={requests} rules={rules} ticket={ticket} run={run} auth={auth} />
        <CertCard ticket={ticket} escalation={escalation} rules={rules} reload={reload} search={search} />
        <ClosePanel ticket={ticket} rules={rules} run={run} search={search} />
      </div>
      <Panel title="타임라인" subtitle={`${num(history.length)}건 · 처리 계정 공용`}><Timeline history={history} /></Panel>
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
