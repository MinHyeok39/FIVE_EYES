import {useCallback, useEffect, useState} from 'react';
import {ArrowLeft} from 'lucide-react';
import {apiSend} from '../api';
import {AiTicketPanel} from '../components/AiPanel';
import AiSourceDialog from '../components/AiSourceDialog';
import AiSourceSummary from '../components/AiSourceSummary';
import AssigneeField from '../components/AssigneeField';
import CertCard from '../components/CertCard';
import EventTable from '../components/EventTable';
import Link from '../components/Link';
import MdrCard from '../components/MdrCard';
import Panel, {Load} from '../components/Panel';
import ResponsePanel from '../components/ResponsePanel';
import {SeverityBadge, StatusBadge} from '../components/TicketBadges';
import {useConsole} from '../lib/console';
import {num} from '../lib/format';
import {ATTACK_FIXED_NOTE, ATTACK_RESELECT_NOTE, ATTACK_RESULTS, HISTORY_ACTIONS, NO_ATTACK_VERDICTS, REPLY_TIME_LABEL, REPORT_TITLE, SAME_MEMO_NOTE, SEVERITIES, STATUSES, VERDICTS, escalationsHref, kstText, listStatus, reachedStages, sameAsLastMemo, socCloseStageText,
        attackForVerdict, attackOptions, ticketErrorText, ticketRules} from '../lib/tickets';
import '../styles/tickets.css';
import {ROSTER_PATH, assigneeAllowed, reopenNeedsAssignee, rosterOf, startBlock} from '../lib/assignees';
import {evidenceEmptyNotice} from '../lib/mdr';
import {AI_HISTORY_ACTIONS, responseDraftFor, withAiRules} from '../lib/ml';
import {useMlMeta} from '../lib/useMl';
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

function BasicPanel({ticket, rules, run, onDirty, roster}) {
  const [title, setTitle] = useState(ticket.title), [summary, setSummary] = useState(ticket.summary);
  const [severity, setSeverity] = useState(ticket.severity), [assignee, setAssignee] = useState(ticket.assignee);
  useEffect(() => { setTitle(ticket.title); setSummary(ticket.summary); setSeverity(ticket.severity); setAssignee(ticket.assignee); }, [ticket.updated_at]);
  const changes = {};
  if (title.trim() !== ticket.title) changes.title = title;
  if (summary.trim() !== ticket.summary) changes.summary = summary;
  if (severity !== ticket.severity) changes.severity = severity;
  if (assignee.trim() !== ticket.assignee) changes.assignee = assignee;
  const dirty = Object.keys(changes).length > 0;
  useEffect(() => onDirty('기본 정보', dirty), [dirty, onDirty]);
  const save = e => { e.preventDefault(); run(send => send('PATCH', '', changes)); };
  return (
    <Panel title="기본 정보">
      <form className="ticket-form" onSubmit={save}>
        <label className="form-field">제목<input required disabled={!rules.editable} maxLength={200} value={title} onChange={e => setTitle(e.target.value)} /></label>
        <div className="form-row">
          <label className="form-field">심각도
            <select disabled={!rules.editable} value={severity} onChange={e => setSeverity(e.target.value)}>{Object.entries(SEVERITIES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select>
          </label>
          <AssigneeField roster={roster} disabled={!rules.editable} value={assignee} onChange={setAssignee} />
        </div>
        <label className="form-field">요약<textarea rows={3} disabled={!rules.editable} maxLength={2000} value={summary} onChange={e => setSummary(e.target.value)} /></label>
        <p className="form-note">출발지 <span className="mono">{ticket.primary_src || '—'}</span> → 목적지 <span className="mono">{ticket.primary_dst || '—'}</span>{ticket.attacker_label && ` · ${ticket.attacker_label}`}</p>
        <p className="form-note">생성 {kstText(ticket.created_at)} · {ticket.created_by}</p>
        {rules.editable && <div className="form-actions"><button className="primary" disabled={!Object.keys(changes).length || !title.trim()}>저장</button></div>}
      </form>
    </Panel>
  );
}

function VerdictPanel({ticket, history, rules, run, onDirty}) {
  // 고칠 수 있는 티켓은 공격 결과를 판정에 맞춰 보인다(전에 저장된 오탐 + 성공 같은 값은 '해당 없음'으로 바뀐 채 저장을 기다린다).
  // 종결된 티켓은 저장된 값을 그대로 보인다.
  const stored = () => (rules.editable ? attackForVerdict(ticket.verdict, ticket.attack_success) : ticket.attack_success);
  const [verdict, setVerdict] = useState(ticket.verdict), [attack, setAttack] = useState(stored);
  const [recommendation, setRecommendation] = useState(ticket.recommendation || ''), [memo, setMemo] = useState('');
  const [saving, setSaving] = useState(false), [memoError, setMemoError] = useState('');
  useEffect(() => { setVerdict(ticket.verdict); setAttack(stored()); setRecommendation(ticket.recommendation || ''); }, [ticket.updated_at]);
  // 판정을 바꾸면 공격 결과도 그 판정의 규칙으로: 오탐·정상 행위는 '해당 없음' 고정, 거기서 나오면 다시 고른다('' = 아직 안 고름).
  const changeVerdict = next => { setVerdict(next); setAttack(attackForVerdict(next, attack)); };
  const attackFixed = NO_ATTACK_VERDICTS.includes(verdict), reselect = !attack;
  const changes = {};
  if (verdict !== ticket.verdict) changes.verdict = verdict;
  if (attack && attack !== ticket.attack_success) changes.attack_success = attack;
  if (recommendation.trim() !== (ticket.recommendation || '')) changes.recommendation = recommendation;
  const hasChanges = Object.keys(changes).length > 0;
  const dirty = hasChanges || Boolean(memo.trim());
  useEffect(() => onDirty('판정', dirty), [dirty, onDirty]);
  const locked = Boolean(rules.analysisBlock);         // 접수: 분석 시작 전(D1)
  const same = sameAsLastMemo(history, memo);           // 서버도 409 duplicate_comment(D6)
  async function save(e) {
    e.preventDefault();
    if (saving) return;
    setSaving(true);
    setMemoError('');
    await run(async send => {
      if (hasChanges) await send('PATCH', '', changes);
      if (memo.trim()) {
        await send('POST', '/comments', {text: memo.trim()});
        setMemo('');                                     // 메모가 저장되면 바로 비운다(같은 메모 연속 저장 방지)
      }
    }, err => setMemoError(ticketErrorText(err)));
    setSaving(false);
  }
  return (
    <Panel title="판정">
      <form className="ticket-form" onSubmit={save}>
        {locked && <p className="form-note stage-lock-note" role="note">{rules.analysisBlock}</p>}
        <div className="form-row">
          <label className="form-field">판정
            <select disabled={!rules.editable || rules.verdictLocked || locked || saving} value={verdict} onChange={e => changeVerdict(e.target.value)}>{Object.entries(VERDICTS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select>
          </label>
          <label className="form-field">공격 결과
            <select disabled={!rules.editable || locked || saving || attackFixed} value={attack} onChange={e => setAttack(e.target.value)}>
              {reselect && <option value="" disabled>선택하세요</option>}
              {(rules.editable ? attackOptions(verdict) : Object.entries(ATTACK_RESULTS).map(([k, v]) => [k, v.label])).map(([k, label]) => <option key={k} value={k}>{label}</option>)}
            </select>
          </label>
        </div>
        {rules.verdictLocked && <p className="form-note">CERT 이관 중에는 판정을 바꿀 수 없습니다.</p>}
        {rules.editable && !locked && attackFixed && <p className="form-note">{ATTACK_FIXED_NOTE}</p>}
        {rules.editable && !locked && reselect && <p className="form-note block-reason" role="note">{ATTACK_RESELECT_NOTE}</p>}
        <label className="form-field">권고 조치 <span className="muted">{REPORT_TITLE}에 들어갑니다</span><textarea rows={2} disabled={!rules.editable || locked || saving} maxLength={4000} value={recommendation} onChange={e => setRecommendation(e.target.value)} /></label>
        <label className="form-field">근거 메모<textarea rows={2} maxLength={4000} disabled={Boolean(rules.memoBlock) || saving} value={memo} onChange={e => setMemo(e.target.value)}
          placeholder={rules.memoBlock ? '분석 시작 후 입력' : rules.editable ? '판정 근거를 남깁니다' : '종결된 티켓에는 메모만 추가할 수 있습니다'} /></label>
        {same && <p className="form-note block-reason" role="note">{SAME_MEMO_NOTE}</p>}
        {memoError && <p className="form-note block-reason" role="alert">{memoError}</p>}
        <div className="form-actions"><button className="primary" disabled={saving || locked || same || reselect || (!hasChanges && !memo.trim())}>{saving ? '저장 중…' : '저장'}</button></div>
      </form>
    </Panel>
  );
}

function ClosePanel({ticket, rules, run, search, roster}) {
  const [reason, setReason] = useState(''), [assignee, setAssignee] = useState('');
  const send = (path, extra = {}) => e => { e.preventDefault(); run(call => call('POST', path, {reason, ...extra})).then(ok => { if (ok) { setReason(''); setAssignee(''); } }); };
  if (rules.canReopen) {
    // D5: a ticket closed without an assignee picks one here; one with an assignee keeps it.
    const needAssignee = reopenNeedsAssignee(ticket);
    const assigneeMissing = needAssignee && !assigneeAllowed(roster, assignee);
    // D7: the title says what can be done here; the banner at the top points down to it.
    return (
      <Panel title={(ticket.soc_close_kind === 'escalated' ? 'CERT 완료' : '종결됨') + ' — 재개'}>
        <p className="ticket-text">{ticket.close_reason}</p>
        <p className="form-note">{kstText(ticket.closed_at)}</p>
        <form id="ticket-reopen" className="ticket-form" onSubmit={send('/reopen', needAssignee ? {assignee} : {})}>
          <label className="form-field">재개 사유<textarea id="ticket-reopen-reason" rows={2} required maxLength={2000} value={reason} onChange={e => setReason(e.target.value)} /></label>
          {needAssignee && <AssigneeField roster={roster} required label="담당 (재개 뒤 분석 담당)" value={assignee} onChange={setAssignee} />}
          {needAssignee && <p className="form-note">담당이 비어 있는 티켓입니다. 재개하면 바로 '분석 중'이 되므로 담당을 함께 고릅니다.</p>}
          <p className="form-note">재개하면 '분석 중'으로 돌아갑니다. 다시 종결하려면 재개 뒤 근거 메모가 1건 이상 필요합니다.</p>
          <div className="form-actions">
            {!reason.trim() && <span className="form-note">재개 사유를 입력하면 버튼이 켜집니다</span>}
            {reason.trim() && assigneeMissing && <span className="form-note">담당을 고르면 버튼이 켜집니다</span>}
            <button disabled={!reason.trim() || assigneeMissing}>재개</button>
          </div>
        </form>
      </Panel>
    );
  }
  if (ticket.status === 'escalated') {
    // 이관 건의 마무리(CERT 완료)는 CERT 이관 현황에서만 한다 (P6-8 T-3). 상세에는 종결 버튼을 두지 않는다.
    return <Panel title="CERT 완료"><p className="form-note">CERT 이관 건의 마무리는 <Link to={escalationsHref(ticket.id, search)}>CERT 이관 현황</Link>에서 처리합니다.</p></Panel>;
  }
  const blocked = Boolean(rules.closeBlock);
  return (
    <Panel title="종결">
      <form className="ticket-form" onSubmit={send('/close')}>
        <label className="form-field">종결 사유<textarea rows={2} required maxLength={2000} disabled={blocked} value={reason} onChange={e => setReason(e.target.value)} /></label>
        {blocked && <p className="form-note block-reason" role="note">{rules.closeBlock}</p>}
        <div className="form-actions"><button className="primary" disabled={blocked || !reason.trim()}>종결</button></div>
      </form>
    </Panel>
  );
}

/** D7: a closed ticket says so at the top, with the way to the reopen form further down. */
function ClosedBanner({ticket}) {
  const title = ticket.soc_close_kind === 'escalated' ? 'CERT 완료' : '종결됨';
  const goReopen = () => {
    document.getElementById('ticket-reopen')?.scrollIntoView({block: 'center'});
    document.getElementById('ticket-reopen-reason')?.focus({preventScroll: true});
  };
  return (
    <div className="ticket-closed-banner" role="status">
      <b>{title}</b>
      <span className="mono">{kstText(ticket.closed_at)}</span>
      {ticket.close_reason && <span className="muted closed-reason" title={ticket.close_reason}>{ticket.close_reason}</span>}
      <span className="closed-guide">메모만 추가할 수 있습니다. 다시 처리하려면 아래 "{title} — 재개" 패널에서 재개하세요.</span>
      <button type="button" onClick={goReopen}>재개하러 가기 ↓</button>
    </div>
  );
}

function Timeline({history}) {
  return (
    <ol className="ticket-timeline">
      {history.map(h => (
        <li key={h.id}>
          <div className="timeline-head">{h.action === 'cert_reply' && <small className="muted">{REPLY_TIME_LABEL}</small>}<span className="mono">{kstText(h.at)}</span><b>{HISTORY_ACTIONS[h.action] || AI_HISTORY_ACTIONS[h.action] || h.action}</b><span className="muted">{h.actor}</span></div>
          {h.text && <p className="timeline-note">{h.text}</p>}
        </li>
      ))}
    </ol>
  );
}

function TicketBody({data, ticketId, onDetail, reload, setError}) {
  const {auth, search, tick} = useConsole();
  const {ticket, events, mdr_alerts: mdrAlerts = [], mdr_detections: mdrDetections = [], history, response_requests: requests, escalation} = data;
  // AI 위험도(2단계): AI 미탐 의심 티켓은 저장된 점수 패널(설정과 무관), IDS 근거가 있는 티켓은 ② 요약 줄(켜져 있을 때만).
  const meta = useMlMeta();
  // 같은 출발지 AI 기록: AI 티켓 패널에서 열면 이 티켓의 점수 기록(지금 보고 있는 기록)을 빼고, 요약 줄에서 열면 빼지 않는다.
  const [aiSource, setAiSource] = useState(''), [aiExclude, setAiExclude] = useState([]);
  const openAiSource = (src, exclude = []) => { setAiExclude(exclude); setAiSource(src); };
  const hasIds = events.some(e => e.index === 'fiveeyes_ids');
  const aiSummary = useApi(meta && hasIds ? `/api/ml/tickets/${ticketId}/source-summary` : null, auth, tick);
  // Panels report unsaved changes; 이관·종결 wait until they are saved (the server only sees what is stored).
  const [dirty, setDirty] = useState({});
  const onDirty = useCallback((name, value) => setDirty(d => (Boolean(d[name]) === value ? d : {...d, [name]: value})), []);
  const unsaved = Object.keys(dirty).filter(k => dirty[k]).join('·');
  const rules = withAiRules(ticketRules(ticket, requests, unsaved), ticket);  // E5: AI 티켓의 차단 요청은 정탐 뒤
  // D5: [분석 시작] waits for an assignee from the roster, as saved. The roster is read again whenever the ticket changes.
  const roster = rosterOf(useApi(ROSTER_PATH, auth, ticket.updated_at).data);
  const start = startBlock(ticket, roster, Boolean(dirty['기본 정보']));
  const base = `/api/tickets/${ticketId}`;
  /** Runs a change, then shows the record as stored. Returns whether it worked. onError also gets the refusal (409 code). */
  async function run(change, onError) {
    setError('');
    try {
      await change((method, path, body) => apiSend(base + path, auth, method, body));
      reload();
      return true;
    } catch (err) {
      setError(ticketErrorText(err));
      onError?.(err);
      reload();
      return false;
    }
  }
  return (
    <>
      {ticket.status === 'closed' && <ClosedBanner ticket={ticket} />}
      <Panel title={ticket.id} subtitle={ticket.title} action={<span className="badge-group"><SeverityBadge value={ticket.severity} /><StatusBadge value={listStatus(ticket)} /></span>}>
        <Stages ticket={ticket} history={history} />
        {rules.canStart && (
          <div className="form-actions">
            {start && <span className="form-note block-reason" role="note">{start}</span>}
            <button className="primary" disabled={Boolean(start)} onClick={() => run(send => send('POST', '/status', {status: 'investigating'}))}>분석 시작</button>
          </div>
        )}
      </Panel>
      <Panel title="근거 이벤트" subtitle={`${num(events.length)}건 · 티켓에 저장된 스냅샷`}>
        {events.length
          ? <EventTable rows={events.map(e => e.detail)} onDetail={r => onDetail(r, null, {evidence: true})} />
          : <p className="empty small">{evidenceEmptyNotice(ticket)}</p>}
        {aiSummary.error ? <p className="ml-small muted">AI 위험도 요약을 읽지 못했습니다: {aiSummary.error}</p>
          : <AiSourceSummary data={aiSummary.data} meta={meta} onOpen={src => openAiSource(src)} scope="ticket" />}
      </Panel>
      <AiTicketPanel ticket={ticket} scores={data.ai_scores} meta={meta} onSameSource={meta ? src => openAiSource(src, (data.ai_scores || []).map(s => s.event_key)) : null} />
      {aiSource && <AiSourceDialog src={aiSource} meta={meta} exclude={aiExclude} onClose={() => setAiSource('')} />}
      <MdrCard ticketId={ticketId} detections={mdrDetections} alerts={mdrAlerts} editable={rules.editable} reload={reload} />
      <div className="ticket-grid">
        <BasicPanel ticket={ticket} rules={rules} run={run} onDirty={onDirty} roster={roster} />
        <VerdictPanel ticket={ticket} history={history} rules={rules} run={run} onDirty={onDirty} />
        <ResponsePanel requests={requests} rules={rules} ticket={ticket} run={run} auth={auth} aiDraft={responseDraftFor(ticket, meta)} />
        <CertCard ticket={ticket} escalation={escalation} rules={rules} reload={reload} search={search} />
        <ClosePanel ticket={ticket} rules={rules} run={run} search={search} roster={roster} />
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
