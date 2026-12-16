import {useEffect, useState} from 'react';
import {apiSend} from '../api';
import {kstText, requestSummary} from '../lib/tickets';
import {blockTargetPlaceholder} from '../lib/mdr';
import {AI_DRAFT_NOTE} from '../lib/ml';
import {EXTERNAL} from '../lib/externalConfig';
import {copyText, fw1RulesUrl} from '../lib/externalTools';
import ExternalLink from './ExternalLink';
import Panel from './Panel';
import {RequestBadge} from './TicketBadges';

const FW1_RULES = 'FW1 규칙 화면 열기';
const COPY_TEXT = {idle: 'IP 복사', done: '복사됨', failed: '복사 실패'};

/** Beside a block target: copy the address, and open FW1's rule screen in a new tab (the blocking is done there by
 * hand; nothing of the ticket goes into the address). fw1: the screen's address, '' when FW1 has none — then only the copy. */
export function TargetTools({target, fw1}) {
  const [copy, setCopy] = useState('idle');
  useEffect(() => {
    if (copy === 'idle') return undefined;
    const back = setTimeout(() => setCopy('idle'), 2000);
    return () => clearTimeout(back);
  }, [copy]);
  return (
    <span className="target-tools">
      <button type="button" aria-live="polite" onClick={async () => setCopy(await copyText(target) ? 'done' : 'failed')}>{COPY_TEXT[copy]}</button>
      <ExternalLink className="ext-link small" href={fw1}>{FW1_RULES}</ExternalLink>
    </span>
  );
}

/** A finished request is one line until asked: details gives the click, Enter and Space without any code. */
function DoneRequest({request: r, fw1}) {
  return (
    <li className="request-done">
      <details>
        <summary>{requestSummary(r)}</summary>
        <div className="request-head"><span className="mono">{r.target}</span><TargetTools target={r.target} fw1={fw1} /><RequestBadge value={r.status} /><span className="muted mono">{kstText(r.requested_at)}</span></div>
        <p>{r.reason}</p>
        <p className="form-note">{kstText(r.handled_at)} · {r.handled_by}{r.note && ` · ${r.note}`}</p>
      </details>
    </li>
  );
}

function OpenRequest({request: r, note, setNote, handle, fw1}) {
  return (
    <li>
      <div className="request-head"><span className="mono">{r.target}</span><TargetTools target={r.target} fw1={fw1} /><RequestBadge value={r.status} /><span className="muted mono">{kstText(r.requested_at)}</span></div>
      <p>{r.reason}</p>
      <div className="request-actions">
        <input aria-label={`요청 ${r.id} 처리 메모`} maxLength={2000} placeholder="처리 메모 (선택)" value={note} onChange={e => setNote(e.target.value)} />
        <button onClick={() => handle(r.id, 'done')}>완료</button>
        <button onClick={() => handle(r.id, 'rejected')}>거절</button>
      </div>
    </li>
  );
}

/** aiDraft: AI 미탐 의심 티켓이 정탐이고 설정이 켜져 있을 때만 TicketDetailPage가 넘기는 초안({target, reason}, lib/ml
 * responseDraftFor). 그 밖에는 null이고 이 패널은 지금과 같다. 초안은 빈 칸에만 채우고 제출하지 않는다. 담당자가 고치거나 지울 수 있다.
 * external: 빌드가 읽은 외부 도구 주소(lib/externalConfig). 요청이 있으면 차단 대상 옆에 [IP 복사]·[FW1 규칙 화면 열기]가,
 * 요청이 아직 없으면(차단 대상 칸이 없으면) 머리에 [FW1 규칙 화면 열기]만 나온다. FW1 주소가 없으면 그 버튼은 없다. */
export default function ResponsePanel({requests, rules, ticket, run, auth, aiDraft = null, external = EXTERNAL}) {
  const fw1 = fw1RulesUrl(external.fw1);
  const [target, setTarget] = useState(() => aiDraft?.target || ''), [reason, setReason] = useState(() => aiDraft?.reason || '');
  const [warning, setWarning] = useState('');
  const [notes, setNotes] = useState({}), [adding, setAdding] = useState(false);
  useEffect(() => setWarning(''), [target]);
  // 정탐으로 저장되거나 설정을 읽어 초안이 생기면 그때 빈 칸만 채운다. 지운 칸은 다시 채우지 않는다(초안 값이 같으면 다시 돌지 않음).
  useEffect(() => {
    if (!aiDraft?.target) return;
    setTarget(t => t || aiDraft.target);
    setReason(r => r || aiDraft.reason);
  }, [aiDraft?.target, aiDraft?.reason]);
  const draftTarget = Boolean(aiDraft?.target) && target === aiDraft.target;
  const draftReason = Boolean(aiDraft?.reason) && reason === aiDraft.reason;
  async function request(confirmInternal) {
    setWarning('');
    try {
      await apiSend(`/api/tickets/${ticket.id}/response-requests`, auth, 'POST', {target: target.trim(), reason, confirm_internal: confirmInternal});
      setTarget('');
      setReason('');
      setAdding(false);
      await run(async () => {});
    } catch (err) {
      if (err.code === 'confirm_internal') setWarning(err.message);
      else run(() => { throw err; });
    }
  }
  const handle = (id, status) => run(async () => {
    await apiSend(`/api/response-requests/${id}`, auth, 'PATCH', {status, note: notes[id] || ''});
  });
  const showForm = !requests.length || adding;
  return (
    <Panel title="1차 대응 요청" subtitle="기록만 합니다. 실제 차단은 pfSense에서 사람이 합니다"
           action={requests.length ? undefined : <ExternalLink className="ext-link small" href={fw1}>{FW1_RULES}</ExternalLink>}>
      {requests.length > 0 && (
        <ul className="request-list">
          {requests.map(r => (r.status === 'requested'
            ? <OpenRequest key={r.id} request={r} note={notes[r.id] || ''} setNote={value => setNotes({...notes, [r.id]: value})} handle={handle} fw1={fw1} />
            : <DoneRequest key={r.id} request={r} fw1={fw1} />))}
        </ul>
      )}
      {rules.requestBlock ? <p className="form-note">{rules.requestBlock}</p> : showForm ? (
        <form className="ticket-form" onSubmit={e => { e.preventDefault(); request(false); }}>
          <label className="form-field">차단 요청 IP<input className="mono" required autoFocus={adding} maxLength={45} value={target} onChange={e => setTarget(e.target.value)} placeholder={blockTargetPlaceholder(ticket)} /></label>
          {draftTarget && <p className="form-note" role="note">{AI_DRAFT_NOTE}</p>}
          <label className="form-field">사유<textarea rows={2} required maxLength={2000} value={reason} onChange={e => setReason(e.target.value)} /></label>
          {draftReason && <p className="form-note" role="note">{AI_DRAFT_NOTE}</p>}
          {warning && <div className="warning" role="alert">{warning}</div>}
          <div className="form-actions">
            {adding && <button type="button" onClick={() => { setAdding(false); setWarning(''); }}>취소</button>}
            {warning ? <button type="button" className="danger" onClick={() => request(true)}>내부 주소임을 확인하고 요청</button> : <button className="primary" disabled={!target.trim() || !reason.trim()}>차단 요청 기록</button>}
          </div>
        </form>
      ) : <div className="form-actions request-add"><button onClick={() => setAdding(true)}>+ 차단 요청 추가</button></div>}
    </Panel>
  );
}
