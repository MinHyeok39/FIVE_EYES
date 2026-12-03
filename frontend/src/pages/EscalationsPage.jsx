import {Fragment, useCallback, useEffect, useRef, useState} from 'react';
import {apiSend} from '../api';
import CertResponseForm from '../components/CertResponseForm';
import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import ReportMenu from '../components/ReportMenu';
import {SeverityBadge} from '../components/TicketBadges';
import {useConsole} from '../lib/console';
import {num} from '../lib/format';
import {navigate} from '../lib/router';
import {ESCALATION_STAGES, REPLY_TIME_LABEL, RESPONSE_KINDS, certMissingText, elapsedText, kstText, newResponseDraft, responseBody, responseBlock, ticketHref} from '../lib/tickets';
import {useApi} from '../lib/useApi';

const COLUMNS = ['티켓 ID', '제목', '심각도', '이관 시각', '경과 시간', '접수 확인', '회신', '차단 요청 처리', '작업'];
const FLASH_MS = 4000;

function requestText(row) {
  if (!row.requests_total) return '없음';
  return row.requests_open ? `처리 대기 ${num(row.requests_open)}/${num(row.requests_total)}` : `처리 완료 ${num(row.requests_total)}건`;
}

function Row({row, highlighted, search, recordButton, draft, busy, onToggle, onChange, onSubmit, onCancel,
             closeDraft, closeBusy, onCloseToggle, onCloseChange, onCloseSubmit, onCloseCancel}) {
  const ref = useRef(null);
  useEffect(() => { if (highlighted) ref.current?.scrollIntoView({block: 'center'}); }, [highlighted]);
  const open = draft?.ticketId === row.id && row.stage !== 'closed';
  const closing = closeDraft?.ticketId === row.id && row.stage !== 'closed';
  // CERT 완료 = close(escalated→closed). The backend blocks it while a block request is still open, so we do too.
  const blockClose = row.requests_open ? `처리 대기 차단 요청 ${num(row.requests_open)}건을 먼저 처리하세요` : '';
  return (
    <Fragment>
      <tr ref={ref} className={highlighted ? 'row-highlight' : undefined}>
        <td className="mono"><Link className="ticket-id" to={ticketHref(row.id, search)}>{row.id}</Link></td>
        <td className="ticket-title" title={row.title}>{row.title}</td>
        <td><SeverityBadge value={row.severity} /></td>
        <td className="mono">{kstText(row.escalated_at)}</td>
        <td className={'mono' + (row.overdue ? ' overdue' : '')} title={row.overdue ? `기준 ${row.wait_minutes}분 초과` : undefined}>{elapsedText(row.elapsed_seconds)}</td>
        <td>{row.cert_ack_at ? <span title={kstText(row.cert_ack_at)}>{row.cert_ack_by}</span> : <span className="muted">{certMissingText(row.stage)}</span>}</td>
        <td>{row.cert_reply_at ? <span className="mono" title={`${REPLY_TIME_LABEL} ${kstText(row.cert_reply_at)}`}>수신</span> : <span className="muted">{certMissingText(row.stage)}</span>}</td>
        <td>{row.requests_open ? <span className="overdue-text">{requestText(row)}</span> : requestText(row)}</td>
        <td>
          <div className="esc-actions">
            {row.stage !== 'closed' && <button ref={recordButton} aria-expanded={open} onClick={() => onToggle(row)}>응답 기록</button>}
            {row.stage !== 'closed' && <button aria-expanded={closing} disabled={Boolean(blockClose)} title={blockClose || undefined} onClick={() => onCloseToggle(row)}>CERT 완료</button>}
            <Link className="tab-link" to={ticketHref(row.id, search)}>티켓 열기</Link>
            <ReportMenu ticketId={row.id} label="보고서" floating />
          </div>
        </td>
      </tr>
      {open && (
        <tr className="esc-form-row">
          <td colSpan={COLUMNS.length}><CertResponseForm row={row} draft={draft} busy={busy} onChange={onChange} onSubmit={onSubmit} onCancel={onCancel} /></td>
        </tr>
      )}
      {closing && (
        <tr className="esc-form-row">
          <td colSpan={COLUMNS.length}>
            <form className="ticket-form" onSubmit={e => { e.preventDefault(); onCloseSubmit(); }}>
              <label className="form-field">CERT 완료 — 종결 사유<textarea rows={2} required maxLength={2000} value={closeDraft.reason} onChange={e => onCloseChange({reason: e.target.value})} /></label>
              {closeDraft.error && <p className="load-error" role="alert">{closeDraft.error}</p>}
              <div className="form-actions">
                <button className="primary" disabled={closeBusy || !closeDraft.reason.trim()}>{closeBusy ? '처리 중…' : 'CERT 완료'}</button>
                <button type="button" onClick={onCloseCancel}>취소</button>
              </div>
            </form>
          </td>
        </tr>
      )}
    </Fragment>
  );
}

export default function EscalationsPage() {
  const {auth, tick, ticketTick, rawSearch, search, showToast, ticketsChanged} = useConsole();
  const [error, setError] = useState(''), [draft, setDraft] = useState(null), [busy, setBusy] = useState(false), [flash, setFlash] = useState(null);
  const recordButtons = useRef({});
  const state = useApi('/api/escalations', auth, `${tick}-${ticketTick}`);
  const params = new URLSearchParams(rawSearch);
  const target = params.get('ticket');
  const highlight = flash || target || params.get('highlight');
  const wantsRecord = Boolean(target) && params.get('record') === '1';
  const rows = state.data?.rows;

  function leaveUrlWithout(...names) {
    const next = new URLSearchParams(rawSearch);
    names.forEach(name => next.delete(name));
    navigate(`/console/escalations${next.size ? `?${next}` : ''}`, {replace: true});
  }

  // Once: the record flag leaves the URL, so a refresh or a finished record does not open the space again.
  useEffect(() => {
    if (!wantsRecord || !rows) return;
    const row = rows.find(r => r.id === target);
    if (row && row.stage !== 'closed') {
      setError('');
      setDraft(newResponseDraft(row));
    } else {
      setError(`${target}: 이관 현황에서 응답을 기록할 수 없는 티켓입니다`);
    }
    leaveUrlWithout('record');
  }, [wantsRecord, rows, target]);

  useEffect(() => {
    if (!flash) return undefined;
    const timer = setTimeout(() => setFlash(null), FLASH_MS);
    return () => clearTimeout(timer);
  }, [flash]);

  const openId = useRef(null);
  openId.current = draft?.ticketId;
  const cancel = useCallback(() => {
    recordButtons.current[openId.current]?.focus();
    setDraft(null);
  }, []);
  const toggle = row => {
    setError('');
    setCloseDraft(null);
    setDraft(current => (current?.ticketId === row.id ? null : newResponseDraft(row)));
  };
  const change = patch => setDraft(current => ({...current, ...patch}));

  // CERT 완료 (escalated → closed): same close API and rules; only offered on this screen (P6-8 T-3).
  const [closeDraft, setCloseDraft] = useState(null), [closeBusy, setCloseBusy] = useState(false);
  const closeToggle = row => { setError(''); setDraft(null); setCloseDraft(c => (c?.ticketId === row.id ? null : {ticketId: row.id, reason: '', error: ''})); };
  const closeChange = patch => setCloseDraft(c => ({...c, ...patch}));
  async function closeSubmit() {
    const sent = closeDraft;
    if (!sent?.reason.trim()) return;
    setCloseBusy(true);
    try {
      await apiSend(`/api/tickets/${sent.ticketId}/close`, auth, 'POST', {reason: sent.reason.trim()});
      setCloseDraft(null);
      setFlash(sent.ticketId);
      showToast(`${sent.ticketId} CERT 완료`);
      leaveUrlWithout('ticket', 'highlight');
    } catch (err) {
      closeChange({error: err.message});
    } finally {
      setCloseBusy(false);
      ticketsChanged();
    }
  }

  async function submit() {
    const sent = draft;
    if (responseBlock(sent)) return;
    const kind = RESPONSE_KINDS[sent.kind];
    setBusy(true);
    try {
      await apiSend(`/api/tickets/${sent.ticketId}${kind.path}`, auth, 'POST', responseBody(sent));
      setDraft(null);
      setFlash(sent.ticketId);
      showToast(`${sent.ticketId} ${kind.toast}`);
      leaveUrlWithout('ticket', 'highlight');
    } catch (err) {
      change({error: err.message});
    } finally {
      setBusy(false);
      ticketsChanged();
    }
  }

  return (
    <>
      <Link className="panel-link back-link" to={'/console/tickets' + search}>← 티켓 목록</Link>
      {error && <div className="error" role="alert">{error}</div>}
      <Panel title="CERT 이관 현황" subtitle="이관 후 회신까지 · 시각은 KST">
        <Load state={state}>{d => (
          <>
            <div className="esc-summary">
              <div><small>회신 대기</small><b className="mono">{num(d.summary.waiting_reply)}건</b></div>
              <div><small>가장 오래된 대기</small><b className="mono">{d.summary.oldest_waiting_seconds == null ? '없음' : elapsedText(d.summary.oldest_waiting_seconds)}</b></div>
              <div><small>기준 {d.wait_minutes}분 초과</small><b className={'mono' + (d.summary.overdue ? ' overdue-text' : '')}>{num(d.summary.overdue)}건</b></div>
            </div>
            {d.stages.map(stage => {
              const stageRows = d.rows.filter(r => r.stage === stage);
              return (
                <section key={stage} className="esc-group">
                  <h3><span className="badge" style={{borderColor: ESCALATION_STAGES[stage].color, color: ESCALATION_STAGES[stage].color}}>{stage === 'closed' ? 'CERT 완료' : ESCALATION_STAGES[stage].label}</span><span className="mono muted">{num(stageRows.length)}</span>{stage === 'closed' && <small className="muted">최근 {d.recent_closed_days}일</small>}</h3>
                  {stageRows.length ? (
                    <div className="table-wrap">
                      <table className="event-table ticket-table esc-table">
                        <thead><tr>{COLUMNS.map(name => <th key={name}>{name}</th>)}</tr></thead>
                        <tbody>{stageRows.map(row => <Row key={row.id} row={row} highlighted={row.id === highlight} search={search} recordButton={el => { recordButtons.current[row.id] = el; }} draft={draft} busy={busy} onToggle={toggle} onChange={change} onSubmit={submit} onCancel={cancel} closeDraft={closeDraft} closeBusy={closeBusy} onCloseToggle={closeToggle} onCloseChange={closeChange} onCloseSubmit={closeSubmit} onCloseCancel={() => setCloseDraft(null)} />)}</tbody>
                      </table>
                    </div>
                  ) : <p className="empty small">없음</p>}
                </section>
              );
            })}
          </>
        )}</Load>
      </Panel>
    </>
  );
}
