import {useCallback, useEffect, useLayoutEffect, useRef, useState} from 'react';
import {apiDownload, apiSend} from '../api';
import {useConsole} from '../lib/console';
import {navigate} from '../lib/router';
import {certBadge, certCardMode, certGuide, certProgress, recordHref, reportName, reportUrl} from '../lib/tickets';
import Link from './Link';
import Panel from './Panel';
import ReportMenu from './ReportMenu';

/** Saves first, then makes the report, so the report shows the ticket as escalated. A failed report does not undo the escalation. */
function EscalateDialog({ticket, reason, setReason, onClose}) {
  const {auth, search, showToast, ticketsChanged} = useConsole();
  const [busy, setBusy] = useState(''), [error, setError] = useState('');
  const first = useRef(null);
  const blocked = Boolean(busy) || !reason.trim();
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
      await apiSend(`/api/tickets/${ticket.id}/escalate`, auth, 'POST', {reason: reason.trim()});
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
        <label className="form-field">이관 사유<textarea ref={first} rows={3} required maxLength={2000} disabled={Boolean(busy)} value={reason} onChange={e => setReason(e.target.value)} /></label>
        <div className="warning">이관 후에는 판정을 바꿀 수 없습니다.</div>
        {error && <p className="load-error" role="alert">{error}</p>}
        <div className="form-actions dialog-actions">
          <button className="primary" disabled={blocked} onClick={() => escalate('md')}>{busy === 'md' ? '처리 중…' : 'MD로 받고 이관'}</button>
          <button className="primary" disabled={blocked} onClick={() => escalate('pdf')}>{busy === 'pdf' ? '처리 중…' : 'PDF로 받고 이관'}</button>
          <button disabled={blocked} onClick={() => escalate(null)}>{busy === 'only' ? '처리 중…' : '이관만'}</button>
          <button disabled={Boolean(busy)} onClick={onClose}>취소</button>
        </div>
      </section>
    </div>
  );
}

function BeforeCard({ticket, rules, reload}) {
  const [reason, setReason] = useState(''), [confirming, setConfirming] = useState(false);
  const close = useCallback(() => setConfirming(false), []);
  const action = (
    <span className="cert-actions">
      <ReportMenu ticketId={ticket.id} onDownloaded={reload} />
      <button className="primary" disabled={Boolean(rules.escalateBlock)} onClick={() => setConfirming(true)}>CERT 이관</button>
    </span>
  );
  return (
    <Panel title="CERT 이관" action={action} className="cert-card">
      <p className="form-note">{certGuide(ticket)}</p>
      {ticket.escalated_at && <p className="form-note">이전 이관 기록은 타임라인을 참고하세요</p>}
      {confirming && <EscalateDialog ticket={ticket} reason={reason} setReason={setReason} onClose={close} />}
    </Panel>
  );
}

/** Two lines until asked. The button only appears when something is really hidden. */
function ClampedText({text}) {
  const box = useRef(null);
  const [open, setOpen] = useState(false), [long, setLong] = useState(false);
  useLayoutEffect(() => {
    if (open) return undefined;
    const measure = () => setLong(box.current.scrollHeight > box.current.clientHeight + 1);
    measure();
    window.addEventListener('resize', measure);
    return () => window.removeEventListener('resize', measure);
  }, [text, open]);
  return (
    <>
      <p ref={box} className={'ticket-text cert-reason' + (open ? '' : ' clamp-2')}>{text}</p>
      {(long || open) && <button type="button" className="text-button" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? '접기' : '더보기'}</button>}
    </>
  );
}

function AfterCard({ticket, escalation, reload}) {
  const {search} = useConsole();
  const badge = escalation && certBadge(escalation);
  const title = <>CERT 이관{badge && <span className="badge cert-badge" style={{borderColor: badge.color, color: badge.color}}>{badge.text}</span>}</>;
  return (
    <Panel title={title} action={<ReportMenu ticketId={ticket.id} onDownloaded={reload} />} className="cert-card">
      <ol className="cert-progress" aria-label="이관 진행">
        {certProgress(ticket).map(step => (
          <li key={step.key} className={step.done ? 'done' : ''}>
            <span aria-hidden="true">{step.done ? '●' : '○'}</span> {step.label}
            {step.time && <> <span className="mono" title={step.title}>{step.time}</span></>}
            {step.by && ` · ${step.by}`}
          </li>
        ))}
      </ol>
      <h3 className="ticket-sub">이관 사유</h3>
      <ClampedText text={ticket.escalation_reason || '—'} />
      {ticket.status === 'escalated' && <p className="cert-link"><Link className="panel-link" to={recordHref(ticket.id, search)}>이관 현황에서 응답 기록 →</Link></p>}
    </Panel>
  );
}

export default function CertCard({ticket, escalation, rules, reload}) {
  const mode = certCardMode(ticket);
  if (mode === 'after') return <AfterCard ticket={ticket} escalation={escalation} reload={reload} />;
  if (mode === 'before') return <BeforeCard ticket={ticket} rules={rules} reload={reload} />;
  return <Panel title="CERT 이관" action={<ReportMenu ticketId={ticket.id} onDownloaded={reload} />} className="cert-card"><p className="form-note">이관 없이 종결</p></Panel>;
}
