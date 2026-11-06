import {useEffect, useRef} from 'react';
import {REPLY_TIME_LABEL, RESPONSE_KINDS, responseBlock} from '../lib/tickets';

/** CERT answers by mail or phone; the analyst writes down what came back. The page holds the values, so a refresh cannot lose them. */
export default function CertResponseForm({row, draft, busy, onChange, onSubmit, onCancel}) {
  const first = useRef(null);
  const kind = RESPONSE_KINDS[draft.kind];
  const block = responseBlock(draft);
  const recorded = Boolean(row[kind.recordedField]);
  useEffect(() => {
    first.current?.focus();
    // Set aside by a menu that closed on the same key.
    const onKey = e => { if (e.key === 'Escape' && !e.defaultPrevented) onCancel(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onCancel]);
  return (
    <form className="ticket-form cert-response" aria-label={`${row.id} 응답 기록`} onSubmit={e => { e.preventDefault(); if (!block && !busy) onSubmit(); }}>
      <div className="form-row">
        <label className="form-field">구분
          <select ref={first} value={draft.kind} onChange={e => onChange({kind: e.target.value, error: ''})}>
            {Object.entries(RESPONSE_KINDS).map(([key, value]) => <option key={key} value={key}>{value.label}</option>)}
          </select>
        </label>
        {draft.kind === 'ack' && (
          <>
            <label className="form-field">CERT 담당자<input required maxLength={64} value={draft.by} onChange={e => onChange({by: e.target.value})} /></label>
            <label className="form-field"><span>접수 시각 <span className="muted">KST</span></span><input type="datetime-local" value={draft.when} onChange={e => onChange({when: e.target.value, whenEdited: true})} /></label>
          </>
        )}
      </div>
      <label className="form-field"><span>내용 <span className="muted">{draft.kind === 'reply' ? '필수' : '선택'} · 메일 등으로 받은 내용을 요약</span></span>
        <textarea rows={3} required={draft.kind === 'reply'} maxLength={kind.maxLength} value={draft.text} onChange={e => onChange({text: e.target.value})} />
      </label>
      {draft.kind === 'reply' && <p className="form-note">실제 메일 수신 시각은 내용에 적어 주세요. {REPLY_TIME_LABEL}은 기록한 때의 서버 시각으로 저장됩니다.</p>}
      {recorded && <p className="form-note">이미 기록되어 있습니다. 다시 기록하면 덮어쓰며, 이전 내용은 이력에 남습니다.</p>}
      {block && <p className="form-note">{block}</p>}
      {draft.error && <p className="load-error" role="alert">{draft.error}</p>}
      <div className="form-actions">
        <button className="primary" disabled={Boolean(block) || busy}>{busy ? '기록 중…' : '기록'}</button>
        <button type="button" disabled={busy} onClick={onCancel}>취소</button>
      </div>
    </form>
  );
}
