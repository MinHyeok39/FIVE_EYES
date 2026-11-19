import {useMemo, useState} from 'react';
import {apiSend} from '../api';
import AssigneeField from './AssigneeField';
import {ROSTER_PATH, rosterOf} from '../lib/assignees';
import {useConsole} from '../lib/console';
import {num} from '../lib/format';
import {navigate} from '../lib/router';
import {SEVERITIES, STATUSES, eventDefaults, ticketHref} from '../lib/tickets';
import {useApi} from '../lib/useApi';

/** The backend reads each event back from Splunk: only the keys are sent, never the event text. */
export function TicketCreateForm({rows, onCancel}) {
  const {auth, search, ticketsChanged} = useConsole();
  const first = useMemo(() => eventDefaults(rows[0]), [rows]);
  const [title, setTitle] = useState(first.title), [severity, setSeverity] = useState(first.severity);
  const [summary, setSummary] = useState(''), [assignee, setAssignee] = useState('');
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  const roster = rosterOf(useApi(ROSTER_PATH, auth).data);  // D5: an assignee picked now comes from the roster (optional)

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const made = await apiSend('/api/tickets', auth, 'POST', {event_keys: rows.map(r => r.event_key), title, severity, summary, assignee});
      ticketsChanged();
      navigate(ticketHref(made.ticket.id, search));
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <form className="ticket-form" onSubmit={submit}>
      <h3>티켓 생성 <span className="muted">근거 이벤트 {num(rows.length)}건</span></h3>
      <label className="form-field">제목<input required maxLength={200} value={title} onChange={e => setTitle(e.target.value)} /></label>
      <div className="form-row">
        <label className="form-field">심각도
          <select value={severity} onChange={e => setSeverity(e.target.value)}>{Object.entries(SEVERITIES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select>
        </label>
        <AssigneeField roster={roster} value={assignee} onChange={setAssignee} />
      </div>
      <p className="form-note">출발지 <span className="mono">{first.src || '—'}</span>{first.label && ` · ${first.label}`} (첫 이벤트 기준)</p>
      <label className="form-field">요약<textarea rows={3} maxLength={2000} value={summary} onChange={e => setSummary(e.target.value)} /></label>
      {error && <p className="load-error" role="alert">{error}</p>}
      <div className="form-actions">
        <button type="button" onClick={onCancel}>취소</button>
        <button className="primary" disabled={busy || !title.trim()}>{busy ? 'Splunk에서 근거 확인 중…' : '티켓 생성'}</button>
      </div>
    </form>
  );
}

export function TicketAttachForm({rows, onCancel}) {
  const {auth, search, ticketsChanged} = useConsole();
  const list = useApi('/api/tickets?limit=100', auth);
  const open = useMemo(() => (list.data?.rows || []).filter(t => t.status !== 'closed'), [list.data]);
  const [chosen, setChosen] = useState(''), [busy, setBusy] = useState(false), [error, setError] = useState('');
  const target = chosen || open[0]?.id || '';

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await apiSend(`/api/tickets/${target}/events`, auth, 'POST', {event_keys: rows.map(r => r.event_key)});
      ticketsChanged();
      navigate(ticketHref(target, search));
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <form className="ticket-form" onSubmit={submit}>
      <h3>기존 티켓에 추가 <span className="muted">근거 이벤트 {num(rows.length)}건</span></h3>
      {list.error && <p className="load-error" role="alert">티켓 목록 조회 실패: {list.error}</p>}
      {list.data && !open.length && <p className="empty small">열린 티켓이 없습니다.</p>}
      {open.length > 0 && (
        <label className="form-field">열린 티켓
          <select value={target} onChange={e => setChosen(e.target.value)}>
            {open.map(t => <option key={t.id} value={t.id}>{t.id} · {STATUSES[t.status]?.label} · {t.title}</option>)}
          </select>
        </label>
      )}
      {error && <p className="load-error" role="alert">{error}</p>}
      <div className="form-actions">
        <button type="button" onClick={onCancel}>취소</button>
        <button className="primary" disabled={busy || !target}>{busy ? 'Splunk에서 근거 확인 중…' : '근거 추가'}</button>
      </div>
    </form>
  );
}
