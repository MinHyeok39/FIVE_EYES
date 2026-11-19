import {useMemo, useState} from 'react';
import {apiSend} from '../api';
import AssigneeField from './AssigneeField';
import {ROSTER_PATH, rosterOf} from '../lib/assignees';
import {useConsole} from '../lib/console';
import {navigate} from '../lib/router';
import {ticketHref} from '../lib/tickets';
import {MDR_SEVERITIES, mdrAlertErrors, mdrAlertPayload, mdrTicketSeverity, mdrTitleDefault} from '../lib/mdr';
import {useApi} from '../lib/useApi';

const emptyAlert = () => ({detected_at: '', host_name: '', vendor_severity: 'low', detection_name: '', file_sha256: '', console_url: '', note: ''});

/** The 2-2 fields of one analyst-entered detection. An error shows once its field is touched, or after a submit. */
function AlertFields({alert, set, touch, errors, touched, show}) {
  const bind = name => ({value: alert[name], onChange: e => { set(name, e.target.value); touch(name); }, onBlur: () => touch(name)});
  const err = name => ((touched.has(name) || show) && errors[name] ? <small className="field-error" role="alert">{errors[name]}</small> : null);
  return (
    <>
      <div className="form-row">
        <label className="form-field">탐지 시각 (KST)<input type="datetime-local" step="1" required {...bind('detected_at')} />{err('detected_at')}</label>
        <label className="form-field">단말 이름<input required maxLength={63} placeholder="예: TEST-PC01" {...bind('host_name')} />{err('host_name')}</label>
      </div>
      <div className="form-row">
        <label className="form-field">심각도(벤더)
          <select {...bind('vendor_severity')}>{Object.entries(MDR_SEVERITIES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select>
        </label>
      </div>
      <label className="form-field">탐지명 <span className="muted">콘솔의 Tactic &amp; Technique</span><input required maxLength={200} {...bind('detection_name')} />{err('detection_name')}</label>
      <label className="form-field">파일 SHA256 <span className="muted">선택</span><input className="mono" maxLength={64} {...bind('file_sha256')} />{err('file_sha256')}</label>
      <label className="form-field">콘솔 URL <span className="muted">선택 · Falcon 콘솔</span><input className="mono" maxLength={400} placeholder="https://falcon.us-2.crowdstrike.com/…" {...bind('console_url')} />{err('console_url')}</label>
      <label className="form-field">메모 <span className="muted">선택</span><textarea rows={2} maxLength={1000} {...bind('note')} />{err('note')}</label>
    </>
  );
}

/** The hint beside a disabled submit button: why it is disabled. */
function SubmitRow({busy, invalid, label, busyLabel, onCancel}) {
  return (
    <div className="form-actions">
      {invalid && <span className="form-hint">필수 항목을 입력하세요</span>}
      <button type="button" onClick={onCancel}>취소</button>
      <button className="primary" disabled={busy || invalid}>{busy ? busyLabel : label}</button>
    </div>
  );
}

/** A new MDR ticket. No event_key: the analyst's console entry is the detection. The backend verifies again. */
export function MdrTicketCreateForm({onCancel}) {
  const {auth, search, showToast, ticketsChanged} = useConsole();
  const [alert, setAlert] = useState(emptyAlert);
  const [touched, setTouched] = useState(() => new Set());
  const [title, setTitle] = useState(''), [titleEdited, setTitleEdited] = useState(false);
  const [severity, setSeverity] = useState(''), [severityEdited, setSeverityEdited] = useState(false);
  const [assignee, setAssignee] = useState('');
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [show, setShow] = useState(false);
  const roster = rosterOf(useApi(ROSTER_PATH, auth).data);  // D5: an assignee picked now comes from the roster (optional)

  const errors = useMemo(() => mdrAlertErrors(alert), [alert]);
  const titleValue = titleEdited ? title : mdrTitleDefault(alert.host_name, alert.detection_name);
  const severityValue = severityEdited ? severity : mdrTicketSeverity(alert.vendor_severity);
  const invalid = Object.keys(errors).length > 0 || !titleValue.trim();
  const set = (name, value) => setAlert(a => ({...a, [name]: value}));
  const touch = name => setTouched(t => (t.has(name) ? t : new Set(t).add(name)));

  async function submit(e) {
    e.preventDefault();
    setShow(true);
    if (invalid) return;
    setBusy(true);
    setError('');
    try {
      const made = await apiSend('/api/tickets/mdr', auth, 'POST',
        {title: titleValue, severity: severityValue, assignee, mdr_alerts: [mdrAlertPayload(alert)]});
      ticketsChanged();
      showToast(`MDR 티켓 ${made.ticket.id} 등록`);
      navigate(ticketHref(made.ticket.id, search));
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <form className="ticket-form mdr-form" onSubmit={submit}>
      <p className="form-note mdr-origin">MDR(SK쉴더스) · CrowdStrike Falcon</p>
      <label className="form-field">제목<input required maxLength={200} value={titleValue} onChange={e => { setTitleEdited(true); setTitle(e.target.value); }} /></label>
      <div className="form-row">
        <label className="form-field">심각도
          <select value={severityValue} onChange={e => { setSeverityEdited(true); setSeverity(e.target.value); }}>
            {['critical', 'high', 'medium', 'low'].map(k => <option key={k} value={k}>{MDR_SEVERITIES[k].label}</option>)}
          </select>
        </label>
        <AssigneeField roster={roster} value={assignee} onChange={setAssignee} />
      </div>
      <AlertFields alert={alert} set={set} touch={touch} errors={errors} touched={touched} show={show} />
      {error && <p className="load-error" role="alert">{error}</p>}
      <SubmitRow busy={busy} invalid={invalid} label="등록" busyLabel="등록 중…" onCancel={onCancel} />
    </form>
  );
}

/** Append one more MDR detection to an existing ticket. */
export function MdrAlertAddForm({ticketId, onDone, onCancel}) {
  const {auth, showToast} = useConsole();
  const [alert, setAlert] = useState(emptyAlert);
  const [touched, setTouched] = useState(() => new Set());
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [show, setShow] = useState(false);
  const errors = useMemo(() => mdrAlertErrors(alert), [alert]);
  const invalid = Object.keys(errors).length > 0;
  const set = (name, value) => setAlert(a => ({...a, [name]: value}));
  const touch = name => setTouched(t => (t.has(name) ? t : new Set(t).add(name)));

  async function submit(e) {
    e.preventDefault();
    setShow(true);
    if (invalid) return;
    setBusy(true);
    setError('');
    try {
      await apiSend(`/api/tickets/${ticketId}/mdr-alerts`, auth, 'POST', {mdr_alerts: [mdrAlertPayload(alert)]});
      showToast('단말 탐지 추가');
      onDone();
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <form className="ticket-form mdr-form" onSubmit={submit}>
      <h4>단말 탐지 추가 <span className="muted">Falcon 콘솔 기준</span></h4>
      <AlertFields alert={alert} set={set} touch={touch} errors={errors} touched={touched} show={show} />
      {error && <p className="load-error" role="alert">{error}</p>}
      <SubmitRow busy={busy} invalid={invalid} label="추가" busyLabel="추가 중…" onCancel={onCancel} />
    </form>
  );
}
