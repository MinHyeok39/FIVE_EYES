import {ROSTER_BROKEN, ROSTER_MISSING, assigneeOptions} from '../lib/assignees';
import '../styles/tickets.css';

/** D5: the assignee is picked from the roster. With no roster yet (or while it loads) it stays a text box as before. */
export default function AssigneeField({roster, value, onChange, disabled = false, required = false, label = '담당', id}) {
  if (!roster || !roster.configured || roster.error) {
    const note = !roster ? '' : roster.error ? ROSTER_BROKEN : ROSTER_MISSING;
    return (
      <label className="form-field">{label}
        <input id={id} disabled={disabled} required={required} maxLength={64} value={value} onChange={e => onChange(e.target.value)} placeholder={required ? '이름' : '이름 (선택)'} />
        {note && <small className="form-hint assignee-note">{note}</small>}
      </label>
    );
  }
  return (
    <label className="form-field">{label}
      <select id={id} aria-label={label} disabled={disabled} required={required} value={(value || '').trim()} onChange={e => onChange(e.target.value)}>
        {assigneeOptions(roster, value).map(o => <option key={o.value || '-'} value={o.value} disabled={o.value === '' && required}>{o.label}</option>)}
      </select>
    </label>
  );
}
