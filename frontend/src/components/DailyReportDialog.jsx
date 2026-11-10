import {Fragment, useEffect, useId, useMemo, useRef, useState} from 'react';
import {AlertTriangle, X} from 'lucide-react';
import ReportMenu from './ReportMenu';
import {api, apiDownloadPost} from '../api';
import {useConsole} from '../lib/console';
import {COMMENT_MAX, DAILY_PATH, TODAY_NOTE, changeDay, dailyBody, dailyFileName, dailyPreviewUrl, dateProblem, failedTables, levelLabel, reportDates} from '../lib/dailyReport';

const FOCUSABLE = 'button:not(:disabled), input:not(:disabled), textarea:not(:disabled), select:not(:disabled), a[href], [tabindex]:not([tabindex="-1"])';

function PreviewTable({table}) {
  return (
    <div className="daily-table">
      {table.caption && <h5>{table.caption}</h5>}
      {table.rows.length === 0 ? <p className="form-note">없음</p> : (
        <table className="compact">
          <thead><tr>{table.headers.map(h => <th key={h} scope="col">{h}</th>)}</tr></thead>
          <tbody>{table.rows.map((row, i) => <tr key={i}>{row.map((value, j) => <td key={j}>{value}</td>)}</tr>)}</tbody>
        </table>
      )}
    </div>
  );
}

/** Chapters 1 to 3 and the collection state, as the API gives them. Every value is shown as text, never as markup. */
export function ReportPreview({report}) {
  let chapter = null;
  return (
    <div className="daily-preview">
      <dl className="daily-header">{report.header.map(([name, value]) => <Fragment key={name}><dt>{name}</dt><dd>{value}</dd></Fragment>)}</dl>
      <h3>수집 상태</h3>
      <ul className="daily-lines">
        {report.collection.lines.map((line, i) => <li key={i} className={line.level}><b>{levelLabel(line.level)}</b> {line.text}</li>)}
      </ul>
      {report.collection.devices && <PreviewTable table={report.collection.devices} />}
      {report.sections.map(section => {
        const heading = section.chapter !== chapter && section.chapter !== section.title ? section.chapter : null;
        chapter = section.chapter;
        return (
          <section key={section.id} className="daily-section" aria-label={section.title}>
            {heading && <h3>{heading}</h3>}
            {section.chapter === section.title ? <h3>{section.title}</h3> : <h4>{section.title}</h4>}
            {section.failed && <p className="danger" role="note">{section.failed} — 이 표는 만들지 못했습니다.</p>}
            {section.tables.map((table, i) => <PreviewTable key={i} table={table} />)}
            {section.notes.length > 0 && <ul className="daily-notes">{section.notes.map((note, i) => <li key={i}>{note}</li>)}</ul>}
            {section.text.length > 0 && <p className="daily-text">{section.text.join(' ')}</p>}
          </section>
        );
      })}
    </div>
  );
}

/** draft ({day, comment}) lives in the layout, so closing the window by mistake keeps what was typed. */
export default function DailyReportDialog({draft, onDraft, onClose}) {
  const {auth} = useConsole();
  const dates = useMemo(() => reportDates(), []);
  const {day, comment} = draft;
  const [state, setState] = useState({loading: false, data: null, error: ''});
  const box = useRef(null), dateField = useRef(null), titleId = useId(), commentId = useId();
  const problem = dateProblem(day, dates);

  useEffect(() => { dateField.current?.focus(); }, []);
  useEffect(() => {
    if (problem) {
      setState({loading: false, data: null, error: ''});
      return undefined;
    }
    const control = new AbortController();
    setState({loading: true, data: null, error: ''});
    api(dailyPreviewUrl(day), auth, control.signal)
      .then(data => setState({loading: false, data, error: ''}))
      .catch(e => { if (e.name !== 'AbortError') setState({loading: false, data: null, error: e.message}); });
    return () => control.abort();
  }, [day, auth, problem]);

  function onKeyDown(e) {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'Tab') {
      // Focus stays inside the window while it is open.
      const all = [...box.current.querySelectorAll(FOCUSABLE)];
      if (!all.length) return;
      const first = all[0], last = all[all.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  }

  const download = format => apiDownloadPost(DAILY_PATH, auth, dailyBody(day, format, comment, state.data), dailyFileName(day, format));
  const failed = failedTables(state.data);
  return (
    <div className="modal-backdrop">
      <section ref={box} role="dialog" aria-modal="true" aria-labelledby={titleId} className="modal daily-report" onKeyDown={onKeyDown}>
        <div className="modal-head">
          <h2 id={titleId}>일일 관제 보고서</h2>
          <button aria-label="닫기" onClick={onClose}><X size={16} /></button>
        </div>
        <div className="daily-controls">
          <label className="field">대상일 (KST)
            <input ref={dateField} className="mono" type="date" value={day} min={dates.min} max={dates.max} onChange={e => onDraft(changeDay(draft, e.target.value))} />
          </label>
          <span className="form-note">기본값은 어제입니다. 하루는 00:00:00 ~ 23:59:59, 비교는 전일입니다.</span>
        </div>
        {day === dates.today && !problem && <p className="form-note today-note">{TODAY_NOTE}</p>}
        {problem && <p className="field-error" role="alert">{problem}</p>}
        {state.loading && <p className="form-note" role="status">미리보기를 만드는 중…</p>}
        {state.error && <div className="error" role="alert"><AlertTriangle size={16} />미리보기를 만들지 못했습니다: {state.error}</div>}
        {failed && <div className="error" role="alert"><AlertTriangle size={16} />{failed}</div>}
        {state.data && <ReportPreview report={state.data} />}
        <div className="daily-comment">
          <label htmlFor={commentId}>특이사항·관제 의견 (선택)</label>
          <textarea id={commentId} rows={4} maxLength={COMMENT_MAX} value={comment} onChange={e => onDraft({...draft, comment: e.target.value})} />
          <span className="form-note">{COMMENT_MAX - comment.length}자 남음 · 비워 두면 "특이사항 없음"으로 들어갑니다. 날짜를 바꾸면 비워집니다. 파일에만 들어가고 서버에 저장되지 않습니다.</span>
        </div>
        <div className="daily-actions">
          <span className="form-note">{state.data ? `보고서 ${state.data.id}` : '미리보기가 나오면 내려받을 수 있습니다.'}</span>
          <ReportMenu label="다운로드" name="일일 보고서 다운로드" menuName="일일 보고서 형식" disabled={!state.data} download={download} floating />
        </div>
      </section>
    </div>
  );
}
