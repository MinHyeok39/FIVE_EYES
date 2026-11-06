import {useEffect, useRef, useState} from 'react';
import {apiDownload} from '../api';
import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import {SeverityBadge} from '../components/TicketBadges';
import {useConsole} from '../lib/console';
import {ESCALATION_STAGES, REPORT_FORMATS, elapsedText, kstText, reportName, reportUrl, ticketHref} from '../lib/tickets';
import {useApi} from '../lib/useApi';

function ReportButtons({id, onError, onDone}) {
  const {auth} = useConsole();
  const [busy, setBusy] = useState('');
  async function get(format) {
    setBusy(format.id);
    onError('');
    try {
      await apiDownload(reportUrl(id, format.id), auth, reportName(id, format.id));
      onDone();
    } catch {
      onError(`${id}: ${format.failure}`);
    } finally {
      setBusy('');
    }
  }
  return REPORT_FORMATS.map(format => (
    <button key={format.id} disabled={Boolean(busy)} aria-label={`${id} 이관 보고서 ${format.label} 받기`} onClick={() => get(format)}>{busy === format.id ? '생성 중…' : format.id.toUpperCase()}</button>
  ));
}

function requestText(row) {
  if (!row.requests_total) return '없음';
  return row.requests_open ? `처리 대기 ${row.requests_open}/${row.requests_total}` : `처리 완료 ${row.requests_total}건`;
}

function Row({row, highlighted, search, onError, onDone}) {
  const ref = useRef(null);
  useEffect(() => { if (highlighted) ref.current?.scrollIntoView({block: 'center'}); }, [highlighted]);
  return (
    <tr ref={ref} className={highlighted ? 'row-highlight' : undefined}>
      <td className="mono"><Link className="ticket-id" to={ticketHref(row.id, search)}>{row.id}</Link></td>
      <td className="ticket-title" title={row.title}>{row.title}</td>
      <td><SeverityBadge value={row.severity} /></td>
      <td className="mono">{kstText(row.escalated_at)}</td>
      <td className={'mono' + (row.overdue ? ' overdue' : '')} title={row.overdue ? `기준 ${row.wait_minutes}분 초과` : undefined}>{elapsedText(row.elapsed_seconds)}</td>
      <td>{row.cert_ack_at ? <span title={kstText(row.cert_ack_at)}>{row.cert_ack_by}</span> : <span className="muted">대기</span>}</td>
      <td>{row.cert_reply_at ? <span className="mono" title={kstText(row.cert_reply_at)}>수신</span> : <span className="muted">대기</span>}</td>
      <td>{row.requests_open ? <span className="overdue-text">{requestText(row)}</span> : requestText(row)}</td>
      <td className="report-cell"><ReportButtons id={row.id} onError={onError} onDone={onDone} /></td>
    </tr>
  );
}

export default function EscalationsPage() {
  const {auth, tick, ticketTick, rawSearch, search} = useConsole();
  const [version, setVersion] = useState(0), [error, setError] = useState('');
  const state = useApi('/api/escalations', auth, `${tick}-${ticketTick}-${version}`);
  const highlight = new URLSearchParams(rawSearch).get('highlight');
  return (
    <>
      <Link className="panel-link back-link" to={'/console/tickets' + search}>← 티켓 목록</Link>
      {error && <div className="error" role="alert">{error}</div>}
      <Panel title="CERT 이관 현황" subtitle="이관 후 회신까지 · 시각은 KST">
        <Load state={state}>{d => (
          <>
            <div className="esc-summary">
              <div><small>회신 대기</small><b className="mono">{d.summary.waiting_reply}건</b></div>
              <div><small>가장 오래된 대기</small><b className="mono">{d.summary.oldest_waiting_seconds == null ? '없음' : elapsedText(d.summary.oldest_waiting_seconds)}</b></div>
              <div><small>기준 {d.wait_minutes}분 초과</small><b className={'mono' + (d.summary.overdue ? ' overdue-text' : '')}>{d.summary.overdue}건</b></div>
            </div>
            {d.stages.map(stage => {
              const rows = d.rows.filter(r => r.stage === stage);
              return (
                <section key={stage} className="esc-group">
                  <h3><span className="badge" style={{borderColor: ESCALATION_STAGES[stage].color, color: ESCALATION_STAGES[stage].color}}>{ESCALATION_STAGES[stage].label}</span><span className="mono muted">{rows.length}</span>{stage === 'closed' && <small className="muted">최근 {d.recent_closed_days}일</small>}</h3>
                  {rows.length ? (
                    <div className="table-wrap">
                      <table className="event-table ticket-table esc-table">
                        <thead><tr><th>티켓 ID</th><th>제목</th><th>심각도</th><th>이관 시각</th><th>경과 시간</th><th>접수 확인</th><th>회신</th><th>차단 요청 처리</th><th>보고서</th></tr></thead>
                        <tbody>{rows.map(row => <Row key={row.id} row={row} highlighted={row.id === highlight} search={search} onError={setError} onDone={() => setVersion(v => v + 1)} />)}</tbody>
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
