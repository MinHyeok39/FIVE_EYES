import {useState} from 'react';
import Panel from './Panel';
import {MdrAlertAddForm} from './MdrForm';
import {useConsole} from '../lib/console';
import {kstText} from '../lib/tickets';
import {MDR_SEVERITIES, shortSha} from '../lib/mdr';

function copySha(sha, showToast) {
  const done = () => showToast('SHA256 복사됨');
  const fail = () => showToast('복사하지 못했습니다', 'warn');
  try {
    navigator.clipboard?.writeText(sha).then(done, fail) ?? fail();
  } catch {
    fail();
  }
}

/** The endpoint-detection card: same place and shape as the evidence card, but marked analyst-entered and unverified. */
export default function MdrCard({ticketId, alerts, editable, reload}) {
  const {showToast} = useConsole();
  const [adding, setAdding] = useState(false);
  return (
    <Panel title="단말 탐지(MDR)" subtitle="담당자 입력 · Falcon 콘솔 기준">
      {alerts.length ? (
        <div className="table-wrap">
          <table className="event-table mdr-table">
            <thead><tr><th>탐지 시각</th><th>단말</th><th>심각도</th><th>탐지명</th><th>SHA256</th><th>콘솔</th></tr></thead>
            <tbody>
              {alerts.map(a => (
                <tr key={a.id}>
                  <td className="mono">{kstText(a.detected_at)}</td>
                  <td>{a.host_name}</td>
                  <td>{MDR_SEVERITIES[a.vendor_severity]?.label || a.vendor_severity}</td>
                  <td className="mdr-detection" title={a.detection_name}>{a.detection_name}</td>
                  <td>{a.file_sha256
                    ? <button type="button" className="mono sha-copy" title="누르면 전체 복사" onClick={() => copySha(a.file_sha256, showToast)}>{shortSha(a.file_sha256)}…</button>
                    : <span className="muted">—</span>}</td>
                  <td>{a.console_url
                    ? <a href={a.console_url} target="_blank" rel="noopener noreferrer">콘솔</a>
                    : <span className="muted">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <p className="empty small">등록된 단말 탐지가 없습니다.</p>}
      {editable && (adding
        ? <div className="mdr-card-form"><MdrAlertAddForm ticketId={ticketId} onDone={() => { setAdding(false); reload(); }} onCancel={() => setAdding(false)} /></div>
        : <div className="form-actions mdr-add"><button onClick={() => setAdding(true)}>+ MDR 탐지 추가</button></div>)}
    </Panel>
  );
}
