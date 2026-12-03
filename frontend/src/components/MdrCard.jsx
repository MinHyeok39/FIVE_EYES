import {useState} from 'react';
import {api} from '../api';
import Panel from './Panel';
import {MdrAlertAddForm} from './MdrForm';
import {useConsole} from '../lib/console';
import {kstText} from '../lib/tickets';
import {MDR_SEVERITIES, shortSha} from '../lib/mdr';
import {blockedLabel, detectionLabel, isBlocked, reconcileText, reconcileTone, sevLabel} from '../lib/mdrDetections';

function copySha(sha, showToast) {
  const done = () => showToast('SHA256 복사됨');
  const fail = () => showToast('복사하지 못했습니다', 'warn');
  try {
    navigator.clipboard?.writeText(sha).then(done, fail) ?? fail();
  } catch {
    fail();
  }
}

function ShaCell({sha, showToast}) {
  if (!sha) return <span className="muted">—</span>;
  return <button type="button" className="mono sha-copy" title="누르면 전체 복사" onClick={() => copySha(sha, showToast)}>{shortSha(sha)}…</button>;
}

/** 시스템 확인(Splunk) 단말 탐지: 수집기가 적재한 fiveeyes_mdr에서 서버가 재조회해 저장한 행. */
function VerifiedTable({rows, showToast}) {
  return (
    <div className="table-wrap">
      <table className="event-table mdr-table">
        <thead><tr><th>탐지 시각</th><th>단말</th><th>심각도</th><th>전술</th><th>기법</th><th>탐지명</th><th>차단</th><th>SHA256</th></tr></thead>
        <tbody>
          {rows.map(e => {
            const d = e.detail || {};
            return (
              <tr key={e.event_key}>
                <td className="mono">{kstText(e.event_time)}</td>
                <td>{d.hostname || <span className="muted">—</span>}</td>
                <td>{sevLabel(d.severity_name)}</td>
                <td>{d.tactic || <span className="muted">—</span>}</td>
                <td className="mono">{d.technique_id || <span className="muted">—</span>}</td>
                <td className="mdr-detection" title={`${detectionLabel(d)} (${d.detection_name || ''})`}>
                  {detectionLabel(d)}{d.detection_name && <small className="mdr-detection-sub">{d.detection_name}</small>}
                </td>
                <td>{isBlocked(d.blocked, d.pattern_disposition) ? '차단' : <span className="muted">{blockedLabel(d.blocked, d.pattern_disposition)}</span>}</td>
                <td><ShaCell sha={d.file_sha256} showToast={showToast} /></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** 담당자 입력 단말 탐지: 시스템 검증 안 됨. [근거 재확인] 결과를 행마다 표시. */
function ManualTable({alerts, recon, showToast}) {
  return (
    <div className="table-wrap">
      <table className="event-table mdr-table">
        <thead><tr><th>탐지 시각</th><th>단말</th><th>심각도</th><th>탐지명</th><th>SHA256</th><th>콘솔</th><th>근거 재확인</th></tr></thead>
        <tbody>
          {alerts.map(a => {
            const r = recon?.byId?.[a.id];
            return (
              <tr key={a.id}>
                <td className="mono">{kstText(a.detected_at)}</td>
                <td>{a.host_name}</td>
                <td>{MDR_SEVERITIES[a.vendor_severity]?.label || a.vendor_severity}</td>
                <td className="mdr-detection" title={a.detection_name}>{a.detection_name}</td>
                <td><ShaCell sha={a.file_sha256} showToast={showToast} /></td>
                <td>{a.console_url
                  ? <a href={a.console_url} target="_blank" rel="noopener noreferrer">콘솔</a>
                  : <span className="muted">—</span>}</td>
                <td>{recon?.loading ? <span className="muted">확인 중…</span>
                  : r ? <span className={'mdr-recon ' + reconcileTone(r.verdict)}>{reconcileText(r)}</span>
                  : <span className="muted">—</span>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** 단말 탐지(MDR) 카드. 시스템 확인(Splunk)과 담당자 입력을 배지로 나눠 보여 준다. */
export default function MdrCard({ticketId, detections = [], alerts, editable, reload}) {
  const {showToast, auth} = useConsole();
  const [adding, setAdding] = useState(false);
  const [recon, setRecon] = useState(null);

  async function reconcile() {
    setRecon({loading: true});
    try {
      const res = await api(`/api/tickets/${ticketId}/mdr-reconcile`, auth);
      setRecon({byId: Object.fromEntries(res.results.map(r => [r.id, r])), note: res.window_note});
    } catch (err) {
      setRecon(null);
      showToast('근거 재확인 실패: ' + err.message, 'warn');
    }
  }

  return (
    <Panel title="단말 탐지(MDR)" subtitle="CrowdStrike Falcon">
      <div className="mdr-section">
        <div className="mdr-section-head">
          <span className="mdr-origin-badge verified">시스템 확인(Splunk)</span>
          <small className="muted">수집기가 적재한 fiveeyes_mdr에서 서버가 재조회</small>
        </div>
        {detections.length ? <VerifiedTable rows={detections} showToast={showToast} />
          : <p className="empty small">시스템 확인 단말 탐지가 없습니다. 탐색 화면에서 추가하세요.</p>}
      </div>

      <div className="mdr-section">
        <div className="mdr-section-head">
          <span className="mdr-origin-badge manual">담당자 입력 · 시스템 검증 안 됨</span>
          <small className="muted">Falcon 콘솔 기준</small>
          {alerts.length > 0 && <button type="button" className="mdr-recon-btn" disabled={recon?.loading} onClick={reconcile}>근거 재확인</button>}
        </div>
        {recon?.note && <p className="form-hint mdr-recon-note">{recon.note} (범위를 지나면 "없음"이 될 수 있습니다)</p>}
        {alerts.length ? <ManualTable alerts={alerts} recon={recon} showToast={showToast} />
          : <p className="empty small">등록된 단말 탐지가 없습니다.</p>}
      </div>

      {editable && (adding
        ? <div className="mdr-card-form"><MdrAlertAddForm ticketId={ticketId} onDone={() => { setAdding(false); reload(); }} onCancel={() => setAdding(false)} /></div>
        : <div className="form-actions mdr-add"><button onClick={() => setAdding(true)}>+ MDR 탐지 추가(담당자 입력)</button></div>)}
    </Panel>
  );
}
