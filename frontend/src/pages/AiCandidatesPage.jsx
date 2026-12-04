import React, {useState} from 'react';
import {Download} from 'lucide-react';
import Panel from '../components/Panel';
import Link from '../components/Link';
import {apiDownload} from '../api';
import {useConsole} from '../lib/console';
import {useApi} from '../lib/useApi';
import {CANDIDATE_KINDS, CANDIDATE_NOTE, IDS_COLUMN, PENDING_NOTE, candidateTab, cleanText, idsColumnTip} from '../lib/ml';
import {num, stamp} from '../lib/format';
import {AI_MENU} from '../lib/menu';

// AI 후보 목록(E4): 사람이 판정한 AI 미탐 의심 티켓에서 자동으로 모인다. DB만 읽는다(Splunk 0회). 학습에 자동으로 쓰지 않는다.
// 요청은 채점기가 가린 경로·쿼리(민감 파라미터 ***)만 보여 준다. 원본 로그는 싣지 않는다.

const IDS_TEXT = {none: '없음', found: '있음', pending: '확인 중', unknown: '확인 불가'};

export function CandidateTable({rows, emptyText = '아직 후보가 없습니다.'}) {
  if (!rows?.length) return <p className="muted">{emptyText}</p>;
  return (
    <div className="table-wrap">
      <table className="event-table">
        <thead><tr><th>티켓</th><th>상태</th><th>시각</th><th>출발지</th><th>요청(가린 값)</th><th>근거(참고용)</th><th title={idsColumnTip()}>{IDS_COLUMN}</th><th>담당</th></tr></thead>
        <tbody>
          {rows.map(r => (
            <tr key={`${r.ticket_id}-${r.event_key}`}>
              <td className="mono"><Link to={`/console/tickets/${r.ticket_id}`}>{r.ticket_id}</Link></td>
              <td>{cleanText(r.status_label || r.status)}</td>
              <td className="mono">{stamp(r.event_time_epoch)}</td>
              <td className="mono">{cleanText(r.src)}</td>
              <td className="ellipsis-cell wide" title={cleanText(`${r.path || ''}${r.query ? '?' + r.query : ''}`)}>{cleanText(`${r.method || ''} ${r.path || ''}${r.query ? '?' + r.query : ''}`.trim(), 80)}</td>
              <td>{(r.evidence || []).map(e => cleanText(e, 30)).join(' · ') || '—'}</td>
              <td>{IDS_TEXT[r.ids_state] || '—'}{r.ids_state === 'found' && r.ids_count != null ? ` ${r.ids_count}건` : ''}</td>
              <td>{cleanText(r.assignee) || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function AiCandidatesPage() {
  const {auth, tick, rawSearch} = useConsole();
  const [kind, setKind] = useState(() => candidateTab(rawSearch));
  const [failure, setFailure] = useState('');
  // DB만 읽는다. 위쪽 필터(기간·출발지)는 후보 목록에 쓰지 않으므로 useData가 아니라 useApi.
  const view = useApi(`/api/ml/candidates?kind=${kind}&format=json`, auth, tick);
  const download = async () => {
    setFailure('');
    try {
      await apiDownload(`/api/ml/candidates?kind=${kind}&format=csv`, auth, `ai-candidates-${kind}.csv`);
    } catch (error) {
      setFailure(error.message);
    }
  };
  const rows = view.data?.rows || [];
  return (
    <Panel title={AI_MENU[2]} subtitle={CANDIDATE_NOTE}>
      <div className="range-group" role="group" aria-label="후보 종류">
        {Object.entries(CANDIDATE_KINDS).map(([k, label]) => <button key={k} type="button" aria-pressed={k === kind} onClick={() => setKind(k)}>{label}</button>)}
        <button type="button" onClick={download} disabled={!rows.length}><Download size={14} /> CSV 내보내기</button>
      </div>
      {kind === 'pending' && <p className="form-note">{PENDING_NOTE}</p>}
      {failure && <p className="error" role="alert">CSV를 내려받지 못했습니다: {failure}</p>}
      {view.error ? <p className="error" role="alert">후보 목록을 읽지 못했습니다: {view.error}</p> : <CandidateTable rows={rows} emptyText={kind === 'pending' ? '판정 대기 티켓이 없습니다.' : undefined} />}
      {view.data?.has_more && <p className="form-note">최근에 바뀐 티켓부터 {num(rows.length)}행만 보입니다(CSV도 같은 행).</p>}
    </Panel>
  );
}
