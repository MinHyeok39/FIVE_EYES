import {ArrowUpRight} from 'lucide-react';
import AiRiskCell, {AiColumnHead} from './AiRiskCell';
import {EventAction, EventFlags} from './Badges';
import {ENGINES, stamp} from '../lib/format';

export const realValue = v => (v && v !== '-' ? v : '');

export function SourceCell({row}) {
  if (row.actor) {
    return <span title={`기록상 출발지 ${row.actor.server}. 서버 응답을 보고 반응한 경보입니다.`}><span className="mono">{row.actor.ip}</span> <span className="muted">{row.actor.label}</span></span>;
  }
  const ip = realValue(row.n_src) || realValue(row.src_ip);
  return (
    <span title={row.estimate ? row.estimate.basis : undefined}>
      <span className="mono">{ip || '—'}</span>{' '}
      <span className="muted">{row.estimate ? row.estimate.label : row.src_label}</span>
    </span>
  );
}

/** A reply alert is drawn the way the traffic really went: actor to server. */
export const targetOf = row => (row.actor ? row.actor.server : realValue(row.n_dst)) || '—';

// Apache 접근 로그에는 목적지 포트가 없다. Victim 웹은 pfSense가 넘겨주는 80/http 하나라, 웹 행의 서비스 칸에는 그것을 적는다.
export const WEB_PORT = '80', WEB_SERVICE = 'http';

export function PortService({row}) {
  const web = !row.actor && row.index === 'fiveeyes_web';
  const port = row.actor ? row.actor.port : realValue(row.n_dport) || (web ? WEB_PORT : null);
  const service = row.actor ? row.actor.service : row.service || (web ? WEB_SERVICE : null);
  if (!port) return <span className="muted">—</span>;
  return <><span className="mono">{port}</span>{service && <span className="muted"> {service}</span>}</>;
}

/** Dashboard variant: the seven columns of the mockup's live log. */
function CompactTable({rows, onDetail}) {
  return (
    <div className="table-wrap">
      <table className="event-table">
        <thead><tr><th>시간</th><th>출발지</th><th>목적지</th><th>서비스</th><th>계층</th><th>동작</th><th>시그니처/요약</th><th><span className="sr-only">상세</span></th></tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              <td className="mono">{stamp(r._time)}</td>
              <td className="ellipsis-cell wide" ><SourceCell row={r} /></td>
              <td className="mono">{targetOf(r)}</td>
              <td><PortService row={r} /></td>
              <td>{r.layer || '—'}</td>
              <td><EventAction row={r} /></td>
              <td className="summary narrow" title={r.summary}><EventFlags row={r} /> {r.signature || r.summary}</td>
              <td><button aria-label="이벤트 상세 보기" onClick={() => onDetail(r)}><ArrowUpRight size={14} strokeWidth={1.5} /></button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Columns from the v2 directive 5-8. The original log line appears only in the detail view.
 * ai (useWebRisk): the AI 위험도 column before 시그니처/요약, full table only, only with web rows (E7). Without it the table is unchanged. */
export default function EventTable({rows, isCross, onDetail, compact, selection, ai}) {
  if (compact) return <CompactTable rows={rows} onDetail={onDetail} />;
  return (
    <div className="table-wrap">
      <table className="event-table">
        <thead><tr>{selection && <th><span className="sr-only">선택</span></th>}<th>시간</th><th>소스(계층)</th><th>인터페이스</th><th>출발지</th><th>목적지</th><th>포트/서비스</th><th>프로토콜</th><th>동작</th><th>엔진</th><th>유형</th>{ai && <AiColumnHead meta={ai.meta} state={ai.state} items={ai.items} />}<th>시그니처/요약</th><th><span className="sr-only">상세</span></th></tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {selection && (
                <td className="select-cell">
                  <input type="checkbox" aria-label="티켓 근거로 선택" disabled={!r.event_key || (selection.full && !selection.has(r))} checked={selection.has(r)} onChange={() => selection.toggle(r)} />
                </td>
              )}
              <td className="mono">{stamp(r._time)}</td>
              <td>{r.layer || '—'}</td>
              <td>{r.iface_label || <span className="muted">—</span>}</td>
              <td><SourceCell row={r} /></td>
              <td className="mono">{targetOf(r)}</td>
              <td><PortService row={r} /></td>
              <td className="mono">{realValue(r.n_proto) || <span className="muted">—</span>}</td>
              <td><EventAction row={r} /></td>
              <td>{ENGINES[r.engine]?.[0].split(' ')[0] || <span className="muted">—</span>}</td>
              <td>{realValue(r.threat_type) || <span className="muted">—</span>}</td>
              {ai && <AiRiskCell row={r} items={ai.items} meta={ai.meta} loading={ai.loading} />}
              <td className="summary" title={r.summary}>{isCross?.(r) && <span className="badge cross">양쪽 탐지</span>} <EventFlags row={r} /> {r.summary}</td>
              <td><button aria-label="이벤트 상세 보기" onClick={() => onDetail(r)}><ArrowUpRight size={14} strokeWidth={1.5} /></button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
