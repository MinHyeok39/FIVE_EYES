import {useEffect, useState} from 'react';
import {Search} from 'lucide-react';
import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import {AttackBadge, SeverityBadge, StatusBadge, VerdictBadge} from '../components/TicketBadges';
import {useConsole} from '../lib/console';
import {navigate} from '../lib/router';
import {SEVERITIES, STAGES, STATUSES, VERDICTS, kstText, ticketHref} from '../lib/tickets';
import {useApi} from '../lib/useApi';

const PAGE = 50;
const ALL = 'all';

export default function TicketsPage() {
  const {auth, tick, ticketTick, rawSearch, search, ticketStats} = useConsole();
  const params = new URLSearchParams(rawSearch);
  const tab = STATUSES[params.get('status')] ? params.get('status') : ALL;
  const severity = SEVERITIES[params.get('severity')] ? params.get('severity') : '';
  const verdict = VERDICTS[params.get('verdict')] ? params.get('verdict') : '';
  const q = params.get('q') || '', offset = Math.max(0, Number(params.get('offset')) || 0);
  const [term, setTerm] = useState(q);
  useEffect(() => setTerm(q), [q]);

  const query = new URLSearchParams({limit: PAGE, offset});
  if (tab !== ALL) query.set('status', tab);
  if (severity) query.set('severity', severity);
  if (verdict) query.set('verdict', verdict);
  if (q) query.set('q', q);
  const list = useApi(`/api/tickets?${query}`, auth, `${tick}-${ticketTick}`);

  const change = patch => {
    const next = new URLSearchParams(rawSearch);
    next.delete('offset');
    Object.entries(patch).forEach(([k, v]) => { if (v && v !== ALL) next.set(k, v); else next.delete(k); });
    const text = next.toString();
    navigate('/console/tickets' + (text ? '?' + text : ''));
  };
  const counts = ticketStats.data?.by_status;
  const total = counts ? Object.values(counts).reduce((a, b) => a + b, 0) : null;

  return (
    <Panel title="관제 티켓" subtitle="최근 갱신순 · 시각은 KST">
      <div className="ticket-tabs" role="tablist" aria-label="티켓 상태">
        {[...STAGES.map(s => [s, STATUSES[s].label, counts?.[s]]), [ALL, '전체', total]].map(([id, label, count]) => (
          <button key={id} role="tab" aria-selected={tab === id} onClick={() => change({status: id})}>{label}{count != null && <span className="mono">{count}</span>}</button>
        ))}
        <Link className="tab-link" to={'/console/escalations' + search}>이관 현황{ticketStats.data?.escalations_waiting > 0 && <span className="mono">회신 대기 {ticketStats.data.escalations_waiting}</span>}</Link>
      </div>
      <form className="searchbar" onSubmit={e => { e.preventDefault(); change({q: term}); }}>
        <Search size={16} strokeWidth={1.5} />
        <input aria-label="티켓 검색" maxLength={200} value={term} onChange={e => setTerm(e.target.value)} placeholder="ID, 제목, 요약, 출발지 검색…" />
        <select aria-label="심각도" value={severity} onChange={e => change({severity: e.target.value})}>
          <option value="">모든 심각도</option>{Object.entries(SEVERITIES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </select>
        <select aria-label="판정" value={verdict} onChange={e => change({verdict: e.target.value})}>
          <option value="">모든 판정</option>{Object.entries(VERDICTS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </select>
        <button className="primary">검색</button>
      </form>
      <Load state={list}>{d => (d.rows.length ? (
        <div className="table-wrap">
          <table className="event-table ticket-table">
            <thead><tr><th>ID</th><th>제목</th><th>심각도</th><th>판정</th><th>공격 결과</th><th>상태</th><th>담당</th><th>출발지</th><th>생성</th><th>갱신</th></tr></thead>
            <tbody>{d.rows.map(t => (
              <tr key={t.id}>
                <td className="mono"><Link className="ticket-id" to={ticketHref(t.id, search)}>{t.id}</Link></td>
                <td className="ticket-title" title={t.title}>{t.title}</td>
                <td><SeverityBadge value={t.severity} /></td>
                <td><VerdictBadge value={t.verdict} /></td>
                <td><AttackBadge value={t.attack_success} /></td>
                <td><StatusBadge value={t.status} /></td>
                <td>{t.assignee || <span className="muted">—</span>}</td>
                <td className="mono">{t.primary_src || <span className="muted">—</span>}</td>
                <td className="mono">{kstText(t.created_at)}</td>
                <td className="mono">{kstText(t.updated_at)}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      ) : <p className="empty">조건에 맞는 티켓이 없습니다. 티켓은 이벤트 상세에서 만듭니다.</p>)}</Load>
      <div className="pagination">
        <small>{list.data ? `전체 ${list.data.total}건 · ${list.data.rows.length ? offset + 1 : 0}–${offset + list.data.rows.length}` : ''}</small>
        <button disabled={!offset} onClick={() => change({offset: String(Math.max(0, offset - PAGE))})}>이전</button>
        <button disabled={!list.data?.has_more} onClick={() => change({offset: String(offset + PAGE)})}>다음</button>
      </div>
    </Panel>
  );
}
