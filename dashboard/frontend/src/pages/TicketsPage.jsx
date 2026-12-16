import {useEffect, useState} from 'react';
import {Search, X} from 'lucide-react';
import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import {MdrTicketCreateForm} from '../components/MdrForm';
import {AttackBadge, SeverityBadge, SourceBadge, StatusBadge, VerdictBadge} from '../components/TicketBadges';
import {useConsole} from '../lib/console';
import {num} from '../lib/format';
import {navigate} from '../lib/router';
import {SEVERITIES, STATUSES, VERDICTS, kstText, listStatus, socDuration, ticketHref} from '../lib/tickets';
import {SOURCES, sourceOrigin} from '../lib/mdr';
import {useApi} from '../lib/useApi';

const PAGE = 50;
const ALL = 'all';
// P6-8 tabs. Status tabs filter by status; the 이관·종결 tabs filter by 관제 종결 구분(soc_kind): CERT 이관 holds every
// escalated ticket (CERT 완료 포함), 종결 holds tickets closed without escalation.
const STATUS_TABS = ['new', 'investigating', 'response_requested'];
const TABS = [...STATUS_TABS.map(s => [s, STATUSES[s].label, {status: s}]),
  ['cert', STATUSES.escalated.label, {soc_kind: 'escalated'}], ['soc_closed', STATUSES.closed.label, {soc_kind: 'closed'}],
  [ALL, '전체', {}]];

export default function TicketsPage() {
  const {auth, tick, ticketTick, rawSearch, search, ticketStats} = useConsole();
  const params = new URLSearchParams(rawSearch);
  const statusParam = STATUS_TABS.includes(params.get('status')) ? params.get('status') : '';
  const socKind = params.get('soc_kind') === 'escalated' || params.get('soc_kind') === 'closed' ? params.get('soc_kind') : '';
  const tab = statusParam || (socKind === 'escalated' ? 'cert' : socKind === 'closed' ? 'soc_closed' : ALL);
  const severity = SEVERITIES[params.get('severity')] ? params.get('severity') : '';
  const verdict = VERDICTS[params.get('verdict')] ? params.get('verdict') : '';
  const source = SOURCES[params.get('source')] ? params.get('source') : '';
  const q = params.get('q') || '', offset = Math.max(0, Number(params.get('offset')) || 0);
  const [term, setTerm] = useState(q);
  const [register, setRegister] = useState(false);
  useEffect(() => setTerm(q), [q]);

  const query = new URLSearchParams({limit: PAGE, offset});
  if (statusParam) query.set('status', statusParam);
  if (socKind) query.set('soc_kind', socKind);
  if (severity) query.set('severity', severity);
  if (verdict) query.set('verdict', verdict);
  if (source) query.set('source', source);
  if (q) query.set('q', q);
  const list = useApi(`/api/tickets?${query}`, auth, `${tick}-${ticketTick}`);

  const change = patch => {
    const next = new URLSearchParams(rawSearch);
    next.delete('offset');
    Object.entries(patch).forEach(([k, v]) => { if (v && v !== ALL) next.set(k, v); else next.delete(k); });
    const text = next.toString();
    navigate('/console/tickets' + (text ? '?' + text : ''));
  };
  // A tab sets its own filter key and clears the other, so status and soc_kind never stack.
  const pickTab = sel => change({status: '', soc_kind: '', ...sel});
  const counts = ticketStats.data?.by_status;
  const socKindCounts = ticketStats.data?.soc_by_kind;
  const total = counts ? Object.values(counts).reduce((a, b) => a + b, 0) : null;
  // Status tabs count by status; the 이관·종결 tabs count by 관제 종결 구분(soc_by_kind), the same number as their filter.
  const tabCount = id => (STATUS_TABS.includes(id) ? counts?.[id] : id === 'cert' ? socKindCounts?.escalated : id === 'soc_closed' ? socKindCounts?.closed : id === ALL ? total : null);

  return (
    <Panel title="관제 티켓" subtitle="최근 갱신순 · 시각은 KST"
           action={<button className="primary" onClick={() => setRegister(true)}>+ MDR 탐지 등록</button>}>
      <div className="ticket-tabs" role="tablist" aria-label="티켓 상태">
        {TABS.map(([id, label, sel]) => {
          const count = tabCount(id);
          return <button key={id} role="tab" aria-selected={tab === id} onClick={() => pickTab(sel)}>{label}{count != null && <span className="mono">{num(count)}</span>}</button>;
        })}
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
        <select aria-label="출처" value={source} onChange={e => change({source: e.target.value})}>
          <option value="">모든 출처</option>{Object.entries(SOURCES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </select>
        <button className="primary">검색</button>
      </form>
      <Load state={list}>{d => (d.rows.length ? (
        <div className="table-wrap">
          <table className="event-table ticket-table">
            <thead><tr><th>ID</th><th>제목</th><th>심각도</th><th>판정</th><th className="col-attack">공격 결과</th><th>상태</th><th>담당</th><th>출발지</th><th>접수</th><th>종결</th><th>소요 시간</th></tr></thead>
            <tbody>{d.rows.map(t => {
              const origin = sourceOrigin(t);
              return (
              <tr key={t.id}>
                <td className="mono"><Link className="ticket-id" to={ticketHref(t.id, search)}>{t.id}</Link></td>
                <td className="ticket-title" title={t.title}>{t.source === 'mdr' && <SourceBadge value="mdr" />}{t.title}</td>
                <td><SeverityBadge value={t.severity} /></td>
                <td><VerdictBadge value={t.verdict} /></td>
                <td className="col-attack"><AttackBadge value={t.attack_success} /></td>
                <td><StatusBadge value={listStatus(t)} />{t.soc_close_kind === 'escalated' && t.open_response_requests > 0 && <span className="muted sub-tag"> 대응 요청 대기</span>}</td>
                <td>{t.assignee || <span className="muted">—</span>}</td>
                <td className={origin.mono ? 'mono' : undefined}>{origin.text}</td>
                <td className="mono">{kstText(t.created_at)}</td>
                <td className="mono">{t.soc_closed_at ? kstText(t.soc_closed_at) : <span className="muted">—</span>}</td>
                <td className="mono">{t.soc_duration_sec != null ? socDuration(t.soc_duration_sec) : <span className="muted">—</span>}{t.soc_reopened && <span className="muted sub-tag">재개</span>}</td>
              </tr>
            );})}</tbody>
          </table>
        </div>
      ) : <p className="empty">조건에 맞는 티켓이 없습니다. 네트워크 티켓은 이벤트 상세에서, 단말 탐지(MDR)는 위 버튼으로 만듭니다.</p>)}</Load>
      <div className="pagination">
        <small>{list.data ? `전체 ${num(list.data.total)}건 · ${num(list.data.rows.length ? offset + 1 : 0)}–${num(offset + list.data.rows.length)}` : ''}</small>
        <button disabled={!offset} onClick={() => change({offset: String(Math.max(0, offset - PAGE))})}>이전</button>
        <button disabled={!list.data?.has_more} onClick={() => change({offset: String(offset + PAGE)})}>다음</button>
      </div>
      {register && (
        <div className="modal-backdrop" onClick={() => setRegister(false)}>
          <section role="dialog" aria-modal="true" aria-label="MDR 탐지 등록" className="modal ticket-modal" onClick={e => e.stopPropagation()}>
            <div className="modal-head"><h2>MDR 탐지 등록</h2><button aria-label="닫기" onClick={() => setRegister(false)}><X size={16} /></button></div>
            <MdrTicketCreateForm onCancel={() => setRegister(false)} />
          </section>
        </div>
      )}
    </Panel>
  );
}
