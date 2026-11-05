import {ArrowUpRight, Search} from 'lucide-react';
import Panel from './Panel';
import {ActionBadge, EngineBadge} from './Badges';
import {date, flow, names, sidLabel} from '../lib/format';

export default function EventExplorer({events, term, onTerm, onSearch, source, onSource, offset, onOffset, isCross, onDetail}) {
  return (
    <Panel title="이벤트 탐색" subtitle="최신순">
      <form className="searchbar" onSubmit={e => { e.preventDefault(); onSearch(); }}>
        <Search size={18} />
        <input aria-label="원본 로그 검색" maxLength={200} value={term} onChange={e => onTerm(e.target.value)} placeholder="IP, SID, URL 등 원본 로그 문자열 검색…" />
        <select aria-label="로그 소스" value={source} onChange={e => onSource(e.target.value)}>
          <option value="all">모든 소스</option>
          {Object.entries(names).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <button className="primary">검색</button>
      </form>
      <div className="table-wrap">
        <table>
          <thead><tr><th>시간</th><th>소스</th><th>호스트</th><th>분류</th><th>출발지 → 목적지:포트</th><th>이벤트 요약</th><th>상세</th></tr></thead>
          <tbody>
            {events?.rows.map((r, i) => (
              <tr key={i}>
                <td className="mono">{date(r._time)}</td>
                <td>{names[r.index]}</td>
                <td>{r.host}</td>
                <td>
                  {r.index === 'fiveeyes_ids'
                    ? <span className="badge-group"><EngineBadge engine={r.engine} /><ActionBadge action={r.ids_action} />{r.sid && <span className="badge">SID {sidLabel(r)}</span>}{isCross(r) && <span className="badge cross">양쪽 탐지</span>}</span>
                    : <span className={'badge ' + (r.fw_action === 'block' ? 'red' : 'green')}>{r.fw_action || r.http_status || 'LOG'}</span>}
                </td>
                <td className="mono">{flow(r)}</td>
                <td className="raw">{r._raw}</td>
                <td><button aria-label="이벤트 상세 보기" onClick={() => onDetail(r)}><ArrowUpRight size={16} /></button></td>
              </tr>
            ))}
          </tbody>
        </table>
        {events && !events.rows.length && <p className="empty">검색 결과가 없습니다.</p>}
        {!events && <p className="empty">이벤트 조회 중…</p>}
      </div>
      <div className="pagination">
        <small>{events?.window_note || '최신 이벤트부터 조회'} · {offset + 1}–{offset + (events?.rows.length || 0)}</small>
        <button disabled={!offset} onClick={() => onOffset(Math.max(0, offset - 50))}>이전</button>
        <button disabled={!events?.has_more} onClick={() => onOffset(offset + 50)}>다음</button>
      </div>
    </Panel>
  );
}
