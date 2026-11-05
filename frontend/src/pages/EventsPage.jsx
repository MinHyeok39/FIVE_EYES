import {useEffect, useState} from 'react';
import {Search} from 'lucide-react';
import EventTable from '../components/EventTable';
import Panel, {Load} from '../components/Panel';
import {useConsole, useData} from '../lib/console';
import {makeIsCross, names} from '../lib/format';

const PAGE = 50;

export default function EventsPage({onDetail}) {
  const {eventParams, changeEventParams} = useConsole();
  const {source, q, offset} = eventParams;
  const params = new URLSearchParams({view: 'parsed', limit: PAGE, source, q, offset});
  const events = useData('/api/events', params.toString());
  const detections = useData('/api/detections');
  const isCross = makeIsCross(detections.data?.cross || []);
  const [term, setTerm] = useState(q);
  useEffect(() => setTerm(q), [q]);
  return (
    <Panel title="이벤트 탐색" subtitle="최신순">
      <form className="searchbar" onSubmit={e => { e.preventDefault(); changeEventParams({q: term, offset: 0}); }}>
        <Search size={16} strokeWidth={1.5} />
        <input aria-label="원본 로그 검색" maxLength={200} value={term} onChange={e => setTerm(e.target.value)} placeholder="IP, SID, URL 등 원본 로그 문자열 검색…" />
        <select aria-label="로그 소스" value={source} onChange={e => changeEventParams({source: e.target.value, offset: 0})}>
          <option value="all">모든 소스</option>
          {Object.entries(names).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <button className="primary">검색</button>
      </form>
      <Load state={events}>{d => (d.rows.length ? <EventTable rows={d.rows} isCross={isCross} onDetail={r => onDetail(r, isCross)} /> : <p className="empty">선택 조건에 이벤트가 없습니다.</p>)}</Load>
      <div className="pagination">
        <small>{events.data?.window_note || '최신 이벤트부터 조회'} · {offset + 1}–{offset + (events.data?.rows.length || 0)}</small>
        <button disabled={!offset} onClick={() => changeEventParams({offset: Math.max(0, offset - PAGE)})}>이전</button>
        <button disabled={!events.data?.has_more} onClick={() => changeEventParams({offset: offset + PAGE})}>다음</button>
      </div>
    </Panel>
  );
}
