import {useCallback, useEffect, useState} from 'react';
import DetailModal from '../components/DetailModal';
import EventExplorer from '../components/EventExplorer';
import {makeIsCross} from '../lib/format';

export default function EventsPage({events, overview, query, source, offset, onEventParams, resetKey}) {
  const [term, setTerm] = useState(query), [detail, setDetail] = useState(null);
  useEffect(() => setTerm(query), [query]);
  useEffect(() => setDetail(null), [resetKey]);
  const closeDetail = useCallback(() => setDetail(null), []);
  const isCross = makeIsCross(overview?.ids_cross || []);
  return (
    <>
      <EventExplorer
        events={events} term={term} onTerm={setTerm} onSearch={() => onEventParams({q: term, offset: 0})}
        source={source} onSource={s => onEventParams({source: s, offset: 0})}
        offset={offset} onOffset={o => onEventParams({offset: o})} isCross={isCross} onDetail={setDetail}
      />
      {detail && <DetailModal detail={detail} isCross={isCross} onClose={closeDetail} />}
    </>
  );
}
