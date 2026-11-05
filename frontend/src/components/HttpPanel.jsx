import Panel from './Panel';
import {num} from '../lib/format';

export default function HttpPanel({data}) {
  return (
    <Panel title="Apache HTTP 통계" subtitle="상태 · 메서드">
      <div className="list">
        {data?.http.length ? data.http.map((s, i) => (
          <div className="http-row" key={i}>
            <span className={'badge ' + (Number(s.http_status) >= 400 ? 'red' : 'green')}>{s.http_status}</span>
            <span>{s.http_method}</span>
            <b>{num(s.count)}</b>
          </div>
        )) : <p className="empty">HTTP 결과가 없습니다.</p>}
      </div>
      <small>unparsed: 오류 로그 또는 지원하지 않는 접근 로그 형식</small>
    </Panel>
  );
}
