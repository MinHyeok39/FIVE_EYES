import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import {useConsole, useData} from '../lib/console';
import {display, num, stamp} from '../lib/format';

export default function WebPage() {
  const {eventsHref} = useConsole();
  const state = useData('/api/web');
  return (
    <>
      <div className="two-even">
        <Panel title="상태 코드 × 메서드" subtitle="Apache 접근 로그">
          <Load state={state}>{d => (d.status_method.length ? (
            <div className="table-wrap">
              <table className="compact">
                <thead><tr><th>상태</th>{d.methods.map(m => <th key={m} className="right">{display(m)}</th>)}<th className="right">합계</th></tr></thead>
                <tbody>{d.status_method.map(r => (
                  <tr key={r.status}>
                    <td className={'mono ' + (Number(r.status) >= 400 ? 'danger' : '')}>{display(r.status)}</td>
                    {d.methods.map(m => <td key={m} className="mono right">{r.counts[m] ? num(r.counts[m]) : <span className="muted">0</span>}</td>)}
                    <td className="mono num right">{num(r.total)}</td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          ) : <p className="empty">선택 조건에 웹 요청이 없습니다.</p>)}</Load>
        </Panel>
        <Panel title="공격자별 응답 코드" subtitle="출발지 구분 기준">
          <Load state={state}>{d => (d.by_attacker.length ? (
            <div className="table-wrap">
              <table className="compact">
                <thead><tr><th>출발지</th>{d.status_classes.map(c => <th key={c} className="right">{display(c)}</th>)}</tr></thead>
                <tbody>{d.by_attacker.map(r => <tr key={r.label}><td>{r.label}</td>{d.status_classes.map(c => <td key={c} className="mono right">{r.counts[c] ? num(r.counts[c]) : <span className="muted">0</span>}</td>)}</tr>)}</tbody>
              </table>
            </div>
          ) : <p className="empty">선택 조건에 웹 요청이 없습니다.</p>)}</Load>
        </Panel>
      </div>
      <div className="two-even">
        <Panel title="Top URI" subtitle="요청 수 기준">
          <Load state={state}>{d => (d.top_uris.length ? (
            <table className="compact">
              <thead><tr><th>URI</th><th className="right">4xx·5xx</th><th className="right">건수</th></tr></thead>
              <tbody>{d.top_uris.map(u => <tr key={u.path}><td className="mono uri" title={u.path}><Link to={eventsHref({}, {source: 'fiveeyes_web', q: u.path})}>{u.path}</Link></td><td className="mono right">{num(u.errors)}</td><td className="mono num right">{num(u.count)}</td></tr>)}</tbody>
            </table>
          ) : <p className="empty">URI 기록이 없습니다.</p>)}</Load>
        </Panel>
        <Panel title="4xx 다발 출발지" subtitle="열거·스캔 징후">
          <Load state={state}>{d => (d.top_4xx_sources.length ? (
            <table className="compact">
              <thead><tr><th>IP</th><th>라벨</th><th>마지막</th><th className="right">4xx</th></tr></thead>
              <tbody>{d.top_4xx_sources.map(s => <tr key={s.ip}><td className="mono"><Link to={eventsHref({src: s.ip}, {source: 'fiveeyes_web'})}>{s.ip}</Link></td><td className="muted ellipsis-cell" title={s.label}>{s.label}</td><td className="mono">{stamp(s.last_seen)}</td><td className="mono num right">{num(s.count)}</td></tr>)}</tbody>
            </table>
          ) : <p className="empty">4xx 기록이 없습니다.</p>)}</Load>
          {state.data && <small className="footnote">{state.data.basis}</small>}
        </Panel>
      </div>
    </>
  );
}
