import {Legend, StackedArea} from '../components/Charts';
import CrossPanel from '../components/CrossPanel';
import {EngineBadge} from '../components/Badges';
import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import {useConsole, useData} from '../lib/console';
import {CHART, SEVERITY_COLORS, num, sidTerm, stamp} from '../lib/format';

const ENGINE_TABS = [['', '전체'], ['snort', 'Snort 경계'], ['suricata', 'Suricata 내부']];
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low'];

export default function DetectionsPage() {
  const {filters, changeFilters, eventsHref} = useConsole();
  const state = useData('/api/detections');
  return (
    <>
      <div className="range-group tabs" role="group" aria-label="엔진">
        {ENGINE_TABS.map(([k, label]) => <button key={k} type="button" aria-pressed={filters.engine === k} onClick={() => changeFilters({engine: k})}>{label}</button>)}
      </div>
      <div className="two-even">
        <Panel title="심각도 분포" subtitle="경보 기준">
          <Load state={state}>{d => {
            const max = Math.max(1, ...SEVERITIES.map(s => d.severity[s] || 0));
            return SEVERITIES.map(s => <div className="dist-row static" key={s}><span>{s}</span><span className="dist-bar"><i style={{width: `${((d.severity[s] || 0) / max) * 100}%`, background: SEVERITY_COLORS[s]}} /></span><b>{num(d.severity[s] || 0)}</b></div>);
          }}</Load>
        </Panel>
        <Panel title="엔진별 탐지 추이" subtitle="빈 구간 0">
          <Load state={state}>{d => {
            const series = d.engine_trend.series.filter(s => s === 'snort' || s === 'suricata').map(s => [s, s === 'snort' ? 'Snort' : 'Suricata', CHART[s]]);
            return series.length ? <><Legend items={series.map(([, l, c]) => [l, c])} /><StackedArea trend={d.engine_trend} series={series} height={150} /></> : <p className="empty">선택 기간에 경보가 없습니다.</p>;
          }}</Load>
        </Panel>
      </div>
      <Panel title="시그니처" subtitle="SID 단위 · 건수순">
        <Load state={state}>{d => (d.signatures.length ? (
          <div className="table-wrap">
            <table>
              <thead><tr><th>SID</th><th>메시지</th><th>유형</th><th>심각도</th><th>엔진</th><th>동작</th><th>마지막 탐지</th><th>관련 출발지</th><th className="right">건수</th></tr></thead>
              <tbody>{d.signatures.map(s => (
                <tr key={s.engine + s.gid + s.sid}>
                  <td className="mono"><Link to={eventsHref({engine: s.engine}, {source: 'fiveeyes_ids', q: sidTerm(s)})} title="이벤트 탐색으로 이동">{s.sid_label}</Link></td>
                  <td className="message" title={s.message}>{s.false_positive_suspect > 0 && <span className="badge action-wdrop" title={`UF 경로 ${num(s.false_positive_suspect)}건`}>오탐 의심</span>} {s.message}</td>
                  <td>{s.type}</td>
                  <td style={{color: SEVERITY_COLORS[s.severity]}}>{s.severity}</td>
                  <td><EngineBadge engine={s.engine} /></td>
                  <td className="actions-cell">{Object.entries(s.actions).map(([k, n]) => <span key={k}>{s.action_labels[k]} <b className="mono">{num(n)}</b></span>)}</td>
                  <td className="mono">{stamp(s.last_seen)}</td>
                  <td className="muted ellipsis-cell" title={Object.entries(s.attackers).map(([k, n]) => `${k} ${n}`).join(' · ')}>{Object.keys(s.attackers).join(', ')}</td>
                  <td className="mono num right">{num(s.count)}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        ) : <p className="empty">선택 조건에 탐지 결과가 없습니다.</p>)}</Load>
      </Panel>
      <CrossPanel state={state} />
    </>
  );
}
