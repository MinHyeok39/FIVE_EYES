import {CONSOLE_Y, Donut, Legend, StackBar, StackedArea} from '../components/Charts';
import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import {useConsole, useData} from '../lib/console';
import {CHART, display, num, replyBlockNote, ruleName, ruleTip, stamp} from '../lib/format';

const colorOf = a => (a === 'block' ? CHART.block : a === 'pass' ? CHART.pass : CHART.other);
const donutItems = actions => Object.entries(actions).map(([label, count]) => ({label: display(label), count, color: colorOf(label)}));

function Ratio({title, actions}) {
  return (
    <div className="ratio">
      <h3 className="sub-title">{title}</h3>
      <Donut items={donutItems(actions)} size={120} />
      <div className="verdict-list">{donutItems(actions).map(a => <span key={a.label}><i style={{background: a.color}} />{a.label}<b>{num(a.count)}</b></span>)}</div>
    </div>
  );
}

export default function FirewallPage() {
  const {eventsHref, options} = useConsole();
  const state = useData('/api/firewall');
  const trend = useData('/api/timeseries');
  return (
    <>
      <div className="fw-top">
        <Panel title="인터페이스별 이벤트" subtitle="pass · block">
          <Load state={state}>{d => {
            const totals = d.interfaces.map(i => Object.values(i.actions).reduce((a, b) => a + b, 0));
            const max = Math.max(1, ...totals);
            return d.interfaces.length ? (
              <>
                <Legend items={[['pass', CHART.pass], ['block', CHART.block]]} />
                {d.interfaces.map((i, n) => (
                  <Link key={i.id} className="iface-row" to={eventsHref({iface: i.id}, {source: 'fiveeyes_fw'})}>
                    <span>{display(i.label)}</span>
                    <span className="iface-bar"><StackBar max={max} segments={donutItems(i.actions)} /></span>
                    <b>{num(totals[n])}</b>
                  </Link>
                ))}
              </>
            ) : <p className="empty">선택 조건에 방화벽 기록이 없습니다.</p>;
          }}</Load>
        </Panel>
        <Panel title="동작 비율" subtitle="로깅된 이벤트 기준">
          <Load state={state}>{d => (
            <>
              <div className="ratios"><Ratio title="잡음 제외 전" actions={d.action_ratio.all} /><Ratio title="잡음 제외 후" actions={d.action_ratio.excluding_system} /></div>
              {replyBlockNote(d.reply_blocks) && <p className="form-note left-out-note">{replyBlockNote(d.reply_blocks)}</p>}
            </>
          )}</Load>
        </Panel>
      </div>
      <Panel title="방화벽 세션 추이" subtitle="누적 · 빈 구간은 0으로 표시">
        <Load state={trend}>{d => <><Legend items={[['pass', CHART.pass], ['block', CHART.block]]} /><StackedArea trend={d.firewall} series={[['pass', 'pass', CHART.pass], ['block', 'block', CHART.block]]} height={180} marks={options?.anomaly_periods} yWidth={CONSOLE_Y} /></>}</Load>
      </Panel>
      <div className="three-even">
        <Panel title="Top 차단 출발지"><Load state={state}>{d => <TopBlockRows rows={d.top_block_sources} />}</Load></Panel>
        <Panel title="Top 목적지 포트·서비스" subtitle="응답 패킷 차단 제외">
          <Load state={state}>{d => (d.top_ports.length ? (
            <table className="compact">
              <thead><tr><th>포트</th><th>서비스</th><th className="right">건수</th></tr></thead>
              <tbody>{d.top_ports.map(p => <tr key={p.port}><td className="mono"><Link to={eventsHref({dport: String(p.port)}, {source: 'fiveeyes_fw'})}>{p.port}</Link></td><td className="muted">{p.service || '—'}</td><td className="mono num right">{num(p.count)}</td></tr>)}</tbody>
            </table>
          ) : <p className="empty">포트 기록이 없습니다.</p>)}</Load>
        </Panel>
        <Panel title="규칙별 건수" subtitle="pfSense tracker">
          <Load state={state}>{d => (d.top_rules.length ? (
            <table className="compact">
              <thead><tr><th>Tracker</th><th>규칙 이름</th><th className="right">건수</th></tr></thead>
              <tbody>{d.top_rules.map(r => <tr key={r.tracker}><td className="mono"><Link to={eventsHref({}, {source: 'fiveeyes_fw', q: r.tracker})}>{r.tracker}</Link></td><td className={r.name ? 'ellipsis-cell' : 'muted'} title={ruleTip(r)}>{ruleName(r.name)}</td><td className="mono num right">{num(r.count)}</td></tr>)}</tbody>
            </table>
          ) : <p className="empty">규칙 기록이 없습니다.</p>)}</Load>
        </Panel>
      </div>
    </>
  );
}

function TopBlockRows({rows}) {
  const {eventsHref} = useConsole();
  if (!rows.length) return <p className="empty">차단 기록이 없습니다.</p>;
  return (
    <table className="compact fit">
      <thead><tr><th>IP</th><th>라벨</th><th>마지막</th><th className="right">건수</th></tr></thead>
      <tbody>{rows.map(r => <tr key={`${r.ip}|${r.label}`}><td className="mono"><Link to={eventsHref({src: r.ip}, {source: 'fiveeyes_fw'})}>{r.ip}</Link></td><td className="muted ellipsis-cell" title={r.label}>{r.label}</td><td className="mono">{stamp(r.last_seen)}</td><td className="mono num right">{num(r.count)}</td></tr>)}</tbody>
    </table>
  );
}
