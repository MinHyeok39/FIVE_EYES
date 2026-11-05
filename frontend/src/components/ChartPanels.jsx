import {Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis} from 'recharts';
import Panel from './Panel';
import {CHART, TOOLTIP_STYLE, date, names, num} from '../lib/format';

const SERIES = {fiveeyes_fw: CHART.fw, fiveeyes_ids: CHART.ids, fiveeyes_web: CHART.web};
const tick = {fill: CHART.tick, fontSize: 11};
const actionColor = action => (action === 'block' ? CHART.block : action === 'pass' ? CHART.pass : CHART.other);

export function TrendPanel({data}) {
  const trends = Object.values((data?.timeline || []).reduce((a, r) => {
    const t = Number(r._time);
    a[t] ??= {time: t};
    a[t][r.index] = Number(r.count);
    return a;
  }, {})).sort((a, b) => a.time - b.time);
  return (
    <Panel title="이벤트 추이" subtitle="소스별" className="trend">
      <div className="legend">{Object.entries(names).map(([k, v]) => <span key={k}><i style={{background: SERIES[k]}} />{v}</span>)}</div>
      <ResponsiveContainer width="100%" height={245}>
        <AreaChart data={trends}>
          <CartesianGrid stroke={CHART.grid} vertical={false} />
          <XAxis dataKey="time" tickFormatter={t => new Date(t * 1000).toLocaleString('ko-KR', {month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit'})} tick={{...tick, fontSize: 10}} minTickGap={35} />
          <YAxis tick={tick} width={45} />
          <Tooltip contentStyle={TOOLTIP_STYLE} labelFormatter={date} />
          {Object.keys(names).map(k => <Area key={k} name={names[k]} type="monotone" dataKey={k} stroke={SERIES[k]} fill={SERIES[k]} fillOpacity={.12} strokeWidth={2} isAnimationActive={false} />)}
        </AreaChart>
      </ResponsiveContainer>
      {data && !trends.length && <p className="empty">선택 기간에 이벤트가 없습니다.</p>}
    </Panel>
  );
}

export function FirewallActionsPanel({data}) {
  return (
    <Panel title="방화벽 동작" subtitle="pass · block">
      <ResponsiveContainer width="100%" height={200}>
        <PieChart>
          <Pie data={(data?.actions || []).map(x => ({...x, count: Number(x.count)}))} dataKey="count" nameKey="fw_action" innerRadius={60} outerRadius={82} paddingAngle={4}>
            {(data?.actions || []).map((x, i) => <Cell key={i} fill={actionColor(x.fw_action)} />)}
          </Pie>
          <Tooltip contentStyle={TOOLTIP_STYLE} />
        </PieChart>
      </ResponsiveContainer>
      <div className="action-counts">{data?.actions.map(x => <span key={x.fw_action}>{x.fw_action.toUpperCase()} <b>{num(x.count)}</b></span>)}</div>
      <small>패킷 전체가 아닌, 로깅된 방화벽 이벤트 비율</small>
    </Panel>
  );
}

export function InterfacesPanel({data}) {
  const interfaces = Object.values((data?.interfaces || []).reduce((a, r) => {
    a[r.interface] ??= {name: r.interface};
    a[r.interface][r.fw_action] = Number(r.count);
    return a;
  }, {}));
  return (
    <Panel title="인터페이스별 이벤트" subtitle="방화벽">
      <ResponsiveContainer width="100%" height={215}>
        <BarChart data={interfaces} layout="vertical">
          <XAxis type="number" tick={tick} />
          <YAxis type="category" dataKey="name" width={65} tick={{...tick, fontSize: 12}} />
          <Tooltip contentStyle={TOOLTIP_STYLE} />
          {['block', 'pass', 'unparsed'].map(k => <Bar key={k} dataKey={k} stackId="a" fill={actionColor(k)} barSize={16} />)}
        </BarChart>
      </ResponsiveContainer>
    </Panel>
  );
}
