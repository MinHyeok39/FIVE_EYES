import {Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis} from 'recharts';
import {CHART, TOOLTIP_STYLE, axisTime, num, stamp} from '../lib/format';

const tick = {fill: CHART.tick, fontSize: 11};
const tooltipProps = {contentStyle: TOOLTIP_STYLE, labelFormatter: stamp, labelStyle: {color: '#F1F5F9'}, isAnimationActive: false};
const rows = trend => trend.buckets.map(b => ({t: b.t, ...b.values}));
const timeAxis = {dataKey: 't', tick, tickFormatter: axisTime, minTickGap: 60, stroke: CHART.grid};

export function Legend({items}) {
  return <div className="legend">{items.map(([label, color]) => <span key={label}><i style={{background: color}} />{label}</span>)}</div>;
}

/** Stacked straight-line area over fixed buckets: an empty bucket is drawn as a flat 0, never bridged by a curve. */
export function StackedArea({trend, series, height = 200}) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={rows(trend)}>
        <CartesianGrid stroke={CHART.grid} vertical={false} />
        <XAxis {...timeAxis} />
        <YAxis tick={tick} width={44} allowDecimals={false} stroke={CHART.grid} />
        <Tooltip {...tooltipProps} />
        {series.map(([key, label, color]) => <Area key={key} name={label} dataKey={key} stackId="a" type="linear" stroke={color} fill={color} fillOpacity={.45} strokeWidth={1} dot={false} isAnimationActive={false} />)}
      </AreaChart>
    </ResponsiveContainer>
  );
}

export function StackedBars({trend, series, height = 200, data, stacked = true}) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data || rows(trend)} barCategoryGap={1}>
        <CartesianGrid stroke={CHART.grid} vertical={false} />
        <XAxis {...timeAxis} />
        <YAxis tick={tick} width={36} allowDecimals={false} stroke={CHART.grid} />
        <Tooltip {...tooltipProps} cursor={{fill: '#ffffff10'}} />
        {series.map(([key, label, color]) => <Bar key={key} name={label} dataKey={key} stackId={stacked ? 'a' : undefined} fill={color} isAnimationActive={false} />)}
      </BarChart>
    </ResponsiveContainer>
  );
}

export function Donut({items, size = 150}) {
  const total = items.reduce((a, x) => a + x.count, 0);
  return (
    <div className="donut" style={{width: size, height: size}}>
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie data={total ? items : [{label: '없음', count: 1, color: CHART.grid}]} dataKey="count" nameKey="label" innerRadius="66%" outerRadius="100%" paddingAngle={total ? 1 : 0} stroke="none" isAnimationActive={false}>
            {(total ? items : [{color: CHART.grid}]).map((x, i) => <Cell key={i} fill={x.color} />)}
          </Pie>
        </PieChart>
      </ResponsiveContainer>
      <span className="donut-center"><b>{num(total)}</b>건</span>
    </div>
  );
}

/** Interface and similar rows: pass and block side by side, with the numbers next to the bar. */
export function StackBar({segments, max}) {
  const total = segments.reduce((a, s) => a + s.count, 0);
  return (
    <span className="stack-bar" style={{width: `${max ? (total / max) * 100 : 0}%`}} title={segments.map(s => `${s.label} ${num(s.count)}`).join(' · ')}>
      {segments.map(s => s.count > 0 && <i key={s.label} style={{flexGrow: s.count, background: s.color}} />)}
    </span>
  );
}
