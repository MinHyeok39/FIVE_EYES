import {useState} from 'react';
import {Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ReferenceArea, ResponsiveContainer, Tooltip, XAxis, YAxis} from 'recharts';
import {CHART, TOOLTIP_STYLE, num, stamp} from '../lib/format';
import {tickLabel, tickStep, timeTicks} from '../lib/timeTicks';
import {anomalySpans, outlineKey, stackOutlines} from '../lib/consoleCharts';

const tick = {fill: CHART.tick, fontSize: 11};
const tooltipProps = {contentStyle: TOOLTIP_STYLE, labelFormatter: stamp, labelStyle: {color: '#F1F5F9'}, isAnimationActive: false};
// Counts with thousands separators on the value axis and in the tooltip, the console's and the intro's (P7-2 decision 4).
const countAxis = {tickFormatter: num};
const countTooltip = {...tooltipProps, formatter: v => num(v)};
const rows = trend => trend.buckets.map(b => ({t: b.t, ...b.values}));
/** The value axis of a console chart: wide enough for a count like 37,780 at the console's axis type size (13px since
 *  2026-12-03; the axis text's size itself is a CSS rule, style.css). The intro's charts keep 44px (StackedArea's default). */
export const CONSOLE_Y = 52;

/**
 * The time axis of every trend chart, the intro's and the console's (P7-2): ticks on whole KST boundaries
 * (lib/timeTicks.js), so the gaps are equal and the labels fall on :00 :05 … , whole hours or midnight. The step is the
 * densest one that keeps about 80 px between labels at the drawn width; recharts' equidistant interval is the last guard
 * against overlap and keeps the gaps equal too.
 */
function useTimeAxis(times, yWidth) {
  const [width, setWidth] = useState(0);
  const first = Number(times[0]), last = Number(times[times.length - 1]);
  const plot = Math.max(0, width - yWidth - 10); // recharts keeps a 5 px margin on each side
  const step = times.length > 1 ? tickStep(first, last, plot) : 0;
  const ticks = timeTicks(times, plot);
  return {
    onResize: w => setWidth(w),
    xAxis: {dataKey: 't', tick, ticks: ticks.length ? ticks : undefined, interval: 'equidistantPreserveStart', tickFormatter: t => tickLabel(t, step), stroke: CHART.grid},
  };
}

// Known anomaly periods (rules.yaml): a faint band with its name over the buckets it covers (4th round, plan A). marks: the
// periods from /api/filters; the console's time charts pass them, the intro does not. The band's name is the console's
// smallest type size (13px since 2026-12-03).
const MARK_COLOR = '#F59E0B';
function anomalyBands(data, marks) {
  return anomalySpans(data.map(r => r.t), marks).map(m => (
    <ReferenceArea key={m.id} x1={m.x1} x2={m.x2} fill={MARK_COLOR} fillOpacity={0.1} stroke={MARK_COLOR} strokeOpacity={0.35} strokeDasharray="3 3"
                   ifOverflow="hidden" label={{value: m.label, position: 'insideTopLeft', fill: MARK_COLOR, fontSize: 13}} />
  ));
}

export function Legend({items}) {
  return <div className="legend">{items.map(([label, color]) => <span key={label}><i style={{background: color}} />{label}</span>)}</div>;
}

/**
 * Stacked straight-line area over fixed buckets: an empty bucket is drawn as a flat 0, never bridged by a curve.
 * The stacked areas are fills only; each series' line is drawn apart (lib/consoleCharts stackOutlines), so a series that is
 * 0 puts no line on the top of the series under it. The lines take no part in the stack, the tooltip or the hover dots.
 */
export function StackedArea({trend, series, height = 200, marks, yWidth = 44}) {
  const base = rows(trend);
  const lines = stackOutlines(base, series.map(([key]) => key));
  const data = base.map((row, i) => ({...row, ...lines[i]}));
  const time = useTimeAxis(data.map(r => r.t), yWidth);
  return (
    <ResponsiveContainer width="100%" height={height} onResize={time.onResize}>
      <AreaChart data={data}>
        <CartesianGrid stroke={CHART.grid} vertical={false} />
        <XAxis {...time.xAxis} />
        <YAxis tick={tick} width={yWidth} allowDecimals={false} stroke={CHART.grid} {...countAxis} />
        <Tooltip {...countTooltip} />
        {anomalyBands(data, marks)}
        {series.map(([key, label, color]) => <Area key={key} name={label} dataKey={key} stackId="a" type="linear" stroke="none" fill={color} fillOpacity={.45} dot={false} isAnimationActive={false} />)}
        {series.map(([key, , color]) => <Area key={outlineKey(key)} dataKey={outlineKey(key)} type="linear" stroke={color} strokeWidth={1} fill="none" connectNulls={false} dot={false} activeDot={false} legendType="none" tooltipType="none" isAnimationActive={false} />)}
      </AreaChart>
    </ResponsiveContainer>
  );
}

/** data: rows of {t, ...} when the page makes its own buckets; they must start on KST boundaries (timeTicks bucketStart). */
export function StackedBars({trend, series, height = 200, data, stacked = true, marks}) {
  const shown = data || rows(trend);
  const time = useTimeAxis(shown.map(r => r.t), CONSOLE_Y);
  return (
    <ResponsiveContainer width="100%" height={height} onResize={time.onResize}>
      <BarChart data={shown} barCategoryGap={1}>
        <CartesianGrid stroke={CHART.grid} vertical={false} />
        <XAxis {...time.xAxis} />
        <YAxis tick={tick} width={CONSOLE_Y} allowDecimals={false} stroke={CHART.grid} {...countAxis} />
        <Tooltip {...countTooltip} cursor={{fill: '#ffffff10'}} />
        {anomalyBands(shown, marks)}
        {series.map(([key, label, color]) => <Bar key={key} name={label} dataKey={key} stackId={stacked ? 'a' : undefined} fill={color} isAnimationActive={false} />)}
      </BarChart>
    </ResponsiveContainer>
  );
}

/**
 * One line per series over fixed buckets, never stacked: an empty bucket is a 0 on the line (console threat trend, P7-2).
 * The tooltip opens with the total of that moment.
 */
export function TrendLines({trend, series, height = 200, marks}) {
  const data = trend.buckets.map(b => ({t: b.t, _total: b.total, ...b.values}));
  const time = useTimeAxis(data.map(r => r.t), CONSOLE_Y);
  return (
    <ResponsiveContainer width="100%" height={height} onResize={time.onResize}>
      <LineChart data={data}>
        <CartesianGrid stroke={CHART.grid} vertical={false} />
        <XAxis {...time.xAxis} />
        <YAxis tick={tick} width={CONSOLE_Y} allowDecimals={false} stroke={CHART.grid} {...countAxis} />
        <Tooltip {...countTooltip} cursor={{stroke: '#ffffff30'}} labelFormatter={(t, payload) => `${stamp(t)} · 합계 ${num(payload?.[0]?.payload?._total)}`} />
        {anomalyBands(data, marks)}
        {series.map(([key, label, color]) => <Line key={key} name={label} dataKey={key} type="linear" stroke={color} strokeWidth={1.5} dot={false} activeDot={{r: 3}} isAnimationActive={false} />)}
      </LineChart>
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
