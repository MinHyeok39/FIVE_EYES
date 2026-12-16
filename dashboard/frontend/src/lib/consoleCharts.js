// Console chart helpers (P7-2). Pure functions, so the Node tests run them as they are.
// Time axis ticks live in lib/timeTicks.js, shared with the intro.
import {bucketSpan, bucketStart} from './timeTicks.js';

/**
 * Attack rhythm bars: per attacker, the busiest minute in each bucket ("구간 최댓값"). lanes: [{id, points}] with the
 * timeline API's points ({t: minute, count}); minutes of several types or indexes are added up first. Up to about 120
 * buckets, each starting on a KST boundary so the shared time axis finds its ticks.
 */
export function rhythm(lanes, earliest, latest) {
  const span = bucketSpan(latest - earliest, 120), buckets = new Map();
  for (let t = bucketStart(earliest, span); t <= latest; t += span) buckets.set(t, {t});
  lanes.forEach(l => {
    const minutes = new Map();
    l.points.forEach(p => minutes.set(p.t, (minutes.get(p.t) || 0) + p.count));
    minutes.forEach((n, t) => {
      const b = buckets.get(bucketStart(t, span));
      if (b) b[l.id] = Math.max(b[l.id] || 0, n);
    });
  });
  return [...buckets.values()];
}

/**
 * The part of each known anomaly period (rules.yaml anomaly_periods, from /api/filters) that a chart's buckets show, snapped to
 * bucket times: x1 is the bucket holding the start (or the first bucket), x2 the bucket holding the end (or the last).
 * times: bucket start times in order, evenly spaced. Shown only: the counts stay as they are.
 */
export function anomalySpans(times, periods) {
  if (times.length < 2 || !periods?.length) return [];
  const span = times[1] - times[0], first = times[0], last = times[times.length - 1];
  return periods.flatMap(p => {
    if (p.end <= first || p.start >= last + span) return [];
    const x1 = times.find(t => t + span > p.start), x2 = times.findLast(t => t < p.end);
    return x1 !== undefined && x2 !== undefined && x1 <= x2 ? [{id: p.id, label: p.label, text: p.text, x1, x2}] : [];
  });
}

/**
 * The lines of a stacked area chart (2026-12-03). A stacked series' own line runs along the top of the whole stack up to it,
 * so a series that is 0 drew its line on the top of the series under it. Each series gets a line of its own instead, at
 * the same height, but only where the series has a thickness: at a bucket where it is above 0, and at the buckets next to
 * one (where its area narrows to nothing). Elsewhere the value is null and no line is drawn there. The first series lies on
 * the axis, on no other series: its line is kept everywhere, so an empty stretch still reads as a flat 0.
 * rows: [{t, [key]: n}] in time order; keys: the series in stacking order. Returns one {[outlineKey(key)]: n | null} per row.
 */
export const outlineKey = key => `_line_${key}`;
export function stackOutlines(rows, keys) {
  const value = (row, key) => Number(row?.[key]) || 0;
  return rows.map((row, i) => {
    const out = {};
    let top = 0;
    keys.forEach((key, k) => {
      top += value(row, key);
      const thick = value(row, key) > 0 || value(rows[i - 1], key) > 0 || value(rows[i + 1], key) > 0;
      out[outlineKey(key)] = k === 0 || thick ? top : null;
    });
    return out;
  });
}

/** Colour of the grouped slice: apart from every type colour, including the existing "미분류" type. */
export const REST_COLOR = '#475569';

/**
 * Donut slices of the threat types, most first. Up to eight types are drawn one by one; above eight, the first seven stay
 * and the others become one "나머지 N개" slice (N types, the existing "미분류" type among them if it falls there).
 */
export function typeSlices(distribution, maxSlices = 8) {
  const sorted = distribution.filter(x => x.count > 0).sort((a, b) => b.count - a.count || a.type.localeCompare(b.type));
  if (sorted.length <= maxSlices) return sorted.map(x => ({type: x.type, count: x.count}));
  const kept = sorted.slice(0, maxSlices - 1), rest = sorted.slice(maxSlices - 1);
  return [
    ...kept.map(x => ({type: x.type, count: x.count})),
    {type: null, label: `나머지 ${rest.length}개`, count: rest.reduce((a, x) => a + x.count, 0), members: rest.map(x => ({type: x.type, count: x.count}))},
  ];
}
