import {ROUTE_SEGMENTS, bezierAt, bezierControl} from './globeMath.js';

/**
 * The flat view's numbers (P7-1 10-9): centred on Korea, so the map's seam (centre ± 180°) runs down the Atlantic at 53°W.
 * Latitude centre and zoom are as before; the globe's first view is not changed. Browser-free, so the tests can hold them.
 */
export const FLAT_CENTRE_LON = 127;
const SPHERE = {type: 'Sphere'};
const EDGE = 179.9999;
// Raised curve of a line drawn across the seam, as a share of its length in degrees (the screen lines use 0.3 of pixels).
const SEAM_LIFT = 0.3;
const MAX_LAT = 85;

export const wrapLon = d => ((((d + 180) % 360) + 360) % 360) - 180;

/** Fits the whole sphere into the view with the same margins as before, then scales by zoom around the view's centre. */
export function fitFlat(projection, width, height, zoom) {
  const pad = width * 0.04;
  projection.fitExtent([[pad, height * 0.08], [width - pad, height * 0.92]], SPHERE);
  const s = projection.scale(), [tx, ty] = projection.translate();
  return projection.scale(s * zoom).translate([width / 2 + (tx - width / 2) * zoom, height / 2 + (ty - height / 2) * zoom]);
}

/**
 * A flat-view line as screen points [x, y, t] (t from 0 to 1 along the line), made once per size or zoom; gap is the index of
 * the one point the line jumps to (no segment is drawn into it), or -1.
 * - Most lines: the quadratic Bezier raised up the screen by 0.3 x its length, as before.
 * - A line whose short way crosses the seam (e.g. America to Europe) goes that short way (10-9 decision B): the same raised
 *   curve in (longitude, latitude), projected point by point, leaving at one edge of the map and coming in at the other.
 */
export function flatRoute(projection, from, to, centre = FLAT_CENTRE_LON, segments = ROUTE_SEGMENTS) {
  const a = projection(from), b = projection(to);
  const start = wrapLon(from[0] - centre), span = wrapLon(to[0] - from[0]), end = start + span;
  if (end >= -180 && end <= 180) {
    const control = bezierControl(a, b), points = [];
    for (let k = 0; k <= segments; k++) points.push([...bezierAt(a, control, b, k / segments), k / segments]);
    return {a, b, points, gap: -1};
  }
  // Raised towards the north, like the screen lines are raised up the screen.
  const rise = to[1] - from[1], length = Math.hypot(span, rise);
  let nx = -rise / length, ny = span / length;
  if (ny < 0) [nx, ny] = [-nx, -ny];
  const control = [(start + end) / 2 + nx * length * SEAM_LIFT, (from[1] + to[1]) / 2 + ny * length * SEAM_LIFT];
  const at = t => {
    const u = 1 - t;
    return [u * u * start + 2 * u * t * control[0] + t * t * end, Math.min(MAX_LAT, u * u * from[1] + 2 * u * t * control[1] + t * t * to[1])];
  };
  const side = lon => Math.floor((lon + 180) / 360);
  const onMap = ([lon, lat]) => projection([wrapLon(lon) + centre, lat]);
  const points = [[...a, 0]];
  let gap = -1, prev = at(0);
  for (let k = 1; k <= segments; k++) {
    const t = k / segments, here = at(t);
    if (gap < 0 && side(here[0]) !== side(prev[0])) {
      // Where the curve meets the seam, found by halving; the line ends at one edge and starts again at the other.
      let lo = (k - 1) / segments, hi = t;
      for (let i = 0; i < 24; i++) {
        const mid = (lo + hi) / 2;
        if (side(at(mid)[0]) === side(prev[0])) lo = mid; else hi = mid;
      }
      const [, lat] = at(lo), out = Math.sign(end) * EDGE;
      points.push([...projection([centre + out, lat]), lo]);
      gap = points.length;
      points.push([...projection([centre - out, lat]), lo]);
    }
    points.push(k === segments ? [...b, 1] : [...onMap(here), t]);
    prev = here;
  }
  return {a, b, points, gap};
}

/**
 * x of a box (centre x, y and size w, h) moved in just enough to stay inside the map outline with pad to spare, at the box's
 * top and bottom: names and region boxes near the seam would otherwise hang off the map onto the sky.
 */
export function insideOutline(projection, box, centre = FLAT_CENTRE_LON, pad = 4) {
  const middle = projection([centre, 0])[0];
  let left = -Infinity, right = Infinity;
  for (const y of [box.y - box.h / 2, box.y + box.h / 2]) {
    const place = projection.invert([middle, y]);
    if (!place || !Number.isFinite(place[1]) || Math.abs(place[1]) > 90) continue;
    left = Math.max(left, projection([centre - EDGE, place[1]])[0]);
    right = Math.min(right, projection([centre + EDGE, place[1]])[0]);
  }
  if (left === -Infinity || right === Infinity) return box.x;
  return Math.min(Math.max(box.x, left + box.w / 2 + pad), right - box.w / 2 - pad);
}
