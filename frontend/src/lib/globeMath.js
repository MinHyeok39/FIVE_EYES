import {geoDistance, geoInterpolate, geoRotation} from 'd3-geo';

export const INITIAL_ROTATE = [-108, -28];
// The globe stays between the intro's left and right panel columns (P7-1 layout).
export const RADIUS_RATIO = 0.34;
export const CENTER_Y_RATIO = 0.45;
export const BASE_SPEED = 2.5; // Degrees of longitude per second.
export const MAX_ARCS = 200;
const ARC_SEGMENTS = 48;

/** Same numbers on every load, so a reload keeps the same sky. Coordinates are 0..1 of the viewport. */
export function seededStars(count = 250, seed = 7) {
  let state = seed;
  const next = () => (state = (state * 16807) % 2147483647) / 2147483647;
  return Array.from({length: count}, () => {
    const x = next(), y = next(), bright = next() < 0.08;
    const r = bright ? 1.2 + next() : 0.4 + next() * 0.7;
    return {x, y, r, alpha: 0.25 + next() * 0.7, bright};
  });
}

/** Keeps drawing under a quarter of the time on a slow software renderer: longer draws get fewer, slower frames. */
export function frameTier(averageMs) {
  if (averageMs <= 8) return {interval: 1000 / 30, speed: 1, stop: false};
  if (averageMs <= 16) return {interval: 66, speed: 1, stop: false};
  if (averageMs <= 33) return {interval: 133, speed: 0.75, stop: false};
  if (averageMs <= 80) return {interval: 320, speed: 0.5, stop: false};
  return {interval: 320, speed: 0.5, stop: true};
}

// A line rises 0.32 x its angular distance at the middle (design directive 3-2), but never past 1.2 x the globe radius (10-6):
// a long line would otherwise leave the screen at the top or go behind the left panels.
export const MAX_LIFT = 0.2;

/** Height of a route point as a multiple of the globe radius: 1 on the surface, at most 1 + MAX_LIFT in the middle. */
export function liftOf(distance, t) {
  return 1 + Math.min(0.32 * distance, MAX_LIFT) * Math.sin(Math.PI * t);
}

/**
 * One point of a great-circle route, lifted by liftOf, in screen coordinates.
 * rotation is geoRotation(rotate), made once per frame; lonlat is the route point at t.
 */
export function liftedPoint(rotation, lonlat, t, distance, radius, cx, cy) {
  const [lambda, phi] = rotation(lonlat).map(v => (v * Math.PI) / 180);
  const k = radius * liftOf(distance, t);
  return {x: cx + k * Math.cos(phi) * Math.sin(lambda), y: cy - k * Math.sin(phi), front: Math.cos(phi) * Math.cos(lambda) > -0.05};
}

/** Great-circle route lifted by liftOf, in screen coordinates. */
export function arcPoints(from, to, rotate, radius, cx, cy) {
  const rotation = geoRotation(rotate);
  const route = geoInterpolate(from, to);
  const distance = geoDistance(from, to);
  return Array.from({length: ARC_SEGMENTS + 1}, (_, i) => liftedPoint(rotation, route(i / ARC_SEGMENTS), i / ARC_SEGMENTS, distance, radius, cx, cy));
}

/** Flat map arc: the control point of a quadratic Bezier, raised (up the screen) by lift x the straight distance. */
export function bezierControl(a, b, lift = 0.3) {
  const dx = b[0] - a[0], dy = b[1] - a[1], length = Math.hypot(dx, dy);
  if (!length) return [a[0], a[1]];
  let nx = -dy / length, ny = dx / length;
  if (ny > 0) [nx, ny] = [-nx, -ny];
  return [(a[0] + b[0]) / 2 + nx * length * lift, (a[1] + b[1]) / 2 + ny * length * lift];
}

export function bezierAt(a, control, b, t) {
  const u = 1 - t;
  return [u * u * a[0] + 2 * u * t * control[0] + t * t * b[0], u * u * a[1] + 2 * u * t * control[1] + t * t * b[1]];
}

// An attack line is kept as this many route segments, made once per line.
export const ROUTE_SEGMENTS = 32;
const RAD = Math.PI / 180;

export function unitVector([lon, lat]) {
  const l = lon * RAD, p = lat * RAD, c = Math.cos(p);
  return [c * Math.cos(l), c * Math.sin(l), Math.sin(p)];
}

/** A line's route as unit vectors with its lift (liftOf): [x, y, z, lift] per point, made once. */
export function routeVectors(route, distance, segments = ROUTE_SEGMENTS) {
  const out = new Float64Array((segments + 1) * 4);
  for (let i = 0; i <= segments; i++) {
    const t = i / segments;
    out.set([...unitVector(route(t)), liftOf(distance, t)], i * 4);
  }
  return out;
}

/** The view rotation as sines and cosines, once per frame. Same turn as d3 geoRotation(rotate) without roll. */
export function viewRotation([lambda, phi]) {
  return {cl: Math.cos(lambda * RAD), sl: Math.sin(lambda * RAD), cp: Math.cos(phi * RAD), sp: Math.sin(phi * RAD)};
}

/**
 * Screen point of a unit vector lifted to lift x r, with no trigonometry per point. visible is false only where the globe
 * hides it: behind the globe and inside its disc. A lifted point behind the globe but beside the disc can still be seen.
 */
export function projectVector(rot, x, y, z, lift, r, cx, cy) {
  const x1 = x * rot.cl - y * rot.sl, y1 = x * rot.sl + y * rot.cl;
  const depth = x1 * rot.cp - z * rot.sp, up = z * rot.cp + x1 * rot.sp, k = r * lift;
  const sx = k * y1, sy = k * up;
  return {x: cx + sx, y: cy - sy, depth, visible: depth >= 0 || sx * sx + sy * sy > r * r};
}

/** Cosine of the angle between a place and the centre of the globe view: 1 in the middle, 0 at the edge, below 0 behind. */
export function viewCos(lonlat, rotate) {
  return Math.cos(geoDistance(lonlat, [-rotate[0], -rotate[1]]));
}

/** Newest arcs only; the oldest fade towards the limit. Input order is oldest first. */
export function visibleArcs(arcs) {
  const kept = arcs.slice(-MAX_ARCS);
  return kept.map((arc, i) => ({...arc, alpha: kept.length > 1 ? 0.25 + (0.75 * i) / (kept.length - 1) : 1}));
}

/** Arcs exist only for sensor data the API marks online. Nothing is ever drawn for an offline or missing sensor. */
export function arcsFromWorld(world) {
  if (world?.status !== 'online' || world.sensor?.lat == null || world.sensor?.lon == null) return [];
  const to = [Number(world.sensor.lon), Number(world.sensor.lat)];
  return (world.points || []).filter(p => p.lat != null && p.lon != null).map(p => ({from: [Number(p.lon), Number(p.lat)], to, color: p.color || '#F8FAFC', label: p.geo_ip}));
}

export function isFront(lonlat, rotate) {
  return geoDistance(lonlat, [-rotate[0], -rotate[1]]) < Math.PI / 2;
}
