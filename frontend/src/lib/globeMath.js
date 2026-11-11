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

/** Great-circle route lifted by h = 0.32 x angular distance x sin(pi t), in screen coordinates. */
export function arcPoints(from, to, rotate, radius, cx, cy) {
  const rotation = geoRotation(rotate);
  const route = geoInterpolate(from, to);
  const distance = geoDistance(from, to);
  return Array.from({length: ARC_SEGMENTS + 1}, (_, i) => {
    const t = i / ARC_SEGMENTS;
    const [lambda, phi] = rotation(route(t)).map(v => (v * Math.PI) / 180);
    const k = radius * (1 + 0.32 * distance * Math.sin(Math.PI * t));
    return {x: cx + k * Math.cos(phi) * Math.sin(lambda), y: cy - k * Math.sin(phi), front: Math.cos(phi) * Math.cos(lambda) > -0.05};
  });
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
