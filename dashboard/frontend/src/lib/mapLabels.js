import {geoArea, geoCentroid} from 'd3-geo';

/**
 * Country names on the attack map (P7-1 directive 10-2): English capitals from world-atlas, at the centroid of the
 * country's largest piece (France on the mainland), the largest countries first. When boxes collide the lower priority
 * leaves: LAB marker > simulated region numbers > country names (larger area first).
 */
export const LABEL_ALPHA = 0.75;
// [zoom below, labels]: 35 at the default zoom (directive: 30-40), more as the map is enlarged, then all of them.
export const LABEL_TIERS = [[1.15, 35], [1.45, 70]];
export const LABEL_PAD = 4;

export function labelCount(zoom, total) {
  const tier = LABEL_TIERS.find(([below]) => zoom < below);
  return Math.min(total, tier ? tier[1] : total);
}

/** features: countries-110m features. positions: {name: [lon, lat]} fixes for names the centroid puts in the wrong place. */
export function labelCandidates(features, positions = {}) {
  return features.map(f => {
    const g = f.geometry;
    const pieces = g.type === 'MultiPolygon' ? g.coordinates.map(coordinates => ({type: 'Polygon', coordinates})) : [g];
    const largest = pieces.reduce((a, b) => (geoArea(b) > geoArea(a) ? b : a));
    const [lon, lat] = positions[f.properties.name] || geoCentroid(largest);
    return {key: f.properties.name, text: f.properties.name.toUpperCase(), area: geoArea(g), lon, lat};
  }).sort((a, b) => b.area - a.area);
}

/** Fades a name towards the globe's edge: cos is the cosine of its angle from the centre of the view. */
export function limbAlpha(cos, base = LABEL_ALPHA) {
  return base * Math.min(1, Math.max(0, (cos - 0.15) / 0.45));
}

const overlap = (a, b, pad) => a.x - a.w / 2 - pad < b.x + b.w / 2 && b.x - b.w / 2 - pad < a.x + a.w / 2 && a.y - a.h / 2 - pad < b.y + b.h / 2 && b.y - b.h / 2 - pad < a.y + a.h / 2;

/**
 * Places boxes {key, x, y, w, h} (centre and size) in the given priority order; a box that hits one already placed is left
 * out. state remembers what showed last frame: a shown name stays one more frame on a new clash, so names do not blink while
 * the globe turns. Returns the boxes to draw.
 */
export function placeLabels(items, state = new Map(), pad = LABEL_PAD) {
  const placed = [], shown = [], seen = new Set();
  for (const item of items) {
    seen.add(item.key);
    if (!placed.some(p => overlap(p, item, pad))) {
      placed.push(item);
      shown.push(item);
      state.set(item.key, 0);
    } else if (state.get(item.key) === 0) {
      state.set(item.key, 1);
      shown.push(item);
    } else {
      state.delete(item.key);
    }
  }
  for (const key of [...state.keys()]) if (!seen.has(key)) state.delete(key);
  return shown;
}

/** One pre-drawn name (browser only): drawImage per frame instead of text layout per frame. */
export function labelSprite(text, size, dpr) {
  const font = `${size}px 'Roboto Mono', ui-monospace, monospace`;
  const probe = document.createElement('canvas').getContext('2d');
  probe.font = font;
  if ('letterSpacing' in probe) probe.letterSpacing = '1px';
  const w = Math.ceil(probe.measureText(text).width) + 2, h = Math.ceil(size * 1.4);
  const canvas = document.createElement('canvas');
  canvas.width = Math.ceil(w * dpr);
  canvas.height = Math.ceil(h * dpr);
  const c = canvas.getContext('2d');
  c.scale(dpr, dpr);
  c.font = font;
  if ('letterSpacing' in c) c.letterSpacing = '1px';
  c.textBaseline = 'middle';
  c.fillStyle = '#fff';
  c.fillText(text, 1, h / 2);
  return {canvas, w, h};
}
