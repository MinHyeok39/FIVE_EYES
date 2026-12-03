/**
 * Dark tone of the attack map (P7-1 directives 10-2, 10-4), with a slight blue-grey (14:0x team lead: the grey read poorly;
 * not the old navy). The lit-sphere shading and the land shadow stay as they were.
 * 2026-12-03 (team lead): the sea and land fills are navy, and 0.8 opaque, so the intro's ground (the console's) shows a
 * little through the globe and the flat map. Each fill is the old blue-grey turned by NAVY (R×0.72, G×1.05+3, B×1.6+8,
 * rounded): oceanLight #3A4756, oceanMid #1B2430, oceanEdge #0A0F15, flatOcean #0D141C and land #121A23 before. Lines,
 * labels, the atmosphere and the shading are as they were. The sky canvas no longer paints the screen (no `sky` colour):
 * only its faint haze and the stars, over the intro's ground.
 */
export const NAVY = ([r, g, b]) => [Math.round(r * 0.72), Math.min(255, Math.round(g * 1.05 + 3)), Math.min(255, Math.round(b * 1.6 + 8))];
export const SEA_LAND_ALPHA = 0.8;
export const DARK = {
  haze: '30,60,82',
  // Sphere lit from the upper left: brighter there, darker away from it and at the edge (10-4). Navy sea since 12-03.
  oceanLight: '#2A4E92', oceanMid: '#132955', oceanEdge: '#07132A',
  shadeMid: 'rgba(0,0,0,.5)', shadeEdge: 'rgba(0,0,0,.82)', specular: '255,255,255',
  flatOcean: '#091835',
  land: '#0D1E40', landShadow: 'rgba(0,0,0,.7)',
  // Coastline light blue-grey (#8FA3B8), brighter on the lit side.
  coastLit: 'rgba(170,188,208,.78)', coastMid: 'rgba(143,163,184,.6)', coastDark: 'rgba(143,163,184,.28)',
  coast: 'rgba(143,163,184,.6)',
  // Borders a little lighter than the land.
  border: 'rgba(143,163,184,.16)',
  // Atmosphere: light blue-teal #4FA3C7 at a low alpha.
  atmosphere: '79,163,199',
  rim: 'rgba(79,163,199,.22)',
  lab: '#22D3EE', labOffline: '#94A3B8', labText: '#CBD5E1',
  simNumber: 'rgba(255,255,255,.62)', simTag: 'rgba(226,162,59,.8)', region: 'rgba(255,255,255,.8)',
};

export const NAME_FONT = size => `${size}px 'Roboto Mono', ui-monospace, monospace`;
const SIM_NUMBER_FONT = "italic 700 15px 'Noto Sans KR', system-ui, sans-serif";
const SIM_TAG_FONT = "9px 'Roboto Mono', ui-monospace, monospace";
const LAB_FONT = "11px 'Roboto Mono', monospace";

// Line alpha steps: dim, normal, bright. A growing line's leading quarter is bright, a whole line normal, a fading line dim.
const ALPHAS = [0.22, 0.5, 0.95];
export const LEAD = 0.25;

/** Alpha step of a line segment ending at route position t, for a line in this phase. */
export function lineStep(phase, t, end, dim) {
  if (dim || phase.stage === 'fade') return 0;
  if (phase.stage === 'hold') return 1;
  return t > end - LEAD ? 2 : 1;
}
export const rippleStep = t => (t < 0.34 ? 2 : t < 0.67 ? 1 : 0);

/**
 * Collects every line of a frame into a few paths per colour, so the stroke and fill calls stay the same for 10 or 200
 * lines. Browser only (Path2D).
 */
export class ArcBatch {
  constructor() {
    this.byColor = new Map();
  }

  get(color) {
    let b = this.byColor.get(color);
    if (!b) {
      b = {lines: [new Path2D(), new Path2D(), new Path2D()], rings: [new Path2D(), new Path2D(), new Path2D()], heads: new Path2D(), dots: new Path2D()};
      this.byColor.set(color, b);
    }
    return b;
  }

  segment(color, step, x1, y1, x2, y2) {
    const p = this.get(color).lines[step];
    p.moveTo(x1, y1);
    p.lineTo(x2, y2);
  }

  /** The growing end of a line: a small point (10-4: small or none). */
  head(color, x, y) {
    const p = this.get(color).heads;
    p.moveTo(x + 1.3, y);
    p.arc(x, y, 1.3, 0, Math.PI * 2);
  }

  /** The source's small point. */
  source(color, x, y) {
    const p = this.get(color).dots;
    p.moveTo(x + 1.4, y);
    p.arc(x, y, 1.4, 0, Math.PI * 2);
  }

  ring(color, step, x, y, radius) {
    const p = this.get(color).rings[step];
    p.moveTo(x + radius, y);
    p.arc(x, y, radius, 0, Math.PI * 2);
  }

  flush(c) {
    c.save();
    c.lineCap = 'round';
    for (const [color, b] of this.byColor) {
      c.strokeStyle = color;
      c.fillStyle = color;
      c.lineWidth = 1.2;
      b.lines.forEach((p, k) => { c.globalAlpha = ALPHAS[k]; c.stroke(p); });
      c.lineWidth = 1;
      b.rings.forEach((p, k) => { c.globalAlpha = ALPHAS[k]; c.stroke(p); });
      c.globalAlpha = 0.45;
      c.fill(b.dots);
      c.globalAlpha = 1;
      c.fill(b.heads);
    }
    c.restore();
  }
}

const withSpacing = (c, px) => { if ('letterSpacing' in c) c.letterSpacing = px; };

/**
 * Box (centre, size) of a continent name, with the simulated count above it when count is given ("171 SIM" over "EUROPE").
 * size is the continent name's font size, a step above the country names.
 */
export function regionBox(c, key, region, count, size, x, y) {
  const name = region.label.toUpperCase();
  c.save();
  c.font = NAME_FONT(size);
  withSpacing(c, '1.5px');
  const nameW = c.measureText(name).width;
  let number = null, nw = 0, tw = 0;
  if (count != null) {
    number = Number(count).toLocaleString();
    c.font = SIM_NUMBER_FONT;
    withSpacing(c, '0px');
    nw = c.measureText(number).width;
    c.font = SIM_TAG_FONT;
    tw = c.measureText('SIM').width;
  }
  c.restore();
  const w = Math.max(nameW, number ? nw + 4 + tw : 0), h = number ? 20 + size + 4 : size + 6;
  return {key: 'region:' + key, kind: 'region', x, y, w, h, name, number, nw, size, alpha: 1};
}

export function drawRegion(c, box) {
  const left = box.x - box.w / 2, top = box.y - box.h / 2;
  c.save();
  c.globalAlpha = box.alpha;
  c.textBaseline = 'alphabetic';
  if (box.number) {
    c.font = SIM_NUMBER_FONT;
    c.fillStyle = DARK.simNumber;
    c.fillText(box.number, left, top + 15);
    c.font = SIM_TAG_FONT;
    c.fillStyle = DARK.simTag;
    c.fillText('SIM', left + box.nw + 4, top + 15);
  }
  c.font = NAME_FONT(box.size);
  withSpacing(c, '1.5px');
  c.fillStyle = DARK.region;
  c.fillText(box.name, left, top + box.h - 4);
  c.restore();
}

/** Box of the LAB marker and its name, so nothing is placed over it. */
export function labBox(c, marker, point) {
  c.font = LAB_FONT;
  const w = c.measureText(marker.label).width;
  return {key: 'lab', kind: 'lab', x: point[0] - 11 + (26 + w) / 2, y: point[1], w: 26 + w, h: 22};
}

export function drawMarker(c, marker, point) {
  const color = marker.online ? DARK.lab : DARK.labOffline;
  c.save();
  c.fillStyle = color;
  c.beginPath();
  c.arc(point[0], point[1], 3.5, 0, Math.PI * 2);
  c.fill();
  c.strokeStyle = color;
  c.lineWidth = 1;
  c.setLineDash(marker.online ? [] : [3, 3]);
  c.beginPath();
  c.arc(point[0], point[1], 11, 0, Math.PI * 2);
  c.stroke();
  c.setLineDash([]);
  c.font = LAB_FONT;
  c.textBaseline = 'middle';
  c.fillStyle = DARK.labText;
  c.fillText(marker.label, point[0] + 15, point[1]);
  c.restore();
}

export function drawStars(c, w, h, stars) {
  for (const s of stars) {
    if (s.bright) {
      const g = c.createRadialGradient(s.x * w, s.y * h, 0, s.x * w, s.y * h, 5);
      g.addColorStop(0, 'rgba(255,255,255,.5)');
      g.addColorStop(1, 'rgba(255,255,255,0)');
      c.fillStyle = g;
      c.fillRect(s.x * w - 5, s.y * h - 5, 10, 10);
    }
    c.fillStyle = `rgba(229,236,245,${s.alpha})`;
    c.beginPath();
    c.arc(s.x * w, s.y * h, s.r, 0, Math.PI * 2);
    c.fill();
  }
}
