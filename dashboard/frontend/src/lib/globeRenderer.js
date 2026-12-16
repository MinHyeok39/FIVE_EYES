import {geoOrthographic, geoPath} from 'd3-geo';
import {CENTER_Y_RATIO, INITIAL_ROTATE, RADIUS_RATIO, ROUTE_SEGMENTS, liftOf, projectVector, unitVector, viewCos, viewRotation} from './globeMath';
import {LABEL_ALPHA, limbAlpha, placeLabels} from './mapLabels';
import {ArcBatch, DARK, SEA_LAND_ALPHA, drawMarker, drawRegion, labBox, lineStep, regionBox, rippleStep} from './mapDraw';

export const MIN_ZOOM = 0.55, MAX_ZOOM = 1.75;
// Land sits on its own shadow, offset away from the light (upper left), so it looks slightly raised (10-4).
const LAND_SHADOW_PX = 1.5;

function layer(width, height) {
  const canvas = document.createElement('canvas');
  canvas.width = Math.ceil(width);
  canvas.height = Math.ceil(height);
  return canvas;
}

/**
 * The globe view of the attack map, dark tone (P7-1 directives 10-2, 10-4), Canvas 2D only. Lit from the upper left:
 * a brighter grey-green there, darker away from it and at the edge, a faint highlight; near-black land raised on a small
 * shadow, a coastline brighter on the lit side, faint borders; a green-teal atmosphere, thicker on the lit side.
 * Continent names only (country names are on the flat view), with the simulated count above while the simulation is on.
 * Sprites are made per size; a frame projects land and borders once each.
 */
export class GlobeView {
  constructor(canvas, map) {
    this.canvas = canvas;
    this.context = canvas.getContext('2d');
    this.map = map;
    this.projection = geoOrthographic().rotate(INITIAL_ROTATE).clipAngle(90).precision(0.7);
    this.path = geoPath(this.projection, this.context);
    this.rotate = [...INITIAL_ROTATE];
    this.zoom = 1;
    this.labelState = new Map();
    this.draws = 0;
  }

  resize(width, height, dpr) {
    this.width = width;
    this.height = height;
    this.dpr = dpr;
    this.canvas.width = Math.round(width * dpr);
    this.canvas.height = Math.round(height * dpr);
    this.buildSprites();
  }

  setZoom(factor) {
    this.zoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, this.zoom * factor));
    this.buildSprites();
  }

  get geometry() {
    return {cx: this.width / 2, cy: this.height * CENTER_Y_RATIO, r: Math.min(this.width, this.height) * RADIUS_RATIO * this.zoom};
  }

  buildSprites() {
    if (!this.width) return;
    const {cx, cy, r} = this.geometry, size = r * 2.5, half = size / 2, d = this.dpr;
    const lx = half - r * 0.35, ly = half - r * 0.38;
    const base = layer(size * d, size * d), b = base.getContext('2d');
    b.scale(d, d);
    // Atmosphere: an even thin ring, and a second one moved towards the light, so it is thicker on the lit side.
    // It is drawn outside the sphere only (even-odd clip): the sea over it is 0.8 opaque since 12-03, and the glow's inner
    // disk, hidden under an opaque sea until then, would tint it. Outside the sphere it is what it was.
    b.save();
    b.beginPath();
    b.rect(0, 0, size, size);
    b.arc(half, half, r, 0, Math.PI * 2);
    b.clip('evenodd');
    for (const [ox, oy, inner, outer, alpha] of [[0, 0, 0.97, 1.13, 0.2], [-0.06, -0.07, 0.95, 1.18, 0.16]]) {
      const x = half + ox * r, y = half + oy * r;
      const glow = b.createRadialGradient(x, y, r * inner, x, y, r * outer);
      glow.addColorStop(0, `rgba(${DARK.atmosphere},${alpha})`);
      glow.addColorStop(1, `rgba(${DARK.atmosphere},0)`);
      b.fillStyle = glow;
      b.beginPath();
      b.arc(x, y, r * outer, 0, Math.PI * 2);
      b.fill();
    }
    b.restore();
    const ocean = b.createRadialGradient(lx, ly, 0, lx, ly, r * 1.55);
    ocean.addColorStop(0, DARK.oceanLight);
    ocean.addColorStop(0.45, DARK.oceanMid);
    ocean.addColorStop(1, DARK.oceanEdge);
    b.fillStyle = ocean;
    b.globalAlpha = SEA_LAND_ALPHA;
    b.beginPath();
    b.arc(half, half, r, 0, Math.PI * 2);
    b.fill();
    b.globalAlpha = 1;
    // Over land and sea: darker away from the light and at the edge, a faint highlight near the light, a thin rim.
    const shade = layer(size * d, size * d), s = shade.getContext('2d');
    s.scale(d, d);
    const dark = s.createRadialGradient(lx, ly, 0, lx, ly, r * 1.65);
    dark.addColorStop(0.35, 'rgba(0,0,0,0)');
    dark.addColorStop(0.8, DARK.shadeMid);
    dark.addColorStop(1, DARK.shadeEdge);
    s.fillStyle = dark;
    s.beginPath();
    s.arc(half, half, r, 0, Math.PI * 2);
    s.fill();
    const shine = s.createRadialGradient(lx + r * 0.05, ly + r * 0.05, 0, lx + r * 0.05, ly + r * 0.05, r * 0.55);
    shine.addColorStop(0, `rgba(${DARK.specular},.09)`);
    shine.addColorStop(1, `rgba(${DARK.specular},0)`);
    s.fillStyle = shine;
    s.fill();
    s.strokeStyle = DARK.rim;
    s.lineWidth = 1;
    s.stroke();
    // Coastline brighter on the lit side.
    const coast = this.context.createLinearGradient(cx - r * 0.7, cy - r * 0.75, cx + r * 0.7, cy + r * 0.75);
    coast.addColorStop(0, DARK.coastLit);
    coast.addColorStop(0.5, DARK.coastMid);
    coast.addColorStop(1, DARK.coastDark);
    this.sprites = {base, shade, size, coast};
  }

  /** scene: {flow, sim, arcs, marker, regions, counts, textSize}. Returns false before the first size. */
  draw(scene) {
    if (!this.width || !this.sprites) return false;
    this.draws++;
    const c = this.context, {cx, cy, r} = this.geometry, {base, shade, size, coast} = this.sprites, half = size / 2, d = this.dpr;
    c.setTransform(d, 0, 0, d, 0, 0);
    c.clearRect(0, 0, this.width, this.height);
    c.drawImage(base, cx - half, cy - half, size, size);
    this.projection.rotate(this.rotate).scale(r).translate([cx, cy]);
    const land = new Path2D();
    geoPath(this.projection, land)(this.map.land);
    c.save();
    c.beginPath();
    c.arc(cx, cy, r, 0, Math.PI * 2);
    c.clip();
    c.translate(LAND_SHADOW_PX, LAND_SHADOW_PX);
    c.fillStyle = DARK.landShadow;
    c.fill(land);
    c.translate(-LAND_SHADOW_PX, -LAND_SHADOW_PX);
    c.fillStyle = DARK.land;
    c.globalAlpha = SEA_LAND_ALPHA;
    c.fill(land);
    c.globalAlpha = 1;
    c.strokeStyle = coast;
    c.lineWidth = 0.8;
    c.stroke(land);
    c.beginPath();
    this.path(this.map.borders);
    c.strokeStyle = DARK.border;
    c.lineWidth = 0.5;
    c.stroke();
    c.restore();
    c.drawImage(shade, cx - half, cy - half, size, size);

    if (scene.arcs) this.drawLines(c, scene.flow, viewRotation(this.rotate), r, cx, cy);
    const {shown, lab} = this.placeTexts(c, scene);
    for (const box of shown) if (box.kind === 'region') drawRegion(c, box);
    if (lab) drawMarker(c, scene.marker, lab);
    return true;
  }

  /** LAB first, then continent names (with their simulated count, larger count first); only the front side, fading at the edge. */
  placeTexts(c, scene) {
    const items = [];
    let lab = null;
    const m = scene.marker;
    if (m && viewCos([m.lon, m.lat], this.rotate) > 0) {
      lab = this.projection([m.lon, m.lat]);
      items.push(labBox(c, m, lab));
    }
    const regions = [];
    for (const [key, region] of Object.entries(scene.regions)) {
      const alpha = limbAlpha(viewCos([region.lon, region.lat], this.rotate)) / LABEL_ALPHA;
      if (alpha < 0.03) continue;
      const p = this.projection([region.lon, region.lat]), count = scene.sim ? scene.counts[key] || 0 : null;
      const box = regionBox(c, key, region, count, scene.textSize + 1, p[0], p[1]);
      box.alpha = alpha;
      regions.push([count || 0, box]);
    }
    regions.sort((a, b) => b[0] - a[0]).forEach(([, box]) => items.push(box));
    return {shown: placeLabels(items, this.labelState), lab};
  }

  /**
   * Each attack is a line that grows from the source to the target, stays whole, then fades (10-4). Points the globe hides
   * (behind it and inside its disc) are not drawn, so a line from the far side comes into view from behind the globe's edge.
   */
  drawLines(c, flow, rot, r, cx, cy) {
    const batch = new ArcBatch();
    flow.arcs.forEach((arc, i) => {
      const dim = flow.dim(i), phase = flow.phase(arc), v = arc.path;
      const end = phase.stage === 'grow' ? phase.t : 1, last = Math.floor(end * ROUTE_SEGMENTS);
      let prev = null;
      for (let k = 0; k <= last; k++) {
        const o = k * 4, p = projectVector(rot, v[o], v[o + 1], v[o + 2], v[o + 3], r, cx, cy);
        if (prev?.visible && p.visible) batch.segment(arc.color, lineStep(phase, k / ROUTE_SEGMENTS, end, dim), prev.x, prev.y, p.x, p.y);
        prev = p;
      }
      if (end * ROUTE_SEGMENTS > last) {
        const [x, y, z] = unitVector(arc.route(end)), p = projectVector(rot, x, y, z, liftOf(arc.distance, end), r, cx, cy);
        if (prev?.visible && p.visible) batch.segment(arc.color, lineStep(phase, end, end, dim), prev.x, prev.y, p.x, p.y);
        prev = p;
      }
      if (phase.stage === 'grow' && prev?.visible && !dim) batch.head(arc.color, prev.x, prev.y);
      if (phase.stage !== 'fade') {
        const s = projectVector(rot, v[0], v[1], v[2], 1, r, cx, cy);
        if (s.visible) batch.source(arc.color, s.x, s.y);
      }
      if (phase.ripple != null) {
        const o = ROUTE_SEGMENTS * 4, p = projectVector(rot, v[o], v[o + 1], v[o + 2], 1, r, cx, cy);
        if (!p.visible) return;
        const step = dim ? 0 : rippleStep(phase.ripple);
        batch.ring(arc.color, step, p.x, p.y, 3 + 14 * phase.ripple);
        const dx = p.x - cx, dy = p.y - cy, len = Math.hypot(dx, dy) || 1, pillar = 18 * (1 - phase.ripple);
        batch.segment(arc.color, step, p.x, p.y, p.x + (dx / len) * pillar, p.y + (dy / len) * pillar);
      }
    });
    batch.flush(c);
  }
}
