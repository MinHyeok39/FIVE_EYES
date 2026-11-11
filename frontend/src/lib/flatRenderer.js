import {geoNaturalEarth1, geoPath} from 'd3-geo';
import {ROUTE_SEGMENTS, bezierAt, bezierControl} from './globeMath';
import {LABEL_ALPHA, labelCount, placeLabels} from './mapLabels';
import {ArcBatch, DARK, drawMarker, drawRegion, labBox, lineStep, regionBox, rippleStep} from './mapDraw';

export const MIN_FLAT_ZOOM = 0.8, MAX_FLAT_ZOOM = 2.5;
const SPHERE = {type: 'Sphere'};
// The widest simulated count a box is kept free for, so names never sit under a number that grows later.
const WIDEST_COUNT = 88888;

function layer(width, height) {
  const canvas = document.createElement('canvas');
  canvas.width = Math.ceil(width);
  canvas.height = Math.ceil(height);
  return canvas;
}

/**
 * The flat view (Natural Earth projection), same dark tone as the globe. It keeps the country names (10-4); the simulated
 * counts sit on the continent names. Nothing on it moves but the lines and the counts, so sea, land, borders and names
 * are drawn once per size or zoom into one picture.
 */
export class FlatView {
  constructor(canvas, map) {
    this.canvas = canvas;
    this.context = canvas.getContext('2d');
    this.map = map;
    this.projection = geoNaturalEarth1();
    this.zoom = 1;
    this.version = 0;
    this.scene = {};
    this.draws = 0;
  }

  resize(width, height, dpr) {
    this.width = width;
    this.height = height;
    this.dpr = dpr;
    this.canvas.width = Math.round(width * dpr);
    this.canvas.height = Math.round(height * dpr);
    this.fit();
  }

  setZoom(factor) {
    this.zoom = Math.max(MIN_FLAT_ZOOM, Math.min(MAX_FLAT_ZOOM, this.zoom * factor));
    this.fit();
  }

  /** marker, names, regions and text size decide the base picture; a change redraws it. */
  setScene(scene) {
    this.scene = scene;
    this.buildBase();
  }

  fit() {
    if (!this.width) return;
    const w = this.width, h = this.height, pad = w * 0.04;
    this.projection.fitExtent([[pad, h * 0.08], [w - pad, h * 0.92]], SPHERE);
    const s = this.projection.scale(), [tx, ty] = this.projection.translate();
    this.projection.scale(s * this.zoom).translate([w / 2 + (tx - w / 2) * this.zoom, h / 2 + (ty - h / 2) * this.zoom]);
    this.version++;
    this.buildBase();
  }

  buildBase() {
    if (!this.width) return;
    const {marker, names, regions, textSize} = this.scene, d = this.dpr;
    const base = layer(this.width * d, this.height * d), b = base.getContext('2d');
    b.scale(d, d);
    const path = geoPath(this.projection, b);
    b.beginPath();
    path(SPHERE);
    b.fillStyle = DARK.flatOcean;
    b.fill();
    b.strokeStyle = DARK.rim;
    b.lineWidth = 1;
    b.stroke();
    b.beginPath();
    path(this.map.land);
    b.fillStyle = DARK.land;
    b.fill();
    b.strokeStyle = DARK.coast;
    b.lineWidth = 0.8;
    b.stroke();
    b.beginPath();
    path(this.map.borders);
    b.strokeStyle = DARK.border;
    b.lineWidth = 0.5;
    b.stroke();
    if (names?.sprites) {
      const items = [];
      if (marker) items.push(labBox(b, marker, this.projection([marker.lon, marker.lat])));
      for (const [key, region] of Object.entries(regions || {})) {
        const p = this.projection([region.lon, region.lat]);
        items.push(regionBox(b, key, region, WIDEST_COUNT, textSize + 1, p[0], p[1]));
      }
      const n = labelCount(this.zoom, names.candidates.length);
      for (let i = 0; i < n; i++) {
        const l = names.candidates[i], sprite = names.sprites.get(l.key), p = this.projection([l.lon, l.lat]);
        if (sprite && p) items.push({key: l.key, kind: 'name', x: p[0], y: p[1], w: sprite.w, h: sprite.h, sprite});
      }
      b.globalAlpha = LABEL_ALPHA;
      for (const box of placeLabels(items, new Map())) {
        if (box.kind === 'name') b.drawImage(box.sprite.canvas, box.x - box.w / 2, box.y - box.h / 2, box.w, box.h);
      }
      b.globalAlpha = 1;
    }
    this.base = base;
  }

  draw(scene) {
    if (!this.width || !this.base) return false;
    this.draws++;
    const c = this.context, d = this.dpr;
    c.setTransform(d, 0, 0, d, 0, 0);
    c.clearRect(0, 0, this.width, this.height);
    c.drawImage(this.base, 0, 0, this.width, this.height);
    if (scene.arcs) this.drawLines(c, scene.flow);
    if (scene.sim) {
      for (const [key, region] of Object.entries(scene.regions)) {
        const p = this.projection([region.lon, region.lat]);
        drawRegion(c, regionBox(c, key, region, scene.counts[key] || 0, scene.textSize + 1, p[0], p[1]));
      }
    }
    if (scene.marker) drawMarker(c, scene.marker, this.projection([scene.marker.lon, scene.marker.lat]));
    return true;
  }

  /** A quadratic Bezier per line, raised by 0.3 x its length, grown from the source; the ends are projected once per size or zoom. */
  drawLines(c, flow) {
    const batch = new ArcBatch();
    flow.arcs.forEach((arc, i) => {
      let g = arc.flat;
      if (!g || g.version !== this.version) {
        const a = this.projection(arc.from), b = this.projection(arc.to);
        g = arc.flat = {version: this.version, a, b, control: bezierControl(a, b)};
      }
      const dim = flow.dim(i), phase = flow.phase(arc);
      const end = phase.stage === 'grow' ? phase.t : 1, last = Math.floor(end * ROUTE_SEGMENTS);
      let prev = g.a;
      for (let k = 1; k <= last; k++) {
        const p = bezierAt(g.a, g.control, g.b, k / ROUTE_SEGMENTS);
        batch.segment(arc.color, lineStep(phase, k / ROUTE_SEGMENTS, end, dim), prev[0], prev[1], p[0], p[1]);
        prev = p;
      }
      if (end * ROUTE_SEGMENTS > last) {
        const p = bezierAt(g.a, g.control, g.b, end);
        batch.segment(arc.color, lineStep(phase, end, end, dim), prev[0], prev[1], p[0], p[1]);
        prev = p;
      }
      if (phase.stage === 'grow' && !dim) batch.head(arc.color, prev[0], prev[1]);
      if (phase.stage !== 'fade') batch.source(arc.color, g.a[0], g.a[1]);
      if (phase.ripple != null) batch.ring(arc.color, dim ? 0 : rippleStep(phase.ripple), g.b[0], g.b[1], 3 + 14 * phase.ripple);
    });
    batch.flush(c);
  }
}
