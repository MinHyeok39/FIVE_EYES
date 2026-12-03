import {geoNaturalEarth1, geoPath} from 'd3-geo';
import {FLAT_CENTRE_LON, fitFlat, flatRoute, insideOutline} from './flatMath';
import {LABEL_ALPHA, labelCount, placeLabels} from './mapLabels';
import {ArcBatch, DARK, SEA_LAND_ALPHA, drawMarker, drawRegion, labBox, lineStep, regionBox, rippleStep} from './mapDraw';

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
 * The flat view (Natural Earth projection, centred on Korea at 127°E since 10-9), same dark tone as the globe. It keeps the
 * country names (10-4); the simulated counts sit on the continent names. Nothing on it moves but the lines and the counts,
 * so sea, land, borders and names are drawn once per size or zoom into one picture.
 */
export class FlatView {
  constructor(canvas, map) {
    this.canvas = canvas;
    this.context = canvas.getContext('2d');
    this.map = map;
    this.projection = geoNaturalEarth1().rotate([-FLAT_CENTRE_LON, 0]);
    this.zoom = 1;
    this.regionAt = {};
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
    fitFlat(this.projection, this.width, this.height, this.zoom);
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
    b.globalAlpha = SEA_LAND_ALPHA;
    b.fill();
    b.globalAlpha = 1;
    b.strokeStyle = DARK.rim;
    b.lineWidth = 1;
    b.stroke();
    b.beginPath();
    path(this.map.land);
    b.fillStyle = DARK.land;
    b.globalAlpha = SEA_LAND_ALPHA;
    b.fill();
    b.globalAlpha = 1;
    b.strokeStyle = DARK.coast;
    b.lineWidth = 0.8;
    b.stroke();
    b.beginPath();
    path(this.map.borders);
    b.strokeStyle = DARK.border;
    b.lineWidth = 0.5;
    b.stroke();
    // Region boxes are kept inside the map outline (10-9: South America sits at the seam); the frame draws them here too.
    const boxes = Object.entries(regions || {}).map(([key, region]) => {
      const p = this.projection([region.lon, region.lat]), box = regionBox(b, key, region, WIDEST_COUNT, (textSize || 11) + 1, p[0], p[1]);
      box.x = insideOutline(this.projection, box);
      return [key, box];
    });
    this.regionAt = Object.fromEntries(boxes.map(([key, box]) => [key, [box.x, box.y]]));
    if (names?.sprites) {
      const items = [];
      if (marker) items.push(labBox(b, marker, this.projection([marker.lon, marker.lat])));
      for (const [, box] of boxes) items.push(box);
      const n = labelCount(this.zoom, names.candidates.length);
      for (let i = 0; i < n; i++) {
        const l = names.candidates[i], sprite = names.sprites.get(l.key), p = this.projection([l.lon, l.lat]);
        if (!sprite || !p) continue;
        const box = {key: l.key, kind: 'name', x: p[0], y: p[1], w: sprite.w, h: sprite.h, sprite};
        box.x = insideOutline(this.projection, box);
        items.push(box);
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
        const p = this.regionAt[key] || this.projection([region.lon, region.lat]);
        drawRegion(c, regionBox(c, key, region, scene.counts[key] || 0, scene.textSize + 1, p[0], p[1]));
      }
    }
    if (scene.marker) drawMarker(c, scene.marker, this.projection([scene.marker.lon, scene.marker.lat]));
    return true;
  }

  /**
   * Each line's points are made once per size or zoom (flatMath.flatRoute): a raised Bezier, or for a line across the seam the
   * raised curve that leaves one edge and comes in at the other. A frame draws the points up to how far the line has grown.
   */
  drawLines(c, flow) {
    const batch = new ArcBatch();
    flow.arcs.forEach((arc, i) => {
      let g = arc.flat;
      if (!g || g.version !== this.version) g = arc.flat = {version: this.version, ...flatRoute(this.projection, arc.from, arc.to)};
      const dim = flow.dim(i), phase = flow.phase(arc), points = g.points;
      const end = phase.stage === 'grow' ? phase.t : 1;
      let prev = points[0], k = 1;
      for (; k < points.length && points[k][2] <= end; k++) {
        const p = points[k];
        if (k !== g.gap) batch.segment(arc.color, lineStep(phase, p[2], end, dim), prev[0], prev[1], p[0], p[1]);
        prev = p;
      }
      if (k < points.length && k !== g.gap && end > prev[2]) {
        const p = points[k], f = (end - prev[2]) / (p[2] - prev[2]), x = prev[0] + (p[0] - prev[0]) * f, y = prev[1] + (p[1] - prev[1]) * f;
        batch.segment(arc.color, lineStep(phase, end, end, dim), prev[0], prev[1], x, y);
        prev = [x, y];
      }
      if (phase.stage === 'grow' && !dim) batch.head(arc.color, prev[0], prev[1]);
      if (phase.stage !== 'fade') batch.source(arc.color, g.a[0], g.a[1]);
      if (phase.ripple != null) batch.ring(arc.color, dim ? 0 : rippleStep(phase.ripple), g.b[0], g.b[1], 3 + 14 * phase.ripple);
    });
    batch.flush(c);
  }
}
