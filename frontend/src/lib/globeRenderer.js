import {geoGraticule, geoOrthographic, geoPath} from 'd3-geo';
import {BASE_SPEED, CENTER_Y_RATIO, INITIAL_ROTATE, RADIUS_RATIO, arcPoints, frameTier, isFront, seededStars, visibleArcs} from './globeMath';

const MAX_DPR = 1.5;
const MIN_ZOOM = 0.55, MAX_ZOOM = 1.75;
const GRATICULE = geoGraticule().step([15, 15])();
const STARS = seededStars();

function layer(width, height) {
  const canvas = document.createElement('canvas');
  canvas.width = Math.ceil(width);
  canvas.height = Math.ceil(height);
  return canvas;
}

/**
 * Two canvases: the sky is drawn once per size, the globe only when its rotation, size or data changes.
 * Ocean, atmosphere and night shading are sprites, so a frame costs one projection of land and graticule.
 * With nothing to animate no requestAnimationFrame callback stays scheduled, so the loop costs nothing.
 */
export class GlobeRenderer {
  constructor(sky, globe, land, onChange = () => {}) {
    this.sky = sky;
    this.globe = globe;
    this.land = land;
    this.onChange = onChange;
    this.context = globe.getContext('2d');
    this.projection = geoOrthographic().rotate(INITIAL_ROTATE).clipAngle(90).precision(0.7);
    this.path = geoPath(this.projection, this.context);
    this.rotate = [...INITIAL_ROTATE];
    this.zoom = 1;
    this.marker = null;
    this.arcs = [];
    this.flags = {paused: false, hidden: document.hidden, reduced: false, tooSlow: false};
    this.raf = null;
    this.redrawQueued = null;
    this.average = 0;
    this.tier = frameTier(0);
    this.times = [];
    this.stats = {skyDraws: 0, spriteBuilds: 0, globeDraws: 0, loops: 0};
    this.tick = this.tick.bind(this);
    this.onVisibility = () => this.setFlag('hidden', document.hidden);
    document.addEventListener('visibilitychange', this.onVisibility);
    this.motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    this.onMotion = () => this.setFlag('reduced', this.motion.matches);
    this.motion.addEventListener('change', this.onMotion);
    this.flags.reduced = this.motion.matches;
  }

  get running() {
    const {paused, hidden, reduced, tooSlow} = this.flags;
    return !paused && !hidden && !reduced && !tooSlow;
  }

  /** Why the globe is still, for the screen and the help panel. */
  get stateLabel() {
    if (this.flags.reduced) return '회전 없음(모션 줄이기 설정)';
    if (this.flags.tooSlow) return '회전 정지(그리기가 느려 자동 정지)';
    if (this.flags.paused) return '일시정지';
    if (this.flags.hidden) return '탭 숨김으로 정지';
    return this.tier.speed < 1 ? '회전 중(자동 감속)' : '회전 중';
  }

  setFlag(name, value) {
    if (this.flags[name] === value) return;
    this.flags[name] = value;
    this.sync();
  }

  /** Resuming also clears an automatic stop, so the user can always try again. */
  setPaused(paused) {
    if (!paused) {
      this.flags.tooSlow = false;
      this.average = 0;
      this.tier = frameTier(0);
      this.times = [];
    }
    this.flags.paused = paused;
    this.sync();
  }

  sync() {
    if (this.running && this.raf === null) {
      this.last = this.lastDraw = performance.now();
      this.raf = requestAnimationFrame(this.tick);
    } else if (!this.running && this.raf !== null) {
      cancelAnimationFrame(this.raf);
      this.raf = null;
    }
    this.onChange();
  }

  tick(now) {
    this.stats.loops++;
    this.raf = requestAnimationFrame(this.tick);
    if (now - this.lastDraw < this.tier.interval - 1) return;
    const seconds = Math.min((now - this.lastDraw) / 1000, 0.5);
    this.lastDraw = now;
    this.rotate = [this.rotate[0] + BASE_SPEED * this.tier.speed * seconds, this.rotate[1]];
    const spent = this.draw();
    this.average = this.average ? this.average * 0.8 + spent * 0.2 : spent;
    const next = frameTier(this.average);
    const changed = next.speed !== this.tier.speed;
    this.tier = next;
    if (next.stop && this.times.length >= 5) {
      this.flags.tooSlow = true;
      this.sync();
    } else if (changed) {
      this.onChange();
    }
  }

  /** One redraw for a change while the loop may be stopped. */
  requestRedraw() {
    if (this.raf !== null || this.redrawQueued !== null) return;
    this.redrawQueued = requestAnimationFrame(() => {
      this.redrawQueued = null;
      this.draw();
    });
  }

  resize(width, height) {
    if (!width || !height) return;
    this.width = width;
    this.height = height;
    this.dpr = Math.min(window.devicePixelRatio || 1, MAX_DPR);
    for (const canvas of [this.sky, this.globe]) {
      canvas.width = Math.round(width * this.dpr);
      canvas.height = Math.round(height * this.dpr);
    }
    this.drawSky();
    this.buildSprites();
    this.requestRedraw();
  }

  setZoom(factor) {
    this.zoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, this.zoom * factor));
    this.buildSprites();
    this.requestRedraw();
  }

  setMarker(marker) {
    this.marker = marker;
    this.requestRedraw();
  }

  setArcs(arcs) {
    this.arcs = visibleArcs(arcs);
    this.requestRedraw();
  }

  get geometry() {
    return {cx: this.width / 2, cy: this.height * CENTER_Y_RATIO, r: Math.min(this.width, this.height) * RADIUS_RATIO * this.zoom};
  }

  drawSky() {
    this.stats.skyDraws++;
    const c = this.sky.getContext('2d'), {width: w, height: h, dpr} = this;
    c.setTransform(dpr, 0, 0, dpr, 0, 0);
    // Deep navy with a soft light in the middle, from the ocean colours below (no new colour).
    c.fillStyle = '#040C22';
    c.fillRect(0, 0, w, h);
    for (const [x, y, rx, ry, color, alpha] of [[0.5, 0.45, 0.48, 0.46, '11,33,80', 0.6], [0.21, 0.29, 0.29, 0.24, '30,58,95', 0.35], [0.82, 0.69, 0.26, 0.27, '59,42,95', 0.22]]) {
      c.save();
      c.translate(x * w, y * h);
      c.scale(rx * w, ry * h);
      const g = c.createRadialGradient(0, 0, 0, 0, 0, 1);
      g.addColorStop(0, `rgba(${color},${alpha})`);
      g.addColorStop(1, `rgba(${color},0)`);
      c.fillStyle = g;
      c.beginPath();
      c.arc(0, 0, 1, 0, Math.PI * 2);
      c.fill();
      c.restore();
    }
    for (const s of STARS) {
      if (s.bright) {
        const g = c.createRadialGradient(s.x * w, s.y * h, 0, s.x * w, s.y * h, 5);
        g.addColorStop(0, 'rgba(255,255,255,.55)');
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

  buildSprites() {
    if (!this.width) return;
    this.stats.spriteBuilds++;
    const {r} = this.geometry, size = r * 2.3, half = size / 2, d = this.dpr;
    const base = layer(size * d, size * d), b = base.getContext('2d');
    b.scale(d, d);
    const atmosphere = b.createRadialGradient(half, half, r * 0.98, half, half, r * 1.09);
    atmosphere.addColorStop(0, 'rgba(96,165,250,.32)');
    atmosphere.addColorStop(1, 'rgba(96,165,250,0)');
    b.fillStyle = atmosphere;
    b.beginPath();
    b.arc(half, half, r * 1.09, 0, Math.PI * 2);
    b.fill();
    const ocean = b.createRadialGradient(half + r * 0.24, half - r * 0.32, 0, half + r * 0.24, half - r * 0.32, r * 1.44);
    ocean.addColorStop(0, '#173B7A');
    ocean.addColorStop(0.55, '#0B2150');
    ocean.addColorStop(1, '#040C22');
    b.fillStyle = ocean;
    b.beginPath();
    b.arc(half, half, r, 0, Math.PI * 2);
    b.fill();
    const shade = layer(size * d, size * d), s = shade.getContext('2d');
    s.scale(d, d);
    const night = s.createRadialGradient(half + r * 0.32, half - r * 0.36, 0, half + r * 0.32, half - r * 0.36, r * 1.56);
    night.addColorStop(0.35, 'rgba(0,0,0,0)');
    night.addColorStop(0.8, 'rgba(0,0,0,.85)');
    night.addColorStop(1, 'rgba(0,0,0,.85)');
    s.fillStyle = night;
    s.beginPath();
    s.arc(half, half, r, 0, Math.PI * 2);
    s.fill();
    s.strokeStyle = 'rgba(147,197,253,.35)';
    s.lineWidth = 1;
    s.stroke();
    const {cx, cy} = this.geometry;
    const land = this.context.createLinearGradient(cx + r * 0.6, cy - r * 0.8, cx - r * 0.8, cy + r * 0.8);
    land.addColorStop(0, '#4F8EF7');
    land.addColorStop(0.55, '#2563EB');
    land.addColorStop(1, '#173E9E');
    this.sprites = {base, shade, size, land};
  }

  draw() {
    if (!this.width || !this.sprites) return 0;
    const started = performance.now();
    const c = this.context, {cx, cy, r} = this.geometry, {base, shade, size, land} = this.sprites, half = size / 2, d = this.dpr;
    c.setTransform(d, 0, 0, d, 0, 0);
    c.clearRect(0, 0, this.width, this.height);
    c.drawImage(base, cx - half, cy - half, size, size);
    this.projection.rotate(this.rotate).scale(r).translate([cx, cy]);
    c.save();
    c.beginPath();
    c.arc(cx, cy, r, 0, Math.PI * 2);
    c.clip();
    c.beginPath();
    this.path(GRATICULE);
    c.strokeStyle = 'rgba(59,130,246,.16)';
    c.lineWidth = 0.8;
    c.stroke();
    c.beginPath();
    this.path(this.land);
    c.globalAlpha = 0.92;
    c.fillStyle = land;
    c.fill();
    c.globalAlpha = 1;
    c.strokeStyle = 'rgba(147,197,253,.55)';
    c.lineWidth = 0.8;
    c.stroke();
    c.restore();
    c.drawImage(shade, cx - half, cy - half, size, size);
    this.drawArcs(c, r, cx, cy);
    this.drawMarker(c);
    const spent = performance.now() - started;
    this.stats.globeDraws++;
    this.times.push(spent);
    if (this.times.length > 240) this.times.shift();
    return spent;
  }

  drawMarker(c) {
    const m = this.marker;
    if (!m || !isFront([m.lon, m.lat], this.rotate)) return;
    const point = this.projection([m.lon, m.lat]);
    if (!point) return;
    const color = m.online ? '#22D3EE' : '#94A3B8';
    c.fillStyle = color;
    c.beginPath();
    c.arc(point[0], point[1], 3.5, 0, Math.PI * 2);
    c.fill();
    c.strokeStyle = color;
    c.lineWidth = 1;
    c.setLineDash(m.online ? [] : [3, 3]);
    c.beginPath();
    c.arc(point[0], point[1], 11, 0, Math.PI * 2);
    c.stroke();
    c.setLineDash([]);
    c.font = "11px 'Roboto Mono', monospace";
    c.fillStyle = '#CBD5E1';
    c.fillText(m.label, point[0] + 15, point[1] + 4);
  }

  /** A wide faint stroke under the line gives the glow; canvas blur is too slow on a software renderer. */
  drawArcs(c, r, cx, cy) {
    for (const arc of this.arcs) {
      const points = arcPoints(arc.from, arc.to, this.rotate, r, cx, cy);
      for (const [width, alpha] of [[4.4, 0.18], [1.6, 0.9]]) {
        c.beginPath();
        let drawing = false;
        for (const p of points) {
          if (!p.front) { drawing = false; continue; }
          if (drawing) c.lineTo(p.x, p.y); else c.moveTo(p.x, p.y);
          drawing = true;
        }
        c.strokeStyle = arc.color;
        c.lineWidth = width;
        c.globalAlpha = alpha * arc.alpha;
        c.stroke();
      }
      c.globalAlpha = arc.alpha;
      if (points[0].front) {
        c.fillStyle = arc.color;
        c.beginPath();
        c.arc(points[0].x, points[0].y, 3, 0, Math.PI * 2);
        c.fill();
        if (arc.label) {
          c.font = "10px 'Roboto Mono', monospace";
          c.fillText(arc.label, points[0].x + 6, points[0].y - 6);
        }
      }
      c.globalAlpha = 1;
    }
  }

  /** Draw time of recent frames in milliseconds. */
  frameReport() {
    const sorted = [...this.times].sort((a, b) => a - b);
    if (!sorted.length) return {frames: 0};
    const pick = q => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * q))];
    return {frames: sorted.length, average: sorted.reduce((a, b) => a + b, 0) / sorted.length, p95: pick(0.95), max: sorted[sorted.length - 1]};
  }

  destroy() {
    if (this.raf !== null) cancelAnimationFrame(this.raf);
    if (this.redrawQueued !== null) cancelAnimationFrame(this.redrawQueued);
    this.raf = this.redrawQueued = null;
    document.removeEventListener('visibilitychange', this.onVisibility);
    this.motion.removeEventListener('change', this.onMotion);
  }
}
