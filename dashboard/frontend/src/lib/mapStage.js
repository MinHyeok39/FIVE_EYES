import {BASE_SPEED, frameTier, seededStars} from './globeMath';
import {FlatView} from './flatRenderer';
import {GlobeView} from './globeRenderer';
import {DARK, drawStars} from './mapDraw';
import {labelSprite} from './mapLabels';

const MAX_DPR = 1.5;
const FADE_MS = 320;
const RESUME_MS = 3000;
const DRAG_DEG_PER_PX = 0.25;
const MAX_TILT = 60;
const STARS = seededStars();
// Country names (flat view) are 11px, 10px on the narrow layout (the intro's 1340px breakpoint); continent names one step up.
const nameSize = width => (width <= 1340 ? 10 : 11);

/**
 * The attack map: a sky canvas under two view canvases (globe, flat) that cross-fade, one loop, one simulated flow.
 * The flow is shared, so switching views continues it. With nothing to animate (paused, hidden tab, reduced motion,
 * stopped as too slow) no requestAnimationFrame callback stays scheduled. The frame time covers the flow step and drawing.
 */
export class MapStage {
  constructor({sky, globe, flat}, map, flow, regions, view, onChange = () => {}) {
    this.sky = sky;
    this.canvases = {globe, flat};
    this.globe = new GlobeView(globe, map);
    this.flat = new FlatView(flat, map);
    this.map = map;
    this.flow = flow;
    this.regions = regions;
    this.view = view;
    this.onChange = onChange;
    this.simOn = true;
    this.marker = null;
    this.names = null;
    this.nameToken = 0;
    this.flags = {paused: false, hidden: document.hidden, reduced: false, tooSlow: false};
    this.raf = null;
    this.redrawQueued = null;
    this.average = 0;
    this.tier = frameTier(0);
    this.times = [];
    this.stats = {loops: 0, frames: 0};
    this.fadeUntil = 0;
    this.dragging = false;
    this.resumeAt = 0;
    this.tick = this.tick.bind(this);
    this.onVisibility = () => this.setFlag('hidden', document.hidden);
    document.addEventListener('visibilitychange', this.onVisibility);
    this.motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    this.onMotion = () => this.setFlag('reduced', this.motion.matches);
    this.motion.addEventListener('change', this.onMotion);
    this.flags.reduced = this.motion.matches;
    this.showView(false);
  }

  get running() {
    const {paused, hidden, reduced, tooSlow} = this.flags;
    return !paused && !hidden && !reduced && !tooSlow;
  }

  /** Why the map is still, for the screen and the help panel. */
  get stateLabel() {
    if (this.flags.reduced) return '움직임 없음(모션 줄이기 설정)';
    if (this.flags.tooSlow) return '정지(그리기가 느려 자동 정지)';
    if (this.flags.paused) return '일시정지';
    if (this.flags.hidden) return '탭 숨김으로 정지';
    const moving = this.view === 'globe' ? '회전 중' : '재생 중';
    return this.tier.speed < 1 ? `${moving}(자동 감속)` : moving;
  }

  get canDrag() {
    return this.view === 'globe';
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
      this.lastDraw = performance.now();
      this.raf = requestAnimationFrame(this.tick);
    } else if (!this.running && this.raf !== null) {
      cancelAnimationFrame(this.raf);
      this.raf = null;
    }
    this.requestRedraw();
    this.onChange();
  }

  tick(now) {
    this.stats.loops++;
    this.raf = requestAnimationFrame(this.tick);
    if (now - this.lastDraw < this.tier.interval - 1) return;
    const ms = Math.min(now - this.lastDraw, 500);
    this.lastDraw = now;
    const spent = this.frame(ms);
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

  /** One frame: move by ms (0 = draw only), then draw the visible view, both while they cross-fade. */
  frame(ms) {
    const started = performance.now();
    if (ms > 0) {
      if (this.view === 'globe' && !this.dragging && started >= this.resumeAt) {
        this.globe.rotate = [this.globe.rotate[0] + (BASE_SPEED * this.tier.speed * ms) / 1000, this.globe.rotate[1]];
      }
      if (this.simOn) this.flow.advance(ms);
    }
    const scene = {flow: this.flow, sim: this.simOn, arcs: this.simOn && !this.flags.reduced, marker: this.marker,
                   names: this.names, regions: this.regions, counts: this.flow.regions, textSize: this.nameSize || 11};
    const fading = started < this.fadeUntil;
    let drew = false;
    if (this.view === 'globe' || fading) drew = this.globe.draw(scene) || drew;
    if (this.view === 'flat' || fading) drew = this.flat.draw(scene) || drew;
    const spent = performance.now() - started;
    if (drew) {
      this.stats.frames++;
      this.times.push(spent);
      if (this.times.length > 240) this.times.shift();
    }
    return spent;
  }

  /** One frame for a change while the loop may be stopped. */
  requestRedraw() {
    if (this.raf !== null || this.redrawQueued !== null) return;
    this.redrawQueued = requestAnimationFrame(() => {
      this.redrawQueued = null;
      this.frame(0);
    });
  }

  resize(width, height) {
    if (!width || !height) return;
    const dpr = Math.min(window.devicePixelRatio || 1, MAX_DPR);
    const namesStale = nameSize(width) !== this.nameSize || dpr !== this.dpr;
    this.width = width;
    this.height = height;
    this.dpr = dpr;
    this.sky.width = Math.round(width * dpr);
    this.sky.height = Math.round(height * dpr);
    this.drawSky();
    this.globe.resize(width, height, dpr);
    this.flat.resize(width, height, dpr);
    if (namesStale) {
      this.nameSize = nameSize(width);
      this.loadNames();
    }
    this.requestRedraw();
  }

  drawSky() {
    const c = this.sky.getContext('2d'), w = this.width, h = this.height, d = this.dpr, m = Math.max(w, h);
    c.setTransform(d, 0, 0, d, 0, 0);
    // No ground of its own (2026-12-03): the intro's ground (the console's, style.css) shows under the faint haze and the stars.
    c.clearRect(0, 0, w, h);
    const haze = c.createRadialGradient(w / 2, h / 2, m * 0.35, w / 2, h / 2, m * 0.8);
    haze.addColorStop(0, `rgba(${DARK.haze},0)`);
    haze.addColorStop(1, `rgba(${DARK.haze},.18)`);
    c.fillStyle = haze;
    c.fillRect(0, 0, w, h);
    drawStars(c, w, h, STARS);
  }

  /** Name sprites need the bundled mono font; until it is in, no names are drawn rather than names in a fallback font. */
  async loadNames() {
    const token = ++this.nameToken, size = this.nameSize, dpr = this.dpr;
    try {
      await document.fonts?.load(`${size}px 'Roboto Mono'`);
    } catch {
      // The sprites then use the next font in the list.
    }
    if (this.destroyed || token !== this.nameToken) return;
    this.names = {candidates: this.map.labels, sprites: new Map(this.map.labels.map(l => [l.key, labelSprite(l.text, size, dpr)]))};
    this.flat.setScene(this.flatScene());
    this.requestRedraw();
  }

  flatScene() {
    return {marker: this.marker, names: this.names, regions: this.regions, textSize: this.nameSize || 11};
  }

  setView(view) {
    if (view === this.view) return;
    this.view = view;
    this.dragging = false;
    this.fadeUntil = this.flags.reduced ? 0 : performance.now() + FADE_MS;
    this.showView(!this.flags.reduced);
    this.requestRedraw();
    this.onChange();
  }

  showView(animate) {
    for (const [name, canvas] of Object.entries(this.canvases)) {
      canvas.style.transition = animate ? `opacity ${FADE_MS - 20}ms ease` : 'none';
      canvas.style.opacity = name === this.view ? '1' : '0';
    }
  }

  setZoom(factor) {
    (this.view === 'globe' ? this.globe : this.flat).setZoom(factor);
    this.requestRedraw();
  }

  /** Off: the map empties to the LAB point only; the simulated totals stay where they were. */
  setSim(on) {
    if (this.simOn === on) return;
    this.simOn = on;
    if (!on) this.flow.clear();
    this.requestRedraw();
    this.onChange();
  }

  setMarker(marker) {
    this.marker = marker;
    this.flat.setScene(this.flatScene());
    this.requestRedraw();
  }

  /** The ?perf=1 load test: keeps n arcs on the map (0 = off). */
  setLoad(n) {
    this.flow.setLoad(n);
    this.times = [];
    this.requestRedraw();
  }

  dragStart() {
    this.dragging = true;
  }

  dragBy(dx, dy) {
    const [lon, lat] = this.globe.rotate;
    this.globe.rotate = [lon + dx * DRAG_DEG_PER_PX, Math.max(-MAX_TILT, Math.min(MAX_TILT, lat - dy * DRAG_DEG_PER_PX))];
    this.requestRedraw();
  }

  /** Auto rotation comes back a few seconds after the drag. */
  dragEnd() {
    this.dragging = false;
    this.resumeAt = performance.now() + RESUME_MS;
  }

  /** Time per frame (flow step and drawing) of the last 240 frames, in milliseconds. */
  frameReport() {
    const sorted = [...this.times].sort((a, b) => a - b);
    if (!sorted.length) return {frames: 0};
    const pick = q => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * q))];
    return {frames: sorted.length, average: sorted.reduce((a, b) => a + b, 0) / sorted.length, p95: pick(0.95), max: sorted[sorted.length - 1]};
  }

  destroy() {
    this.destroyed = true;
    if (this.raf !== null) cancelAnimationFrame(this.raf);
    if (this.redrawQueued !== null) cancelAnimationFrame(this.redrawQueued);
    this.raf = this.redrawQueued = null;
    document.removeEventListener('visibilitychange', this.onVisibility);
    this.motion.removeEventListener('change', this.onMotion);
  }
}
