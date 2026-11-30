import {useEffect, useLayoutEffect, useMemo, useRef, useState} from 'react';
import {Activity, Bell, ChevronsLeft, ChevronsRight, CircleHelp, Eye, EyeOff, Globe, Map as MapIcon, Minus, Pause, Play, Plus, Radar} from 'lucide-react';
import {AlertBoundary, AlertList, useAlertControl, useAlerts} from '../components/AlertCenter';
import {INTRO_WINDOW_SECONDS, introSeesList} from '../lib/alerts';
import AttackMap, {TrailKey} from '../components/AttackMap';
import {Legend, StackedArea} from '../components/Charts';
import Link from '../components/Link';
import {PanelHead} from '../components/Panel';
import {CHART, num} from '../lib/format';
import {INTRO_MEDIA, NO_DATA, attackRows, attackerRows, introDelta, introLayout, introTotal, layerRows, splitTileLabel, targetRows} from '../lib/introView';
import {TREND_RANGES, mapViewOf, perfOn, transitionOn, trendFix, trendLabel, trendRangeOf, withMapView, withTrendRange, withoutIntroKeys} from '../lib/mapQuery';
import {navigate} from '../lib/router';
import {beginTransition, originOf} from '../lib/transition';
import {INTRO_STATUS, connectionStatus, modeOf} from '../lib/status';
import {useApi} from '../lib/useApi';

// The intro always shows the last 24 hours with system traffic excluded, whatever the console filters are.
const QUERY = 'range=24h&exclude_system=true';
const WORLD_INDEXES = 'fiveeyes_fw · fiveeyes_ids · fiveeyes_web';

function useIntroData(path, auth, tick) {
  return useApi(`${path}?${QUERY}`, auth, tick);
}

function Clock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);
  const time = now.toLocaleTimeString('en-GB', {timeZone: 'Asia/Seoul', hour12: false});
  const day = now.toLocaleDateString('sv-SE', {timeZone: 'Asia/Seoul'});
  return (
    <>
      <span className="hud-time">{time}</span>
      <span className="hud-date">{day} KST</span>
    </>
  );
}

function HudPanel({title, subtitle, className = '', action, id, hidden, children}) {
  return (
    <section className={'hud-panel ' + className} id={id} hidden={hidden} aria-label={`${title} ${subtitle}`}>
      <PanelHead title={title} subtitle={subtitle} action={action} tone="hud" />
      {children}
    </section>
  );
}

/** The window's intro size step (the CSS media queries) and real height decide Top5/Top3 and scrolling (introLayout, 10-11). */
function readLayout() {
  const size = INTRO_MEDIA.find(([, query]) => window.matchMedia(query).matches)?.[0] || 'default';
  return introLayout(size, window.innerHeight);
}

function useIntroLayout() {
  const [layout, setLayout] = useState(readLayout);
  useEffect(() => {
    const update = () => setLayout(prev => {
      const next = readLayout();
      return next.size === prev.size && next.layout === prev.layout && next.top === prev.top && next.scroll === prev.scroll ? prev : next;
    });
    window.addEventListener('resize', update);
    return () => window.removeEventListener('resize', update);
  }, []);
  return layout;
}

/**
 * Recent alerts (10-9, filled in stage 4): the real alerts of the LAB, open by default and in memory only (a reload opens
 * it). Closed, it is a thin tab at the left edge with the bell, its name and the unread count (hud-recent-badge). While
 * open and on screen, what it lists counts as read. Focus follows to the control that is shown.
 */
function RecentAlerts({open, onOpen}) {
  const toggle = useRef(null), tab = useRef(null), moved = useRef(false);
  const {unread, markRead, state} = useAlerts();
  useEffect(() => {
    if (moved.current) (open ? toggle : tab).current?.focus();
  }, [open]);
  useEffect(() => {
    if (introSeesList({open, pageHidden: document.hidden})) markRead();
  }, [open, state.seq, markRead]);
  const set = next => {
    moved.current = true;
    onOpen(next);
  };
  const action = (
    <button ref={toggle} type="button" className="hud-recent-toggle" aria-expanded="true" aria-controls="hud-recent-panel"
            aria-label="최근 경보 접기" title="최근 경보 접기" onClick={() => set(false)}>
      <ChevronsLeft size={14} strokeWidth={1.5} aria-hidden="true" />
    </button>
  );
  return (
    <>
      <HudPanel title="최근 경보" subtitle="최근 1시간" className={'hud-recent' + (moved.current ? ' hud-shown' : '')} id="hud-recent-panel" hidden={!open} action={action}>
        <AlertBoundary><AlertList compact windowSeconds={INTRO_WINDOW_SECONDS} emptyText="최근 1시간 경보 없음" /></AlertBoundary>
      </HudPanel>
      <button ref={tab} type="button" className={'hud-recent-tab' + (moved.current ? ' hud-shown' : '')} hidden={open} aria-expanded="false"
              aria-controls="hud-recent-panel" aria-label={`최근 경보 펼치기${unread ? ` · 안 읽은 경보 ${unread}건` : ''}`} title="최근 경보 펼치기" onClick={() => set(true)}>
        <Bell size={14} strokeWidth={1.5} aria-hidden="true" />
        <span className="hud-recent-tab-text">최근 경보</span>
        <span className="hud-recent-badge mono" aria-hidden="true">{unread ? (unread > 99 ? '99+' : unread) : ''}</span>
      </button>
    </>
  );
}

/**
 * The right sidebar (10-11): accumulated events, attacker IPs, victim IPs and attack names in one group that folds the way
 * the recent alerts do, toward the right edge. The fold button sits in the first panel's heading (head(action)); folded,
 * a thin tab "관제 현황" stays left of the toolbar. Open by default and in memory only. Focus follows to the control shown.
 */
function Sidebar({open, onOpen, head, children}) {
  const toggle = useRef(null), tab = useRef(null), moved = useRef(false);
  useEffect(() => {
    if (moved.current) (open ? toggle : tab).current?.focus();
  }, [open]);
  const set = next => {
    moved.current = true;
    onOpen(next);
  };
  const action = (
    <button ref={toggle} type="button" className="hud-side-toggle" aria-expanded="true" aria-controls="hud-side-panel"
            aria-label="관제 현황 접기" title="관제 현황 접기" onClick={() => set(false)}>
      <ChevronsRight size={14} strokeWidth={1.5} aria-hidden="true" />
    </button>
  );
  return (
    <>
      <div className={'hud-side' + (moved.current ? ' hud-shown-right' : '')} id="hud-side-panel" hidden={!open} role="group" aria-label="관제 현황">
        {head(action)}
        {children}
      </div>
      <button ref={tab} type="button" className={'hud-side-tab' + (moved.current ? ' hud-shown-right' : '')} hidden={open} aria-expanded="false"
              aria-controls="hud-side-panel" aria-label="관제 현황 펼치기" title="관제 현황 펼치기" onClick={() => set(true)}>
        <Activity size={14} strokeWidth={1.5} aria-hidden="true" />
        <span className="hud-side-tab-text">관제 현황</span>
      </button>
    </>
  );
}

/** Loading, failure and empty are each stated; a missing value is never replaced by a number. */
function Rows({state, rows}) {
  if (state.error) return <p className="hud-empty" role="alert">{NO_DATA} (조회 실패)</p>;
  if (!state.data) return <p className="hud-empty">조회 중…</p>;
  const list = rows(state.data);
  return list.length ? list : <p className="hud-empty">{NO_DATA}</p>;
}

const shown = value => (value == null ? NO_DATA : num(value));

/** A ranked row: name, number, and a thin bar against the first row. */
function RankRow({ip, label, value, title, flag, ratio}) {
  return (
    <div className="hud-row" title={title}>
      <div className="hud-row-line">
        {ip && <span className="mono hud-ip">{ip}</span>}
        <span className={ip ? 'hud-label' : 'hud-name'} title={title ? undefined : label}>{flag && <span className="badge action-wdrop">{flag}</span>} {label}</span>
        <b className="hud-num">{shown(value)}</b>
      </div>
      {ratio != null && <span className="hud-bar" style={{'--ratio': ratio}} aria-hidden="true" />}
    </div>
  );
}

/** A response status row: a colour strip, the name and the count. No bar length (decision B-2). */
function LayerRow({label, value, title, color}) {
  return (
    <div className="hud-layer" style={{'--strip': color}} title={title}>
      <span>{label}</span>
      <b className="hud-num">{shown(value)}</b>
    </div>
  );
}

/** Number, name, "(note)" and address; the two tiles share rows (CSS subgrid), so their address lines always line up. */
function TargetTile({ip, label, value}) {
  const [name, note] = splitTileLabel(label);
  return (
    <div className="hud-tile">
      <b className="hud-num">{shown(value)}</b>
      <span className="hud-tile-label">{name}{note && <span className="hud-tile-note">{note}</span>}</span>
      <span className="mono hud-tile-ip">{ip}</span>
    </div>
  );
}

// No Snort series on the intro (Snort stopped 11-12, Suricata only); the console's detection trend keeps it.
// Apache is a web server under attack, not a detection sensor (Snort removed 11-12, Suricata only). Legend carries the role.
const DETECTION_SERIES = [['suricata', 'Suricata (IPS)', CHART.suricata], ['apache', 'Apache (웹 서버)', CHART.apache]];
const FIREWALL_SERIES = [['pass', 'pass', CHART.pass], ['block', 'block', CHART.block]];
const TRENDS = [
  {id: 'detection', title: '출처별 이벤트 추이', tab: '출처별', pick: d => d.detection, series: DETECTION_SERIES},
  {id: 'firewall', title: '방화벽 세션 추이', tab: '방화벽 세션', pick: d => d.firewall, series: FIREWALL_SERIES},
];

function TrendPanel({title, period, state, pick, series, selected, drawn}) {
  return (
    <section className={'hud-panel hud-chart' + (selected ? ' selected' : '')} aria-label={title}>
      <PanelHead title={title} subtitle={period} tone="hud" />
      {state.error ? <p className="hud-empty" role="alert">{NO_DATA} (조회 실패)</p> : !state.data ? <p className="hud-empty">조회 중…</p> : (
        <>
          <div className="hud-chart-plot">{drawn && <StackedArea trend={pick(state.data)} series={series} height="100%" />}</div>
          <Legend items={series.map(([, label, color]) => [label, color])} />
        </>
      )}
    </section>
  );
}

/**
 * Side by side; on a narrow screen one at a time, picked by the two buttons (decision B-1). The period buttons (10-7) apply
 * to these two charts only; every other intro panel stays on the last 24 hours.
 */
// The container query's test (.hud-bottom, width < 660px, style.css): below it one chart at a time.
const TREND_TABS_BELOW = 660;

/** Layout width of the trends area (ResizeObserver content box, the box the container query reads; transforms ignored). */
function useLayoutWidth(ref) {
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return undefined;
    setWidth(element.clientWidth);
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(element);
    return () => observer.disconnect();
  }, [ref]);
  return width;
}

function Trends({state, range, onRange}) {
  const [shown, setShown] = useState(TRENDS[0].id);
  const box = useRef(null);
  const width = useLayoutWidth(box);
  // Only the charts on screen are drawn: in tab mode the hidden one (display: none) is not mounted at all, so recharts never
  // measures a 0×0 box and warns "width(0) and height(0)" (P7-2 decision 2). Nothing is drawn until the width is known.
  const drawn = id => width > 0 && (width >= TREND_TABS_BELOW || shown === id);
  return (
    <div className="hud-trends" ref={box}>
      <div className="hud-trend-bar">
        <div className="hud-trend-range" role="group" aria-label="추이 차트 기간">
          {TREND_RANGES.map(([key, label]) => <button key={key} type="button" aria-pressed={range === key} onClick={() => onRange(key)}>{label}</button>)}
        </div>
        <div className="hud-tabs" aria-label="추이 차트 선택">
          {TRENDS.map(t => <button key={t.id} type="button" aria-pressed={shown === t.id} onClick={() => setShown(t.id)}>{t.tab}</button>)}
        </div>
      </div>
      {TRENDS.map(t => <TrendPanel key={t.id} title={t.title} period={trendLabel(range)} state={state} pick={t.pick} series={t.series} selected={shown === t.id} drawn={drawn(t.id)} />)}
    </div>
  );
}

const SIM_ON_TEXT = '시연용 가상 데이터';
const SIM_OFF_TEXT = '가상 공격 꺼짐 · 센서 미연결';

/** Right edge, top to bottom: globe | flat, simulation on/off, pause, zoom in, zoom out, help, hide panels. */
function Controls({stage, status, view, onView, simOn, onSim, panelsHidden, onTogglePanels, helpOpen, onToggleHelp}) {
  const paused = status.paused;
  return (
    <div className="hud-tools">
      <div className="view-toggle" role="group" aria-label="지도 보기">
        <button aria-pressed={view === 'globe'} aria-label="지구본" title="지구본" onClick={() => onView('globe')}><Globe size={14} strokeWidth={1.5} /></button>
        <button aria-pressed={view === 'flat'} aria-label="평면도" title="평면도" onClick={() => onView('flat')}><MapIcon size={14} strokeWidth={1.5} /></button>
      </div>
      {/* The simulation's state shows here, pressed or not, since the top badge was removed (10-6). */}
      <button className="round" aria-pressed={simOn} aria-label="가상 공격" title={simOn ? '가상 공격 켜짐 · 누르면 끔' : '가상 공격 꺼짐 · 누르면 켬'} onClick={() => onSim(!simOn)}><Radar size={14} strokeWidth={1.5} /></button>
      <button className="round" disabled={status.reduced} aria-label={paused ? '지도 재개' : '지도 일시정지'} title={paused ? '지도 재개' : '지도 일시정지'} onClick={() => stage.current?.setPaused(!paused)}>
        {paused ? <Play size={14} strokeWidth={1.5} /> : <Pause size={14} strokeWidth={1.5} />}
      </button>
      <button className="round" aria-label="확대" title="확대" onClick={() => stage.current?.setZoom(1.15)}><Plus size={14} strokeWidth={1.5} /></button>
      <button className="round" aria-label="축소" title="축소" onClick={() => stage.current?.setZoom(1 / 1.15)}><Minus size={14} strokeWidth={1.5} /></button>
      <button className="round" aria-label="도움말" aria-expanded={helpOpen} title="도움말" onClick={onToggleHelp}><CircleHelp size={14} strokeWidth={1.5} /></button>
      <button className="eye" aria-pressed={panelsHidden} aria-label={panelsHidden ? '패널 보이기' : '패널 숨기기'} title={panelsHidden ? '패널 보이기' : '패널 숨기기'} onClick={onTogglePanels}>
        {panelsHidden ? <EyeOff size={16} strokeWidth={1.5} /> : <Eye size={16} strokeWidth={1.5} />}
      </button>
    </div>
  );
}

const LOAD_ARCS = 200;

function Help({stage, status, perf}) {
  const [report, setReport] = useState(null), [load, setLoad] = useState(false);
  useEffect(() => {
    const read = () => setReport(stage.current?.frameReport() || null);
    read();
    const timer = setInterval(read, 1000);
    return () => clearInterval(timer);
  }, [stage]);
  useEffect(() => () => stage.current?.setLoad(0), [stage]);
  const toggleLoad = () => {
    stage.current?.setLoad(load ? 0 : LOAD_ARCS);
    setLoad(!load);
  };
  return (
    <div className="hud-help" role="status">
      <p>수치는 Splunk 실데이터입니다. 공격 지도의 궤적과 지역 숫자(SIM)는 시연용 가상 데이터이며, 실데이터 패널에는 섞지 않습니다.</p>
      <p>궤적 색: <TrailKey /></p>
      <p>눈 버튼은 발표용으로 패널을 숨기고, 확대·축소는 지도 크기를 15%씩 바꿉니다. 지구본은 끌어서 돌릴 수 있습니다.</p>
      <dl>
        <dt>상태</dt><dd>{status.label}</dd>
        <dt>프레임당 그리기</dt><dd className="mono">{report?.frames ? `평균 ${report.average.toFixed(1)} ms · p95 ${report.p95.toFixed(1)} ms · 최대 ${report.max.toFixed(1)} ms (${report.frames}프레임)` : '기록 없음'}</dd>
      </dl>
      {perf && <button type="button" className="perf-button" aria-pressed={load} onClick={toggleLoad}>{load ? `부하 시험 ${LOAD_ARCS} 끄기` : `부하 시험 ${LOAD_ARCS}`}</button>}
    </div>
  );
}

/** Presenting (panels hidden): the latest real alert in one small line, or the alert status when there is none. */
function PresentingAlert() {
  const {line, status} = useAlerts();
  return <p className={'hud-alert-line' + (status.tone === 'failed' ? ' failed' : '')} role="status">{line}</p>;
}

export default function IntroPage({auth, search}) {
  const [tick, setTick] = useState(0), [panelsHidden, setPanelsHidden] = useState(false), [helpOpen, setHelpOpen] = useState(false);
  const [status, setStatus] = useState({paused: false, reduced: false, label: ''}), [simOn, setSimOn] = useState(true);
  const [recentOpen, setRecentOpen] = useState(true);
  const [sideOpen, setSideOpen] = useState(true);
  const layout = useIntroLayout(), top = layout.top;
  const stage = useRef(null);
  const {setQuiet} = useAlertControl();
  // Presenting: alert toasts hide (they come back with the panels); the one line below the map stays.
  useEffect(() => { setQuiet(panelsHidden); }, [panelsHidden, setQuiet]);
  useEffect(() => () => setQuiet(false), [setQuiet]);
  const view = mapViewOf(search), perf = perfOn(search), trendRange = trendRangeOf(search);
  const setView = next => navigate('/intro' + withMapView(search, next), {replace: true});
  const setTrendRange = next => navigate('/intro' + withTrendRange(search, next), {replace: true});
  const consoleTo = '/console' + withoutIntroKeys(search);
  // Entry effect, preview only (?transition=1): a plain click or Enter moves at once and the cover opens from the button
  // (lib/transition). Without the key, and for any other kind of click, the Link moves as it always did.
  const enter = e => {
    if (!transitionOn(search) || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    beginTransition(originOf(e.currentTarget), () => navigate(consoleTo));
  };
  // A wrong ?trend= shows 24h; the address then says 24h too, replacing the entry rather than adding one.
  useEffect(() => {
    const fixed = trendFix(search);
    if (fixed) navigate('/intro' + fixed, {replace: true});
  }, [search]);
  useEffect(() => {
    const timer = setInterval(() => setTick(t => t + 1), 60000);
    return () => clearInterval(timer);
  }, []);
  const kpi = useIntroData('/api/kpi', auth, tick);
  // Suricata only, same window and cached rows: the total below leaves Snort out, now and the day before.
  const kpiSuricata = useApi(`/api/kpi?${QUERY}&engine=suricata`, auth, tick);
  const attackers = useIntroData('/api/attackers', auth, tick);
  const detections = useIntroData('/api/detections', auth, tick);
  const funnel = useIntroData('/api/funnel', auth, tick);
  // Snort only, same window and cached rows: its victim counts are taken off the tiles (commit C, no Snort on the intro).
  const funnelSnort = useApi(`/api/funnel?${QUERY}&engine=snort`, auth, tick);
  const victims = {error: funnel.error || funnelSnort.error, data: funnel.data && funnelSnort.data ? {all: funnel.data, snort: funnelSnort.data} : null};
  // The console's own endpoint and ranges, so the buckets follow the console's rule (1h: 1 min, 24h and 7d: 1 h).
  const trend = useApi(`/api/timeseries?range=${trendRange}&exclude_system=true`, auth, tick);
  const world = useIntroData('/api/world', auth, tick);

  const lab = world.data?.lab;
  const online = world.data?.status === 'online';
  const marker = useMemo(() => (lab?.lat != null ? {lat: Number(lab.lat), lon: Number(lab.lon), label: lab.label, online} : null), [lab?.lat, lab?.lon, lab?.label, online]);
  const onChange = useRef(() => {
    const s = stage.current;
    if (s) setStatus({paused: s.flags.paused || s.flags.tooSlow, reduced: s.flags.reduced, label: s.stateLabel});
  }).current;
  const mapText = simOn ? SIM_ON_TEXT : SIM_OFF_TEXT;

  // Same rule as the console top bar: only a failed search or lost connection is a disconnect.
  const states = [kpi, kpiSuricata, attackers, detections, funnel, funnelSnort, trend, world];
  const [statusText, statusTone] = INTRO_STATUS[connectionStatus(states, modeOf(states))];
  const sensorText = world.data ? (online ? 'World 센서 연결' : 'World 센서 미연결') : world.error ? 'World 센서 상태 없음' : 'World 센서 확인 중';
  const total = introTotal(kpi.data, kpiSuricata.data);
  const delta = introDelta(total);
  const events = action => (
    <HudPanel title="누적 이벤트" subtitle="최근 24시간 · 시스템 트래픽 제외" className="hud-events" action={action}>
      <div className="hud-total" title={total?.basis}>
        <strong className="hud-num">{kpi.error || kpiSuricata.error ? NO_DATA : total ? num(total.value) : '—'}</strong>
        {total && <span className={'hud-delta ' + delta.tone}>{delta.text}</span>}
      </div>
      <p className="hud-subhead">대응 현황</p>
      <Rows state={funnel} rows={d => layerRows(d).map(r => <LayerRow key={r.key} {...r} />)} />
    </HudPanel>
  );

  return (
    <div className={`intro layout-${layout.layout} rank-top${top}` + (layout.scroll ? ' side-scroll' : '') + (recentOpen ? '' : ' recent-closed')
                    + (sideOpen ? '' : ' side-closed') + (panelsHidden ? ' presenting' : '')}>
      <AttackMap stageRef={stage} view={view} simOn={simOn} marker={marker} onChange={onChange} />
      <Controls stage={stage} status={status} view={view} onView={setView} simOn={simOn} onSim={setSimOn} panelsHidden={panelsHidden}
                onTogglePanels={() => setPanelsHidden(v => !v)} helpOpen={helpOpen} onToggleHelp={() => setHelpOpen(v => !v)} />
      {/* 10-11: on the clock row, left of the toolbar; outside the panels, so presenting keeps it small and faint. */}
      <Link className="enter-button hud-enter" to={consoleTo} onClick={enter}>관제 콘솔 진입 <span aria-hidden="true">→</span></Link>
      {helpOpen && <Help stage={stage} status={status} perf={perf} />}
      {!panelsHidden && (
        <div className="hud">
          <div className="hud-brand-block">
            <p className="hud-brand">FIVE_EYES <b>SIEM</b></p>
            <Clock />
            <span className={'hud-status' + (statusTone ? ' ' + statusTone : '')}><i />{statusText} · 공격 지도: {mapText}</span>
          </div>
          <div className="hud-col hud-col-left">
            <RecentAlerts open={recentOpen} onOpen={setRecentOpen} />
          </div>
          {/* 10-11: one foldable sidebar; Top5 or Top3 by introLayout, scrolling inside when even Top3 does not fit. */}
          <div className="hud-col hud-col-right">
            <Sidebar open={sideOpen} onOpen={setSideOpen} head={events}>
              <HudPanel title="공격자 IP" subtitle={`Top${top}`}>
                <Rows state={attackers} rows={d => attackerRows(d, top).map(r => <RankRow key={r.key} {...r} />)} />
              </HudPanel>
              <HudPanel title="피해자 IP" subtitle="목적지 기준" className="hud-targets">
                <Rows state={victims} rows={d => targetRows(d.all, d.snort).map(t => <TargetTile key={t.key} {...t} />)} />
              </HudPanel>
              <HudPanel title="공격명" subtitle={`Top${top}`}>
                <Rows state={detections} rows={d => attackRows(d, top).map(r => <RankRow key={r.key} {...r} />)} />
              </HudPanel>
            </Sidebar>
          </div>
          <div className="hud-bottom">
            <Trends state={trend} range={trendRange} onRange={setTrendRange} />
          </div>
          <p className="hud-footnote">
            <span>FIVE_EYES Security · 데이터 Splunk ({WORLD_INDEXES}) · {sensorText} · 지도 데이터: Natural Earth</span>
            <span>공격 지도는 시연용 가상 데이터</span>
          </p>
        </div>
      )}
      {/* Presenting: the map is labelled simulated on the credit line, as there is no badge (10-6); real alerts get one line. */}
      {panelsHidden && <PresentingAlert />}
      {panelsHidden && <p className="hud-footnote">지도 데이터: Natural Earth · 공격 지도: {mapText}</p>}
    </div>
  );
}
