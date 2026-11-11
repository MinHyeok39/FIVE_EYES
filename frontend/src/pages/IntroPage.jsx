import {useEffect, useMemo, useRef, useState} from 'react';
import {CircleHelp, Eye, EyeOff, Minus, Pause, Play, Plus} from 'lucide-react';
import {Legend, StackedArea} from '../components/Charts';
import GlobeCanvas from '../components/GlobeCanvas';
import Link from '../components/Link';
import {PanelHead} from '../components/Panel';
import {arcsFromWorld} from '../lib/globeMath';
import {CHART, num} from '../lib/format';
import {NO_DATA, attackRows, attackerRows, introDelta, layerRows, targetRows} from '../lib/introView';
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

function HudPanel({title, subtitle, className = '', children}) {
  return (
    <section className={'hud-panel ' + className} aria-label={`${title} ${subtitle}`}>
      <PanelHead title={title} subtitle={subtitle} tone="hud" />
      {children}
    </section>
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

/** A defence layer: a colour strip, the name and the count. No bar length (decision B-2). */
function LayerRow({label, value, title, color}) {
  return (
    <div className="hud-layer" style={{'--strip': color}} title={title}>
      <span>{label}</span>
      <b className="hud-num">{shown(value)}</b>
    </div>
  );
}

function TargetTile({ip, label, value}) {
  return (
    <div className="hud-tile">
      <b className="hud-num">{shown(value)}</b>
      <span className="hud-tile-label">{label}</span>
      <span className="mono hud-tile-ip">{ip}</span>
    </div>
  );
}

const DETECTION_SERIES = [['snort', 'Snort', CHART.snort], ['suricata', 'Suricata', CHART.suricata], ['apache', 'Apache', CHART.apache]];
const FIREWALL_SERIES = [['pass', 'pass', CHART.pass], ['block', 'block', CHART.block]];
const TRENDS = [
  {id: 'detection', title: '탐지 장비별 이벤트 추이', tab: '탐지 장비별', pick: d => d.detection, series: DETECTION_SERIES},
  {id: 'firewall', title: '방화벽 세션 추이', tab: '방화벽 세션', pick: d => d.firewall, series: FIREWALL_SERIES},
];

function TrendPanel({title, state, pick, series, selected}) {
  return (
    <section className={'hud-panel hud-chart' + (selected ? ' selected' : '')} aria-label={title}>
      <PanelHead title={title} subtitle="최근 24시간" tone="hud" />
      {state.error ? <p className="hud-empty" role="alert">{NO_DATA} (조회 실패)</p> : !state.data ? <p className="hud-empty">조회 중…</p> : (
        <>
          <div className="hud-chart-plot"><StackedArea trend={pick(state.data)} series={series} height="100%" /></div>
          <Legend items={series.map(([, label, color]) => [label, color])} />
        </>
      )}
    </section>
  );
}

/** Side by side; on a narrow screen one at a time, picked by the two buttons (decision B-1). */
function Trends({state}) {
  const [shown, setShown] = useState(TRENDS[0].id);
  return (
    <div className="hud-trends">
      <div className="hud-tabs" aria-label="추이 차트 선택">
        {TRENDS.map(t => <button key={t.id} type="button" aria-pressed={shown === t.id} onClick={() => setShown(t.id)}>{t.tab}</button>)}
      </div>
      {TRENDS.map(t => <TrendPanel key={t.id} title={t.title} state={state} pick={t.pick} series={t.series} selected={shown === t.id} />)}
    </div>
  );
}

function Controls({renderer, status, panelsHidden, onTogglePanels, helpOpen, onToggleHelp}) {
  const paused = status.paused;
  return (
    <div className="hud-tools">
      <button className="round" disabled={status.reduced} aria-label={paused ? '자동 회전 재개' : '자동 회전 일시정지'} title={paused ? '자동 회전 재개' : '자동 회전 일시정지'} onClick={() => renderer.current?.setPaused(!paused)}>
        {paused ? <Play size={14} strokeWidth={1.5} /> : <Pause size={14} strokeWidth={1.5} />}
      </button>
      <button className="round" aria-label="확대" title="확대" onClick={() => renderer.current?.setZoom(1.15)}><Plus size={14} strokeWidth={1.5} /></button>
      <button className="round" aria-label="축소" title="축소" onClick={() => renderer.current?.setZoom(1 / 1.15)}><Minus size={14} strokeWidth={1.5} /></button>
      <button className="round" aria-label="도움말" aria-expanded={helpOpen} title="도움말" onClick={onToggleHelp}><CircleHelp size={14} strokeWidth={1.5} /></button>
      <button className="eye" aria-pressed={panelsHidden} aria-label={panelsHidden ? '패널 보이기' : '패널 숨기기'} title={panelsHidden ? '패널 보이기' : '패널 숨기기'} onClick={onTogglePanels}>
        {panelsHidden ? <EyeOff size={16} strokeWidth={1.5} /> : <Eye size={16} strokeWidth={1.5} />}
      </button>
    </div>
  );
}

function Help({renderer, status}) {
  const [report, setReport] = useState(null);
  useEffect(() => {
    const read = () => setReport(renderer.current?.frameReport() || null);
    read();
    const timer = setInterval(read, 1000);
    return () => clearInterval(timer);
  }, [renderer]);
  return (
    <div className="hud-help" role="status">
      <p>수치는 Splunk 실데이터입니다. 사설 IP는 지도에 올리지 않고, World 센서가 연결되면 궤적이 표시됩니다.</p>
      <p>눈 버튼은 발표용으로 패널을 숨기고, 확대·축소는 지구본 크기를 15%씩 바꿉니다.</p>
      <dl>
        <dt>상태</dt><dd>{status.label}</dd>
        <dt>프레임당 그리기</dt><dd className="mono">{report?.frames ? `평균 ${report.average.toFixed(1)} ms · p95 ${report.p95.toFixed(1)} ms · 최대 ${report.max.toFixed(1)} ms (${report.frames}프레임)` : '기록 없음'}</dd>
      </dl>
    </div>
  );
}

export default function IntroPage({auth, search}) {
  const [tick, setTick] = useState(0), [panelsHidden, setPanelsHidden] = useState(false), [helpOpen, setHelpOpen] = useState(false);
  const [status, setStatus] = useState({paused: false, reduced: false, label: ''});
  const renderer = useRef(null);
  useEffect(() => {
    const timer = setInterval(() => setTick(t => t + 1), 60000);
    return () => clearInterval(timer);
  }, []);
  const kpi = useIntroData('/api/kpi', auth, tick);
  const attackers = useIntroData('/api/attackers', auth, tick);
  const detections = useIntroData('/api/detections', auth, tick);
  const funnel = useIntroData('/api/funnel', auth, tick);
  const trend = useIntroData('/api/timeseries', auth, tick);
  const world = useIntroData('/api/world', auth, tick);

  const lab = world.data?.lab;
  const online = world.data?.status === 'online';
  const marker = useMemo(() => (lab?.lat != null ? {lat: Number(lab.lat), lon: Number(lab.lon), label: lab.label, online} : null), [lab?.lat, lab?.lon, lab?.label, online]);
  const arcs = useMemo(() => arcsFromWorld(world.data), [world.data]);
  const onChange = useRef(() => {
    const r = renderer.current;
    if (r) setStatus({paused: r.flags.paused || r.flags.tooSlow, reduced: r.flags.reduced, label: r.stateLabel});
  }).current;

  // Same rule as the console top bar: only a failed search or lost connection is a disconnect.
  const states = [kpi, attackers, detections, funnel, trend, world];
  const [statusText, statusTone] = INTRO_STATUS[connectionStatus(states, modeOf(states))];
  const sensorText = world.data ? (online ? 'World 센서 연결' : 'World 센서 미연결') : world.error ? 'World 센서 상태 없음' : 'World 센서 확인 중';
  const total = kpi.data?.total_events;
  const delta = introDelta(total);

  return (
    <div className={'intro' + (panelsHidden ? ' presenting' : '')}>
      <GlobeCanvas rendererRef={renderer} marker={marker} arcs={arcs} onChange={onChange} />
      <Controls renderer={renderer} status={status} panelsHidden={panelsHidden} onTogglePanels={() => setPanelsHidden(v => !v)} helpOpen={helpOpen} onToggleHelp={() => setHelpOpen(v => !v)} />
      {helpOpen && <Help renderer={renderer} status={status} />}
      {!panelsHidden && (
        <div className="hud">
          <div className="hud-brand-block">
            <p className="hud-brand">FIVE_EYES <b>SIEM</b></p>
            <Clock />
            <span className={'hud-status' + (statusTone ? ' ' + statusTone : '')}><i />{statusText} · {sensorText}</span>
          </div>
          <div className="hud-col hud-col-left">
            <HudPanel title="누적 이벤트" subtitle="최근 24시간 · 시스템 트래픽 제외" className="hud-events">
              <div className="hud-total" title={total?.basis}>
                <strong className="hud-num">{kpi.error ? NO_DATA : total ? num(total.value) : '—'}</strong>
                {total && <span className={'hud-delta ' + delta.tone}>{delta.text}</span>}
              </div>
              <p className="hud-subhead">방어 계층</p>
              <Rows state={funnel} rows={d => layerRows(d).map(r => <LayerRow key={r.key} {...r} />)} />
            </HudPanel>
            <HudPanel title="최근 경보" subtitle="LAB 실제 경보" className="hud-recent">
              <p className="hud-empty">경보 기능 준비 중</p>
            </HudPanel>
          </div>
          <div className="hud-col hud-col-right">
            <HudPanel title="공격자 IP" subtitle="Top5">
              <Rows state={attackers} rows={d => attackerRows(d).map(r => <RankRow key={r.key} {...r} />)} />
            </HudPanel>
            <HudPanel title="공격명" subtitle="Top5">
              <Rows state={detections} rows={d => attackRows(d).map(r => <RankRow key={r.key} {...r} />)} />
            </HudPanel>
            <Link className="enter-button" to={'/console' + search}>관제 콘솔 진입 <span aria-hidden="true">→</span></Link>
          </div>
          <div className="hud-bottom">
            <HudPanel title="피해자 IP" subtitle="목적지 기준" className="hud-targets">
              <Rows state={funnel} rows={d => targetRows(d).map(t => <TargetTile key={t.key} {...t} />)} />
            </HudPanel>
            <Trends state={trend} />
          </div>
          <p className="hud-footnote">FIVE_EYES Security · 데이터 Splunk ({WORLD_INDEXES}) · {sensorText} · 지도 데이터: Natural Earth</p>
        </div>
      )}
      {panelsHidden && <p className="hud-footnote">지도 데이터: Natural Earth</p>}
    </div>
  );
}
