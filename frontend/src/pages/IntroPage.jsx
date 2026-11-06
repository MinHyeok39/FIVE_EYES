import {useEffect, useMemo, useRef, useState} from 'react';
import {CircleHelp, Clock3, Eye, EyeOff, Minus, Pause, Play, Plus} from 'lucide-react';
import {Legend, StackedArea} from '../components/Charts';
import GlobeCanvas from '../components/GlobeCanvas';
import Link from '../components/Link';
import {arcsFromWorld} from '../lib/globeMath';
import {CHART, deltaText, num} from '../lib/format';
import {useApi} from '../lib/useApi';
import {RESULT_TOO_LARGE} from '../lib/status';

// The intro always shows the last 24 hours with system traffic excluded, whatever the console filters are.
const QUERY = 'range=24h&exclude_system=true';
const NO_DATA = '데이터 없음';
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
  return <span className="hud-clock"><Clock3 size={14} strokeWidth={1.5} />{time}</span>;
}

function HudPanel({title, subtitle, children}) {
  return (
    <section className="hud-panel" aria-label={`${title} ${subtitle}`}>
      <h2 className="panel-title">{title}<span className="sep">|</span><span className="sub">{subtitle}</span></h2>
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

function Row({ip, label, value, title, flag}) {
  return (
    <div className="hud-row" title={title}>
      {ip && <span className="mono hud-ip">{ip}</span>}
      <span className={ip ? 'hud-label' : 'hud-name'} title={title ? undefined : label}>{flag && <span className="badge action-wdrop">{flag}</span>} {label}</span>
      <b>{value == null ? NO_DATA : num(value)}</b>
    </div>
  );
}

function topAttacks(data) {
  const grouped = new Map();
  data.signatures.forEach(s => {
    const item = grouped.get(s.sid_label) || {sid: s.sid_label, message: s.message, count: 0, fp: 0};
    item.count += s.count;
    item.fp += s.false_positive_suspect;
    grouped.set(s.sid_label, item);
  });
  return [...grouped.values()].sort((a, b) => b.count - a.count).slice(0, 5);
}

const DETECTION_SERIES = [['snort', 'Snort', CHART.snort], ['suricata', 'Suricata', CHART.suricata], ['apache', 'Apache', CHART.apache]];
const FIREWALL_SERIES = [['pass', 'pass', CHART.pass], ['block', 'block', CHART.block]];

function TrendPanel({title, state, pick, series}) {
  return (
    <section className="hud-panel hud-chart" aria-label={title}>
      <h2 className="panel-title">{title}<span className="sep">|</span><span className="sub">최근 24시간</span></h2>
      {state.error ? <p className="hud-empty" role="alert">{NO_DATA} (조회 실패)</p> : !state.data ? <p className="hud-empty">조회 중…</p> : (
        <div className="hud-chart-body">
          <div className="hud-chart-plot"><StackedArea trend={pick(state.data)} series={series} height="100%" /></div>
          <Legend items={series.map(([, label, color]) => [label, color])} />
        </div>
      )}
    </section>
  );
}

function Controls({renderer, status, panelsHidden, onTogglePanels, helpOpen, onToggleHelp}) {
  const paused = status.paused;
  return (
    <div className="hud-buttons">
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

  const failed = [kpi, attackers, detections, funnel, trend, world].some(s => s.error && !(s.errorStatus >= 400 && s.errorStatus < 500));
  const mode = kpi.data?.mode;
  const sensorText = world.data ? (online ? 'World 센서 연결' : 'World 센서 미연결') : world.error ? 'World 센서 상태 없음' : 'World 센서 확인 중';
  const tooMany = [kpi, attackers, detections, funnel, trend, world].some(s => s.errorStatus === RESULT_TOO_LARGE);
  const liveText = failed ? 'SPLUNK ERROR' : tooMany ? '결과 과다 · 기간을 줄여 주세요' : mode === 'DEMO' ? 'DEMO · 샘플 데이터' : mode === 'LIVE' ? 'LIVE · Splunk 연동' : '연결 중';
  const total = kpi.data?.total_events;
  const delta = deltaText(total);
  const today = new Date().toLocaleDateString('sv-SE', {timeZone: 'Asia/Seoul'});

  return (
    <div className="intro">
      <GlobeCanvas rendererRef={renderer} marker={marker} arcs={arcs} onChange={onChange} />
      <div className="hud-right">
        <span className="hud-clock"><Clock3 size={14} strokeWidth={1.5} />{today} KST</span>
        <Controls renderer={renderer} status={status} panelsHidden={panelsHidden} onTogglePanels={() => setPanelsHidden(v => !v)} helpOpen={helpOpen} onToggleHelp={() => setHelpOpen(v => !v)} />
        <Link className="enter-button" to={'/console' + search}>관제 콘솔 진입 <span aria-hidden="true">→</span></Link>
        {helpOpen && <Help renderer={renderer} status={status} />}
      </div>
      {!panelsHidden && (
        <div className="hud">
          <div className="hud-top-left">
            <Clock />
            <span className="hud-caption">누적 이벤트 총량 <span className="muted">(최근 24시간 · 시스템 트래픽 제외)</span></span>
            <span className="hud-total" title={total?.basis}>
              <strong>{kpi.error ? NO_DATA : total ? num(total.value) : '—'}</strong>
              {total && <span className={'hud-delta ' + delta.tone}>{delta.text.replace('직전 기간 대비', '전일 대비').replace('직전 기간', '전일')}</span>}
            </span>
            <span className={'hud-status' + (failed ? ' failed' : '')}><i />{liveText} · {sensorText}</span>
          </div>
          <div className="hud-left">
            <HudPanel title="공격자 IP" subtitle="Top5 · LAB">
              <Rows state={attackers} rows={d => [
                ...d.attacker_ips.top.map(t => <Row key={t.ip} ip={t.ip} label={t.label} value={t.count} title={d.attacker_ips.basis} />),
                ...(d.attacker_ips.nat_row.count ? [<Row key="nat" ip={d.attacker_ips.nat_row.ips.join(', ')} label="출발지 불명(NAT)" value={d.attacker_ips.nat_row.count} title="NAT로 공격자를 구분할 수 없는 건수. 순위에 넣지 않음" />] : []),
              ]} />
            </HudPanel>
            <HudPanel title="공격명" subtitle="Top5">
              <Rows state={detections} rows={d => topAttacks(d).map(a => <Row key={a.sid} label={`(${a.sid}) ${a.message}`} value={a.count} title={a.message} flag={a.fp > 0 ? '오탐 의심' : null} />)} />
            </HudPanel>
          </div>
          <div className="hud-side-right">
            <HudPanel title="피해자 IP" subtitle="목적지 기준">
              <Rows state={funnel} rows={d => d.targets.map(t => <Row key={t.id} ip={t.ip} label={t.label} value={t.count} />)} />
            </HudPanel>
            <HudPanel title="방어 계층" subtitle="최근 24시간">
              <Rows state={funnel} rows={d => d.layers.map(l => <Row key={l.id} label={`${l.layer} ${l.label}`} value={l.count} title={l.basis} />)} />
            </HudPanel>
          </div>
          <div className="hud-charts">
            <TrendPanel title="탐지 장비별 이벤트 추이" state={trend} pick={d => d.detection} series={DETECTION_SERIES} />
            <TrendPanel title="방화벽 세션 추이" state={trend} pick={d => d.firewall} series={FIREWALL_SERIES} />
          </div>
          <p className="hud-footnote">FIVE_EYES Security LAB · 데이터 Splunk ({WORLD_INDEXES}) · {sensorText} · 지도 데이터: Natural Earth</p>
        </div>
      )}
      {panelsHidden && <p className="hud-footnote">지도 데이터: Natural Earth</p>}
    </div>
  );
}
