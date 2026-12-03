import {useEffect} from 'react';
import {Donut, Legend, TrendLines} from '../components/Charts';
import {EventFlags} from '../components/Badges';
import CountUp from '../components/CountUp';
import EventTable from '../components/EventTable';
import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import PathMap from '../components/PathMap';
import {useConsole, useData} from '../lib/console';
import {REST_COLOR, typeSlices} from '../lib/consoleCharts';
import {ACTIONS, ATTACKER_COLORS, VERDICT_COLORS, num, pct, sidTerm, stamp, typeColor} from '../lib/format';


// Loading ghosts (components/Panel Load): each panel's own structure with placeholder rows, laid out hidden while the
// data loads, so the panel already has its height at any width. Only these counts are fixed, each the most the panel shows
// (the type list is the exception: see typeRows).
const DONUT = 130;     // the loading ghost's donut and the type donut
const TREND_HEIGHT = 170;
const FEED_ROWS = 4;     // the feed box shows the four latest alerts
const LOG_ROWS = 20;     // the live log asks for 20 rows, and a busy console shows them all
const BLOCK_ROWS = 10;   // the API lists ten sources at most (backend analytics TOP)
const rows = (count, row) => Array.from({length: count}, (_, i) => row(i));
// 계층 번호는 비는 번호 없이: L1 방화벽, L2 Suricata, L3 Victim 웹(Snort 중지 뒤). 서버의 줄 id(l3_suricata·l4_web_error)는 그대로다.
const LAYERS = [['L0', '공격 관련 이벤트'], ['L1', 'FW 통과 (포트포워딩)'], ['L2', 'Suricata 탐지 / Drop'], ['L3', 'Victim 웹 4xx·5xx (전체)']];
const LAYERS_UNIT = '단위: 로그 건수 · 요청 1건에 경보 여러 개';
// IPS 탐지 칸의 판정 구성: Drop 판정과 경보만은 늘 있고, '차단 룰(미차단)'은 0건이면 적지도 그리지도 않는다.
// 보조 문구는 'Drop 판정 n · 경보만 n', 막대는 같은 순서·같은 비율(Drop 빨강, 경보만 회색).
export const verdictParts = actions => ['Drop', 'wDrop', 'alert']
  .map(id => ({id, label: ACTIONS[id][0], count: Number((actions || []).find(a => a.action === id)?.count || 0), color: VERDICT_COLORS[id]}))
  .filter(part => part.id !== 'wDrop' || part.count > 0);
export const verdictLine = parts => parts.map(part => `${part.label} ${num(part.count)}`).join(' · ');
const FEED_GHOST = rows(FEED_ROWS, i => <div className="feed-row" key={i}><span className="feed-text"><span className="ellipsis">&nbsp;</span><span className="mono muted">&nbsp;</span></span></div>);
const LAYERS_GHOST = LAYERS.map(([tag, label]) => <div className="layer-row" key={tag}><span className="mono muted">{tag}</span><span>{label}</span><b>0</b></div>);
const TREND_GHOST = <div style={{height: TREND_HEIGHT}} />;
// The type list has one row per type in the data (one to eight). The ghost has the rows the list last showed, and one
// the first time, so the loading panel is not taller than the list will be.
let typeRows = 1;
const typesGhost = count => <div className="type-donut"><div className="donut" style={{width: DONUT, height: DONUT}} /><div className="type-list">{rows(count, i => <div key={i}>&nbsp;</div>)}</div></div>;
const QUALITY_GHOST = <div className="quality"><span>&nbsp;</span></div>;
// The attackers come from the settings (the filter options), so their names and labels are known before the numbers are.
const ghostProfiles = attackers => (attackers?.length ? attackers : rows(2, i => ({id: i}))).map(a => (
  {id: a.id, name: a.name || '\u00a0', label: a.label || '', ip: '00.00.00.000', active: false, attack_events: {web: 0, ids: 0}, last_seen: null}));

// 수치 칸(2026-12-03): 아이콘 없이 숫자, 이름, 보조 문구 한 줄. 직전 기간 대비 줄은 두지 않는다. IPS Drop 판정 칸은 IPS 탐지
// 칸에 합쳤다. 공격 관련 이벤트·FW 차단·티켓 수치는 넣지 않는다. 수가 오기 전에도 칸은 올 때와 같은 줄을 갖는다(보이지 않게).
// AI 의심 요청·단말 탐지 두 칸은 서버에 그 수를 내는 API가 생기면 KPI_ITEMS에 더한다(줄은 칸 수만큼 나뉜다).
const VERDICT_TIP = ACTIONS.Drop[2];

export function Kpis({state}) {
  const d = state.data, cards = d?.cards;
  const parts = verdictParts(d?.suricata_actions);
  const items = [
    {key: 'ids_detections', label: 'IPS 탐지', sub: cards && verdictLine(parts), usual: 'Drop 판정 888 · 경보만 88', bar: parts, tip: VERDICT_TIP},
    {key: 'active_attacker_ips', label: '활성 공격자 IP', sub: '공격 관련 이벤트 출발지 · 선택 기간'},
  ];
  return (
    <section className="kpis" aria-label="핵심 지표" style={{'--kpi-n': items.length}}>
      {items.map(({key, label, sub, usual, bar, tip}) => (
        <article className="kpi" key={key} title={[cards?.[key]?.basis, tip].filter(Boolean).join('\n') || undefined}>
          <CountUp as="strong" value={state.error || !cards ? null : Number(cards[key].value || 0)} format={num} />
          <span className="kpi-name">{label}</span>
          {sub ? <small>{sub}</small> : <small className="kpi-hold" aria-hidden="true">{usual}</small>}
          {bar && <span className="kpi-bar" aria-hidden="true">{cards && bar.map(part => part.count > 0 && <i key={part.id} style={{flexGrow: part.count, background: part.color}} />)}</span>}
        </article>
      ))}
    </section>
  );
}

// 공격자 현황(공격자·출발지 박스의 왼쪽): 공격자별 웹 요청·IPS 탐지·마지막 시각과, 공격자의 것으로 세지 않는 경보의 출발지.
const attackerBody = (d, quality) => (
  <div className="attacker-list">
    {d.profiles.map((p, i) => (
      <div className="attacker-row" key={p.id}>
        <div className="attacker-name"><i className={p.active ? 'dot on' : 'dot'} title={p.active ? '최근 5분 내 활동' : '최근 5분 활동 없음'} /><b style={{color: ATTACKER_COLORS[i]}}>{p.name}</b><span className="muted">{p.label}</span><span className="mono muted">{p.ip}</span></div>
        <div className="attacker-numbers"><span>웹 요청<b>{num(p.attack_events.web)}</b></span><span>IPS 탐지<b>{num(p.attack_events.ids)}</b></span><span>마지막<b>{stamp(p.last_seen)}</b></span></div>
      </div>
    ))}
    <div className="attacker-nat" title="출발지가 NAT로 변환되어 공격자를 구분할 수 없는 Suricata 경보. 공격자 순위에 넣지 않음">출발지 불명(NAT 변환됨)<b>{d.alert_sources ? `${num(d.alert_sources.nat_unknown)} / ${num(d.alert_sources.total)}` : quality?.data ? `${num(quality.data.nat_unknown.suricata)} / ${num(quality.data.nat_unknown.suricata_total)}` : '—'}</b></div>
    {/* 공격자별 IPS 탐지 + 출발지 불명 + Victim 응답 경보 + 기타 출발지 = 전체 경보. 기타는 0건이면 줄을 두지 않는다. */}
    {d.alert_sources && <div className="attacker-nat" title="출발지가 Victim으로 기록된 Suricata 경보(서버 응답에서 난 경보). 공격자의 IPS 탐지에 넣지 않음">Victim 응답 경보<b>{`${num(d.alert_sources.victim)} / ${num(d.alert_sources.total)}`}</b></div>}
    {d.alert_sources?.other > 0 && <div className="attacker-nat" title="공격자·출발지 불명·Victim이 아닌 출발지의 Suricata 경보">기타 출발지<b>{`${num(d.alert_sources.other)} / ${num(d.alert_sources.total)}`}</b></div>}
  </div>
);

/**
 * 공격자·출발지(2026-12-03): 공격자 현황과 Top 차단 출발지를 한 박스에. 왼쪽이 공격자 현황, 오른쪽이 Top 차단 출발지이고
 * 박스가 좁으면 위아래로 놓인다(style.css .split). 두 쪽은 저마다의 조회 결과를 기다린다.
 */
function SourcesPanel({attackers, quality, firewall, search, excludeSystem}) {
  const {options} = useConsole();
  return (
    <Panel title="공격자·출발지" className="split-panel" action={<Link className="panel-link" to={'/console/attackers' + search}>전체 보기</Link>}>
      <div className="split">
        <div>
          <h3 className="sub-title">공격자 현황</h3>
          <Load state={attackers} ghost={attackerBody({profiles: ghostProfiles(options?.attackers)})}>{d => attackerBody(d, quality)}</Load>
        </div>
        <div>
          <h3 className="sub-title">Top 차단 출발지 <span className="muted">{excludeSystem ? 'FW · 잡음 제외' : 'FW'}</span></h3>
          <Load state={firewall} ghost={<TopBlocks rows={rows(BLOCK_ROWS, i => ({ip: String(i), label: '', count: 0}))} />}>{d => <TopBlocks rows={d.top_block_sources} />}</Load>
          <small className="footnote">사설 IP라 국가·도시 정보 없음</small>
        </div>
      </div>
    </Panel>
  );
}

/** The inside of the path panel. Its loading ghost is the same frame with placeholder rows and an empty map box. */
function CenterFrame({feedTitle = '공격 피드', feedBody, layersNote, layersBody, map}) {
  return (
    <>
      <div className="center-boxes">
        <div className="inner-box">
          <div className="inner-head"><b>{feedTitle}</b></div>
          {feedBody}
        </div>
        <div className="inner-box">
          <div className="inner-head"><b>계층별 도달</b><span className="muted" title={layersNote}>{LAYERS_UNIT}</span></div>
          {layersBody}
        </div>
      </div>
      {map}
      <MapLegend />
    </>
  );
}

function Center({funnel, feed}) {
  const {eventsHref} = useConsole();
  const feedRows = (
    <Load state={feed} ghost={FEED_GHOST}>{d => (d.rows.length ? d.rows.slice(0, FEED_ROWS).map((r, i) => (
      <Link className="feed-row" key={i} to={eventsHref({}, {source: 'fiveeyes_ids', q: sidTerm(r)})} title={r.summary}>
        <i style={{background: typeColor(r.threat_type)}} />
        <span className="feed-text"><span className="ellipsis">{r.signature || r.summary}</span><span className="mono muted">{stamp(r._time)}</span></span>
        <EventFlags row={r} /><span className="muted nowrap">{r.actor?.label || r.estimate?.label || r.src_label} → Suricata</span>
      </Link>
    )) : <p className="empty">선택 기간에 경보가 없습니다.</p>)}</Load>
  );
  return (
    <Panel title="공격 경로 맵" subtitle="공격자 → pfSense 방어 계층 → Victim · 선 색 = 공격 유형 묶음" className="center-panel">
      <Load state={funnel} ghost={<CenterFrame feedBody={FEED_GHOST} layersBody={LAYERS_GHOST} map={<div className="path-map" />} />}>{f => (
        <CenterFrame feedTitle={feed.data?.title || '공격 피드'} feedBody={feedRows} layersNote={f.note} layersBody={<Layers funnel={f} />} map={<PathMap funnel={f} />} />
      )}</Load>
    </Panel>
  );
}

function Layers({funnel}) {
  const step = id => funnel.steps.find(s => s.id === id);
  const layer = id => funnel.layers.find(l => l.id === id);
  const web = layer('l4_web_error').by_source;
  const values = [
    [num(step('attack_attempts').count), step('attack_attempts').basis],
    [num(step('fw_pass').count), step('fw_pass').basis],
    [`${num(layer('l3_suricata').count)} / ${num(layer('l3_drop').count)}`, layer('l3_drop').basis],
    [num(layer('l4_web_error').count), `${layer('l4_web_error').basis}. 공격자 ${num(web.attacker)} · 출발지 불명(NAT) ${num(web.nat_unknown)} · 기타 ${num(web.other)}`],
  ];
  const nat = id => { const n = (funnel.steps.find(s => s.id === id) || funnel.layers.find(l => l.id === id))?.unattributed; return n ? ` 출발지 불명(NAT) ${num(n)}건은 공격자를 구분할 수 없어 빠짐.` : ''; };
  const keys = ['attack_attempts', 'fw_pass', 'l3_suricata', 'l4_web_error'];
  return LAYERS.map(([tag, label], i) => <div className="layer-row" key={tag} title={values[i][1] + nat(keys[i])}><span className="mono muted">{tag}</span><span>{label}</span><b>{values[i][0]}</b></div>);
}

function MapLegend() {
  const {options} = useConsole();
  const items = (options?.threat_groups || []).map(g => [g.label, g.color]);
  return <div className="map-legend"><Legend items={items} /><span className="legend-extra"><i className="drop-dot" />Drop 판정 지점</span><span className="legend-extra"><i className="gray-line" />방화벽·웹(유형 없음)</span></div>;
}

/**
 * 탐지 유형(2026-12-03): 위협 추이와 유형별 분포를 한 박스에. 왼쪽이 추이 차트, 오른쪽이 도넛과 유형 목록이고 박스가 좁으면
 * 위아래로 놓인다. 유형 목록이 차트의 범례를 겸하므로(같은 색) 차트 위의 범례는 두지 않는다.
 */
function ThreatPanel({threats, eventsHref}) {
  const {options} = useConsole();
  return (
    <Panel title="탐지 유형" subtitle="빈 구간은 0으로 표시 · 경보 기준" className="split-panel">
      <Load state={threats} ghost={<div className="split">{TREND_GHOST}{typesGhost(typeRows)}</div>}>{d => (d.distribution.length || d.trend.series.length ? (
        <div className="split">
          <TrendLines trend={d.trend} series={d.trend.series.map(s => [s, s, typeColor(s)])} height={TREND_HEIGHT} marks={options?.anomaly_periods} />
          <TypeDonut distribution={d.distribution} eventsHref={eventsHref} />
        </div>
      ) : <p className="empty">선택 기간에 경보가 없습니다.</p>)}</Load>
    </Panel>
  );
}

/** Name, count and share next to every slice, so no type is told apart by colour alone. A single type opens its events. */
function TypeDonut({distribution, eventsHref}) {
  const slices = typeSlices(distribution).map(s => ({...s, label: s.label || s.type, color: s.type ? typeColor(s.type) : REST_COLOR}));
  const total = slices.reduce((a, s) => a + s.count, 0);
  useEffect(() => { typeRows = slices.length; });
  return (
    <div className="type-donut">
      <Donut items={slices} size={DONUT} />
      <div className="type-list">
        {slices.map(s => {
          const cells = <><i style={{background: s.color}} /><span className="ellipsis">{s.label}</span><b>{num(s.count)}</b><small>{pct(s.count / total)}</small></>;
          return s.type
            ? <Link key={s.type} to={eventsHref({type: s.type}, {source: 'fiveeyes_ids'})} title={`${s.type} ${num(s.count)}건 · 이벤트 탐색으로 이동`}>{cells}</Link>
            : <div key="rest" title={s.members.map(m => `${m.type} ${num(m.count)}`).join(' · ')}>{cells}</div>;
        })}
      </div>
    </div>
  );
}

export function DataQuality({state}) {
  return (
    <Load state={state} ghost={QUALITY_GHOST}>{d => (
      <div className="quality" title={d.note}>
        {d.sources.map(s => <span key={s.id}><b>{s.label}</b> {s.last_seen_label} <span className="mono">{stamp(s.last_seen)}</span> · 파싱 {pct(s.parse_rate)}</span>)}
        <span><b>출발지 불명(NAT)</b> Suricata의 {pct(d.nat_unknown.suricata_rate)}</span>
        <span title={d.excluded_system.rules.map(r => `${r.label} ${num(r.count)}`).join(' · ')}><b>제외된 시스템 이벤트</b> {num(d.excluded_system.total)}건</span>
        {d.excluded_web?.text && <span title={[...d.excluded_web.sourcetypes.map(s => `${s.sourcetype} ${num(s.count)}`), d.excluded_web.reason].filter(Boolean).join(' · ') || undefined}><b>웹 인덱스에서 제외한 sourcetype</b> {d.excluded_web.short_text || d.excluded_web.text}</span>}
        {d.excluded_ids?.text && <span title={['SID 없는 엔진 시작·정지 알림 줄. 탐지 집계·Top·경보에서 제외', ...d.excluded_ids.sourcetypes.map(s => `${s.sourcetype} ${num(s.count)}`)].join(' · ')}><b>IPS 엔진 알림(시작·정지)</b> {d.excluded_ids.text}</span>}
        {(d.anomalies || []).map(a => <span key={a.id} title={`${a.label}: 숫자는 그대로(제외하지 않음). 시간 차트에 음영으로 표시`}><b>이상 구간</b> {a.text}</span>)}
        {d.excluded_snort?.text && <span title={`Suricata 단일화. Snort 경보는 탐지 집계·Top·차트·이벤트 탐색 기본 목록에서 제외(원본은 Splunk에 그대로). 마지막 Snort 경보 ${stamp(d.excluded_snort.last_seen)}`}><b>Snort 이벤트</b> {d.excluded_snort.text}</span>}
      </div>
    )}</Load>
  );
}

/**
 * 배치(2026-12-03). 첫 줄은 2열: 왼쪽 공격 경로 맵, 오른쪽 열(폭 40%)에 위에서부터 수치 칸 · 탐지 유형 · 공격자·출발지.
 * 맵 박스의 높이는 오른쪽 열에 맞고, 남는 높이는 맵 영역이 가져간다(최소 420px). 둘째 줄은 실시간 로그, 맨 아래는 수집 상태 줄.
 * 창이 좁으면(1431px 이하) 오른쪽 열이 맵 아래로 내려간다. 맨 위 수치 5칸 줄, 티켓 처리 현황, IPS 판정 분포는 없앴다.
 */
export default function OverviewPage({onDetail}) {
  const {filters, eventsHref, search} = useConsole();
  const kpi = useData('/api/kpi');
  const funnel = useData('/api/funnel');
  const threats = useData('/api/threat-types');
  const attackers = useData('/api/attackers');
  const feed = useData('/api/feed');
  const quality = useData('/api/data-quality');
  const firewall = useData('/api/firewall');
  const events = useData('/api/events', `focus=attack&limit=${LOG_ROWS}&source=all`);
  return (
    <>
      <div className="dash-top">
        <Center funnel={funnel} feed={feed} />
        <div className="col dash-side">
          <Kpis state={kpi} />
          <ThreatPanel threats={threats} eventsHref={eventsHref} />
          <SourcesPanel attackers={attackers} quality={quality} firewall={firewall} search={search} excludeSystem={filters.excludeSystem} />
        </div>
      </div>
      <Panel title="실시간 로그" subtitle="공격 관련(공격자 출발·IPS·Drop) · 최근 20건" action={<Link className="panel-link" to={eventsHref({})}>이벤트 탐색에서 전체 보기 →</Link>}>
        <Load state={events} ghost={<EventTable compact rows={rows(LOG_ROWS, () => ({}))} onDetail={() => {}} />}>{d => (d.rows.length ? <EventTable compact rows={d.rows} onDetail={onDetail} /> : <p className="empty">선택 기간에 공격 관련 이벤트가 없습니다. 전체 이벤트는 이벤트 탐색에서 볼 수 있습니다.</p>)}</Load>
      </Panel>
      <DataQuality state={quality} />
    </>
  );
}

export function TopBlocks({rows}) {
  const {eventsHref} = useConsole();
  if (!rows.length) return <p className="empty">차단 기록이 없습니다.</p>;
  return (
    <div className="table-wrap"><table className="compact">
      <thead><tr><th>IP</th><th>라벨</th><th className="right">건수</th></tr></thead>
      <tbody>{rows.map(r => (
        <tr key={`${r.ip}|${r.label}`}>
          <td className="mono"><Link to={eventsHref({src: r.ip}, {source: 'fiveeyes_fw'})}>{r.ip}</Link></td>
          <td className="muted ellipsis-cell" title={r.label}>{r.label}</td>
          <td className="mono num right">{num(r.count)}</td>
        </tr>
      ))}</tbody>
    </table></div>
  );
}
