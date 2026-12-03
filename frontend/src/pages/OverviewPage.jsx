import {useEffect, useRef} from 'react';
import {Activity, Crosshair, Network, Shield, ShieldAlert} from 'lucide-react';
import {Donut, Legend, TrendLines} from '../components/Charts';
import {EventFlags} from '../components/Badges';
import CountUp from '../components/CountUp';
import EventTable from '../components/EventTable';
import Link from '../components/Link';
import Panel, {Load} from '../components/Panel';
import PathMap from '../components/PathMap';
import {useConsole, useData} from '../lib/console';
import {REST_COLOR, typeSlices} from '../lib/consoleCharts';
import {SEVERITIES, STAGES, STATUSES, socDuration} from '../lib/tickets';
import {ACTIONS, ATTACKER_COLORS, VERDICT_COLORS, deltaText, idsGapNote, num, pct, replyBlockShort, replyBlockTip, sidTerm, stamp, typeColor, NOT_COMPARABLE} from '../lib/format';


// Loading ghosts (components/Panel Load): each panel's own structure with placeholder rows, laid out hidden while the
// data loads, so the panel already has its height at any width. Only these counts are fixed, each the most the panel shows
// (the type list is the exception: see typeRows).
const DONUT = 130;
const TREND_HEIGHT = 170;
const FEED_ROWS = 4;     // the feed box shows the four latest alerts
const LOG_ROWS = 20;     // the live log asks for 20 rows, and a busy console shows them all
const BLOCK_ROWS = 10;   // the API lists ten sources at most (backend analytics TOP)
const rows = (count, row) => Array.from({length: count}, (_, i) => row(i));
const VERDICT_NOTE = 'Drop 판정은 Suricata 로그 기준 · Inline IPS 모드';
// 계층 번호는 비는 번호 없이: L1 방화벽, L2 Suricata, L3 Victim 웹(Snort 중지 뒤). 서버의 줄 id(l3_suricata·l4_web_error)는 그대로다.
const LAYERS = [['L0', '공격 관련 이벤트'], ['L1', 'FW 통과 (포트포워딩)'], ['L2', 'Suricata 탐지 / Drop'], ['L3', 'Victim 웹 4xx·5xx (전체)']];
const LAYERS_UNIT = '단위: 로그 건수 · 요청 1건에 경보 여러 개';
// IPS Drop 판정 카드의 보조 문구: '차단 룰(미차단)'은 0건이면 적지 않는다.
export const verdictSub = (wdrop, alert) => [wdrop > 0 && `차단 룰(미차단) ${num(wdrop)}`, `경보만 ${num(alert)}`].filter(Boolean).join(' · ');
// IPS 판정 분포의 도넛과 범례: '차단 룰(미차단)'은 0건이면 뺀다.
export const shownVerdicts = actions => (actions || []).filter(a => a.action !== 'wDrop' || a.count > 0);
const NO_TICKETS = {by_status: {}, soc_by_kind: {}, escalations_waiting: 0, open_critical_high: 0, avg_close_seconds: null};
const VERDICTS_GHOST = (
  <>
    <div className="verdicts">
      <div className="donut" style={{width: DONUT, height: DONUT}} />
      <div className="verdict-list">{Object.entries(ACTIONS).map(([action, [label]]) => <span key={action}><i />{label}<b>0</b></span>)}</div>
    </div>
    <small className="footnote">{VERDICT_NOTE}</small>
  </>
);
const FEED_GHOST = rows(FEED_ROWS, i => <div className="feed-row" key={i}><span className="feed-text"><span className="ellipsis">&nbsp;</span><span className="mono muted">&nbsp;</span></span></div>);
const LAYERS_GHOST = LAYERS.map(([tag, label]) => <div className="layer-row" key={tag}><span className="mono muted">{tag}</span><span>{label}</span><b>0</b></div>);
const TREND_GHOST = <><Legend items={[['\u00a0', 'transparent']]} /><div style={{height: TREND_HEIGHT}} /></>;
// The type list has one row per type in the data (one to eight), and below 1652px it sits under its donut, in the last
// panel of the right column. Six placeholder rows made that column taller than the map there, so the whole row was too
// tall while loading and dropped back when the data came. The ghost has the rows the list last showed, and one the
// first time: the panel then stretches, like the last panel of the left column, to the height the map gives the row.
let typeRows = 1;
const typesGhost = count => <div className="type-donut"><div className="donut" style={{width: DONUT, height: DONUT}} /><div className="type-list">{rows(count, i => <div key={i}>&nbsp;</div>)}</div></div>;
const QUALITY_GHOST = <div className="quality"><span>&nbsp;</span></div>;
// The attackers come from the settings (the filter options), so their names and labels are known before the numbers are.
const ghostProfiles = attackers => (attackers?.length ? attackers : rows(2, i => ({id: i}))).map(a => (
  {id: a.id, name: a.name || '\u00a0', label: a.label || '', ip: '00.00.00.000', active: false, attack_events: {web: 0, ids: 0}, last_seen: null}));

// KPI cards: while the numbers load a card already has the lines it will have, hidden — the texts last shown, or texts
// of a usual length the first time — so the row is as tall before the numbers arrive as after.
const USUAL_DELTA = '직전 기간 대비 +88.8%';

export function Kpis({state, excludeSystem}) {
  const d = state.data, cards = d?.cards;
  const suricata = d?.suricata_actions || [];
  const action = id => suricata.find(a => a.action === id)?.count ?? 0;
  // 공격 관련 이벤트의 IPS는 공격자 출발 경보만 센 값이다: IPS 탐지 카드(모든 경보)와의 차이는 카드 툴팁에 적는다.
  // FW 차단의 보조 문구는 응답 패킷 차단이 있을 때 그 건수로 시작한다(방화벽 화면과 같은 기준, 차단 수의 일부).
  const systemSub = excludeSystem ? `제외된 시스템 이벤트 ${num(d?.excluded_system_events)}건` : '시스템 트래픽 포함';
  const replyBlocks = cards?.fw_block.reply_blocks;
  const tips = {attack_attempts: idsGapNote(cards?.attack_attempts.ids_sources), fw_block: replyBlockTip(replyBlocks)};
  const items = [
    [Crosshair, 'attack_attempts', '공격 관련 이벤트', cards && `계층별 로그 합계 · FW ${num(cards.attack_attempts.by_layer.fw)} · IPS ${num(cards.attack_attempts.by_layer.ids)}(공격자 출발) · 웹 ${num(cards.attack_attempts.by_layer.web)}`, '계층별 로그 합계 · FW 888 · IPS 888(공격자 출발) · 웹 888'],
    [Shield, 'ids_detections', 'IPS 탐지', 'Suricata 내부 IPS 경보'],
    [ShieldAlert, 'ips_drop_verdict', 'IPS Drop 판정', cards && verdictSub(action('wDrop'), action('alert')), '경보만 88'],
    [Network, 'fw_block', excludeSystem ? 'FW 차단 · 잡음 제외' : 'FW 차단', d && [replyBlockShort(replyBlocks), systemSub].filter(Boolean).join(' · '), excludeSystem ? '제외된 시스템 이벤트 888건' : '시스템 트래픽 포함'],
    [Activity, 'active_attacker_ips', '활성 공격자 IP', '공격 관련 이벤트 출발지 · 선택 기간'],
  ];
  const shown = useRef({});
  useEffect(() => {
    if (cards) shown.current = Object.fromEntries(items.map(([, key, , sub]) => [key, {sub, delta: deltaText(cards[key]).text}]));
  });
  return (
    <section className="kpis" aria-label="핵심 지표">
      {items.map(([Icon, key, label, sub, usual]) => {
        const delta = deltaText(cards?.[key]);
        // 활성 공격자 IP는 수가 적어 늘 '직전 기간 비교 불가'가 나온다: 그 줄은 보이지 않게 자리만 둔다(카드 높이는 그대로).
        const noCompare = key === 'active_attacker_ips' && delta.text === NOT_COMPARABLE;
        const held = shown.current[key] || {sub: usual, delta: USUAL_DELTA};
        return (
          <article className="kpi" key={key} title={[cards?.[key]?.basis, tips[key]].filter(Boolean).join('\n') || undefined}>
            <span className="kpi-tile"><Icon size={22} strokeWidth={1.5} /></span>
            <div className="kpi-body">
              <CountUp as="strong" value={state.error || !cards ? null : Number(cards[key].value || 0)} format={num} />
              <span>{label}</span>
              {sub ? <small>{sub}</small> : <small className="kpi-hold" aria-hidden="true">{held.sub}</small>}
              {cards && !noCompare ? <small className={'delta ' + delta.tone}>{delta.text}</small> : <small className="delta kpi-hold" aria-hidden="true">{held.delta}</small>}
            </div>
          </article>
        );
      })}
    </section>
  );
}

function Verdicts({state}) {
  return (
    <Panel title="IPS 판정 분포" subtitle="경보 기준">
      <Load state={state} ghost={VERDICTS_GHOST}>{d => {
        const items = shownVerdicts(d.suricata_actions).map(a => ({...a, color: VERDICT_COLORS[a.action]}));
        return (
          <>
            <div className="verdicts">
              <Donut items={items} size={DONUT} />
              <div className="verdict-list">{items.map(a => <span key={a.action} title={a.hint || undefined}><i style={{background: a.color}} />{a.label}<b>{num(a.count)}</b></span>)}</div>
            </div>
            <small className="footnote">{VERDICT_NOTE}</small>
          </>
        );
      }}</Load>
    </Panel>
  );
}

function AttackerStatus({state, quality, search}) {
  const {options} = useConsole();
  const body = d => (
        <div className="attacker-list">
          {d.profiles.map((p, i) => (
            <div className="attacker-row" key={p.id}>
              <div className="attacker-name"><i className={p.active ? 'dot on' : 'dot'} title={p.active ? '최근 5분 내 활동' : '최근 5분 활동 없음'} /><b style={{color: ATTACKER_COLORS[i]}}>{p.name}</b><span className="muted">{p.label}</span><span className="mono muted">{p.ip}</span></div>
              <div className="attacker-numbers"><span>웹 요청<b>{num(p.attack_events.web)}</b></span><span>IPS 탐지<b>{num(p.attack_events.ids)}</b></span><span>마지막<b>{stamp(p.last_seen)}</b></span></div>
            </div>
          ))}
          <div className="attacker-nat" title="출발지가 NAT로 변환되어 공격자를 구분할 수 없는 Suricata 경보. 공격자 순위에 넣지 않음">출발지 불명(NAT 변환됨)<b>{d.alert_sources ? `${num(d.alert_sources.nat_unknown)} / ${num(d.alert_sources.total)}` : quality.data ? `${num(quality.data.nat_unknown.suricata)} / ${num(quality.data.nat_unknown.suricata_total)}` : '—'}</b></div>
          {/* 공격자별 IPS 탐지 + 출발지 불명 + Victim 응답 경보 + 기타 출발지 = 전체 경보. 기타는 0건이면 줄을 두지 않는다. */}
          {d.alert_sources && <div className="attacker-nat" title="출발지가 Victim으로 기록된 Suricata 경보(서버 응답에서 난 경보). 공격자의 IPS 탐지에 넣지 않음">Victim 응답 경보<b>{`${num(d.alert_sources.victim)} / ${num(d.alert_sources.total)}`}</b></div>}
          {d.alert_sources?.other > 0 && <div className="attacker-nat" title="공격자·출발지 불명·Victim이 아닌 출발지의 Suricata 경보">기타 출발지<b>{`${num(d.alert_sources.other)} / ${num(d.alert_sources.total)}`}</b></div>}
        </div>
  );
  return (
    <Panel title="공격자 현황" action={<Link className="panel-link" to={'/console/attackers' + search}>전체 보기</Link>}>
      <Load state={state} ghost={body({profiles: ghostProfiles(options?.attackers)})}>{body}</Load>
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

function Right({threats, eventsHref}) {
  const {options} = useConsole();
  return (
    <>
      <Panel title="위협 추이" subtitle="유형별 · 빈 구간은 0으로 표시">
        <Load state={threats} ghost={TREND_GHOST}>{d => {
          const series = d.trend.series.map(s => [s, s, typeColor(s)]);
          return series.length
            ? <><Legend items={series.map(([, label, color]) => [label, color])} /><TrendLines trend={d.trend} series={series} height={TREND_HEIGHT} marks={options?.anomaly_periods} /></>
            : <p className="empty">선택 기간에 경보가 없습니다.</p>;
        }}</Load>
      </Panel>
      <Panel title="유형별 분포" subtitle="경보 기준">
        <Load state={threats} ghost={typesGhost(typeRows)}>{d => (d.distribution.length ? <TypeDonut distribution={d.distribution} eventsHref={eventsHref} /> : <p className="empty">선택 기간에 경보가 없습니다.</p>)}</Load>
      </Panel>
    </>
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

/** Read from the ticket store, not Splunk: it follows no time filter and never feeds the LIVE badge. */
function TicketSummary() {
  const {ticketStats, search} = useConsole();
  const body = s => (
        <div className="ticket-summary">
          {STAGES.map(key => {
            // CERT 이관·종결은 관제 종결 구분(soc_by_kind)으로 — 목록 탭과 같은 값. 접수·분석 중·대응 요청은 by_status.
            const n = key === 'escalated' ? s.soc_by_kind.escalated : key === 'closed' ? s.soc_by_kind.closed : s.by_status[key];
            return <div key={key}><small>{STATUSES[key].label}</small><CountUp as="b" className="mono" style={{color: n ? STATUSES[key].color : undefined}} value={Number(n || 0)} format={num} /></div>;
          })}
          <div><small>이관 회신 대기</small><CountUp as="b" className="mono" style={{color: s.escalations_waiting ? STATUSES.escalated.color : undefined}} value={Number(s.escalations_waiting || 0)} format={num} /></div>
          <div><small>Critical·High 관제 미종결</small><CountUp as="b" className="mono" style={{color: s.open_critical_high ? SEVERITIES.critical.color : undefined}} value={Number(s.open_critical_high || 0)} format={num} /></div>
          <div><small>평균 처리 시간(접수 → 관제 종결)</small><b className="mono">{s.avg_close_seconds == null ? '기록 없음' : socDuration(s.avg_close_seconds)}</b></div>
        </div>
  );
  return (
    <Panel title="티켓 처리 현황" subtitle="티켓 저장소 기준 · 기간 필터 무관" action={<Link className="panel-link" to={'/console/tickets' + search}>티켓 보기 →</Link>}>
      <Load state={ticketStats} ghost={body(NO_TICKETS)}>{body}</Load>
    </Panel>
  );
}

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
      <Kpis state={kpi} excludeSystem={filters.excludeSystem} />
      <TicketSummary />
      <div className="three-col">
        <div className="col"><Verdicts state={kpi} /><AttackerStatus state={attackers} quality={quality} search={search} /></div>
        <Center funnel={funnel} feed={feed} />
        <div className="col"><Right threats={threats} eventsHref={eventsHref} /></div>
      </div>
      <div className="bottom-row">
        <Panel title="실시간 로그" subtitle="공격 관련(공격자 출발·IPS·Drop) · 최근 20건" action={<Link className="panel-link" to={eventsHref({})}>이벤트 탐색에서 전체 보기 →</Link>}>
          <Load state={events} ghost={<EventTable compact rows={rows(LOG_ROWS, () => ({}))} onDetail={() => {}} />}>{d => (d.rows.length ? <EventTable compact rows={d.rows} onDetail={onDetail} /> : <p className="empty">선택 기간에 공격 관련 이벤트가 없습니다. 전체 이벤트는 이벤트 탐색에서 볼 수 있습니다.</p>)}</Load>
        </Panel>
        <Panel title="Top 차단 출발지" subtitle={filters.excludeSystem ? 'FW · 잡음 제외' : 'FW'}>
          <Load state={firewall} ghost={<TopBlocks rows={rows(BLOCK_ROWS, i => ({ip: String(i), label: '', count: 0}))} />}>{d => <TopBlocks rows={d.top_block_sources} />}</Load>
          <small className="footnote">사설 IP라 국가·도시 정보 없음</small>
        </Panel>
      </div>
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
