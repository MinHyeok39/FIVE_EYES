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
import {ATTACKER_COLORS, VERDICT_COLORS, deltaText, num, pct, sidTerm, stamp, typeColor} from '../lib/format';

const short = (type) => type.split(' / ')[0];

function Kpis({state, excludeSystem}) {
  const d = state.data, cards = d?.cards;
  const suricata = d?.suricata_actions || [];
  const action = id => suricata.find(a => a.action === id)?.count ?? 0;
  const items = [
    [Crosshair, 'attack_attempts', '공격 시도', cards && `FW ${num(cards.attack_attempts.by_layer.fw)} · IDS ${num(cards.attack_attempts.by_layer.ids)} · 웹 ${num(cards.attack_attempts.by_layer.web)}`],
    [Shield, 'ids_detections', 'IDS 탐지', 'Suricata 내부 IPS 경보'],
    [ShieldAlert, 'ips_drop_verdict', 'IPS Drop 판정', cards && `차단 룰(미차단) ${num(action('wDrop'))} · 경보 ${num(action('alert'))}`],
    [Network, 'fw_block', excludeSystem ? 'FW 차단 · 잡음 제외' : 'FW 차단', d && (excludeSystem ? `제외된 시스템 이벤트 ${num(d.excluded_system_events)}건` : '시스템 트래픽 포함')],
    [Activity, 'active_attacker_ips', '활성 공격자 IP', '공격 시도 출발지 · 선택 기간'],
  ];
  return (
    <section className="kpis" aria-label="핵심 지표">
      {items.map(([Icon, key, label, sub]) => {
        const delta = deltaText(cards?.[key]);
        return (
          <article className="kpi" key={key} title={cards?.[key]?.basis}>
            <span className="kpi-tile"><Icon size={22} strokeWidth={1.5} /></span>
            <div className="kpi-body">
              <CountUp as="strong" value={state.error || !cards ? null : Number(cards[key].value || 0)} format={num} />
              <span>{label}</span>
              <small>{sub}</small>
              {cards && <small className={'delta ' + delta.tone}>{delta.text}</small>}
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
      <Load state={state} shape="verdicts">{d => {
        const items = d.suricata_actions.map(a => ({...a, color: VERDICT_COLORS[a.action]}));
        return (
          <>
            <div className="verdicts">
              <Donut items={items} size={130} />
              <div className="verdict-list">{items.map(a => <span key={a.action} title={a.hint || undefined}><i style={{background: a.color}} />{a.label}<b>{num(a.count)}</b></span>)}</div>
            </div>
            <small className="footnote">Drop 판정은 로그 표시 기준 · Inline 차단 여부 확인 전</small>
          </>
        );
      }}</Load>
    </Panel>
  );
}

function AttackerStatus({state, quality, search}) {
  return (
    <Panel title="공격자 현황" action={<Link className="panel-link" to={'/console/attackers' + search}>전체 보기</Link>}>
      <Load state={state} shape="attackers">{d => (
        <div className="attacker-list">
          {d.profiles.map((p, i) => (
            <div className="attacker-row" key={p.id}>
              <div className="attacker-name"><i className={p.active ? 'dot on' : 'dot'} title={p.active ? '최근 5분 내 활동' : '최근 5분 활동 없음'} /><b style={{color: ATTACKER_COLORS[i]}}>{p.name}</b><span className="muted">{p.label}</span><span className="mono muted">{p.ip}</span></div>
              <div className="attacker-numbers"><span>웹 요청<b>{num(p.attack_events.web)}</b></span><span>IDS 탐지<b>{num(p.attack_events.ids)}</b></span><span>마지막<b>{stamp(p.last_seen)}</b></span></div>
            </div>
          ))}
          <div className="attacker-nat" title="출발지가 NAT로 변환되어 공격자를 구분할 수 없는 Suricata 경보. 공격자 순위에 넣지 않음">출발지 불명(NAT 변환됨)<b>{quality.data ? `${num(quality.data.nat_unknown.suricata)} / ${num(quality.data.nat_unknown.suricata_total)}` : '—'}</b></div>
        </div>
      )}</Load>
    </Panel>
  );
}

function Center({funnel, feed}) {
  const {eventsHref} = useConsole();
  return (
    <Panel title="공격 경로 맵" subtitle="공격자 → pfSense 방어 계층 → Victim · 선 색 = 공격 유형 묶음" className="center-panel">
      <Load state={funnel} shape="path">{f => {
        return (
          <>
            <div className="center-boxes">
              <div className="inner-box">
                <div className="inner-head"><b>{feed.data?.title || '공격 피드'}</b></div>
                <Load state={feed}>{d => (d.rows.length ? d.rows.slice(0, 4).map((r, i) => (
                  <Link className="feed-row" key={i} to={eventsHref({}, {source: 'fiveeyes_ids', q: sidTerm(r)})} title={r.summary}>
                    <i style={{background: typeColor(r.threat_type)}} />
                    <span className="feed-text"><span className="ellipsis">{r.signature || r.summary}</span><span className="mono muted">{stamp(r._time)}</span></span>
                    <EventFlags row={r} /><span className="muted nowrap">{r.actor?.label || r.estimate?.label || r.src_label} → Suricata</span>
                  </Link>
                )) : <p className="empty">선택 기간에 경보가 없습니다.</p>)}</Load>
              </div>
              <div className="inner-box">
                <div className="inner-head"><b>계층별 도달</b><span className="muted" title={f.note}>L0만 공격자 기준</span></div>
                <Layers funnel={f} />
              </div>
            </div>
            <PathMap funnel={f} />
            <MapLegend />
          </>
        );
      }}</Load>
    </Panel>
  );
}

function Layers({funnel}) {
  const step = id => funnel.steps.find(s => s.id === id);
  const layer = id => funnel.layers.find(l => l.id === id);
  const web = layer('l4_web_error').by_source;
  const rows = [
    ['L0', '공격 시도', num(step('attack_attempts').count), step('attack_attempts').basis],
    ['L1', 'FW 통과 (포트포워딩)', num(step('fw_pass').count), step('fw_pass').basis],
    ['L3', 'Suricata 탐지 / Drop', `${num(layer('l3_suricata').count)} / ${num(layer('l3_drop').count)}`, layer('l3_drop').basis],
    ['L4', 'Victim 웹 4xx·5xx (전체)', num(layer('l4_web_error').count), `${layer('l4_web_error').basis}. 공격자 ${num(web.attacker)} · 출발지 불명(NAT) ${num(web.nat_unknown)} · 기타 ${num(web.other)}`],
  ];
  const nat = id => { const n = (funnel.steps.find(s => s.id === id) || funnel.layers.find(l => l.id === id))?.unattributed; return n ? ` 출발지 불명(NAT) ${num(n)}건은 공격자를 구분할 수 없어 빠짐.` : ''; };
  const keys = ['attack_attempts', 'fw_pass', 'l3_suricata', 'l4_web_error'];
  return rows.map(([tag, label, value, basis], i) => <div className="layer-row" key={tag} title={basis + nat(keys[i])}><span className="mono muted">{tag}</span><span>{label}</span><b>{value}</b></div>);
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
      <Panel title="위협 추이" subtitle="유형별 · 빈 구간 0">
        <Load state={threats} shape="trend">{d => {
          const series = d.trend.series.map(s => [s, s, typeColor(s)]);
          return series.length
            ? <><Legend items={series.map(([, label, color]) => [label, color])} /><TrendLines trend={d.trend} series={series} height={170} marks={options?.anomaly_periods} /></>
            : <p className="empty">선택 기간에 경보가 없습니다.</p>;
        }}</Load>
      </Panel>
      <Panel title="유형별 분포" subtitle="경보 기준">
        <Load state={threats} shape="types">{d => (d.distribution.length ? <TypeDonut distribution={d.distribution} eventsHref={eventsHref} /> : <p className="empty">선택 기간에 경보가 없습니다.</p>)}</Load>
      </Panel>
    </>
  );
}

/** Name, count and share next to every slice, so no type is told apart by colour alone. A single type opens its events. */
function TypeDonut({distribution, eventsHref}) {
  const slices = typeSlices(distribution).map(s => ({...s, label: s.label || short(s.type), color: s.type ? typeColor(s.type) : REST_COLOR}));
  const total = slices.reduce((a, s) => a + s.count, 0);
  return (
    <div className="type-donut">
      <Donut items={slices} size={130} />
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
    <Load state={state} shape="quality">{d => (
      <div className="quality" title={d.note}>
        {d.sources.map(s => <span key={s.id}><b>{s.label}</b> {s.last_seen_label} <span className="mono">{stamp(s.last_seen)}</span> · 파싱 {pct(s.parse_rate)}</span>)}
        <span><b>출발지 불명(NAT)</b> Suricata의 {pct(d.nat_unknown.suricata_rate)}</span>
        <span title={d.excluded_system.rules.map(r => `${r.label} ${num(r.count)}`).join(' · ')}><b>제외된 시스템 이벤트</b> {num(d.excluded_system.total)}건</span>
        {d.excluded_web?.text && <span title={d.excluded_web.sourcetypes.map(s => `${s.sourcetype} ${num(s.count)}`).join(' · ') || undefined}><b>웹 인덱스에서 제외한 sourcetype</b> {d.excluded_web.text}</span>}
        {d.excluded_ids?.text && <span title={['SID 없는 엔진 시작·정지 알림 줄. 탐지 집계·Top·경보에서 제외', ...d.excluded_ids.sourcetypes.map(s => `${s.sourcetype} ${num(s.count)}`)].join(' · ')}><b>IDS 엔진 알림(시작·정지)</b> {d.excluded_ids.text}</span>}
        {(d.anomalies || []).map(a => <span key={a.id} title={`${a.label}: 숫자는 그대로(제외하지 않음). 시간 차트에 음영으로 표시`}><b>이상 구간</b> {a.text}</span>)}
        {d.excluded_snort?.text && <span title={`Suricata 단일화. Snort 경보는 탐지 집계·Top·차트·이벤트 탐색 기본 목록에서 제외(원본은 Splunk에 그대로). 마지막 Snort 경보 ${stamp(d.excluded_snort.last_seen)}`}><b>Snort 이벤트</b> {d.excluded_snort.text}</span>}
      </div>
    )}</Load>
  );
}

/** Read from the ticket store, not Splunk: it follows no time filter and never feeds the LIVE badge. */
function TicketSummary() {
  const {ticketStats, search} = useConsole();
  return (
    <Panel title="티켓 처리 현황" subtitle="티켓 저장소 기준 · 기간 필터 무관" action={<Link className="panel-link" to={'/console/tickets' + search}>티켓 보기 →</Link>}>
      <Load state={ticketStats} shape="tickets">{s => (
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
      )}</Load>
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
  const events = useData('/api/events', 'focus=attack&limit=20&source=all');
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
        <Panel title="실시간 로그" subtitle="공격 관련(공격자 출발·IDS·Drop) · 최근 20건" action={<Link className="panel-link" to={eventsHref({})}>이벤트 탐색에서 전체 보기 →</Link>}>
          <Load state={events} shape="log">{d => (d.rows.length ? <EventTable compact rows={d.rows} onDetail={onDetail} /> : <p className="empty">선택 기간에 공격 관련 이벤트가 없습니다. 전체 이벤트는 이벤트 탐색에서 볼 수 있습니다.</p>)}</Load>
        </Panel>
        <Panel title="Top 차단 출발지" subtitle={filters.excludeSystem ? 'FW · 잡음 제외' : 'FW'}>
          <Load state={firewall} shape="blocks">{d => <TopBlocks rows={d.top_block_sources} />}</Load>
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
