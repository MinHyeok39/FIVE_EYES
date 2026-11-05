import {useConsole} from '../lib/console';
import {num} from '../lib/format';

const NODES = {snort: [300, 140], suricata: [580, 140], fw: [440, 140], victim: [720, 140], nat_unknown: [80, 300]};
const HOPS = {fw_pass: {to: 'fw', label: '방화벽 통과', color: '#94A3B8'}, fw_block: {to: 'fw', label: '방화벽 차단', color: '#64748B', dash: '4 5'}, web: {to: 'victim', label: '웹 요청', color: '#94A3B8'}};
const width = n => 1.2 + Math.min(2.6, Math.log10(n + 1));
const lift = n => (n === 'fw' ? 0 : 1);

function curve([x1, y1], [x2, y2], bend) {
  const mid = (x1 + x2) / 2;
  return `M ${x1} ${y1} C ${mid} ${y1 + bend}, ${x2 - 110} ${y2 + bend * 0.6}, ${x2} ${y2}`;
}

const layerCount = (funnel, id) => funnel.layers.find(l => l.id === id)?.count ?? 0;
const stepCount = (funnel, id) => funnel.steps.find(s => s.id === id)?.count ?? 0;

/** Lines exist only for real counts. Color is the threat group; firewall and web hops have no threat type, so they stay gray. */
export default function PathMap({funnel}) {
  const {options} = useConsole();
  const attackers = options?.attackers || [];
  const groups = options?.threat_groups || [];
  const start = Object.fromEntries(attackers.map((a, i) => [a.id, [80, attackers.length > 1 ? 70 + (130 * i) / (attackers.length - 1) : 140]]));
  start.nat_unknown = NODES.nat_unknown;
  const {ids, hops} = funnel.paths;
  const drawnIds = ids.filter(p => start[p.source] && p.count > 0);
  const drawnHops = hops.filter(h => start[h.source] && HOPS[h.layer] && h.count > 0);
  // The NAT node sits at the bottom edge, so its lines bend upward like the top attacker's.
  const sideOf = source => (source === 'nat_unknown' || start[source]?.[1] < 140 ? -1 : 1);
  const hasDrop = ids.some(p => p.drop_verdict > 0);
  const usedSources = new Set([...drawnIds, ...drawnHops].map(p => p.source));

  return (
    <div className="path-map">
      <svg viewBox="0 0 800 340" preserveAspectRatio="none" aria-hidden="true">
        <rect x="225" y="40" width="430" height="200" fill="#ffffff05" stroke="#475569" strokeDasharray="4 4" vectorEffect="non-scaling-stroke" />
        <path d="M 280 140 L 640 140" stroke="#334155" strokeWidth="2" fill="none" vectorEffect="non-scaling-stroke" />
        <path d="M 300 140 L 420 305 M 440 140 L 440 305 M 580 140 L 460 305" stroke="#334155" strokeDasharray="3 5" fill="none" vectorEffect="non-scaling-stroke" />
        {drawnHops.map((h, i) => {
          const hop = HOPS[h.layer], side = sideOf(h.source);
          return (
            <path key={`${h.source}-${h.layer}`} d={curve(start[h.source], NODES[hop.to], side * (34 + 22 * i) * lift(hop.to) + side * 18)} stroke={hop.color} strokeDasharray={hop.dash} strokeWidth={width(h.count)} strokeOpacity=".6" fill="none" strokeLinecap="round" vectorEffect="non-scaling-stroke">
              <title>{`${attackers.find(a => a.id === h.source)?.name || '출발지 불명(NAT)'} · ${hop.label} ${num(h.count)}건`}</title>
            </path>
          );
        })}
        {drawnIds.map((p, i) => {
          const side = sideOf(p.source);
          return (
            <path key={`${p.source}-${p.layer}-${p.group}`} d={curve(start[p.source], NODES[p.layer], side * (20 + 26 * (i % 4)))} stroke={p.color || '#64748B'} strokeWidth={width(p.count)} fill="none" strokeLinecap="round" vectorEffect="non-scaling-stroke">
              <title>{`${p.label} → ${p.layer === 'snort' ? 'Snort' : 'Suricata'} · ${groups.find(g => g.id === p.group)?.label || '미분류'} ${num(p.count)}건`}</title>
            </path>
          );
        })}
      </svg>
      {attackers.map(a => (
        <div key={a.id} className={'map-node source' + (usedSources.has(a.id) ? '' : ' idle')} style={{left: '10%', top: `${(start[a.id][1] / 340) * 100}%`}}>
          <span className="map-dot" /><span className="map-chip"><b>{a.name}</b></span>
        </div>
      ))}
      {usedSources.has('nat_unknown') && <div className="map-node source" style={{left: '10%', top: `${(NODES.nat_unknown[1] / 340) * 100}%`}}><span className="map-chip">출발지 불명(NAT)</span></div>}
      <span className="map-caption">PFSENSE · 방어 계층</span>
      <MapLayer x={37.5} tag="L2" title="Snort 경계 IDS" sub={`WAN · em0 · ${num(layerCount(funnel, 'l2_snort'))}`} />
      <MapLayer x={55} tag="L1" title="방화벽 · NAT" sub={`포트포워딩 통과 ${num(stepCount(funnel, 'fw_pass'))}`} />
      <MapLayer x={72.5} tag="L3" drop={hasDrop} title="Suricata 내부 IPS" sub={`DMZ · em1 · ${num(layerCount(funnel, 'l3_suricata'))} / Drop ${num(layerCount(funnel, 'l3_drop'))}`} />
      <div className="map-node" style={{left: '90%', top: '41%'}}><span className="map-chip center"><b>Victim</b><br /><span className="mono">192.168.20.10</span></span></div>
      <div className="map-node" style={{left: '55%', top: '90%'}}><span className="map-chip"><b>SIEM · Splunk</b> <span className="muted">로그 수집</span></span></div>
    </div>
  );
}

function MapLayer({x, tag, title, sub, drop}) {
  return (
    <div className="map-node" style={{left: `${x}%`, top: '41%'}}>
      <span className="map-tile">{tag}{drop && <i className="drop-dot on-tile" title="Drop 판정 지점" />}</span>
      <span className="map-label">{title}<br /><span className="muted">{sub}</span></span>
    </div>
  );
}
