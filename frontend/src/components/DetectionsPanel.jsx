import Panel from './Panel';
import {ActionBadge, EngineBadge} from './Badges';
import {ACTIONS, date, list, num, sidLabel} from '../lib/format';

export default function DetectionsPanel({data, sidEngine, onSidEngine, onPickSid}) {
  const sids = (data?.sids || []).filter(s => sidEngine === 'all' || s.engine === sidEngine);
  const cross = data?.ids_cross || [];
  const crossTotal = Number(cross[0]?.cross_total || 0);
  const solo = e => Number(data?.ids_cross_summary?.find(r => r.engine === e && String(r.paired) === '0')?.count || 0);
  return (
    <Panel title="IDS/IPS 탐지 시그니처" subtitle="엔진별 Top 20">
      {data && (
        <div className="cross-summary">
          <div><span className="badge cross">양쪽 탐지</span> <b>{num(crossTotal)}건</b> · Snort 단독 {num(solo('snort'))} · Suricata 단독 {num(solo('suricata'))}</div>
          <small>판정 기준: ±180초 · 출발지 IP:포트 일치</small>
          {cross.length > 0 && (
            <ul>
              {cross.map(c => (
                <li key={c.src_ip + c.src_port + c.first_seen}>
                  {c.src_ip}:{c.src_port} · {date(c.first_seen)}<br />
                  Snort SID {list(c.snort_sids).join(', ')} → {list(c.snort_dests).join(', ')}<br />
                  Suricata SID {list(c.suricata_sids).join(', ')} → {list(c.suricata_dests).join(', ')} ({list(c.suricata_actions).map(a => ACTIONS[a]?.[0] || a).join(', ')})
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      <div className="engine-filter" role="group" aria-label="엔진 필터">
        {[['all', '전체'], ['snort', 'Snort'], ['suricata', 'Suricata']].map(([k, v]) => <button key={k} aria-pressed={sidEngine === k} onClick={() => onSidEngine(k)}>{v}</button>)}
      </div>
      <div className="list">
        {sids.length ? sids.map(s => (
          <button className="sid-row" key={s.engine + s.gid + s.sid + s.signature + s.ids_action} onClick={() => onPickSid(s)}>
            <div>
              <b>SID {sidLabel(s)}</b>
              <span className="sid-badges"><EngineBadge engine={s.engine} /><ActionBadge action={s.ids_action} /></span>
              <small>{s.signature}</small>
            </div>
            <span>{num(s.count)}</span>
          </button>
        )) : <p className="empty">탐지 결과가 없습니다.</p>}
      </div>
    </Panel>
  );
}
