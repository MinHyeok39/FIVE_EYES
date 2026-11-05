import Panel, {Load} from './Panel';
import {ACTIONS, list, num, stamp} from '../lib/format';

/** The cross-detection summary used on Overview (limit) and in full on the detection screen. */
export default function CrossPanel({state, limit}) {
  return (
    <Panel title="Snort ↔ Suricata 교차 탐지" subtitle={state.data?.cross_basis || '±180초 · 출발지 IP:포트 일치'} className="cross-panel">
      <Load state={state}>{d => {
        const solo = e => Number(d.cross_summary.find(r => r.engine === e && String(r.paired) === '0')?.count || 0);
        const shown = limit ? d.cross.slice(0, limit) : d.cross;
        return (
          <>
            <div className="cross-numbers">
              <span>양쪽 탐지<b>{num(d.cross[0]?.cross_total || 0)}</b></span>
              <span>Snort 단독<b>{num(solo('snort'))}</b></span>
              <span>Suricata 단독<b>{num(solo('suricata'))}</b></span>
            </div>
            {shown.length ? (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>출발지</th><th>최초 탐지</th><th>Snort (NAT 이전)</th><th>Suricata (NAT 이후)</th><th>Suricata 동작</th></tr></thead>
                  <tbody>{shown.map(c => (
                    <tr key={c.src_ip + c.src_port + c.first_seen}>
                      <td className="mono">{c.src_ip}:{c.src_port}</td>
                      <td className="mono">{stamp(c.first_seen)}</td>
                      <td><span className="mono">{list(c.snort_dests).join(', ')}</span> <span className="muted">SID {list(c.snort_sids).join(', ')}</span></td>
                      <td><span className="mono">{list(c.suricata_dests).join(', ')}</span> <span className="muted">SID {list(c.suricata_sids).join(', ')}</span></td>
                      <td>{list(c.suricata_actions).map(a => ACTIONS[a]?.[0] || a).join(', ')}</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            ) : <p className="empty">선택 기간에 양쪽에서 탐지된 경보가 없습니다.</p>}
          </>
        );
      }}</Load>
    </Panel>
  );
}
