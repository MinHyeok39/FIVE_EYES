// Chart colors from the design directive (section 2). Recharts takes values, not CSS variables.
export const CHART = {fw: '#8B6FB0', ids: '#3FA7B5', web: '#B5653A', pass: '#8B6FB0', block: '#E07B39', other: '#64748B', tick: '#64748B', grid: '#1E293B'};
export const TOOLTIP_STYLE = {background: '#03070B', border: '1px solid #1F5F73', borderRadius: 3};
export const names = {fiveeyes_fw: 'pfSense', fiveeyes_ids: 'IDS/IPS (Snort · Suricata)', fiveeyes_web: 'Apache'};
export const num = n => Number(n || 0).toLocaleString();
export const date = t => new Date(Number(t) * 1000).toLocaleString('ko-KR');
export const ENGINES = {snort: ['Snort 경계 IDS', 'engine-snort'], suricata: ['Suricata 내부 IPS', 'engine-suricata']};
export const ACTIONS = {Drop: ['Drop 판정', 'action-drop', 'Suricata 로그의 Drop 표시. 실제 차단 여부는 Inline 설정 확인 필요'], wDrop: ['차단 룰(미차단)', 'action-wdrop'], alert: ['경보', 'action-alert']};
// Splunk exports a single value as a string and several values as an array.
// SID numbers repeat between generators; show gid:sid unless it is the default rule generator 1.
const hasGid = r => r.gid && r.gid !== '1' && r.gid !== 'unparsed';
export const sidLabel = r => (hasGid(r) ? `${r.gid}:${r.sid}` : r.sid);
export const sidTerm = r => (r.sid === 'unparsed' ? '' : hasGid(r) ? `[${r.gid}:${r.sid}:` : r.sid);
export const list = v => (v == null ? [] : Array.isArray(v) ? v : [v]);
const real = v => (v && v !== '-' ? v : '');
export function flow(r) {
  const src = real(r.src_ip) || real(r.n_src), dst = real(r.dest_ip) || real(r.n_dst);
  const sport = real(r.src_port) || real(r.n_sport), dport = real(r.dest_port) || real(r.n_dport);
  return src ? `${src}${sport ? ':' + sport : ''} → ${dst || '—'}${dport ? ':' + dport : ''}` : '—';
}
export const makeIsCross = cross => r =>
  r.index === 'fiveeyes_ids' &&
  cross.some(c => c.src_ip === r.src_ip && String(c.src_port) === String(r.src_port) && Number(r._time) >= Number(c.first_seen) && Number(r._time) <= Number(c.last_seen));
