// Chart colors from the design directive (section 2). Recharts takes values, not CSS variables.
export const CHART = {snort: '#3FA7B5', suricata: '#E2A23B', apache: '#B5653A', pass: '#8B6FB0', block: '#E07B39', other: '#64748B', tick: '#64748B', grid: '#1E293B'};
export const VERDICT_COLORS = {Drop: '#F43F5E', wDrop: '#E2A23B', alert: '#64748B'};
export const SEVERITY_COLORS = {Critical: '#F43F5E', High: '#E07B39', Medium: '#FACC15', Low: '#64748B'};
// Categorical palette of the mockup's type charts. The path map uses the four threat-group colors from the API instead.
export const TYPE_COLORS = {'SQL Injection': '#FB7185', 'Scan / Recon': '#60A5FA', 'Protocol Anomaly': '#94A3B8', XSS: '#FB923C', 'Path Traversal / 민감 파일': '#FACC15', 'RFI / Command Injection': '#E879F9', 'Brute Force': '#4ADE80', 'Exploit (CVE)': '#F472B6', SSRF: '#2DD4BF', SSTI: '#A3E635', 미분류: '#64748B'};
export const typeColor = type => TYPE_COLORS[type] || '#64748B';
// Low saturation, label text only (design directive section 4). Assigned by position in the attacker list.
export const ATTACKER_COLORS = ['#B7ABD9', '#8FBAD6', '#A9C2A4', '#D1B48C'];
// The chart tooltip is a plate like the menus: it follows the same tokens (the series colors above do not change).
export const TOOLTIP_STYLE = {background: 'var(--surface)', border: '1px solid var(--panel-border)', borderRadius: 'var(--radius)'};
export const names = {fiveeyes_fw: 'pfSense 방화벽', fiveeyes_ids: 'IPS(Suricata)', fiveeyes_web: 'Apache 웹'};
export const pct = rate => (rate == null ? '—' : (rate * 100).toFixed(1) + '%');
export const num = n => Number(n || 0).toLocaleString();
const KST = {timeZone: 'Asia/Seoul', hour12: false};
export const date = t => new Date(Number(t) * 1000).toLocaleString('ko-KR', KST);
const part = (t, options) => new Date(Number(t) * 1000).toLocaleString('en-CA', {...KST, ...options}).replaceAll(',', '').replace(/^24/, '00');
/** 'YYYY-MM-DD HH:MM:SS' (KST): the console's last-search time, read without guessing the year or the order. */
export const fullStamp = t => (t ? part(t, {year: 'numeric', month: '2-digit', day: '2-digit'}) + ' ' + part(t, {hour: '2-digit', minute: '2-digit', second: '2-digit'}) : '—');
export const stamp = t => (t ? part(t, {month: '2-digit', day: '2-digit'}).replace('-', '/') + ' ' + part(t, {hour: '2-digit', minute: '2-digit', second: '2-digit'}) : '—');
export const axisTime = t => part(t, {month: '2-digit', day: '2-digit'}).replace('-', '/') + ' ' + part(t, {hour: '2-digit', minute: '2-digit'});
export const ENGINES = {snort: ['Snort 경계 IDS', 'engine-snort'], suricata: ['Suricata 내부 IPS', 'engine-suricata']};
export const ACTIONS = {Drop: ['Drop 판정', 'action-drop', 'Suricata 로그의 Drop 표시. Inline IPS 모드'], wDrop: ['차단 룰(미차단)', 'action-wdrop'], alert: ['경보만', 'action-alert']};
/** 'HH:MM:SS' (KST): the time of day alone, where the day is already clear from the row. */
export const clock = t => (t ? part(t, {hour: '2-digit', minute: '2-digit', second: '2-digit'}) : '—');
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

/** Team decision 2026-11-05: under 10 events in the previous period a percentage misleads, so it is not shown. The API value stays as it is. */
export const NOT_COMPARABLE = '직전 기간 비교 불가';
export function deltaText(card) {
  if (!card || card.previous < 10 || card.delta_pct == null) return {text: NOT_COMPARABLE, tone: ''};
  if (card.delta === 0) return {text: '직전 기간과 같음', tone: ''};
  return {text: `직전 기간 대비 ${card.delta > 0 ? '+' : ''}${card.delta_pct}%`, tone: card.delta > 0 ? 'up' : ''};
}

/** What the other-sources list leaves out: events with no attacker among those sources, counted instead of listed. */
export function leftOutNotes(leftOut) {
  const notes = [];
  if (leftOut?.outside) notes.push(`실습망 밖 통신 ${num(leftOut.outside)}건(공격 대상 무관) · 목록에서 제외`);
  if (leftOut?.server_response) notes.push(`응답 기반 탐지 ${num(leftOut.server_response)}건 · 목록에서 제외(탐지 화면에 "응답 기반 · 상대 …"로 표시)`);
  if (leftOut?.reply_block) notes.push(`응답 패킷 차단 ${num(leftOut.reply_block)}건 · 목록에서 제외(방화벽 화면에 "응답 패킷 차단 · 상대 …"로 표시)`);
  return notes;
}

/** Blocked reply packets are part of the blocks, never added to them. Empty when there are none. Same words as the daily report. */
export const replyBlockNote = r => (r?.reply ? `차단 ${num(r.blocks)}건 — 이 중 응답 패킷 차단 ${num(r.reply)}건(상태 없는 응답, 공격 요청 차단 아님)` : '');

/** The attack events card counts IPS alerts from an attacker or external source only; the IPS card counts every alert. This
 *  line, for the card's tooltip, names the gap. s: the API's cards.attack_attempts.ids_sources; '' when the API has none. */
export function idsGapNote(s) {
  if (!s) return '';
  const parts = [`출발지 불명(NAT) ${num(s.nat_unknown)}`, `Victim 응답 ${num(s.victim)}`, s.other > 0 && `기타 출발지 ${num(s.other)}`].filter(Boolean);
  return `IPS ${num(s.attacker)}건은 공격자 출발 경보만 센 값. IPS 탐지 카드 ${num(s.total)}건과의 차이 ${num(s.total - s.attacker)}건: ${parts.join(' · ')}`;
}

/** The FW block card's words for blocked reply packets: part of the card's number, counted the way the firewall screen does.
 *  Both are '' when there are none. */
export const replyBlockShort = n => (n > 0 ? `이 중 응답 패킷 차단 ${num(n)}건` : '');
export const replyBlockTip = n => (n > 0 ? `이 중 응답 패킷 차단 ${num(n)}건: 상태 없는 응답이며 공격 요청 차단이 아님(방화벽 화면과 같은 기준)` : '');

/** A pfSense rule's name on the firewall screen (rules.yaml firewall_rule_names); a tracker without one says so. */
export const RULE_NAME_MISSING = '이름 미등록';
export const ruleName = name => name || RULE_NAME_MISSING;
/** The name cell's tooltip: the name, and pfSense's own text for the rule when the settings carry one. Nothing when neither. */
export const ruleTip = r => [r.name, r.description && `pfSense: ${r.description}`].filter(Boolean).join(' · ') || undefined;

// '\\n' (a backslash and an n): how the access log writes a request line that was only a line break, read as the method.
const RAW_VALUES = {unknown: '미상', unparsed: '미파싱', '-': '미파싱', '\\n': '빈 요청줄'};
/** Placeholders from the API read as words on screen. */
export const display = v => RAW_VALUES[v] ?? v;
