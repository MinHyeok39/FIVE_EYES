// N3: MDR(CrowdStrike Falcon) 단말 탐지 탐색·티켓 연동의 클라이언트 규칙. 검증은 백엔드가 최종 결정하고,
// 여기 검사는 잘못된 입력을 보내기 전에 막는 용도. 표기는 'MDR(SK쉴더스)'·'CrowdStrike Falcon'('LAB' 금지).
import {MDR_SEVERITIES} from './mdr.js';

export const SHA256 = /^[0-9a-fA-F]{64}$/;
export const isDetectionKey = k => SHA256.test((k || '').trim());

export const RANGES = [['24h', '24시간'], ['7d', '7일'], ['14d', '14일']];
export const RANGE_KEYS = RANGES.map(([k]) => k);
export const SEVERITY_FILTER = ['critical', 'high', 'medium', 'low', 'informational'];
export const BLOCKED_FILTER = [['all', '전체'], ['true', '차단'], ['false', '탐지만']];
export const HOST = /^[A-Za-z0-9-]{0,63}$/;   // 필터 입력(빈 값 허용). 비면 필터 안 걸림
export const TACTIC_MAX = 64;
export const PAGE = 50;

// 대소문자 무관 비교(실데이터 severity_name은 'Low'처럼 첫 글자 대문자일 수 있음)
export const sevKey = name => (name || '').trim().toLowerCase();
export const sevLabel = name => MDR_SEVERITIES[sevKey(name)]?.label || name || '—';
export const sevColor = name => MDR_SEVERITIES[sevKey(name)]?.color || '#94A3B8';

// 차단 칸(2026-12-03). Falcon의 pattern_disposition은 비트 묶음이고, 256 자리는 "방지 정책이 꺼져 그 조치를 하지 않았다"로 읽는다.
// 근거: 2026-12-02 12:08:11 탐지의 콘솔 표기 'Policy disabled - Process not killed'가 272(= 16 + 256)였다. 공식 문서로는 미확인.
// 수집기는 종료·격리 계열 표시만 보고 blocked=true로 저장하고 Splunk에 든 값은 바꾸지 않으므로, 화면이 여기서 가려 쓴다.
// 티켓 보고서(backend/app/ticket_labels.py)도 같은 규칙이다.
export const POLICY_DISABLED_BIT = 256;
export const BLOCK_LABELS = {blocked: '차단', policy_disabled: '탐지만(정책 꺼짐)', detect_only: '탐지만'};

/** 숫자에 정책 꺼짐 자리가 있으면 true. 값이 없거나 숫자가 아니면 없는 것으로 본다. */
export function policyDisabled(disposition) {
  const text = disposition == null ? '' : String(disposition).trim();
  return /^[0-9]+$/.test(text) && Math.floor(Number(text) / POLICY_DISABLED_BIT) % 2 === 1;
}

/** 저장된 blocked 값 그대로의 뜻. 문자열 "true"/"false"와 불리언을 모두 처리(대소문자 무관). */
function blockedFlag(v) {
  if (v === true) return true;
  if (v === false) return false;
  return String(v).trim().toLowerCase() === 'true';
}

/** 'blocked' | 'policy_disabled' | 'detect_only'. disposition(pattern_disposition)이 없으면 blocked 값만으로 정한다. */
export function blockState(blocked, disposition) {
  if (!blockedFlag(blocked)) return 'detect_only';
  return policyDisabled(disposition) ? 'policy_disabled' : 'blocked';
}
/** 실제로 막은 탐지만 true: blocked=true이고 정책 꺼짐 자리가 없을 때. */
export const isBlocked = (v, disposition) => blockState(v, disposition) === 'blocked';
export const blockedLabel = (v, disposition) => BLOCK_LABELS[blockState(v, disposition)];

export const shortKey = k => (k ? String(k).slice(0, 12) : '');

/** 근거 재확인 한 줄 표시. 0초면 '일치', 그 외 일치는 '일치 · N초 차이', 범위 밖은 '시각 차이 N초'·'없음'. */
export function reconcileText(r) {
  if (!r) return '';
  if (r.verdict === 'match') return r.diff_seconds ? `일치 · ${Math.abs(r.diff_seconds)}초 차이` : '일치';
  if (r.verdict === 'time_diff') return `시각 차이 ${Math.abs(r.diff_seconds)}초`;
  return r.reason === 'no_sha' ? '없음 (SHA256 미입력)' : '없음';
}
export const reconcileTone = v => (v === 'match' ? 'ok' : v === 'time_diff' ? 'warn' : 'muted');

/** 티켓 화면과 같은 '2026-11-12 15:52:28'(KST). epoch(초)를 받는다. date()의 '2026. 11. 12. …'와 통일하려 교체. */
export function kstStamp(epoch) {
  if (epoch == null || epoch === '') return '—';
  const d = new Date((Number(epoch) + 9 * 3600) * 1000);
  return Number.isNaN(d.getTime()) ? '—' : d.toISOString().slice(0, 19).replace('T', ' ');
}

/** N3-5: 탐지 상세 "기존 티켓에 추가" 목록의 묶음. MDR 진행 중 → 네트워크 진행 중 → 종결 순.
 *  묶음 안은 받은 순서(서버의 최근 갱신 순) 그대로. 종결은 고를 수 없다(서버도 409 closed, 재개 후 추가).
 *  source가 'mdr'이 아니면 네트워크로 본다. 빈 묶음은 빼고 돌려준다. */
export function attachGroups(rows) {
  const list = rows || [];
  const open = list.filter(t => t.status !== 'closed');
  return [
    {key: 'mdr', label: 'MDR 티켓 · 진행 중', disabled: false, rows: open.filter(t => t.source === 'mdr')},
    {key: 'network', label: '네트워크 티켓 · 진행 중', disabled: false, rows: open.filter(t => t.source !== 'mdr')},
    {key: 'closed', label: '종결 · 재개 후 추가', disabled: true, rows: list.filter(t => t.status === 'closed')},
  ].filter(g => g.rows.length);
}
export const ATTACH_CLOSED_NOTE = '종결 티켓은 티켓 상세 아래쪽 "종결됨" 패널에서 재개한 뒤 추가할 수 있습니다.';

/** 콘솔식 기본 탐지명 '<tactic> via <technique>'(예: Malware via Malicious File). 없으면 API name. */
export function detectionLabel(row) {
  const t = (row.tactic || '').trim(), k = (row.technique || '').trim();
  return t && k ? `${t} via ${k}` : (row.detection_name || '').trim() || '—';
}

// ---- D8 (2026-11-19): MDR duplicate tickets. The server refuses the same detection on a second ticket (409 on_other_ticket);
// the screen says so first, and before [티켓 생성] it asks for tickets made from another detection of the same host and
// detection name (GET …/similar-tickets). That check only warns: the analyst may still create.

/** Tickets this detection is already on ([] when none, or when the list came without ticket data). */
export const linkedTickets = row => (Array.isArray(row?.tickets) ? row.tickets : []);

/** 'FE-… 연결됨', with '외 N건' when there are more. '' when none. */
export function linkedText(tickets) {
  if (!tickets?.length) return '';
  const [first, ...rest] = tickets;
  return rest.length ? `${first.id} 외 ${rest.length}건 연결됨` : `${first.id} 연결됨`;
}
export const LINKED_NOTE = '이미 티켓에 연결된 탐지입니다. 같은 탐지는 한 티켓에만 넣을 수 있어 [티켓 생성]·[기존 티켓에 추가]를 껐습니다.';

/** What [티켓 생성] does after the check: create at once, or ask first. */
export const createStep = check => (check?.candidates?.length ? 'confirm' : 'create');

/** The rows of the confirm dialog. A closed ticket cannot take a detection (reopen first), so it cannot be picked. */
export function similarChoices(candidates) {
  return (candidates || []).map(c => ({...c, canAdd: c.status !== 'closed', note: c.status === 'closed' ? '종결 — 재개 후 추가' : ''}));
}

/** The first ticket that can take the detection, picked when the dialog opens ('' when all are closed). */
export const firstAddable = candidates => similarChoices(candidates).find(c => c.canAdd)?.id || '';

export const similarHeading = (count, days) => `같은 단말·같은 탐지명으로 만든 티켓이 ${count}건 있습니다 (이 탐지 시각 ${days}일 전부터, 상태 무관)`;
export const SIMILAR_NOTE = '다른 탐지로 만든 티켓입니다. 같은 사건이면 기존 티켓에 추가하고, 다른 사건이면 그래도 새로 만드세요. 종결 티켓은 상세에서 재개한 뒤 추가할 수 있습니다.';
