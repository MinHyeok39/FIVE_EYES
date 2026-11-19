// D5 (2026-11-19): analysis starts with an assignee from the roster. The roster is a file the team lead keeps next to the
// ticket database (SOC_DATA_DIR/assignees.yaml), outside Git; the server reads it again when it changes. The server makes the
// same checks (409 assignee_required); these say why before the click.
export const ROSTER_PATH = '/api/tickets/assignees';
export const ROSTER_MISSING = '담당 명단이 아직 없습니다 — 이름을 직접 입력합니다';
export const ROSTER_BROKEN = '담당 명단 파일을 읽지 못했습니다 — 명단을 고친 뒤 분석을 시작할 수 있습니다';

/** The roster as the screen uses it, or null while it is loading or could not be read. */
export function rosterOf(data) {
  if (!data) return null;
  return {configured: Boolean(data.configured), names: Array.isArray(data.assignees) ? data.assignees : [], error: data.error || ''};
}

/** The choices of an assignee select. A stored name off the roster stays shown as it is (marked); new picks come from the roster. */
export function assigneeOptions(roster, current = '') {
  const names = roster?.names || [];
  const value = (current || '').trim();
  const options = names.map(name => ({value: name, label: name, outside: false}));
  if (value && !names.includes(value)) options.unshift({value, label: `${value} (명단 밖 · 기존 값)`, outside: true});
  return [{value: '', label: '선택 안 함', outside: false}, ...options];
}

/** True when a name may start analysis: on the roster, or with no roster yet, not empty. */
export function assigneeAllowed(roster, name) {
  const value = (name || '').trim();
  if (!value) return false;
  if (!roster || !roster.configured) return true;
  return !roster.error && roster.names.includes(value);
}

/** Why [분석 시작] is off ('' when it may be pressed). The server checks the saved assignee, so an unsaved pick says save first. */
export function startBlock(ticket, roster, basicUnsaved = false) {
  if (ticket.status !== 'new' || !roster) return '';
  if (roster.error) return ROSTER_BROKEN;
  const name = (ticket.assignee || '').trim();
  if (assigneeAllowed(roster, name)) return '';
  if (basicUnsaved) return '담당을 고른 뒤 기본 정보의 [저장]을 먼저 누르세요';
  if (!name) return roster.configured ? '담당을 명단에서 고르고 저장하면 분석을 시작할 수 있습니다' : '담당을 입력하고 저장하면 분석을 시작할 수 있습니다';
  return `담당 '${name}'은(는) 명단에 없습니다 — 명단에서 다시 고르고 저장하세요`;
}

/** A closed ticket without an assignee gets one in the reopen form (a closed ticket takes no field change). */
export const reopenNeedsAssignee = ticket => ticket.status === 'closed' && !(ticket.assignee || '').trim();
