// The console's menu (UI stage 2, 2026-12-01): the items, the groups the sidebar shows them in, and the words of the
// top bar's path. Pure data and functions; the icons are picked in components/Sidebar.jsx.

export const TICKETS_PATH = '/console/tickets';
export const ESCALATIONS_PATH = '/console/escalations';

// [address, name in the menu, title of the screen]
export const MENU = [
  ['/console', 'Dashboard', 'Dashboard'],  // 제목(2026-12-04, 앞 제목 '위협 관제 대시보드'): 다른 화면처럼 제목 줄에 보인다
  ['/console/attackers', '공격자', '공격자'],
  ['/console/detections', '탐지', '탐지'],
  ['/console/firewall', '방화벽', '방화벽'],
  ['/console/web', '웹', '웹'],
  ['/console/events', '이벤트', '이벤트 탐색'],
  ['/console/mdr', '단말 탐지(MDR)', '단말 탐지(MDR)'],
  [TICKETS_PATH, '티켓', '관제 티켓'],
  [ESCALATIONS_PATH, 'CERT 이관', 'CERT 이관 현황'],  // P6-8: 티켓 화면에서 분리한 별도 메뉴
];
// AI 위험도 2단계: 이 메뉴는 설정(ml.enabled)이 켜져 있을 때만 끝에 붙는다. 꺼져 있으면 메뉴는 그대로다.
// 화면에 보이는 이름은 '탐지 개선 후보'다(2026-12-03, 앞 이름 'AI 후보'). 주소·API·CSV 파일 이름·코드 이름은 그대로 둔다.
export const AI_MENU = ['/console/ai-candidates', '탐지 개선 후보', '탐지 개선 후보'];

// A line under a screen's title that says what the screen counts (2026-12-03). Only the screens named here have one;
// the menu name, the title and the filter's name of such a screen are as they were.
export const DASHBOARD_PATH = '/console';
export const ATTACKERS_PATH = '/console/attackers';
export const FIREWALL_PATH = '/console/firewall';
export const SCREEN_NOTES = {
  // 2026-12-04: the Dashboard has a title row like the other screens, and this is its line.
  [DASHBOARD_PATH]: '공격 경로·탐지·차단 현황 · 선택 기간 기준',
  [ATTACKERS_PATH]: '시나리오에 등록한 공격 장비(Artex 자동, Kali 수동) 기준 · 등록되지 않은 출발지는 기타',
  [FIREWALL_PATH]: 'FW1(외부) 방화벽 로그 기준',
};
/** The note of a screen's address, '' when it has none. */
export const screenNote = pathname => (Object.hasOwn(SCREEN_NOTES, pathname) ? SCREEN_NOTES[pathname] : '');

export const isCurrent = (pathname, path) => pathname === path || (path === TICKETS_PATH && pathname.startsWith(path + '/'));
/** The menu item a console address belongs to (a ticket's detail belongs to 티켓); null when it has none. */
export const menuKey = (pathname, menu = MENU) => menu.find(([path]) => isCurrent(pathname, path))?.[0] ?? null;

// The sidebar's groups, in menu order: [group name, addresses]. The top bar's path shows the same group name.
// The last group is named '개선' (2026-12-03, before that 'AI'); its item, order and address are as they were.
export const MENU_GROUPS = [
  ['현황', ['/console']],
  ['분석', ['/console/attackers', '/console/detections', '/console/firewall', '/console/web', '/console/events']],
  ['단말', ['/console/mdr']],
  ['대응', [TICKETS_PATH, ESCALATIONS_PATH]],
  ['개선', [AI_MENU[0]]],
];

// 일일 보고서 (2026-12-03): not a screen but a window, opened from the sidebar on any screen. It stands last in the
// group that holds the tickets and the escalations. Its name is the tooltip of the folded sidebar's icon.
export const DAILY_REPORT = {group: '대응', label: '일일 보고서'};

/** The menu as groups: [{title, items}] with the items of `menu` in their order; a group with no item in the menu is left out. */
export function menuGroups(menu = MENU) {
  return MENU_GROUPS.map(([title, paths]) => ({title, items: menu.filter(([path]) => paths.includes(path))})).filter(group => group.items.length);
}

/** The top bar's path for an address: {group, label} of its menu item, or null when the address has none. */
export function crumbsOf(pathname, menu = MENU) {
  const key = menuKey(pathname, menu);
  if (!key) return null;
  return {group: MENU_GROUPS.find(([, paths]) => paths.includes(key))?.[0] ?? '', label: menu.find(([path]) => path === key)[1]};
}

// ── Sidebar: folded to icons, opened over the page, or pinned open beside it ───────────────────────────────────────
// `open` is the temporary opening: by the pointer resting on it, by keyboard focus, or by a press on the logo.
// The page makes room for an open sidebar in a window wide enough (NAV_PUSH_MIN, styles/shell.css), so the pointer
// must rest on it for NAV_HOVER_OPEN_MS first: passing over it on the way elsewhere moves nothing. The keyboard and
// the logo open it at once. In a narrower window the open sidebar lies over the page.
// A pinned sidebar stays open; that is allowed only in a window wide enough (NAV_PIN_MIN).

/** From this window width (CSS px) the sidebar may be pinned: the page beside it is then still as wide as its widest layout expects. */
export const NAV_PIN_MIN = 1828;
/** From this window width the page makes room for a sidebar that is merely open: five KPI cards (212px, 14px apart) still fit in one row beside it — 1116 + the open sidebar's 256 + the 28px gutter + a 15px scrollbar. */
export const NAV_PUSH_MIN = 1415;
export const NAV_HOVER_OPEN_MS = 150;
export const NAV_HOVER_CLOSE_MS = 200;
export const NAV_CLOSED = {open: false, by: null};

/**
 * The next opening state after an event.
 * 'hover-in' / 'hover-out': the pointer has rested on the sidebar / has left it (the caller waits the two times above).
 * 'focus-in' / 'focus-out': keyboard focus came in / went out. 'toggle': the logo was pressed.
 * 'escape', 'outside': closes. 'navigate': the address changed; only an opening by the logo closes, since the pointer
 * or the focus that opened the other kinds is still there.
 * An opening keeps what opened it, so the pointer leaving does not close what the keyboard or a press opened.
 */
export function navStep(state, event) {
  switch (event) {
    case 'hover-in': return state.open ? state : {open: true, by: 'hover'};
    case 'hover-out': return state.open && state.by === 'hover' ? NAV_CLOSED : state;
    case 'focus-in': return state.open ? state : {open: true, by: 'focus'};
    case 'focus-out': return state.open && state.by === 'focus' ? NAV_CLOSED : state;
    case 'toggle': return state.open ? NAV_CLOSED : {open: true, by: 'press'};
    case 'navigate': return state.open && state.by === 'press' ? NAV_CLOSED : state;
    case 'escape':
    case 'outside': return state.open ? NAV_CLOSED : state;
    default: return state;
  }
}

/** What the sidebar shows: 'pinned' (only where the window allows it), 'open' or 'rail'. */
export const navMode = ({pinned = false, canPin = false, open = false}) => (pinned && canPin ? 'pinned' : open ? 'open' : 'rail');
