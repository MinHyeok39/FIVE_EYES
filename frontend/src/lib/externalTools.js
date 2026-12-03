// Outside tools (2026-12-03): buttons that open Splunk, the two firewalls and the Falcon console in a new tab.
// The four addresses are build-time settings (frontend/external-tools.env.example) and are never written in the code.
// A setting that is empty or is not an http(s) address gives no button. Nothing here signs in anywhere: an address
// carries no account, no token and no detection or device id, and the page it opens asks for its own login.
// Pure functions; the settings are read once in lib/externalConfig.js and handed in.

/** The settings' names (Vite env), by tool. */
export const EXTERNAL_ENV = {splunk: 'VITE_EXT_SPLUNK_URL', fw1: 'VITE_EXT_FW1_URL', fw2: 'VITE_EXT_FW2_URL', falcon: 'VITE_EXT_FALCON_URL'};
/** The sidebar's group, in its order: [tool, name]. */
export const EXTERNAL_GROUP = '외부 도구';
export const EXTERNAL_TOOLS = [['splunk', 'Splunk'], ['fw1', '방화벽 FW1(외부)'], ['fw2', '방화벽 FW2(내부)'], ['falcon', 'Falcon 콘솔']];
export const NEW_TAB_NOTE = '새 탭으로 열림';

/**
 * A setting as the start of an address: scheme, host, port and path, without a trailing slash. '' when the setting is
 * empty, is not http or https, or holds an account (user:password@). A query or fragment in the setting is left out.
 */
export function baseUrl(value) {
  const text = typeof value === 'string' ? value.trim() : '';
  if (!/^https?:\/\//i.test(text)) return '';
  let url;
  try {
    url = new URL(text);
  } catch {
    return '';
  }
  if ((url.protocol !== 'http:' && url.protocol !== 'https:') || !url.hostname || url.username || url.password) return '';
  return url.origin + url.pathname.replace(/\/+$/, '');
}

/** {splunk, fw1, fw2, falcon}: each a usable address start or ''. env: import.meta.env of the build, or anything like it. */
export function externalConfig(env) {
  return Object.fromEntries(Object.entries(EXTERNAL_ENV).map(([tool, name]) => [tool, baseUrl(env?.[name])]));
}

/** The sidebar's links: the tools that have an address, each opening its first screen. */
export const sidebarTools = config => EXTERNAL_TOOLS.filter(([tool]) => config?.[tool]).map(([tool, label]) => ({key: tool, label, href: config[tool]}));

// ── Splunk: the search screen, for one event ────────────────────────────────────────────────────────────────────────
/** The indexes an event's search may name. Anything else gives no button. */
export const SPLUNK_INDEXES = ['fiveeyes_fw', 'fiveeyes_ids', 'fiveeyes_web'];
/** The search covers this many seconds before and after the event. */
export const SPLUNK_WINDOW_SECONDS = 300;
export const SPLUNK_OPEN_NOTE = `이 이벤트의 인덱스와 출발지로 앞뒤 ${SPLUNK_WINDOW_SECONDS / 60}분을 검색 · ${NEW_TAB_NOTE}`;
const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4 = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);
export const isIpv4 = value => typeof value === 'string' && IPV4.test(value);

/**
 * Splunk's search screen (/app/search/search?q=…&earliest=…&latest=…; Splunk adds the language itself) for one event:
 * its index and its source address as a quoted word, five minutes either side of its time. '' — no button — when
 * Splunk has no address, the index is not one of the three, the source is not an IPv4 address (unknown behind NAT,
 * IPv6, a name) or the event has no time. Only these three checked values go into the address.
 */
export function splunkSearchUrl(base, event) {
  if (!base || !event) return '';
  const index = String(event.index ?? ''), src = String(event.n_src ?? '').trim();
  const time = event._time === '' || event._time == null ? NaN : Number(event._time);
  if (!SPLUNK_INDEXES.includes(index) || !isIpv4(src) || !Number.isFinite(time) || time <= 0) return '';
  const at = Math.floor(time);
  const search = `search index=${index} "${src}"`;
  return `${base}/app/search/search?q=${encodeURIComponent(search)}&earliest=${at - SPLUNK_WINDOW_SECONDS}&latest=${at + SPLUNK_WINDOW_SECONDS}`;
}

// ── The firewall and the Falcon console: one fixed screen each, nothing of the ticket or the detection in the address ─
/** FW1's rule screen (pfSense: Firewall > Rules). The blocking itself is done there by hand. */
export const fw1RulesUrl = base => (base ? `${base}/firewall_rules.php` : '');
/** The Falcon console's detection list, its first screen: no detection, device or customer id. */
export const falconDetectionsUrl = base => (base ? `${base}/activity-v2/detections` : '');

/**
 * Puts a text on the clipboard: the Clipboard API where the page may use it, the old selection way otherwise.
 * Resolves true when it was copied. scope: globalThis, or a stand-in with navigator and document.
 */
export async function copyText(text, scope = globalThis) {
  const value = String(text ?? '');
  if (!value) return false;
  try {
    if (scope.navigator?.clipboard?.writeText) {
      await scope.navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // refused (no permission, not a secure page): try the old way below
  }
  const doc = scope.document;
  if (!doc?.createElement || !doc.body || typeof doc.execCommand !== 'function') return false;
  const area = doc.createElement('textarea');
  area.value = value;
  area.setAttribute('readonly', '');
  area.style.position = 'fixed';
  area.style.opacity = '0';
  doc.body.appendChild(area);
  let done = false;
  try {
    area.select();
    done = Boolean(doc.execCommand('copy'));
  } catch {
    done = false;
  }
  doc.body.removeChild(area);
  return done;
}
