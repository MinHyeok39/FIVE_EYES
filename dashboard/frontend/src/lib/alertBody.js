import {createElement as h} from 'react';
import {ALERT_MARK, actionText, alertTime, clip, nameText, sourceText, targetText} from './alerts.js';

/**
 * One alert as React elements, built without JSX so a node test can render it (tests/alerts.test.mjs). Every value is a
 * text child, which React escapes: an attack string such as <script> in the request line stays text. No raw HTML, no
 * links made from the content. Spans only, so it can sit inside a button.
 */
export function alertBody(a, {compact = false} = {}) {
  const severity = a.severity || (a.priority === '1' ? 'Critical' : 'High');
  return h('span', {className: 'alert-body' + (compact ? ' compact' : '')},
    h('span', {className: 'alert-line'},
      h('span', {className: 'mono alert-time'}, alertTime(a)),
      h('span', {className: 'alert-sev sev-' + severity.toLowerCase()}, severity),
      a.count > 1 ? h('b', {className: 'alert-count mono'}, '×' + a.count) : null,
      h('span', {className: 'alert-mark'}, ALERT_MARK)),
    h('span', {className: 'alert-name', title: nameText(a)},
      nameText(a),
      a.threat_type ? h('span', {className: 'badge'}, a.threat_type) : null,
      a.fp ? h('span', {className: 'badge action-wdrop'}, '오탐 의심') : null),
    h('span', {className: 'alert-flow mono'}, sourceText(a), ' → ', targetText(a)),
    compact ? null : h('span', {className: 'alert-meta'}, (a.engine_label || 'Suricata 내부 IPS') + ' · ' + actionText(a)),
    compact ? null : h('span', {className: 'alert-request mono', title: a.request_cut ? '앞 200자만 표시 · 전체는 이벤트 상세에서' : undefined},
      a.request ? clip(a.request) + (a.request_cut ? '…' : '') : '원문 없음'));
}
