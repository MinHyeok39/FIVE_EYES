import {ATTACK_RESULTS, REQUEST_STATUSES, SEVERITIES, STATUSES, VERDICTS} from '../lib/tickets';

const badge = (table, value) => {
  const item = table[value] || {label: value, color: '#94A3B8'};
  return <span className="badge" style={{borderColor: item.color, color: item.color}}>{item.label}</span>;
};
export const StatusBadge = ({value}) => badge(STATUSES, value);
export const SeverityBadge = ({value}) => badge(SEVERITIES, value);
export const VerdictBadge = ({value}) => badge(VERDICTS, value);
export const AttackBadge = ({value}) => badge(ATTACK_RESULTS, value);
export const RequestBadge = ({value}) => badge(REQUEST_STATUSES, value);
