import {ACTIONS, ENGINES} from '../lib/format';

export function EngineBadge({engine}) {
  const [label, tone] = ENGINES[engine] || [engine || 'unknown', ''];
  return <span className={'badge ' + tone}>{label}</span>;
}

export function ActionBadge({action}) {
  const [label, tone, hint] = ACTIONS[action] || [action || 'unknown', ''];
  return <span className={'badge ' + tone} title={hint}>{label}</span>;
}
