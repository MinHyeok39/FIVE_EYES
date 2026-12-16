import {ACTIONS, ENGINES} from '../lib/format';

export function EngineBadge({engine}) {
  const [label, tone] = ENGINES[engine] || [engine || '미상', ''];
  return <span className={'badge ' + tone}>{label}</span>;
}

export function ActionBadge({action}) {
  const [label, tone, hint] = ACTIONS[action] || [action || '미상', ''];
  return <span className={'badge ' + tone} title={hint}>{label}</span>;
}

const TONES = {block: 'red', pass: 'green', Drop: 'action-drop', wDrop: 'action-wdrop', alert: ''};

export function EventAction({row}) {
  if (row.index === 'fiveeyes_web') return <span className={'badge ' + (Number(row.http_status) >= 400 ? 'red' : 'green')}>{row.http_status || '미파싱'}</span>;
  if (!row.n_action) return <span className="muted">—</span>;
  return <span className={'badge ' + (TONES[row.n_action] ?? '')} title={row.action_hint || undefined}>{row.action_label || row.n_action}</span>;
}

export function EventFlags({row}) {
  return (
    <>
      {row.actor && <span className="badge action-wdrop" title={`서버 응답을 보고 반응한 경보. 기록상 출발지 ${row.actor.server}는 응답한 쪽이고, 실제 상대방은 ${row.actor.ip}입니다.`}>응답 방향</span>}
      {String(row.fp) === '1' && <span className="badge action-wdrop" title="Victim → SIEM 9997 전달 통신에 걸린 log4j 시그니처입니다. 공격이 아닐 가능성이 높습니다.">오탐 의심</span>}
    </>
  );
}
