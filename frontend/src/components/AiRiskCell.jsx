import React from 'react';
import {columnNote, columnTip, isWebRow, labelInfo} from '../lib/ml';

// 이벤트 목록 "AI 위험도" 열(실시간 연동 2단계). 판정은 서버 label을 그대로 따른다. 글자는 텍스트 노드로만 그린다.

export function AiColumnHead({meta, state, items}) {
  const note = columnNote(state, items);
  return <th title={columnTip(meta)}>AI 위험도{note && <span className="ml-head-note"> {note}</span>}</th>;
}

export default function AiRiskCell({row, items, meta, loading}) {
  if (!isWebRow(row)) return <td className="ml-cell muted">—</td>;
  const item = items?.[row.event_key];
  if (!item) return <td className="ml-cell muted">{loading ? '…' : '—'}</td>;
  const info = labelInfo(item.label, meta, item);
  return (
    <td className="ml-cell" title={info.tip}>
      {info.score != null && <span className={item.label === 'low' ? 'mono muted' : 'mono'}>{info.score}</span>}
      {info.text && <>{info.score != null ? ' ' : ''}<span className={info.cls || 'muted'}>{info.text}</span></>}
    </td>
  );
}
