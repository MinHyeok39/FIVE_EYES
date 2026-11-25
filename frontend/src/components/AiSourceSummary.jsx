import React from 'react';
import {sourceSummaryText} from '../lib/ml';

// ② 요약 줄(IDS 티켓 상세·공격자 화면): "이 출발지의 AI 38점 이상 요청 N건(요청 단위 대조 아님)". N을 누르면 같은 출발지 AI 기록.
// data는 /api/ml/source-summary 또는 /api/ml/tickets/{id}/source-summary 응답. 꺼짐·DEMO·실패면 아무것도 그리지 않는다.
export default function AiSourceSummary({data, meta, onOpen}) {
  if (!data || data.mode !== 'live' || !data.counts) return null;
  const entries = Object.entries(data.counts);
  if (!entries.length) return null;
  return (
    <ul className="ml-summary" aria-label="AI 위험도 요약(참고용)">
      {entries.map(([src, count]) => (
        <li key={src}>
          <span className="mono">{src}</span>{' · '}
          {count > 0 && onOpen
            ? <button className="link-button" onClick={() => onOpen(src)}>{sourceSummaryText(count, meta)}</button>
            : <span className="muted">{sourceSummaryText(count, meta)}</span>}
        </li>
      ))}
    </ul>
  );
}
