import React from 'react';
import Link from './Link';
import {
  AI_CANDIDATES_PATH, IDS_COLUMN, SCORE_LABEL_TEXT, canCreateAiTicket, candidateKind, cleanText, epochOf, evidenceText, footnote, idsColumnTip,
  idsText, labelInfo, modelText, verdictNote,
} from '../lib/ml';
import {clock, stamp} from '../lib/format';

// AI 위험도 블록(이벤트 상세 창)과 패널(AI 미탐 의심 티켓 상세). 점수는 참고용이며 심각도가 아니다.

function Footnote({meta}) {
  return <ul className="ml-footnote">{footnote(meta).map(line => <li key={line}>{line}</li>)}</ul>;
}

// 이벤트 상세 창: 요약 문장 아래, 필드 목록 위. item은 /api/ml/web-risk의 한 칸.
export function AiDetailBlock({item, meta, onCreate, onSameSource}) {
  if (!item) return null;
  const info = labelInfo(item.label, meta, item);
  const head = info.score != null ? `AI 위험도 ${info.score}` : 'AI 위험도';
  const evidence = evidenceText(item);
  return (
    <section className="ml-block" aria-label="AI 위험도(참고용)">
      <h3>{head}{info.text && <> · <span className={info.cls || 'muted'}>{info.text}</span></>}</h3>
      {info.tip && <p className="muted">{info.tip}</p>}
      {item.ids && <p>{idsText(item, meta)}</p>}
      {evidence && <p>근거(참고용): {evidence}</p>}
      {(item.model_short || item.scored_at) && <p className="ml-small muted">{modelText(item, meta)}</p>}
      <div className="detail-actions">
        {canCreateAiTicket(item) && onCreate && <button className="primary" onClick={onCreate}>AI 미탐 의심 티켓 생성</button>}
        {item.src && onSameSource && <button onClick={() => onSameSource(item.src)}>같은 출발지 AI 기록</button>}
      </div>
      <Footnote meta={meta} />
    </section>
  );
}

const IDS_TEXT = {none: '없음', found: '있음', pending: '확인 중', unknown: '확인 불가'};

// scores는 GET /api/tickets/{id}의 ai_scores(ticket_ai_scores 행): 시각은 KST ISO, 구분은 저장할 때의 label.
export function idsCell(score) {
  const base = IDS_TEXT[score.ids_state] || '—';
  const count = score.ids_state === 'found' && score.ids_count != null ? ` ${score.ids_count}건` : '';
  // '없음 · 10:02:00 조회': 괄호 안의 시각이 경보 시각으로 읽히지 않게, 확인한 시각임을 적는다(2026-12-03).
  const when = score.ids_checked_at ? ` · ${clock(epochOf(score.ids_checked_at))} 조회` : '';
  return base + count + when;
}

// 티켓 상세: origin='ai_suspect'에만. 저장된 점수 스냅숏만 그린다(다시 조회하지 않음, 설정이 꺼져도 보임).
export function AiTicketPanel({ticket, scores, meta, onSameSource}) {
  if (ticket?.origin !== 'ai_suspect') return null;
  const note = verdictNote(ticket);
  const kind = candidateKind(ticket);
  return (
    <section className="ml-block" aria-label="AI 위험도(참고용)">
      <h3>AI 미탐 의심 티켓 · 점수는 공격 가능성이며 심각도가 아닙니다</h3>
      {note && <p className="form-note">{note}{kind && <> · <Link to={`${AI_CANDIDATES_PATH}?kind=${kind}`}>탐지 개선 후보 보기</Link></>}</p>}
      <div className="table-wrap">
        <table className="event-table">
          <thead><tr><th>시각</th><th>요청</th><th>점수</th><th>구분</th><th title={idsColumnTip(meta)}>{IDS_COLUMN}</th><th>근거(참고용)</th><th>모델</th></tr></thead>
          <tbody>
            {(scores || []).map(s => (
              <tr key={s.event_key}>
                <td className="mono">{stamp(epochOf(s.event_time))}</td>
                <td className="ellipsis-cell wide" title={cleanText(`${s.method || ''} ${s.path || ''}${s.query ? '?' + s.query : ''}`)}>{cleanText(`${s.method || ''} ${s.path || ''}`.trim(), 60)}</td>
                <td className="mono">{s.risk}</td>
                <td>{SCORE_LABEL_TEXT[s.label] || '—'}</td>
                <td>{idsCell(s)}</td>
                <td>{evidenceText({evidence: s.evidence, evidence_status: s.evidence_status, band: s.band}) || '—'}</td>
                <td className="mono muted">{cleanText(s.model_sha256, 8)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {ticket.primary_src && onSameSource && (
        <div className="detail-actions"><button onClick={() => onSameSource(ticket.primary_src)}>같은 출발지 AI 기록</button></div>
      )}
      <Footnote meta={meta} />
    </section>
  );
}
