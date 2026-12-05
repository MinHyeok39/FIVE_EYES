// AI 웹 위험도(실시간 연동 2단계) 표시 규칙. 판정은 서버(queries_ml.py)가 하고 화면은 label만 따른다.
// 점수는 공격 가능성(참고용)이지 심각도가 아니다. 모든 글자는 React 텍스트 노드로만 그린다(링크·HTML 없음).
import {stamp} from './format.js';

// /api/ml/meta가 오기 전이나 실패했을 때 문구에 쓰는 값(rules.yaml ml 기본값과 같음).
export const META_DEFAULTS = {threshold: 38, reference_min: 30, pair_seconds: 60, settle_seconds: 30};
export const EVIDENCE_CHARS = 30;
export const MAX_KEYS = 50;

const m = meta => ({...META_DEFAULTS, ...(meta || {})});

// 열 머리 툴팁(2단계 계획서 6-1).
export const columnTip = meta => {
  const {threshold, reference_min} = m(meta);
  return `AI 위험도는 웹 요청의 공격 가능성 점수(0~100)입니다. 심각도가 아닙니다.\n`
    + `${threshold}점 이상 = 기준 초과, ${reference_min}~${threshold - 1} = 참고. 비로그인 정상 기준 검증(로그인 사용자·다른 서비스는 검증 전).\n`
    + '자동 차단 없음.';
};

// 상세 블록·티켓 패널 하단 고정 문구(6-2, 11/24 E2 변경 반영).
export const footnote = meta => {
  const {pair_seconds} = m(meta);
  return [
    '점수는 공격 가능성이지 심각도가 아닙니다. 비로그인 정상 기준 검증.',
    `"미탐 의심(경보 없는 출발지)"은 같은 출발지에서 ±${pair_seconds}초 안에 Suricata 경보가 없다는 뜻의 추정입니다. `
      + '"경보 출발지의 AI 고위험"은 같은 출발지에 경보가 있었다는 뜻일 뿐, 이 요청을 IPS가 잡았다는 뜻이 아닙니다.',
    '근거는 참고용이며 위치·키워드·확장자만 보여 줍니다. 자동 차단은 없습니다. 차단은 판정 뒤 대응 요청으로만 합니다.',
  ];
};

// label → 칸 문구·툴팁·색 클래스. 점수를 보일지(score)도 여기서 정한다.
export function labelInfo(label, meta, item = {}) {
  const {threshold, reference_min, pair_seconds, settle_seconds} = m(meta);
  const count = item.ids?.count;
  const table = {
    suspect_unpaired: ['미탐 의심(경보 없는 출발지)', `${threshold}점 이상 · 같은 출발지 ±${pair_seconds}초 Suricata 경보 없음(출발지 단위 추정, 요청 단위 대조 아님)`, 'ml-badge ml-unpaired', true],
    suspect_paired: ['경보 출발지의 AI 고위험', `${threshold}점 이상 · 같은 출발지 ±${pair_seconds}초 Suricata 경보 ${count ?? 'n'}건. 이 요청을 IPS가 잡았는지는 알 수 없음(요청 단위 대조 아님)`, 'ml-badge ml-paired', true],
    suspect_pending: ['IPS 확인 중', `이벤트 뒤 ${pair_seconds + settle_seconds}초가 지나야 확인합니다`, 'ml-badge', true],
    suspect_unknown: ['IPS 확인 불가', '짝짓기 검색 실패 또는 결과 한도 초과', 'ml-badge', true],
    ref: ['참고', `${reference_min}~${threshold - 1}점`, 'ml-badge ml-ref', true],
    low: ['', `${reference_min}점 미만`, '', true],
    model_mismatch: ['모델 불일치', '기록의 모델이 설정과 다릅니다. 미탐 의심으로 표시하지 않습니다', 'ml-badge', true],
    format_mismatch: ['형식 불일치', '기록 형식이 설정과 다릅니다. 점수를 보여 주지 않습니다', 'ml-badge', false],
    parse_fail: ['채점 불가', '요청줄을 읽지 못했습니다', 'ml-badge', false],
    pending_score: ['채점 대기', '채점기는 1분마다 기록합니다(보통 2분 안)', 'ml-badge', false],
    no_record: ['기록 없음', '채점기 기록이 없습니다(중단·지연 가능)', 'ml-badge', false],
    not_covered: ['채점 전', '채점기를 시작하기 전 이벤트입니다', 'ml-badge', false],
    out_of_range: ['조회 범위 밖', '한 번에 조회할 수 있는 기간(14일·최근 30일) 밖입니다', 'ml-badge', false],
  };
  const [text, tip, cls, score] = table[label] || ['—', '', '', false];
  return {text, tip, cls, score: score && Number.isInteger(item.risk) ? item.risk : null};
}

// 화면·보고서용 글자: 제어·서식·방향 문자 제거, limit자(코드 포인트) 넘으면 limit자 + '…'.
export function cleanText(value, limit) {
  if (value == null) return '';
  const chars = Array.from(String(value).replace(/\p{C}/gu, ''));
  return limit != null && chars.length > limit ? chars.slice(0, limit).join('') + '…' : chars.join('');
}

export function evidenceText(item) {
  if (item?.evidence_status === 'none_shown' || (item?.evidence && !item.evidence.length && item.band === 'suspect')) {
    return '보여 줄 근거 없음(점수는 그대로)';
  }
  const items = (item?.evidence || []).slice(0, 3).map(e => cleanText(e, EVIDENCE_CHARS)).filter(Boolean);
  return items.length ? items.join(' · ') : '';
}

export function idsText(item, meta) {
  const {pair_seconds} = m(meta);
  const ids = item?.ids;
  if (!ids) return '';
  const head = `같은 출발지 ±${pair_seconds}초 Suricata 경보: `;
  if (ids.state === 'pending') return head + '확인 중';
  if (ids.state === 'unknown') return head + '확인 불가';
  const when = ids.checked_at ? ` (${stamp(ids.checked_at)} 확인)` : '';
  return `${head}${Number(ids.count || 0)}건${when}`;
}

export function modelText(item, meta) {
  const parts = [];
  if (item?.model_short) parts.push(`모델 ${cleanText(item.model_short, 8)}…`);
  if (item?.scored_at) parts.push(`채점 ${stamp(item.scored_at)}`);
  parts.push(`기준 ${m(meta).threshold}점`);
  return parts.join(' · ');
}

// E7: 화면에 웹 행(키 있음)이 하나라도 있을 때만 열을 보인다. DEMO·꺼짐이면 보이지 않는다.
export const isWebRow = r => r?.index === 'fiveeyes_web' && typeof r.event_key === 'string';
export const showAiColumn = (rows, meta) => Boolean(meta?.enabled) && meta?.mode !== 'demo' && (rows || []).some(isWebRow);
export const webKeys = rows => [...new Set((rows || []).filter(isWebRow).map(r => r.event_key))].slice(0, MAX_KEYS);

// 열 머리 옆 한 줄: 조회 실패, 모델 불일치 행 수.
export function columnNote(state, items) {
  if (state?.error) return 'AI 조회 실패';
  const mismatched = Object.values(items || {}).filter(i => i?.label === 'model_mismatch').length;
  return mismatched ? `모델 불일치 ${mismatched}행` : '';
}

// F5: AI 미탐 의심 티켓은 ①(경보 없는 출발지)에서만 만든다.
export const canCreateAiTicket = item => item?.label === 'suspect_unpaired' && item?.model_ok === true;

export function aiTicketDefaults(item, meta) {
  const {pair_seconds} = m(meta);
  const request = cleanText(item?.request || '', 60);
  const evidence = evidenceText(item);
  return {
    title: `AI 미탐 의심 · ${request || '웹 요청'}`,
    severity: 'medium',
    summary: `AI 위험도 ${item?.risk}(참고용, 심각도 아님). 같은 출발지 ±${pair_seconds}초 Suricata 경보 없음(출발지 단위 추정).`
      + (evidence && evidence !== '보여 줄 근거 없음(점수는 그대로)' ? ` 근거(참고용): ${evidence}` : ''),
  };
}

// ② 요약 줄(IDS 티켓 상세·공격자 화면). 두 화면은 세는 기간이 달라 괄호에 기간을 적는다(11/26 8011 점검).
// ticket: 출발지마다 첫 IDS 근거 −pair_seconds ~ 마지막 IDS 근거 +pair_seconds(서버 ticket_spans). range: 화면에서 고른 기간.
export const sourceSummaryText = (count, meta, scope) => {
  const span = scope === 'ticket' ? `IPS 근거 시각 ±${m(meta).pair_seconds}초, ` : scope === 'range' ? '선택 기간, ' : '';
  return `이 출발지의 AI ${m(meta).threshold}점 이상 요청 ${Number(count || 0)}건(${span}요청 단위 대조 아님)`;
};

// 같은 출발지 AI 기록: 지금 보고 있는 기록(웹 event_key)은 건수와 표에서 뺀다. 서버는 fiveeyes_web 키만 받는다.
export const sourceExcludeKeys = keys => [...new Set((keys || []).filter(k => typeof k === 'string' && k.startsWith('v1.fiveeyes_web.')))];
export const sourceUrl = (src, range, exclude) => {
  const keys = sourceExcludeKeys(exclude);
  return `/api/ml/source?src=${encodeURIComponent(src)}&range=${range}${keys.length ? `&exclude=${keys.map(encodeURIComponent).join(',')}` : ''}`;
};
export const sourceExcludedNote = count => (count > 0 ? `지금 보고 있는 기록 ${Number(count)}건은 건수와 표에서 뺐습니다.` : '');
// 표 머리 끝: 기준점 이상이 표의 행보다 많으면 '전체 n건 중 최근 20건', 아니면 '최근 n행'.
export const sourceShownText = (total, rows) => (Number(total || 0) > rows ? `전체 ${Number(total).toLocaleString()}건 중 최근 ${rows}건` : `최근 ${rows}행`);
// 표에 올릴 행이 없을 때: 지금 기록을 뺐으면 '다른 기록 없음', 아니면 그 기간에 기록이 없다는 말.
export const sourceEmptyText = (excluded, meta) => (excluded > 0 ? '다른 기록 없음' : `이 기간에 ${m(meta).threshold}점 이상 기록 없음`);

// AI 티켓 패널·AI 후보 표의 IDS 열(저장 때 확인한 같은 출발지 Suricata 경보 유무). 머리는 짧게, 뜻은 툴팁에.
export const IDS_COLUMN = 'IPS 경보';
export const idsColumnTip = meta =>
  `같은 출발지 ±${m(meta).pair_seconds}초 Suricata 경보 유무(티켓에 넣을 때 확인). 출발지 단위 추정이며 요청 단위 대조가 아닙니다.`;

// E5: AI 티켓의 차단 요청은 정탐 판정 뒤에만.
export const AI_VERDICT_REQUIRED = 'AI 미탐 의심 티켓은 정탐 판정 뒤에 차단을 요청할 수 있습니다';
export const responseBlockedByAi = ticket => ticket?.origin === 'ai_suspect' && ticket?.verdict !== 'true_positive';

// E5 보충(P5, 11/25 승인 조건): 정탐 뒤 차단 요청 폼의 초안. AI 미탐 의심 티켓이고 정탐일 때만, 대상은 대표 출발지, 사유는 티켓 번호.
// 빈 칸에만 채우고 제출하지 않는다(담당자가 고치거나 지울 수 있음). 설정이 꺼져 있으면(meta 없음) 초안이 없다.
export const AI_DRAFT_NOTE = 'AI 초안 — 확인 후 제출';
export function aiResponseDraft(ticket) {
  if (ticket?.origin !== 'ai_suspect' || ticket.verdict !== 'true_positive' || !ticket.primary_src) return null;
  return {target: ticket.primary_src, reason: `AI 미탐 의심 티켓 ${ticket.id} · 정탐 판정 뒤 차단 요청`};
}
export const responseDraftFor = (ticket, meta) => (meta ? aiResponseDraft(ticket) : null);

// E4: 판정 → 후보 목록 안내.
export function verdictNote(ticket) {
  if (ticket?.origin !== 'ai_suspect') return '';
  if (ticket.verdict === 'true_positive') return '룰 후보 목록에 올라갑니다(IPS 담당 전달용)';
  if (ticket.verdict === 'false_positive' || ticket.verdict === 'benign') return '오탐 모음 · 재학습 후보 탭에 올라갑니다(자동 학습 안 함)';
  return '';
}

export const CANDIDATE_NOTE = 'AI 미탐 의심 티켓 중 사람이 판정한 것에서 자동으로 모입니다. 이 목록은 전달용이며 학습에 자동으로 쓰지 않습니다.';
// 탭 이름(2026-12-03): 둘째 탭은 '오탐 모음 · 재학습 후보'(앞 이름 '재학습 정상 후보'). 첫 탭은 정탐으로 판정이 끝난 티켓만 나오므로 그대로다.
// 셋째 탭 '판정 대기'(2026-12-04): 판정 전인 AI 미탐 의심 티켓. 12/4 오전까지 Dashboard AI 칸(지금 이름 AI 위험 판정)이 이 탭을 열었다.
// 판정하면 앞의 두 탭 중 하나로 옮겨 간다(저장하지 않고 매번 DB에서 읽는다).
export const CANDIDATE_KINDS = {rule: '룰 후보', normal: '오탐 모음 · 재학습 후보', pending: '판정 대기'};
export const PENDING_NOTE = '판정 대기: AI 미탐 의심 티켓 중 아직 판정하지 않은 것입니다. 판정하면 룰 후보나 오탐 모음 탭으로 옮겨 갑니다.';
export const candidateTab = search => {
  const kind = new URLSearchParams(search || '').get('kind');
  return Object.hasOwn(CANDIDATE_KINDS, kind || '') ? kind : 'rule';
};

// ---- 기존 화면 연결(C9b~C11) ----------------------------------------------------------------------------------

// 티켓 저장값(ticket_ai_scores)의 시각은 KST ISO 문자열이다. stamp()는 epoch 초를 받는다.
export const epochOf = v => (typeof v === 'number' ? v : v ? Math.floor(Date.parse(v) / 1000) : null);

// 저장한 label → 표의 '구분' 문구(백엔드 ticket_labels.AI_LABEL과 같은 말).
export const SCORE_LABEL_TEXT = {
  suspect_unpaired: '미탐 의심(경보 없는 출발지)', suspect_paired: '경보 출발지의 AI 고위험', suspect_pending: 'IPS 확인 중',
  suspect_unknown: 'IPS 확인 불가', ref: '참고', low: '낮음',
};

// 타임라인 동작 이름(티켓 공통 HISTORY_ACTIONS에 없는 AI 것만).
export const AI_HISTORY_ACTIONS = {attach_ai_score: 'AI 위험도 기록(참고용)'};

// E5: AI 티켓은 정탐 판정 전까지 [대응 요청] 폼 대신 안내를 보인다. 다른 티켓의 규칙은 그대로 돌려준다.
export function withAiRules(rules, ticket) {
  if (!responseBlockedByAi(ticket) || rules.requestBlock) return rules;
  return {...rules, requestBlock: AI_VERDICT_REQUIRED};
}

// E4: 판정에 따라 이 티켓이 올라가는 후보 목록(없으면 '').
export const AI_CANDIDATES_PATH = '/console/ai-candidates';

// 이벤트 탐색의 AI 위험도 조건(2026-12-04, 주소 ?ai=suspect): Dashboard AI 위험 판정 칸과 같은 기준(서버에 도달한 웹 요청 중
// 현재 모델로 채점된 문턱 이상 기록, 선택 기간·공격자 필터)의 웹 요청만 보인다. 거르는 일은 서버(queries_ml.suspect_web_base)가 한다.
export const AI_SUSPECT = 'suspect';
export const aiSuspectLabel = meta => `AI 위험도 ${m(meta).threshold}점 이상`;
export const aiSuspectTip = meta => `서버에 도달한 웹 요청 중 AI 위험도 ${m(meta).threshold}점 이상만 · 선택 기간·공격자 필터 기준\nDashboard AI 위험 판정 칸과 같은 기준 · 켜면 소스는 Apache 웹 하나`;
export function candidateKind(ticket) {
  if (ticket?.origin !== 'ai_suspect') return '';
  if (ticket.verdict === 'true_positive') return 'rule';
  return ticket.verdict === 'false_positive' || ticket.verdict === 'benign' ? 'normal' : '';
}
