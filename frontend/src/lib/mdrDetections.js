// N3: MDR(CrowdStrike Falcon) 단말 탐지 탐색·티켓 연동의 클라이언트 규칙. 검증은 백엔드가 최종 결정하고,
// 여기 검사는 잘못된 입력을 보내기 전에 막는 용도. 표기는 'MDR(SK쉴더스)'·'CrowdStrike Falcon'('LAB' 금지).
import {MDR_SEVERITIES} from './mdr.js';

export const SHA256 = /^[0-9a-fA-F]{64}$/;
export const isDetectionKey = k => SHA256.test((k || '').trim());

export const RANGES = [['24h', '24시간'], ['7d', '7일'], ['14d', '14일']];
export const RANGE_KEYS = RANGES.map(([k]) => k);
export const SEVERITY_FILTER = ['critical', 'high', 'medium', 'low', 'informational'];
export const BLOCKED_FILTER = [['all', '전체'], ['true', '차단'], ['false', '탐지만']];
export const HOST = /^[A-Za-z0-9-]{0,63}$/;   // 필터 입력(빈 값 허용). 비면 필터 안 걸림
export const TACTIC_MAX = 64;
export const PAGE = 50;

// 대소문자 무관 비교(실데이터 severity_name은 'Low'처럼 첫 글자 대문자일 수 있음)
export const sevKey = name => (name || '').trim().toLowerCase();
export const sevLabel = name => MDR_SEVERITIES[sevKey(name)]?.label || name || '—';
export const sevColor = name => MDR_SEVERITIES[sevKey(name)]?.color || '#94A3B8';

/** blocked는 문자열 "true"/"false"와 불리언을 모두 처리(대소문자 무관). */
export function isBlocked(v) {
  if (v === true) return true;
  if (v === false) return false;
  return String(v).trim().toLowerCase() === 'true';
}
export const blockedLabel = v => (isBlocked(v) ? '차단' : '탐지만');

export const shortKey = k => (k ? String(k).slice(0, 12) : '');

/** 근거 재확인 한 줄 표시. 시각 차이는 초 단위. */
export function reconcileText(r) {
  if (!r) return '';
  if (r.verdict === 'match') return '일치';
  if (r.verdict === 'time_diff') return `시각 차이 ${Math.abs(r.diff_seconds)}초`;
  return r.reason === 'no_sha' ? '없음 (SHA256 미입력)' : '없음';
}
export const reconcileTone = v => (v === 'match' ? 'ok' : v === 'time_diff' ? 'warn' : 'muted');
