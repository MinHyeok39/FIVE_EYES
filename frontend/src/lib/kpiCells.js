import {num} from './format.js';
import {AI_CANDIDATES_PATH} from './ml.js';

/**
 * Dashboard 수치 칸(2026-12-04): 가로 한 줄 네 칸 — 탐지, 차단, AI 의심 요청, 단말 탐지(MDR). 아이콘·막대 없이 숫자, 이름,
 * 보조 문구 한 줄. 평소 숫자는 무채색이고, 조치가 필요할 때만 색을 쓴다(warn 주황, danger 빨강).
 * 칸마다 자기 API의 답만 본다: 하나를 못 가져오면 그 칸만 '—'와 툴팁(까닭)이고 다른 칸은 그대로다.
 *   탐지·차단  ← /api/kpi?compare=false (화면이 이미 쓰던 집계, 검색 추가 없음)
 *   AI 의심 요청 ← /api/ml/kpi (fiveeyes_ml 검색 1회 + 티켓 저장소)
 *   단말 탐지(MDR) ← /api/mdr/summary (fiveeyes_mdr 검색 1회)
 * 각 칸은 {key, label, value, tone, sub: [{text, tone}], usual, tip, href}. value가 null이면 '—'.
 */
export const KPI_LABELS = {detect: '탐지', block: '차단', ai: 'AI 의심 요청', mdr: '단말 탐지(MDR)'};
// 수가 오기 전에도 칸이 올 때와 같은 줄을 갖게(보이지 않게) 두는 글. 폭이 가장 넓은 경우에 가깝게.
const USUAL = {detect: 'IPS · 미차단 88', block: 'Drop 888 · FW 88', ai: '판정 대기 8', mdr: '전체 88 · 단말 8대'};
export const DETECT_TIP = 'Suricata IPS 경보 기준\n미차단 = 경보만(Drop 판정 없음)';
export const MDR_TIP = 'CrowdStrike Falcon 탐지 중 Medium 이상 · 선택 기간 기준\n등급은 단말 탐지(MDR) 화면과 같은 기준\n공격자 필터는 적용하지 않음';

const actionCount = (actions, id) => Number((actions || []).find(a => a.action === id)?.count || 0);
const warnIf = n => (n >= 1 ? 'warn' : '');
const failed = state => `값을 가져오지 못했습니다: ${state.error}`;
/** 숫자 한 칸: 숫자가 아니면(없음·오류) '—'. */
const count = n => (typeof n === 'number' && Number.isFinite(n) ? num(n) : '—');

/** 목록 주소에 대시보드 필터를 그대로 싣고(사이드바 링크가 같은 필터를 유지) 값 하나를 더한다. */
function withParam(path, search, key, value) {
  const p = new URLSearchParams(search || '');
  p.set(key, value);
  return `${path}?${p.toString()}`;
}

export function detectCell(kpi, search) {
  const cell = {key: 'detect', label: KPI_LABELS.detect, value: null, tone: '', sub: null, usual: USUAL.detect, tip: DETECT_TIP, href: '/console/detections' + (search || '')};
  if (kpi.error) return {...cell, tip: failed(kpi)};
  const d = kpi.data;
  if (!d?.cards) return cell;
  const open = actionCount(d.suricata_actions, 'alert');
  return {...cell, value: Number(d.cards.ids_detections.value || 0), sub: [{text: 'IPS · 미차단 '}, {text: num(open), tone: warnIf(open)}]};
}

export function blockCell(kpi, search, excludeSystem) {
  const tip = `IPS Drop 판정 + 방화벽 차단(공격 출발지, ${excludeSystem ? '잡음 제외' : '잡음 포함'})`;
  const cell = {key: 'block', label: KPI_LABELS.block, value: null, tone: '', sub: null, usual: USUAL.block, tip, href: '/console/firewall' + (search || '')};
  if (kpi.error) return {...cell, tip: failed(kpi)};
  const d = kpi.data;
  if (!d?.cards) return cell;
  const drop = actionCount(d.suricata_actions, 'Drop');
  const fw = Number(d.cards.fw_block?.attack_sources || 0);
  return {...cell, value: drop + fw, sub: [{text: `Drop ${num(drop)} · FW ${num(fw)}`}]};
}

export function aiCell(ai, search) {
  const cell = {key: 'ai', label: KPI_LABELS.ai, value: null, tone: '', sub: null, usual: USUAL.ai,
                tip: '서버에 도달한 웹 요청 중 AI 위험도 38점 이상 · 선택 기간·공격자 필터 기준', href: withParam(AI_CANDIDATES_PATH, search, 'kind', 'pending')};
  if (ai.error) return {...cell, tip: failed(ai), href: null};  // 꺼져 있으면(404 ml_disabled) 갈 목록도 없다
  const d = ai.data;
  if (!d) return cell;
  const pending = d.pending;
  const tip = [
    d.note || `서버에 도달한 웹 요청 중 AI 위험도 ${d.threshold ?? 38}점 이상 · 선택 기간·공격자 필터 기준`,
    '판정 대기: 판정 전 AI 미탐 의심 티켓(기간과 무관) · 누르면 그 목록',
    d.pending_error && `판정 대기를 읽지 못했습니다: ${d.pending_error}`,
  ].filter(Boolean).join('\n');
  return {...cell, value: typeof d.value === 'number' ? d.value : null, tip, sub: [{text: '판정 대기 '}, {text: count(pending), tone: warnIf(pending)}]};
}

export function mdrCell(mdr, search) {
  const cell = {key: 'mdr', label: KPI_LABELS.mdr, value: null, tone: '', sub: null, usual: USUAL.mdr, tip: MDR_TIP, href: '/console/mdr' + (search || '')};
  if (mdr.error) return {...cell, tip: failed(mdr)};
  const d = mdr.data;
  if (!d) return cell;
  if (typeof d.value !== 'number') return {...cell, tip: d.note || MDR_TIP};
  const levels = d.levels || {};
  const tip = `${MDR_TIP}\nCritical ${num(levels.critical || 0)} · High ${num(levels.high || 0)} · Medium ${num(levels.medium || 0)}`;
  return {...cell, value: d.value, tone: d.tone || '', tip, sub: [{text: `전체 ${num(d.total)} · 단말 ${num(d.hosts)}대`}]};
}

/** 네 칸, 이 순서로. search는 현재 필터의 주소 질의('?…' 또는 ''). */
export function kpiCells({kpi, ai, mdr, excludeSystem, search}) {
  return [detectCell(kpi, search), blockCell(kpi, search, excludeSystem), aiCell(ai, search), mdrCell(mdr, search)];
}
