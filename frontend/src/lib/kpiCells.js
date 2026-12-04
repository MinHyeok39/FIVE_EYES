import {num} from './format.js';
import {AI_SUSPECT} from './ml.js';

/**
 * Dashboard 수치 칸(2026-12-04): 가로 한 줄 네 칸 — 탐지, 차단, 단말 탐지(MDR), AI 의심 요청(이 순서는 12/4 팀장 지시). 아이콘·막대 없이 숫자, 이름,
 * 보조 문구 한 줄. 평소 숫자는 무채색이고, 조치가 필요할 때만 색을 쓴다(warn 주황, danger 빨강).
 * 칸마다 자기 API의 답만 본다: 하나를 못 가져오면 그 칸만 '—'와 툴팁(까닭)이고 다른 칸은 그대로다.
 *   탐지·차단  ← /api/kpi?compare=false (화면이 이미 쓰던 집계, 검색 추가 없음)
 *   AI 의심 요청 ← /api/ml/kpi (fiveeyes_ml 검색 1회: 38점 이상 요청 수와 그 출발지 수)
 * AI 칸을 누르면 같은 기준의 웹 요청 목록(이벤트 탐색의 AI 위험도 조건, 12/4 팀장 지시 권고 A)으로 간다.
 *   단말 탐지(MDR) ← /api/mdr/summary (fiveeyes_mdr 검색 1회)
 * 각 칸은 {key, label, value, tone, sub: [{text, tone}], usual, tip, href}. value가 null이면 '—'.
 */
export const KPI_LABELS = {detect: '탐지', block: '차단', mdr: '단말 탐지(MDR)', ai: 'AI 의심 요청'};
// 수가 오기 전에도 칸이 올 때와 같은 줄을 갖게(보이지 않게) 두는 글. 폭이 가장 넓은 경우에 가깝게.
const USUAL = {detect: 'IPS · 미차단 88', block: 'Drop 888 · FW 88', ai: '출발지 8', mdr: '전체 88 · 단말 8대'};
export const DETECT_TIP = 'Suricata IPS 경보 기준\n미차단 = 경보만(Drop 판정 없음)';
// 첫 줄의 '(EDR)'은 12/4 팀장 지시. 칸 이름 등 화면의 'MDR' 표기는 그대로 둔다.
export const MDR_TIP = 'CrowdStrike Falcon(EDR) 탐지 중 Medium 이상 · 선택 기간 기준\n등급은 단말 탐지(MDR) 화면과 같은 기준\n공격자 필터는 적용하지 않음';

const actionCount = (actions, id) => Number((actions || []).find(a => a.action === id)?.count || 0);
const warnIf = n => (n >= 1 ? 'warn' : '');
const failed = state => `값을 가져오지 못했습니다: ${state.error}`;
/** 숫자 한 칸: 숫자가 아니면(없음·오류) '—'. */
const count = n => (typeof n === 'number' && Number.isFinite(n) ? num(n) : '—');


export function detectCell(kpi, search) {
  const cell = {key: 'detect', label: KPI_LABELS.detect, value: null, tone: '', sub: null, usual: USUAL.detect, tip: DETECT_TIP, href: '/console/detections' + (search || '')};
  if (kpi.error) return {...cell, tip: failed(kpi)};
  const d = kpi.data;
  if (!d?.cards) return cell;
  const open = actionCount(d.suricata_actions, 'alert');
  return {...cell, value: Number(d.cards.ids_detections.value || 0), sub: [{text: 'IPS · 미차단 '}, {text: num(open), tone: warnIf(open)}]};
}

export function blockCell(kpi, search, excludeSystem) {
  const tip = `IPS Drop 판정 + 방화벽 차단(외부 출발지, ${excludeSystem ? '잡음 제외' : '잡음 포함'})`;
  const cell = {key: 'block', label: KPI_LABELS.block, value: null, tone: '', sub: null, usual: USUAL.block, tip, href: '/console/firewall' + (search || '')};
  if (kpi.error) return {...cell, tip: failed(kpi)};
  const d = kpi.data;
  if (!d?.cards) return cell;
  const drop = actionCount(d.suricata_actions, 'Drop');
  const fw = Number(d.cards.fw_block?.attack_sources || 0);
  return {...cell, value: drop + fw, sub: [{text: `Drop ${num(drop)} · FW ${num(fw)}`}]};
}

// 보조 문구 '출발지 n'(12/4 팀장 지시): 선택 기간에 38점 이상 요청을 보낸 출발지 수. 주황 강조는 없다.
export const AI_TIP = threshold => `서버에 도달한 웹 요청 중 AI 위험도 ${threshold}점 이상 · 선택 기간·공격자 필터 기준\n출발지: 그 요청을 보낸 출발지 IP 수`;

/**
 * AI 칸이 여는 주소(12/4): 이벤트 탐색에 AI 위험도 조건을 켜고, 대시보드의 기간(range 또는 earliest·latest)과 공격자만 싣는다.
 * 칸 숫자가 쓰지 않는 다른 필터(인터페이스·출발지·시스템 트래픽 등)는 싣지 않아 목록이 칸과 같은 기준이 된다.
 */
export const AI_EVENTS_KEYS = ['range', 'earliest', 'latest', 'attacker'];
export function aiEventsHref(search) {
  const from = new URLSearchParams(search || ''), p = new URLSearchParams();
  for (const key of AI_EVENTS_KEYS) if (from.get(key)) p.set(key, from.get(key));
  p.set('source', 'fiveeyes_web');
  p.set('ai', AI_SUSPECT);
  return `/console/events?${p.toString()}`;
}

export function aiCell(ai, search) {
  const cell = {key: 'ai', label: KPI_LABELS.ai, value: null, tone: '', sub: null, usual: USUAL.ai, tip: AI_TIP(38), href: aiEventsHref(search)};
  if (ai.error) return {...cell, tip: failed(ai), href: null};  // 꺼져 있으면(404 ml_disabled) 갈 목록도 없다
  const d = ai.data;
  if (!d) return cell;
  if (typeof d.value !== 'number') return {...cell, tip: d.note || cell.tip};
  return {...cell, value: d.value, tip: AI_TIP(d.threshold ?? 38), sub: [{text: `출발지 ${count(d.sources)}`}]};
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

/** 네 칸, 이 순서로(탐지, 차단, 단말 탐지(MDR), AI 의심 요청). search는 현재 필터의 주소 질의('?…' 또는 ''). */
export function kpiCells({kpi, ai, mdr, excludeSystem, search}) {
  return [detectCell(kpi, search), blockCell(kpi, search, excludeSystem), mdrCell(mdr, search), aiCell(ai, search)];
}
