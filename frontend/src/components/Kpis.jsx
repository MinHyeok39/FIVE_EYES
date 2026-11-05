import {Activity, Globe, Network, Shield} from 'lucide-react';
import {num} from '../lib/format';

export default function Kpis({data}) {
  const count = index => Number(data?.sources.find(s => s.index === index)?.count || 0);
  const total = data?.sources.reduce((a, s) => a + Number(s.count), 0) || 0;
  const block = Number(data?.actions.find(a => a.fw_action === 'block')?.count || 0);
  const engineCount = e => Number(data?.ids_engines?.find(r => r.engine === e)?.count || 0);
  const suricataAction = a => Number(data?.ids_actions?.find(r => r.engine === 'suricata' && r.ids_action === a)?.count || 0);
  const cards = [
    [Activity, '전체 이벤트', data ? total : null, '3개 보안 로그 소스 · Snort 전송 중복 제거'],
    [Network, '방화벽 차단', data ? block : null, '기록된 방화벽 이벤트 기준'],
    [Shield, 'IDS 경보', data ? count('fiveeyes_ids') : null, <>
      <span className="kpi-detail">Snort 경계 탐지 {num(engineCount('snort'))} / Suricata {num(engineCount('suricata'))}</span>
      <span className="kpi-detail">Suricata Drop 판정 {num(suricataAction('Drop'))} · 차단 룰(미차단) {num(suricataAction('wDrop'))} · 경보 {num(suricataAction('alert'))} (경보 기준 건수, 패킷 수 아님)</span>
      <span className="kpi-detail">Snort 전송 중복 제거</span>
    </>],
    [Globe, '웹 요청 / 로그', data ? count('fiveeyes_web') : null, 'Apache 인덱스 이벤트'],
  ];
  return (
    <section className="kpis">
      {cards.map(([Icon, label, value, note]) => (
        <article className="kpi" key={label}>
          <span className="kpi-tile"><Icon size={22} strokeWidth={1.5} /></span>
          <div className="kpi-body">
            <strong>{value === null ? '—' : num(value)}</strong>
            <span>{label}</span>
            <small>{note}</small>
          </div>
        </article>
      ))}
    </section>
  );
}
