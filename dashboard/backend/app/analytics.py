"""Turns search result rows into API payloads. No I/O: live and demo rows go through the same functions."""
from collections import Counter, defaultdict
from datetime import datetime

from .queries import CROSS_WINDOW_SECONDS, Filters
from .settings_rules import (FW_REPLY_BLOCK, IDS_OUTSIDE, IDS_SERVER_RESPONSE, KST, NAT_UNKNOWN, OTHER, RULES, UNVERIFIED, classify_source,
                             is_response_direction, service_name)

ATTACK_CLASSES = ('attacker', 'external')
NONE = '-'
ACTIVE_SECONDS = 300
TOP = 10


def count(row):
    return int(float(row.get('count') or 0))


def real(value):
    return None if value in (None, '', NONE) else value


# Snort stopped (rules.yaml snort_stopped) and the lab runs Suricata only. The dashboard leaves Snort's alerts out of its counts
# (Filters.exclude_snort, set by main.view_params) and says how many on the data quality line. The daily report keeps them.
LEFT_OUT_ENGINE = 'snort'
SNORT_STOPPED = datetime.fromtimestamp(RULES.snort_stopped, KST).strftime('%m/%d %H:%M') if RULES.snort_stopped else None
SNORT_LEFT_OUT = f'Snort 경보 제외({SNORT_STOPPED} 중지)' if SNORT_STOPPED else 'Snort 경보 제외'


def is_left_out_engine(row, f):
    return bool(getattr(f, 'exclude_snort', False)) and row.get('engine') == LEFT_OUT_ENGINE


def matches(row, f, ignore_attacker=False):
    """Cube rows are filtered in Python, so changing a filter needs no new search. A row without the value is dropped."""
    if is_left_out_engine(row, f):
        return False
    for key, field in (('iface', 'n_iface'), ('engine', 'engine'), ('action', 'n_action'), ('type', 'threat_type'), ('src', 'n_src')):
        wanted = getattr(f, key)
        if wanted and field in row and row[field] != wanted:
            return False
    if f.attacker and not ignore_attacker and 'attacker_id' in row:
        allowed = (OTHER, UNVERIFIED) if f.attacker == OTHER else (f.attacker,)
        if row['attacker_id'] not in allowed:
            return False
    return not (f.exclude_system and real(row.get('system_rule')))


def select(rows, f, **kw):
    return [r for r in rows if matches(r, f, **kw)]


def total(rows):
    return sum(count(r) for r in rows)


def is_attack_attempt(row):
    # Kali's blocked DNS and multicast stay visible as firewall events, but only traffic aimed at the Victim is an attempt.
    return row.get('index') == 'fiveeyes_fw' and row.get('src_class') in ATTACK_CLASSES and str(row.get('to_victim')) == '1' and row.get('fw_direction') == 'in'


def is_attacker_source(row):
    return row.get('src_class') in ATTACK_CLASSES and str(row.get('candidate')) != '1' and bool(real(row.get('n_src')))


def is_attack_event(row):
    """One definition for the KPI, L0, active IPs and the attacker panel: Victim-bound firewall event, IDS alert or web request from an attacker or external source."""
    return is_attacker_source(row) and (is_attack_attempt(row) or row.get('index') in ('fiveeyes_ids', 'fiveeyes_web'))


def is_attack_related(row):
    """Live log focus: attack events, plus every IDS alert, because a NAT-hidden source still shows an attack."""
    return row.get('index') == 'fiveeyes_ids' or is_attack_event(row)


def active_ips(rows):
    return {r['n_src'] for r in rows if is_attack_event(r)}


def percent(delta, previous):
    return round(delta / previous * 100, 1) if previous else None


def _counts(rows):
    return dict(
        attack_attempts=total(r for r in rows if is_attack_event(r)),
        active_attacker_ips=len(active_ips(rows)),
        fw_block=total(r for r in rows if r.get('index') == 'fiveeyes_fw' and r.get('n_action') == 'block'),
        ids_detections=total(r for r in rows if r.get('index') == 'fiveeyes_ids'),
        ips_drop_verdict=total(r for r in rows if r.get('engine') == 'suricata' and r.get('n_action') == 'Drop'),
    )


SURICATA_ONLY_IDS_BASIS = f'Suricata 경보 기준 건수, 패킷 수 아님. {SNORT_LEFT_OUT}'
ATTACK_BASIS = '공격자·외부 출발지의 Victim 대상 방화벽 이벤트 + IPS 경보 + 웹 요청. 공격자 패널과 같은 기준. 출발지 불명(NAT)은 공격자를 구분할 수 없어 제외'
KPI_BASIS = dict(
    attack_attempts=ATTACK_BASIS,
    active_attacker_ips='선택 기간에 공격 관련 이벤트(Victim 대상 방화벽 이벤트, IPS 경보, 웹 요청)가 있는 공격자·외부 출발지 IP 수. NAT 교차 매칭 추정은 합치지 않음',
    fw_block='로깅된 방화벽 block 이벤트 기준',
    ids_detections='Snort + Suricata 경보 기준 건수, 패킷 수 아님. Snort 전송 중복 제거',
    ips_drop_verdict='Suricata 로그의 Drop 표시 건수. Inline IPS 모드',
)


def ids_sources(rows):
    """IDS alerts of already selected cube rows: all of them (the IPS card) against those from an attacker or external source (the
    IPS part of the attack events card), and who the rest is recorded from. nat_unknown + victim + other is always the gap. The
    Victim's part is counted the way the attacker status panel does (alert_sources)."""
    alerts = [r for r in rows if r.get('index') == 'fiveeyes_ids']
    rest = [r for r in alerts if not is_attacker_source(r)]
    hidden = total(r for r in rest if r.get('attacker_id') == NAT_UNKNOWN)
    victim = total(r for r in rest if r.get('attacker_id') != NAT_UNKNOWN and r.get('n_src') == RULES.victim)
    everything, gap = total(alerts), total(rest)
    return dict(total=everything, attacker=everything - gap, nat_unknown=hidden, victim=victim, other=gap - hidden - victim)


def _change(value, before):
    """before=None: the previous period cannot be searched, which is different from a previous period of zero."""
    if before is None:
        return dict(value=value, previous=None, delta=None, delta_pct=None)
    return dict(value=value, previous=before, delta=value - before, delta_pct=percent(value - before, before))


def kpi(current, previous, f, estimates):
    """previous=None when that period is outside what Splunk lets this role read."""
    now_rows = select(current, f)
    old_rows = None if previous is None else select(previous, f)
    now_counts = _counts(now_rows)
    old_counts = None if old_rows is None else _counts(old_rows)
    cards = {}
    basis = dict(KPI_BASIS, ids_detections=SURICATA_ONLY_IDS_BASIS) if f.exclude_snort else KPI_BASIS
    for key, value in now_counts.items():
        cards[key] = dict(_change(value, None if old_counts is None else old_counts[key]), basis=basis[key])
    cards['attack_attempts']['by_layer'] = attack_breakdown([r for r in now_rows if is_attacker_source(r)])
    # by_layer.ids counts alerts from an attacker or external source only; the IPS card counts every alert. The card says so
    # and its tooltip names the gap (2026-12-03).
    cards['attack_attempts']['ids_sources'] = ids_sources(now_rows)
    cards['fw_block']['victim_targeted'] = total(r for r in now_rows if r.get('index') == 'fiveeyes_fw' and r.get('n_action') == 'block' and str(r.get('to_victim')) == '1')
    # Part of the blocks, not more blocks: the same rows the firewall screen counts (firewall() reply_blocks).
    cards['fw_block']['reply_blocks'] = total(r for r in now_rows if r.get('index') == 'fiveeyes_fw' and r.get('n_action') == 'block' and is_reply_block(r))
    # Dashboard 차단 칸(2026-12-04): blocks recorded from an attacker or external source. now_rows are already filtered the way
    # the firewall screen's Top 차단 출발지 is (exclude_system = 잡음 제외, attacker, iface, src), so the noise rule is the same.
    cards['fw_block']['attack_sources'] = total(r for r in now_rows if r.get('index') == 'fiveeyes_fw' and r.get('n_action') == 'block' and is_attacker_source(r))
    events_now, events_before = total(now_rows), None if old_rows is None else total(old_rows)
    suricata = Counter()
    for row in now_rows:
        if row.get('engine') == 'suricata':
            suricata[row.get('n_action')] += count(row)
    excluded = sum(count(r) for r in select(current, Filters(attacker=f.attacker, iface=f.iface, action=f.action, src=f.src, exclude_snort=f.exclude_snort))
                   if real(r.get('system_rule')))
    total_basis = f'세 인덱스 이벤트 합계. {SNORT_LEFT_OUT}' if f.exclude_snort else '세 인덱스 이벤트 합계. Snort 전송 중복 제거'
    return dict(cards=cards, excluded_system_events=excluded, estimated=estimate_summary(estimates),
                total_events=dict(_change(events_now, events_before), basis=total_basis),
                suricata_actions=[dict(action=a, label=action_label(a), hint=RULES.actions[a].get('hint'), count=suricata[a]) for a in ('Drop', 'wDrop', 'alert')],
                nat_unknown_events=total(r for r in current if r.get('index') == 'fiveeyes_ids' and r.get('src_class') == NAT_UNKNOWN))


FUNNEL_STEPS = (
    ('attack_attempts', '공격 관련 이벤트', ATTACK_BASIS),
    ('snort', 'Snort 경계 탐지', 'Snort 경보 건수(전송 중복 제거), NAT 이전'),
    ('fw_pass', 'FW 통과(포트포워딩)', '공격자·외부 출발지의 Victim 대상 방화벽 pass 이벤트. 상태 유지 연결은 첫 패킷만 기록될 수 있음'),
    ('suricata', 'Suricata 탐지', 'Suricata 경보 건수, NAT 이후'),
    ('suricata_drop', 'Suricata Drop 판정', 'Suricata 로그의 Drop 표시 건수. Inline IPS 모드'),
    ('web', '웹 요청', 'Apache 접근 로그 건수와 상태 코드'),
)


def funnel(rows, f):
    """Layers log different things (events, alerts, requests), so only counts are given, never a pass rate."""
    base = select(rows, f, ignore_attacker=True)
    wanted = None if not f.attacker else ((OTHER, UNVERIFIED) if f.attacker == OTHER else (f.attacker,))
    tests = dict(attack_attempts=is_attack_event, snort=lambda r: r.get('engine') == 'snort',
                 fw_pass=lambda r: is_attack_attempt(r) and r.get('n_action') == 'pass',
                 suricata=lambda r: r.get('engine') == 'suricata',
                 suricata_drop=lambda r: r.get('engine') == 'suricata' and r.get('n_action') == 'Drop',
                 web=lambda r: r.get('index') == 'fiveeyes_web')
    steps = []
    for key, label, basis in FUNNEL_STEPS:
        if f.exclude_snort and key == 'snort':
            continue
        step = [r for r in base if tests[key](r)]
        scoped = step if wanted is None else [r for r in step if r.get('attacker_id') in wanted]
        item = dict(id=key, label=label, basis=basis, count=total(scoped))
        if wanted is not None:
            item['unattributed'] = total(r for r in step if r.get('attacker_id') == NAT_UNKNOWN)
        if key == 'web':
            statuses = Counter()
            for row in scoped:
                statuses[real(row.get('status_class')) or 'unparsed'] += count(row)
            item['status'] = dict(statuses)
        steps.append(item)
    layers = []
    # Layer numbers as the screen shows them: L1 firewall, L2 Suricata, L3 the Victim's web. Snort stopped and has no number
    # (its row exists only where Snort is still counted, never on the dashboard). The ids keep their first names: the screens
    # and the daily report read rows by id.
    layer_tests = (
        ('l1_block', 'L1', '방화벽 차단', lambda r: r.get('index') == 'fiveeyes_fw' and r.get('n_action') == 'block', '로깅된 방화벽 block 이벤트 기준'),
        ('l2_snort', None, 'Snort 경계 탐지', tests['snort'], '경보 기준 건수, Snort 전송 중복 제거'),
        ('l3_suricata', 'L2', 'Suricata 내부 탐지', tests['suricata'], '경보 기준 건수'),
        ('l3_drop', 'L2', 'Suricata Drop 판정', tests['suricata_drop'], 'Suricata 로그의 Drop 표시. Inline IPS 모드'),
        ('l4_web_error', 'L3', '웹 4xx·5xx (전체 출발지)', lambda r: r.get('index') == 'fiveeyes_web' and r.get('status_class') in ('4xx', '5xx'), 'Apache 접근 로그의 전체 출발지 기준. 공격 요청도 NAT 변환되면 공격자로 구분되지 않아 전체를 세고 출발지별로 나눠 표시'),
    )
    for key, layer, label, test, basis in layer_tests:
        if f.exclude_snort and key == 'l2_snort':
            continue
        step = [r for r in base if test(r)]
        item = dict(id=key, layer=layer, label=label, basis=basis, count=total(step if wanted is None else [r for r in step if r.get('attacker_id') in wanted]))
        if wanted is not None:
            item['unattributed'] = total(r for r in step if r.get('attacker_id') == NAT_UNKNOWN)
        if key == 'l4_web_error':
            scoped = step if wanted is None else [r for r in step if r.get('attacker_id') in wanted]
            attacker = total(r for r in scoped if is_attacker_source(r))
            hidden = total(r for r in scoped if r.get('attacker_id') == NAT_UNKNOWN)
            item['by_source'] = dict(attacker=attacker, nat_unknown=hidden, other=item['count'] - attacker - hidden)
        layers.append(item)
    return dict(steps=steps, layers=layers, attacker=f.attacker or 'all',
                targets=targets(base if wanted is None else [r for r in base if r.get('attacker_id') in wanted]), paths=path_map(base, wanted),
                note='L0만 공격자·외부 출발지 기준이고 L1~L3은 표시한 기준대로 셈. 계층마다 기록 단위가 달라(이벤트·경보·요청) 단계 간 비율을 계산하지 않음.')


def targets(rows):
    """Events per destination, Victim after NAT and the WAN address before NAT. System traffic follows the filter."""
    result = []
    for key, ip, label in (('victim', RULES.victim, 'Victim 웹(NAT 이후)'), ('wan_vip', RULES.wan_vip, 'pfSense WAN(NAT 이전)')):
        step = [r for r in rows if r.get('target') == key]
        by_layer = {name: total(r for r in step if r.get('index') == index)
                    for name, index in (('fw', 'fiveeyes_fw'), ('ids', 'fiveeyes_ids'), ('web', 'fiveeyes_web'))}
        result.append(dict(id=key, ip=ip, label=label, count=total(step), by_layer=by_layer))
    return result


def path_map(rows, wanted=None):
    """Only paths with real counts. Hidden sources stay on their own line; other sources are counted, not drawn."""
    shown = set(wanted if wanted is not None else RULES.attacker_ids)
    ids, hops, not_shown = {}, {}, 0
    for row in rows:
        source, n = row.get('attacker_id'), count(row)
        if source not in shown and source != NAT_UNKNOWN:
            not_shown += n if row.get('index') == 'fiveeyes_ids' else 0
            continue
        if row.get('index') == 'fiveeyes_ids':
            group = RULES.group_of(row.get('threat_type'))
            key = (source, row.get('engine'), group.id if group else NONE)
            item = ids.setdefault(key, dict(source=source, label=attacker_label(source), layer=row.get('engine'), group=key[2],
                                            color=group.color if group else None, count=0, drop_verdict=0))
            item['count'] += n
            item['drop_verdict'] += n if row.get('n_action') == 'Drop' else 0
        elif is_attack_attempt(row):
            hop = (source, 'fw_' + str(row.get('n_action')))
            hops[hop] = hops.get(hop, 0) + n
        elif row.get('index') == 'fiveeyes_web':
            hop = (source, 'web')
            hops[hop] = hops.get(hop, 0) + n
    return dict(ids=sorted(ids.values(), key=lambda x: (x['source'], x['layer'], -x['count'])),
                hops=[dict(source=s, label=attacker_label(s), layer=l, count=n) for (s, l), n in sorted(hops.items()) if n],
                not_shown_ids_events=not_shown, attributed=sorted(shown))


def timeseries(rows, f, win):
    """Per-sensor and firewall session trends. Fixed series, so an empty sensor stays visible as 0."""
    detection, firewall_rows = [], []
    for row in select(rows, f):
        if row.get('index') == 'fiveeyes_fw':
            firewall_rows.append(dict(row, series=row.get('n_action')))
        else:
            detection.append(dict(row, series='apache' if row.get('index') == 'fiveeyes_web' else row.get('engine')))
    sensors = ('suricata', 'apache') if f.exclude_snort else ('snort', 'suricata', 'apache')
    snort_note = SNORT_LEFT_OUT if f.exclude_snort else 'Snort 전송 중복 제거'
    return dict(detection=fill_buckets(detection, win.earliest, win.latest, win.span, 'series', sensors),
                firewall=fill_buckets(firewall_rows, win.earliest, win.latest, win.span, 'series', ('pass', 'block')),
                basis=f'고정 버킷, 빈 구간 0. {snort_note}. 방화벽은 로깅된 이벤트 기준')


def fill_buckets(rows, earliest, latest, span, series_key, names=()):
    """One entry per fixed bucket across the whole window; empty buckets are 0, so gaps are never interpolated."""
    start, end = int(earliest) // span * span, int(latest) // span * span
    table = defaultdict(Counter)
    for row in rows:
        table[int(float(row['bucket']))][row.get(series_key, NONE)] += count(row)
    names = list(names) + sorted({name for series in table.values() for name in series} - set(names))
    return dict(span=span, series=names, buckets=[
        dict(t=t, total=sum(table[t].values()) if t in table else 0, values={n: table[t][n] if t in table else 0 for n in names})
        for t in range(start, end + 1, span)])


def threat_types(cube, ids_ts, f, win):
    rows = [r for r in select(cube, f) if r.get('index') == 'fiveeyes_ids']
    distribution = Counter()
    for row in rows:
        distribution[row.get('threat_type', RULES.other_threat_type)] += count(row)
    groups = Counter()
    for name, n in distribution.items():
        group = RULES.group_of(name)
        groups[group.id if group else NONE] += n
    def with_group(name, n):
        group = RULES.group_of(name)
        return dict(type=name, count=n, group=group.id if group else None, color=group.color if group else None)
    return dict(distribution=[with_group(k, v) for k, v in distribution.most_common()],
                groups=[dict(id=g.id, label=g.label, color=g.color, count=groups[g.id]) for g in RULES.threat_groups],
                trend=fill_buckets(select(ids_ts, f), win.earliest, win.latest, win.span, 'threat_type'))


def sid_label(gid, sid):
    return sid if gid in ('1', None, NONE) else f'{gid}:{sid}'


def attacker_label(attacker_id, src=None):
    attacker = RULES.attacker(attacker_id)
    if attacker:
        return attacker.name
    if attacker_id == NAT_UNKNOWN:
        return '출발지 불명(NAT 변환됨)'
    if attacker_id == UNVERIFIED:
        return '기타(미확인 내부)'
    return RULES.known_hosts.get(src) or '기타'


def action_label(action):
    return RULES.actions.get(action, {}).get('label') or action


def is_reply_block(row):
    return row.get('fw_scope') == FW_REPLY_BLOCK


def reply_block_label(peer_id, peer):
    return f'응답 패킷 차단 · 상대 {attacker_label(real(peer_id), real(peer))}'


def source_label(row):
    """Who a signature or block row is credited to. A reply alert's or a blocked reply packet's recorded source is the server,
    so the other side is named."""
    if row.get('ids_scope') == IDS_SERVER_RESPONSE:
        return f'응답 기반 · 상대 {attacker_label(real(row.get("ids_peer_id")), real(row.get("ids_peer")))}'
    if is_reply_block(row):
        return reply_block_label(row.get('fw_peer_id'), row.get('fw_peer'))
    return attacker_label(row['attacker_id'], row.get('n_src'))


def signature_groups(rows):
    """One entry per engine, gid and sid of already selected sid_table rows, most alerts first. The detections screen
    shows them all; the daily report ranks them."""
    grouped = {}
    for row in rows:
        key = (row['engine'], row['gid'], row['sid'])
        item = grouped.setdefault(key, dict(
            engine=row['engine'], gid=row['gid'], sid=row['sid'], sid_label=sid_label(row['gid'], row['sid']),
            type=row['threat_type'], severity=row['severity'], count=0, last_seen=0, actions=Counter(), attackers=Counter(),
            messages=Counter(), false_positive_suspect=0, system_candidate=0))
        n = count(row)
        item['count'] += n
        item['last_seen'] = max(item['last_seen'], float(row['last_seen']))
        item['actions'][row['n_action']] += n
        item['attackers'][source_label(row)] += n
        item['messages'][row['signature']] += n
        item['false_positive_suspect'] += n if str(row.get('fp')) == '1' else 0
        item['system_candidate'] += n if str(row.get('candidate')) == '1' else 0
    signatures = []
    for item in sorted(grouped.values(), key=lambda x: -x['count']):
        messages = item.pop('messages')
        signatures.append(dict(item, message=messages.most_common(1)[0][0], actions=dict(item['actions']),
                               action_labels={k: action_label(k) for k in item['actions']}, attackers=dict(item['attackers'])))
    return signatures


def detections(table, ids_ts, cross, cross_summary, f, win):
    signatures = signature_groups(select(table, f))
    severity = Counter()
    for row in select(ids_ts, f):
        severity[row['severity']] += count(row)
    return dict(signatures=signatures, severity=dict(severity),
                engine_trend=fill_buckets(select(ids_ts, f), win.earliest, win.latest, win.span, 'engine'),
                cross=cross, cross_summary=cross_summary,
                cross_basis=f'±{CROSS_WINDOW_SECONDS}초 · 출발지 IP:포트 일치')


def iface_label(name):
    return f'{RULES.interfaces[name]} · {name}' if name in RULES.interfaces else name


def block_sources(rows):
    """Every blocked source of already selected fw_cube rows, most blocks first. The firewall screen shows the first TOP.
    A blocked reply packet is its own entry, named after the other side, even when its address also has blocks of its own."""
    top_ips = {}
    for row in rows:
        if row['n_action'] == 'block' and real(row['n_src']):
            label = source_label(row)
            top = top_ips.setdefault((row['n_src'], label), dict(ip=row['n_src'], label=label, count=0, last_seen=0, **({'reply_block': True} if is_reply_block(row) else {})))
            top['count'] += count(row)
            top['last_seen'] = max(top['last_seen'], float(row['last_seen']))
    return sorted(top_ips.values(), key=lambda x: -x['count'])


def firewall(rows, f):
    # A firewall line has no engine or threat type, so it cannot match a filter on either.
    if f.engine or f.type:
        rows = []
    selected = select(rows, f)
    interfaces, ports, trackers = defaultdict(Counter), Counter(), Counter()
    blocks = reply_blocks = 0
    for row in selected:
        n = count(row)
        if row['n_action'] == 'block':
            blocks += n
            reply_blocks += n if is_reply_block(row) else 0
        interfaces[row['n_iface']][row['n_action']] += n
        # A blocked reply goes to the client's own port, a high and random one, not to a service: it stays out of the port
        # ranking (2026-12-03). Its block is counted everywhere else as before.
        if real(row['n_dport']) and not is_reply_block(row):
            ports[row['n_dport']] += n
        if real(row['fw_tracker']):
            trackers[row['fw_tracker']] += n
    def ratio(exclude):
        actions = Counter()
        for row in select(rows, Filters(attacker=f.attacker, iface=f.iface, action=f.action, src=f.src, exclude_system=exclude)):
            actions[row['n_action']] += count(row)
        return dict(actions)
    return dict(interfaces=[dict(id=k, label=iface_label(k), actions=dict(v)) for k, v in sorted(interfaces.items())],
                action_ratio=dict(all=ratio(False), excluding_system=ratio(True)),
                top_block_sources=block_sources(selected)[:TOP],
                top_ports=[dict(port=p, service=service_name(p), count=n) for p, n in ports.most_common(TOP)],
                # name, description: rules.yaml firewall_rule_names; a name of None reads "이름 미등록" on the screen, and the
                # description (pfSense's own text for the rule) is in the name's tooltip when there is one.
                top_rules=[dict(tracker=t, name=RULES.fw_rule_names.get(t), description=RULES.fw_rule_descriptions.get(t), count=n)
                           for t, n in trackers.most_common(TOP)],
                # Part of the blocks, not more blocks: the screen says "이 중".
                reply_blocks=dict(blocks=blocks, reply=reply_blocks))


STATUS_CLASSES = ('2xx', '3xx', '4xx', '5xx', 'unparsed')


def web(rows, f):
    """Apache access log only. A line the parser could not read stays visible as unparsed, never as a status."""
    selected = select(rows, f)
    table, uris, sources, attackers = Counter(), {}, {}, {}
    for row in selected:
        n = count(row)
        status, method = real(row.get('http_status')) or 'unparsed', real(row.get('http_method')) or 'unknown'
        table[(status, method)] += n
        status_class = real(row.get('status_class')) or 'unparsed'
        is_error = status_class in ('4xx', '5xx')
        if real(row.get('http_path')):
            uri = uris.setdefault(row['http_path'], dict(path=row['http_path'], count=0, errors=0))
            uri['count'] += n
            uri['errors'] += n if is_error else 0
        if status_class == '4xx' and real(row.get('n_src')):
            source = sources.setdefault(row['n_src'], dict(ip=row['n_src'], label=attacker_label(row.get('attacker_id'), row['n_src']), count=0, last_seen=0))
            source['count'] += n
            source['last_seen'] = max(source['last_seen'], float(row['last_seen']))
        who = attacker_label(row.get('attacker_id'), None)
        attackers.setdefault(who, Counter())[status_class] += n
    methods = sorted({m for _, m in table})
    statuses = sorted({s for s, _ in table}, key=lambda s: (s == 'unparsed', s))
    return dict(total=total(selected), methods=methods,
                status_method=[dict(status=s, counts={m: table[(s, m)] for m in methods}, total=sum(table[(s, m)] for m in methods)) for s in statuses],
                top_uris=sorted(uris.values(), key=lambda x: (-x['count'], x['path']))[:TOP],
                top_4xx_sources=sorted(sources.values(), key=lambda x: (-x['count'], x['ip']))[:TOP],
                status_classes=list(STATUS_CLASSES),
                by_attacker=[dict(label=k, counts={c: v[c] for c in STATUS_CLASSES}, total=sum(v.values())) for k, v in sorted(attackers.items(), key=lambda x: -sum(x[1].values()))],
                basis='Apache 접근 로그 기준. 출발지는 Victim이 본 주소라 NAT 변환 시 공격자를 구분할 수 없음')


MODE_LABELS = {'automated': '자동', 'manual': '수동'}


def attack_breakdown(rows):
    """Attack evidence for one source: Victim-bound firewall events, IDS alerts, web requests. DNS and other noise stay out."""
    return dict(fw=total(r for r in rows if is_attack_attempt(r)), ids=total(r for r in rows if r.get('index') == 'fiveeyes_ids'),
                web=total(r for r in rows if r.get('index') == 'fiveeyes_web'))


def attacker_ip_ranking(cube):
    """Every attacker or external source with attack evidence, most first. The attackers screen shows the first 5."""
    by_ip = defaultdict(list)
    for row in cube:
        if row.get('src_class') in ATTACK_CLASSES and str(row.get('candidate')) != '1' and real(row.get('n_src')):
            by_ip[row['n_src']].append(row)
    ranked = []
    for ip, rows in by_ip.items():
        parts = attack_breakdown(rows)
        attacker = RULES.attacker(rows[0].get('attacker_id'))
        label = f'{attacker.name} · {MODE_LABELS.get(attacker.mode, attacker.mode)}' if attacker else '외부'
        if attacker and ip != attacker.ip:
            label += ' · 옛 주소'
        if sum(parts.values()):
            ranked.append(dict(ip=ip, label=label, count=sum(parts.values()), by_layer=parts))
    return sorted(ranked, key=lambda x: (-x['count'], x['ip']))


def nat_row(cube):
    nat_rows = [r for r in cube if r.get('attacker_id') == NAT_UNKNOWN]
    nat_parts = attack_breakdown(nat_rows)
    return dict(ips=sorted({r['n_src'] for r in nat_rows}), label='출발지 불명(NAT)', count=sum(nat_parts.values()), by_layer=nat_parts, ranked=False)


def attacker_ip_top(cube):
    return dict(top=attacker_ip_ranking(cube)[:5], nat_row=nat_row(cube),
                basis='Victim 대상 방화벽 이벤트 + IPS 경보 + 웹 요청')


def attackers_view(profile, minutes, cube, estimates, now, exclude_snort=False):
    """exclude_snort: the dashboard's view, Snort alerts left out of every row (attacker_minutes carries engine for it)."""
    if exclude_snort:
        keep = Filters(exclude_snort=True)
        profile, minutes, cube = select(profile, keep), select(minutes, keep), select(cube, keep)
    cards = []
    for attacker in RULES.attackers:
        own = [r for r in profile if r['attacker_id'] == attacker.id]
        rate = Counter()
        for row in minutes:
            if row['attacker_id'] == attacker.id:
                rate[row['bucket']] += count(row)
        types, sids = Counter(), Counter()
        for row in own:
            if row['index'] == 'fiveeyes_ids':
                types[row['threat_type']] += count(row)
                sids[(sid_label(row['gid'], row['sid']), row['signature'])] += count(row)
        last = max((float(r['last_seen']) for r in own), default=None)
        cards.append(dict(
            id=attacker.id, name=attacker.name, ip=attacker.ip, mode=attacker.mode, label=attacker.label,
            past_ips=[dict(ip=ip, until=until, note=note) for ip, until, note in attacker.past_ips],
            source_ips=sorted({r['n_src'] for r in own}), events=total(own),
            attack_events=attack_breakdown([r for r in cube if r.get('attacker_id') == attacker.id]),
            first_seen=min((float(r['first_seen']) for r in own), default=None), last_seen=last,
            active=bool(last and now - last <= ACTIVE_SECONDS),
            per_minute=dict(max=max(rate.values(), default=0), avg=round(sum(rate.values()) / len(rate), 2) if rate else 0, basis='이벤트가 있는 분 기준'),
            top_types=[dict(type=k, count=v) for k, v in types.most_common(3)],
            top_sids=[dict(sid=k[0], message=k[1], count=v) for k, v in sids.most_common(3)],
            layers=funnel(cube, Filters(attacker=attacker.id, exclude_snort=exclude_snort))['steps']))
    # IDS alerts on traffic outside the lab, alerts on the Victim's or the WAN address's own replies, and blocked reply packets
    # have no attacker among these sources: they are counted here instead of being listed.
    others, left_out = {}, Counter()
    for row in cube:
        if row.get('attacker_id') in (OTHER, UNVERIFIED) and real(row.get('n_src')) and not real(row.get('system_rule')):
            if row.get('ids_scope') in (IDS_OUTSIDE, IDS_SERVER_RESPONSE):
                left_out[row['ids_scope']] += count(row)
                continue
            if is_reply_block(row):
                left_out[FW_REPLY_BLOCK] += count(row)
                continue
            item = others.setdefault(row['n_src'], dict(ip=row['n_src'], label=attacker_label(row['attacker_id'], row['n_src']), count=0, last_seen=0))
            item['count'] += count(row)
            item['last_seen'] = max(item['last_seen'], float(row['last_seen']))
    nat = [r for r in cube if r.get('attacker_id') == NAT_UNKNOWN]
    return dict(profiles=cards, attacker_ips=attacker_ip_top(cube), alert_sources=alert_sources(cube),
                other_sources=sorted(others.values(), key=lambda x: -x['count'])[:TOP],
                other_sources_left_out=dict(outside=left_out[IDS_OUTSIDE], server_response=left_out[IDS_SERVER_RESPONSE],
                                            reply_block=left_out[FW_REPLY_BLOCK]),
                nat_unknown=dict(label='출발지 불명(NAT 변환됨)', events=total(nat), ips=sorted({r['n_src'] for r in nat}),
                                 by_layer={i: total(r for r in nat if r.get('index') == i) for i in sorted({r.get('index') for r in nat})}),
                estimated=estimate_summary(estimates), active_count=sum(1 for c in cards if c['active']),
                run_grouping='표식 미도입')


def alert_sources(cube):
    """Every IDS alert of the cube by who its recorded source is, for the attacker status panel: each attacker, the NAT-hidden
    address, the Victim itself (alerts raised on the server's replies) and the rest. The parts always add up to total."""
    rows = [r for r in cube if r.get('index') == 'fiveeyes_ids']
    attackers = {a.id: total(r for r in rows if r.get('attacker_id') == a.id) for a in RULES.attackers}
    hidden = total(r for r in rows if r.get('attacker_id') == NAT_UNKNOWN)
    victim = total(r for r in rows if r.get('n_src') == RULES.victim and r.get('attacker_id') not in attackers and r.get('attacker_id') != NAT_UNKNOWN)
    everything = total(rows)
    return dict(total=everything, attackers=attackers, nat_unknown=hidden, victim=victim, other=everything - sum(attackers.values()) - hidden - victim,
                basis='IPS 경보를 기록된 출발지로 나눈 건수. 공격자별 + 출발지 불명(NAT) + Victim 응답 경보 + 기타 출발지 = 전체')


def nat_estimates(rows, window=CROSS_WINDOW_SECONDS):
    """Estimate the real source of a NAT-hidden Suricata alert from Snort, only when every condition holds:
    same gid:sid, within the window, Snort dst=WAN address:P and Suricata dst=Victim:P, and exactly one Snort source."""
    snort = [r for r in rows if r.get('engine') == 'snort' and r.get('dest_ip') == RULES.wan_vip]
    hidden = [r for r in rows if r.get('engine') == 'suricata' and r.get('src_ip') in RULES.nat_unknown_ips]
    result, ambiguous, unmatched = [], 0, 0
    for alert in hidden:
        if alert.get('dest_ip') != RULES.victim:
            unmatched += 1
            continue
        epoch = float(alert['_time'])
        sources = {s['src_ip'] for s in snort
                   if (s.get('gid'), s.get('sid')) == (alert.get('gid'), alert.get('sid')) and s.get('dest_port') == alert.get('dest_port')
                   and abs(float(s['_time']) - epoch) <= window and s.get('src_ip') not in RULES.nat_unknown_ips}
        if len(sources) != 1:
            ambiguous += len(sources) > 1
            unmatched += not sources
            continue
        source = next(iter(sources))
        attacker_id = classify_source(source, epoch)[0]
        known = RULES.attacker(attacker_id)
        name = known.name if known else source
        result.append(dict(epoch=alert['_time'], src_port=alert.get('src_port'), gid=alert.get('gid'), sid=alert.get('sid'),
                           dest_port=alert.get('dest_port'), estimated_source=source, attacker_id=attacker_id if known else OTHER,
                           label=f'추정: {name} (교차 매칭)',
                           basis=f'같은 SID, ±{window}초, Snort 목적지 {RULES.wan_vip}:{alert.get("dest_port")} ↔ Suricata 목적지 {RULES.victim}:{alert.get("dest_port")}, Snort 후보 출발지 1개'))
    return dict(rows=result, nat_total=len(hidden), ambiguous=ambiguous, unmatched=unmatched, truncated=False)


def estimate_summary(estimates):
    by = Counter(r['attacker_id'] for r in estimates['rows'])
    return dict(total=len(estimates['rows']), by_attacker=dict(by), estimated_ips=sorted({r['estimated_source'] for r in estimates['rows']}),
                nat_total=estimates['nat_total'], ambiguous=estimates['ambiguous'], unmatched=estimates['unmatched'],
                truncated=estimates['truncated'], note='추정 건은 공격자 수·순위에 합치지 않음')


def decorate(row, estimates=None):
    """Display fields for one parsed event; the source text itself is never rewritten."""
    out = {k: (None if v == NONE else v) for k, v in row.items()}
    attacker_id = out.get('attacker_id')
    out['iface_label'] = iface_label(out.get('n_iface')) if out.get('n_iface') else None
    out['service'] = service_name(out.get('n_dport'))
    group = RULES.group_of(out.get('threat_type'))
    out['threat_group'] = group.id if group else None
    out['action_label'] = action_label(out.get('n_action')) if out.get('n_action') else None
    action_hint = RULES.actions.get(out.get('n_action'), {}).get('hint')
    if action_hint:
        out['action_hint'] = action_hint
    out['src_label'] = attacker_label(attacker_id, out.get('n_src'))
    out['estimate'] = None
    if estimates and attacker_id == NAT_UNKNOWN:
        for est in estimates['rows']:
            if str(est['epoch']) == str(out.get('_time')) and est['src_port'] == out.get('n_sport') and est['sid'] == out.get('sid'):
                out['estimate'] = dict(label=est['label'], basis=est['basis'])
                break
    layer = {'fiveeyes_fw': '방화벽', 'fiveeyes_web': '웹'}.get(out.get('index')) or {'snort': 'Snort 경계 IDS', 'suricata': 'Suricata 내부 IPS'}.get(out.get('engine'))
    out['layer'] = layer
    target = RULES.known_hosts.get(out.get('n_dst')) or out.get('n_dst')
    if out.get('index') == 'fiveeyes_ids':
        out['type_label'] = out.get('threat_type')
        head = f'{layer} {out["action_label"]} · {out.get("signature") or "시그니처 없음"}'
    elif out.get('index') == 'fiveeyes_fw':
        head = f'방화벽 {out["action_label"] or ""}'.rstrip()
    else:
        head = f'웹 {out.get("http_method") or ""} {out.get("http_path") or ""} → {out.get("http_status") or "미파싱"}'
    port = f':{out["n_dport"]}' if out.get('n_dport') else ''
    out['summary'] = f'{head} · {out["src_label"]} {out.get("n_src") or "—"} → {target or "—"}{port}'
    rule = next((r for r in RULES.system_traffic if r.id == out.get('system_rule')), None)
    out['system_rule_label'] = rule.label if rule else None
    out['actor'] = None
    if out.get('index') == 'fiveeyes_ids' and is_response_direction(out.get('n_src'), out.get('n_dst'), out.get('n_sport'), out.get('signature'), attacker_id):
        other_id = classify_source(out['n_dst'], float(out.get('_time') or 0))[0]
        label = attacker_label(other_id, out['n_dst'])
        out['actor'] = dict(ip=out['n_dst'], label=label, server=out.get('n_src'), port=out.get('n_sport'), service=service_name(out.get('n_sport')))
        out['summary'] = f'{head} · 응답 방향 · 상대 {label} {out["n_dst"]} (기록 출발지 {out.get("n_src") or "—"})'
    elif is_reply_block(out):
        # The source column keeps the recorded address and names what it is; the summary reads the way the packet went.
        out['src_label'] = reply_block_label(out.get('fw_peer_id'), out.get('n_dst'))
        label = attacker_label(real(out.get('fw_peer_id')), out.get('n_dst'))
        sport = f':{out["n_sport"]}' if out.get('n_sport') else ''
        out['summary'] = f'{head} · 응답 패킷 차단 · 상대 {label} {out.get("n_dst") or "—"}{port} (기록 출발지 {out.get("n_src") or "—"}{sport})'
    return out


EXCLUDED_WEB_REASONS = {'apache_error': '시간대 설정 오류로 시각이 9시간 이름'}


def excluded_web(rows, error=None):
    """Web index lines left out of every dashboard count (rules.yaml web_sourcetypes), shown so the gap is visible."""
    if error is not None:
        return dict(total=None, sourcetypes=[], text=f'확인 실패 ({error})', short_text=f'확인 실패 ({error})', reason=None, error=error)
    items = sorted((dict(sourcetype=r.get('sourcetype'), count=count(r)) for r in rows or ()), key=lambda x: (-x['count'], str(x['sourcetype'])))
    total = sum(i['count'] for i in items)
    names = [i['sourcetype'] for i in items]
    reasons = sorted({f'{name}: {EXCLUDED_WEB_REASONS[name]}' for name in names if name in EXCLUDED_WEB_REASONS})
    notes = names + sorted({EXCLUDED_WEB_REASONS[name] for name in names if name in EXCLUDED_WEB_REASONS})
    # text is the daily report's line (a document has no tooltip, so the reason stays in it). The dashboard shows short_text
    # and keeps the reason for the tooltip.
    return dict(total=total, sourcetypes=items, text=f'{total:,}건({", ".join(notes)})' if total else None,
                short_text=f'{total:,}건({", ".join(names)})' if total else None, reason=' · '.join(reasons) or None, error=None)


def excluded_ids_notices(rows, error=None):
    """IDS engine start and stop notices (no SID) left out of every detection count, shown so the gap is visible."""
    if error is not None:
        return dict(total=None, sourcetypes=[], last_seen=None, text=f'확인 실패 ({error})', error=error)
    items = sorted((dict(sourcetype=r.get('sourcetype'), count=count(r)) for r in rows or ()), key=lambda x: (-x['count'], str(x['sourcetype'])))
    total = sum(i['count'] for i in items)
    last = max((float(r['last_seen']) for r in rows or () if r.get('last_seen') not in (None, '', NONE)), default=None)
    return dict(total=total, sourcetypes=items, last_seen=last, text=f'{total:,}건 제외' if total else None, error=None)


def excluded_snort(cube):
    """Snort alerts the dashboard leaves out (Suricata only since rules.yaml snort_stopped), counted from the same cube rows, so the gap is
    visible. No line once the period holds no Snort alert."""
    rows = [r for r in cube if r.get('engine') == LEFT_OUT_ENGINE]
    n = total(rows)
    last = max((float(r['last_seen']) for r in rows if r.get('last_seen') not in (None, '', NONE)), default=None)
    stopped = f'({SNORT_STOPPED} 중지)' if SNORT_STOPPED else ''
    return dict(total=n, last_seen=last, stopped=SNORT_STOPPED, text=f'{n:,}건 제외{stopped}' if n else None)


def anomalies_in(earliest, latest):
    """Known anomaly periods (rules.yaml anomaly_periods) that overlap the window. Shown only: no count changes."""
    return [dict(id=p.id, label=p.label, start=p.start, end=p.end, text=p.text) for p in RULES.anomaly_periods if p.start < latest and p.end > earliest]


def data_quality(cube, missing, web_left_out=(), web_left_out_error=None, ids_notices=(), ids_notices_error=None, leave_out_snort=False,
                 anomalies=None):
    """leave_out_snort: the dashboard's view (Snort left out, counted on its own line). anomalies: the known anomaly periods in
    the window (anomalies_in), each named on its own line. The daily report keeps both defaults."""
    snort_rows = excluded_snort(cube) if leave_out_snort else None
    if leave_out_snort:
        cube = [r for r in cube if r.get('engine') != LEFT_OUT_ENGINE]
    def source(key, label, rows, last_label):
        n = total(rows)
        ok = total(r for r in rows if str(r.get('parsed')) == '1')
        last = max((float(r['last_seen']) for r in rows), default=None)
        return dict(id=key, label=label, events=n, parsed=ok, parse_rate=round(ok / n, 4) if n else None,
                    last_seen=last, last_seen_label=last_label, status='ok' if n else 'no_data')
    sources = [
        source('fw', '방화벽(pfSense)', [r for r in cube if r.get('index') == 'fiveeyes_fw'], '마지막 수신'),
        *([] if leave_out_snort else [source('snort', 'Snort', [r for r in cube if r.get('engine') == 'snort'], '마지막 경보')]),
        source('suricata', 'Suricata', [r for r in cube if r.get('engine') == 'suricata'], '마지막 경보'),
        source('web', '웹(Apache)', [r for r in cube if r.get('index') == 'fiveeyes_web'], '마지막 수신'),
    ]
    excluded = Counter()
    labels = {rule.id: rule.label for rule in RULES.system_traffic}
    for row in cube:
        if real(row.get('system_rule')):
            excluded[row['system_rule']] += count(row)
    ids_rows = [r for r in cube if r.get('index') == 'fiveeyes_ids']
    suricata = [r for r in ids_rows if r.get('engine') == 'suricata']
    nat_suricata = total(r for r in suricata if r.get('src_class') == NAT_UNKNOWN)
    web = [r for r in cube if r.get('index') == 'fiveeyes_web']
    nat_web = total(r for r in web if r.get('src_class') == NAT_UNKNOWN)
    return dict(sources=sources, missing_indexes=missing,
                nat_unknown=dict(label='출발지 불명(NAT 변환됨)', suricata=nat_suricata, suricata_total=total(suricata),
                                 suricata_rate=round(nat_suricata / total(suricata), 4) if suricata else None,
                                 web=nat_web, web_total=total(web)),
                excluded_system=dict(total=sum(excluded.values()), rules=[dict(id=k, label=labels.get(k, k), count=v) for k, v in excluded.most_common()]),
                ids_flags=dict(false_positive_suspect=total(r for r in ids_rows if str(r.get('fp')) == '1'),
                               system_candidate=total(r for r in ids_rows if str(r.get('candidate')) == '1')),
                excluded_web=excluded_web(web_left_out, web_left_out_error),
                excluded_ids=excluded_ids_notices(ids_notices, ids_notices_error),
                **({'excluded_snort': snort_rows} if leave_out_snort else {}),
                **({'anomalies': anomalies} if anomalies is not None else {}),
                note='세 인덱스의 데이터만으로 계산. IPS는 경보가 있을 때만 기록되므로 경보가 없다고 수신이 끊긴 것은 아님')
