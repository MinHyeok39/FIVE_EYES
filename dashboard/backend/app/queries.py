import json
from dataclasses import dataclass

from .settings_rules import FW_REPLY_BLOCK, IDS_OUTSIDE, IDS_SERVER_RESPONSE, NAT_UNKNOWN, OTHER, RULES, UNVERIFIED, all_attacker_ips

INDEXES = ('fiveeyes_fw', 'fiveeyes_ids', 'fiveeyes_web')


def _q(value):
    return json.dumps(str(value), ensure_ascii=False)


def _any_value(field, values):
    return '(' + ' OR '.join(f'{field}={_q(v)}' for v in values) + ')'


# Every search names an index through these terms. The web index keeps rules.yaml web_sourcetypes only: its Apache error
# lines carry a time 9 hours early and a non-address first word, so they would add requests and a "[Sat" source.
WEB_SOURCETYPES = _any_value('sourcetype', RULES.web_sourcetypes)
INDEX_TERMS = {'fiveeyes_fw': 'index=fiveeyes_fw', 'fiveeyes_ids': 'index=fiveeyes_ids', 'fiveeyes_web': f'(index=fiveeyes_web {WEB_SOURCETYPES})'}
BASE = 'search (' + ' OR '.join(INDEX_TERMS[x] for x in INDEXES) + ')'
# pfSense sends each Snort alert twice with an identical _raw. keepempty keeps every row whose key is null,
# so Suricata, firewall and web counts are untouched.
SNORT_DEDUP = ' | eval snort_dedup_key=if(sourcetype="snort:syslog",_raw,null()) | dedup snort_dedup_key keepempty=true'
# pfSense common header is identical for IPv4/IPv6; never infer address offsets here.
EXTRACT = r''' | rex field=_raw "filterlog(?:\[\d+\])?:\s*(?:[^,]*,){4}(?<interface>[^,]+),[^,]*,(?<fw_action>[^,]+),(?<fw_direction>[^,]+),"
| rex field=_raw "(?:(?<ids_engine>snort|suricata)(?:\[\d+\])?:\s+)?(?:\[\*\*\]\s+)?(?:\[(?<ids_action>w?Drop)\]\s+)?\[(?<gid>\d+):(?<parsed_sid>\d+):(?<rev>\d+)\]\s*(?<signature>.*?)\s*(?:\[\*\*\]|\[Classification:|\[Priority:|\{[^}]+\}|$)"
| rex field=_raw "\[Classification:\s*(?<classification>[^\]]*)\]"
| rex field=_raw "\[Priority:\s*(?<priority>\d+)\]"
| rex field=_raw "\{(?<proto>[^}]+)\}\s+(?<src_ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?<src_port>\d+))?\s+->\s+(?<dest_ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?<dest_port>\d+))?"
| rex field=_raw "\"(?<http_method>[A-Z]+)\s+(?<http_path>\S+)\s+HTTP/[^\"]+\"\s+(?<http_status>\d{3})"
| eval fw_action=lower(fw_action), sid=coalesce(parsed_sid,sid,signature_id), http_status=coalesce(status,http_status), http_method=coalesce(method,http_method)
| eval engine=coalesce(ids_engine,case(sourcetype="suricata:syslog","suricata",sourcetype="snort:syslog","snort",true(),"unknown")), ids_action=coalesce(ids_action,"alert")
| foreach engine ids_action gid sid rev signature classification priority proto src_ip src_port dest_ip dest_port [eval <<FIELD>>=if(index="fiveeyes_ids",'<<FIELD>>',null())]
'''

# Snort (WAN, before NAT) and Suricata (OPT1, after NAT) keep the attacker's source address and port. Snort syslog
# timestamps have run 30-90 s late, so an alert pairs with the other engine's nearest alert within +/- this window.
CROSS_WINDOW_SECONDS = 180
CROSS_PAIRING = f''' | where isnotnull(src_ip) AND isnotnull(src_port) AND (engine="snort" OR engine="suricata")
| eval snort_t=if(engine="snort",_time,null()), suricata_t=if(engine="suricata",_time,null())
| sort 0 src_ip src_port _time
| streamstats last(snort_t) as prev_snort last(suricata_t) as prev_suricata by src_ip src_port
| reverse
| streamstats last(snort_t) as next_snort last(suricata_t) as next_suricata by src_ip src_port
| eval prev_other=if(engine="snort",prev_suricata,prev_snort), next_other=if(engine="snort",next_suricata,next_snort)
| eval paired=if((isnotnull(prev_other) AND _time-prev_other<={CROSS_WINDOW_SECONDS}) OR (isnotnull(next_other) AND next_other-_time<={CROSS_WINDOW_SECONDS}),1,0)
'''
CROSS_GROUPS = f''' | where paired=1
| sort 0 src_ip src_port _time
| streamstats current=f last(_time) as prev_time by src_ip src_port
| eval new_group=if(isnull(prev_time) OR _time-prev_time>{CROSS_WINDOW_SECONDS},1,0)
| streamstats sum(new_group) as cross_group by src_ip src_port
| eval sid_label=if(gid="1",sid,gid.":".sid), snort_sid=if(engine="snort",sid_label,null()), suricata_sid=if(engine="suricata",sid_label,null()), snort_dest=if(engine="snort",dest_ip.":".dest_port,null()), suricata_dest=if(engine="suricata",dest_ip.":".dest_port,null()), suricata_action=if(engine="suricata",ids_action,null())
| stats min(_time) as first_seen max(_time) as last_seen count(snort_sid) as snort_count count(suricata_sid) as suricata_count values(snort_sid) as snort_sids values(suricata_sid) as suricata_sids values(snort_dest) as snort_dests values(suricata_dest) as suricata_dests values(suricata_action) as suricata_actions by src_ip src_port cross_group
| fields - cross_group
| eventstats count as cross_total
| sort 0 -last_seen
| head 50
'''

def overview_queries(span):
    return {
        'sources': BASE + SNORT_DEDUP + ' | stats count latest(_time) as last_seen by index',
        'timeline': BASE + SNORT_DEDUP + f' | bin _time span={span} | stats count by _time index | sort 0 _time | eval epoch=_time | fields - _time',
        'actions': 'search index=fiveeyes_fw' + EXTRACT + ' | eval fw_action=coalesce(fw_action,"unparsed") | stats count by fw_action',
        'interfaces': 'search index=fiveeyes_fw' + EXTRACT + ' | eval interface=coalesce(interface,"unparsed"), fw_action=coalesce(fw_action,"unparsed") | stats count by interface fw_action | sort -count',
        # Top 20 per engine: a global top 20 could hide every Snort row from the engine filter.
        'sids': 'search index=fiveeyes_ids' + SNORT_DEDUP + EXTRACT + ' | eval gid=coalesce(gid,"unparsed"), sid=coalesce(sid,"unparsed"), signature=coalesce(signature,"Unknown format") | stats count latest(_time) as last_seen by engine gid sid signature ids_action | sort 0 -count | streamstats count as engine_rank by engine | where engine_rank<=20 | fields - engine_rank',
        'ids_engines': 'search index=fiveeyes_ids' + SNORT_DEDUP + EXTRACT + ' | stats count by engine | sort -count',
        'ids_actions': 'search index=fiveeyes_ids' + SNORT_DEDUP + EXTRACT + ' | stats count by engine ids_action | sort -count',
        'ids_cross': 'search index=fiveeyes_ids' + SNORT_DEDUP + EXTRACT + CROSS_PAIRING + CROSS_GROUPS,
        'ids_cross_summary': 'search index=fiveeyes_ids' + SNORT_DEDUP + EXTRACT + CROSS_PAIRING + ' | stats count by engine paired',
        'http': 'search ' + INDEX_TERMS['fiveeyes_web'] + EXTRACT + ' | eval http_status=coalesce(http_status,"unparsed"), http_method=coalesce(http_method,"unknown") | stats count by http_status http_method | sort -count',
    }

def _any_cidr(field, cidrs):
    return ' OR '.join(f'cidrmatch({_q(c)},{field})' for c in cidrs)

def _case(pairs, default=None):
    parts = [f'{test},{value}' for test, value in pairs]
    if default is not None:
        parts.append(f'true(),{default}')
    return 'case(' + ','.join(parts) + ')'

def _system_rule_spl():
    """SPL side of settings_rules.system_rule_of (firewall events) and web_system_rule_of (web requests: a rule with method or path)."""
    pairs, web_pairs = [], []
    for rule in RULES.system_traffic:
        tests = []
        if rule.src:
            tests.append('(' + _any_cidr('n_src', rule.src) + ')')
        if rule.dst:
            tests.append('(' + _any_cidr('n_dst', rule.dst) + ')')
        if rule.any:
            tests.append('(' + _any_cidr('n_src', rule.any) + ' OR ' + _any_cidr('n_dst', rule.any) + ')')
        if rule.dst_not:
            tests.append('NOT (' + _any_cidr('n_dst', rule.dst_not) + ')')
        if rule.dport:
            tests.append(_any_value('n_dport', rule.dport))
        if rule.proto:
            tests.append(_any_value('n_proto', rule.proto))
        if rule.dir:
            tests.append(_any_value('fw_direction', rule.dir))
        if rule.action:
            tests.append(_any_value('n_action', rule.action))
        if rule.method:
            tests.append(_any_value('http_method', rule.method))
        if rule.path:
            tests.append(_any_value('http_path', rule.path))
        (web_pairs if rule.web else pairs).append((' AND '.join(tests), _q(rule.id)))
    ips = all_attacker_ips()
    exempt = _any_value('n_src', ips) + ' OR ' + _any_value('n_dst', ips)
    if not web_pairs:
        return f'if(index="fiveeyes_fw" AND NOT ({exempt}),{_case(pairs)},null())'
    # A web request's destination is always the Victim, so only its source is checked against the attacker addresses.
    return (f'case(index="fiveeyes_fw" AND NOT ({exempt}),{_case(pairs)},'
            f'index="fiveeyes_web" AND NOT {_any_value("n_src", ips)},{_case(web_pairs)})')

def _attacker_spl(field='n_src'):
    pairs = []
    for attacker in RULES.attackers:
        pairs.append((f'{field}={_q(attacker.ip)}', _q(attacker.id)))
        for ip, until, _ in attacker.past_ips:
            pairs.append((f'{field}={_q(ip)} AND _time<={until}', _q(attacker.id)))
            pairs.append((f'{field}={_q(ip)}', _q(UNVERIFIED)))
    pairs.append((_any_value(field, RULES.nat_unknown_ips), _q(NAT_UNKNOWN)))
    return _case(pairs, _q(OTHER))

def _threat_spl():
    return _case([(f'match(signature,{_q(t.regex)})', _q(t.name)) for t in RULES.threat_types], _q(RULES.other_threat_type))

def _severity_spl():
    by_priority = [(f'priority={_q(p)}', _q(s)) for p, s in RULES.priority_severity.items()]
    by_priority.append(('isnotnull(priority)', _q(RULES.priority_other_severity)))
    by_type = [(f'threat_type={_q(t.name)}', _q(t.default_severity)) for t in RULES.threat_types]
    return _case(by_priority + by_type, _q(RULES.other_default_severity))

def _engine_iface_spl():
    return _case([(f'engine={_q(e)}', _q(i)) for e, i in RULES.engine_interfaces.items()])

# filterlog CSV, 0-based. The header is shared; address and port columns depend on the IP version.
# Ports exist only for tcp/udp: icmp and IPv6 Options put other values in those columns.
# A rare event holds two log lines (seen once in 7 days): read the first line, as the header rex in EXTRACT does.
FW_FIELDS = r""" | rex field=_raw "filterlog(?:\[\d+\])?:\s*(?<fw_csv>[^\r\n\x00]*)"
| eval fw_p=if(index="fiveeyes_fw",split(fw_csv,","),null()), fw_tracker=mvindex(fw_p,3), fw_ipver=mvindex(fw_p,8)
| eval fw_proto=lower(case(fw_ipver="4",mvindex(fw_p,16),fw_ipver="6",mvindex(fw_p,12))), fw_src=case(fw_ipver="4",mvindex(fw_p,18),fw_ipver="6",mvindex(fw_p,15)), fw_dst=case(fw_ipver="4",mvindex(fw_p,19),fw_ipver="6",mvindex(fw_p,16))
| eval fw_sport=if(fw_proto="tcp" OR fw_proto="udp",case(fw_ipver="4",mvindex(fw_p,20),fw_ipver="6",mvindex(fw_p,17)),null()), fw_dport=if(fw_proto="tcp" OR fw_proto="udp",case(fw_ipver="4",mvindex(fw_p,21),fw_ipver="6",mvindex(fw_p,18)),null())
| eval fw_sport=if(match(fw_sport,"^\d+$"),fw_sport,null()), fw_dport=if(match(fw_dport,"^\d+$"),fw_dport,null())
| eval fw_tcpflags=if(fw_proto="tcp",case(fw_ipver="4",mvindex(fw_p,23),fw_ipver="6",mvindex(fw_p,20)),null())
| fields - fw_p fw_csv
"""

def _ids_scope_spl():
    """SPL side of settings_rules.ids_scope_of. Read only by the daily report: no dashboard function looks at it."""
    ends = (RULES.victim, RULES.wan_vip)
    reply = (f'NOT {_any_value("attacker_id", RULES.attacker_ids)} AND ((({_any_value("n_sport", RULES.response_ports)}) AND ({_any_cidr("n_dst", RULES.lab_cidrs)}))'
             + ''.join(f' OR match(signature,{_q(p.pattern)})' for p in RULES.response_signatures) + ')')
    scope = _case([(f'NOT {_any_value("n_src", ends)} AND NOT {_any_value("n_dst", ends)}', _q(IDS_OUTSIDE)),
                   (f'{_any_value("n_src", ends)} AND {reply}', _q(IDS_SERVER_RESPONSE))])
    return f'if(index="fiveeyes_ids" AND isnotnull(n_src) AND isnotnull(n_dst),{scope},null())'

def _fw_scope_spl():
    """SPL side of settings_rules.fw_scope_of. Needs fw_peer_id (the destination's attacker id) already set on firewall rows."""
    rule = RULES.reply_block
    tests = ['index="fiveeyes_fw"', 'isnotnull(n_src)', 'isnotnull(n_dst)', 'match(n_dst,"^[0-9a-fA-F:.]+$")',
             f'NOT {_any_value("n_src", all_attacker_ips())}',
             f'n_iface={_q(rule.interface)}', f'lower(fw_direction)={_q(rule.direction)}', f'lower(n_action)={_q(rule.action)}',
             f'n_proto={_q(rule.proto)}', _any_value('n_src', rule.sources), _any_value('n_sport', rule.source_ports)]
    if rule.no_tcp_flags:
        tests.append(f'isnotnull(fw_tcpflags) AND fw_tcpflags!="" AND NOT match(fw_tcpflags,{_q("[" + "".join(rule.no_tcp_flags) + "]")})')
    ends = []
    if 'attacker' in rule.destinations:
        ends.append(_any_value('fw_peer_id', RULES.attacker_ids))
    if 'outside_lab' in rule.destinations:
        ends.append(f'NOT ({_any_cidr("n_dst", RULES.lab_cidrs)})')
    tests.append('(' + ' OR '.join(ends) + ')')
    return f'if({" AND ".join(tests)},{_q(FW_REPLY_BLOCK)},null())'

def _normalize_spl():
    source_class = _case([
        (_any_value('attacker_id', RULES.attacker_ids), '"attacker"'),
        (f'attacker_id={_q(NAT_UNKNOWN)}', _q(NAT_UNKNOWN)),
        (f'attacker_id={_q(UNVERIFIED)}', _q(UNVERIFIED)),
        ('isnull(n_src)', '"unknown"'),
        (_any_value('n_src', RULES.known_hosts), '"known_host"'),
        ('NOT match(n_src,"^[0-9a-fA-F:.]+$")', '"unknown"'),
        (_any_cidr('n_src', RULES.reserved_cidrs), '"internal"'),
    ], '"external"')
    uf_path = (f'((n_src={_q(RULES.victim)} AND n_dst={_q(RULES.siem)}) OR (n_src={_q(RULES.siem)} AND n_dst={_q(RULES.victim)}))'
               ' AND (n_sport="9997" OR n_dport="9997")')
    return (r''' | rex field=_raw "^(?<web_src>\S+)\s"'''
        + f''' | eval n_src=case(index="fiveeyes_fw",fw_src,index="fiveeyes_ids",src_ip,index="fiveeyes_web",web_src), n_dst=case(index="fiveeyes_fw",fw_dst,index="fiveeyes_ids",dest_ip,index="fiveeyes_web",{_q(RULES.victim)})'''
        + ''', n_sport=case(index="fiveeyes_fw",fw_sport,index="fiveeyes_ids",src_port), n_dport=case(index="fiveeyes_fw",fw_dport,index="fiveeyes_ids",dest_port)'''
        + ''', n_proto=case(index="fiveeyes_fw",fw_proto,index="fiveeyes_ids",lower(proto))'''
        + f''', n_iface=case(index="fiveeyes_fw",interface,index="fiveeyes_ids",{_engine_iface_spl()})'''
        + ''', n_action=case(index="fiveeyes_fw",fw_action,index="fiveeyes_ids",ids_action)'''
        + f''' | eval attacker_id={_attacker_spl()} | eval src_class={source_class}'''
        + f''' | eval threat_type=if(index="fiveeyes_ids",{_threat_spl()},null()) | eval severity=if(index="fiveeyes_ids",{_severity_spl()},null())'''
        + f''' | eval system_rule={_system_rule_spl()}'''
        + f''' | eval ids_scope={_ids_scope_spl()}'''
        # The other side of a reply alert, the way the event screens name it: its address and who that address is.
        + f''' | eval ids_peer=if(ids_scope={_q(IDS_SERVER_RESPONSE)},n_dst,null()), ids_peer_id=if(ids_scope={_q(IDS_SERVER_RESPONSE)},{_attacker_spl('n_dst')},null())'''
        # A server's own reply packet blocked on its way out, and who it was going to (rules.yaml reply_block).
        + f''' | eval fw_peer_id=if(index="fiveeyes_fw",{_attacker_spl('n_dst')},null()) | eval fw_scope={_fw_scope_spl()}'''
        + f''' | eval fw_peer=if(fw_scope={_q(FW_REPLY_BLOCK)},n_dst,null()), fw_peer_id=if(fw_scope={_q(FW_REPLY_BLOCK)},fw_peer_id,null())'''
        + f''' | eval to_victim=if({_any_value('n_dst', (RULES.victim, RULES.wan_vip))},1,0)'''
        + f''', target=case(n_dst={_q(RULES.victim)},"victim",n_dst={_q(RULES.wan_vip)},"wan_vip")'''
        + f''', fp=if(index="fiveeyes_ids" AND threat_type="Exploit (CVE)" AND {uf_path},1,0)'''
        + f''', candidate=if(index="fiveeyes_ids" AND gid="120" AND sid="3" AND src_class="external" AND (n_sport="80" OR n_sport="443") AND ({_any_cidr('n_dst', RULES.lab_cidrs)}),1,0)'''
        + ''', parsed=case(index="fiveeyes_fw" AND isnotnull(fw_src),1,index="fiveeyes_ids" AND isnotnull(sid) AND isnotnull(src_ip),1,index="fiveeyes_web" AND isnotnull(http_status),1,true(),0)'''
        + ''', status_class=if(index="fiveeyes_web" AND isnotnull(http_status),substr(http_status,1,1)."xx",null())''')

NORMALIZE = _normalize_spl()
# IDS lines without a SID are engine notices, not detections: SnortStartup/SuricataStartup "START for ..." when pfSense
# starts the engines, Snort's "*** Caught Term-Signal" when it stops (11-12: all 8 SID-less lines of 7 days were such
# notices). They are left out of every count, Top list and alert built on these bases; the data quality panel counts them
# (ids_notice_query). The event screens still list every line.
IDS_NOTICE_OUT = ' | where NOT (index="fiveeyes_ids" AND isnull(sid))'
PARSED_FULL = BASE + SNORT_DEDUP + EXTRACT + IDS_NOTICE_OUT + FW_FIELDS + NORMALIZE
PARSED_IDS = 'search index=fiveeyes_ids' + SNORT_DEDUP + EXTRACT + IDS_NOTICE_OUT + FW_FIELDS + NORMALIZE
PARSED_FW = 'search index=fiveeyes_fw' + EXTRACT + FW_FIELDS + NORMALIZE
PARSED_WEB = 'search ' + INDEX_TERMS['fiveeyes_web'] + EXTRACT + FW_FIELDS + NORMALIZE

# One stats search answers several panels, so a screen needs far fewer searches than panels.
# Every "by" field is null-filled first: stats silently drops rows with a null group field.
CUBES = {
    'cube': dict(base=PARSED_FULL, by='index engine n_iface n_action fw_direction n_src src_class attacker_id threat_type severity system_rule candidate fp status_class parsed to_victim target ids_scope fw_scope'),
    'event_ts': dict(base=PARSED_FULL, by='bucket index engine n_iface n_action system_rule attacker_id threat_type n_src', bucketed=True),
    'ids_ts': dict(base=PARSED_IDS, by='bucket threat_type severity engine n_action attacker_id n_src n_iface candidate', bucketed=True),
    'sid_table': dict(base=PARSED_IDS, by='engine n_iface gid sid signature threat_type severity n_action attacker_id n_src fp candidate ids_scope ids_peer ids_peer_id'),
    'fw_cube': dict(base=PARSED_FW, by='n_iface n_action system_rule n_src src_class attacker_id n_dport n_proto fw_tracker fw_scope fw_peer fw_peer_id'),
    # system_rule: the web screen leaves out web requests that match a system-traffic rule, like every other count (2026-12-03).
    'web_cube': dict(base=PARSED_WEB, by='http_status http_method http_path n_src attacker_id status_class engine n_iface n_action threat_type system_rule'),
    'attacker_profile': dict(base=PARSED_FULL, by='attacker_id n_src index engine gid sid signature threat_type n_action',
                             where='src_class="attacker"', python=lambda r: r.get('src_class') == 'attacker'),
    # engine is in the key so the dashboard can leave Snort out in Python (P7-2, Snort stopped: rules.yaml snort_stopped).
    'attacker_minutes': dict(base=PARSED_FULL, by='bucket attacker_id threat_type index engine', bucketed=True,
                             where=f'src_class="attacker" OR src_class={_q(UNVERIFIED)} OR (index="fiveeyes_ids" AND attacker_id!={_q(NAT_UNKNOWN)})',
                             python=lambda r: r.get('src_class') in ('attacker', UNVERIFIED) or (r.get('index') == 'fiveeyes_ids' and r.get('attacker_id') != NAT_UNKNOWN)),
}
AGGREGATE = 'stats count min(_time) as first_seen max(_time) as last_seen by '

@dataclass(frozen=True)
class Filters:
    """Validated by main.py against allow lists before it reaches here."""
    attacker: str = ''
    iface: str = ''
    engine: str = ''
    action: str = ''
    type: str = ''
    src: str = ''
    dport: int = 0
    exclude_system: bool = False
    # Snort stopped (rules.yaml snort_stopped; Suricata only). The dashboard API leaves Snort alerts out of every count by default
    # (main.view_params); the daily report builds its own Filters without it, so its numbers keep them. Not a user filter:
    # active() ignores it, so the plain event list stays the raw view.
    exclude_snort: bool = False

    def active(self):
        return any((self.attacker, self.iface, self.engine, self.action, self.type, self.src, self.dport, self.exclude_system))

def cube_query(name, span=0, dport=0):
    spec = CUBES[name]
    spl = spec['base']
    if dport:
        spl += f' | where n_dport={_q(int(dport))}'
    if spec.get('where'):
        spl += f' | where {spec["where"]}'
    if spec.get('bucketed'):
        spl += f' | eval bucket=floor(_time/{int(span)})*{int(span)}'
    return f'{spl} | fillnull value="-" {spec["by"]} | {AGGREGATE}{spec["by"]}'

def group_rows(name, rows, span=0):
    """Python equivalent of cube_query for already normalized rows. Used for DEMO data and for parity checks."""
    spec, groups = CUBES[name], {}
    keep = spec.get('python') or (lambda r: True)
    wanted = {'sid_table': 'fiveeyes_ids', 'ids_ts': 'fiveeyes_ids', 'fw_cube': 'fiveeyes_fw', 'web_cube': 'fiveeyes_web'}.get(name)
    fields = spec['by'].split()
    for row in rows:
        if (wanted and row.get('index') != wanted) or not keep(row) or not is_dashboard_row(row) or is_ids_notice(row):
            continue
        epoch = float(row['_time'])
        values = dict(row, bucket=str(int(epoch // span * span)) if span else None)
        key = tuple('-' if values.get(f) in (None, '') else str(values[f]) for f in fields)
        group = groups.setdefault(key, dict(zip(fields, key), count=0, first_seen=epoch, last_seen=epoch))
        group['count'] += 1
        group['first_seen'], group['last_seen'] = min(group['first_seen'], epoch), max(group['last_seen'], epoch)
    return list(groups.values())

def is_dashboard_row(row):
    """Python side of INDEX_TERMS: a web line of another sourcetype is never read."""
    return row.get('index') != 'fiveeyes_web' or row.get('sourcetype') in RULES.web_sourcetypes

def is_ids_notice(row):
    """Python side of IDS_NOTICE_OUT: an IDS line without a SID (engine start or stop notice)."""
    return row.get('index') == 'fiveeyes_ids' and row.get('sid') in (None, '', '-')

def filter_where(filters):
    tests = []
    if filters.attacker:
        tests.append(_any_value('attacker_id', (OTHER, UNVERIFIED)) if filters.attacker == OTHER else f'attacker_id={_q(filters.attacker)}')
    for field, value in (('n_iface', filters.iface), ('engine', filters.engine), ('n_action', filters.action),
                         ('threat_type', filters.type), ('n_src', filters.src)):
        if value:
            tests.append(f'{field}={_q(value)}')
    if filters.dport:
        tests.append(f'n_dport={_q(int(filters.dport))}')
    if filters.exclude_system:
        tests.append('isnull(system_rule)')
    return ' | where ' + ' AND '.join(tests) if tests else ''

# The event list and the attack feed are dashboard searches only (the daily report never runs them), so they leave Snort
# out in SPL (Suricata only since rules.yaml snort_stopped); the lines stay in Splunk. engine is null outside the IDS index, so a plain
# engine!="snort" would drop every firewall and web line.
SNORT_OUT = ' | where coalesce(engine,"-")!="snort"'

EVENT_TABLE = 'epoch index host sourcetype _raw interface fw_action fw_direction engine ids_action gid sid rev signature classification priority proto src_ip src_port dest_ip dest_port http_method http_path http_status'
PARSED_TABLE = ' n_src n_dst n_sport n_dport n_proto n_iface n_action attacker_id src_class threat_type severity system_rule candidate fp fw_tracker fw_ipver target fw_scope fw_peer_id'

# Same rule as analytics.is_attack_related.
ATTACK_RELATED = (' | where index="fiveeyes_ids" OR ((src_class="attacker" OR src_class="external") AND candidate=0 AND isnotnull(n_src)'
                  ' AND (index="fiveeyes_web" OR (index="fiveeyes_fw" AND to_victim=1 AND fw_direction="in")))')

def event_query(source, term, limit, offset, filters=None, parsed=False, attack_only=False, keep_snort=False, base=None):
    # base: a search head that already chose the rows (the event list's AI condition, queries_ml.suspect_web_base).
    base = base or (BASE if source == 'all' else 'search ' + INDEX_TERMS[source])
    # Literal match: split() takes a plain delimiter, so a JSON-quoted term cannot add SPL commands, wildcards or regex.
    # Splunk has no strpos(); it evaluates to null and silently matches nothing.
    if term:
        base += ' | where mvcount(split(lower(_raw),lower(' + json.dumps(term, ensure_ascii=False) + ')))>1'
    extra = table = ''
    if parsed or attack_only or (filters and filters.active()):
        extra, table = FW_FIELDS + NORMALIZE + (filter_where(filters) if filters else '') + (ATTACK_RELATED if attack_only else ''), PARSED_TABLE
    return (base + SNORT_DEDUP + EXTRACT + extra + ('' if keep_snort else SNORT_OUT) + f' | sort 0 -_time | head {offset + limit + 1}'
            + f' | streamstats count as row | where row>{offset}'
            + ' | eval epoch=_time | table ' + EVENT_TABLE + table)

FEED_LIMIT = 20

def feed_query(filters, keep_snort=False):
    return (PARSED_IDS + filter_where(filters) + ('' if keep_snort else SNORT_OUT) + f' | sort 0 -_time | head {FEED_LIMIT}'
            + ' | eval epoch=_time | table ' + EVENT_TABLE + PARSED_TABLE)

NAT_ROW_LIMIT = 5000

def nat_rows_query():
    """Alert rows for the NAT estimate; dedup first so a duplicate Snort line cannot look like a second candidate."""
    return ('search index=fiveeyes_ids' + SNORT_DEDUP + EXTRACT
            + f' | sort 0 -_time | head {NAT_ROW_LIMIT + 1} | eval epoch=_time | table epoch engine gid sid src_ip src_port dest_ip dest_port')

def evidence_query(keys):
    """One search for a whole ticket's evidence. keys are (index, second, sha256) already validated by the caller.

    Each clause reads only its own second, so far-apart events do not scan everything between them. Identical lines
    in one second are one snapshot with a count; a Snort line sent twice by pfSense still counts once.
    """
    clauses = ' OR '.join(f'({INDEX_TERMS[index]} earliest={second} latest={second + 1})' for index, second in sorted({(i, s) for i, s, _ in keys}))
    hashes = ' OR '.join(f'evidence_sha="{sha}"' for sha in sorted({h for _, _, h in keys}))
    return (f'search {clauses} | eval evidence_sha=sha256(_raw), evidence_sec=floor(_time) | where {hashes}'
            ' | eval snort_dedup_key=if(sourcetype="snort:syslog",evidence_sec."|".evidence_sha,null()) | dedup snort_dedup_key keepempty=true'
            + EXTRACT + FW_FIELDS + NORMALIZE
            + ' | eventstats count as occurrences by index evidence_sec evidence_sha | dedup index evidence_sec evidence_sha'
            + f' | head {len(keys) + 1} | eval epoch=_time | table ' + EVENT_TABLE + PARSED_TABLE + ' evidence_sha occurrences')

def ids_notice_query():
    """IDS engine notices (lines without a SID) left out of the counts, by sourcetype, for the data quality panel."""
    return ('search index=fiveeyes_ids' + SNORT_DEDUP + EXTRACT + ' | where isnull(sid)'
            ' | stats count min(_time) as first_seen max(_time) as last_seen by sourcetype')

def web_excluded_query():
    """Web index lines the dashboard leaves out, by sourcetype: shown on the data quality panel so nothing is dropped silently."""
    return f'search index=fiveeyes_web NOT {WEB_SOURCETYPES} | stats count min(_time) as first_seen max(_time) as last_seen by sourcetype'

def world_query():
    world, cidrs = RULES.world, RULES.reserved_cidrs
    ip = world['src_field']
    return (f'search index={world["index"]} | eval geo_ip={ip} | where match(geo_ip,"^[0-9a-fA-F:.]+$") AND NOT ({_any_cidr("geo_ip", cidrs)})'
            ' | iplocation geo_ip | where isnotnull(lat) AND isnotnull(lon) | stats count max(_time) as last_seen by geo_ip Country lat lon | sort 0 -count | head 200')

# Real-time alerts (P7-1 stage 4). One search per poll, run by the backend poller only (alerts.py), never by a browser.
ALERT_ROW_LIMIT = 500

def alert_query(index_earliest, index_latest):
    """Suricata Priority 1 and 2 alerts indexed in [index_earliest, index_latest], grouped by (SID, source, minute).

    The phrase filter cuts rows before the rex (checked equal to the priority test, measurement M2, 11-12). The common
    rules apply: reply and outside-lab alerts (ids_scope) and system traffic are left out. Newest minutes first, so a
    flood loses its oldest rows; 501 rows tell the poller that it was cut. The event time range is the caller's
    earliest/latest (the checkpoint less the late-arrival allowance), so Splunk reads few buckets.
    """
    return ('search index=fiveeyes_ids sourcetype="suricata:syslog" ("Priority: 1" OR "Priority: 2")'
            f' _index_earliest={int(index_earliest)} _index_latest={int(index_latest)}'
            + EXTRACT + FW_FIELDS + NORMALIZE
            + ' | where engine="suricata" AND (priority="1" OR priority="2") AND isnull(ids_scope) AND isnull(system_rule)'
            + ' | eval minute=floor(_time/60)*60, sid_label=if(gid="1",sid,gid.":".sid)'
            + ' | stats count min(_time) as first_seen max(_time) as last_seen'
              ' latest(_raw) as sample_raw latest(_time) as sample_time latest(src_port) as src_port dc(src_port) as src_ports'
              ' latest(n_dst) as dest_ip latest(dest_port) as dest_port'
              ' count(eval(ids_action="Drop")) as drop_n count(eval(ids_action="wDrop")) as wdrop_n'
              ' count(eval(ids_action="alert")) as alert_n'
              ' latest(gid) as gid latest(sid) as sid latest(signature) as signature latest(priority) as priority'
              ' latest(severity) as severity latest(threat_type) as threat_type max(fp) as fp latest(attacker_id) as attacker_id'
              ' by sid_label n_src minute'
            + f' | sort 0 -minute | head {ALERT_ROW_LIMIT + 1}')
