"""Loads backend/config/*.yaml, validates it, and applies the rules to one event in Python.

queries.py compiles the same rules to SPL. The Python side is used for DEMO data and to check SPL parity in tests.
"""
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

KST = timezone(timedelta(hours=9))
CONFIG_DIR = Path(__file__).resolve().parents[1] / 'config'
ID_RE = re.compile(r'^[a-z][a-z0-9_-]*$')
INDEX_RE = re.compile(r'^[a-z][a-z0-9_]*$')
IP_LIKE = re.compile(r'^[0-9a-fA-F:.]+$')
SOURCETYPE_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_:.-]{0,63}$')
METHOD_RE = re.compile(r'^[A-Z]{1,16}$')
WEB_PATH_MAX = 200
# What a system-traffic rule on web requests (one with method or path) may not use: a web line has none of these.
FW_ONLY_KEYS = ('dst', 'any', 'dst_not', 'dport', 'proto', 'dir', 'action')
TRACKER_RE = re.compile(r'^\d{1,20}$')
RULE_NAME_MAX = 80
FILTERLOG = re.compile(r'filterlog(?:\[\d+\])?:\s*([^\r\n\x00]*)')
NAT_UNKNOWN, UNVERIFIED, OTHER = 'nat_unknown', 'unverified_internal', 'other'
# IDS alert scope (ids_scope). outside: neither side is the Victim or the WAN address, such as Artex talking to an HTTP server
# outside the lab. server_response: raised on the Victim's or the WAN address's own reply. Anything else has no scope.
IDS_OUTSIDE, IDS_SERVER_RESPONSE = 'outside', 'server_response'
# Firewall event scope (fw_scope). reply_block: a server's own reply packet blocked on its way out (rules.yaml reply_block).
FW_REPLY_BLOCK = 'reply_block'
REPLY_BLOCK_DESTINATIONS = ('attacker', 'outside_lab')
TCP_FLAG_LETTERS = 'SAFRPUEW'
REPORT_SECTIONS = ('fw',)


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Attacker:
    id: str
    name: str
    ip: str
    mode: str
    label: str
    past_ips: tuple = ()  # ((ip, until_epoch, note), ...)


@dataclass(frozen=True)
class SystemRule:
    id: str
    label: str
    src: tuple = ()
    dst: tuple = ()
    any: tuple = ()
    dst_not: tuple = ()
    dport: tuple = ()
    proto: tuple = ()
    dir: tuple = ()
    action: tuple = ()
    method: tuple = ()  # web requests: the request line's method, e.g. ('OPTIONS',)
    path: tuple = ()    # web requests: the request line's path, whole, e.g. ('*',)

    @property
    def web(self):
        """A rule on web requests (method, path) and not on firewall events."""
        return bool(self.method or self.path)


@dataclass(frozen=True)
class ThreatType:
    name: str
    regex: str
    default_severity: str


@dataclass(frozen=True)
class ThreatGroup:
    id: str
    label: str
    color: str
    types: tuple


@dataclass(frozen=True)
class QualityPeriod:
    id: str
    section: str
    dates: tuple  # ('YYYY-MM-DD', ...)
    text: str


@dataclass(frozen=True)
class AnomalyPeriod:
    """A known stretch when the logs held traffic that is not an attack (rules.yaml anomaly_periods). The dashboard shades it on
    its time charts and names it on the data quality line; no count changes."""
    id: str
    label: str
    start: int  # epoch seconds
    end: int
    text: str


@dataclass(frozen=True)
class ReplyBlock:
    interface: str
    direction: str
    action: str
    proto: str
    sources: tuple
    source_ports: tuple  # ('80', '443')
    no_tcp_flags: tuple  # ('S',)
    destinations: tuple  # subset of REPLY_BLOCK_DESTINATIONS


@dataclass(frozen=True)
class DailyReport:
    gap_bucket_seconds: int
    gap_min_buckets: int
    compare_min_count: int
    quality_periods: tuple


@dataclass(frozen=True)
class TicketRules:
    mdr_similar_days: int  # D8: how far back the same host + detection name counts as a possible duplicate


@dataclass(frozen=True)
class MlRules:
    """AI web risk display (real-time link stage 2). Off by default; a missing rules.yaml ml block means off."""
    enabled: bool = False
    schema: str = 'fe-ml-webrisk/1'
    model_sha256: str = None  # 64 lowercase hex; required when enabled
    threshold: int = 38
    reference_min: int = 30
    pairing: str = 'source'
    pair_seconds: int = 60
    settle_seconds: int = 30
    pending_seconds: int = 300
    coverage_start: int = None  # epoch seconds of the scorer's T0; required when enabled


@dataclass(frozen=True)
class Rules:
    attackers: tuple
    known_hosts: dict
    nat_unknown_ips: tuple
    wan_vip: str
    victim: str
    siem: str
    interfaces: dict
    engine_interfaces: dict
    services: dict
    actions: dict
    reserved_cidrs: tuple
    lab_cidrs: tuple
    system_traffic: tuple
    threat_types: tuple
    threat_groups: tuple
    other_threat_type: str
    other_default_severity: str
    priority_severity: dict
    priority_other_severity: str
    world: dict = field(default_factory=dict)
    response_ports: tuple = ()
    response_signatures: tuple = ()
    web_sourcetypes: tuple = ()
    daily_report: DailyReport = None
    reply_block: ReplyBlock = None
    anomaly_periods: tuple = ()
    snort_stopped: int = None  # epoch seconds; the dashboard leaves Snort alerts out (Suricata only from then on)
    tickets: TicketRules = None
    ml: MlRules = None
    fw_rule_names: dict = field(default_factory=dict)  # {tracker: name}; the firewall screen's rule names
    fw_rule_descriptions: dict = field(default_factory=dict)  # {tracker: pfSense's own text for the rule}; the name's tooltip

    @property
    def attacker_ids(self):
        return tuple(a.id for a in self.attackers)

    @property
    def threat_names(self):
        return tuple(t.name for t in self.threat_types) + (self.other_threat_type,)

    def attacker(self, attacker_id):
        return next((a for a in self.attackers if a.id == attacker_id), None)

    def group_of(self, threat_type):
        return next((g for g in self.threat_groups if threat_type in g.types), None)


def _ip(value):
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError as exc:
        raise ConfigError(f'invalid IP in config: {value}') from exc


def _cidrs(values):
    try:
        return tuple(str(ipaddress.ip_network(str(v), strict=True)) for v in values)
    except ValueError as exc:
        raise ConfigError(f'invalid CIDR in config: {values}') from exc


def _read(directory, name):
    try:
        with open(directory / name, encoding='utf-8') as handle:
            data = yaml.safe_load(handle)
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f'cannot read config {name}: {type(exc).__name__}') from exc
    if not isinstance(data, dict):
        raise ConfigError(f'config {name} must be a mapping')
    return data


def _attacker(raw):
    if not ID_RE.match(str(raw['id'])):
        raise ConfigError(f'invalid attacker id: {raw["id"]}')
    past = []
    for item in raw.get('past_ips') or ():
        until = datetime.fromisoformat(item['until'])
        if until.tzinfo is None:
            raise ConfigError('past_ips.until needs a UTC offset')
        past.append((_ip(item['ip']), int(until.timestamp()), str(item.get('note', ''))))
    return Attacker(raw['id'], str(raw['name']), _ip(raw['ip']), str(raw['mode']), str(raw['label']), tuple(past))


def _system_rule(raw):
    ports = tuple(int(p) for p in raw.get('dport') or ())
    if not all(0 < p < 65536 for p in ports):
        raise ConfigError(f'invalid port in system rule {raw.get("id")}')
    if not ID_RE.match(str(raw['id'])):
        raise ConfigError(f'invalid system rule id: {raw["id"]}')
    words = tuple(str(p).lower() for p in raw.get('proto') or ()) , tuple(str(d).lower() for d in raw.get('dir') or ()), tuple(str(a).lower() for a in raw.get('action') or ())
    if not all(w.isalpha() for group in words for w in group):
        raise ConfigError(f'invalid proto, dir or action in system rule {raw["id"]}')
    methods, paths = tuple(str(m) for m in raw.get('method') or ()), tuple(str(p) for p in raw.get('path') or ())
    if methods or paths:
        if not all(METHOD_RE.match(m) for m in methods) or not all(p and len(p) <= WEB_PATH_MAX and not any(c.isspace() for c in p) for p in paths):
            raise ConfigError(f'invalid method or path in system rule {raw["id"]}')
        if any(raw.get(key) for key in FW_ONLY_KEYS):
            raise ConfigError(f'system rule {raw["id"]} reads web requests (method, path): it may only add src')
    return SystemRule(raw['id'], str(raw['label']), _cidrs(raw.get('src') or ()), _cidrs(raw.get('dst') or ()),
                      _cidrs(raw.get('any') or ()), _cidrs(raw.get('dst_not') or ()), ports, words[0], words[1], words[2], methods, paths)


def _threat_type(raw):
    regex = '(?i)' + '|'.join(f'(?:{p})' for p in raw['patterns'])
    try:
        re.compile(regex)
    except re.error as exc:
        raise ConfigError(f'invalid threat pattern in {raw.get("name")}') from exc
    return ThreatType(str(raw['name']), regex, str(raw['default_severity']))


def _threat_groups(raw, names):
    groups = []
    for item in raw:
        if not ID_RE.match(str(item['id'])) or not re.match(r'^#[0-9A-Fa-f]{6}$', str(item['color'])):
            raise ConfigError(f'invalid threat group: {item.get("id")}')
        groups.append(ThreatGroup(item['id'], str(item['label']), item['color'], tuple(str(t) for t in item['types'])))
    assigned = [t for g in groups for t in g.types]
    if sorted(assigned) != sorted(names):
        raise ConfigError('every threat type must belong to exactly one threat group')
    return tuple(groups)


def _web_sourcetypes(values):
    names = tuple(str(v) for v in values or ())
    if not names or not all(SOURCETYPE_RE.match(n) for n in names):
        raise ConfigError('web_sourcetypes must list at least one plain sourcetype name')
    return names


def _rule_names(raw):
    """rules.yaml firewall_rule_names: {tracker: name} or {tracker: {name, description}}. Returns (names, descriptions), each by
    tracker. An empty value is a tracker without that text yet, the same as one not listed."""
    if raw is not None and not isinstance(raw, dict):
        raise ConfigError('firewall_rule_names must be a mapping of tracker id to name')
    names, descriptions = {}, {}
    for tracker, value in (raw or {}).items():
        if isinstance(value, dict) and set(value) - {'name', 'description'}:
            raise ConfigError(f'firewall rule {tracker} may only have name and description')
        name, description = (value.get('name'), value.get('description')) if isinstance(value, dict) else (value, None)
        if not TRACKER_RE.match(str(tracker)) or isinstance(name, (dict, list)) or isinstance(description, (dict, list)):
            raise ConfigError(f'invalid firewall rule name for tracker {tracker}')
        for found, item in ((names, name), (descriptions, description)):
            text = '' if item is None else str(item).strip()
            if len(text) > RULE_NAME_MAX:
                raise ConfigError(f'firewall rule text too long for tracker {tracker}')
            if text:
                found[str(tracker)] = text
    return names, descriptions


def _daily_report(raw):
    bucket, run, minimum = int(raw['gap_bucket_seconds']), int(raw['gap_min_buckets']), int(raw['compare_min_count'])
    # A bucket must divide an hour, so every KST day starts on a bucket edge.
    if not (60 <= bucket <= 3600 and 3600 % bucket == 0) or run < 1 or minimum < 1:
        raise ConfigError('invalid daily_report gap or comparison values')
    periods = []
    for item in raw.get('quality_periods') or ():
        days = tuple(date.fromisoformat(str(d)).isoformat() for d in item['dates'])
        if not ID_RE.match(str(item['id'])) or item['section'] not in REPORT_SECTIONS or not days or not str(item['text']).strip():
            raise ConfigError(f'invalid daily_report quality period: {item.get("id")}')
        periods.append(QualityPeriod(str(item['id']), str(item['section']), days, str(item['text']).strip()))
    return DailyReport(bucket, run, minimum, tuple(periods))


def _tickets(raw):
    days = raw['mdr_similar_days']
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 30:
        raise ConfigError('tickets.mdr_similar_days must be a whole number of days from 1 to 30')
    return TicketRules(days)


ML_PAIRINGS = ('source',)
ML_SCHEMA_RE = re.compile(r'^[a-z0-9-]{1,40}/\d{1,4}$')
SHA256_RE = re.compile(r'^[0-9a-f]{64}$')


def _whole(value, low, high, name):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ConfigError(f'ml.{name} must be a whole number from {low} to {high}')
    return value


def _ml(raw):
    if raw is None:
        return MlRules()
    if not isinstance(raw.get('enabled'), bool):
        raise ConfigError('ml.enabled must be true or false')
    schema, model = str(raw.get('schema') or ''), raw.get('model_sha256')
    if not ML_SCHEMA_RE.match(schema):
        raise ConfigError('ml.schema must look like fe-ml-webrisk/1')
    if model is not None and not SHA256_RE.match(str(model)):
        raise ConfigError('ml.model_sha256 must be 64 lowercase hex characters or null')
    threshold = _whole(raw.get('threshold'), 1, 100, 'threshold')
    reference = _whole(raw.get('reference_min'), 0, threshold - 1, 'reference_min')
    if raw.get('pairing') not in ML_PAIRINGS:
        raise ConfigError(f'ml.pairing must be one of {", ".join(ML_PAIRINGS)}')
    pair = _whole(raw.get('pair_seconds'), 1, 600, 'pair_seconds')
    settle = _whole(raw.get('settle_seconds'), 0, 600, 'settle_seconds')
    pending = _whole(raw.get('pending_seconds'), 60, 3600, 'pending_seconds')
    coverage = None if raw.get('coverage_start') is None else _instant(raw['coverage_start'])
    if raw['enabled'] and (model is None or coverage is None):
        raise ConfigError('ml.enabled needs model_sha256 and coverage_start from the stage 1 install')
    return MlRules(raw['enabled'], schema, None if model is None else str(model), threshold, reference, raw['pairing'],
                   pair, settle, pending, coverage)


def _instant(value):
    """An ISO time from the config (a YAML timestamp or a string); one without an offset is read as KST. Epoch seconds."""
    parsed = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    return int((parsed if parsed.tzinfo else parsed.replace(tzinfo=KST)).timestamp())


def _anomaly_periods(raw):
    periods = []
    for item in raw or ():
        start, end = _instant(item['start']), _instant(item['end'])
        label, text = str(item['label']).strip(), str(item['text']).strip()
        if not ID_RE.match(str(item['id'])) or start >= end or not label or not text:
            raise ConfigError(f'invalid anomaly period: {item.get("id")}')
        periods.append(AnomalyPeriod(str(item['id']), label, start, end, text))
    return tuple(periods)


def _reply_block(raw, interfaces, actions, attackers):
    sources = tuple(_ip(x) for x in raw['sources'])
    ports = tuple(int(p) for p in raw['source_ports'])
    flags = tuple(str(f) for f in raw.get('no_tcp_flags') or ())
    destinations = tuple(str(d) for d in raw['destinations'])
    item = ReplyBlock(str(raw['interface']), str(raw['direction']).lower(), str(raw['action']), str(raw['proto']).lower(),
                      sources, tuple(str(p) for p in ports), flags, destinations)
    if item.interface not in interfaces or item.direction not in ('in', 'out') or item.action not in actions or item.proto not in ('tcp', 'udp'):
        raise ConfigError('invalid reply_block interface, direction, action or proto')
    if not sources or not ports or not all(0 < p < 65536 for p in ports):
        raise ConfigError('reply_block needs sources and source ports')
    if not all(len(f) == 1 and f in TCP_FLAG_LETTERS for f in flags) or (flags and item.proto != 'tcp'):
        raise ConfigError('reply_block no_tcp_flags must be single TCP flag letters and needs proto tcp')
    if not destinations or not set(destinations) <= set(REPLY_BLOCK_DESTINATIONS):
        raise ConfigError(f'reply_block destinations must be some of {", ".join(REPLY_BLOCK_DESTINATIONS)}')
    # The scope never covers an attacker's own events.
    attacker_ips = {a.ip for a in attackers} | {p[0] for a in attackers for p in a.past_ips}
    if attacker_ips & set(sources):
        raise ConfigError('reply_block sources may not list an attacker address')
    return item


def _lab(world):
    lab = world.get('lab') or {}
    if not (-90 <= float(lab['lat']) <= 90 and -180 <= float(lab['lon']) <= 180):
        raise ConfigError('invalid lab coordinates')
    return world


def load_rules(directory=CONFIG_DIR):
    people, rules = _read(directory, 'attackers.yaml'), _read(directory, 'rules.yaml')
    try:
        attackers = tuple(_attacker(a) for a in people['attackers'])
        hosts = {_ip(h['ip']): str(h['label']) for h in people.get('known_hosts') or ()}
        nat = tuple(_ip(h['ip']) for h in people.get('known_hosts') or () if h.get('nat_unknown'))
        net = people['network']
        world = _lab(dict(rules.get('world') or {}))
        threats = tuple(_threat_type(t) for t in rules['threat_types'])
        rule_names, rule_descriptions = _rule_names(rules.get('firewall_rule_names'))
        if not INDEX_RE.match(str(world.get('index', ''))) or not INDEX_RE.match(str(world.get('src_field', ''))):
            raise ConfigError('invalid world index or src_field')
        parsed = Rules(
            attackers=attackers, known_hosts=hosts, nat_unknown_ips=nat,
            wan_vip=_ip(net['wan_vip']), victim=_ip(net['victim']), siem=_ip(net['siem']),
            interfaces={str(k): str(v) for k, v in rules['interfaces'].items()},
            engine_interfaces={str(k): str(v) for k, v in rules['engine_interfaces'].items()},
            services={int(k): str(v) for k, v in rules['services'].items()},
            actions={str(k): dict(v) for k, v in rules['actions'].items()},
            reserved_cidrs=_cidrs(rules['reserved_cidrs']), lab_cidrs=_cidrs(rules['lab_cidrs']),
            system_traffic=tuple(_system_rule(r) for r in rules['system_traffic']),
            threat_types=threats,
            threat_groups=_threat_groups(rules['threat_groups'], [t.name for t in threats] + [str(rules['other_threat_type'])]),
            other_threat_type=str(rules['other_threat_type']), other_default_severity=str(rules['other_default_severity']),
            priority_severity={str(k): str(v) for k, v in rules['priority_severity'].items()},
            priority_other_severity=str(rules['priority_other_severity']), world=world,
            response_ports=tuple(str(int(p)) for p in rules['response_direction']['source_ports']),
            response_signatures=tuple(re.compile(str(x)) for x in rules['response_direction']['signatures']),
            web_sourcetypes=_web_sourcetypes(rules['web_sourcetypes']),
            daily_report=_daily_report(rules['daily_report']),
            reply_block=_reply_block(rules['reply_block'], rules['interfaces'], rules['actions'], attackers),
            anomaly_periods=_anomaly_periods(rules.get('anomaly_periods')),
            snort_stopped=_instant(rules['snort_stopped']) if rules.get('snort_stopped') else None,
            tickets=_tickets(rules['tickets']), ml=_ml(rules.get('ml')), fw_rule_names=rule_names, fw_rule_descriptions=rule_descriptions)
    except (KeyError, TypeError, ValueError, AttributeError, re.error) as exc:
        raise ConfigError(f'invalid dashboard config: {type(exc).__name__}: {exc}') from exc
    ids = [a.id for a in attackers]
    if len(set(ids)) != len(ids) or {NAT_UNKNOWN, UNVERIFIED, OTHER} & set(ids):
        raise ConfigError('attacker ids must be unique and not reserved')
    return parsed


RULES = load_rules()


def _in_any(ip, cidrs):
    try:
        address = ipaddress.ip_address(ip)
    except (TypeError, ValueError):
        return False
    return any(address in ipaddress.ip_network(c) for c in cidrs)


def parse_filterlog(raw):
    """Fields of one filterlog line by its documented CSV position. None when the line is not filterlog."""
    match = FILTERLOG.search(raw or '')
    if not match:
        return None
    p = match.group(1).split(',')
    at = lambda i: p[i] if i < len(p) else None
    ver = at(8)
    offsets = {'4': (16, 18, 19, 20, 21, 23), '6': (12, 15, 16, 17, 18, 20)}.get(ver)
    proto = src = dst = sport = dport = flags = None
    if offsets:
        proto = (at(offsets[0]) or '').lower() or None
        src, dst = at(offsets[1]), at(offsets[2])
        if proto in ('tcp', 'udp'):
            sport, dport = at(offsets[3]), at(offsets[4])
            sport = sport if sport and sport.isdigit() else None
            dport = dport if dport and dport.isdigit() else None
        if proto == 'tcp':
            flags = at(offsets[5]) or None
    return dict(tracker=at(3), iface=at(4), action=at(6), direction=at(7), ipver=ver, proto=proto, src=src, dst=dst, sport=sport, dport=dport,
                tcpflags=flags)


def service_name(port):
    try:
        return RULES.services.get(int(port))
    except (TypeError, ValueError):
        return None


def classify_threat(signature):
    for threat in RULES.threat_types:
        if re.search(threat.regex, signature or ''):
            return threat.name
    return RULES.other_threat_type


def severity_of(priority, threat_type):
    if priority not in (None, ''):
        return RULES.priority_severity.get(str(priority), RULES.priority_other_severity)
    for threat in RULES.threat_types:
        if threat.name == threat_type:
            return threat.default_severity
    return RULES.other_default_severity


def classify_source(ip, epoch):
    """(attacker_id, src_class) for a source address at a point in time. A past address counts only until its end."""
    for attacker in RULES.attackers:
        if ip == attacker.ip:
            return attacker.id, 'attacker'
        for past_ip, until, _ in attacker.past_ips:
            if ip == past_ip:
                return (attacker.id, 'attacker') if float(epoch) <= until else (UNVERIFIED, UNVERIFIED)
    if ip in RULES.nat_unknown_ips:
        return NAT_UNKNOWN, NAT_UNKNOWN
    if not ip:
        return OTHER, 'unknown'
    if ip in RULES.known_hosts:
        return OTHER, 'known_host'
    if not IP_LIKE.match(ip):
        return OTHER, 'unknown'
    return OTHER, 'internal' if _in_any(ip, RULES.reserved_cidrs) else 'external'


def all_attacker_ips():
    return tuple(a.ip for a in RULES.attackers) + tuple(p[0] for a in RULES.attackers for p in a.past_ips)


def system_rule_of(src, dst, dport, proto, direction, action=None):
    """Id of the first matching system-traffic rule. A rule never hides an event that involves an attacker address."""
    attackers = all_attacker_ips()
    if src in attackers or dst in attackers:
        return None
    for rule in RULES.system_traffic:
        if rule.web:
            continue
        if rule.src and not _in_any(src, rule.src):
            continue
        if rule.dst and not _in_any(dst, rule.dst):
            continue
        if rule.any and not (_in_any(src, rule.any) or _in_any(dst, rule.any)):
            continue
        if rule.dst_not and _in_any(dst, rule.dst_not):
            continue
        if rule.dport and str(dport) not in {str(p) for p in rule.dport}:
            continue
        if rule.proto and proto not in rule.proto:
            continue
        if rule.dir and direction not in rule.dir:
            continue
        if rule.action and action not in rule.action:
            continue
        return rule.id
    return None


def web_system_rule_of(src, method, path):
    """Id of the first matching system-traffic rule on a web request (a rule with method or path). Never for an attacker address."""
    if src in all_attacker_ips():
        return None
    for rule in RULES.system_traffic:
        if not rule.web:
            continue
        if rule.src and not _in_any(src, rule.src):
            continue
        if rule.method and method not in rule.method:
            continue
        if rule.path and path not in rule.path:
            continue
        return rule.id
    return None


def is_response_direction(src, dst, sport, signature, attacker_id):
    """An IDS alert raised on a server's reply, so the recorded source is the server and the other side is the actor. Never for a known attacker's own address."""
    if RULES.attacker(attacker_id) or not dst:
        return False
    if str(sport) in RULES.response_ports and _in_any(dst, RULES.lab_cidrs):
        return True
    return any(p.search(signature or '') for p in RULES.response_signatures)


def ids_scope_of(src, dst, sport, signature, attacker_id):
    """IDS_OUTSIDE, IDS_SERVER_RESPONSE or None for one parsed IDS alert. Same rule as the ids_scope field in queries.NORMALIZE."""
    ends = (RULES.victim, RULES.wan_vip)
    if not src or not dst:
        return None
    if src not in ends and dst not in ends:
        return IDS_OUTSIDE
    if src in ends and is_response_direction(src, dst, sport, signature, attacker_id):
        return IDS_SERVER_RESPONSE
    return None


def fw_scope_of(fw, epoch):
    """FW_REPLY_BLOCK or None for one parsed filterlog line (parse_filterlog). Same rule as the fw_scope field in queries.NORMALIZE."""
    rule, fw = RULES.reply_block, fw or {}
    src, dst, flags = fw.get('src'), fw.get('dst'), fw.get('tcpflags')
    if not rule or not src or not dst or not IP_LIKE.match(dst) or src in all_attacker_ips():
        return None
    if (fw.get('iface'), (fw.get('direction') or '').lower(), (fw.get('action') or '').lower(), fw.get('proto')) != (rule.interface, rule.direction, rule.action, rule.proto):
        return None
    if src not in rule.sources or str(fw.get('sport')) not in rule.source_ports:
        return None
    if rule.no_tcp_flags and (not flags or any(f in flags for f in rule.no_tcp_flags)):
        return None
    to_attacker = 'attacker' in rule.destinations and RULES.attacker(classify_source(dst, epoch)[0]) is not None
    outside = 'outside_lab' in rule.destinations and not _in_any(dst, RULES.lab_cidrs)
    return FW_REPLY_BLOCK if to_attacker or outside else None


def normalize(row):
    """Python equivalent of queries.NORMALIZE for one event that already has the EXTRACT fields."""
    index, epoch = row.get('index'), float(row.get('_time') or 0)
    out = dict(row)
    src = dst = sport = dport = proto = iface = action = direction = rule = threat = severity = fw_scope = None
    parsed = 0
    if index == 'fiveeyes_fw':
        fw = parse_filterlog(row.get('_raw')) or {}
        src, dst, sport, dport, proto = fw.get('src'), fw.get('dst'), fw.get('sport'), fw.get('dport'), fw.get('proto')
        iface, action, direction = fw.get('iface'), (fw.get('action') or '').lower() or None, fw.get('direction')
        out.update(fw_tracker=fw.get('tracker'), fw_ipver=fw.get('ipver'), fw_direction=direction, fw_tcpflags=fw.get('tcpflags'))
        fw_scope = fw_scope_of(fw, epoch)
        rule = system_rule_of(src, dst, dport, proto, direction, action)
        parsed = 1 if src else 0
    elif index == 'fiveeyes_ids':
        src, dst, sport, dport = row.get('src_ip'), row.get('dest_ip'), row.get('src_port'), row.get('dest_port')
        proto = (row.get('proto') or '').lower() or None
        iface = RULES.engine_interfaces.get(row.get('engine'))
        action = row.get('ids_action')
        threat = classify_threat(row.get('signature'))
        severity = severity_of(row.get('priority'), threat)
        parsed = 1 if row.get('sid') and src else 0
    elif index == 'fiveeyes_web':
        first = (row.get('_raw') or '').split(' ', 1)[0]
        src, dst = first or None, RULES.victim
        rule = web_system_rule_of(src, row.get('http_method'), row.get('http_path'))
        parsed = 1 if row.get('http_status') else 0
    attacker_id, src_class = classify_source(src, epoch)
    scope = ids_scope_of(src, dst, sport, row.get('signature'), attacker_id) if index == 'fiveeyes_ids' else None
    uf_path = {src, dst} == {RULES.victim, RULES.siem} and '9997' in (str(sport), str(dport))
    out.update(n_src=src, n_dst=dst, n_sport=sport, n_dport=dport, n_proto=proto, n_iface=iface, n_action=action,
               attacker_id=attacker_id, src_class=src_class, threat_type=threat, severity=severity, system_rule=rule, parsed=parsed,
               to_victim=1 if dst in (RULES.victim, RULES.wan_vip) else 0,
               target='victim' if dst == RULES.victim else 'wan_vip' if dst == RULES.wan_vip else None,
               fp=1 if index == 'fiveeyes_ids' and threat == 'Exploit (CVE)' and uf_path else 0,
               candidate=1 if (index == 'fiveeyes_ids' and row.get('gid') == '120' and row.get('sid') == '3' and src_class == 'external'
                               and str(sport) in ('80', '443') and _in_any(dst, RULES.lab_cidrs)) else 0,
               status_class=(str(row['http_status'])[0] + 'xx') if index == 'fiveeyes_web' and row.get('http_status') else None,
               ids_scope=scope, ids_peer=dst if scope == IDS_SERVER_RESPONSE else None,
               ids_peer_id=classify_source(dst, epoch)[0] if scope == IDS_SERVER_RESPONSE else None,
               fw_scope=fw_scope, fw_peer=dst if fw_scope else None, fw_peer_id=classify_source(dst, epoch)[0] if fw_scope else None)
    return out
