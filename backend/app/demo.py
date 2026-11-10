from collections import Counter
from datetime import datetime, timedelta, timezone
from .main import SECONDS
from .queries import CROSS_WINDOW_SECONDS, CUBES, group_rows
from .settings_rules import normalize

KST = timezone(timedelta(hours=9))
RULES = [
    ('1', '1000101', '5', 'CUSTOM WEB SQLi - OR/AND tautology', 'Web Application Attack', '1'),
    ('1', '1000201', '3', 'CUSTOM WEB XSS - script tag', 'Web Application Attack', '1'),
    ('1', '1000603', '1', 'CUSTOM SCAN SYN scan', 'Attempted Information Leak', '2'),
]
SNORT_PREPROCESSOR = ('120', '3', '1', '(http_inspect) NO CONTENT-LENGTH OR TRANSFER-ENCODING IN HTTP RESPONSE', 'Unknown Traffic', '3')
SNORT_NO_CLASS = ('1', '1000099', '1', 'TEST HTTP union raw', None, None)
ATTACKER = '198.51.100.24'
SNORT_LAG = 45  # Snort syslog timestamps run later than Suricata's for the same attack.

def ids_row(row, engine, epoch, action, rule, src_port, dest_ip, dest_port):
    gid, sid, rev, signature, classification, priority = rule
    stamp = datetime.fromtimestamp(epoch, KST).isoformat()
    pid = 33402 if engine == 'suricata' else 96847
    prefix = f'[{action}] ' if action != 'alert' else ''
    labels = (f' [Classification: {classification}]' if classification else '') + (f' [Priority: {priority}]' if priority else '')
    row.update(_time=str(epoch), sourcetype=engine+':syslog', engine=engine, ids_action=action, gid=gid, sid=sid, rev=rev,
               signature=signature, proto='TCP', src_ip=ATTACKER, src_port=str(src_port), dest_ip=dest_ip, dest_port=str(dest_port),
               _raw=f'{stamp} 192.168.10.1 {engine}[{pid}]: {prefix}[{gid}:{sid}:{rev}] {signature}{labels} {{TCP}} {ATTACKER}:{src_port} -> {dest_ip}:{dest_port}')
    if classification:
        row['classification'] = classification
    if priority:
        row['priority'] = priority

def raw_demo_events(now, seconds):
    """Rows as Splunk stores them: every Snort alert appears twice, Suricata once."""
    rows = []
    epoch_of = lambda i: now-i*seconds//360-1
    for i in range(360):
        source = ('fiveeyes_fw', 'fiveeyes_fw', 'fiveeyes_fw', 'fiveeyes_ids', 'fiveeyes_web')[i%5]
        # Web rows carry the access log sourcetype, the only one the dashboard reads from that index.
        sourcetype = 'access_combined' if source == 'fiveeyes_web' else source.removeprefix('fiveeyes_')
        row = {'_time': str(epoch_of(i)), 'index':source, 'host':'lab-sensor-01', 'sourcetype':sourcetype}
        if source == 'fiveeyes_fw':
            action = 'pass' if i%7 == 0 else 'block'
            row.update(interface='em'+str(i%4), fw_action=action, fw_direction='in',
                       _raw=f'filterlog[40302]: 1,6,,1000000103,em{i%4},match,{action},in,4,0x0,,64,0,0,DF,6,tcp,60,198.51.100.24,192.168.20.10,443,51832,0,S')
        elif source == 'fiveeyes_ids':
            n = i//5
            if n%2 == 0:
                action = ('Drop', 'wDrop', 'alert')[n//2%3]
                ids_row(row, 'suricata', epoch_of(i), action, RULES[n//2%3], 40000+n, '192.168.20.10', 80)
            elif n%4 == 3:
                # Same attack as the next, older Suricata row: same source port, address seen before NAT.
                ids_row(row, 'snort', epoch_of(i+5)+SNORT_LAG, 'alert', RULES[(n+1)//2%3], 40000+n+1, '10.10.10.128', 80)
            elif n%8 == 1:
                ids_row(row, 'snort', epoch_of(i), 'alert', SNORT_NO_CLASS, 50000+n, '10.10.10.128', 80)
            else:
                ids_row(row, 'snort', epoch_of(i), 'alert', SNORT_PREPROCESSOR, 80, '10.10.10.129', 39460)
        else:
            status = ['200','200','404','403','500','301','200'][i%7]
            row.update(http_status=status, http_method='GET', http_path='/login')
            row['_raw'] = f'198.51.100.24 - - [30/Oct/2026:15:00:00 +0900] "GET /login HTTP/1.1" {status} 512'
        rows.append(row)
        if row['sourcetype'] == 'snort:syslog':
            rows.append(dict(row))
    return sorted(rows, key=lambda r: -int(r['_time']))

def demo_events(now, seconds):
    seen, rows = set(), []
    for row in raw_demo_events(now, seconds):
        if row['sourcetype'] == 'snort:syslog':
            if row['_raw'] in seen:
                continue
            seen.add(row['_raw'])
        rows.append(row)
    return rows

def is_paired(row, ids):
    return any(other['engine'] != row['engine'] and (other['src_ip'], other['src_port']) == (row['src_ip'], row['src_port'])
               and abs(int(other['_time'])-int(row['_time'])) <= CROSS_WINDOW_SECONDS for other in ids)

def cross_detection(ids):
    """Same result shape as the ids_cross and ids_cross_summary searches."""
    paired = [r for r in ids if is_paired(r, ids)]
    summary = Counter((r['engine'], 1 if r in paired else 0) for r in ids)
    groups = []
    for row in sorted(paired, key=lambda r: (r['src_ip'], r['src_port'], int(r['_time']))):
        last = groups[-1] if groups else None
        if last and (last['src_ip'], last['src_port']) == (row['src_ip'], row['src_port']) and int(row['_time'])-last['last_seen'] <= CROSS_WINDOW_SECONDS:
            last['rows'].append(row)
            last['last_seen'] = int(row['_time'])
        else:
            groups.append(dict(src_ip=row['src_ip'], src_port=row['src_port'], first_seen=int(row['_time']), last_seen=int(row['_time']), rows=[row]))
    def values(rows, field):
        return sorted({field(r) for r in rows})
    result = []
    for group in sorted(groups, key=lambda g: -g['last_seen'])[:50]:
        rows = group.pop('rows')
        snort = [r for r in rows if r['engine'] == 'snort']
        suricata = [r for r in rows if r['engine'] == 'suricata']
        dest = lambda r: r['dest_ip']+':'+r['dest_port']
        sid_label = lambda r: r['sid'] if r.get('gid','1') == '1' else r['gid']+':'+r['sid']
        result.append(dict(group, snort_count=len(snort), suricata_count=len(suricata), cross_total=len(groups),
                           snort_sids=values(snort, sid_label), suricata_sids=values(suricata, sid_label),
                           snort_dests=values(snort, dest), suricata_dests=values(suricata, dest),
                           suricata_actions=values(suricata, lambda r: r['ids_action'])))
    return result, [dict(engine=e, paired=p, count=c) for (e, p), c in summary.most_common()]

def demo_parsed_events(window):
    """Sample events with the same parsed fields as the live search, newest first. Only called under DEMO_MODE."""
    return [normalize(r) for r in demo_events(window.latest, window.latest-window.earliest)]

def demo_dataset(name, window):
    """Sample rows in the same shape as each live search. Only called under DEMO_MODE."""
    rows = demo_parsed_events(window)
    if name in CUBES:
        return group_rows(name, rows, 60 if name == 'attacker_minutes' else window.span)
    ids = [r for r in rows if r['index'] == 'fiveeyes_ids']
    if name == 'ids_cross':
        return cross_detection(ids)[0]
    if name == 'ids_cross_summary':
        return cross_detection(ids)[1]
    if name == 'nat_rows':
        return ids
    raise KeyError(name)

def overview_demo(range, now):
    rows = demo_events(now, SECONDS[range])
    def counts(keys, subset):
        counter = Counter(tuple(r.get(k,'unknown') for k in keys) for r in subset)
        return [dict(zip(keys,k), count=v) for k,v in counter.most_common()]
    fw = [r for r in rows if r['index']=='fiveeyes_fw']
    ids = [r for r in rows if r['index']=='fiveeyes_ids']
    web = [r for r in rows if r['index']=='fiveeyes_web']
    cross, cross_summary = cross_detection(ids)
    span = SECONDS[range]//24
    timeline = counts(['_time','index'], [dict(r, _time=str(int(float(r['_time']))//span*span)) for r in rows])
    return dict(mode='demo', range=range, generated_at=now, earliest=now-SECONDS[range], latest=now,
                missing_indexes=[], sources=counts(['index'],rows), timeline=timeline,
                actions=counts(['fw_action'],fw), interfaces=counts(['interface','fw_action'],fw),
                sids=counts(['engine','gid','sid','signature','ids_action'],ids), http=counts(['http_status','http_method'],web),
                ids_engines=counts(['engine'],ids), ids_actions=counts(['engine','ids_action'],ids),
                ids_cross=cross, ids_cross_summary=cross_summary)
