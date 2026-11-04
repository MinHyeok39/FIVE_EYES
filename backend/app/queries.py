import json

INDEXES = ('fiveeyes_fw', 'fiveeyes_ids', 'fiveeyes_web')
BASE = 'search (' + ' OR '.join('index=' + x for x in INDEXES) + ')'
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
        'http': 'search index=fiveeyes_web' + EXTRACT + ' | eval http_status=coalesce(http_status,"unparsed"), http_method=coalesce(http_method,"unknown") | stats count by http_status http_method | sort -count',
    }

def event_query(source, term, limit, offset):
    base = BASE if source == 'all' else 'search index=' + source
    # Literal match: split() takes a plain delimiter, so a JSON-quoted term cannot add SPL commands, wildcards or regex.
    # Splunk has no strpos(); it evaluates to null and silently matches nothing.
    if term:
        base += ' | where mvcount(split(lower(_raw),lower(' + json.dumps(term, ensure_ascii=False) + ')))>1'
    return (base + SNORT_DEDUP + EXTRACT + f' | sort 0 -_time | head {offset + limit + 1}'
            + f' | streamstats count as row | where row>{offset}'
            + ' | eval epoch=_time | table epoch index host sourcetype _raw interface fw_action fw_direction engine ids_action gid sid rev signature classification priority proto src_ip src_port dest_ip dest_port http_method http_path http_status')
