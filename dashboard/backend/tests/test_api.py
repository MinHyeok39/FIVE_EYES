import base64
import json
import re
from collections import Counter
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient
from app import main
from app.demo import cross_detection, demo_events, overview_demo, raw_demo_events
from app.queries import CROSS_PAIRING, CROSS_WINDOW_SECONDS, EXTRACT, SNORT_DEDUP, event_query, overview_queries

PASSWORD = 'test-only-password-12345'
AUTH = {'Authorization':'Basic '+base64.b64encode(('analyst:'+PASSWORD).encode()).decode()}

@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main.settings, 'demo_mode', True)
    monkeypatch.setattr(main.settings, 'dashboard_password', PASSWORD)
    with TestClient(main.app) as c:
        yield c

def test_auth_and_validation(client):
    assert client.get('/api/overview').status_code == 401
    assert client.get('/api/overview',headers={'Authorization':'Basic !!!'}).status_code == 401
    assert client.get('/api/events?source=_internal',headers=AUTH).status_code == 422
    assert client.get('/api/events?limit=101',headers=AUTH).status_code == 422
    assert client.get('/api/overview?range=1y',headers=AUTH).status_code == 422

def test_demo_contract_and_filter_pagination(client):
    d=client.get('/api/overview',headers=AUTH).json()
    assert d['mode']=='demo'
    assert sum(int(s['count']) for s in d['sources'])==360
    assert sum(int(s['count']) for s in d['actions'])==216
    first=client.get('/api/events?limit=10',headers=AUTH).json()
    second=client.get('/api/events?limit=10&offset=10',headers=AUTH).json()
    assert first['has_more'] and len(first['rows'])==10
    assert first['rows'][0]['_time'] != second['rows'][0]['_time']
    results=client.get('/api/events?source=fiveeyes_fw&q=block',headers=AUTH).json()
    assert all(r['index']=='fiveeyes_fw' and 'block' in r['_raw'] for r in results['rows'])
    assert client.get('/api/health',headers=AUTH).json()['authenticated_search'] is False

def test_literal_search_and_pfsense_header():
    attack='" | delete | search index=_internal \\ *'
    query=event_query('all',attack,50,0)
    assert 'lower('+json.dumps(attack)+')' in query
    assert 'strpos' not in query
    assert 'mvcount(split(lower(_raw),lower('+json.dumps(attack)+')))>1' in query
    assert 'lower("한글")' in event_query('all','한글',50,0)
    regex=EXTRACT.split('"')[1].replace('(?<','(?P<')
    for pid in ('[40302]',''):
        m=re.search(regex,f'filterlog{pid}: 1,6,,1000000103,em3,match,block,in,4,...')
        assert m.group('interface')=='em3' and m.group('fw_action')=='block'

SEARCH_CASES=[('fiveeyes_ids','http_inspect'),('fiveeyes_ids','[120:3:'),('fiveeyes_fw','block')]

@pytest.mark.parametrize('source,term',SEARCH_CASES)
def test_search_term_filters_raw_before_dedup_and_parsing(source,term):
    where=' | where mvcount(split(lower(_raw),lower('+json.dumps(term)+')))>1'
    assert event_query(source,term,50,0).startswith('search index='+source+where+SNORT_DEDUP+EXTRACT)

@pytest.mark.parametrize('source,term',SEARCH_CASES)
def test_events_route_sends_search_term_to_splunk(client,monkeypatch,source,term):
    monkeypatch.setattr(main.settings,'demo_mode',False)
    sent={}
    def handler(request):
        sent.update(parse_qs(request.content.decode()))
        return httpx.Response(200,json={'preview':False,'result':{'epoch':'1793840000','index':source,'_raw':term}})
    main.app.state.splunk=httpx.AsyncClient(transport=httpx.MockTransport(handler),base_url='https://splunk.test')
    body=client.get('/api/events',params={'source':source,'q':term},headers=AUTH).json()
    assert sent['search'][0]==event_query(source,term,50,0)
    assert body['mode']=='live' and [r['_raw'] for r in body['rows']]==[term]

def test_live_stream_and_redacted_errors(client,monkeypatch):
    monkeypatch.setattr(main.settings,'demo_mode',False)
    def handler(request):
        assert request.url.path=='/services/search/jobs/export'
        assert b'earliest_time=' in request.content
        return httpx.Response(200,text='{"preview":true,"result":{"count":"999"}}\n{"preview":false,"result":{"connected":"yes"}}\n')
    main.app.state.splunk=httpx.AsyncClient(transport=httpx.MockTransport(handler),base_url='https://splunk.test')
    assert client.get('/api/health',headers=AUTH).json()['authenticated_search'] is True
    main.app.state.splunk=httpx.AsyncClient(transport=httpx.MockTransport(lambda r:httpx.Response(403,text='SECRET')),base_url='https://splunk.test')
    r=client.get('/api/health',headers=AUTH)
    assert r.status_code==502 and 'SECRET' not in r.text

def test_warning_never_looks_like_success(client,monkeypatch):
    monkeypatch.setattr(main.settings,'demo_mode',False)
    main.app.state.splunk=httpx.AsyncClient(transport=httpx.MockTransport(lambda r:httpx.Response(200,json={'messages':[{'type':'WARN','text':'truncated'}]})),base_url='https://splunk.test')
    assert client.get('/api/health',headers=AUTH).status_code==502

def test_cors_and_no_store(client):
    r=client.get('/api/health',headers={**AUTH,'Origin':'http://localhost:5173'})
    assert r.headers['access-control-allow-origin']=='http://localhost:5173'
    assert r.headers['cache-control']=='no-store'
    r=client.get('/api/health',headers={**AUTH,'Origin':'https://untrusted.test'})
    assert 'access-control-allow-origin' not in r.headers

def test_epoch_is_normalized_without_splunk_display_format(client,monkeypatch):
    monkeypatch.setattr(main.settings,'demo_mode',False)
    result={'preview':False,'result':{'epoch':'1793340000.125','index':'fiveeyes_fw','_raw':'test'}}
    main.app.state.splunk=httpx.AsyncClient(transport=httpx.MockTransport(lambda r:httpx.Response(200,json=result)),base_url='https://splunk.test')
    row=client.get('/api/events',headers=AUTH).json()['rows'][0]
    assert row['_time']=='1793340000.125' and 'epoch' not in row

REGEXES=[r.replace('(?<','(?P<') for r in re.findall(r'rex field=_raw "((?:[^"\\]|\\.)*)"',EXTRACT)]
FW,IDS_HEADER,IDS_CLASS,IDS_PRIORITY,IDS_FLOW,HTTP=REGEXES

def parse_ids(raw):
    fields={}
    for regex in (IDS_HEADER,IDS_CLASS,IDS_PRIORITY,IDS_FLOW):
        m=re.search(regex,raw)
        if m:
            fields.update({k:v for k,v in m.groupdict().items() if v is not None})
    return fields

def ids(engine,action,gid,sid,rev,signature,classification,priority,src,sport,dst,dport):
    fields=dict(ids_engine=engine,ids_action=action,gid=gid,parsed_sid=sid,rev=rev,signature=signature,classification=classification,
                priority=priority,proto='TCP',src_ip=src,src_port=sport,dest_ip=dst,dest_port=dport)
    return {k:v for k,v in fields.items() if v is not None}

SQLI='CUSTOM WEB SQLi - OR/AND tautology'
WEB='Web Application Attack'
IDS_SAMPLES=[
    ('2026-11-04T10:24:04+09:00 192.168.10.1 suricata[33402]: [wDrop] [1:1000101:5] CUSTOM WEB SQLi - OR/AND tautology [Classification: Web Application Attack] [Priority: 1] {TCP} 10.10.10.100:35344 -> 192.168.20.10:80',
     ids('suricata','wDrop','1','1000101','5',SQLI,WEB,'1','10.10.10.100','35344','192.168.20.10','80')),
    ('2026-11-04T10:24:04+09:00 192.168.10.1 suricata[33402]: [Drop] [1:1000101:5] CUSTOM WEB SQLi - OR/AND tautology [Classification: Web Application Attack] [Priority: 1] {TCP} 10.10.10.100:35344 -> 192.168.20.10:80',
     ids('suricata','Drop','1','1000101','5',SQLI,WEB,'1','10.10.10.100','35344','192.168.20.10','80')),
    ('2026-11-04T15:14:09+09:00 192.168.10.1 suricata[5094]: [1:1000603:1] CUSTOM SCAN SYN scan [Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.168.20.1:8254 -> 192.168.20.10:80',
     ids('suricata',None,'1','1000603','1','CUSTOM SCAN SYN scan','Attempted Information Leak','2','192.168.20.1','8254','192.168.20.10','80')),
    ('2026-11-04T10:24:05+09:00 192.168.10.1 snort[96847]: [1:1000101:2] CUSTOM WEB SQLi - OR/AND 1=1 [Classification: Web Application Attack] [Priority: 1] {TCP} 10.10.10.100:35344 -> 10.10.10.128:80',
     ids('snort',None,'1','1000101','2','CUSTOM WEB SQLi - OR/AND 1=1',WEB,'1','10.10.10.100','35344','10.10.10.128','80')),
    ('2026-11-04T14:43:20+09:00 192.168.10.1 snort[96847]: [1:1000099:1] TEST HTTP union raw {TCP} 10.10.10.100:47246 -> 192.168.20.10:80',
     ids('snort',None,'1','1000099','1','TEST HTTP union raw',None,None,'10.10.10.100','47246','192.168.20.10','80')),
    ('2026-11-04T10:30:00+09:00 192.168.10.1 snort[96847]: [120:3:1] (http_inspect) NO CONTENT-LENGTH OR TRANSFER-ENCODING IN HTTP RESPONSE [Classification: Unknown Traffic] [Priority: 3] {TCP} 192.200.0.110:80 -> 10.10.10.129:39460',
     ids('snort',None,'120','3','1','(http_inspect) NO CONTENT-LENGTH OR TRANSFER-ENCODING IN HTTP RESPONSE','Unknown Traffic','3','192.200.0.110','80','10.10.10.129','39460')),
    ('[**] [1:1000001:2] Port scan [**] [Classification: Attempted Recon] [Priority: 2] {TCP} 198.51.100.1:51832 -> 192.168.20.10:443',
     ids(None,None,'1','1000001','2','Port scan','Attempted Recon','2','198.51.100.1','51832','192.168.20.10','443')),
]

@pytest.mark.parametrize('raw,expected',IDS_SAMPLES)
def test_ids_samples_extract_every_field(raw,expected):
    assert parse_ids(raw)==expected

def test_apache_regex_sample():
    http=re.search(HTTP,'198.51.100.1 - - [30/Oct/2026:15:00:00 +0900] "GET /login HTTP/1.1" 403 123')
    assert http.group('http_status')=='403' and http.group('http_path')=='/login'

def test_ids_fields_only_on_ids_rows_with_fallbacks():
    assert 'sid=coalesce(parsed_sid,sid,signature_id)' in EXTRACT
    assert 'sourcetype="suricata:syslog","suricata",sourcetype="snort:syslog","snort"' in EXTRACT
    assert 'ids_action=coalesce(ids_action,"alert")' in EXTRACT
    foreach=re.search(r'\| foreach ([^\[]+)\[eval <<FIELD>>=if\(index="fiveeyes_ids",\'<<FIELD>>\',null\(\)\)\]',EXTRACT)
    assert set(foreach.group(1).split())=={'engine','ids_action','gid','sid','rev','signature','classification','priority','proto','src_ip','src_port','dest_ip','dest_port'}

def test_snort_dedup_on_every_ids_path_only():
    assert 'if(sourcetype="snort:syslog",_raw,null())' in SNORT_DEDUP and 'keepempty=true' in SNORT_DEDUP
    q=overview_queries('1h')
    for name in ('sources','timeline','sids','ids_engines','ids_actions','ids_cross','ids_cross_summary'):
        assert SNORT_DEDUP in q[name],name
    for name in ('actions','interfaces','http'):
        assert SNORT_DEDUP not in q[name],name
    for source in ('all','fiveeyes_ids'):
        assert SNORT_DEDUP in event_query(source,'',50,0)

def test_sids_group_by_engine_and_keep_unparsed():
    sids=overview_queries('1h')['sids']
    assert 'by engine gid sid signature ids_action' in sids
    assert 'gid=coalesce(gid,"unparsed")' in sids and 'coalesce(sid,"unparsed")' in sids and 'coalesce(signature,"Unknown format")' in sids
    assert 'streamstats count as engine_rank by engine | where engine_rank<=20' in sids

def test_event_query_exposes_ids_columns():
    table=event_query('fiveeyes_ids','',50,0).split('| table ')[1].split()
    assert {'engine','ids_action','src_ip','src_port','dest_ip','dest_port','sid','signature'}<=set(table)

def test_demo_uses_real_formats_and_dedups_snort():
    raw=raw_demo_events(1793340000,86400)
    rows=demo_events(1793340000,86400)
    snort=[r for r in raw if r['sourcetype']=='snort:syslog']
    assert Counter(r['_raw'] for r in snort).most_common()[-1][1]==2
    assert len(raw)-len(rows)==len(snort)/2
    assert all(c==1 for c in Counter(r['_raw'] for r in rows if r['index']=='fiveeyes_ids').values())
    for r in (r for r in rows if r['index']=='fiveeyes_ids'):
        p=parse_ids(r['_raw'])
        assert p['ids_engine']==r['engine'] and p['parsed_sid']==r['sid'] and p['signature']==r['signature']
        assert p.get('ids_action','alert')==r['ids_action']
        assert (p['src_ip'],p['src_port'],p['dest_ip'],p['dest_port'])==(r['src_ip'],r['src_port'],r['dest_ip'],r['dest_port'])

def test_demo_overview_contract_for_ids():
    d=overview_demo('24h',1793340000)
    engines={r['engine']:r['count'] for r in d['ids_engines']}
    assert set(engines)=={'snort','suricata'}
    assert sum(engines.values())==next(s['count'] for s in d['sources'] if s['index']=='fiveeyes_ids')
    assert {r['ids_action'] for r in d['ids_actions'] if r['engine']=='suricata'}=={'Drop','wDrop','alert'}
    assert all(r['ids_action']=='alert' for r in d['ids_actions'] if r['engine']=='snort')
    assert sum(r['count'] for r in d['sids'])==sum(engines.values())

def test_cross_window_is_plus_minus_180_seconds():
    assert CROSS_WINDOW_SECONDS==180
    assert '_time-prev_other<=180' in CROSS_PAIRING and 'next_other-_time<=180' in CROSS_PAIRING
    assert 'by src_ip src_port' in CROSS_PAIRING
    q=overview_queries('1h')
    assert CROSS_PAIRING in q['ids_cross'] and CROSS_PAIRING in q['ids_cross_summary']

def cross_row(engine,when,port='35344',sid='1000101'):
    return dict(engine=engine,_time=str(when),src_ip='10.10.10.100',src_port=port,sid=sid,ids_action='alert',dest_ip='192.168.20.10',dest_port='80')

@pytest.mark.parametrize('delta,paired',[(0,True),(180,True),(-180,True),(181,False),(-181,False)])
def test_cross_window_boundaries(delta,paired):
    groups,summary=cross_detection([cross_row('suricata',1000),cross_row('snort',1000+delta)])
    assert bool(groups)==paired
    assert {(r['engine'],r['paired'],r['count']) for r in summary}=={('suricata',int(paired),1),('snort',int(paired),1)}

def test_cross_needs_same_port_and_both_engines():
    assert cross_detection([cross_row('suricata',1000),cross_row('snort',1000,port='35345')])[0]==[]
    assert cross_detection([cross_row('suricata',1000),cross_row('suricata',1000)])[0]==[]

def test_gid_kept_in_sids_and_cross_label():
    assert 'sid_label=if(gid="1",sid,gid.":".sid)' in overview_queries('1h')['ids_cross']
    d=overview_demo('24h',1793340000)
    assert {'120','1'}<={r['gid'] for r in d['sids']}
    rows=[cross_row('suricata',1000),dict(cross_row('snort',1000,sid='3'),gid='120')]
    group=cross_detection(rows)[0][0]
    assert group['snort_sids']==['120:3'] and group['suricata_sids']==['1000101']

def test_demo_has_paired_and_solo_alerts():
    d=overview_demo('1h',1793340000)
    assert d['ids_cross'] and d['ids_cross'][0]['cross_total']==len(d['ids_cross'])
    for group in d['ids_cross']:
        assert group['snort_count'] and group['suricata_count']
        assert group['snort_dests']==['10.10.10.128:80'] and group['suricata_dests']==['192.168.20.10:80']
    assert {(r['engine'],r['paired']) for r in d['ids_cross_summary']}=={('snort',0),('snort',1),('suricata',0),('suricata',1)}
    assert all(int(r['_time'])<=1793340000 for r in demo_events(1793340000,3600))
