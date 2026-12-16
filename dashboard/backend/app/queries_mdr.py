"""MDR(SK쉴더스 / CrowdStrike Falcon) 단말 탐지 전용 SPL. 네트워크 경로(queries.py)와 분리한다.

원칙(queries.py와 동일):
- 고정 SPL 골격 + 검증된 값만 `_q()`(=json.dumps)로 문자열 리터럴 삽입. 필드명은 하드코딩.
- 대상은 수집기가 적재한 `index=fiveeyes_mdr sourcetype=fiveeyes:mdr:alert` 하나뿐.
- 응답·저장은 허용 목록(ALLOW) 필드만. 수집기가 비밀값(CID/AID/IP/sha1)을 이미 제거하므로 민감값은 없다.
"""
import json
import re

HOST = re.compile(r'^[A-Za-z0-9-]{1,63}$')  # 단말 이름 허용 문자·길이(필터 검증용)

MDR_INDEX = 'fiveeyes_mdr'
MDR_SOURCETYPE = 'fiveeyes:mdr:alert'
BASE = f'search index={MDR_INDEX} sourcetype={MDR_SOURCETYPE}'

# 화면·API로 내보내는 허용 필드. _time은 Splunk가 주는 이벤트 시각(= created_timestamp).
ALLOW = (
    'detection_key', '_time', 'created_timestamp', 'updated_timestamp',
    'hostname', 'severity', 'severity_name', 'confidence',
    'tactic', 'tactic_id', 'technique', 'technique_id',
    'detection_name', 'blocked', 'pattern_disposition', 'status',
    'objective', 'scenario', 'product', 'platform', 'file_sha256', 'filename',
    # 경로·명령줄은 수집기가 사용자 폴더명을 ***로 마스킹한 값(비밀값 없음). 상세에서 텍스트로만 표시.
    'filepath', 'cmdline', 'parent.filename', 'parent.cmdline', 'grandparent.filename', 'grandparent.cmdline',
)
# Splunk `fields` 절에 넣을 필드 목록(점 표기는 그대로 JSON 경로).
_FIELDS = ' '.join(ALLOW)

# 필터 화이트리스트
SEVERITY_NAMES = ('critical', 'high', 'medium', 'low', 'informational')
BLOCKED_VALUES = ('true', 'false', 'all')
RANGES = ('24h', '7d', '14d')
RANGE_SECONDS = {'24h': 86400, '7d': 604800, '14d': 14 * 86400}
TACTIC_MAX = 64


def _q(value):
    """값을 SPL 문자열 리터럴 하나로 만든다(JSON 인용·이스케이프). 사용자 입력은 여기로만 들어간다."""
    return json.dumps(str(value), ensure_ascii=False)


def _filter_clauses(host=None, severity_name=None, blocked=None, tactic=None):
    """검증이 끝난 값만 받는다(검증은 라우트에서). 전부 `_q()` 리터럴."""
    clauses = []
    # 전부 소문자 비교로 고정(실데이터는 'SSLC2'·'Malware'처럼 대소문자가 섞임). 검증·_q 이스케이프는 유지.
    if host:
        clauses.append(f'lower(hostname)={_q(host.lower())}')
    if severity_name:
        clauses.append(f'lower(severity_name)={_q(severity_name.lower())}')
    if blocked in ('true', 'false'):
        clauses.append(f'lower(tostring(blocked))={_q(blocked)}')
    if tactic:
        clauses.append(f'lower(tactic)={_q(tactic.lower())}')
    return clauses


def detections_query(host=None, severity_name=None, blocked=None, tactic=None, limit=50, offset=0):
    """목록 조회. 최신(updated_timestamp 내림차순). offset+limit+1까지 가져와 호출부가 has_more를 판단."""
    where = _filter_clauses(host, severity_name, blocked, tactic)
    where_spl = (' | where ' + ' AND '.join(where)) if where else ''
    head = int(offset) + int(limit) + 1
    # epoch=_time: search()가 숫자 epoch를 _time으로 되돌린다(네트워크 timeline 쿼리와 같은 규약).
    return f'{BASE}{where_spl} | sort - updated_timestamp | head {head} | fields {_FIELDS} | eval epoch=_time'


def detection_detail_query(detection_key):
    """단건 상세. detection_key는 라우트에서 64-hex 검증 끝난 값."""
    return f'{BASE} | where detection_key={_q(detection_key)} | head 1 | fields {_FIELDS} | eval epoch=_time'


def detections_by_keys_query(detection_keys):
    """티켓 첨부용 재조회: 여러 detection_key를 한 번에. 전부 검증 끝난 64-hex."""
    terms = ' OR '.join(f'detection_key={_q(k)}' for k in detection_keys)
    return f'{BASE} | where {terms} | head {len(detection_keys)} | fields {_FIELDS} | eval epoch=_time'


def reconcile_query(pairs):
    """근거 재확인(읽기 전용): (hostname, file_sha256) 쌍 전체를 SPL 1회로 조회.
    pairs는 검증 끝난 (host, sha256) 튜플 목록(sha 없는 기록은 호출부가 제외)."""
    terms = ' OR '.join(f'(lower(hostname)={_q(h.lower())} AND file_sha256={_q(s.lower())})' for h, s in pairs)
    fields = 'hostname file_sha256 _time detection_key detection_name severity_name blocked'
    return f'{BASE} | where {terms} | fields {fields} | eval epoch=_time'


def decorate_mdr(row):
    """Splunk 행 → 허용 목록만 남긴 응답용 dict. _time은 숫자(epoch)로 유지."""
    out = {k: row[k] for k in ALLOW if k in row}
    if '_time' in row:
        out['_time'] = row['_time']
    return out


# Dashboard 단말 탐지(MDR) 칸(2026-12-04): 선택 기간의 탐지 수를 등급별로, 단말 수와 함께 검색 1회로 센다.
# 등급은 단말 탐지(MDR) 화면과 같은 기준: severity_name을 소문자로 읽은 critical·high·medium·low·informational.
# 같은 탐지(detection_key)가 두 번 들어 있어도 한 번만 센다(key 없는 행은 그대로 센다).
SUMMARY_LEVELS = ('critical', 'high', 'medium')


def summary_query():
    counts = ', '.join(f'count(eval(sev={_q(level)})) as {level}' for level in SUMMARY_LEVELS)
    return (f'{BASE} | dedup detection_key keepempty=true | eval sev=lower(trim(severity_name)), host=lower(hostname)'
            f' | stats count as total, dc(host) as hosts, {counts}')


def summary_of(rows):
    """검색 결과 한 행 → 칸 값. 결과가 없으면(빈 기간) 0."""
    row = rows[0] if rows else {}
    number = lambda key: int(float(row.get(key) or 0))
    levels = {level: number(level) for level in SUMMARY_LEVELS}
    tone = 'danger' if levels['critical'] or levels['high'] else 'warn' if levels['medium'] else ''
    return dict(value=sum(levels.values()), total=number('total'), hosts=number('hosts'), levels=levels, tone=tone)
