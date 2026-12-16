"""탐지 유형 '미분류' 정리(2026-12-04, 팀장 지시): 7일(창 끝 12/04 14:48 KST) 미분류 시그니처 5개 중 분명한 Shellshock 둘을
Exploit (CVE)로 옮겼다. 애매했던 셋은 팀장이 정했다(12/04 작은 글씨 지시 4): /~root access → Scan / Recon, printenv access →
Path Traversal / 민감 파일, 403 Forbidden은 미분류 그대로. 시그니처 이름은 실제 Suricata 규칙 이름이다."""
import re

import pytest

from app.queries import _threat_spl
from app.settings_rules import RULES, classify_threat, severity_of

SHELLSHOCK = ('CUSTOM WEB Shellshock - bash function in header', 'OS-OTHER Bash CGI environment variable injection attempt')
STILL_UNCLASSIFIED = ('GPL WEB_SERVER 403 Forbidden',)
DECIDED = (('Scan / Recon', 'GPL WEB_SERVER /~root access', 'recon'), ('Path Traversal / 민감 파일', 'GPL WEB_SERVER printenv access', 'web'))


@pytest.mark.parametrize('signature', SHELLSHOCK)
def test_shellshock_is_an_exploit(signature):
    assert classify_threat(signature) == 'Exploit (CVE)'
    assert RULES.group_of('Exploit (CVE)').id == 'exploit', 'the path map and World arcs draw it in the exploit colour'


@pytest.mark.parametrize('signature', STILL_UNCLASSIFIED)
def test_the_unclear_ones_stay_unclassified(signature):
    assert classify_threat(signature) == RULES.other_threat_type == '미분류'


@pytest.mark.parametrize('name,signature,group', DECIDED)
def test_the_two_the_lead_decided(name, signature, group):
    assert classify_threat(signature) == name
    assert RULES.group_of(name).id == group
    assert classify_threat('ET WEB_SERVER WEB-PHP phpinfo access') == 'Path Traversal / 민감 파일', 'printenv sits with phpinfo'
    assert classify_threat('CUSTOM SCAN SYN scan') == 'Scan / Recon'


def test_the_search_side_uses_the_same_patterns_in_the_same_place():
    names = [t.name for t in RULES.threat_types]
    assert names[:2] == ['Protocol Anomaly', 'Exploit (CVE)'], 'the order (first match wins) is unchanged'
    exploit = next(t for t in RULES.threat_types if t.name == 'Exploit (CVE)')
    assert exploit.regex == '(?i)(?:log4j)|(?:log4shell)|(?:CVE-)|(?:Shellshock)|(?:Bash CGI)'
    spl = _threat_spl()
    assert spl.index('"Protocol Anomaly"') < spl.index('"Exploit (CVE)"') < spl.index('"SQL Injection"')
    assert re.search(r'match\(signature,"\(\?i\)\(\?:log4j\)\|\(\?:log4shell\)\|\(\?:CVE-\)\|\(\?:Shellshock\)\|\(\?:Bash CGI\)"\),"Exploit \(CVE\)"', spl)


def test_severity_still_comes_from_the_alert_priority_first():
    # Suricata 경보에는 priority가 있어 심각도는 유형이 바뀌어도 그대로다. 유형 기본값(Critical)은 priority가 없을 때만 쓴다.
    assert [severity_of(p, 'Exploit (CVE)') for p in ('1', '2', '3')] == [severity_of(p, '미분류') for p in ('1', '2', '3')]
