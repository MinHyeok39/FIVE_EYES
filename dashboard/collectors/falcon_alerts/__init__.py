"""FIVE_EYES MDR-2 Falcon Alerts 수집기.

CrowdStrike Falcon Alerts API(읽기 전용)의 탐지를 받아 허용 필드만 남겨
JSON 한 줄씩 파일에 적재한다. Splunk가 그 파일을 monitor로 읽는다.

- 외부 통신은 이 수집기만 한다. SOC 백엔드는 Splunk만 본다.
- 키(client_id/secret)는 환경변수 또는 systemd LoadCredential로만 받는다. 코드/깃/로그에 값이 없다.
- 키가 없으면 수집기는 조용히 유휴 종료한다(서비스 비활성 상태와 동일 동작).
"""

__all__ = ["__version__"]
__version__ = "0.1.0"
