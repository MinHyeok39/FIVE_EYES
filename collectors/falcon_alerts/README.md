# FIVE_EYES MDR Falcon Alerts 수집기 (MDR-2)

SK쉴더스 MDR(CrowdStrike Falcon)의 **Alerts**(탐지)를 읽기 전용으로 받아 허용 필드만 남겨
JSON 한 줄씩 파일에 적재한다. Splunk가 그 파일을 monitor로 읽어 인덱스 `fiveeyes_mdr`에 넣고,
SOC 대시보드가 Splunk에서 검색·근거 재확인한다.

> 엔드포인트·파라미터는 **공개 자료(FalconPy 소스·CrowdStrike 레퍼런스) 기준이며 실제 API로 미검증**이다.
> 키 수령 후 실제 응답으로 최종 확인한다. 그래서 base URL·경로·한도는 코드 상수가 아니라 설정으로 뺀다.

## 원칙
- 외부 통신은 이 수집기만 한다. SOC 백엔드는 CrowdStrike로 아무것도 보내지 않는다(Splunk만 조회).
- 읽기 전용: Alerts 읽기만. 상태 변경·격리·주석 등 Falcon 쪽 쓰기 코드는 없다.
- 키 분리·보관: client_id/secret은 환경변수 또는 systemd `LoadCredential`로만 받는다.
  코드·Git·문서·로그·출력·픽스처에 값이 없다. 로그는 토큰·Authorization·시크릿을 마스킹한다(`RedactingFilter`).
- 키가 없고 `--fixtures`도 아니면 수집기는 **조용히 유휴 종료**(rc 0)한다 — 서비스 비활성과 같은 동작.
- 최소 수집(허용 목록): 남길 필드만 꺼내고 나머지는 전부 버린다.

## 실행
```
python -m collectors.falcon_alerts --fixtures collectors/falcon_alerts/fixtures/basic --once   # 키 없이 가짜로 끝까지
python -m collectors.falcon_alerts --once      # 실제 API 1주기(키 필요)
python -m collectors.falcon_alerts             # 상주 루프(기본 60초, 키 필요)
```
주요 플래그: `--output` `--checkpoint` `--interval` `--no-fsync` `--verbose`.

## 설정(환경변수)
| 변수 | 뜻 | 기본 |
|---|---|---|
| `FALCON_CLIENT_ID` / `FALCON_CLIENT_SECRET` | 키 직접 주입 | — |
| `FALCON_CLIENT_ID_FILE` / `FALCON_CLIENT_SECRET_FILE` | 키 파일 경로 | — |
| `CREDENTIALS_DIRECTORY` | systemd LoadCredential 디렉터리(`falcon_client_id`,`falcon_client_secret`) | — |
| `FALCON_BASE_URL` | US-2 기준 | `https://api.us-2.crowdstrike.com` |
| `MDR_OUTPUT_PATH` | 적재 파일 | `/var/log/fiveeyes-mdr/falcon-alerts.json` |
| `MDR_CHECKPOINT_PATH` | 체크포인트 | `/var/lib/fiveeyes-mdr/checkpoint.json` |
| `MDR_POLL_INTERVAL` | 주기(초, ≥10) | 60 |
| `MDR_PAGE_LIMIT` | 조회 페이지 크기 | 100 |
| `MDR_INITIAL_LOOKBACK_DAYS` | 체크포인트 없을 때 첫 백필 범위 | 7 |

## 동작
1. 토큰 발급(만료 `token_skew` 초 전 갱신) — `POST /oauth2/token` (client_credentials)
2. 체크포인트의 `updated_timestamp` 이후만 FQL로 조회 — `GET /alerts/queries/alerts/v2` (sort `updated_timestamp|asc`, offset 페이지)
3. 이미 기록한 탐지(같은 composite_id 해시)는 상세 조회 전에 거른다
4. 상세 — `POST /alerts/entities/alerts/v2` (body `composite_ids`)
5. 허용 필드만 추출 → JSON 한 줄 append → 체크포인트 저장
- 견고성: 429/5xx 지수 백오프(`Retry-After`/`X-RateLimit-RetryAfter` 존중), 실패 주기는 다음에 이어서, 재시작도 체크포인트로 이어서, 같은 탐지 중복 기록 없음.

## 남길 / 버릴 필드
**남김**: detection_key(=sha256(composite_id)), created/updated_timestamp(UTC), severity(숫자)·severity_name,
tactic·technique·technique_id, detection_name, description, hostname, filename, file_sha256,
cmdline(사용자 폴더명 마스킹 후 길이 제한), status, disposition·blocked.
**버림(절대 저장 안 함)**: CID, AID/device_id/sensor_id, local_ip, external_ip, 콘솔 링크,
composite_id 원문, md5, filepath, **user_name·로컬 IP**. 명령줄·경로의 `C:\Users\<이름>\`·`/home/<이름>/` 등은 `***`로 마스킹.

## Splunk 연계(N2에서 설정)
- 인덱스 `fiveeyes_mdr`, sourcetype `fiveeyes:mdr:alert`, 입력 `monitor://<출력 파일>`, `_time = created_timestamp`.
- 적재 파일은 0640으로 만들어 Splunk가 그룹으로 읽게 한다(정확한 소유/그룹은 N4에서 Splunk 실행 계정 확인).

## 시험
`python -m pytest collectors/falcon_alerts/tests -q` — 변환·마스킹·체크포인트·페이지네이션·중복·재시도·토큰 갱신·fixtures·CLI·유출 검사.
