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
python -m collectors.falcon_alerts --once          # 실제 API 1주기(키 필요)
python -m collectors.falcon_alerts                 # 상주 루프(기본 60초, 키 필요)
python -m collectors.falcon_alerts --field-paths   # 점검: 응답의 필드 '경로'만 값 없이 출력(N5 첫 실행용)
```
주요 플래그: `--output` `--checkpoint` `--interval` `--no-fsync` `--verbose` `--field-paths`.

`--field-paths`는 한 페이지만 조회·상세해 응답의 **필드 경로만**(예: `device.hostname`,
`mitre_attack[].technique_id`, `pattern_disposition_details.process_blocked`) 값 없이 찍는다.
적재 파일·체크포인트를 만들지 않고 원문 값은 어디에도 남기지 않는다 — 실제 응답 구조를 값 없이 대조하는 용도.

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
| `MDR_INITIAL_LOOKBACK_DAYS` | 체크포인트 없을 때 첫 백필 범위 | 30 |
| `MDR_SINCE_OVERLAP` | 조회 하한 겹침 여유(초, 0~86400). 주기+API 반영 지연보다 크게 | 180 |

## 동작
1. 토큰 발급(만료 `token_skew` 초 전 갱신) — `POST /oauth2/token` (client_credentials)
2. `product:'epp'` + 체크포인트의 `updated_timestamp` 이후만 FQL로 조회 — `GET /alerts/queries/alerts/v2` (sort `updated_timestamp|asc`, offset 페이지)
   - 조회 하한 = min(`since`, 마지막 성공 조회 시작 − `MDR_SINCE_OVERLAP`). `since`는 받은 알림(새로 적재 + 이미 기록)의
     `updated_timestamp` 최댓값을 초 단위로 올림한 값이라, **이미 기록한 알림의 갱신만 있는 주기에도 앞으로 간다**
     (그 경우 가장 늦은 1건만 상세 조회해 시각을 얻고, 기록은 하지 않는다). 겹침 여유 동안은 늦게 보인 알림도 받고
     (중복은 detection_key로 거름), 여유가 지나면 같은 알림을 다시 조회하지 않는다. 체크포인트에 `queried_at`이 추가됐다
     (없는 예전 파일도 읽는다).
3. 이미 기록한 탐지(같은 composite_id 해시)는 상세 조회 전에 거른다
4. 상세 — `POST /alerts/entities/alerts/v2` (body `composite_ids`)
5. 허용 필드만 추출 → JSON 한 줄 append → 체크포인트 저장
- 견고성: 429/5xx 지수 백오프, 실패 주기는 다음에 이어서, 재시작도 체크포인트로 이어서, 같은 탐지 중복 기록 없음.
  - **429 재시도 대기**: `X-RateLimit-RetryAfter`는 **밀리초 단위 epoch 시각**(실제 API 확인값) → `(값/1000 - 현재초)`로 환산. 없으면 표준 `Retry-After`(초), 그것도 없으면 기본 백오프 상한.

## 로그 등급(journald)
- 서비스로 돌 때(표준 오류가 journal, `JOURNAL_STREAM` 일치)만 줄 앞에 syslog 등급 `<N>`을 붙인다.
  systemd가 읽고 지우므로 본문은 그대로이고, WARNING·ERROR가 journald에서 warning(4)·err(3)로 남는다.
  → `journalctl -u fiveeyes-mdr -p warning`이 동작한다. 터미널 실행에는 붙이지 않는다. 예외 추적은 줄마다 같은 등급.

## 남길 / 버릴 필드 (실제 v2 응답 기준)
실제 응답은 중첩이다(`device{}`, `mitre_attack[]`, `pattern_disposition_details{}`, `parent_details{}`, `grandparent_details{}`).
**남김**: detection_key(=sha256(composite_id)), created/updated/timestamp(UTC), severity(숫자)·severity_name,
confidence, priority_value, tactic·tactic_id·technique·technique_id(**최상위 우선, 없으면 `mitre_attack[0]`**),
detection_name(display_name→name), objective, scenario, description, product, platform, pattern_id, status,
단말 이름(`device.hostname`→없으면 `host_names[0]`), `device.platform_name`·`os_version`,
filename, **마스킹한 filepath·cmdline**(길이 제한), file_sha256,
prevention_policy_name, seconds_to_triaged·seconds_to_resolved,
pattern_disposition(숫자)·blocked, 부모·조부모는 filename과 마스킹한 cmdline만.
- **blocked 판정**: `pattern_disposition_details`의 차단 계열 플래그(process_blocked, kill_process, kill_parent,
  kill_subprocess, quarantine_file, quarantine_machine, operation_blocked, registry_operation_blocked,
  suspend_process, suspend_parent) 중 하나라도 true면 `blocked`, 아니면 detect_only(false).
**버림(절대 저장 안 함)**: 식별자 전부(id·composite_id 원문, agent_id/aid, cid/origin_cid, aggregate_id,
`*_graph_id`, event_correlation_id, indicator_id, poly_id, prevention_policy_id, falcon_host_link, logon_domain, user_id),
`device`의 나머지 전부(device_id, cid, local/external_ip, mac_address, groups, hostinfo, ou, agent_version, config_id_*, bios_*, first/last_seen),
sha1·md5, 부모·조부모의 ID·해시·user_name·user_id, show_in_ui, user_name 전부.
명령줄·경로의 `C:\Users\<이름>\`·`/home/<이름>/`·`\Device\HarddiskVolume<숫자>\Users\<이름>\` 등 사용자 폴더명은 `***`로 마스킹.
- 실제 응답 원문은 저장소·노트·로그에 저장하지 않는다. 구조 점검은 값 없는 `--field-paths`로만.

## Splunk 연계(N2에서 설정)
- 인덱스 `fiveeyes_mdr`, sourcetype `fiveeyes:mdr:alert`, 입력 `monitor://<출력 파일>`, `_time = created_timestamp`.
- 적재 파일은 0640으로 만들어 Splunk가 그룹으로 읽게 한다(정확한 소유/그룹은 N4에서 Splunk 실행 계정 확인).

## 시험
`python -m pytest collectors/falcon_alerts/tests -q` — 변환·마스킹·체크포인트·페이지네이션·중복·재시도·토큰 갱신·fixtures·CLI·유출 검사.
