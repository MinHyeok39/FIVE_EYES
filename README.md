# FIVE_EYES · 독립형 SOC 대시보드

React + FastAPI 애플리케이션. Splunk Web(8000)이나 Dashboard Studio에 종속되지 않습니다. 브라우저 → HTTPS SOC 서버 → HTTPS Splunk Enterprise REST API(8089) 구조입니다. Splunk 자격증명은 Python 서버에만 존재합니다.

## 포함 기능

- 다크 반응형 관제 화면, KPI 4종, 소스별 추이, 방화벽 PASS/BLOCK/미추출 비율, 인터페이스별 누적 막대
- Snort SID 상위 20개·시그니처와 이벤트 탐색 연결, Apache HTTP 상태·메서드 집계
- 1시간/6시간/24시간/7일 범위, 60초 갱신, 원본 문자열 검색, 소스 필터, 페이지 이동, 원본/필드 상세 보기
- 서버 측 집계: 이벤트 표의 5,000건 탐색 한도와 무관하게 전체 기간 집계. 집계 25초 캐시, 동시 검색 3개 제한
- 명시적인 DEMO/LIVE 표시. 연결 실패를 데모로 바꾸지 않음. Splunk 경고·권한 오류·TLS 실패 표시
- 관제 티켓: 이벤트에서 티켓 생성·근거 추가, 판정, 차단 요청 기록(실제 차단은 pfSense에서 사람이 수행), CERT 이관, 회신 기록, 종결, 전체 이력, 침해사고 보고서 Markdown 다운로드
- 일일 관제 보고서: Dashboard의 `일일 보고서`에서 대상일(기본 어제)을 골라 미리 보고 Markdown·PDF로 내려받음. 대시보드와 같은 검색·집계 함수를 써서 같은 날을 기간 지정으로 본 숫자와 같음
- OpenAPI 공개 문서 비활성화, 대시보드 자체 인증, CORS 허용 목록, 로그 응답 no-store

## 이번 환경의 실제 연결 점검 (2026-10-30, 한국 시간)

| 대상 | 확인 결과 |
|---|---|
| 192.168.20.10:8089 | 이 PC에서 TCP 4초 시간 초과 |
| 100.99.159.9:8089 | TCP 연결 성공 |
| https://100.99.159.9:8089/services/search/jobs | 기본 인증서 검증은 신뢰 루트 오류로 실패 |
| 같은 API, 인증정보 없이 진단 목적 TLS 검증 생략 | HTTP 401 확인 |

**서버 API 도달은 확인했지만, 인증된 검색과 세 인덱스의 실데이터는 아직 검증하지 못했습니다.** 자격증명이 제공되지 않았습니다. TLS 검증 생략은 무인증 진단 1회에만 사용했고 앱에는 검증 해제 옵션을 넣지 않았습니다. Ubuntu에서 같은 서버의 Splunk에 접속한다면 localhost 또는 인증서 SAN과 일치하는 내부 DNS 이름을 사용해도 됩니다.

## Ubuntu 설치 및 실행

Python 3.11 이상, Node.js 22.12 이상 필요. pnpm은 따로 설치하지 않고 `npx`로 버전을 고정해 실행합니다. 프로젝트를 Ubuntu의 원하는 디렉터리에 복사합니다. 예시 작업 위치는 `/opt/five-eyes`입니다. Python 가상환경과 Windows node_modules는 복사하지 말고 Ubuntu에서 다시 설치하세요.

```bash
cd /opt/five-eyes
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt
cd frontend
npx --yes pnpm@10.34.9 install --frozen-lockfile
npx --yes pnpm@10.34.9 build
cd ../backend
cp .env.example .env
chmod 600 .env
```

의존성을 바꿀 때도 `npx --yes pnpm@10.34.9`로 실행해 `pnpm-lock.yaml`을 pnpm으로만 갱신합니다. 빌드 결과는 다시 시작하지 않아도 바로 화면에 제공되고, 백엔드 코드를 바꿨을 때만 서비스를 다시 시작합니다. 실제 빌드에 사용한 Python 버전 고정 목록도 `backend/requirements.lock.txt`로 제공합니다. Ubuntu 설치에는 범위 지정 requirements.txt 또는 Linux에서 새로 고정한 목록을 사용하세요.

`.env`를 편집합니다. 비밀번호와 토큰을 명령줄 인수나 프런트엔드 환경변수에 넣지 마세요.

```dotenv
SPLUNK_URL=https://splunk.internal.example:8089
SPLUNK_TOKEN=<읽기 전용 서비스 계정의 토큰>
SPLUNK_CA_BUNDLE=/etc/fiveeyes/splunk-ca.pem
DEMO_MODE=false
DASHBOARD_USERNAME=analyst
DASHBOARD_PASSWORD=<8자 이상 대시보드 비밀번호>
CORS_ORIGINS=https://soc.example.internal
```

Splunk 토큰을 쓰지 않는 경우 SPLUNK_TOKEN을 비우고 SPLUNK_USERNAME/SPLUNK_PASSWORD에 전용 계정을 설정합니다. 토큰과 Basic 인증 모두 HTTPS에서만 전송합니다. 인증서는 신뢰할 CA가 발급하고 `SPLUNK_URL`에 사용하는 DNS 이름/IP가 SAN에 있어야 합니다. CA 파일만 추가해도 SAN 불일치는 해결되지 않습니다. 8089를 인터넷에 공개할 필요가 없습니다.

로컬 실행:

```bash
cd /opt/five-eyes/backend
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8001
```

로그인 후 첫 화면은 `/intro`(World 위협 지구본)이고 `관제 콘솔 진입`으로 `/console`에 들어갑니다. 콘솔 상단의 World view로 언제든 돌아갑니다. 빌드가 있으면 FastAPI가 React도 함께 제공합니다. [로컬 화면](http://127.0.0.1:8001)에서 **대시보드 계정**으로 접속합니다. Splunk Web 8000은 이 앱과 별개입니다. 원격 분석가는 HTTPS 프록시 또는 SSH 포워딩을 사용합니다.

```bash
ssh -L 8001:127.0.0.1:8001 <ubuntu-user>@100.99.159.9
```

위 명령은 분석가 PC에서 실행하고 로컬 브라우저에서 8001에 접속합니다. 일반 HTTP로 원격 인터페이스에 직접 바인딩하면 대시보드 Basic 자격증명이 보호되지 않으므로 운영에서는 제공된 `deploy/nginx.conf.example`을 실제 인증서 경로로 수정해 HTTPS를 사용하세요. FastAPI는 127.0.0.1로 유지합니다.

운영 서비스: `deploy/five-eyes.service`는 SIEM에서 실제로 쓰는 유닛(계정 `five`, 경로 `/home/five/five-eyes`, 127.0.0.1:8001)과 같습니다. 다른 위치에 설치하면 계정과 경로를 고쳐 `/etc/systemd/system/five-eyes-soc.service`로 복사하고 `sudo systemctl daemon-reload`, `sudo systemctl enable --now five-eyes-soc`를 실행합니다. `.env`는 해당 계정만 읽도록 소유권/0600 권한을 부여합니다. CA 파일도 해당 계정이 읽을 수 있어야 합니다. Nginx는 `sudo nginx -t` 성공 후 적용합니다. 호스트 방화벽과 Tailscale ACL에서 승인된 관제 PC만 HTTPS에 접근하도록 제한하세요. 인증 실패 반복 제한은 운영 프록시에 추가하세요.

티켓 저장소: 티켓은 SQLite(`SOC_DATA_DIR`, 기본 `/var/lib/five-eyes-soc`, 파일 `soc.db`, WAL 모드)에 저장하며 Splunk에는 쓰지 않습니다. 서비스는 `ProtectSystem=strict`라 이 경로에만 쓸 수 있고, 경로는 `deploy/five-eyes-soc.service.d/10-state.conf` 드롭인의 `StateDirectory`가 만듭니다. 저장소를 열 수 없으면 티켓 API만 503을 내고 관제 화면은 그대로 동작합니다.

```bash
sudo install -d -m 0755 /etc/systemd/system/five-eyes-soc.service.d
sudo install -m 0644 deploy/five-eyes-soc.service.d/10-state.conf /etc/systemd/system/five-eyes-soc.service.d/10-state.conf
sudo systemctl daemon-reload
sudo systemctl restart five-eyes-soc
```

스키마는 `backend/migrations/NNNN_이름.sql`로만 바꿉니다. 서비스 시작 때 버전을 확인해 새 스크립트만 한 트랜잭션으로 적용하고, 기존 DB가 있으면 적용 전에 `/var/lib/five-eyes-soc/backups/`에 복사합니다. DB 버전이 코드보다 새로우면 티켓 API를 끕니다.

티켓 DB 백업과 복원: 서비스는 홈 디렉터리에 쓸 수 없으므로 `five` 계정의 셸에서 실행합니다. `sqlite3` 명령 없이 표준 라이브러리만 씁니다. 서비스가 실행 중이어도 일관된 백업을 만듭니다.

```bash
cd /home/five/five-eyes
.venv/bin/python scripts/soc_db.py backup                      # ~/fe-backup/soc-db/soc-YYYYMMDD-HHMMSS.db
.venv/bin/python scripts/soc_db.py counts <파일>                # 무결성 검사와 표별 건수
.venv/bin/python scripts/soc_db.py restore <백업> <새 경로>       # 새 경로에만 복원, 덮어쓰지 않음
```

정기 백업이 필요하면 `crontab -e`에 예시처럼 넣습니다(기본 설치에는 등록하지 않습니다).

```cron
0 3 * * * cd /home/five/five-eyes && .venv/bin/python scripts/soc_db.py backup >> /home/five/fe-backup/soc-db/backup.log 2>&1
```

운영 DB를 백업으로 되돌리는 절차입니다. 지금 DB를 지우지 않고 옆으로 옮겨 둡니다. `-wal`·`-shm` 파일도 함께 옮겨야 옛 로그가 복원본에 적용되지 않습니다.

```bash
sudo systemctl stop five-eyes-soc
cd /var/lib/five-eyes-soc
mkdir replaced-YYYYMMDD
mv soc.db soc.db-wal soc.db-shm replaced-YYYYMMDD/ 2>/dev/null
/home/five/five-eyes/.venv/bin/python /home/five/five-eyes/scripts/soc_db.py restore <백업> /var/lib/five-eyes-soc/soc.db
sudo systemctl start five-eyes-soc
```

티켓 상세에는 이관 상태만 보이고, CERT의 접수 확인과 회신은 메일 등으로 받은 내용을 관제 담당자가 이관 현황의 `응답 기록`에서 기록합니다. 회신 시각은 메일 수신 시각이 아니라 기록한 때의 서버 시각(회신 기록 시각)이며, 실제 수신 시각은 회신 내용에 적습니다. 침해사고 보고서의 `CERT 응답` 절에는 접수 확인과 회신 전문이 들어가고, 처리 이력의 내용은 300자까지만 표시됩니다.

이관 현황의 기다림 기준은 `ESCALATION_WAIT_MINUTES`(기본 30분)이고 바꾸면 재시작이 필요합니다. 마이그레이션을 적용한 뒤 코드만 이전 버전으로 되돌리면 "DB가 코드보다 새로움"으로 티켓 API가 503이 됩니다(관제 화면은 유지). 이때는 `/var/lib/five-eyes-soc/backups/`의 적용 전 사본으로 위 복원 절차를 따릅니다.

### 일일 관제 보고서

- `GET /api/reports/daily?date=YYYY-MM-DD`는 미리보기 JSON, `POST /api/reports/daily`(`{date, format: md|pdf, comment, as_of?}`, `X-FE-Request: 1` 필요)는 파일을 돌려줍니다. DEMO 모드에서는 둘 다 거부합니다.
- 하루는 KST 00:00:00~23:59:59이고 비교는 전일입니다. 오늘을 고르면 00:00~미리보기 시각까지 집계하고 전일도 같은 시각까지 자릅니다(파일은 미리보기의 `as_of`로 같은 창을 씁니다). 전일 시작이 Splunk 조회 한도(30일) 밖인 날은 422입니다.
- 보고서 1건은 Splunk 검색 9건입니다(대상일·전일 × `cube`·`fw_cube`·`sid_table`·`event_ts` 5분 + 대상일 웹 제외 건수). 대시보드 기간 지정과 캐시 키가 같아, 같은 날을 60초 안에 보면 검색을 함께 씁니다. 실패한 검색이 쓰는 표만 "조회 실패(사유)"로 나오고 0으로 쓰지 않습니다.
- 수집 공백·비교 최소 건수·알려진 데이터 품질 기간은 `backend/config/rules.yaml`의 `daily_report`에 있고, 바꾸면 재시작이 필요합니다. 실습망 밖 통신 경보(출발지·목적지 어느 쪽도 Victim·WAN이 아님)는 시그니처 Top 5에서만 빼고 건수를 적습니다.
- 보고서는 저장하지 않습니다. 서비스 로그에 `daily report id=… date=… format=… generated_at=… window=… sha256=…` 한 줄만 남기며 특이사항 본문은 남기지 않습니다. 부록의 앱 버전은 서비스 시작 때 `.git`에서 읽은 커밋입니다.

### 실시간 경보 (P7-1 4단계)

- 대상은 Suricata Priority 1·2(Critical·High)뿐입니다. 대시보드와 같은 파싱·제외 규칙(응답 기반·실습망 밖 `ids_scope`, 시스템 트래픽)을 쓰고, log4j → SIEM 9997은 "오탐 의심", 192.168.20.1은 "출발지 불명(NAT)"으로 표시합니다. Snort·방화벽·웹 경보는 넣지 않습니다.
- 백엔드 조회기 하나가 30초마다 `_indextime` 체크포인트 이후 새로 색인된 경보를 검색합니다. 다만 최근 2분 안에 `/api/alerts` 요청이 있을 때만 돌고, 아무도 보지 않으면 Splunk 검색은 0건입니다. 앱의 동시 검색 3건 한도와 60초 시간 초과를 같이 씁니다.
- 묶음은 (SID, 출발지, 분)이고 ×N으로 셉니다. 메모리에 최근 200건만 두며 운영 DB에는 쓰지 않습니다(재시작하면 비워짐). 시작 직후와 2분 넘게 쉬었다 다시 돌 때는 최근 10분만 읽고 그 목록에는 토스트를 띄우지 않습니다. 건너뛴 구간은 `경보 조회 쉼 HH:MM~HH:MM`, Splunk가 10분 넘게 실패해 건너뛴 구간은 `경보 조회 실패 HH:MM~HH:MM`으로 목록에 남습니다.
- `GET /api/alerts?since=<seq>`는 메모리에서 바뀐 경보만 돌려주고 Splunk를 부르지 않습니다. 브라우저는 탭이 보일 때 10초마다 묻습니다. `GET /api/alerts/{id}/event`는 경보의 대표 이벤트를 Splunk에서 다시 읽어(1건, 60초 캐시) 이벤트 상세로 엽니다.
- 조회 회차와 검색 시간은 서비스 로그에 `alerts poll N ok: 0.123s, rows …` 한 줄씩 남습니다(부하 측정용).
- 화면 문구는 `30초마다 확인 · 최대 약 1분 지연`입니다(인트로·콘솔). 인트로 최근 경보 목록은 최근 1시간만 보이고, 콘솔 종 목록은 서버 기동 후 최근 200건입니다. 요청 내용은 경보 원문 한 줄을 텍스트로만 200자까지 보여 줍니다.

SID가 없는 IDS 줄(pfSense의 `SnortStartup`·`SuricataStartup` 시작 알림, Snort 정지 때의 `*** Caught Term-Signal`)은 탐지 아님으로 보고 모든 집계·Top·경보에서 뺍니다(일일 보고서 수치 포함). 데이터 품질 줄에 `IDS 엔진 알림(시작·정지) n건 제외`로 표시하고, 이벤트 탐색 목록에는 그대로 남깁니다.

개발 시 백엔드는 8001로 실행하고 별도 터미널에서 `cd frontend && npx --yes pnpm@10.34.9 dev`를 실행합니다. Vite 5173이 `/api`만 백엔드로 프록시합니다. Splunk 자격증명은 Vite가 읽지 않습니다.

## 데모 확인

`backend/.env`의 `DEMO_MODE=true`와 대시보드 비밀번호를 설정하면 Splunk 없이 모든 화면을 확인할 수 있습니다. 화면에 DEMO가 표시됩니다. 데모는 360개 합성 로그를 같은 데이터에서 일관되게 집계합니다. 실제 연결은 `DEMO_MODE=false`로 다시 실행한 후 점검하세요.

## Splunk 최소권한

전용 역할/서비스 사용자를 만들고 관리자가 해당 버전의 역할 편집 화면에서 다음을 적용합니다.

1. 검색을 위한 `search` capability만 필요한 범위에서 부여하고 inherited role의 추가 권한을 검토합니다. admin/power 계정을 재사용하지 않습니다.
2. 검색 가능 인덱스는 `fiveeyes_fw`, `fiveeyes_ids`, `fiveeyes_web` 세 개로 제한합니다. `*`, `_internal`, `_audit` 등을 허용하지 않습니다. 기본 인덱스와 inherited role의 index allowlist도 확인합니다.
3. 인덱스 기록/삭제, 입력 설정 변경, 사용자·역할 관리 권한을 부여하지 않습니다. 서비스 계정은 토큰을 사용할 수 있게 관리자가 설정하고 필요한 만료·회전 정책을 적용합니다.
4. 검색 동시성·시간·메모리 quota를 정합니다. REST 접근은 Ubuntu 대시보드 서버로 제한합니다.

앱에서는 임의 SPL을 받지 않고 인덱스/시간 범위를 허용 목록으로 고정합니다. 문자열 검색은 JSON으로 이스케이프한 `mvcount(split(lower(_raw),lower(...)))>1`이므로 파이프 명령이나 와일드카드를 실행하지 않습니다. CORS는 인증/방화벽의 대체 수단이 아닙니다. 대시보드 계정은 단일 공유 분석가 계정이며 개별 사용자 감사/SSO가 필요하면 조직 인증 프록시를 추가해야 합니다. 브라우저는 대시보드 자격증명을 메모리에만 보관하며 로그아웃/새로고침하면 사라집니다.

## 파서와 통계 해석

pfSense는 `filterlog[40302]: 1,6,,1000000103,em3,match,block,in,4,...`와 PID 없는 형식을 모두 지원합니다. 공통 CSV 헤더의 5번째 인터페이스, 7번째 action, 8번째 방향을 추출합니다. IPv4/IPv6별 주소 위치는 다르므로 임의로 IP 필드를 추측하지 않습니다. 원본 로그는 상세에서 제공합니다.

Snort는 `[gid:sid:rev] message [**]` fast/syslog 경보와 이미 추출된 `sid`/`signature_id`를 지원합니다. Apache는 일반 Common/Combined 접근 로그의 `"METHOD URI HTTP/version" status`와 기존 `status`/`method` 필드를 지원합니다. JSON Snort, 사용자 지정 Apache 형식, 오류 로그는 추가 추출 규칙이 필요할 수 있으며 미추출은 `unparsed`로 보존합니다. 실제 Snort/Apache 원본은 제공되지 않아 현장 파서 검증이 남아 있습니다.

방화벽 BLOCK 비율은 **기록된 이벤트 기준**입니다. 전체 패킷 차단률이 아닙니다. 웹 인덱스는 `backend/config/rules.yaml`의 `web_sourcetypes`(지금 `access_combined`)만 모든 집계와 이벤트 목록에 씁니다. 같은 인덱스의 다른 sourcetype(예: `apache_error`, 2026-11-07 시간대 설정 오류로 시각이 9시간 이르게 저장됨)은 빼고, 데이터 품질 패널에 건수만 표시합니다. IDS 건수는 경보 이벤트 수이며 고유 공격 수가 아닙니다. 결과가 없는 인덱스는 수집 누락/기간 내 데이터 없음/권한 부족을 구분해 운영자가 확인해야 합니다. 시간별 추이는 이벤트가 있는 버킷만 반환하며, 빈 버킷은 데이터가 없는 공백입니다. 이벤트 표의 조회 기준 시각은 매 요청 갱신되므로 실시간 유입 시 페이지 간 중복/이동이 있을 수 있습니다. 통계와 표는 독립 검색이며 수 초 차이의 수집 이벤트가 다를 수 있습니다.

## 검증

```bash
cd /opt/five-eyes/backend
../.venv/bin/python -m pytest tests -q
../.venv/bin/python ../scripts/check_splunk.py
```

검사 스크립트는 TLS 검증과 서버 인증을 거쳐 `makeresults` 실행 및 세 인덱스의 24시간 count/last_seen만 출력하고 비밀번호/토큰/원본 로그는 출력하지 않습니다. DEMO 상태에서는 실연결 점검을 거부합니다.

API 수동 검증(비밀번호는 curl의 대화형 입력 사용):

```bash
curl --user analyst http://127.0.0.1:8001/api/health
curl --user analyst 'http://127.0.0.1:8001/api/overview?range=24h'
curl --user analyst 'http://127.0.0.1:8001/api/events?range=24h&source=fiveeyes_fw&q=block&limit=10'
```

`health`가 `mode=live`, `authenticated_search=true`인지 확인하고 각 인덱스 수치/last_seen를 Splunk Search의 **같은 earliest/latest epoch**로 비교합니다. 대시보드 응답에 해당 경계를 포함합니다. API 문서는 공개하지 않으며 지원 API는 위 세 가지 GET입니다.

통합 승인 체크: (1) 기간/소스/문자열 검색 및 다음 페이지, (2) SID 클릭으로 IDS 검색, (3) 상세 원본 로그와 필드, (4) 허용되지 않은 Origin에 CORS 헤더 없음, (5) 인증 없는 API는 401, (6) 잘못된 서버 인증은 502이고 비밀 미노출, (7) Splunk 중단 시 오류 표시 및 데모 전환 없음, (8) 개발자 도구에서 Splunk 토큰이 브라우저 요청/번들에 없는지 확인.

검색 한 건마다 제한 시간 60초(`SPLUNK_SEARCH_TIMEOUT_SECONDS`, 넘으면 HTTP 504 "조회 시간 초과"), 동시 검색 3건, 결과 5,001행(넘으면 HTTP 413 "결과가 너무 많습니다"), 응답 8MB 상한을 적용합니다. 시간 초과나 행 상한으로 앱이 연결을 끊으면 Splunk가 export 작업을 곧바로 끝내고 지웁니다. 한 번에 14일을 넘거나 현재부터 30일보다 앞선 기간은 Splunk가 조용히 잘라 0건처럼 보일 수 있어 앱이 먼저 422로 거부합니다(`soc_reader`의 `srchTimeWin`·`srchTimeEarliest`와 같은 값). KPI의 직전 기간이 이 한도를 넘으면 그 기간은 검색하지 않고, KPI 값은 그대로 주되 증감만 "비교 불가"(`delta_pct=null`)로 응답합니다. Splunk 검색 경고가 있으면 부분 통계를 정상 수치로 표시하지 않고 실패 처리합니다.

공식 REST Search API 기준: [Splunk Enterprise Search endpoints](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/9.4/search-endpoints/search-endpoint-descriptions). 서버는 POST `/services/search/jobs/export`, `output_mode=json`, `earliest_time`/`latest_time`을 사용하고 줄 단위 JSON의 최종 결과만 읽습니다.

## 알려진 한계

- **공용 계정:** 대시보드 로그인은 계정 하나를 함께 씁니다. 티켓 이력의 `actor`는 그 계정명이므로 **개인을 구별할 수 없습니다.** 담당자(`assignee`)는 자유 입력이며 인증과 연결되어 있지 않습니다. 침해사고 보고서 머리글에도 "처리 계정: 공용"으로 표시합니다.
- **평문 비밀번호:** `backend/.env`의 `DASHBOARD_PASSWORD`는 평문으로 저장됩니다. 파일 권한과 Git 제외로만 보호하므로 `.env`를 복사·공유하지 마세요.

## 지도 데이터 출처

지도 데이터: Natural Earth (공개 도메인). `world-atlas` 패키지의 `land-110m`을 번들에 포함하며 외부로 요청하지 않습니다.
