# FIVE_EYES AI 웹 위험도 모델

웹 접속 로그의 요청줄(메서드 + URI) 하나에 0~100의 위험도를 매기는 모델과, 그 모델을 SIEM에서 돌리는 운영 채점기 코드다.
위험도 38 이상이면 공격 의심으로 보고 점수 근거를 함께 남긴다.

이 저장소에는 **코드와 문서만** 있다.

- 넣지 않은 것: 학습 데이터, 시험 결과, Artex 결과, 요청줄 원문, 로그, 자격 증명, 모델 파일. `.gitignore`가 허용 목록 방식으로 막는다.
- 운영 모델 파일은 sha256만 적었다. 모델 안에 학습 데이터에서 배운 문자 묶음 목록이 들어 있기 때문이다.
- 그래서 이 저장소만으로는 학습도 채점도 다시 돌릴 수 없다. 스크립트는 SIEM 서버의 작업 폴더(`/home/five/fe-ml`)와 그 안의 데이터·모델을 전제로 한다.

## 폴더 구조

```
.
├── README.md
├── requirements.txt            학습·운영 환경 패키지(같은 버전)
├── requirements-extract.txt    Splunk 추출 스크립트용 패키지
├── scripts/                    모델 개발 J2~J7: 데이터, 특징, 학습, 기준점, 설명
├── j4_final/                   운영 모델(m3_final) 최종 학습·시험·확인 채점
├── scorer/                     운영 채점기
│   ├── run_scorer.py, scorer/, lib/   운영 코드 사본(/opt/fiveeyes-ml, 묶음 692cce69)
│   └── tests/, tools/, observe/       단위 시험·재생 시험·관찰 점검 사본(~/fe-ml/rt)
├── verdict/                    1단계 관찰 합격 판정
├── artex2/                     Artex 2차 AI 단독 채점
└── artex3/                     Artex 3차 채점·분류 규칙 시험·웹 로그 추출
```

- `scripts/`는 서버 작업 폴더의 파일 그대로다.
- 나머지 폴더(`scorer/`, `j4_final/`, `verdict/`, `artex2/`, `artex3/`)는 서버의 원래 위치에서 복사한 사본이다.
  - 사본 안의 경로는 원래 위치 기준 절대 경로 그대로다.
  - `scorer/tests/test_record.py` 하나만 원본과 다르다. 시험용 가짜 줄의 공인 IP 형태 값을 문서용 예약 대역(203.0.113.0/24)으로 바꿨다. 아래 표에 적었다.
- `scorer/` 아래 배치는 원래 작업 폴더 `~/fe-ml/rt`와 같다. 그래서 `scorer/tests`의 시험이 사본 자리에서 그대로 돈다.

## Python과 패키지

| 용도 | 실행 Python | 패키지 |
|---|---|---|
| 학습·평가·설명(`scripts/`, `j4_final/`, `artex3/cand_risk.py`) | `~/fe-ml/.venv-ml/bin/python` (3.14.4) | `requirements.txt` |
| 운영 채점기(`scorer/`, `verdict/`, `artex2/`, `artex3/score3.py`) | `/opt/fiveeyes-ml/venv/bin/python -I -B` (3.14.4) | `requirements.txt`와 같은 버전 |
| Splunk 웹 로그 추출(`scripts/j4_extract.py`, `j4_final/j4_confirm_extract.py`, `artex3/extract3_web.py`) | `/usr/bin/python3` (3.14.4) | `requirements-extract.txt` |

- 모델 파일은 특징 코드 `j2_common`을 참조한다. 모델을 읽을 때는 `scripts/`(운영에서는 `scorer/lib/`)가 `sys.path`에 있어야 한다.
- 단위 시험 예: `FEML_TEST_TMP=<임시 폴더> /opt/fiveeyes-ml/venv/bin/python -B -m unittest discover -s scorer/tests`(서버에서)

## 자격 증명을 읽는 곳(값은 이 저장소에 없음)

| 코드 | 읽는 곳 |
|---|---|
| 운영 채점기(`scorer/scorer/sources.py`, `config.py`) | Splunk 접속 토큰: systemd credential 폴더(`$CREDENTIALS_DIRECTORY/splunk_token`) |
| | 주소·계정 이름: 환경 변수 `FEML_SPLUNK_URL`, `FEML_SPLUNK_USER` 등(systemd `Environment=`) |
| 추출 스크립트(`scripts/j4_extract.py`, `j4_final/j4_confirm_extract.py`, `artex3/extract3_web.py`) | 서버의 `/home/five/five-eyes/backend/.env`에서 `SPLUNK_URL`, `SPLUNK_TOKEN`, `SPLUNK_CA_BUNDLE`을 메모리로만 읽음 |
| 관찰 점검(`scorer/observe/daily_check.py`, `verdict/ext_check.py`) | 저장소 밖 `scripts/splunk_run.py`를 그대로 불러 씀(같은 `.env`) |

- 코드에 있는 계정 이름(`soc_api`, `soc_reader`, `fe_ml_reader`)은 검색 계정이 맞는지 확인하는 데만 쓴다. 로그인에는 쓰지 않는다.
- 시험 코드의 값(`scorer/tests`)은 임시 폴더에 쓰는 가짜 값이다.

## 모델 구조와 기준점

운영 모델 `m3_final.joblib`. 저장소에 넣지 않았다.

- 서버 위치: `/opt/fiveeyes-ml/model/m3_final.joblib`, 원본 `~/fe-ml/models/j4/m3_final.joblib`
- 크기: 614,418바이트
- sha256 `db7c89100ff29bb2cee9545553ef0f9cfd531d7fdafc8b112f774c17ace7bc20`
- 넣지 않은 까닭: TF-IDF 단계가 학습 데이터에서 배운 문자 1~4글자 묶음 20,000개를 목록으로 갖고 있다. 이 목록은 요청줄 조각이다.

입력은 요청줄의 메서드와 URI뿐이다(51열 = URI 문자열 1 + 손 특징 50).

1. URI 문자열: TF-IDF 문자 1~4글자 묶음 → 카이제곱으로 500개 선택
2. 손 특징 50개는 그대로 통과한다.
   - B 39개: 길이, 특수문자 수, 인코딩 횟수, 엔트로피, 경로 깊이, 확장자, 메서드 등
   - K 11개: SQL, XSS, 명령, 경로 이동 등 유형별 키워드 표시
3. HistGradientBoosting 분류기(max_iter 200, learning_rate 0.1, max_leaf_nodes 31)
4. 시그모이드 보정(CalibratedClassifierCV, 학습된 분류기를 고정한 채 보정)
5. 위험도 = round(100 × 공격 확률), 0~100 정수

기준점은 **38**이다(`scorer/scorer/config.py`의 `THRESHOLD`).

- 실제 정상 사용자 요청줄을 그룹 단위 교차 채점해, 정상 요청줄 오경보가 1% 이하인 가장 낮은 값으로 정했다(`scripts/j4_threshold_cv.py`, `scripts/j4_threshold_sensitivity.py`).
- 운영 채점기는 1단계(기록만, 알림·화면 표시 없음)로 돈다. 38 이상인 줄에만 점수 근거(`j5_explain`)를 붙여 기록한다.

비교용으로 만든 후보 모델(m3_cand)은 고정 합격 기준에서 불합격이어서 넣지 않았다.

## 실행 순서

각 단계는 앞 단계 출력과 잠근 파일의 sha256을 확인하고 시작한다.

1. **J2 첫 모델**: `j2_fetch_external` → `j2_build_data` → `j2_features` → `j2_train_eval` → `j2_tables`(`j2_followup_reclass`는 후속 재분류 1건)
2. **J4 실제 정상 트래픽으로 재학습**: `j4_extract` → `j4_plan_counts` → `j4_build_data` → `j4_verify_build` → `j4_train_eval` → `j4_report` → `j4_threshold_cv` → `j4_threshold_sensitivity`
3. **J4 최종 모델**: `j4_final/j4_e2_unseen` → `j4_final/j4_final_train`(m3_final 생성) → `j4_final/j4_final_test`
   - 확인용 수집: `j4_confirm_extract` → `j4_confirm_score`
4. **J5 점수 근거**: `j5_build_baseline` → `j5_explain` → `j5_explain_check`
5. **운영 채점기**: `scorer/tests` 단위 시험 → 재생 시험(`scorer/tools/replay_driver` → `scorer/tools/check_replay`) → 설치
   - 설치 뒤 systemd 타이머가 매분 5초에 `/opt/fiveeyes-ml/venv/bin/python -I -B /opt/fiveeyes-ml/run_scorer.py --once`를 실행한다.
6. **관찰**: `scorer/observe/daily_check`(일일 점검), `verdict/ext_check`(1단계 관찰 합격 판정)
7. **J7 후보 모델(참고용)**: `j7_feature_check` → `j7_build_data` → `j7_train`
8. **Artex 시험 채점**
   - 2차: `artex2/score_all`
   - 3차: 분류 규칙 v2 시험(`ssrf_v2_check`, 저장소에 없음) → `artex3/extract3_web` → `artex3/score3`
   - Artex 결과는 시험 전용이다. 학습, 기준점 조정, 모델 변경에 쓰지 않는다.

## 파일 역할

### scripts/ — 모델 개발(J2~J7)

| 파일 | 역할 |
|---|---|
| `j2_common.py` | 요청줄 파싱, 정규화, 인코딩 풀기, 손 특징 B, 키워드 표시 K 공통 코드. 운영 `scorer/lib/j2_common.py`와 같은 파일 |
| `j2_fetch_external.py` | 공개 공격 문자열 목록을 커밋 고정으로 내려받음 |
| `j2_build_data.py` | 합성 정상, 공개 공격, 시험 세트 만들기 |
| `j2_features.py` | 행마다 B·K 특징 계산, 제외 열 검사 |
| `j2_train_eval.py` | M1~M3 비교, 보정한 모델, 기준점, 평가 E1~E4, 설명 |
| `j2_tables.py` | J2 결과를 보고서 표(CSV·Markdown)로 |
| `j2_followup_reclass.py` | 팀장 결정에 따른 시험 줄 재분류 |
| `j4_extract.py` | Splunk에서 실제 정상 사용자 트래픽 추출(시스템 Python) |
| `j4_plan_counts.py` | 학습·시험 구성안 건수 |
| `j4_build_data.py` | J4 데이터 만들기 |
| `j4_verify_build.py` | J4 데이터 재생성 뒤 네 가지 검사 |
| `j4_train_eval.py` | 실제 정상 트래픽을 넣은 M2·M3 예비 재학습과 비교 |
| `j4_report.py` | J4 보고서 표 |
| `j4_threshold_cv.py` | 요청줄 그룹 교차 채점으로 기준점 규칙 수정 |
| `j4_threshold_sensitivity.py` | 기준점 민감도(위험도 25~40) |
| `j5_build_baseline.py` | 점수 근거 모듈의 기준값 |
| `j5_explain.py` | 점수 근거 표시 모듈. 운영 `scorer/lib/j5_explain.py`와 같은 파일 |
| `j5_explain_check.py` | 점수 근거 모듈 검사 |
| `j7_common.py` | J7 특징 코드. `j2_common`과 같고 키워드 표시만 파라미터 단위로 계산 |
| `j7_feature_check.py` | `j7_common`이 K 말고는 `j2_common`과 같은 값을 내는지 검사 |
| `j7_build_data.py` | 후보 모델 데이터 만들기 |
| `j7_train.py` | 후보 모델 학습, 기준점, 합격 판정 |

### j4_final/ — 운영 모델 최종 학습·시험(원래 위치 `reports/j4/`)

| 파일 | 역할 |
|---|---|
| `j4_e2_unseen.py` | 학습에 없던 공격 유형 탐지율(E2) |
| `j4_final_train.py` | 최종 M3(= m3_final) 학습과 점수 척도 확인 |
| `j4_final_test.py` | 최종 M3 시험 세트 평가 |
| `j4_confirm_extract.py` | 확인용 수집 추출(위험도 계산 없음) |
| `j4_confirm_score.py` | 확인용 수집 채점 |

### scorer/ — 운영 채점기

운영 코드 사본(원래 위치 `/opt/fiveeyes-ml`, 묶음 `692cce69`, 바이트 그대로)

| 파일 | 역할 |
|---|---|
| `run_scorer.py` | 실행 시작점(`--once`) |
| `scorer/__main__.py` | 명령줄 처리(운영: Splunk, 재생 시험: 파일) |
| `scorer/run.py` | 타이머 1회 실행 흐름 |
| `scorer/sources.py` | 이벤트 가져오기(Splunk 또는 재생 파일) |
| `scorer/record.py` | 요청줄 파싱, 제외 규칙, 가림 처리, 길이 제한 |
| `scorer/score.py` | 잠근 모델과 특징 코드로 위험도 계산 |
| `scorer/evidence.py` | 위험도 38 이상인 줄의 점수 근거 |
| `scorer/integrity.py` | 시작 검사(파일 sha256, 패키지 버전). 하나라도 틀리면 채점하지 않음 |
| `scorer/checkpoint.py` | 처리 위치와 중복 방지 기록 |
| `scorer/writer.py` | 결과를 JSON 줄 파일에 덧붙여 씀(Splunk가 수집) |
| `scorer/config.py` | 설정(경로·주소는 systemd 환경 변수에서 읽음), 기준점 38 |
| `scorer/logfmt.py` | 로그 형식 |
| `lib/j2_common.py`, `lib/j5_explain.py` | 잠근 특징 코드와 점수 근거 모듈 |

운영 묶음에 있는 모델 외 파일(`VERSION`, `expect.json`, `MANIFEST.sha256`, `model/*.json`)은 코드가 아니어서 넣지 않았다.

시험·점검 사본(원래 위치 `~/fe-ml/rt`)

| 파일 | 역할 |
|---|---|
| `tests/common.py`, `tests/test_run.py`, `tests/test_state.py` | 채점기 단위 시험(원본과 같음) |
| `tests/test_record.py` | 채점기 단위 시험. 원본 `7e2fa643`에서 가짜 줄 IP 5곳만 예약 대역으로 바꿈(사본 `0a1eeed9`). 시험 16개가 원본과 똑같이 통과 |
| `tools/replay_driver.py` | 재생 시험 구동(1분마다 새 프로세스) |
| `tools/check_replay.py` | 재생 시험 판정(C1~C9) |
| `tools/reference_score.py` | 채점기와 따로 쓴 참조 점수(C1 대조) |
| `tools/fault_run.py` | 고장 하나를 넣고 1회 실행 |
| `tools/build_artex_input.py` | 재생 입력 A 만들기 |
| `observe/daily_check.py` | 1단계 관찰 일일 점검 |
| `observe/rescore.py` | 설치된 묶음 코드로 다시 채점해 점수 일치 대조 |

### verdict/, artex2/, artex3/

| 파일 | 원래 위치 | sha256 앞 8자 | 역할 |
|---|---|---|---|
| `verdict/ext_check.py` | `tmp/ml1_observe/verdict_20261130/` | `e93b23b6` | 1단계 관찰 합격 판정 보조(조회·집계만) |
| `artex2/score_all.py` | `tmp/ml1_observe/artex2_ai_only_20261201/` | `b1c3e439` | Artex 2차 공격 요청 전체를 운영 채점기와 같은 코드·모델로 채점(AI 단독 탐지율). `artex3/score3.py`가 불러 씀 |
| `artex3/score3.py` | `tmp/ml1_observe/artex3_criteria_20261201/` | `9c77c0e4` | Artex 3차 채점. 운영 모델과 후보(참고)를 기준점 38로 나란히 |
| `artex3/cand_risk.py` | 같은 폴더 | `532aa28d` | 후보 모델 채점 도우미(38 이상 여부만 돌려줌) |
| `artex3/extract3_web.py` | 같은 폴더 | `e449413a` | Artex 3차 웹 접속 로그 추출(시스템 Python) |

Artex 3차 기준·스크립트는 SIEM에 잠근 원본(`tmp/ml1_observe/artex3_criteria_20261201/`)이 기준이며, 이 저장소의 사본과 다를 수 있다.

- 기준 문서(`00_criteria.md`)와 분류 규칙표(`rules_web.tsv`)는 코드가 아니어서 넣지 않았다.
- 분류 규칙 v2 시험 `ssrf_v2_check.py`는 넣지 않았다.
  - 원본 sha256: `0b1303ce3f2ade623244cb42cf11cedd6313f594c5a321a6d54f616971951004`
  - 까닭: 시험용 경계 줄 하나가 공인 IP 형태 값에 기대는데, 예약 대역 값으로 바꾸면 그 줄의 분류가 달라진다.

## 넣지 않은 것

- 데이터(`data/`), 시험·보고 결과(`reports/`), 임시 작업(`tmp/`), 채점기 원본 작업 폴더(`rt/`: 재생 입력, 패키지 파일, 배포 설정 포함)
- Artex 결과와 요청줄 원문이 든 파일(CSV, JSON, TSV, 로그)
- 자격 증명 파일(`.env` 등)
- 모델 파일 전부. 운영 모델은 sha256만 위에 적었다. J2·J4 중간 모델과 J7 후보 모델도 넣지 않았다.
- 가상환경(`.venv-ml/`), `__pycache__/`
