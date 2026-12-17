# FIVE_EYES

**AI 기반 위협 대응 보안 체계**

가상 공항 업무 포털을 대상으로 공격 시험부터 방화벽, IPS, SIEM, SOC 대시보드, 티켓 처리까지 하나로 이어지는 탐지·대응 체계를 구축한 보안 LAB 프로젝트입니다. 웹 요청 위험도를 판정하는 AI 모델과 단말 탐지(CrowdStrike Falcon)를 함께 연동했습니다.

| 항목 | 내용 |
|---|---|
| 과정 | SK쉴더스 루키즈 최종 프로젝트 |
| 기간 | 2026.10.19 – 2026.12.18 |
| 팀 | FIVE_EYES · 5명 |
| 역할 | 팀장 |
| 담당 | 메인 서버 구축, 인프라 통합, SOC 대시보드, AI 위험도 판정 모델, 단말 탐지 연동 |

<br>

## 결과

- 공격 시험: ARTEX로 12가지 공격 유형의 요청 2,554건을 보내 615건(24.1%)이 경보 없이 서버에 도달한 것으로 추정
- 미탐 감소: 탐지 룰 보완(커스텀 룰 46개 → 68개) 뒤 55건 재시험에서 52건 차단, 경보 없이 도달한 비율 5.5%
- AI 위험도 판정: 룰 보완 전 Suricata가 놓친 공격 형태 13개 모두 기준(38점) 이상, 새로 수집한 정상 요청 368개 중 오경보 3개(0.8%)
- 관제 대응: 경보 접수부터 티켓 판정, 차단 요청, CERT 이관까지 대시보드 한 화면에서 처리

![룰 보완 전후 비교](https://velog.velcdn.com/images/mh_security/post/ebf95481-23fa-4761-a80f-682c715f4ca6/image.png)

<br>

## 화면

![SOC 대시보드 작업 화면](https://velog.velcdn.com/images/mh_security/post/0bfaec68-e27f-4095-8f88-655d2c907c05/image.png)

SOC 대시보드 작업 화면: 공격 경로 맵, 탐지·차단·단말 탐지·AI 위험 판정 수치, 탐지 유형과 공격자·출발지, 실시간 로그

![티켓 상세 화면](https://velog.velcdn.com/images/mh_security/post/9a34b5cc-3b64-4ec1-bbd1-a821e44ffdec/image.png)

티켓 상세 화면: 판정, 차단 요청, CERT 이관을 한 화면에서 처리

<br>

## 구성

```mermaid
flowchart LR
    A["공격 시험<br/>ARTEX · Kali"] --> B["외부 방화벽<br/>pfSense"]
    B --> C["IPS<br/>Suricata"]
    C --> D["업무 포털<br/>DMZ"]
    D --> E["내부 방화벽<br/>pfSense"]
    E --> F["DB<br/>내부망"]
    B -.-> G["SIEM<br/>Splunk"]
    C -.-> G
    D -.-> G
    G --> H["SOC<br/>대시보드"]
    G -->|웹 로그| I["AI 위험도<br/>판정 모델"]
    I --> H
    J["단말 탐지<br/>Falcon"] -.-> H
    H --> K["티켓<br/>CERT 이관"]
```

<br>

## 저장소 구성

| 폴더 | 내용 |
|---|---|
| [`dashboard/`](dashboard) | 독립형 SOC 대시보드 (React · FastAPI). Splunk 연동 경보 조회, 관제 티켓과 CERT 이관, 침해사고 보고서, 일일 보고서, CrowdStrike Falcon 경보 수집 |
| [`ai-model/`](ai-model) | 웹 요청줄에 0~100 위험도를 매기는 AI 위험도 판정 모델(TF-IDF · HistGradientBoosting)과 SIEM에서 도는 운영 채점기 |

방화벽·IPS·SIEM 설정과 공격 대상 포털은 이 저장소에 넣지 않았습니다. 폴더별 실행 방법은 각 폴더의 README에 있습니다.

<br>

## 기술 스택

| 구분 | 기술 |
|---|---|
| 보안 장비 | pfSense, Suricata, Splunk, CrowdStrike Falcon |
| 공격 시험 | ARTEX, Kali Linux |
| 개발 | React, FastAPI, Python, scikit-learn |
| 환경 | VMware, Ubuntu, Tailscale |

<br>

## 한계와 개선 방향

- 룰 68개 중 6개는 경보로 운영 중이며, 오탐을 확인한 뒤 차단으로 전환
- AI 판정은 요청 한 줄 단위라 앞뒤 요청의 문맥을 보지 못함. Encoder 구조와 세션 단위 판정이 개선 방향
- 단말은 탐지 전용 정책이라 자동 격리가 없음. 탐지 뒤 격리까지 이어지는 대응 절차가 과제
- WAF 없이 측정함. 같은 요청을 WAF 기록과 비교해 보는 것이 다음 단계
- 판정 기준을 짧은 시험 기간에 정함. 운영 로그가 쌓이면 기준을 다시 계산해야 함

<br>

## 팀 구성

| 맡은 일 | 담당 |
|---|---|
| 팀장, 메인 서버 구축, 인프라 통합, SOC 대시보드, AI 위험도 판정 모델, 단말 탐지 연동 | **김민혁** |
| 방화벽 | 김\*\* |
| IDS/IPS | 권\*\* |
| SIEM | 임\*\* |
| 업무 포털, ARTEX 공격 시험 | 이\*\* |

<br>

## 관련 글

- [FIVE_EYES 프로젝트 1 | 주제를 고른 이유와 직접 만들기로 한 것들](https://velog.io/@mh_security/FIVEEYES-프로젝트-주제를-고른-이유와-직접-만들기로-한-것들)
- [FIVE_EYES 프로젝트 2 | 만들고 시험해 보니: 막힌 것, 경보 없이 들어온 것, 고친 것](https://velog.io/@mh_security/FIVEEYES-프로젝트-2-만들고-시험해-보니-막힌-것-경보-없이-들어온-것-고친-것)
