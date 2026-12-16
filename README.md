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

## 팀 구성

| 맡은 일 | 담당 |
|---|---|
| 팀장, 메인 서버 구축, 인프라 통합, SOC 대시보드, AI 위험도 판정 모델, 단말 탐지 연동 | **김민혁** |
| 방화벽 | 김\*\* |
| IDS/IPS | 권\*\* |
| SIEM | 임\*\* |
| 업무 포털, ARTEX 공격 시험 | 이\*\* |
