# 검증 결과 · 2026-10-30

- React 프로덕션 빌드 성공 (Vite). JS 번들 약 645KB, gzip 약 193KB; 초기 로드 크기 경고만 존재.
- 백엔드: 8개 테스트 통과. 인증/허용 목록/검색 이스케이프/스트림 응답/부분 검색 경고/CORS/데모 일관성/epoch 정규화/3종 로그 정규표현식 검증.
- 실제 브라우저: 데모 로그인, KPI·3종 차트·HTTP 통계, SID 드릴다운, block 검색, 51–100 다음 페이지, 상세 원본 확인 성공. 브라우저 콘솔 error 0건.
- 모바일 기본 뷰와 1440px 데스크톱 레이아웃 확인. preview.png는 합성 데이터 화면입니다.
- 실환경 네트워크: Tailscale 100.99.159.9:8089 TCP 성공, 인증서 검증 실패(신뢰 루트), 무인증 진단 요청 HTTP 401. 192.168.20.10:8089 TCP timeout.
- 미검증: Splunk 인증 성공, 실제 세 인덱스 검색·집계 및 실제 Snort/Apache 로그 형식, Ubuntu 현장 설치/HTTPS 운영. 서버 계정/토큰 및 신뢰 CA 설정 후 scripts/check_splunk.py로 확인해야 합니다.

테스트의 MockTransport 검증은 실제 Splunk SPL 실행을 대체하지 않습니다. Splunk 버전, 역할의 검색 제한, 인덱스 권한은 현장에서 확인해야 합니다. 테스트 도구의 Starlette/httpx deprecation 경고 1건은 기능 실패가 아닙니다.
