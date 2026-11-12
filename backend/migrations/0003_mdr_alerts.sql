-- MDR (SK쉴더스 / CrowdStrike Falcon) 단말 탐지를 관제 담당자가 Falcon 콘솔에서 보고 입력한 기록.
-- 백엔드가 검증할 수 없으므로 근거 이벤트(ticket_events)와 섞지 않고 별도 표에 둔다.
-- 화면·보고서에 "담당자 입력 · Falcon 콘솔 기준 · 시스템 검증 안 됨"으로 표시한다.
-- ticket_history와 같이 추가 전용: 잘못 넣은 값은 메모로 정정하고, 수정·삭제하지 않는다.
ALTER TABLE tickets ADD COLUMN source TEXT NOT NULL DEFAULT 'network' CHECK (source IN ('network', 'mdr'));
-- 이전 버전의 티켓은 전부 네트워크 구간(Suricata·Splunk) 출처이고, DEFAULT가 그 값을 채운다.

CREATE TABLE ticket_mdr_alerts (
    id              INTEGER PRIMARY KEY,
    ticket_id       TEXT NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
    detected_at     TEXT NOT NULL,
    host_name       TEXT NOT NULL,
    vendor_severity TEXT NOT NULL CHECK (vendor_severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    detection_name  TEXT NOT NULL,
    file_sha256     TEXT,
    console_url     TEXT,
    note            TEXT,
    entered_by      TEXT NOT NULL,
    entered_at      TEXT NOT NULL
);
CREATE INDEX ticket_mdr_alerts_ticket ON ticket_mdr_alerts(ticket_id, id);

CREATE TRIGGER ticket_mdr_alerts_no_update BEFORE UPDATE ON ticket_mdr_alerts
BEGIN SELECT RAISE(ABORT, 'ticket_mdr_alerts is append-only'); END;
CREATE TRIGGER ticket_mdr_alerts_no_delete BEFORE DELETE ON ticket_mdr_alerts
BEGIN SELECT RAISE(ABORT, 'ticket MDR alerts are never deleted'); END;
