-- AI 미탐 의심 티켓(실시간 연동 2단계, 결정 E3). 근거는 기존 ticket_events(웹 이벤트, Splunk 재조회)이고,
-- ticket_ai_scores는 서버가 fiveeyes_ml에서 다시 읽은 점수 스냅숏이다. 화면·보고서에 "참고용"으로 표시한다.
-- ADD COLUMN과 CREATE TABLE만 쓴다(기존 표를 다시 만들지 않음). 기존 티켓의 origin은 NULL(네트워크·MDR 그대로).
ALTER TABLE tickets ADD COLUMN origin TEXT CHECK (origin IS NULL OR origin IN ('ai_suspect'));
CREATE INDEX tickets_origin ON tickets(origin, updated_at);

CREATE TABLE ticket_ai_scores (
    id              INTEGER PRIMARY KEY,
    ticket_id       TEXT NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
    event_key       TEXT NOT NULL,
    event_time      TEXT NOT NULL,          -- 웹 이벤트 시각(KST)
    record_key      TEXT,                   -- 채점기 기록 키(index:_cd)
    src             TEXT,
    method          TEXT,
    path            TEXT NOT NULL,          -- 채점기 값(제어 문자 제거, 최대 512자)
    query           TEXT NOT NULL,          -- 채점기 값(민감 파라미터 ***, 최대 2,000자)
    risk            INTEGER NOT NULL CHECK (risk BETWEEN 0 AND 100),
    band            TEXT NOT NULL CHECK (band IN ('suspect', 'ref', 'low')),
    label           TEXT NOT NULL CHECK (label IN ('suspect_unpaired', 'suspect_paired', 'suspect_pending', 'suspect_unknown', 'ref', 'low')),
    threshold       INTEGER NOT NULL,
    evidence_json   TEXT NOT NULL,          -- 30자로 자른 근거 목록(최대 3)
    evidence_status TEXT,
    ids_state       TEXT CHECK (ids_state IS NULL OR ids_state IN ('none', 'found', 'pending', 'unknown')),
    ids_count       INTEGER,
    ids_unit        TEXT CHECK (ids_unit IS NULL OR ids_unit IN ('source', 'request')),
    ids_checked_at  TEXT,
    pairing_version TEXT NOT NULL,          -- 당시 짝짓기 방식. 방식이 바뀌어도 다시 계산하지 않는다
    model_sha256    TEXT NOT NULL,
    code_sha256     TEXT,
    scored_at       TEXT,
    attached_by     TEXT NOT NULL,
    attached_at     TEXT NOT NULL,
    UNIQUE (ticket_id, event_key)
);
CREATE INDEX ticket_ai_scores_ticket ON ticket_ai_scores(ticket_id, id);

CREATE TRIGGER ticket_ai_scores_no_update BEFORE UPDATE ON ticket_ai_scores
BEGIN SELECT RAISE(ABORT, 'ticket_ai_scores is append-only'); END;
CREATE TRIGGER ticket_ai_scores_no_delete BEFORE DELETE ON ticket_ai_scores
BEGIN SELECT RAISE(ABORT, 'ticket AI scores are never deleted'); END;
