-- Tickets are operating records: nothing here is ever deleted, and history is append-only.
-- Enumerated values and index names are validated by the app, so a new evidence source needs no table rebuild.
CREATE TABLE tickets (
    id                TEXT PRIMARY KEY,
    title             TEXT NOT NULL,
    summary           TEXT NOT NULL DEFAULT '',
    severity          TEXT NOT NULL,
    verdict           TEXT NOT NULL DEFAULT 'pending',
    status            TEXT NOT NULL DEFAULT 'new',
    attack_success    TEXT NOT NULL DEFAULT 'unknown',
    assignee          TEXT NOT NULL DEFAULT '',
    created_by        TEXT NOT NULL,
    primary_src       TEXT,
    primary_dst       TEXT,
    attacker_label    TEXT,
    escalation_reason TEXT,
    recommendation    TEXT,
    cert_reply        TEXT,
    close_reason      TEXT,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    closed_at         TEXT
);
CREATE INDEX tickets_status ON tickets(status, updated_at);

-- FE-YYYYMMDD-NNN numbering, one row per KST day.
CREATE TABLE ticket_sequence (
    day     TEXT PRIMARY KEY,
    last_no INTEGER NOT NULL
);

-- Evidence snapshot: stays readable after Splunk retention passes.
CREATE TABLE ticket_events (
    id          INTEGER PRIMARY KEY,
    ticket_id   TEXT NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
    event_key   TEXT NOT NULL,
    event_index TEXT NOT NULL,
    sourcetype  TEXT,
    event_time  TEXT NOT NULL,
    engine      TEXT,
    action      TEXT,
    src         TEXT,
    dst         TEXT,
    dport       TEXT,
    proto       TEXT,
    signature   TEXT,
    sid         TEXT,
    threat_type TEXT,
    raw_excerpt TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    detail_json TEXT NOT NULL,
    attached_by TEXT NOT NULL,
    attached_at TEXT NOT NULL,
    UNIQUE (ticket_id, event_key)
);

CREATE TABLE ticket_history (
    id         INTEGER PRIMARY KEY,
    ticket_id  TEXT NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
    at         TEXT NOT NULL,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    from_value TEXT,
    to_value   TEXT,
    note       TEXT
);
CREATE INDEX ticket_history_ticket ON ticket_history(ticket_id, id);

CREATE TABLE response_requests (
    id           INTEGER PRIMARY KEY,
    ticket_id    TEXT NOT NULL REFERENCES tickets(id) ON DELETE RESTRICT,
    type         TEXT NOT NULL,
    target       TEXT NOT NULL,
    reason       TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'requested',
    handled_by   TEXT,
    handled_at   TEXT,
    note         TEXT
);
CREATE INDEX response_requests_ticket ON response_requests(ticket_id, id);

CREATE TRIGGER ticket_history_no_update BEFORE UPDATE ON ticket_history
BEGIN SELECT RAISE(ABORT, 'ticket_history is append-only'); END;
CREATE TRIGGER ticket_history_no_delete BEFORE DELETE ON ticket_history
BEGIN SELECT RAISE(ABORT, 'ticket_history is append-only'); END;
CREATE TRIGGER tickets_no_delete BEFORE DELETE ON tickets
BEGIN SELECT RAISE(ABORT, 'tickets are never deleted'); END;
CREATE TRIGGER ticket_events_no_delete BEFORE DELETE ON ticket_events
BEGIN SELECT RAISE(ABORT, 'ticket evidence is never deleted'); END;
CREATE TRIGGER response_requests_no_delete BEFORE DELETE ON response_requests
BEGIN SELECT RAISE(ABORT, 'response requests are never deleted'); END;
