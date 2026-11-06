-- Escalation sub-steps stay inside status 'escalated': handed over, CERT acknowledged, reply received.
ALTER TABLE tickets ADD COLUMN escalated_at TEXT;
ALTER TABLE tickets ADD COLUMN cert_ack_by TEXT;
ALTER TABLE tickets ADD COLUMN cert_ack_at TEXT;
ALTER TABLE tickets ADD COLUMN cert_ack_note TEXT;
ALTER TABLE tickets ADD COLUMN cert_reply_at TEXT;
CREATE INDEX tickets_escalated ON tickets(escalated_at);

-- Tickets from before this version: the history already holds these times.
UPDATE tickets SET escalated_at = (
    SELECT h.at FROM ticket_history h WHERE h.ticket_id = tickets.id AND h.action = 'escalate' ORDER BY h.id DESC LIMIT 1);
UPDATE tickets SET cert_reply_at = (
    SELECT h.at FROM ticket_history h WHERE h.ticket_id = tickets.id AND h.action = 'cert_reply' ORDER BY h.id LIMIT 1)
    WHERE cert_reply IS NOT NULL;
