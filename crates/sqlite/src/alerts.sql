-- SPDX-License-Identifier: AGPL-3.0-only
-- Revision changes stop routing new events to the preceding revision.
CREATE TABLE alert_rules (
    id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    active INTEGER NOT NULL CHECK(active IN (0,1)),
    event TEXT NOT NULL,
    target TEXT NOT NULL,
    target_id INTEGER NOT NULL,
    destination BLOB,
    snapshot TEXT NOT NULL CHECK(json_valid(snapshot)),
    PRIMARY KEY(id,revision)
) STRICT, WITHOUT ROWID;
CREATE INDEX alert_active ON alert_rules(event,target_id,target) WHERE active;
CREATE TABLE alert_signals (
    seq INTEGER PRIMARY KEY,
    rule TEXT NOT NULL,
    revision INTEGER NOT NULL,
    observed INTEGER NOT NULL DEFAULT(unixepoch()),
    value INTEGER NOT NULL,
    reference TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(rule,revision) REFERENCES alert_rules
) STRICT;
CREATE INDEX alert_pending ON alert_signals(rule,revision,seq) WHERE NOT consumed;
CREATE TABLE alert_history (
    seq INTEGER PRIMARY KEY,
    created INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    delivery_id TEXT NOT NULL,
    snapshot TEXT NOT NULL CHECK(json_valid(snapshot))
) STRICT;

CREATE TRIGGER alert_version AFTER INSERT ON versions BEGIN
    INSERT INTO alert_signals(rule,revision,value,reference)
    SELECT id, revision, NEW.version, NEW.request_id FROM alert_rules
    WHERE active AND event='repository.version' AND target_id=NEW.repo;
END;
CREATE TRIGGER alert_bytes AFTER UPDATE OF head ON repositories WHEN OLD.head<>NEW.head BEGIN
    INSERT INTO alert_signals(rule,revision,value,reference)
    SELECT id, revision,
        (SELECT coalesce(sum(size),0) FROM working_entries WHERE repo=NEW.id),
        'v'||NEW.head FROM alert_rules
    WHERE active AND event='repository.bytes' AND target_id=NEW.id;
END;
CREATE TRIGGER alert_channel AFTER INSERT ON channel_history BEGIN
    INSERT INTO alert_signals(rule,revision,value,reference)
    SELECT id, revision, NEW.generation, NEW.bundle FROM alert_rules
    WHERE active AND event='channel.changed' AND target=NEW.name;
END;
CREATE TRIGGER alert_sync AFTER UPDATE OF checked_at ON sources BEGIN
    INSERT INTO alert_signals(rule,revision,value,reference)
    SELECT id, revision, NEW.last_error<>'', 'sync/'||NEW.checked_at FROM alert_rules
    WHERE active AND event='sync.failed' AND target_id=NEW.repo;

    -- A check can recover a tight deadline before the next timer tick.
    -- Preserve its age at commit. A delayed check still carries its age.
    INSERT INTO alert_signals(rule,revision,value,reference)
    SELECT id, revision, max(0,unixepoch()-NEW.checked_at), 'sync/'||NEW.checked_at
    FROM alert_rules WHERE active AND event='sync.overdue' AND target_id=NEW.repo;
END;

-- Review completion is independent of incident recovery. A superseded
-- revision's existing requests remain visible until an operator reviews them.
CREATE TABLE alert_reviews (
    rule TEXT NOT NULL,
    revision INTEGER NOT NULL,
    incident INTEGER NOT NULL,
    notice INTEGER NOT NULL UNIQUE REFERENCES alert_history,
    PRIMARY KEY(rule,revision,incident),
    FOREIGN KEY(rule,revision) REFERENCES alert_rules
) STRICT, WITHOUT ROWID;
