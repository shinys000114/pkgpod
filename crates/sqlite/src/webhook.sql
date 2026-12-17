-- SPDX-License-Identifier: AGPL-3.0-only
-- Store only the digest of the configured destination. The URL and HMAC
-- material are runtime settings and must not travel with a catalog backup.
CREATE TABLE webhook_subscription (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    target BLOB NOT NULL CHECK (length(target) = 32)
) STRICT;

CREATE TABLE webhook_deliveries (
    seq INTEGER PRIMARY KEY,
    target BLOB NOT NULL CHECK (length(target) = 32),
    payload TEXT NOT NULL,
    delivery_id TEXT GENERATED ALWAYS AS (json_extract(payload, '$.delivery_id')) VIRTUAL NOT NULL UNIQUE,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt INTEGER DEFAULT (unixepoch()),
    delivered_at INTEGER
) STRICT;

CREATE INDEX webhook_due ON webhook_deliveries(target, next_attempt)
    WHERE next_attempt IS NOT NULL;

-- One row per attempt, including interrupted sends. A finished attempt
-- without an HTTP status indicates a transport failure.
CREATE TABLE webhook_attempts (
    seq INTEGER NOT NULL REFERENCES webhook_deliveries,
    attempt INTEGER NOT NULL,
    started_at INTEGER NOT NULL DEFAULT (unixepoch()),
    finished_at INTEGER,
    status INTEGER,
    PRIMARY KEY (seq, attempt)
) STRICT, WITHOUT ROWID;

-- The exact signed bytes are fixed when the version commits, even if the
-- repository is later renamed or an upgrade changes JSON serialization.
CREATE TRIGGER webhook_version AFTER INSERT ON versions BEGIN
    INSERT INTO webhook_deliveries(target, payload)
    SELECT s.target, json_object(
        'event', 'repository.version',
        'delivery_id', lower(hex(randomblob(16))),
        'repo', r.name,
        'version', NEW.version,
        'request_id', NEW.request_id,
        'created_at', j.created_at,
        'rollback_from', j.rollback_from
    )
    FROM webhook_subscription s
    JOIN repositories r ON r.id = NEW.repo
    JOIN jobs j ON j.repo = NEW.repo AND j.request_id = NEW.request_id;
END;
