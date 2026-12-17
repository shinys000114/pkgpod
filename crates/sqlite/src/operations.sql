-- SPDX-License-Identifier: AGPL-3.0-only
-- A result and the change it names are persisted by the same transaction.
CREATE TABLE operation_plans (
    id TEXT PRIMARY KEY,
    requester TEXT NOT NULL,
    request_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    preview TEXT NOT NULL,
    receipt TEXT,
    UNIQUE (requester, request_id)
) STRICT, WITHOUT ROWID;
