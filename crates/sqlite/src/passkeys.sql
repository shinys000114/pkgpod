-- SPDX-License-Identifier: AGPL-3.0-only
-- v12. The server hashes the credential ID and serializes the WebAuthn
-- public credential (including its signature counter) as opaque text.
CREATE TABLE passkeys (
    id TEXT PRIMARY KEY CHECK (length(id) = 64 AND id NOT GLOB '*[^0-9a-f]*'),
    owner TEXT NOT NULL REFERENCES users,
    label TEXT NOT NULL CHECK (length(CAST(label AS BLOB)) BETWEEN 1 AND 80),
    credential TEXT NOT NULL CHECK (credential <> ''),
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT, WITHOUT ROWID;
CREATE INDEX passkeys_by_owner ON passkeys(owner, created_at, id);
