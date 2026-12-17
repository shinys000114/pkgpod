-- SPDX-License-Identifier: AGPL-3.0-only
-- Channel policy revisions and evidence are immutable. A new policy starts
-- without decisions, even if the operator reuses a previous tool name.
CREATE TABLE gate_policies (
    channel TEXT NOT NULL,
    revision INTEGER NOT NULL,
    tools TEXT NOT NULL CHECK(json_valid(tools)),
    actor TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT(unixepoch()),
    PRIMARY KEY(channel,revision)
) STRICT, WITHOUT ROWID;
CREATE TABLE gate_results (
    seq INTEGER PRIMARY KEY,
    channel TEXT NOT NULL,
    policy INTEGER NOT NULL,
    bundle TEXT NOT NULL REFERENCES bundles,
    tool TEXT NOT NULL,
    request_id TEXT UNIQUE NOT NULL,
    evidence TEXT NOT NULL CHECK(json_valid(evidence)),
    actor TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT(unixepoch()),
    expires_at INTEGER NOT NULL,
    FOREIGN KEY(channel,policy) REFERENCES gate_policies
) STRICT;
CREATE INDEX latest_check ON gate_results(channel,policy,bundle,tool,seq);
