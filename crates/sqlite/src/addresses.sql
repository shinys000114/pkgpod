-- SPDX-License-Identifier: AGPL-3.0-only
-- Never recycle a retired path. The release keeps its original storage paths.
CREATE TABLE distribution_addresses (
    repo INTEGER NOT NULL REFERENCES repositories,
    host TEXT NOT NULL,
    prefix TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('primary','candidate','compatible','retired')),
    since INTEGER NOT NULL DEFAULT (unixepoch()),
    revision INTEGER NOT NULL,
    PRIMARY KEY (host,prefix)
) STRICT, WITHOUT ROWID;
CREATE INDEX addresses_by_repo ON distribution_addresses(repo);
CREATE UNIQUE INDEX recommended_address ON distribution_addresses(repo) WHERE state='primary';

-- Only the latest successful read of an address is retained.
CREATE TABLE address_usage (
    repo INTEGER NOT NULL REFERENCES repositories,
    host TEXT NOT NULL,
    prefix TEXT NOT NULL,
    last_used INTEGER NOT NULL,
    generation TEXT NOT NULL,
    PRIMARY KEY (repo,host,prefix)
) STRICT, WITHOUT ROWID;
