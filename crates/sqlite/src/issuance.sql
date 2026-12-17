-- SPDX-License-Identifier: AGPL-3.0-only
-- Reservation metadata is independent of published versions. Never create a
-- synthetic snapshot or point an already issued address at a different tree.
CREATE TABLE issuance_limits (
    kind TEXT NOT NULL CHECK(kind IN ('repository','channel')),
    name TEXT NOT NULL,
    through INTEGER NOT NULL CHECK(through>=0),
    evidence TEXT NOT NULL,
    PRIMARY KEY(kind,name)
) STRICT, WITHOUT ROWID;
