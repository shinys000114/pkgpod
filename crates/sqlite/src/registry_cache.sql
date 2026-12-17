-- SPDX-License-Identifier: AGPL-3.0-only
CREATE TABLE registry_cache (
    repo INTEGER NOT NULL REFERENCES sources(repo),
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL CHECK(length(sha256)=64),
    size INTEGER NOT NULL CHECK(size>=0),
    mutable INTEGER NOT NULL CHECK(mutable IN (0,1)),
    fresh INTEGER NOT NULL CHECK(fresh IN (0,1)),
    PRIMARY KEY(repo,path)
) STRICT, WITHOUT ROWID;
