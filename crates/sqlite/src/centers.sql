-- SPDX-License-Identifier: AGPL-3.0-only
CREATE TABLE download_centers (
    id TEXT PRIMARY KEY,
    project TEXT NOT NULL REFERENCES project_views(id),
    visibility TEXT NOT NULL CHECK (visibility IN ('public','internal','closed')),
    host TEXT NOT NULL,
    mount TEXT NOT NULL,
    spec TEXT NOT NULL CHECK(json_valid(spec))
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX center_address ON download_centers(host,mount) WHERE visibility='public';
