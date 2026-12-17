-- SPDX-License-Identifier: AGPL-3.0-only
CREATE TABLE github_apps (
    installation INTEGER PRIMARY KEY CHECK(installation>0),
    connection TEXT NOT NULL CHECK(json_valid(connection))
) STRICT;
