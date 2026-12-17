-- SPDX-License-Identifier: AGPL-3.0-only
-- v11. A definition is immutable except for its retirement flag. Every
-- configured repository owns its rules, even if its source version retires.
CREATE TABLE repository_templates (
    name TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version>0),
    description TEXT NOT NULL,
    rules TEXT NOT NULL CHECK (json_valid(rules)),
    retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0,1)),
    PRIMARY KEY (name, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE repository_settings (
    repo INTEGER PRIMARY KEY REFERENCES repositories,
    revision INTEGER NOT NULL CHECK (revision>0),
    archived INTEGER NOT NULL CHECK (archived IN (0,1)),
    rules TEXT NOT NULL CHECK (json_valid(rules)),
    template TEXT,
    template_version INTEGER,
    CHECK ((template IS NULL) = (template_version IS NULL)),
    FOREIGN KEY (template, template_version) REFERENCES repository_templates
) STRICT;
CREATE INDEX template_usage ON repository_settings(template,template_version)
    WHERE template IS NOT NULL;
