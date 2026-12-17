-- SPDX-License-Identifier: AGPL-3.0-only
ALTER TABLE directory_links ADD COLUMN last_login INTEGER;
CREATE TABLE oidc_sessions (
    digest TEXT PRIMARY KEY REFERENCES sessions ON DELETE CASCADE,
    provider TEXT NOT NULL,
    subject TEXT NOT NULL,
    FOREIGN KEY(provider,subject) REFERENCES directory_links
) STRICT, WITHOUT ROWID;
CREATE INDEX oidc_by_subject ON oidc_sessions(provider,subject);
CREATE TRIGGER unlink_oidc_sessions BEFORE DELETE ON directory_links BEGIN
    DELETE FROM sessions WHERE digest IN (
        SELECT digest FROM oidc_sessions
        WHERE provider=OLD.provider AND subject=OLD.subject
    );
END;
