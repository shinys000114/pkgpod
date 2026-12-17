-- SPDX-License-Identifier: AGPL-3.0-only
-- Keep one actor namespace for publication receipts, approvals and sessions.
-- Service actors have no interactive login, membership or personal grants.
CREATE TABLE service_accounts (
    name TEXT PRIMARY KEY REFERENCES users,
    kind TEXT NOT NULL CHECK(kind IN ('service','ci')),
    admin_owner TEXT REFERENCES users,
    team_owner TEXT REFERENCES teams,
    repo INTEGER NOT NULL REFERENCES repositories,
    role TEXT NOT NULL CHECK(role IN ('reader','publisher','maintainer','release_manager')),
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    expires_at INTEGER NOT NULL,
    revision INTEGER NOT NULL CHECK(revision > 0),
    created_by TEXT NOT NULL REFERENCES users,
    updated_by TEXT NOT NULL REFERENCES users,
    CHECK ((admin_owner IS NULL) <> (team_owner IS NULL))
) STRICT, WITHOUT ROWID;
CREATE VIEW service_status AS
SELECT s.*,
    CASE
        WHEN NOT EXISTS(SELECT 1 FROM users WHERE name=s.admin_owner AND admin AND enabled)
         AND NOT EXISTS(SELECT 1 FROM team_members m JOIN users u ON u.name=m.member
                        WHERE m.team=s.team_owner AND u.enabled) THEN 'owner_inactive'
        WHEN NOT s.enabled THEN 'disabled'
        WHEN s.expires_at<=unixepoch() THEN 'expired'
        ELSE 'active'
    END AS state
FROM service_accounts s;

-- Owner transfers and scope changes retire outstanding tokens atomically.
CREATE TRIGGER rotate_service AFTER UPDATE ON service_accounts BEGIN
    DELETE FROM sessions WHERE owner=NEW.name;
END;
DROP VIEW effective_roles;
CREATE VIEW effective_roles(name,repo,role) AS
    SELECT user_name,repo,role FROM repo_grants WHERE user_name IS NOT NULL
    UNION ALL
    SELECT m.member,g.repo,g.role FROM repo_grants g JOIN team_members m ON m.team=g.team_name
    UNION ALL
    SELECT name,repo,role FROM service_status WHERE state='active';
