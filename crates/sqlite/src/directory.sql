-- SPDX-License-Identifier: AGPL-3.0-only
-- Local membership remains separately replaceable through the existing API.
CREATE TABLE directory_state (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    revision INTEGER NOT NULL DEFAULT 0 CHECK(revision>=0)
) STRICT;
INSERT INTO directory_state(singleton) VALUES(1);

CREATE TABLE directory_links (
    provider TEXT NOT NULL,
    subject TEXT NOT NULL,
    member TEXT NOT NULL REFERENCES users(name),
    synced_at INTEGER NOT NULL,
    rules TEXT NOT NULL,
    PRIMARY KEY(provider,subject),
    UNIQUE(provider,member)
) STRICT, WITHOUT ROWID;

CREATE TABLE directory_members (
    provider TEXT NOT NULL,
    member TEXT NOT NULL,
    team TEXT NOT NULL REFERENCES teams(name),
    PRIMARY KEY(provider,member,team),
    FOREIGN KEY(provider,member) REFERENCES directory_links(provider,member) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
CREATE INDEX directory_member_teams ON directory_members(member,team);
CREATE VIEW all_members(team,member) AS
    SELECT team,member FROM team_members
    UNION SELECT team,member FROM directory_members;

-- Consider synced members when evaluating active team ownership, too.
DROP VIEW effective_roles;
DROP VIEW service_status;
CREATE VIEW service_status AS
SELECT s.*,
    CASE
        WHEN NOT EXISTS(SELECT 1 FROM users WHERE name=s.admin_owner AND admin AND enabled)
         AND NOT EXISTS(SELECT 1 FROM all_members m JOIN users u ON u.name=m.member
                        WHERE m.team=s.team_owner AND u.enabled) THEN 'owner_inactive'
        WHEN NOT s.enabled THEN 'disabled'
        WHEN s.expires_at<=unixepoch() THEN 'expired'
        ELSE 'active'
    END AS state
FROM service_accounts s;

CREATE VIEW effective_roles(name,repo,role) AS
    SELECT user_name,repo,role FROM repo_grants WHERE user_name IS NOT NULL
    UNION ALL SELECT m.member,g.repo,g.role FROM team_members m
        JOIN repo_grants g ON g.team_name=m.team
    UNION ALL SELECT m.member,g.repo,g.role FROM directory_members m
        JOIN repo_grants g ON g.team_name=m.team
    UNION ALL SELECT name,repo,role FROM service_status WHERE state='active';
