-- SPDX-License-Identifier: AGPL-3.0-only
-- v3. Existing repositories are private by default. A local administrator
-- must be initialized explicitly before authenticated service can begin.
ALTER TABLE repositories ADD COLUMN approval_required INTEGER NOT NULL DEFAULT 0
    CHECK (approval_required IN (0, 1));
ALTER TABLE repositories ADD COLUMN policy_revision INTEGER NOT NULL DEFAULT 0
    CHECK (policy_revision >= 0);

CREATE TABLE users (
    name TEXT PRIMARY KEY CHECK (name <> ''),
    password_hash TEXT NOT NULL CHECK (password_hash <> ''),
    admin INTEGER NOT NULL CHECK (admin IN (0, 1)),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
) STRICT, WITHOUT ROWID;

CREATE TABLE teams (
    name TEXT PRIMARY KEY CHECK (name <> '')
) STRICT, WITHOUT ROWID;
CREATE TABLE team_members (
    team TEXT NOT NULL REFERENCES teams,
    member TEXT NOT NULL REFERENCES users,
    PRIMARY KEY (team, member)
) STRICT, WITHOUT ROWID;
CREATE INDEX teams_by_member ON team_members(member, team);

CREATE TABLE repo_grants (
    repo INTEGER NOT NULL REFERENCES repositories,
    user_name TEXT REFERENCES users,
    team_name TEXT REFERENCES teams,
    role TEXT NOT NULL CHECK (role IN ('reader', 'publisher', 'maintainer',
        'release_manager', 'approver', 'repository_admin')),
    CHECK ((user_name IS NULL) <> (team_name IS NULL))
) STRICT;
CREATE UNIQUE INDEX grants_by_user ON repo_grants(user_name, repo, role)
    WHERE user_name IS NOT NULL;
CREATE UNIQUE INDEX grants_by_team ON repo_grants(team_name, repo, role)
    WHERE team_name IS NOT NULL;
CREATE INDEX grants_by_repo ON repo_grants(repo);

-- Resolve team membership at query time. A permission change never requires
-- rewriting existing sessions or copying inherited roles to individual users.
CREATE VIEW effective_roles(name, repo, role) AS
    SELECT user_name, repo, role FROM repo_grants WHERE user_name IS NOT NULL
    UNION ALL
    SELECT m.member, g.repo, g.role FROM repo_grants AS g
        JOIN team_members AS m ON m.team = g.team_name;

-- Normal login sessions have no token_id or scope. Scoped tokens can only
-- reduce the permissions the owner currently has for one repository.
CREATE TABLE sessions (
    digest TEXT PRIMARY KEY CHECK (digest <> ''),
    owner TEXT NOT NULL REFERENCES users,
    expires_at INTEGER NOT NULL,
    token_id TEXT UNIQUE,
    repo INTEGER REFERENCES repositories,
    role TEXT CHECK (role IN ('reader', 'publisher', 'maintainer', 'release_manager')),
    CHECK ((token_id IS NULL) = (repo IS NULL)),
    CHECK ((token_id IS NULL) = (role IS NULL))
) STRICT, WITHOUT ROWID;
CREATE INDEX sessions_by_owner ON sessions(owner, expires_at);
CREATE INDEX session_expiry ON sessions(expires_at);
