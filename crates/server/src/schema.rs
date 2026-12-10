// SPDX-License-Identifier: AGPL-3.0-only

//! The server's tables: people and rights, serving listeners, signing
//! keys and server-wide settings.
//!
//! Until the first release they are one baseline, edited in place (a
//! database made by an earlier edit is refused by its digest, and moved
//! with `admin export` and `admin import`). The release freezes it; steps
//! after it are only appended.

use pkgpod_base::db::Db;

const STEPS: &[&str] = &["
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    admin INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    created INTEGER NOT NULL
);
CREATE TABLE teams (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created INTEGER NOT NULL
);
-- A team's members; an admin member manages the team (its members,
-- their roles), as a server admin does.
CREATE TABLE team_members (
    team INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin')),
    PRIMARY KEY (team, user)
);
CREATE INDEX team_members_user ON team_members(user);
-- A user's or a team's role on a repository (`repo`, its engine id:
-- the grant goes with it), or on every repository (`repo` NULL).
CREATE TABLE grants (
    repo INTEGER REFERENCES repos(id) ON DELETE CASCADE,
    user INTEGER REFERENCES users(id) ON DELETE CASCADE,
    team INTEGER REFERENCES teams(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('read', 'write', 'admin')),
    CHECK ((user IS NULL) != (team IS NULL))
);
CREATE UNIQUE INDEX grants_user ON grants(repo, user) WHERE user IS NOT NULL;
CREATE UNIQUE INDEX grants_team ON grants(repo, team) WHERE team IS NOT NULL;
CREATE UNIQUE INDEX grants_every_user ON grants(user) WHERE repo IS NULL AND user IS NOT NULL;
CREATE UNIQUE INDEX grants_every_team ON grants(team) WHERE repo IS NULL AND team IS NOT NULL;
-- Trusted publishing: which CI identities (claims of an OIDC token) get
-- a short-lived token of which user, for which repositories; a rule
-- without a user gives publisher tokens (its repositories only), checked
-- against the rule each time they are used.
CREATE TABLE trust_rules (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    claims TEXT NOT NULL,
    user INTEGER REFERENCES users(id) ON DELETE CASCADE,
    repos TEXT NOT NULL,
    write INTEGER NOT NULL,
    minutes INTEGER NOT NULL,
    created INTEGER NOT NULL,
    used INTEGER
);
-- API tokens, a user's but for a repository token. `kind` is how it
-- was made: 'user' by token create, 'login' by pkgpod login, 'trust'
-- given by the trust rule `rule` for a CI's OIDC token (it goes with
-- the rule), 'repo' a repository's, which no person holds (`user`
-- NULL). `role` is the most it may do, whatever its user may: read,
-- write, or admin (when asked for, never a trust rule's). `claims` is
-- where a trust rule's token deploys from, which the versions it
-- writes keep: what its CI job's OIDC token said of it (JSON), NULL
-- when it said none.
CREATE TABLE tokens (
    id INTEGER PRIMARY KEY,
    user INTEGER REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    hash BLOB NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('user', 'login', 'trust', 'repo')),
    rule INTEGER REFERENCES trust_rules(id) ON DELETE CASCADE,
    repos TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('read', 'write', 'admin')),
    expires INTEGER,
    created INTEGER NOT NULL,
    used INTEGER,
    claims TEXT,
    CHECK ((kind = 'trust') = (rule IS NOT NULL)),
    CHECK ((kind = 'repo') = (user IS NULL)),
    CHECK (kind != 'trust' OR (expires IS NOT NULL AND role != 'admin')),
    CHECK (kind = 'trust' OR claims IS NULL)
);
CREATE INDEX tokens_user ON tokens(user);
CREATE INDEX tokens_rule ON tokens(rule) WHERE rule IS NOT NULL;
CREATE INDEX tokens_trust_expires ON tokens(expires) WHERE kind = 'trust';
-- The tokens a trust rule without a user gives, checked against it
-- each time they are used; `claims` as a trust token's.
CREATE TABLE publish_tokens (
    hash BLOB PRIMARY KEY,
    rule INTEGER NOT NULL REFERENCES trust_rules(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL,
    created INTEGER NOT NULL,
    claims TEXT
) WITHOUT ROWID;
CREATE INDEX publish_tokens_rule ON publish_tokens(rule);
-- The OIDC tokens exchanged, until they expire, so that none is
-- exchanged twice, a restart between or not: `id` is the sha256 of
-- what tells one apart (its issuer and signed part, or its issuer and
-- jti), `expires` its exp with the leeway. Written by the exchange.
CREATE TABLE oidc_seen (
    id BLOB PRIMARY KEY,
    expires INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX oidc_seen_expires ON oidc_seen(expires);
-- Password logins locked after too many wrong ones: an existing
-- user's, from client address `addr` ('' for every address), until
-- `until`, after `failures` of them. Written as a lock starts, removed
-- as it ends or by pkgpod admin unlock.
CREATE TABLE login_locks (
    user TEXT NOT NULL,
    addr TEXT NOT NULL,
    until INTEGER NOT NULL,
    failures INTEGER NOT NULL,
    PRIMARY KEY (user, addr)
) WITHOUT ROWID;
CREATE INDEX login_locks_until ON login_locks(until);
CREATE TABLE sessions (
    hash BLOB PRIMARY KEY,
    user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX sessions_user ON sessions(user);
CREATE TABLE listeners (
    name TEXT PRIMARY KEY,
    addr TEXT NOT NULL,
    cert TEXT NOT NULL DEFAULT '',
    key TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1
);
-- Keys are kept by pkgpod (rpgp, files in the data directory).
CREATE TABLE keys (
    name TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    uid TEXT NOT NULL DEFAULT ''
);
-- What a server admin sets for the whole server.
CREATE TABLE settings (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- The server's own markers, not settings: what it has done once, how
-- far it has read what it sends. No admin sets them, no dump carries
-- them.
CREATE TABLE state (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- Who did what to what. `kind` is what `target` names: a repository,
-- a user, a team, a host, a webhook, a trust rule, a listener, a key, a
-- storage, a share link, or the server (target ''); `repo` that
-- repository's id (no
-- reference: rows outlive it), NULL when no repository had the name
-- (`*`, every repository's grant). A repository's Activity is its
-- rows by id. `hash` chains each row to the one before, so that a
-- changed row is found.
CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    time INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('repo', 'user', 'team', 'host', 'webhook',
                                       'hook', 'trust', 'listener', 'key', 'storage',
                                       'share', 'server')),
    target TEXT NOT NULL,
    repo INTEGER,
    detail TEXT NOT NULL,
    hash BLOB
);
CREATE INDEX audit_target ON audit(target, id);
CREATE INDEX audit_repo ON audit(repo, id);
-- Jobs (a sync, an import, ...) of a repository (`repo`, its engine
-- id: they go with it), or of the server's own (`repo` NULL: a full
-- check, a backup), and how each ended: 'stopped' when the server
-- stopped under it; `retry_of` is the job it runs again. An id is never
-- given again, a removed job's neither.
CREATE TABLE jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo INTEGER REFERENCES repos(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'ok', 'failed', 'cancelled',
                                         'stopped')),
    actor TEXT NOT NULL,
    retry_of INTEGER REFERENCES jobs(id) ON DELETE SET NULL,
    created INTEGER NOT NULL,
    started INTEGER,
    finished INTEGER,
    summary TEXT NOT NULL DEFAULT '',
    report TEXT
);
CREATE INDEX jobs_repo ON jobs(repo, id);
CREATE INDEX jobs_active ON jobs(state) WHERE state IN ('queued', 'running');
CREATE INDEX jobs_retry ON jobs(retry_of) WHERE retry_of IS NOT NULL;
-- What a format keeps of a repository (Host::kv): bytes by key. It
-- goes with the repository (`repo`, its engine id, never another's).
CREATE TABLE format_state (
    format TEXT NOT NULL,
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    value BLOB NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER,
    PRIMARY KEY (repo, format, key)
) WITHOUT ROWID;
-- Downloads by repository, day (days since 1970), package and version.
CREATE TABLE downloads (
    repo TEXT NOT NULL,
    day INTEGER NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (repo, day, name, version)
) WITHOUT ROWID;
CREATE INDEX downloads_day ON downloads(day);
-- A repository's badge token: lets its badges be shown, nothing else.
CREATE TABLE badge_tokens (
    repo TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    created INTEGER NOT NULL
);
-- Outgoing webhooks: what happens (new versions, labels, jobs) sent to
-- other services, each delivery kept with its outcome. A template
-- hook sends `template` with what happened put in its placeholders,
-- as `content_type`; both are '' for the other kinds.
CREATE TABLE webhooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    url TEXT NOT NULL,
    kind TEXT NOT NULL,
    secret TEXT NOT NULL,
    events TEXT NOT NULL,
    repos TEXT NOT NULL,
    active INTEGER NOT NULL,
    template TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT '',
    created INTEGER NOT NULL
);
-- A delivery's id is never given again (a removed hook's last one's
-- neither): receivers take each `X-Pkgpod-Delivery` once. It goes to a
-- webhook (`hook`), or to a hook a repository tells of its new
-- versions after they are published (`server_hook`, of table hooks),
-- whose notes go with version `version` (its id: none is given again).
CREATE TABLE webhook_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hook INTEGER REFERENCES webhooks(id) ON DELETE CASCADE,
    server_hook INTEGER REFERENCES hooks(id) ON DELETE CASCADE,
    version INTEGER,
    event TEXT NOT NULL,
    payload TEXT NOT NULL,
    state TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    status INTEGER,
    error TEXT NOT NULL DEFAULT '',
    created INTEGER NOT NULL,
    next_try INTEGER,
    done INTEGER,
    CHECK ((hook IS NULL) != (server_hook IS NULL))
);
CREATE INDEX webhook_deliveries_hook ON webhook_deliveries(hook, id);
CREATE INDEX webhook_deliveries_server_hook ON webhook_deliveries(server_hook, id);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries(state, next_try);
-- Checks a server admin defines, which repositories pick to run on what
-- is uploaded to them: a command run without a shell (`argv`, a JSON
-- array) or an HTTP POST to `url`, given at most `timeout_secs`;
-- `secret` signs an HTTP hook's requests, kept as a webhook's is.
CREATE TABLE hooks (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('command', 'http')),
    argv TEXT,
    url TEXT,
    timeout_secs INTEGER NOT NULL DEFAULT 60 CHECK (timeout_secs BETWEEN 1 AND 600),
    secret TEXT NOT NULL DEFAULT '',
    created INTEGER NOT NULL,
    CHECK ((kind = 'command') = (argv IS NOT NULL)),
    CHECK ((kind = 'http') = (url IS NOT NULL))
);
-- Links that let whoever has one download a path of a repository (a
-- file, or one of a version's) until `expires`, at most `max_uses`
-- times (NULL: no count; `uses` so far): `hash` the link's secret's
-- sha256, never the secret. Who made it, when, and a note. They go
-- with their repository; an id is never given again.
CREATE TABLE share_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hash BLOB NOT NULL UNIQUE,
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    expires INTEGER NOT NULL,
    max_uses INTEGER CHECK (max_uses IS NULL OR max_uses > 0),
    uses INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0),
    actor TEXT NOT NULL,
    created INTEGER NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX share_links_repo ON share_links(repo);
-- A host's front page (its root, when no repository has it): a title and
-- Markdown above and below the list of its repositories.
CREATE TABLE host_pages (
    host TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    header TEXT NOT NULL DEFAULT '',
    footer TEXT NOT NULL DEFAULT '',
    updated INTEGER NOT NULL,
    actor TEXT NOT NULL
);
"];

pub fn migrate(db: &Db) -> pkgpod_base::Result<()> {
    db.migrate("server", STEPS)
}

/// The steps of the server's and the engine's tables the database of
/// connection `c` is still to be given (none when it is this build's),
/// refused when another build's schema made it: what [`migrate`] would
/// find, read without writing ([`pkgpod_base::db::steps_left`]).
pub fn steps_left(c: &rusqlite::Connection) -> pkgpod_base::Result<usize> {
    let engine = pkgpod_base::db::steps_left(c, "engine", pkgpod_engine::schema::STEPS)?;
    Ok(engine + pkgpod_base::db::steps_left(c, "server", STEPS)?)
}

#[cfg(test)]
mod tests {
    use super::STEPS;
    use pkgpod_base::db::Db;

    /// None until the first release; the release sets it to the
    /// baseline's hash (the failing test prints it). From then on the
    /// baseline is frozen.
    const RELEASED_BASELINE: Option<&str> = None;
    /// Hashes of the steps appended after the release, in order.
    const APPENDED: &[&str] = &[];

    fn h(s: &str) -> String {
        pkgpod_base::Digest::of(s.as_bytes()).hex()[..16].to_string()
    }

    #[test]
    fn baseline_frozen_once_released_and_steps_appended() {
        match RELEASED_BASELINE {
            None => assert_eq!(STEPS.len(), 1, "before the release, edit the baseline"),
            Some(b) => assert_eq!(h(STEPS[0]), b, "the released baseline changed"),
        }
        let got: Vec<String> = STEPS[1..].iter().map(|s| h(s)).collect();
        assert_eq!(
            got, APPENDED,
            "steps after the release are only ever appended"
        );
    }

    /// The fixed sets of values and the rules between columns are the
    /// database's: a row out of them is refused, whoever writes it.
    #[test]
    fn schema_checks_refuse_bad_rows() {
        let d = tempfile::tempdir().unwrap();
        let db = Db::open(&d.path().join("s.db")).unwrap();
        // The server's tables before the engine's, as the server makes
        // them: rows of a repository refer to the engine's.
        super::migrate(&db).unwrap();
        pkgpod_engine::schema::migrate(&db).unwrap();
        let run = |q: &str| db.write(|tx| tx.execute_batch(q));
        run(
            "INSERT INTO storages (name, path) VALUES ('main', '/nonexistent');
             INSERT INTO repos (id, name, format, kind, storage, settings, created)
               VALUES (1, 'hello', 'files', 'hosted', 'main', '{}', 1);
             INSERT INTO users (id, name, password, created) VALUES (1, 'hello', 'x', 1);
             INSERT INTO teams (id, name, created) VALUES (1, 'acme', 1);
             INSERT INTO trust_rules (id, name, issuer, audience, claims, user, repos, write,
                                      minutes, created)
               VALUES (1, 'ci', 'https://issuer.example.invalid', 'aud', '{}', 1, '[]', 1, 15, 1);",
        )
        .unwrap();
        let token = |n: i64, kind: &str, rule: &str, role: &str, expires: &str| {
            run(&format!(
                "INSERT INTO tokens (user, name, hash, kind, rule, repos, role, expires, created)
                   VALUES (1, 't', x'{n:02x}', '{kind}', {rule}, '[]', '{role}', {expires}, 1)"
            ))
        };
        // As they are made: by token create, pkgpod login, a trust rule.
        token(1, "user", "NULL", "read", "NULL").unwrap();
        token(2, "login", "NULL", "admin", "100").unwrap();
        token(3, "trust", "1", "write", "100").unwrap();
        // A repository's token is no person's; every other kind is one's.
        let repo_token = |n: i64, kind: &str, user: &str| {
            run(&format!(
                "INSERT INTO tokens (user, name, hash, kind, repos, role, created)
                   VALUES ({user}, 'r', x'{n:02x}', '{kind}', '[\"hello\"]', 'read', 1)"
            ))
        };
        repo_token(0x20, "repo", "NULL").unwrap();
        assert!(
            repo_token(0x21, "repo", "1").is_err(),
            "a repo token of a user"
        );
        assert!(
            repo_token(0x22, "user", "NULL").is_err(),
            "a user token of no one"
        );
        run("DELETE FROM tokens WHERE hash = x'20'").unwrap();
        for (n, kind, rule, role, expires, why) in [
            (4, "session", "NULL", "read", "NULL", "kind"),
            (5, "user", "NULL", "owner", "NULL", "role"),
            (
                6,
                "trust",
                "NULL",
                "read",
                "100",
                "a trust token without its rule",
            ),
            (
                7,
                "user",
                "1",
                "read",
                "NULL",
                "a rule's token of another kind",
            ),
            (8, "trust", "1", "admin", "100", "a trust token of an admin"),
            (
                9,
                "trust",
                "1",
                "read",
                "NULL",
                "a trust token that never expires",
            ),
        ] {
            assert!(token(n, kind, rule, role, expires).is_err(), "{why}");
        }
        // Where a deploy comes from is a trust token's alone.
        let claims = |n: i64, kind: &str, rule: &str| {
            run(&format!(
                "INSERT INTO tokens (user, name, hash, kind, rule, repos, role, expires, created, claims)
                   VALUES (1, 't', x'{n:02x}', '{kind}', {rule}, '[]', 'read', 100, 1, '{{}}')"
            ))
        };
        claims(10, "trust", "1").unwrap();
        assert!(claims(11, "user", "NULL").is_err(), "a user token's claims");
        run("DELETE FROM tokens WHERE hash = x'0a'").unwrap();
        // A rule's tokens go with it.
        run("DELETE FROM trust_rules WHERE id = 1").unwrap();
        let n: i64 = db
            .read(|c| c.query_row("SELECT count(*) FROM tokens", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(n, 2);

        // A job stopped with the server, and the one that runs it again.
        run(
            "INSERT INTO jobs (id, repo, kind, state, actor, created) VALUES (1, 1, 'sync', 'stopped', 's', 1);
             INSERT INTO jobs (id, repo, kind, state, actor, retry_of, created)
               VALUES (2, 1, 'sync', 'queued', 'server', 1, 2);",
        )
        .unwrap();
        assert!(
            run("INSERT INTO jobs (repo, kind, state, actor, created) VALUES (1, 'sync', 'paused', 's', 1)")
                .is_err()
        );
        run("DELETE FROM jobs WHERE id = 1").unwrap();
        let retry: Option<i64> = db
            .read(|c| c.query_row("SELECT retry_of FROM jobs WHERE id = 2", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(retry, None);

        // A member is a member unless made an admin of the team.
        run("INSERT INTO team_members (team, user) VALUES (1, 1)").unwrap();
        let role: String = db
            .read(|c| c.query_row("SELECT role FROM team_members", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(role, "member");
        run("UPDATE team_members SET role = 'admin'").unwrap();
        assert!(run("UPDATE team_members SET role = 'owner'").is_err());

        assert!(run("INSERT INTO grants (repo, user, role) VALUES (1, 1, 'owner')").is_err());
        run("INSERT INTO grants (repo, team, role) VALUES (1, 1, 'admin')").unwrap();
        // One grant a subject on every repository (`repo` NULL), as on
        // one; none on a repository that is not there.
        run("INSERT INTO grants (repo, user, role) VALUES (NULL, 1, 'read')").unwrap();
        assert!(run("INSERT INTO grants (repo, user, role) VALUES (NULL, 1, 'write')").is_err());
        assert!(run("INSERT INTO grants (repo, team, role) VALUES (1, 1, 'read')").is_err());
        assert!(run("INSERT INTO grants (repo, user, role) VALUES (2, 1, 'read')").is_err());

        let audit = |kind: &str| {
            run(&format!(
                "INSERT INTO audit (time, actor, action, kind, target, detail)
                   VALUES (1, 'admin', 'test', '{kind}', 'hello', '')"
            ))
        };
        for kind in crate::auth::AUDIT_KINDS {
            audit(kind).unwrap();
        }
        assert!(audit("thing").is_err());

        // A hook is a command (its argv) or an HTTP one (its URL), given
        // a minute unless told, ten at most.
        let hook = |name: &str, kind: &str, argv: &str, url: &str, timeout: &str| {
            run(&format!(
                "INSERT INTO hooks (name, kind, argv, url, timeout_secs, created)
                   VALUES ('{name}', '{kind}', {argv}, {url}, {timeout}, 1)"
            ))
        };
        let (argv, url) = ("'[\"/usr/bin/true\"]'", "'https://scan.example.invalid/'");
        hook("scan", "command", argv, "NULL", "60").unwrap();
        hook("remote", "http", "NULL", url, "600").unwrap();
        let t: i64 = db
            .read(|c| {
                c.query_row(
                    "SELECT timeout_secs FROM hooks WHERE name = 'scan'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(t, 60);
        for (name, kind, argv, url, timeout, why) in [
            ("a", "shell", argv, "NULL", "60", "kind"),
            ("b", "command", "NULL", url, "60", "a command without argv"),
            (
                "c",
                "http",
                argv,
                "NULL",
                "60",
                "an HTTP hook without a URL",
            ),
            ("d", "command", argv, url, "60", "both"),
            ("e", "command", argv, "NULL", "601", "too long"),
            ("f", "command", argv, "NULL", "0", "no time"),
            ("scan", "command", argv, "NULL", "60", "a name twice"),
        ] {
            assert!(hook(name, kind, argv, url, timeout).is_err(), "{why}");
        }

        // A share link: its hash once, a count above none, of a
        // repository that is there; it goes with it.
        let share = |n: i64, repo: i64, max: &str| {
            run(&format!(
                "INSERT INTO share_links (hash, repo, path, expires, max_uses, actor, created)
                   VALUES (x'{n:02x}', {repo}, 'hello.txt', 100, {max}, 'admin', 1)"
            ))
        };
        share(1, 1, "NULL").unwrap();
        share(2, 1, "3").unwrap();
        for (n, repo, max, why) in [
            (1, 1, "NULL", "a hash twice"),
            (3, 1, "0", "no use"),
            (4, 9, "NULL", "of no repository"),
        ] {
            assert!(share(n, repo, max).is_err(), "{why}");
        }
        assert!(run("UPDATE share_links SET uses = -1").is_err());

        // A webhook of another kind than a template has none.
        run(
            "INSERT INTO webhooks (name, url, kind, secret, events, repos, active, created)
               VALUES ('hook', 'https://hooks.example.invalid/', 'json', '', '*', '*', 1, 1)",
        )
        .unwrap();
        let t: (String, String) = db
            .read(|c| {
                c.query_row("SELECT template, content_type FROM webhooks", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
            })
            .unwrap();
        assert_eq!(t, (String::new(), String::new()));
    }

    /// The server's rows of a repository refer to the engine's, made
    /// after them: SQLite takes the reference, and drops the grants,
    /// jobs and formats' state of a repository with its row. A job's id
    /// is never given again, the last one's removed neither.
    #[test]
    fn rekey_a_repositorys_rows_go_with_it_and_job_ids_are_not_given_again() {
        let d = tempfile::tempdir().unwrap();
        let db = Db::open(&d.path().join("s.db")).unwrap();
        super::migrate(&db).unwrap();
        pkgpod_engine::schema::migrate(&db).unwrap();
        let run = |q: &str| db.write(|tx| tx.execute_batch(q));
        let count = |q: &str| -> i64 { db.read(|c| c.query_row(q, [], |r| r.get(0))).unwrap() };
        run(
            "INSERT INTO storages (name, path) VALUES ('main', '/nonexistent');
             INSERT INTO repos (name, format, kind, storage, settings, created)
               VALUES ('hello', 'files', 'hosted', 'main', '{}', 1);
             INSERT INTO users (id, name, password, created) VALUES (1, 'dev', 'x', 1);
             INSERT INTO grants (repo, user, role) VALUES (1, 1, 'write');
             INSERT INTO grants (repo, user, role) VALUES (NULL, 1, 'read');
             INSERT INTO jobs (repo, kind, state, actor, created) VALUES (1, 'import', 'ok', 'dev', 1);
             INSERT INTO format_state (format, repo, key, value, created)
               VALUES ('oci', 1, 'ab', x'', 1);",
        )
        .unwrap();
        run(
            "INSERT INTO share_links (hash, repo, path, expires, actor, created)
               VALUES (x'01', 1, 'hello.txt', 100, 'dev', 1)",
        )
        .unwrap();
        let of_hello = "SELECT (SELECT count(*) FROM grants WHERE repo = 1)
                          + (SELECT count(*) FROM jobs WHERE repo = 1)
                          + (SELECT count(*) FROM format_state WHERE repo = 1)
                          + (SELECT count(*) FROM share_links WHERE repo = 1)";
        assert_eq!(count(of_hello), 4);
        run("DELETE FROM repos WHERE id = 1").unwrap();
        assert_eq!(count(of_hello), 0, "gone with hello");
        assert_eq!(
            count("SELECT count(*) FROM grants"),
            1,
            "every repository's"
        );
        // None of a repository that is not there.
        for q in [
            "INSERT INTO grants (repo, user, role) VALUES (1, 1, 'read')",
            "INSERT INTO jobs (repo, kind, state, actor, created) VALUES (1, 'sync', 'ok', 'dev', 1)",
            "INSERT INTO format_state (format, repo, key, value, created) VALUES ('oci', 1, 'cd', x'', 1)",
        ] {
            assert!(run(q).is_err(), "{q}");
        }
        run(
            "INSERT INTO repos (name, format, kind, storage, settings, created)
               VALUES ('hello', 'files', 'hosted', 'main', '{}', 2);
             INSERT INTO jobs (repo, kind, state, actor, created) VALUES (2, 'import', 'ok', 'dev', 2);",
        )
        .unwrap();
        assert_eq!(count("SELECT max(id) FROM jobs"), 2, "job 1's id again");
    }

    /// A webhook delivery's id is never given again: not the last one's
    /// of a hook removed (its deliveries with it), which a receiver may
    /// have taken.
    #[test]
    fn webhook_delivery_ids_are_not_given_again() {
        let d = tempfile::tempdir().unwrap();
        let db = Db::open(&d.path().join("s.db")).unwrap();
        super::migrate(&db).unwrap();
        let run = |q: &str| db.write(|tx| tx.execute_batch(q));
        let hook = |name: &str| {
            run(&format!(
                "INSERT INTO webhooks (name, url, kind, secret, events, repos, active, created)
                   VALUES ('{name}', 'https://hooks.example.invalid/', 'json', '', '*', '*', 1, 1);
                 INSERT INTO webhook_deliveries (hook, event, payload, state, attempts, created)
                   VALUES (last_insert_rowid(), 'ping', '{{}}', 'pending', 0, 1);"
            ))
            .unwrap();
            db.read(|c| c.query_row("SELECT max(id) FROM webhook_deliveries", [], |r| r.get(0)))
                .unwrap()
        };
        let first: i64 = hook("hello");
        run("DELETE FROM webhooks WHERE name = 'hello'").unwrap();
        let n: i64 = db
            .read(|c| c.query_row("SELECT count(*) FROM webhook_deliveries", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(n, 0, "gone with its hook");
        assert!(hook("acme") > first, "delivery {first}'s id again");
    }

    #[test]
    fn a_release_freezes_the_baseline() {
        // 0.0.x is a development build.
        if !env!("CARGO_PKG_VERSION").starts_with("0.0.") {
            assert!(
                RELEASED_BASELINE.is_some(),
                "set RELEASED_BASELINE (baseline {}) before tagging",
                h(STEPS[0])
            );
        }
    }
}
