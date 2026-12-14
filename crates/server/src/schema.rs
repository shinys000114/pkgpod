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
-- People. `password` is an Argon2 hash; NULL for one who signs in only
-- through a sign-in integration (idps), which every password check
-- takes as a wrong password.
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    password TEXT,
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
-- their roles), as a server admin does. `source` is the sign-in
-- integration whose group rules put the member there (its syncs add
-- and remove those alone), NULL for one added by hand.
CREATE TABLE team_members (
    team INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin')),
    source INTEGER REFERENCES idps(id) ON DELETE CASCADE,
    PRIMARY KEY (team, user)
);
CREATE INDEX team_members_user ON team_members(user);
CREATE INDEX team_members_source ON team_members(source) WHERE source IS NOT NULL;
-- A user's or a team's role on a repository (`repo`, its engine id:
-- the grant goes with it), or on every repository (`repo` NULL).
-- `destroy`: an admin grant gives what cannot be undone (deleting the
-- repository, a file version, keeping fewer versions) unless 0.
CREATE TABLE grants (
    repo INTEGER REFERENCES repos(id) ON DELETE CASCADE,
    user INTEGER REFERENCES users(id) ON DELETE CASCADE,
    team INTEGER REFERENCES teams(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('read', 'write', 'admin')),
    destroy INTEGER NOT NULL DEFAULT 1,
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
-- NULL), 'master' one that only makes host tokens (read, of its
-- user's repositories or some), 'host' one a master token (`parent`,
-- it goes with it) made for host `host`, one per host. `role` is the
-- most it may do, whatever its user may: read, write, or admin (when
-- asked for, never a trust rule's). `destroy`: it may do what cannot
-- be undone, as its user may (made so only when asked). `claims` is
-- where a trust rule's token deploys from, which the versions it
-- writes keep: what its CI job's OIDC token said of it (JSON), NULL
-- when it said none. `used_addr` is the client address of its last
-- use.
CREATE TABLE tokens (
    id INTEGER PRIMARY KEY,
    user INTEGER REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    hash BLOB NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('user', 'login', 'trust', 'repo', 'master', 'host')),
    rule INTEGER REFERENCES trust_rules(id) ON DELETE CASCADE,
    parent INTEGER REFERENCES tokens(id) ON DELETE CASCADE,
    host TEXT,
    repos TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('read', 'write', 'admin')),
    destroy INTEGER NOT NULL DEFAULT 0,
    expires INTEGER,
    created INTEGER NOT NULL,
    used INTEGER,
    used_addr TEXT,
    claims TEXT,
    CHECK ((kind = 'trust') = (rule IS NOT NULL)),
    CHECK ((kind = 'repo') = (user IS NULL)),
    CHECK ((kind = 'host') = (parent IS NOT NULL)),
    CHECK ((kind = 'host') = (host IS NOT NULL)),
    CHECK (kind != 'master' OR role = 'read'),
    CHECK (kind != 'trust' OR (expires IS NOT NULL AND role != 'admin')),
    CHECK (kind = 'trust' OR claims IS NULL)
);
CREATE INDEX tokens_user ON tokens(user);
CREATE UNIQUE INDEX tokens_host ON tokens(parent, host) WHERE parent IS NOT NULL;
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
-- Console sessions, by the sha256 of their cookie. `state`: 'full', or
-- 'pending' (the password was right, the second step is to come), or
-- 'enroll' (it may only turn a second step on, as the server's
-- two_factor policy asks of its user). `method`: how it was made.
-- `addr` and `ua` are its client's address (as login locks count it)
-- and user agent, `used` its last request (to the minute), `challenge`
-- a security key's challenge in flight (`create:` before one a new key
-- is to answer, never taken as one a key of the user's answers).
CREATE TABLE sessions (
    hash BLOB PRIMARY KEY,
    user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'full' CHECK (state IN ('pending', 'enroll', 'full')),
    method TEXT NOT NULL CHECK (method IN ('password', 'totp', 'recovery', 'webauthn', 'sso',
                                           'ldap', 'device')),
    addr TEXT,
    ua TEXT,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    used INTEGER,
    challenge TEXT
) WITHOUT ROWID;
CREATE INDEX sessions_user ON sessions(user);
-- A user's authenticator app: its seed sealed with the server's key
-- (secrets.key, bound to the user), `confirmed` when a first code
-- matched (NULL: its enrolment is not finished), `last_step` the
-- 30-second step of the last code taken (none is taken twice).
-- `session`: while it is not confirmed, the sha256 of the cookie of the
-- console session that began it, the only one that shows or confirms
-- it, for 10 minutes from `created`.
CREATE TABLE user_totp (
    user INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    seed BLOB NOT NULL,
    confirmed INTEGER,
    last_step INTEGER,
    created INTEGER NOT NULL,
    session BLOB
);
-- A user's recovery codes, by their sha256 (hex); `used` when one was.
CREATE TABLE recovery_codes (
    user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hash TEXT NOT NULL,
    used INTEGER,
    PRIMARY KEY (user, hash)
) WITHOUT ROWID;
-- A user's security keys and passkeys (WebAuthn): the credential's id,
-- its public key (COSE_Key) and algorithm, its signature count.
CREATE TABLE webauthn_keys (
    id INTEGER PRIMARY KEY,
    user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    credential BLOB NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    alg INTEGER NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    created INTEGER NOT NULL,
    used INTEGER
);
CREATE INDEX webauthn_keys_user ON webauthn_keys(user);
-- Sign-in integrations a server admin sets: `kind` the provider's,
-- `config` its settings (JSON), `secret` its client secret or LDAP
-- service password sealed with the server's key (bound to the row).
-- `auto_signup`: one who signs in first there is made a user;
-- `allow_http`: its addresses may be plain http.
CREATE TABLE idps (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('google', 'github', 'gitea', 'oidc', 'ldap')),
    config TEXT NOT NULL,
    secret BLOB,
    auto_signup INTEGER NOT NULL DEFAULT 0,
    allow_http INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created INTEGER NOT NULL
);
-- A user's account at a sign-in integration: its `subject` there (one
-- user each), the user name it gave.
CREATE TABLE identities (
    id INTEGER PRIMARY KEY,
    user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    idp INTEGER NOT NULL REFERENCES idps(id) ON DELETE CASCADE,
    subject TEXT NOT NULL,
    username TEXT,
    created INTEGER NOT NULL,
    used INTEGER,
    UNIQUE (idp, subject),
    UNIQUE (user, idp)
);
-- A sign-in integration's groups (`pattern`, '*' a wildcard) whose
-- members it puts in team `team` with `role` at each sign-in.
CREATE TABLE idp_group_rules (
    id INTEGER PRIMARY KEY,
    idp INTEGER NOT NULL REFERENCES idps(id) ON DELETE CASCADE,
    pattern TEXT NOT NULL,
    team INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('member', 'admin'))
);
CREATE INDEX idp_group_rules_idp ON idp_group_rules(idp);
CREATE INDEX idp_group_rules_team ON idp_group_rules(team);
-- Sign-ins at an integration under way, by the sha256 (hex) of their
-- `state`, until `expires`: the nonce and PKCE verifier sent, for a
-- link of an account the user who links it, and the client address it
-- began from where one is known (flows are capped per address). The
-- rowid orders them, the newest last.
CREATE TABLE login_flows (
    state TEXT PRIMARY KEY,
    idp INTEGER NOT NULL REFERENCES idps(id) ON DELETE CASCADE,
    nonce TEXT NOT NULL,
    verifier TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('login', 'link')),
    user INTEGER REFERENCES users(id) ON DELETE CASCADE,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    addr TEXT,
    CHECK ((purpose = 'link') = (user IS NOT NULL))
);
CREATE INDEX login_flows_expires ON login_flows(expires);
CREATE INDEX login_flows_idp ON login_flows(idp);
CREATE INDEX login_flows_user ON login_flows(user) WHERE user IS NOT NULL;
CREATE INDEX login_flows_addr ON login_flows(addr) WHERE addr IS NOT NULL;
-- Device logins (pkgpod login --device) under way: the sha256 of the
-- device's code, the code a person types in the console, the name its
-- token gets, and who approved or denied it, until `expires`.
CREATE TABLE device_codes (
    id INTEGER PRIMARY KEY,
    hash BLOB NOT NULL UNIQUE,
    user_code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'denied')),
    user INTEGER REFERENCES users(id) ON DELETE CASCADE,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    addr TEXT,
    CHECK (state != 'approved' OR user IS NOT NULL)
);
CREATE INDEX device_codes_expires ON device_codes(expires);
CREATE INDEX device_codes_user ON device_codes(user) WHERE user IS NOT NULL;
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
-- storage, a share link, a sign-in integration, or the server (target
-- ''); `repo` that
-- repository's id (no
-- reference: rows outlive it), NULL when no repository had the name
-- (`*`, every repository's grant). A repository's Activity is its
-- rows by id. `hash` chains each row to the one before, so that a
-- changed row is found. `addr` is the client address of the request
-- that wrote it (none without trusted_proxies, and none for a job's
-- row or a failed login's), for server admins alone.
CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    time INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('repo', 'user', 'team', 'host', 'webhook',
                                       'hook', 'trust', 'listener', 'key', 'storage',
                                       'share', 'signin', 'server')),
    target TEXT NOT NULL,
    repo INTEGER,
    detail TEXT NOT NULL,
    hash BLOB,
    addr TEXT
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

        // A master token reads, and makes host tokens: one per host,
        // each going with it. Only a host token names a master and a
        // host; a token may not destroy unless made so.
        let host = |n: i64, kind: &str, parent: &str, host: &str, role: &str| {
            run(&format!(
                "INSERT INTO tokens (user, name, hash, kind, parent, host, repos, role, created)
                   VALUES (1, 'h', x'{n:02x}', '{kind}', {parent}, {host}, '[]', '{role}', 1)"
            ))
        };
        host(0x30, "master", "NULL", "NULL", "read").unwrap();
        let master: i64 = db
            .read(|c| c.query_row("SELECT id FROM tokens WHERE hash = x'30'", [], |r| r.get(0)))
            .unwrap();
        let m = master.to_string();
        host(0x31, "host", &m, "'web1'", "read").unwrap();
        host(0x32, "host", &m, "'web2'", "write").unwrap();
        for (n, kind, parent, h, role, why) in [
            (
                0x33,
                "master",
                "NULL",
                "NULL",
                "write",
                "a master token that writes",
            ),
            (0x34, "host", &m[..], "'web1'", "read", "a host twice"),
            (
                0x35,
                "host",
                "NULL",
                "'web3'",
                "read",
                "a host token of no master",
            ),
            (
                0x36,
                "host",
                &m[..],
                "NULL",
                "read",
                "a host token of no host",
            ),
            (
                0x37,
                "user",
                &m[..],
                "NULL",
                "read",
                "a user token of a master",
            ),
            (
                0x38,
                "user",
                "NULL",
                "'web4'",
                "read",
                "a user token of a host",
            ),
        ] {
            assert!(host(n, kind, parent, h, role).is_err(), "{why}");
        }
        let destroy: i64 = db
            .read(|c| {
                c.query_row("SELECT destroy FROM tokens WHERE hash = x'31'", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        assert_eq!(destroy, 0);
        run("DELETE FROM tokens WHERE hash = x'30'").unwrap();
        let n: i64 = db
            .read(|c| c.query_row("SELECT count(*) FROM tokens", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(n, 2);

        // A session is full unless made otherwise, made some way.
        let session = |n: i64, state: &str, method: &str| {
            run(&format!(
                "INSERT INTO sessions (hash, user, csrf, state, method, created, expires)
                   VALUES (x'{n:02x}', 1, 'c', {state}, '{method}', 1, 2)"
            ))
        };
        session(1, "'pending'", "password").unwrap();
        session(2, "'enroll'", "ldap").unwrap();
        run(
            "INSERT INTO sessions (hash, user, csrf, method, created, expires)
               VALUES (x'03', 1, 'c', 'sso', 1, 2)",
        )
        .unwrap();
        let state: String = db
            .read(|c| {
                c.query_row("SELECT state FROM sessions WHERE hash = x'03'", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        assert_eq!(state, "full");
        assert!(session(4, "'half'", "password").is_err(), "state");
        assert!(session(5, "'full'", "magic").is_err(), "method");
        assert!(
            run("INSERT INTO sessions (hash, user, csrf, created, expires) VALUES (x'06', 1, 'c', 1, 2)")
                .is_err(),
            "a session made no way"
        );
        // A user may have no password (one who signs in elsewhere).
        run("INSERT INTO users (id, name, created) VALUES (2, 'acme', 1)").unwrap();
        // A sign-in integration of a kind pkgpod knows; a link's flow
        // names its user, a sign-in's none.
        let idp = |name: &str, kind: &str| {
            run(&format!(
                "INSERT INTO idps (name, kind, config, created) VALUES ('{name}', '{kind}', '{{}}', 1)"
            ))
        };
        idp("corp", "oidc").unwrap();
        assert!(idp("corp", "ldap").is_err(), "a name twice");
        assert!(idp("other", "saml").is_err(), "kind");
        let flow = |state: &str, purpose: &str, user: &str| {
            run(&format!(
                "INSERT INTO login_flows (state, idp, nonce, verifier, purpose, user, created, expires)
                   VALUES ('{state}', 1, 'n', 'v', '{purpose}', {user}, 1, 2)"
            ))
        };
        flow("a", "login", "NULL").unwrap();
        flow("b", "link", "1").unwrap();
        assert!(flow("c", "link", "NULL").is_err(), "a link of no one");
        assert!(flow("d", "login", "1").is_err(), "a sign-in of someone");
        assert!(flow("e", "join", "NULL").is_err(), "purpose");
        // A user's account there once, and each account one user's.
        let identity = |user: i64, subject: &str| {
            run(&format!(
                "INSERT INTO identities (user, idp, subject, created) VALUES ({user}, 1, '{subject}', 1)"
            ))
        };
        identity(1, "s1").unwrap();
        assert!(identity(1, "s2").is_err(), "two accounts of a user");
        assert!(identity(2, "s1").is_err(), "an account of two users");
        // What goes with an integration: its flows, accounts, the
        // members its rules added.
        run("INSERT INTO team_members (team, user, source) VALUES (1, 2, 1)").unwrap();
        run("DELETE FROM idps WHERE name = 'corp'").unwrap();
        let n: i64 = db
            .read(|c| {
                c.query_row(
                    "SELECT (SELECT count(*) FROM login_flows) + (SELECT count(*) FROM identities)
                          + (SELECT count(*) FROM team_members WHERE user = 2)",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(n, 0);
        // A device login is approved by someone.
        let device = |n: i64, state: &str, user: &str| {
            run(&format!(
                "INSERT INTO device_codes (hash, user_code, name, state, user, created, expires)
                   VALUES (x'{n:02x}', 'C{n}', 'cli', '{state}', {user}, 1, 2)"
            ))
        };
        device(1, "pending", "NULL").unwrap();
        device(2, "approved", "1").unwrap();
        assert!(device(3, "approved", "NULL").is_err(), "approved by no one");
        assert!(device(4, "lost", "NULL").is_err(), "state");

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
        // An admin grant may destroy unless made not to.
        let destroy: i64 = db
            .read(|c| c.query_row("SELECT destroy FROM grants", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(destroy, 1);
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
