// SPDX-License-Identifier: AGPL-3.0-only

//! The engine's tables.
//!
//! Until the first release they are one baseline, edited in place (a
//! database made by an earlier edit is refused by its digest). The
//! release freezes it; steps after it are only appended.

use pkgpod_base::db::Db;

/// The engine's steps, in order ([`migrate`]).
pub const STEPS: &[&str] = &["
-- `id` is the storage's own, made with its row and kept when its path
-- changes: the mark the server writes into the storage's directory
-- holds it, so a directory that is not this storage's is told apart.
CREATE TABLE storages (
    name TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    id TEXT NOT NULL UNIQUE DEFAULT (lower(hex(randomblob(16))))
);
-- An id is never given again, a deleted repository's neither: what
-- holds one (a plan, a format's state, a proxy's fetch, whose commit
-- its upstream generation guards) never finds another repository.
CREATE TABLE repos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    format TEXT NOT NULL,
    kind TEXT NOT NULL,
    storage TEXT NOT NULL REFERENCES storages(name),
    settings TEXT NOT NULL,
    current INTEGER,
    created INTEGER NOT NULL,
    -- Whether a server admin set its upstream (or source) last: then
    -- that address may be on an internal network.
    addr_trusted INTEGER NOT NULL DEFAULT 0,
    -- Raised with each change of a proxy's upstream: what a fetch from
    -- an earlier one brings is not kept.
    upstream_gen INTEGER NOT NULL DEFAULT 0,
    -- The number of its last version made: the next is beyond it, also
    -- where retention took every version (a mirror that keeps no more).
    last_seq INTEGER NOT NULL DEFAULT 0,
    -- A mirror's last good sync (JSON, the server's): its jobs are
    -- pruned and are not in a dump, this is.
    synced TEXT,
    -- Raised with each change of its packages' states or its blobs'
    -- redactions, in the transaction that writes it: what a reader
    -- keeps of those is good while this is the same.
    state_gen INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX repos_storage ON repos(storage);
-- Version and label ids are never given again either (a deleted
-- repository's, a label taken off): webhooks are sent those past the
-- last id they were sent.
CREATE TABLE versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    root BLOB NOT NULL,
    view BLOB,
    parent INTEGER,
    created INTEGER NOT NULL,
    actor TEXT NOT NULL,
    summary TEXT NOT NULL,
    -- Where a deploy came from, as the CI's token said it (its
    -- repository, workflow, ref, commit, run), in JSON; NULL when no
    -- such token made the version. Written with the version.
    provenance TEXT,
    -- Where the version came from, a JSON object: its kind (create,
    -- upload, change, cleanup, rollback, promote, republish, import,
    -- hotfix, sync) and what that names (a rollback's version, a
    -- promote's repository and version, a dump's version and where
    -- that came from, a hotfix's label and version, a sync's upstream
    -- serial). Written with the version.
    origin TEXT NOT NULL,
    -- A version made beside the line of current ones (a hotfix on a
    -- label): never current, so no time finds it.
    detached INTEGER NOT NULL DEFAULT 0,
    -- When the version made after it replaced it as the current one;
    -- NULL while it is current (or never was): what was current at a
    -- time is known while its version is kept, those after it gone.
    replaced INTEGER,
    -- What the checks of its tree found (its packages' dependencies):
    -- a row of `checks`, which the versions that found the same share;
    -- NULL until they ran.
    checks INTEGER REFERENCES checks(id),
    -- A re-signed deb mirror's sync: the Release files of its dists
    -- that checked against the mirror's keyring as the version was made,
    -- each by its sha256 (a dist's InRelease, else its Release), in a
    -- JSON array; NULL for none. Its snapshot addresses re-sign them
    -- without checking them again, so a keyring changed since keeps it.
    release_checked TEXT,
    UNIQUE (repo, seq)
);
CREATE INDEX versions_checks ON versions(checks);
-- What the checks of versions' trees found, in JSON, once for each
-- result (by its SHA-256): a version that found what its parent did
-- (a republish, a change its checks see nothing new in) holds the same
-- row. A row goes with the last version that holds it.
CREATE TABLE checks (
    id INTEGER PRIMARY KEY,
    sha256 BLOB NOT NULL UNIQUE,
    body TEXT NOT NULL
);
CREATE TRIGGER checks_unheld_delete AFTER DELETE ON versions
WHEN old.checks IS NOT NULL
BEGIN
    DELETE FROM checks WHERE id = old.checks
        AND NOT EXISTS (SELECT 1 FROM versions WHERE checks = old.checks);
END;
CREATE TRIGGER checks_unheld_update AFTER UPDATE OF checks ON versions
WHEN old.checks IS NOT NULL AND old.checks IS NOT new.checks
BEGIN
    DELETE FROM checks WHERE id = old.checks
        AND NOT EXISTS (SELECT 1 FROM versions WHERE checks = old.checks);
END;
CREATE TABLE labels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    version INTEGER NOT NULL REFERENCES versions(id),
    created INTEGER NOT NULL,
    actor TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    -- A protected label is neither moved nor removed until a
    -- repository admin unprotects it.
    protected INTEGER NOT NULL DEFAULT 0,
    -- pinned stays on its version; rolling follows the current one at
    -- each commit, until it is moved by hand (then pinned).
    kind TEXT NOT NULL DEFAULT 'pinned' CHECK (kind IN ('pinned', 'rolling')),
    UNIQUE (repo, name)
);
CREATE INDEX labels_version ON labels(version);
-- Every path of a repository's served trees that held each blob, from
-- the version that first held it there (its number, and when it was
-- made) on; kept when the path, the version or the blob goes: where
-- and when a blob appeared, and what a kept version's by-hash names
-- were. Written by the engine as versions are committed; of a
-- versioned mirror's, only the paths named by their content, dropped
-- when garbage collection removes their blob.
CREATE TABLE seen (
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    sha256 BLOB NOT NULL,
    version INTEGER NOT NULL,
    added INTEGER NOT NULL,
    PRIMARY KEY (repo, path, sha256)
) WITHOUT ROWID;
CREATE INDEX seen_sha ON seen(sha256);
-- Tree objects; a directory of more than 512 entries is stored in parts.
CREATE TABLE objects (
    id BLOB PRIMARY KEY,
    data BLOB NOT NULL,
    created INTEGER NOT NULL
) WITHOUT ROWID;
-- What the current versions hold, by path: packages, files; `added` is
-- when the row came in (cleanup rules go by it).
CREATE TABLE catalog (
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    extra TEXT NOT NULL,
    sha256 BLOB,
    size INTEGER NOT NULL,
    added INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (repo, path)
) WITHOUT ROWID;
CREATE INDEX catalog_name ON catalog(name);
-- A repository's packages by name, as its root page lists them a page
-- at a time (no sort of all its rows for each).
CREATE INDEX catalog_repo_name ON catalog(repo, name, path);
-- Downloads are counted by the file served: its catalog row by hash.
CREATE INDEX catalog_sha ON catalog(repo, sha256);
-- A proxy repository's cache. `seq` orders the fetches rows came from
-- (a later one's answer wins, whenever it lands); `gen` is the
-- repository's upstream_gen the fetch was sent under.
CREATE TABLE cache (
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    kind TEXT NOT NULL,
    sha256 BLOB,
    size INTEGER NOT NULL,
    content_type TEXT NOT NULL,
    etag TEXT NOT NULL,
    last_modified TEXT NOT NULL,
    fetched INTEGER NOT NULL,
    used INTEGER NOT NULL,
    pinned INTEGER NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    seq INTEGER NOT NULL,
    gen INTEGER NOT NULL,
    PRIMARY KEY (repo, path)
) WITHOUT ROWID;
-- Which proxy has a name cached: a group's guard against a proxied
-- name taking over one its hosted members publish.
CREATE INDEX cache_name ON cache(repo, name);
-- A files repository's file versions (S3's object versions): a row for
-- each content and download name a path its `file_history` rules match
-- has held, the current one too (the path's newest row, while the tree
-- holds it). `seq` counts from 1 for each path and is never given
-- again; `name` is the download name, `meta` the entry's metadata.
-- Kept apart from the repository's versions (retention does not take
-- them), they keep their blobs from garbage collection; a path's oldest
-- go as its rule says, at each commit and in the daily run, and one is
-- deleted by hand. Written by the engine as versions are committed.
CREATE TABLE file_history (
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    seq INTEGER NOT NULL,
    sha256 BLOB NOT NULL,
    size INTEGER NOT NULL,
    added INTEGER NOT NULL,
    name TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (repo, path, seq)
) WITHOUT ROWID;
-- A version found by its download name (an old dated address).
CREATE INDEX file_history_name ON file_history(repo, name);
-- The highest number a path's versions had, where its newest was
-- deleted by hand: the next one numbers on from it.
CREATE TABLE file_history_seq (
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    seq INTEGER NOT NULL,
    PRIMARY KEY (repo, path)
) WITHOUT ROWID;
-- Every name (a format's normal key of it) a hosted repository has
-- held, from its first commit of it on; kept when the package goes.
-- `via` is the kind of that commit's origin (upload, import, promote,
-- ...): a name that came in by an upload is one published here. A
-- group's rows (`repo` the group) are those of a hosted member that
-- left it, `origin` that member's name, `via` its row's: the group
-- keeps them from its proxies. Written by the engine as versions are
-- committed and as members leave.
CREATE TABLE names (
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    first INTEGER NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    via TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (repo, name)
) WITHOUT ROWID;
CREATE INDEX names_name ON names(name);
-- When this server first saw each version of a repository's packages
-- (`name` and `version` as its format's catalog says them): `at`, when
-- it did, and `since`, when a cooldown counts from: the upstream's
-- publish time where it gives one; else 0 for a version in the first
-- document the repository got for the name (old news to everyone);
-- else `at`. A hosted repository's are written as its versions are
-- committed, a proxy's as it reads its upstream's metadata; never a
-- mirror's. Kept when the cache is emptied or the package goes; they
-- go with their repository.
CREATE TABLE first_seen (
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    at INTEGER NOT NULL,
    since INTEGER NOT NULL,
    PRIMARY KEY (repo, name, version)
) WITHOUT ROWID;
-- A package version that is not available (`name` and `version` as
-- its format's catalog says them): hidden (left out of the indexes,
-- its files still served) or quarantined (left out, and its files
-- refused); why, who said so and when. Available is no row.
CREATE TABLE pkg_state (
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('hidden', 'quarantined')),
    reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (repo, name, version)
) WITHOUT ROWID;
-- A blob of a repository that is not served (it holds a secret): why,
-- who said so and when, and the blob it was redacted with (`beside`:
-- one it is served beside, made from the same upload), NULL where it
-- was redacted on its own. Garbage collection keeps it, so that it can
-- be looked at; it goes with its repository.
CREATE TABLE redactions (
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    sha256 BLOB NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL,
    at INTEGER NOT NULL,
    beside BLOB,
    PRIMARY KEY (repo, sha256)
) WITHOUT ROWID;
-- A change to a hosted repository held back, not committed: computed on
-- its version `base` (its number; NULL where that is not known), its
-- changed paths (`changes`, JSON: each path with the entry it held and
-- the one it gets), the package versions it brings (`items`, JSON
-- [name, version] pairs), who made it, where it came from (`origin`,
-- as a version's) and from which CI (`provenance`), whether who made it
-- administered the repository then (`admin`: its release is checked as
-- theirs), what the checks of it said (`verdicts`, JSON), its summary;
-- when it was held and when it goes unless released (`expires`, NULL:
-- never). Released, it is applied to the repository's current tree;
-- rejected or expired, its row goes. Garbage collection keeps the blobs
-- its changes put. An id is never given again.
CREATE TABLE held (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    base INTEGER,
    changes TEXT NOT NULL,
    items TEXT NOT NULL,
    actor TEXT NOT NULL,
    origin TEXT NOT NULL,
    provenance TEXT,
    admin INTEGER NOT NULL DEFAULT 0,
    verdicts TEXT NOT NULL,
    summary TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER
);
CREATE INDEX held_repo ON held(repo, id);
CREATE INDEX held_expires ON held(expires) WHERE expires IS NOT NULL;
-- What a proxy logs in to its upstream with, given for that origin
-- (scheme://host[:port]) only: `kind` basic or bearer, `secret` the
-- value sealed (the server's key, bound to the row's repo, origin and
-- kind); who set it and when.
CREATE TABLE upstream_secrets (
    repo INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    origin TEXT NOT NULL,
    kind TEXT NOT NULL,
    secret BLOB NOT NULL,
    updated INTEGER NOT NULL,
    actor TEXT NOT NULL,
    PRIMARY KEY (repo, origin)
) WITHOUT ROWID;
-- What a hosted repository holds, as its last measure found it, at
-- `measured` (crate::usage): `bytes`, the logical bytes of every blob
-- its versions' trees name (state and served, and the blobs their
-- formats say those reference: an OCI manifest's layers), its held
-- changes put and its files' versions name, each blob once (one that
-- another repository holds too counts in both); `blobs`, how many;
-- `versions`, the versions it keeps. Of `bytes`, `history_bytes` are
-- those of blobs only files' versions name (no version), `held_bytes`
-- those of blobs only held changes put (no version, no file's
-- version). Written by each measure; not in a dump (measured again
-- after an import).
CREATE TABLE repo_usage (
    repo INTEGER PRIMARY KEY REFERENCES repos(id) ON DELETE CASCADE,
    bytes INTEGER NOT NULL,
    blobs INTEGER NOT NULL,
    versions INTEGER NOT NULL,
    held_bytes INTEGER NOT NULL,
    history_bytes INTEGER NOT NULL,
    measured INTEGER NOT NULL
);
"];

pub fn migrate(db: &Db) -> pkgpod_base::Result<()> {
    db.migrate("engine", STEPS)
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

    /// Each storage gets an id of its own with its row, kept when its
    /// path changes; a repository's names are one row each, and go with
    /// it.
    #[test]
    fn schema_storages_have_ids_and_names_go_with_their_repository() {
        let d = tempfile::tempdir().unwrap();
        let db = Db::open(&d.path().join("e.db")).unwrap();
        super::migrate(&db).unwrap();
        let id = |name: &str| -> String {
            db.read(|c| {
                c.query_row("SELECT id FROM storages WHERE name = ?1", [name], |r| {
                    r.get(0)
                })
            })
            .unwrap()
        };
        db.write(|tx| {
            tx.execute_batch(
                "INSERT INTO storages (name, path) VALUES ('main', '/a'), ('slow', '/b');",
            )
        })
        .unwrap();
        let (main, slow) = (id("main"), id("slow"));
        assert_eq!(main.len(), 32, "{main}");
        assert!(
            main.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_ne!(main, slow);
        // Moved, as set_storage moves one: the same id.
        db.write(|tx| {
            tx.execute(
                "INSERT INTO storages (name, path) VALUES ('slow', '/c')
                 ON CONFLICT(name) DO UPDATE SET path = excluded.path",
                [],
            )
        })
        .unwrap();
        assert_eq!(id("slow"), slow);
        // Two storages with one id: refused.
        let same = db.write(|tx| {
            tx.execute(
                "INSERT INTO storages (name, path, id) VALUES ('x', '/x', ?1)",
                [&main],
            )
        });
        assert!(same.is_err());

        let count = |q: &str| -> i64 { db.read(|c| c.query_row(q, [], |r| r.get(0))).unwrap() };
        db.write(|tx| {
            tx.execute_batch(
                "INSERT INTO repos (name, format, kind, storage, settings, created)
                   VALUES ('hello', 'files', 'hosted', 'main', '{}', 1);
                 INSERT INTO names (repo, name, first) VALUES (last_insert_rowid(), 'hello', 1);",
            )
        })
        .unwrap();
        let twice = db.write(|tx| {
            tx.execute(
                "INSERT INTO names (repo, name, first)
                   SELECT id, 'hello', 2 FROM repos WHERE name = 'hello'",
                [],
            )
        });
        assert!(twice.is_err());
        assert_eq!(count("SELECT count(*) FROM names WHERE origin = ''"), 1);
        db.write(|tx| tx.execute("DELETE FROM repos WHERE name = 'hello'", []))
            .unwrap();
        assert_eq!(count("SELECT count(*) FROM names"), 0);
        // A label is not protected and pinned, a version has no
        // provenance, no checks' results and no Release files checked,
        // is not detached and was not replaced, unless they are said;
        // where it came from is always said.
        let cols = count(
            "SELECT count(*) FROM pragma_table_info('labels')
             WHERE (name = 'protected' AND dflt_value = '0' AND \"notnull\" = 1)
                OR (name = 'kind' AND dflt_value = '''pinned''' AND \"notnull\" = 1)",
        ) + count(
            "SELECT count(*) FROM pragma_table_info('versions')
             WHERE (name IN ('provenance', 'checks', 'replaced', 'release_checked')
                    AND dflt_value IS NULL AND \"notnull\" = 0)
                OR (name = 'detached' AND dflt_value = '0' AND \"notnull\" = 1)
                OR (name = 'origin' AND dflt_value IS NULL AND \"notnull\" = 1)",
        );
        assert_eq!(cols, 8);
        // A blob's paths go with their repository.
        db.write(|tx| {
            tx.execute_batch(
                "INSERT INTO repos (name, format, kind, storage, settings, created)
                   VALUES ('acme', 'files', 'hosted', 'main', '{}', 1);
                 INSERT INTO seen (repo, path, sha256, version, added)
                   VALUES (last_insert_rowid(), 'hello.txt', x'00', 2, 1);
                 DELETE FROM repos WHERE name = 'acme';",
            )
        })
        .unwrap();
        assert_eq!(count("SELECT count(*) FROM seen"), 0);
        // What checks found is held by the versions that found it, and
        // goes with the last one: deleted, given another, or deleted
        // with its repository.
        db.write(|tx| {
            tx.execute_batch(
                "INSERT INTO repos (name, format, kind, storage, settings, created)
                   VALUES ('deps', 'deb', 'hosted', 'main', '{}', 1);
                 INSERT INTO checks (id, sha256, body) VALUES (1, x'01', '{}'), (2, x'02', '[]');
                 INSERT INTO versions (repo, seq, root, created, actor, summary, origin, checks)
                   SELECT r.id, s.value, x'00', 1, 'a', '', '{}', 1
                   FROM repos r, json_each('[1, 2, 3]') s WHERE r.name = 'deps';
                 UPDATE versions SET checks = 2 WHERE seq = 3;",
            )
        })
        .unwrap();
        assert_eq!(count("SELECT count(*) FROM checks"), 2);
        db.write(|tx| tx.execute("DELETE FROM versions WHERE seq = 1", []))
            .unwrap();
        assert_eq!(count("SELECT count(*) FROM checks"), 2);
        db.write(|tx| tx.execute("UPDATE versions SET checks = 2 WHERE seq = 2", []))
            .unwrap();
        assert_eq!(count("SELECT count(*) FROM checks"), 1);
        assert_eq!(count("SELECT id FROM checks"), 2);
        let held = db.write(|tx| tx.execute("DELETE FROM checks WHERE id = 2", []));
        assert!(held.is_err(), "a row versions hold stays");
        db.write(|tx| tx.execute("DELETE FROM repos WHERE name = 'deps'", []))
            .unwrap();
        assert_eq!(count("SELECT count(*) FROM checks"), 0);
    }

    /// A package version is hidden or quarantined, nothing else; a
    /// name's first sight, a version's state, a redaction, a held change
    /// and what a measure found (one row) go with their repository, and
    /// a held change's id is not given again.
    #[test]
    fn schema_states_sights_redactions_and_holds_go_with_their_repository() {
        let d = tempfile::tempdir().unwrap();
        let db = Db::open(&d.path().join("e.db")).unwrap();
        super::migrate(&db).unwrap();
        let run = |q: &str| db.write(|tx| tx.execute_batch(q));
        let count = |q: &str| -> i64 { db.read(|c| c.query_row(q, [], |r| r.get(0))).unwrap() };
        run("INSERT INTO storages (name, path) VALUES ('main', '/a');
             INSERT INTO repos (id, name, format, kind, storage, settings, created)
               VALUES (1, 'hello', 'files', 'hosted', 'main', '{}', 1);")
        .unwrap();
        let state = |s: &str| {
            run(&format!(
                "INSERT OR REPLACE INTO pkg_state (repo, name, version, state, actor, at)
                   VALUES (1, 'hello', '1.0.0', '{s}', 'admin', 1)"
            ))
        };
        state("hidden").unwrap();
        state("quarantined").unwrap();
        assert!(state("available").is_err(), "available is no row");
        let held = || {
            run(
                "INSERT INTO held (repo, changes, items, actor, origin, verdicts, summary, created)
                   VALUES (1, '[]', '[]', 'dev', '{\"kind\":\"upload\"}', '{}', 'hello', 1)",
            )
            .unwrap();
            count("SELECT max(id) FROM held")
        };
        let first = held();
        run(
            "INSERT INTO first_seen (repo, name, version, at, since) VALUES (1, 'hello', '1.0.0', 2, 0);
             INSERT INTO redactions (repo, sha256, actor, at) VALUES (1, x'00', 'admin', 3);
             INSERT INTO names (repo, name, first) VALUES (1, 'hello', 1);
             INSERT INTO repo_usage (repo, bytes, blobs, versions, held_bytes, history_bytes, measured)
               VALUES (1, 10, 2, 1, 0, 0, 4);
             UPDATE repos SET state_gen = state_gen + 1;",
        )
        .unwrap();
        assert_eq!(count("SELECT state_gen FROM repos"), 1);
        assert_eq!(count("SELECT count(*) FROM names WHERE via = ''"), 1);
        let twice = run("INSERT INTO repo_usage VALUES (1, 1, 1, 1, 0, 0, 5)");
        assert!(twice.is_err(), "one measure of a repository");
        run("DELETE FROM held WHERE id = 1").unwrap();
        assert!(held() > first, "held change {first}'s id again");
        run("DELETE FROM repos WHERE id = 1").unwrap();
        for t in [
            "first_seen",
            "pkg_state",
            "redactions",
            "held",
            "repo_usage",
        ] {
            assert_eq!(count(&format!("SELECT count(*) FROM {t}")), 0, "{t}");
        }
        let none = run(
            "INSERT INTO first_seen (repo, name, version, at, since) VALUES (1, 'a', '1', 1, 1)",
        );
        assert!(none.is_err(), "none of a repository not there");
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
