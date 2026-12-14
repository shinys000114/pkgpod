// SPDX-License-Identifier: AGPL-3.0-only

//! Backup and restore of a server's data: the database (a consistent
//! copy, taken first), the server's signing keys (OpenPGP and RSA), the
//! key proxies' upstream secrets are sealed with, the jobs' logs, every
//! storage's content store, and with `mirrors` the mirrors' received
//! trees (which can otherwise be synced again) and versioned mirrors'
//! versions. Without it, those versions and their labels are left out
//! of the copied database, as a dump leaves them, and the blobs only
//! they name out of the stores: a versioned mirror's every file. The
//! warnings name the protected labels left out, and the groups that
//! pin a label left out (read without that member after a restore).
//!
//! Store files never change once written, so they are hard-linked where
//! the backup is on the same filesystem, copied otherwise, with their
//! times; a file of several names (a versioned mirror's tree file and
//! its blob) is copied once and linked under the others. Blobs the
//! copied database names are checked to be in the copy (a collection
//! running meanwhile could remove some; that is reported); a backup's
//! storages are recorded as `storages/<name>` under it, and a restore
//! puts them under the new data directory.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pkgpod_base::Digest;
use pkgpod_base::db::Db;
use rusqlite::params;
use serde::Serialize;

use crate::{App, Error, Result};

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub files: u64,
    pub linked: u64,
    pub bytes: u64,
    pub warnings: Vec<String>,
}

fn io(p: &Path, e: std::io::Error) -> Error {
    Error::Invalid(format!("{}: {e}", p.display()))
}

/// How a tree is copied: what it leaves out, and the copies made of
/// files of several names.
#[derive(Default)]
struct Copier {
    /// Blobs left out of the stores, with the files beside each.
    leave: HashSet<Digest>,
    /// The copy made of each file of several names, by its device and
    /// inode: its other names are linked to it, not copied again.
    copies: HashMap<(u64, u64), PathBuf>,
}

/// Copies `from` into `to` (made); sockets, links and `skip` names are
/// left out. Files under a `store` or `trees` directory are hard-linked
/// when they can be: blobs are never written in place and a mirror
/// replaces a file by renaming a new one over it. Everything else (the
/// database, keys) is copied, so the two sides never share a file that
/// is written to.
fn copy_tree(
    from: &Path,
    to: &Path,
    skip: &[&str],
    cp: &mut Copier,
    rep: &mut Report,
) -> Result<()> {
    let link = ["store", "trees"]
        .iter()
        .any(|d| from.file_name().is_some_and(|n| n == *d));
    copy_dir(from, to, skip, link, cp, rep)
}

/// Whether the store file `name` is of a blob `leave` holds: the blob,
/// or a file beside it (`<sha256>.<ext>`).
fn left_out(leave: &HashSet<Digest>, name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    let hex = name.split('.').next().unwrap_or_default();
    hex.parse::<Digest>().is_ok_and(|d| leave.contains(&d))
}

fn copy_dir(
    from: &Path,
    to: &Path,
    skip: &[&str],
    link: bool,
    cp: &mut Copier,
    rep: &mut Report,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    std::fs::create_dir_all(to).map_err(|e| io(to, e))?;
    let rd = match std::fs::read_dir(from) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io(from, e)),
    };
    // A store's: its blobs' files are named by their sha256.
    let store = from
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|n| n == "store");
    for d in rd {
        let d = d.map_err(|e| io(from, e))?;
        let name = d.file_name();
        if skip.iter().any(|s| name == *s) {
            continue;
        }
        if store && !cp.leave.is_empty() && left_out(&cp.leave, &name) {
            continue;
        }
        let (src, dst) = (d.path(), to.join(&name));
        let ft = d.file_type().map_err(|e| io(&src, e))?;
        if ft.is_dir() {
            let link = link || name == "store" || name == "trees";
            copy_dir(&src, &dst, &[], link, cp, rep)?;
        } else if ft.is_file() {
            if dst.exists() {
                continue;
            }
            rep.files += 1;
            if link && std::fs::hard_link(&src, &dst).is_ok() {
                rep.linked += 1;
                continue;
            }
            let md = d.metadata().map_err(|e| io(&src, e))?;
            let ino = (md.dev(), md.ino());
            if md.nlink() > 1
                && let Some(first) = cp.copies.get(&ino)
                && std::fs::hard_link(first, &dst).is_ok()
            {
                rep.linked += 1;
                continue;
            }
            rep.bytes += std::fs::copy(&src, &dst).map_err(|e| io(&src, e))?;
            // Its time too: a mirror's sync compares it, and garbage
            // collection's grace period goes by it.
            if let Ok(t) = md.modified()
                && let Ok(f) = std::fs::File::options().append(true).open(&dst)
            {
                let _ = f.set_modified(t);
            }
            if md.nlink() > 1 {
                cp.copies.insert(ino, dst);
            }
        }
    }
    Ok(())
}

fn storages(db: &Db) -> Result<Vec<(String, PathBuf)>> {
    Ok(db.read(|c| {
        let mut st = c.prepare("SELECT name, path FROM storages ORDER BY name")?;
        let v = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    PathBuf::from(r.get::<_, String>(1)?),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok::<_, rusqlite::Error>(v)
    })?)
}

fn set_storage(db: &Db, name: &str, path: &str) -> Result<()> {
    db.write(|tx| {
        tx.execute(
            "UPDATE storages SET path = ?2 WHERE name = ?1",
            params![name, path],
        )
    })?;
    Ok(())
}

/// Opens an engine on a database whose storages are at `root/storages/`.
fn engine_at(db: Arc<Db>, root: &Path) -> Result<pkgpod_engine::Engine> {
    for (name, _) in storages(&db)? {
        let p = root.join("storages").join(&name);
        set_storage(&db, &name, &p.to_string_lossy())?;
    }
    Ok(pkgpod_engine::Engine::open(
        db,
        &root.join("storages").join("main"),
        crate::formats(),
        Arc::new(pkgpod_engine::format::NoSigner),
    )?)
}

/// Refused while a storage is offline as its mark was last read
/// ([`pkgpod_engine::Engine::check_storages`], as the server starts or
/// the admin command does), or whose mark is gone since (its disk
/// unmounted while the server runs): a copy without its files would be
/// restored or imported as that storage, every file of it missing.
/// `what`: what is not done ("backed up").
pub(crate) fn refuse_offline(app: &App, what: &str) -> Result<()> {
    let mut off = app.engine.offline_storages()?;
    off.extend(app.engine.marks_lost()?);
    if off.is_empty() {
        return Ok(());
    }
    let said: Vec<String> = off.iter().map(|o| o.said()).collect();
    Err(pkgpod_engine::Error::Offline(format!(
        "{} storage(s) offline: nothing {what}:\n{}",
        off.len(),
        said.join("\n")
    ))
    .into())
}

/// What a backup without the mirrors says of their labels, read before
/// they are left out (`e`, on the copied database): the protected ones,
/// and each group's pin of one (`<group>: its member <mirror>@<label>
/// ...`), as an import of a dump says of a pin it did not take in.
fn mirror_labels_left_out(e: &pkgpod_engine::Engine) -> Result<Vec<String>> {
    let repos = e.repos()?;
    let mut labels: HashMap<&str, Vec<pkgpod_engine::Label>> = HashMap::new();
    for r in repos
        .iter()
        .filter(|r| r.kind == pkgpod_engine::Kind::Mirror)
    {
        let l = e.labels(&r.name)?;
        if !l.is_empty() {
            labels.insert(&r.name, l);
        }
    }
    let mut out = Vec::new();
    let protected: Vec<String> = labels
        .iter()
        .flat_map(|(m, l)| {
            l.iter()
                .filter(|l| l.protected)
                .map(move |l| format!("{m}@{}", l.name))
        })
        .collect();
    if !protected.is_empty() {
        let mut protected = protected;
        protected.sort();
        out.push(format!(
            "protected labels of mirrors not in the backup: {}",
            protected.join(", ")
        ));
    }
    for g in repos
        .iter()
        .filter(|r| r.kind == pkgpod_engine::Kind::Group)
    {
        for m in g.setting_list("members") {
            let (name, Some(label)) = pkgpod_engine::group::member_entry(&m) else {
                continue;
            };
            if labels
                .get(name)
                .is_some_and(|l| l.iter().any(|l| l.name == label))
            {
                out.push(format!(
                    "{}: its member {m} is pinned at a mirror's label the backup does not hold: after a restore it is read without it",
                    g.name
                ));
            }
        }
    }
    Ok(out)
}

/// Leaves versioned mirrors' versions, their labels and their rows of
/// where blobs appeared out of the copied database `db`, as a dump
/// leaves them: how many versions of how many mirrors.
fn drop_mirror_versions(db: &Db) -> Result<(i64, i64)> {
    Ok(db.write(|tx| {
        let n = tx.query_row(
            "SELECT count(*), count(DISTINCT v.repo) FROM versions v
             JOIN repos r ON r.id = v.repo WHERE r.kind = 'mirror'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        tx.execute_batch(
            "UPDATE repos SET current = NULL WHERE kind = 'mirror';
             DELETE FROM labels WHERE repo IN (SELECT id FROM repos WHERE kind = 'mirror');
             DELETE FROM seen WHERE repo IN (SELECT id FROM repos WHERE kind = 'mirror');
             DELETE FROM versions WHERE repo IN (SELECT id FROM repos WHERE kind = 'mirror');",
        )?;
        Ok::<_, rusqlite::Error>(n)
    })?)
}

/// Writes a backup of `app`'s data into `to` (which must not exist or be
/// empty); refused while a storage is offline (`refuse_offline`).
pub fn backup(app: &App, to: &Path, mirrors: bool, log: &mut dyn FnMut(&str)) -> Result<Report> {
    refuse_offline(app, "backed up")?;
    let mut rep = Report::default();
    if to.exists()
        && std::fs::read_dir(to)
            .map_err(|e| io(to, e))?
            .next()
            .is_some()
    {
        return Err(Error::Invalid(format!("{}: not empty", to.display())));
    }
    std::fs::create_dir_all(to).map_err(|e| io(to, e))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o700));
    }
    let db_path = to.join("pkgpod.db");
    app.db.backup(&db_path)?;
    log("database copied");
    let mut cp = Copier::default();
    // Without the mirrors, their versions are left out, and what only
    // they name: read from the copy, its stores still the server's.
    if !mirrors {
        let bdb = Arc::new(Db::open(&db_path)?);
        let e = pkgpod_engine::Engine::open(
            bdb.clone(),
            &app.cfg.data_dir.join("storages").join("main"),
            crate::formats(),
            Arc::new(pkgpod_engine::format::NoSigner),
        )?;
        cp.leave = e.mirrors_only()?;
        let labels = mirror_labels_left_out(&e)?;
        drop(e);
        let (versions, of) = drop_mirror_versions(&bdb)?;
        if versions > 0 {
            rep.warnings.push(format!(
                "{versions} version(s) of {of} mirror(s) that keep their syncs, with their labels, and the {} file(s) only they name are not in the backup: back up with --mirrors to keep them",
                cp.leave.len()
            ));
        }
        rep.warnings.extend(labels);
    }
    copy_tree(app.keys.dir(), &to.join("keys"), &[], &mut cp, &mut rep)?;
    copy_tree(
        &app.cfg.data_dir.join("rsa"),
        &to.join("rsa"),
        &[],
        &mut cp,
        &mut rep,
    )?;
    for k in app.keys.list()? {
        if k.missing {
            rep.warnings.push(format!(
                "key {} has no secret key file: it is not in the backup",
                k.name
            ));
        }
    }
    log("signing keys copied");
    // The key upstream secrets, authenticator seeds and sign-in
    // integrations' secrets are sealed with: without it they do not
    // open.
    let key = app.secrets_key();
    match std::fs::copy(&key, to.join(crate::auth::seal::KEY_FILE)) {
        Ok(n) => {
            rep.files += 1;
            rep.bytes += n;
            log("secrets' key copied");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (n, sealed): (i64, i64) = app.db.read(|c| {
                c.query_row(
                    "SELECT (SELECT count(*) FROM upstream_secrets),
                            (SELECT count(*) FROM user_totp)
                              + (SELECT count(*) FROM idps WHERE secret IS NOT NULL)",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })?;
            if n > 0 {
                rep.warnings.push(format!(
                    "{n} upstream secret(s) and no {} to open them: set them again",
                    key.display()
                ));
            }
            if sealed > 0 {
                rep.warnings.push(format!(
                    "{sealed} authenticator seed(s) and sign-in secret(s) and no {} to open them: \
                     turn two-step sign-in on and set the secrets again",
                    key.display()
                ));
            }
        }
        Err(e) => return Err(io(&key, e)),
    }
    // Jobs' logs, as the copied database lists the jobs.
    copy_tree(
        &app.cfg.data_dir.join("jobs"),
        &to.join("jobs"),
        &[],
        &mut cp,
        &mut rep,
    )?;
    log("job logs copied");
    let live = storages(&app.db)?;
    for (name, path) in &live {
        copy_tree(
            &path.join("store"),
            &to.join("storages").join(name).join("store"),
            &["tmp"],
            &mut cp,
            &mut rep,
        )?;
        if mirrors {
            copy_tree(
                &path.join("trees"),
                &to.join("storages").join(name).join("trees"),
                &[],
                &mut cp,
                &mut rep,
            )?;
        }
        log(&format!("storage {name} copied"));
    }
    // What the copied database names must be in the copied stores; a
    // collection running meanwhile could have removed some: reported.
    let bdb = Arc::new(Db::open(&db_path)?);
    let engine = engine_at(bdb.clone(), to)?;
    let check = engine.check(false)?;
    drop(engine);
    for p in &check.problems {
        rep.warnings.push(p.clone());
    }
    if check.more() > 0 {
        rep.warnings
            .push(format!("... and {} more problems", check.more()));
    }
    for (name, _) in storages(&bdb)? {
        set_storage(&bdb, &name, &format!("storages/{name}"))?;
    }
    // pkgpod.db stands alone, copied without a -wal file beside it: what
    // was written since it was opened (the storages' paths) goes into
    // the file, which leaves WAL mode (a restore opens it in WAL again).
    drop(bdb);
    let c = rusqlite::Connection::open(&db_path)?;
    let mode: String = c.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
    if mode != "delete" {
        rep.warnings.push(format!(
            "{} is still in {mode} mode: copy the files beside it with it",
            db_path.display()
        ));
    }
    if !mirrors {
        rep.warnings.push(
            "mirrors' received trees are not in the backup: they sync again after a restore".into(),
        );
    }
    Ok(rep)
}

/// A backup directory as the setting `backup_dir` takes it: a whole
/// path, without `..` or control characters, kept without a trailing
/// slash.
pub(crate) fn check_dir(v: &str) -> Result<String> {
    let v = v.trim();
    let bad = |why: &str| Err(Error::Invalid(format!("backup_dir {v:?}: {why}")));
    if !v.starts_with('/') {
        return bad("a whole path, from /");
    }
    if v.chars().any(char::is_control) {
        return bad("no control characters");
    }
    if Path::new(v)
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return bad("no ..");
    }
    let p: PathBuf = Path::new(v).components().collect();
    Ok(p.display().to_string())
}

/// The server's backup directory (`backup_dir`), where a backup asked
/// for of the server goes ([`into_dir`]): refused when not set, and in
/// the data directory or a storage, which a backup copies.
pub fn backup_dir(app: &App) -> Result<PathBuf> {
    let Some(dir) = crate::ops::settings::BACKUP_DIR.text(&app.db) else {
        return Err(Error::Invalid(
            "no backup directory: set backup_dir first (pkgpod settings set --backup-dir DIR), or run pkgpod admin backup DIR".into(),
        ));
    };
    let dir = PathBuf::from(dir);
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let mut held = vec![app.cfg.data_dir.clone()];
    held.extend(storages(&app.db)?.into_iter().map(|(_, p)| p));
    for h in held {
        if dir.starts_with(&h) || real(&dir).starts_with(real(&h)) {
            return Err(Error::Invalid(format!(
                "backup_dir {} is in {}, which a backup copies: set one outside the data directory and the storages",
                dir.display(),
                h.display()
            )));
        }
    }
    Ok(dir)
}

/// A backup of `app` without the mirrors' trees into a new directory
/// in `root`, named by the time (`pkgpod-20261209-031500`, a number
/// after it when that is taken): the directory and what was copied.
pub fn into_dir(app: &App, root: &Path, log: &mut dyn FnMut(&str)) -> Result<(PathBuf, Report)> {
    let stamp = jiff::Timestamp::now()
        .to_zoned_datetime(jiff::tz::TimeZone::system())
        .strftime("%Y%m%d-%H%M%S")
        .to_string();
    let mut to = root.join(format!("pkgpod-{stamp}"));
    let mut n = 1;
    while to.exists() {
        n += 1;
        to = root.join(format!("pkgpod-{stamp}-{n}"));
    }
    log(&format!("into {}", to.display()));
    let rep = backup(app, &to, false, log)?;
    Ok((to, rep))
}

/// Restores a backup into the empty data directory `data_dir`.
pub fn restore(from: &Path, data_dir: &Path, log: &mut dyn FnMut(&str)) -> Result<Report> {
    let mut rep = Report::default();
    if !from.join("pkgpod.db").is_file() {
        return Err(Error::Invalid(format!(
            "{}: not a pkgpod backup",
            from.display()
        )));
    }
    // One of another schema is refused before anything is copied.
    pkgpod_base::db::check_file(&from.join("pkgpod.db"))?;
    if data_dir.exists()
        && std::fs::read_dir(data_dir)
            .map_err(|e| io(data_dir, e))?
            .next()
            .is_some()
    {
        return Err(Error::Invalid(format!(
            "{}: not empty; a restore goes into an empty data directory",
            data_dir.display()
        )));
    }
    copy_tree(from, data_dir, &[], &mut Copier::default(), &mut rep)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o750));
        for d in ["keys", "rsa"] {
            let _ =
                std::fs::set_permissions(data_dir.join(d), std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::set_permissions(
            data_dir.join(crate::auth::seal::KEY_FILE),
            std::fs::Permissions::from_mode(0o600),
        );
    }
    let db = Arc::new(Db::open(&data_dir.join("pkgpod.db"))?);
    let engine = engine_at(db, data_dir)?;
    // The copies of the storages hold no mark: written from their ids.
    engine.mark_storages()?;
    log("restored; checking");
    let check = engine.check(false)?;
    let more = check.more();
    rep.warnings.extend(check.problems);
    if more > 0 {
        rep.warnings.push(format!("... and {more} more problems"));
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The backup directory: a whole path, kept plain; none in the data
    /// directory or a storage; each backup in a new directory of it.
    #[test]
    fn backups_go_into_new_directories_of_backup_dir() {
        assert_eq!(check_dir(" /srv//backups/ ").unwrap(), "/srv/backups");
        for bad in ["backups", "/srv/../etc", "/srv/a\nb"] {
            assert!(check_dir(bad).is_err(), "{bad}");
        }
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        assert!(
            backup_dir(&app)
                .unwrap_err()
                .to_string()
                .contains("backup_dir")
        );
        let set = |p: &Path| {
            let v = check_dir(&p.display().to_string()).unwrap();
            crate::auth::keys::set_setting(&app.db, "backup_dir", Some(&v)).unwrap();
        };
        set(&d.path().join("data").join("backups"));
        assert!(backup_dir(&app).is_err(), "in the data directory");
        let root = d.path().join("backups");
        set(&root);
        assert_eq!(backup_dir(&app).unwrap(), root);
        let (a, _) = into_dir(&app, &root, &mut |_| {}).unwrap();
        let (b, _) = into_dir(&app, &root, &mut |_| {}).unwrap();
        assert!(
            a != b && a.starts_with(&root) && b.starts_with(&root),
            "{a:?} {b:?}"
        );
        assert!(a.join("pkgpod.db").is_file() && b.join("pkgpod.db").is_file());
    }

    #[test]
    fn the_backup_database_stands_alone() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        let to = d.path().join("backup");
        let rep = backup(&app, &to, false, &mut |_| {}).unwrap();
        assert!(!rep.warnings.iter().any(|w| w.contains("mode")), "{rep:?}");
        // pkgpod.db copied alone names the storages under the backup.
        let alone = d.path().join("alone.db");
        std::fs::copy(to.join("pkgpod.db"), &alone).unwrap();
        let c = rusqlite::Connection::open(&alone).unwrap();
        let path: String = c
            .query_row("SELECT path FROM storages WHERE name = 'main'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(path, "storages/main");
        assert!(!to.join("pkgpod.db-wal").exists());
    }

    /// Copied (another filesystem than the backup's: here, a tree whose
    /// files are not linked), a file keeps its time, and one of two
    /// names (a versioned mirror's tree file and its blob) is copied
    /// once, its other name linked to the copy; a store's blob left out
    /// goes with the files beside it.
    #[test]
    fn versioned_mirror_files_of_two_names_are_copied_once_with_their_times() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let from = d.path().join("from");
        let (a, b) = (from.join("a/one"), from.join("b/two"));
        for p in [&a, &b] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        }
        std::fs::write(&a, b"mirrored").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        let old = std::time::UNIX_EPOCH + std::time::Duration::new(1_600_000_000, 123);
        let f = std::fs::File::options().append(true).open(&a).unwrap();
        f.set_modified(old).unwrap();
        let to = d.path().join("to");
        let (mut cp, mut rep) = (Copier::default(), Report::default());
        copy_tree(&from, &to, &[], &mut cp, &mut rep).unwrap();
        let md = |p: &Path| std::fs::metadata(p).unwrap();
        assert_eq!(md(&to.join("a/one")).ino(), md(&to.join("b/two")).ino());
        assert_ne!(md(&to.join("a/one")).ino(), md(&a).ino());
        assert_eq!(md(&to.join("a/one")).modified().unwrap(), old);
        assert_eq!((rep.files, rep.linked, rep.bytes), (2, 1, 8));

        let store = d.path().join("store/ab");
        std::fs::create_dir_all(&store).unwrap();
        let (gone, kept) = (Digest::of(b"gone"), Digest::of(b"kept"));
        for (d, ext) in [(gone, ""), (gone, ".kept"), (gone, ".files"), (kept, "")] {
            std::fs::write(store.join(format!("{}{ext}", d.hex())), b"x").unwrap();
        }
        let mut cp = Copier {
            leave: HashSet::from([gone]),
            ..Default::default()
        };
        let to = d.path().join("backup/store");
        copy_tree(&d.path().join("store"), &to, &[], &mut cp, &mut rep).unwrap();
        let names: Vec<String> = std::fs::read_dir(to.join("ab"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [kept.hex()]);
    }

    /// A backup and a dump are refused while a storage is offline as its
    /// mark was read, or whose mark went since (its disk unmounted while
    /// the server runs): nothing is written, and the refusal (a 503 over
    /// the API) names the storage. Read again with its mark back, they
    /// are made.
    #[test]
    fn scrub_backup_and_export_refuse_an_offline_storage() {
        use crate::jobs::dump::{Blobs, ExportOptions, export};
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        let hdd = d.path().join("hdd");
        app.engine.set_storage("hdd", &hdd, false).unwrap();
        let opt = ExportOptions {
            blobs: Blobs::Link,
            tokens: false,
            secrets: false,
            downloads: false,
            audit: false,
            drop_protected_labels: false,
        };
        let refused = |n: &str| {
            let to = d.path().join(format!("backup-{n}"));
            let e = backup(&app, &to, false, &mut |_| {}).unwrap_err();
            let said = e.to_string();
            assert!(
                said.starts_with("1 storage(s) offline: nothing backed up"),
                "{said}"
            );
            assert!(said.contains("storage hdd ("), "{said}");
            assert_eq!(e.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
            assert!(!to.exists(), "{n}");
            let to = d.path().join(format!("dump-{n}"));
            let e = export(&app, &to, opt, &mut |_| {}).unwrap_err();
            assert!(e.to_string().contains("nothing exported"), "{e}");
            assert!(!to.exists(), "{n}");
        };
        let (mark, away) = (hdd.join(pkgpod_engine::MARK), d.path().join("mark"));
        std::fs::rename(&mark, &away).unwrap();
        refused("lost");
        app.engine.check_storages().unwrap();
        std::fs::rename(&away, &mark).unwrap();
        refused("offline");
        app.engine.check_storages().unwrap();
        backup(&app, &d.path().join("backup"), false, &mut |_| {}).unwrap();
        export(&app, &d.path().join("dump"), opt, &mut |_| {}).unwrap();
    }

    /// The key upstream secrets are sealed with is in a backup (0600),
    /// so they open after a restore; a backup without it says so.
    #[test]
    fn secret_kept_across_a_backup_and_restore() {
        use crate::auth::seal::{KEY_FILE, Secret};
        use pkgpod_base::addr::{Address, Use};
        use pkgpod_engine::secrets::SecretKind;
        use std::os::unix::fs::PermissionsExt;

        let d = tempfile::tempdir().unwrap();
        let open = |dir: &str| {
            App::open(crate::config::Config {
                data_dir: d.path().join(dir),
                ..Default::default()
            })
            .unwrap()
        };
        let app = open("data");
        let n = pkgpod_engine::NewRepo {
            name: "px".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Proxy,
            storage: None,
            settings: serde_json::json!({"upstream": "https://up.example.org/files/"}),
        };
        let id = app.engine.create_repo(n, "admin").unwrap().id;
        let up = Address::parse(
            "https://up.example.org/",
            Use::ProxyUpstream { format: "files" },
        )
        .unwrap()
        .origin()
        .unwrap();
        let s = Secret::new(SecretKind::Basic, Some("acme"), "hello-pass").unwrap();
        app.set_upstream_secret(id, &up, &s, "admin").unwrap();
        let to = d.path().join("backup");
        let rep = backup(&app, &to, false, &mut |_| {}).unwrap();
        assert!(
            !rep.warnings.iter().any(|w| w.contains("secret")),
            "{rep:?}"
        );
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&to.join(KEY_FILE)), 0o600);
        restore(&to, &d.path().join("restored"), &mut |_| {}).unwrap();
        let again = open("restored");
        assert_eq!(mode(&again.secrets_key()), 0o600);
        assert_eq!(again.upstream_secret(id, &up).unwrap(), Some(s));

        // The key lost: the secrets are there, not to be opened.
        std::fs::remove_file(again.secrets_key()).unwrap();
        let lost = open("restored");
        let err = lost.upstream_secret(id, &up).unwrap_err().to_string();
        assert!(err.contains("set the secrets again"), "{err}");
        let rep = backup(&lost, &d.path().join("backup2"), false, &mut |_| {}).unwrap();
        assert!(
            rep.warnings
                .iter()
                .any(|w| w.starts_with("1 upstream secret(s) and no ")),
            "{rep:?}"
        );
    }
}
