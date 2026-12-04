// SPDX-License-Identifier: AGPL-3.0-only

//! A versioned mirror's syncs (its setting `versions`): after each sync
//! that went well, its received tree is read into a version of the
//! engine's, as a hosted repository's state. The files the sync changed
//! go into the repository's store as hard links of the tree's files (a
//! copy where the tree and the store are on other filesystems, or a
//! union filesystem's branches refuse the link), and the tree is
//! committed with the sync as its origin ([`Engine::commit_sync`]);
//! no version where nothing changed. The current files are still served
//! from the tree; earlier versions from the store.
//!
//! Only what changed is read. A file of the size and time (to the
//! second) the current version's entry has is that entry; another is
//! looked up in the mirror's hash cache (the http engine puts there the
//! sums its indexes give, the rsync checks the indexes they hashed),
//! else hashed. A file whose content is the entry's after all (an index
//! the engine wrote again) keeps the entry, its time too: no version is
//! made of times alone. So the first version of a tree hashes every
//! file once; what it hashed is kept in a cache of its own as that goes
//! (`versions/hashes.tsv` in the mirror's state), and a sync stopped
//! meanwhile goes on from there the next time. Once a version holds
//! them, that cache keeps only the files whose times are not their
//! entries'. The job's log tells how far it got.
//!
//! What the engines keep for themselves (partial files, rsync's
//! temporary files) and what serving hides is left out, as is what a
//! deb mirror writes of its own syncs (`project/trace/<host>` and
//! `_hierarchy`, written again by each). A link is kept as a link to the
//! path it names in the tree; one that leads out of the tree is left
//! out.
//!
//! [`Engine::commit_sync`]: pkgpod_engine::Engine::commit_sync

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use pkgpod_base::Digest;
use pkgpod_base::store::Store;
use pkgpod_engine::tree::{self, Entry, Tree};
use pkgpod_engine::{Objects, RepoInfo};
use pkgpod_mirror::cache::HashCache;
use pkgpod_mirror::http::MirrorFs;
use serde_json::{Value, json};

use crate::App;

/// How often the log tells how far reading the tree got.
const SAY: Duration = Duration::from_secs(30);
/// How often what was hashed is saved, so a sync stopped meanwhile does
/// not hash it again.
const SAVE: Duration = Duration::from_secs(60);
/// Tree objects stored at once.
const OBJECTS: usize = 1024;

/// A mirror's sync job's end (`synced`, what the sync did): for a
/// mirror that keeps versions, after a sync that went well, its tree
/// made a version, which the summary and the report (`version`) name.
/// A version that could not be made fails the job; a stop while the
/// tree is read stops it (what was hashed is kept).
pub(crate) fn after_sync(
    app: &App,
    r: &RepoInfo,
    synced: (bool, String, Value),
    actor: &str,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> Result<(bool, String, Value), String> {
    let (ok, summary, mut report) = synced;
    // As it is now: `versions` may have been set while it synced.
    let r = match app.engine.repo(&r.name) {
        Ok(now) if now.id == r.id => now,
        _ => return Ok((ok, summary, report)),
    };
    if !ok || !r.versioned_mirror() {
        return Ok((ok, summary, report));
    }
    let serial = report
        .get("serial")
        .and_then(Value::as_str)
        .map(String::from);
    match ingest(app, &r, serial, actor, cancel, log) {
        Ok(Some(seq)) => {
            report["version"] = json!(seq);
            Ok((true, format!("{summary}; version {seq}"), report))
        }
        Ok(None) => Ok((
            true,
            format!("{summary}; nothing changed: no version"),
            report,
        )),
        Err(e) if cancel.load(Ordering::Relaxed) => Err(e),
        Err(e) => Ok((false, format!("{summary}; no version made: {e}"), report)),
    }
}

/// Reads mirror `r`'s received tree into a version of the sync of the
/// upstream's archive `serial`, made by `actor`: its number, none where
/// nothing changed.
pub(crate) fn ingest(
    app: &App,
    r: &RepoInfo,
    serial: Option<String>,
    actor: &str,
    cancel: &AtomicBool,
    log: &(dyn Fn(&str) + Sync),
) -> Result<Option<i64>, String> {
    // Its current version as it is now.
    let r = &match app.engine.repo(&r.name) {
        Ok(now) if now.id == r.id => now,
        _ => return Err(format!("{} was deleted", r.name)),
    };
    let dir = r.tree_dir();
    let state = r.storage_path.join("state").join(&r.name);
    std::fs::create_dir_all(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    let disk = MirrorFs::open(&dir).map_err(|e| e.to_string())?;
    let cur = app.engine.current(r).map_err(|e| e.to_string())?;
    let base = cur.as_ref().map(|v| v.seq);
    if cur.is_none() {
        log(
            "versions: the first version reads the whole tree, each file hashed once; stopped, the next sync goes on from where it got",
        );
    }
    let link = Linker::new(&dir, r.store(), log);
    let mut walk = Walk {
        tree: &dir,
        objects: app.engine.objects(),
        link: &link,
        engines: HashCache::load(&state),
        cache: HashCache::load(&state.join("versions")),
        noisy: HashSet::new(),
        disk: &disk,
        files: app.registry.tree(&r.format).plain,
        own: own_files(r),
        cancel,
        log,
        new: Vec::new(),
        looked: 0,
        hashed: 0,
        bytes: 0,
        said: Instant::now(),
        saved: Instant::now(),
    };
    let walked = walk
        .dir("", cur.as_ref().map(|v| v.root))
        .and_then(|root| walk.store_objects().map(|()| root));
    let (looked, hashed, bytes) = (walk.looked, walk.hashed, walk.bytes);
    let mut cache = walk.cache;
    let noisy = walk.noisy;
    let save = |cache: &mut HashCache| cache.save(&disk).map_err(|e| e.to_string());
    let root = match walked {
        Ok(root) => root.unwrap_or_else(tree::empty),
        Err(e) => {
            // What was hashed is kept for the next sync.
            save(&mut cache)?;
            return Err(e);
        }
    };
    // The files linked are the tree's, which the engines do not flush
    // each: on the disk before a version names them.
    if link.linked.load(Ordering::Relaxed) > 0 {
        disk.flush().map_err(|e| e.to_string())?;
    }
    log(&format!(
        "versions: {looked} file(s) looked at, {hashed} hashed ({}), {} linked into the store, {} copied",
        crate::serving::human(bytes),
        link.linked.load(Ordering::Relaxed),
        link.copied.load(Ordering::Relaxed)
    ));
    let summary = match &serial {
        Some(s) => format!("synced (archive serial {s})"),
        None => "synced".to_string(),
    };
    let ensure = |path: &str, d: &Digest| link.put(path, d);
    let v = match app
        .engine
        .commit_sync(r, base, root, serial, &summary, actor, &ensure)
    {
        Ok(v) => v,
        Err(e) => {
            save(&mut cache)?;
            return Err(e.to_string());
        }
    };
    // The version holds the rest, its entries' times the files'.
    cache.retain(|rel| noisy.contains(rel));
    save(&mut cache)?;
    match &v {
        Some(v) => log(&format!("versions: version {} made", v.seq)),
        None => log("versions: the tree is the current version's: no version"),
    }
    Ok(v.map(|v| v.seq))
}

/// What a deb mirror with an address writes of its own syncs under its
/// tree, each time (`project/trace/<host>`, `project/trace/_hierarchy`):
/// left out of its versions, which it would make differ each time.
fn own_files(r: &RepoInfo) -> Vec<String> {
    let host = match r.format.as_str() {
        "deb" => super::trace_host(r),
        _ => None,
    };
    let dir = pkgpod_mirror::trace::DIR;
    host.map(|h| {
        vec![
            format!("{dir}/{h}"),
            format!("{dir}/{}", pkgpod_mirror::trace::HIERARCHY),
        ]
    })
    .unwrap_or_default()
}

/// Puts a mirror's files into its store, each as its blob: a hard link
/// of the tree's file, or a copy where it cannot be linked.
struct Linker<'a> {
    tree: PathBuf,
    store: Store,
    log: &'a (dyn Fn(&str) + Sync),
    /// Whether a link is tried: one refused, as tests refuse each.
    links: bool,
    /// A link was refused and the log said so: once.
    told: AtomicBool,
    linked: AtomicU64,
    copied: AtomicU64,
}

impl<'a> Linker<'a> {
    fn new(tree: &Path, store: Store, log: &'a (dyn Fn(&str) + Sync)) -> Self {
        Linker {
            tree: tree.to_path_buf(),
            store,
            log,
            links: true,
            told: AtomicBool::new(false),
            linked: AtomicU64::new(0),
            copied: AtomicU64::new(0),
        }
    }

    /// Puts blob `d`, the tree's file at `rel`, into the store, unless
    /// it is there (whole as far as the store tells). One marked damaged
    /// is replaced by a copy. A link is never touched after (its time is
    /// the tree file's): what garbage collection takes of it before a
    /// version names it is put back as that version is committed.
    fn put(&self, rel: &str, d: &Digest) -> pkgpod_engine::Result<()> {
        let damaged = self.store.damaged(d);
        if self.store.has(d) && !damaged {
            return Ok(());
        }
        let from = self.tree.join(rel);
        if !damaged {
            let to = self.store.path(d);
            let dir = to.parent().expect("a blob's path has a parent");
            std::fs::create_dir_all(dir).map_err(|e| pkgpod_base::Error::io(dir, e))?;
            let linked = if self.links {
                std::fs::hard_link(&from, &to)
            } else {
                Err(std::io::Error::other("links refused"))
            };
            match linked {
                Ok(()) => {
                    self.linked.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
                Err(e) => {
                    if !self.told.swap(true, Ordering::Relaxed) {
                        (self.log)(&format!(
                            "versions: {rel} cannot be linked into the store ({e}): files that cannot are copied, taking their space twice (the tree and the store on other filesystems, or a union filesystem's branches)"
                        ));
                    }
                }
            }
        }
        self.store.put_copy(&from, d)?;
        self.copied.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// A walk of a mirror's received tree into tree objects.
struct Walk<'a> {
    tree: &'a Path,
    objects: &'a Objects,
    link: &'a Linker<'a>,
    /// The mirror's engines' hash cache, read.
    engines: HashCache,
    /// The hashes this reading made, for the next where it stops, and
    /// those of the files whose times are not their entries'.
    cache: HashCache,
    /// The files whose content is their entry's, their times not.
    noisy: HashSet<String>,
    disk: &'a MirrorFs,
    /// A files mirror's: dot-files are served, so kept.
    files: bool,
    /// What the mirror writes of its own syncs.
    own: Vec<String>,
    cancel: &'a AtomicBool,
    log: &'a (dyn Fn(&str) + Sync),
    /// Tree objects not stored yet.
    new: Vec<(Digest, Vec<u8>)>,
    looked: u64,
    hashed: u64,
    bytes: u64,
    said: Instant,
    saved: Instant,
}

impl Walk<'_> {
    /// The tree object of the directory at `rel` (the empty path: the
    /// tree), `prev` the current version's there: its id, none where it
    /// holds nothing kept. Files that differ from `prev`'s are put into
    /// the store.
    fn dir(&mut self, rel: &str, prev: Option<Digest>) -> Result<Option<Digest>, String> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err("interrupted".into());
        }
        let full = self.tree.join(rel);
        let before = match prev {
            Some(id) => Some(self.objects.get(&id).map_err(|e| e.to_string())?),
            None => None,
        };
        let unread = |e: std::io::Error| format!("{}: {e}", full.display());
        // An entry that cannot be read fails the reading: left out, it
        // would be a file the sync removed.
        let mut names = Vec::new();
        for d in std::fs::read_dir(&full).map_err(unread)? {
            let Ok(n) = d.map_err(unread)?.file_name().into_string() else {
                continue;
            };
            if !crate::serving::mirror_hidden(self.files, &n) && tree::check_segment(&n).is_ok() {
                names.push(n);
            }
        }
        names.sort();
        let mut t = Tree::new();
        for name in names {
            let p = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if self.own.contains(&p) {
                continue;
            }
            let path = full.join(&name);
            let md = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{}: {e}", path.display())),
            };
            let had = before.as_ref().and_then(|t| t.get(&name));
            let e = if md.file_type().is_symlink() {
                match link_target(&p, &path) {
                    Some(target) => Entry::Ref { target },
                    None => continue,
                }
            } else if md.is_dir() {
                let was = match had {
                    Some(Entry::Dir { id }) => Some(*id),
                    _ => None,
                };
                match self.dir(&p, was)? {
                    Some(id) => Entry::Dir { id },
                    None => continue,
                }
            } else if md.is_file() {
                self.file(&p, &path, &md, had)?
            } else {
                continue;
            };
            t.insert(name, e);
        }
        if t.is_empty() {
            return Ok(None);
        }
        let (id, objs) = tree::encode_dir(&t);
        // The same as the current version's: stored already.
        if prev != Some(id) {
            self.new.extend(objs);
            if self.new.len() >= OBJECTS {
                self.store_objects()?;
            }
        }
        Ok(Some(id))
    }

    /// The entry of the tree's file at `rel` (`path`, of metadata
    /// `md`), where the current version has `had`: that one where the
    /// file has its size and time, or its content; else a new one, its
    /// blob put into the store.
    fn file(
        &mut self,
        rel: &str,
        path: &Path,
        md: &std::fs::Metadata,
        had: Option<&Entry>,
    ) -> Result<Entry, String> {
        use std::os::unix::fs::MetadataExt;
        self.looked += 1;
        let (size, mtime) = (md.len(), md.mtime());
        let was = match had {
            Some(Entry::Blob { sha256, size, meta }) => {
                Some((*sha256, *size, meta.get("mtime").and_then(Value::as_i64)))
            }
            _ => None,
        };
        if let Some((_, s, Some(t))) = was
            && (s, t) == (size, mtime)
        {
            self.progress();
            return Ok(had.expect("a blob").clone());
        }
        let sha = self.sha(rel, path, size)?;
        if let Some((d, s, _)) = was
            && (d, s) == (sha, size)
        {
            self.noisy.insert(rel.to_string());
            return Ok(had.expect("a blob").clone());
        }
        self.link.put(rel, &sha).map_err(|e| e.to_string())?;
        Ok(Entry::blob(sha, size, json!({ "mtime": mtime })))
    }

    /// The sha256 of the tree's file at `rel` (`path`, of `size` bytes):
    /// a cache's while the file is as it was, else hashed now.
    fn sha(&mut self, rel: &str, path: &Path, size: u64) -> Result<Digest, String> {
        let known = self
            .engines
            .get(rel, path)
            .or_else(|| self.cache.get(rel, path))
            .and_then(|h| h.parse::<Digest>().ok());
        if let Some(d) = known {
            self.progress();
            return Ok(d);
        }
        let h = pkgpod_mirror::fetch::sha256_file(path, self.cancel).map_err(|e| match e {
            pkgpod_mirror::Error::Interrupted => "interrupted".to_string(),
            e => format!("{}: {e}", path.display()),
        })?;
        self.cache.put(rel, path, &h);
        self.hashed += 1;
        self.bytes += size;
        if self.saved.elapsed() >= SAVE {
            self.cache.save(self.disk).map_err(|e| e.to_string())?;
            self.saved = Instant::now();
        }
        self.progress();
        h.parse::<Digest>().map_err(|e| e.to_string())
    }

    fn progress(&mut self) {
        if self.said.elapsed() < SAY {
            return;
        }
        self.said = Instant::now();
        (self.log)(&format!(
            "versions: {} file(s) looked at so far, {} hashed ({})",
            self.looked,
            self.hashed,
            crate::serving::human(self.bytes)
        ));
    }

    fn store_objects(&mut self) -> Result<(), String> {
        let new = std::mem::take(&mut self.new);
        self.objects.put_all(&new).map_err(|e| e.to_string())
    }
}

/// The path of the tree a link at `rel` (`path`) names, from the tree's
/// top; none for one that leads out of it (or names the top itself),
/// which serving leaves out too.
fn link_target(rel: &str, path: &Path) -> Option<String> {
    let target = std::fs::read_link(path).ok()?;
    let target = target.to_str()?;
    if target.starts_with('/') {
        return None;
    }
    let mut segs: Vec<&str> = rel.split('/').collect();
    segs.pop();
    for s in target.split('/') {
        match s {
            "" | "." => {}
            ".." => {
                segs.pop()?;
            }
            s => segs.push(s),
        }
    }
    (!segs.is_empty()).then(|| segs.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::sync::{Arc, Mutex};

    fn app() -> (tempfile::TempDir, Arc<App>) {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        (d, app)
    }

    /// A files mirror `m` that keeps versions.
    fn mirror(app: &App) -> RepoInfo {
        app.create_repo(
            pkgpod_engine::NewRepo {
                name: "m".into(),
                format: "files".into(),
                kind: pkgpod_engine::Kind::Mirror,
                storage: None,
                settings: json!({"source": "http://127.0.0.1:9/x/", "versions": true}),
            },
            "test",
        )
        .unwrap()
    }

    /// Writes `body` at `rel` of `tree` as a sync does: a new file.
    fn put(tree: &Path, rel: &str, body: &str) {
        let p = tree.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let tmp = p.with_extension("pkgpod-tmp-test");
        std::fs::write(&tmp, body).unwrap();
        std::fs::rename(&tmp, &p).unwrap();
    }

    fn body(app: &App, r: &RepoInfo, seq: i64, rel: &str) -> Option<String> {
        let v = app.engine.version(&r.name, seq).unwrap();
        match app.engine.objects().resolve(&v.root, rel).unwrap()? {
            Entry::Blob { sha256, .. } => {
                Some(String::from_utf8(r.store().read(&sha256).unwrap()).unwrap())
            }
            e => Some(format!("{e:?}")),
        }
    }

    /// A versioned mirror's tree is read into versions: its files linked
    /// into the store (one inode with the tree's), hashed once (the
    /// cache keeps them), links within the tree kept and those leading
    /// out of it left out, as is what the engines write for themselves;
    /// a tree as the current version has it makes none, and a change
    /// makes the next, the earlier one's files kept in the store.
    #[test]
    fn mirror_ingest_links_and_hashes_only_what_changed() {
        let (_d, app) = app();
        let r = mirror(&app);
        let tree = r.tree_dir();
        put(&tree, "a.txt", "one");
        put(&tree, "iso/b.iso", "two");
        put(&tree, ".treeinfo", "[general]\n");
        std::fs::write(tree.join("iso/c.iso.pkgpod-part"), "half").unwrap();
        std::os::unix::fs::symlink("iso/b.iso", tree.join("latest")).unwrap();
        std::os::unix::fs::symlink("../../secret", tree.join("iso/out")).unwrap();
        let lines = Mutex::new(Vec::new());
        let log = |l: &str| lines.lock().unwrap().push(l.to_string());
        let cancel = AtomicBool::new(false);
        let v = ingest(&app, &r, Some("7".into()), "test", &cancel, &log).unwrap();
        assert_eq!(v, Some(1));
        let said = lines.lock().unwrap().join("\n");
        assert!(said.contains("3 file(s) looked at, 3 hashed"), "{said}");
        assert!(said.contains("3 linked into the store, 0 copied"), "{said}");
        let v1 = app.engine.version("m", 1).unwrap();
        assert_eq!(
            v1.origin,
            pkgpod_engine::Origin::Sync {
                serial: Some("7".into())
            }
        );
        let paths: Vec<String> = app
            .engine
            .objects()
            .walk(&v1.root, "")
            .unwrap()
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(paths, [".treeinfo", "a.txt", "iso/b.iso", "latest"]);
        let latest = app.engine.objects().resolve(&v1.root, "latest").unwrap();
        assert_eq!(
            latest,
            Some(Entry::Ref {
                target: "iso/b.iso".into()
            })
        );
        let two = r.store().path(&Digest::of(b"two"));
        let same = std::fs::metadata(&two).unwrap().ino();
        assert_eq!(
            std::fs::metadata(tree.join("iso/b.iso")).unwrap().ino(),
            same
        );

        // Nothing changed: nothing hashed, no version.
        lines.lock().unwrap().clear();
        assert_eq!(ingest(&app, &r, None, "test", &cancel, &log).unwrap(), None);
        let said = lines.lock().unwrap().join("\n");
        assert!(said.contains("3 file(s) looked at, 0 hashed"), "{said}");

        // A file replaced, another gone: the next version; the first
        // keeps the old content in the store.
        put(&tree, "iso/b.iso", "three");
        std::fs::remove_file(tree.join("a.txt")).unwrap();
        lines.lock().unwrap().clear();
        assert_eq!(
            ingest(&app, &r, None, "test", &cancel, &log).unwrap(),
            Some(2)
        );
        let said = lines.lock().unwrap().join("\n");
        assert!(said.contains("2 file(s) looked at, 1 hashed"), "{said}");
        assert_eq!(body(&app, &r, 1, "iso/b.iso").as_deref(), Some("two"));
        assert_eq!(body(&app, &r, 2, "iso/b.iso").as_deref(), Some("three"));
        assert_eq!(body(&app, &r, 2, "a.txt"), None);
        assert_eq!(std::fs::read_to_string(&two).unwrap(), "two");
    }

    /// A file written again as it was (an index an engine writes each
    /// time) keeps its entry, its time too: no version; it is not
    /// hashed again the time after. A reading that stops (here, at a
    /// directory it cannot read) keeps what it hashed: the next one
    /// hashes the rest.
    #[test]
    fn mirror_ingest_skips_rewrites_and_resumes() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, app) = app();
        let r = mirror(&app);
        let tree = r.tree_dir();
        put(&tree, "a.txt", "one");
        put(&tree, "b.txt", "two");
        put(&tree, "z/c.txt", "three");
        let lines = Mutex::new(Vec::new());
        let log = |l: &str| lines.lock().unwrap().push(l.to_string());
        let said = || lines.lock().unwrap().join("\n");
        let cancel = AtomicBool::new(false);
        let z = tree.join("z");
        std::fs::set_permissions(&z, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::read_dir(&z).is_ok();
        let e = ingest(&app, &r, None, "test", &cancel, &log);
        std::fs::set_permissions(&z, std::fs::Permissions::from_mode(0o755)).unwrap();
        if !readable {
            assert!(e.is_err(), "{e:?}");
            lines.lock().unwrap().clear();
        }
        assert_eq!(
            ingest(&app, &r, None, "test", &cancel, &log).unwrap(),
            Some(1)
        );
        let want = if readable { "3 hashed" } else { "1 hashed" };
        assert!(
            said().contains(&format!("3 file(s) looked at, {want}")),
            "{}",
            said()
        );

        // Written again, the same: a later time, no version.
        let t = std::time::SystemTime::now() + Duration::from_secs(5);
        put(&tree, "b.txt", "two");
        let f = std::fs::File::options()
            .append(true)
            .open(tree.join("b.txt"));
        f.unwrap().set_modified(t).unwrap();
        lines.lock().unwrap().clear();
        assert_eq!(ingest(&app, &r, None, "test", &cancel, &log).unwrap(), None);
        assert!(
            said().contains("3 file(s) looked at, 1 hashed"),
            "{}",
            said()
        );
        lines.lock().unwrap().clear();
        assert_eq!(ingest(&app, &r, None, "test", &cancel, &log).unwrap(), None);
        assert!(
            said().contains("3 file(s) looked at, 0 hashed"),
            "{}",
            said()
        );
        assert!(app.engine.versions("m").unwrap().len() == 1);
    }

    /// Where the store takes no link, each file is copied, and the log
    /// says so once.
    #[test]
    fn mirror_ingest_copies_what_cannot_be_linked() {
        let (_d, app) = app();
        let r = mirror(&app);
        let tree = r.tree_dir();
        put(&tree, "a.txt", "one");
        put(&tree, "b.txt", "two");
        let lines = Mutex::new(Vec::new());
        let log = |l: &str| lines.lock().unwrap().push(l.to_string());
        let mut link = Linker::new(&tree, r.store(), &log);
        link.links = false;
        let one = Digest::of(b"one");
        link.put("a.txt", &one).unwrap();
        link.put("b.txt", &Digest::of(b"two")).unwrap();
        let said = lines.lock().unwrap().clone();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("cannot be linked"), "{said:?}");
        assert_eq!(link.copied.load(Ordering::Relaxed), 2);
        let ino = |p: &Path| std::fs::metadata(p).unwrap().ino();
        assert_ne!(ino(&r.store().path(&one)), ino(&tree.join("a.txt")));
        // A wrong sum is refused, nothing stored.
        assert!(link.put("a.txt", &Digest::of(b"other")).is_err());
        assert!(!r.store().has(&Digest::of(b"other")));
    }

    /// A link names its target from the tree's top; one that leads out
    /// is none.
    #[test]
    fn mirror_links_are_named_from_the_top() {
        let d = tempfile::tempdir().unwrap();
        let at = |rel: &str, target: &str| {
            let p = d.path().join(rel.replace('/', "_"));
            let _ = std::fs::remove_file(&p);
            std::os::unix::fs::symlink(target, &p).unwrap();
            link_target(rel, &p)
        };
        assert_eq!(
            at("dists/stable", "bookworm").as_deref(),
            Some("dists/bookworm")
        );
        assert_eq!(at("a/b/c", "../x/./y").as_deref(), Some("a/x/y"));
        assert_eq!(at("top", "a//b/").as_deref(), Some("a/b"));
        assert_eq!(at("a/b", "../../x"), None);
        assert_eq!(at("a", "/etc/passwd"), None);
        assert_eq!(at("a/b", ".."), None);
    }
}
