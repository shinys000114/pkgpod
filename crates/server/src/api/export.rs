// SPDX-License-Identifier: AGPL-3.0-only

//! A version of a repository as one tar, to be served elsewhere by any
//! web server (offline, behind an air gap): `GET
//! /api/v1/repos/{repo}/export?version=<label|number|time>`, the
//! current version by default; read on the repository is needed.
//!
//! The tar holds the version's served tree as its snapshot address
//! (`@<label>/`, `@<n>/`) serves it: what its format makes anew for
//! such an address in place of the stored file (a hosted deb
//! repository's dists' Release files without `Valid-Until`, signed by
//! its key as it is now, and `key.asc`, the keys that sign now), the
//! rest as stored. Its first entry is `toc.json`: the version, and each
//! file's path, size and sha256 as the tar holds it (a files
//! repository's links and a mirror's, as symbolic links, apart). A
//! mirror that keeps its syncs exports a sync's tree so (a re-signed
//! deb mirror's Release files and `key.asc` as its snapshot address
//! makes them). A repository that keeps no versions now (a group, a
//! proxy, a mirror without them, one whose `versions` was turned off
//! too) has nothing to export (409).
//!
//! The tree is walked twice, never held whole: first to make the
//! format's files and the table of contents, spooled to a file of the
//! storage's `tmp`, then to write the tar. Every refusal comes before
//! the first byte (a large version's first byte comes once its table is
//! made). The tar is written as it is sent, from a blocking task: a
//! file of the store that cannot be read whole ends the answer in an
//! error, never in a tar that looks whole. `AT_ONCE` exports run at
//! once, half of them at most for one client (every caller not logged
//! in being one, `places`); one more is answered 503.

use std::collections::HashMap;
use std::io::{self, BufWriter, Read, Seek, Write};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, header};
use axum::response::Response;
use pkgpod_base::Digest;
use pkgpod_base::store::Store;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Kind, Objects, RepoInfo, Version};
use serde::Deserialize;
use serde_json::json;

use super::places::{Places, busy};
use super::{St, Who, blocking};
use crate::auth::Role;
use crate::{App, Error, Result};

/// The table of contents' name, the tar's first entry.
pub const TOC: &str = "toc.json";

/// The keys that sign what a repository serves, at its top.
const KEY: &str = "key.asc";

/// The header naming the number of the version exported.
pub const VERSION_HEADER: &str = "x-pkgpod-version";

/// The size of the pieces the tar is sent in.
const CHUNK: usize = 256 << 10;

/// The largest file a format makes for the export (a Release, a key).
const MADE_MAX: usize = 64 << 20;

/// How many exports run at once, whoever asks (one client: half).
pub(crate) const AT_ONCE: usize = 2;
/// How long one answered 503 for [`AT_ONCE`] is asked to wait.
const RETRY: &str = "30";

/// The exports running, each given back as its tar ends (or its client
/// left).
static RUNNING: Places = Places::new();

#[derive(Deserialize)]
pub(crate) struct ExportQ {
    /// A label, a version number (`12`, `v12`) or a time
    /// (`YYYYMMDDTHHMMSSZ`, `YYYYMMDD`); `@` before it is taken too.
    #[serde(default)]
    version: Option<String>,
}

/// An entry of the tar, as written.
#[derive(Debug)]
enum Item<'a> {
    Dir(&'a str),
    /// A file of the store.
    Blob {
        path: &'a str,
        sha256: &'a Digest,
        size: u64,
        mtime: i64,
    },
    /// A file the format made for the export.
    Made {
        path: &'a str,
        body: &'a [u8],
        mtime: i64,
    },
    /// A files repository's link, to `target` (a path of the tree).
    Link {
        path: &'a str,
        target: &'a str,
    },
}

/// What the first walk found: the table of contents, spooled whole (at
/// its start), and its length; what the second walk writes.
struct Plan {
    toc: (std::fs::File, u64),
    walk: Walk,
}

/// What the second walk writes: the tree of `root`, the files the format
/// makes by path in place of the stored ones.
struct Walk {
    made: HashMap<String, Vec<u8>>,
    /// A mirror's `key.asc`, made after the tree (its version has none).
    key: bool,
    root: Digest,
    links: bool,
}

pub(crate) async fn export(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<ExportQ>,
) -> Result<Response> {
    // Held from the first walk to the tar's end.
    let Some(place) = RUNNING.take(&c, AT_ONCE) else {
        let words =
            format!("exports run now ({AT_ONCE} at once, half for one client): ask again later");
        return Ok(busy(&words, RETRY));
    };
    let rt = tokio::runtime::Handle::current();
    let arc = app.clone();
    let (r, version, plan) = blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let v = chosen(app, &r, q.version.as_deref())?;
        let plan = plan(&arc, &rt, &r, &v)?;
        Ok((r, v, plan))
    })
    .await?;
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let (store, name, seq) = (r.store(), r.name.clone(), version.seq);
    let created = version.created;
    let app2 = app.clone();
    pkgpod_proto::client::spawn_blocking(move || {
        let _place = place;
        let mut pipe = Pipe {
            tx,
            buf: Vec::with_capacity(CHUNK),
            failed: false,
        };
        let (objects, walk) = (app2.engine.objects(), plan.walk);
        let entries =
            |put: &mut dyn FnMut(Item) -> io::Result<()>| second_walk(objects, &walk, created, put);
        match write_tar(&mut pipe, &store, plan.toc, created, entries) {
            Ok(()) => {
                let _ = pipe.flush();
            }
            Err(e) => {
                if e.kind() != io::ErrorKind::BrokenPipe {
                    tracing::warn!("{name}: export of version {seq} cut: {e}");
                }
                let _ = pipe.tx.blocking_send(Err(e));
            }
        }
    });
    let chunks =
        futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|c| (c, rx)) });
    let mut out = Response::new(Body::from_stream(chunks));
    let h = out.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-tar"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!(
        "attachment; filename=\"{}@{}.tar\"",
        r.name, version.seq
    )) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(VERSION_HEADER, HeaderValue::from(version.seq));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(out)
}

/// The version of `r` asked for (`None`: the current one), if `r`
/// keeps versions now and its storage is there. A mirror whose
/// `versions` was turned off keeps those it made, which are not served
/// (nor exported) as its versions any more.
fn chosen(app: &App, r: &RepoInfo, asked: Option<&str>) -> Result<Version> {
    if crate::api::storages::offline(app, r) {
        return Err(pkgpod_engine::Error::Offline(format!(
            "{}: {}",
            r.name,
            crate::api::storages::OFFLINE
        ))
        .into());
    }
    let none = || {
        Error::Conflict(match r.kind {
            Kind::Group => format!(
                "{} is a group: it keeps no versions of its own (export its members)",
                r.name
            ),
            Kind::Proxy => format!("{} is a proxy: it keeps a cache, no versions", r.name),
            _ => format!(
                "{} keeps no versions: there is no version of it to export",
                r.name
            ),
        })
    };
    if !r.makes_versions() {
        return Err(none());
    }
    let Some(current) = app.engine.current(r)? else {
        return Err(none());
    };
    let asked = asked
        .map(|a| a.strip_prefix('@').unwrap_or(a))
        .filter(|a| !a.is_empty());
    let Some(asked) = asked else {
        return Ok(current);
    };
    if pkgpod_engine::time_shaped(asked) {
        let at = pkgpod_engine::time_address(asked)
            .ok_or_else(|| Error::field("version", format!("{asked} is no time")))?;
        return Ok(app.engine.resolve_at(&r.name, at.min(pkgpod_base::now()))?);
    }
    Ok(app.engine.resolve(&r.name, asked)?)
}

/// Each entry of the served tree of `root`, each directory before what
/// it holds, in name order, to `f`. With `links` (a plain, files,
/// tree's, or a mirror's) a link is one; another's links are not
/// served, nor exported. A tree object that does not read is `lost`.
fn each<E>(
    objects: &Objects,
    root: &Digest,
    links: bool,
    lost: &dyn Fn(pkgpod_engine::Error) -> E,
    f: &mut dyn FnMut(&str, &Entry) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    type Go<'a, E> = (&'a Objects, bool, &'a dyn Fn(pkgpod_engine::Error) -> E);
    fn go<E>(
        cx: &Go<'_, E>,
        id: &Digest,
        prefix: &str,
        f: &mut dyn FnMut(&str, &Entry) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let (objects, links, lost) = *cx;
        for (name, e) in objects.get(id).map_err(lost)?.iter() {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            match e {
                Entry::Dir { id } => {
                    f(&path, e)?;
                    go(cx, id, &path, f)?;
                }
                Entry::Blob { .. } => f(&path, e)?,
                Entry::Ref { .. } if links => f(&path, e)?,
                _ => {}
            }
        }
        Ok(())
    }
    go(&(objects, links, lost), root, "", f)
}

/// A blob's time in the tar: its own (a files tree's), else `created`.
fn mtime_of(meta: &serde_json::Value, created: i64) -> i64 {
    meta.get("mtime")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(created)
}

/// The first walk of version `v` of `r`: the files its format makes for
/// its snapshot address (asked of its hooks, on `rt`), and the table of
/// contents, spooled to the storage's `tmp`. Every refusal of the
/// export comes from here, before its first byte.
fn plan(app: &Arc<App>, rt: &tokio::runtime::Handle, r: &RepoInfo, v: &Version) -> Result<Plan> {
    let objects = app.engine.objects();
    let root = v.served();
    if objects.get(&root)?.contains_key(TOC) {
        return Err(Error::Conflict(format!(
            "version {} of {} holds a {TOC} at its top, where the export puts its own",
            v.seq, r.name
        )));
    }
    // A mirror's links are followed at its snapshot addresses, as a
    // files tree's are: kept as links.
    let links = app.registry.tree(&r.format).plain || r.kind == Kind::Mirror;
    let hooks = app.registry.tree_hooks(&r.format);
    let tmp = r.store().root().join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| pkgpod_base::Error::io(&tmp, e))?;
    let head = json!({
        "repo": r.name,
        "format": r.format,
        "version": v.seq,
        "labels": v.labels,
        "created": v.created,
        "root": root.hex(),
        "exported": pkgpod_base::now(),
    });
    let mut toc = Toc::new(&tmp, &head)?;
    let mut made = HashMap::new();
    let mut key_there = false;
    // What the format makes anew at a snapshot address, for `rel`.
    let make = |rel: &[String]| -> Result<Option<Vec<u8>>> {
        let Some(h) = hooks else {
            return Ok(None);
        };
        match rt.block_on(h.snapshot_file(app, r, v, rel, false, None)) {
            Some(a) => Ok(Some(rt.block_on(made_of(r, &rel.join("/"), a))?)),
            None => Ok(None),
        }
    };
    each(objects, &root, links, &|e| e.into(), &mut |path, e| {
        key_there |= path == KEY;
        match e {
            Entry::Blob { sha256, size, .. } => {
                let rel: Vec<String> = path.split('/').map(String::from).collect();
                match make(&rel)? {
                    Some(body) => {
                        toc.file(path, body.len() as u64, &Digest::of(&body))?;
                        made.insert(path.to_string(), body);
                    }
                    None => {
                        // A file its addresses refuse (redacted, of a
                        // version quarantined) is not exported either.
                        if let Some((_, why)) = crate::serving::withheld::check(
                            app,
                            r,
                            path,
                            Some(sha256),
                            Some(e),
                            None,
                        ) {
                            return Err(Error::Conflict(format!(
                                "version {} of {} holds {path}, which is not served ({why}); export another version",
                                v.seq, r.name
                            )));
                        }
                        toc.file(path, *size, sha256)?
                    }
                }
                Ok(())
            }
            Entry::Ref { target } => toc.link(path, target),
            _ => Ok(()),
        }
    })?;
    // A mirror's `key.asc`, which its version does not hold, where its
    // snapshot address serves one (a re-signed deb mirror's key, which
    // signs the Release files made above).
    let mut key = false;
    if r.kind == Kind::Mirror
        && !key_there
        && let Some(h) = hooks
        && let Some(a) = rt.block_on(h.snapshot_file(app, r, v, &[KEY.to_string()], false, None))
        && a.status().is_success()
    {
        let body = rt.block_on(made_of(r, KEY, a))?;
        toc.file(KEY, body.len() as u64, &Digest::of(&body))?;
        made.insert(KEY.to_string(), body);
        key = true;
    }
    Ok(Plan {
        toc: toc.finish()?,
        walk: Walk {
            made,
            key,
            root,
            links,
        },
    })
}

/// The second walk: each entry of the tree as the tar holds it, the
/// format's files where the first made them, to `put`.
fn second_walk(
    objects: &Objects,
    plan: &Walk,
    created: i64,
    put: &mut dyn FnMut(Item) -> io::Result<()>,
) -> io::Result<()> {
    let lost = |e: pkgpod_engine::Error| io::Error::other(e.to_string());
    each(
        objects,
        &plan.root,
        plan.links,
        &lost,
        &mut |path, e| match e {
            Entry::Dir { .. } => put(Item::Dir(path)),
            Entry::Blob { sha256, size, meta } => {
                let mtime = mtime_of(meta, created);
                match plan.made.get(path) {
                    Some(body) => put(Item::Made { path, body, mtime }),
                    None => put(Item::Blob {
                        path,
                        sha256,
                        size: *size,
                        mtime,
                    }),
                }
            }
            Entry::Ref { target } => put(Item::Link { path, target }),
            Entry::Value { .. } => Ok(()),
        },
    )?;
    if plan.key
        && let Some(body) = plan.made.get(KEY)
    {
        put(Item::Made {
            path: KEY,
            body,
            mtime: created,
        })?;
    }
    Ok(())
}

/// `toc.json` as it is made, spooled to a file: the version, then each
/// file's path, size and sha256 as the tar holds it, in the order
/// written; a files repository's links apart (a second spool), each
/// with the path of the tree it names.
struct Toc {
    out: BufWriter<std::fs::File>,
    files: u64,
    links: Option<(BufWriter<std::fs::File>, u64)>,
    tmp: std::path::PathBuf,
}

impl Toc {
    /// A table of the version `head` says (`repo`, `format`, `version`,
    /// `labels`, `created`, `root`, `exported`), spooled in `tmp`.
    fn new(tmp: &std::path::Path, head: &serde_json::Value) -> Result<Toc> {
        let mut text = serde_json::to_string_pretty(head).expect("json");
        // Its fields, open for the lists after them.
        text.truncate(text.len() - "\n}".len());
        text.push_str(",\n  \"files\": [");
        let mut out = BufWriter::new(spool(tmp)?);
        out.write_all(text.as_bytes()).map_err(|e| io_err(tmp, e))?;
        Ok(Toc {
            out,
            files: 0,
            links: None,
            tmp: tmp.to_path_buf(),
        })
    }

    fn file(&mut self, path: &str, size: u64, sha256: &Digest) -> Result<()> {
        let e = json!({"path": path, "size": size, "sha256": sha256.hex()});
        let sep = if self.files == 0 { "" } else { "," };
        self.files += 1;
        write!(self.out, "{sep}\n    {e}").map_err(|e| io_err(&self.tmp, e))
    }

    fn link(&mut self, path: &str, target: &str) -> Result<()> {
        if self.links.is_none() {
            self.links = Some((BufWriter::new(spool(&self.tmp)?), 0));
        }
        let (out, n) = self.links.as_mut().expect("made above");
        let e = json!({"path": path, "target": target});
        let sep = if *n == 0 { "" } else { "," };
        *n += 1;
        write!(out, "{sep}\n    {e}").map_err(|e| io_err(&self.tmp, e))
    }

    /// The table whole, at its start, and its length.
    fn finish(mut self) -> Result<(std::fs::File, u64)> {
        let tmp = self.tmp.clone();
        let fail = |e: io::Error| io_err(&tmp, e);
        let end = if self.files == 0 { "]" } else { "\n  ]" };
        self.out.write_all(end.as_bytes()).map_err(fail)?;
        if let Some((links, _)) = self.links.take() {
            let mut links = links.into_inner().map_err(|e| fail(e.into_error()))?;
            links.rewind().map_err(fail)?;
            self.out.write_all(b",\n  \"links\": [").map_err(fail)?;
            io::copy(&mut links, &mut self.out).map_err(fail)?;
            self.out.write_all(b"\n  ]").map_err(fail)?;
        }
        self.out.write_all(b"\n}\n").map_err(fail)?;
        let mut f = self.out.into_inner().map_err(|e| fail(e.into_error()))?;
        let len = f.stream_position().map_err(fail)?;
        f.rewind().map_err(fail)?;
        Ok((f, len))
    }
}

/// A file of `tmp` no name holds, gone once closed.
fn spool(tmp: &std::path::Path) -> Result<std::fs::File> {
    tempfile::tempfile_in(tmp).map_err(|e| io_err(tmp, e))
}

fn io_err(at: &std::path::Path, e: io::Error) -> Error {
    Error::Base(pkgpod_base::Error::io(at, e))
}

/// The body of `a`, a format's answer for `path` made for a snapshot
/// address: the server's failure (500) unless it is a 200.
async fn made_of(r: &RepoInfo, path: &str, a: Response) -> Result<Vec<u8>> {
    let failed = |why: String| {
        tracing::error!("{}: export: {path}: {why}", r.name);
        Error::Base(pkgpod_base::Error::Invalid(format!("{path}: {why}")))
    };
    if !a.status().is_success() {
        return Err(failed(format!("made as {}", a.status())));
    }
    let b = axum::body::to_bytes(a.into_body(), MADE_MAX)
        .await
        .map_err(|e| failed(e.to_string()))?;
    Ok(b.to_vec())
}

/// Where the tar goes: pieces of [`CHUNK`] sent to the answer's body.
/// The client gone, a write fails (broken pipe); after a failure every
/// write does, so that the tar is not ended as if whole.
struct Pipe {
    tx: tokio::sync::mpsc::Sender<io::Result<Bytes>>,
    buf: Vec<u8>,
    failed: bool,
}

impl Pipe {
    fn send(&mut self) -> io::Result<()> {
        let piece = std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK));
        self.tx
            .blocking_send(Ok(Bytes::from(piece)))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the client went away"))
    }
}

impl Write for Pipe {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other("the export failed"));
        }
        self.buf.extend_from_slice(b);
        if self.buf.len() >= CHUNK {
            self.send()?;
        }
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.failed || self.buf.is_empty() {
            return Ok(());
        }
        self.send()
    }
}

/// Writes the tar: `toc` (a reader of that many bytes), then the items
/// `entries` gives (a blob from `store`, checked to be its size), its
/// end. Times are `created`'s (the version's) where a file keeps none of
/// its own.
fn write_tar(
    pipe: &mut Pipe,
    store: &Store,
    toc: (impl Read, u64),
    created: i64,
    entries: impl FnOnce(&mut dyn FnMut(Item) -> io::Result<()>) -> io::Result<()>,
) -> io::Result<()> {
    let mut b = tar::Builder::new(pipe);
    let r = write_items(&mut b, store, toc, created, entries);
    if r.is_err() {
        // Not ended as a whole tar when dropped.
        b.get_mut().failed = true;
        return r;
    }
    b.finish()
}

fn write_items<W: Write>(
    b: &mut tar::Builder<W>,
    store: &Store,
    (toc, toc_len): (impl Read, u64),
    created: i64,
    entries: impl FnOnce(&mut dyn FnMut(Item) -> io::Result<()>) -> io::Result<()>,
) -> io::Result<()> {
    let header = |kind: tar::EntryType, size: u64, mode: u32, mtime: i64| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_size(size);
        h.set_mode(mode);
        h.set_mtime(mtime.max(0) as u64);
        h
    };
    let file = |size: u64, mtime: i64| header(tar::EntryType::Regular, size, 0o644, mtime);
    b.append_data(&mut file(toc_len, created), TOC, Whole::new(toc, toc_len))?;
    entries(&mut |it| match it {
        Item::Dir(path) => {
            let mut h = header(tar::EntryType::Directory, 0, 0o755, created);
            b.append_data(&mut h, path, io::empty())
        }
        Item::Blob {
            path,
            sha256,
            size,
            mtime,
        } => {
            let at = store.path(sha256);
            let f = std::fs::File::open(&at)
                .map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))?;
            if f.metadata()?.len() != size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{path}: sha256:{} is not whole in the store", sha256.hex()),
                ));
            }
            b.append_data(&mut file(size, mtime), path, Whole::new(f, size))
        }
        Item::Made { path, body, mtime } => {
            b.append_data(&mut file(body.len() as u64, mtime), path, body)
        }
        Item::Link { path, target } => {
            let mut h = header(tar::EntryType::Symlink, 0, 0o777, created);
            b.append_link(&mut h, path, relative(path, target))
        }
    })
}

/// A reader of `size` bytes exactly: one that ends sooner fails.
struct Whole<R> {
    r: R,
    left: u64,
}

impl<R: Read> Whole<R> {
    fn new(r: R, size: u64) -> Self {
        Whole { r, left: size }
    }
}

impl<R: Read> Read for Whole<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Ok(0);
        }
        let n = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let got = self.r.read(&mut buf[..n])?;
        if got == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "a file of the store ended before its size",
            ));
        }
        self.left -= got as u64;
        Ok(got)
    }
}

/// `target`, a path of the tree, as a link at `path` names it: relative
/// to the link's directory, so the unpacked tree holds wherever it is.
fn relative(path: &str, target: &str) -> String {
    let depth = path.matches('/').count();
    format!("{}{target}", "../".repeat(depth))
}

/// The tar of [`write_tar`] as bytes, for the tests.
#[cfg(test)]
fn tar_of(store: &Store, toc: &[u8], items: &[Item]) -> io::Result<Vec<u8>> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1 << 16);
    let mut pipe = Pipe {
        tx,
        buf: Vec::new(),
        failed: false,
    };
    let entries = |put: &mut dyn FnMut(Item) -> io::Result<()>| {
        for it in items {
            let it = match it {
                Item::Dir(p) => Item::Dir(p),
                Item::Blob {
                    path,
                    sha256,
                    size,
                    mtime,
                } => Item::Blob {
                    path,
                    sha256,
                    size: *size,
                    mtime: *mtime,
                },
                Item::Made { path, body, mtime } => Item::Made {
                    path,
                    body,
                    mtime: *mtime,
                },
                Item::Link { path, target } => Item::Link { path, target },
            };
            put(it)?;
        }
        Ok(())
    };
    let r = write_tar(
        &mut pipe,
        store,
        (toc, toc.len() as u64),
        1_700_000_000,
        entries,
    );
    pipe.flush()?;
    drop(pipe);
    r?;
    let mut out = Vec::new();
    while let Ok(c) = rx.try_recv() {
        out.extend_from_slice(&c?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(store: &Store, data: &[u8]) -> (Digest, u64) {
        let d = Digest::of(data);
        let p = store.path(&d);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        (d, data.len() as u64)
    }

    /// The toc first, then each entry as the tree has it: a long path
    /// whole (by-hash names pass 100 bytes), a made file's own bytes, a
    /// link relative to where it is.
    #[test]
    fn export_tar_holds_the_toc_then_the_tree() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(d.path().join("store"));
        let (hello, n) = stored(&store, b"hello\n");
        let long = format!(
            "dists/noble/main/binary-amd64/by-hash/SHA512/{}",
            "a".repeat(128)
        );
        let items = vec![
            Item::Dir("dists"),
            Item::Blob {
                path: &long,
                sha256: &hello,
                size: n,
                mtime: 1_600_000_000,
            },
            Item::Made {
                path: "key.asc",
                body: b"key\n",
                mtime: 1_600_000_000,
            },
            Item::Link {
                path: "a/latest",
                target: "dists/x",
            },
        ];
        let tar = tar_of(&store, b"{}\n", &items).unwrap();
        let mut a = tar::Archive::new(&tar[..]);
        let mut seen = Vec::new();
        for e in a.entries().unwrap() {
            let mut e = e.unwrap();
            let path = e.path().unwrap().to_string_lossy().to_string();
            let link = e
                .link_name()
                .unwrap()
                .map(|l| l.to_string_lossy().to_string());
            let mut body = String::new();
            e.read_to_string(&mut body).unwrap();
            seen.push((path, body, link));
        }
        let want = vec![
            (TOC.to_string(), "{}\n".to_string(), None),
            ("dists".into(), String::new(), None),
            (long.clone(), "hello\n".into(), None),
            ("key.asc".into(), "key\n".into(), None),
            ("a/latest".into(), String::new(), Some("../dists/x".into())),
        ];
        assert_eq!(seen, want);
    }

    /// A file of the store shorter than its entry says, or not there:
    /// the tar fails, and is not ended as if whole.
    #[test]
    fn export_of_a_damaged_blob_fails_the_tar() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(d.path().join("store"));
        let (hello, n) = stored(&store, b"hello\n");
        let other = Digest::of(b"other");
        let short = Item::Blob {
            path: "x",
            sha256: &hello,
            size: n + 1,
            mtime: 0,
        };
        let gone = Item::Blob {
            path: "y",
            sha256: &other,
            size: 5,
            mtime: 0,
        };
        for it in [short, gone] {
            let e = tar_of(&store, b"{}\n", &[it]).unwrap_err();
            assert!(e.to_string().contains(": "), "{e}");
        }
        // Torn in the middle of a read: an early end fails.
        let mut w = Whole::new(&b"abc"[..], 5);
        let mut out = Vec::new();
        let e = w.read_to_end(&mut out).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// The table of contents, spooled entry by entry, reads back whole:
    /// the version's fields, its files in the order written, its links
    /// apart (none: no list of them); its length is the file's.
    #[test]
    fn export_toc_is_spooled_whole() {
        let d = tempfile::tempdir().unwrap();
        let head = json!({"repo": "acme", "version": 3, "labels": ["stable"]});
        let read = |t: Toc| {
            let (mut f, len) = t.finish().unwrap();
            let mut text = String::new();
            f.read_to_string(&mut text).unwrap();
            assert_eq!(text.len() as u64, len);
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        };
        let mut t = Toc::new(d.path(), &head).unwrap();
        let (a, b) = (Digest::of(b"hello\n"), Digest::of(b"acme 1.0.0\n"));
        t.file("docs/a \"quoted\".txt", 6, &a).unwrap();
        t.link("latest", "docs").unwrap();
        t.file("docs/b.txt", 11, &b).unwrap();
        t.link("docs/current", "docs/b.txt").unwrap();
        let v = read(t);
        assert_eq!((&v["repo"], &v["version"]), (&json!("acme"), &json!(3)));
        assert_eq!(v["labels"], json!(["stable"]));
        assert_eq!(
            v["files"],
            json!([
                {"path": "docs/a \"quoted\".txt", "size": 6, "sha256": a.hex()},
                {"path": "docs/b.txt", "size": 11, "sha256": b.hex()},
            ])
        );
        assert_eq!(
            v["links"],
            json!([
                {"path": "latest", "target": "docs"},
                {"path": "docs/current", "target": "docs/b.txt"},
            ])
        );
        let v = read(Toc::new(d.path(), &head).unwrap());
        assert_eq!(v["files"], json!([]));
        assert!(v.get("links").is_none(), "{v}");
        // Nothing is left in the spool's directory.
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    #[test]
    fn export_links_are_relative() {
        assert_eq!(relative("latest", "v1/x"), "v1/x");
        assert_eq!(relative("a/b/latest", "c/v1"), "../../c/v1");
    }
}
