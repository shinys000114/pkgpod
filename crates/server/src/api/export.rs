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
//! makes them). A repository that keeps no versions (a group, a proxy,
//! a mirror without them) has nothing to export (409).
//!
//! Every refusal comes before the first byte. The tar is written as it
//! is sent, from a blocking task: a file of the store that cannot be
//! read whole ends the answer in an error, never in a tar that looks
//! whole.

use std::io::{self, Read, Write};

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

#[derive(Deserialize)]
pub(crate) struct ExportQ {
    /// A label, a version number (`12`, `v12`) or a time
    /// (`YYYYMMDDTHHMMSSZ`, `YYYYMMDD`); `@` before it is taken too.
    #[serde(default)]
    version: Option<String>,
}

/// An entry of the tar, in the order written.
#[derive(Debug)]
enum Item {
    Dir(String),
    /// A file of the store.
    Blob {
        path: String,
        sha256: Digest,
        size: u64,
        mtime: i64,
    },
    /// A file the format made for the export.
    Made {
        path: String,
        body: Vec<u8>,
        mtime: i64,
    },
    /// A files repository's link, to `target` (a path of the tree).
    Link {
        path: String,
        target: String,
    },
}

impl Item {
    fn path(&self) -> &str {
        match self {
            Item::Dir(path)
            | Item::Blob { path, .. }
            | Item::Made { path, .. }
            | Item::Link { path, .. } => path,
        }
    }
}

pub(crate) async fn export(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<ExportQ>,
) -> Result<Response> {
    let (r, version, mut items) = blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let v = chosen(app, &r, q.version.as_deref())?;
        // A mirror's links are followed at its snapshot addresses, as a
        // files tree's are: kept as links.
        let links = app.registry.tree(&r.format).plain || r.kind == Kind::Mirror;
        let items = walk(app.engine.objects(), &v, links)?;
        Ok((r, v, items))
    })
    .await?;
    if items.iter().any(|i| i.path() == TOC) {
        return Err(Error::Conflict(format!(
            "version {} of {} holds a {TOC} at its top, where the export puts its own",
            version.seq, r.name
        )));
    }
    // What the format makes anew at a snapshot address.
    if let Some(h) = app.registry.tree_hooks(&r.format) {
        for it in items.iter_mut() {
            let Item::Blob { path, mtime, .. } = it else {
                continue;
            };
            let rel: Vec<String> = path.split('/').map(String::from).collect();
            if let Some(a) = h.snapshot_file(&app, &r, &version, &rel, false, None).await {
                let body = made(&r, path, a).await?;
                *it = Item::Made {
                    path: std::mem::take(path),
                    body,
                    mtime: *mtime,
                };
            }
        }
        // A mirror's `key.asc`, which its version does not hold, where
        // its snapshot address serves one (a re-signed deb mirror's
        // key, which signs the Release files made above).
        let key = vec![KEY.to_string()];
        if r.kind == Kind::Mirror
            && !items.iter().any(|i| i.path() == KEY)
            && let Some(a) = h.snapshot_file(&app, &r, &version, &key, false, None).await
            && a.status().is_success()
        {
            let body = made(&r, KEY, a).await?;
            let mtime = version.created;
            items.push(Item::Made {
                path: KEY.to_string(),
                body,
                mtime,
            });
        }
    }
    let toc = toc(&r, &version, &items);
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let (store, name, seq) = (r.store(), r.name.clone(), version.seq);
    let created = version.created;
    tokio::task::spawn_blocking(move || {
        let mut pipe = Pipe {
            tx,
            buf: Vec::with_capacity(CHUNK),
            failed: false,
        };
        match write_tar(&mut pipe, &store, &toc, &items, created) {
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
/// keeps versions and its storage is there.
fn chosen(app: &App, r: &RepoInfo, asked: Option<&str>) -> Result<Version> {
    if crate::api::storages::offline(app, r) {
        return Err(pkgpod_engine::Error::Offline(format!(
            "{}: {}",
            r.name,
            crate::api::storages::OFFLINE
        ))
        .into());
    }
    let Some(current) = app.engine.current(r)? else {
        return Err(Error::Conflict(match r.kind {
            Kind::Group => format!(
                "{} is a group: it keeps no versions of its own (export its members)",
                r.name
            ),
            Kind::Proxy => format!("{} is a proxy: it keeps a cache, no versions", r.name),
            _ => format!(
                "{} keeps no versions: there is no version of it to export",
                r.name
            ),
        }));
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

/// The entries of version `v`'s served tree, each directory before
/// what it holds, in name order. With `links` (a plain, files, tree's,
/// or a mirror's) a link is a link; another's links are not served, nor
/// exported.
fn walk(objects: &Objects, v: &Version, links: bool) -> Result<Vec<Item>> {
    fn go(
        objects: &Objects,
        id: &Digest,
        prefix: &str,
        links: bool,
        created: i64,
        out: &mut Vec<Item>,
    ) -> Result<()> {
        for (name, e) in objects.get(id)?.iter() {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            match e {
                Entry::Dir { id } => {
                    out.push(Item::Dir(path.clone()));
                    go(objects, id, &path, links, created, out)?;
                }
                Entry::Blob { sha256, size, meta } => out.push(Item::Blob {
                    path,
                    sha256: *sha256,
                    size: *size,
                    mtime: meta
                        .get("mtime")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(created),
                }),
                Entry::Ref { target } if links => out.push(Item::Link {
                    path,
                    target: target.clone(),
                }),
                _ => {}
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    go(objects, &v.served(), "", links, v.created, &mut out)?;
    Ok(out)
}

/// The body of `a`, a format's answer for `path` made for a snapshot
/// address: the server's failure (500) unless it is a 200.
async fn made(r: &RepoInfo, path: &str, a: Response) -> Result<Vec<u8>> {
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

/// `toc.json`: the version, and each file's path, size and sha256 as
/// the tar holds it; a files repository's links apart, each with the
/// path of the tree it names.
fn toc(r: &RepoInfo, v: &Version, items: &[Item]) -> Vec<u8> {
    let mut files = Vec::new();
    let mut links = Vec::new();
    for it in items {
        match it {
            Item::Blob {
                path, sha256, size, ..
            } => files.push(json!({"path": path, "size": size, "sha256": sha256.hex()})),
            Item::Made { path, body, .. } => files
                .push(json!({"path": path, "size": body.len(), "sha256": Digest::of(body).hex()})),
            Item::Link { path, target } => links.push(json!({"path": path, "target": target})),
            Item::Dir(_) => {}
        }
    }
    let mut doc = json!({
        "repo": r.name,
        "format": r.format,
        "version": v.seq,
        "labels": v.labels,
        "created": v.created,
        "root": v.served().hex(),
        "exported": pkgpod_base::now(),
        "files": files,
    });
    if !links.is_empty() {
        doc["links"] = json!(links);
    }
    let mut b = serde_json::to_vec_pretty(&doc).expect("json");
    b.push(b'\n');
    b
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

/// Writes the tar: `toc`, then `items` (a blob from `store`, checked to
/// be its size), its end. Times are `created`'s (the version's) where
/// a file keeps none of its own.
fn write_tar(
    pipe: &mut Pipe,
    store: &Store,
    toc: &[u8],
    items: &[Item],
    created: i64,
) -> io::Result<()> {
    let mut b = tar::Builder::new(pipe);
    let r = write_items(&mut b, store, toc, items, created);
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
    toc: &[u8],
    items: &[Item],
    created: i64,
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
    b.append_data(&mut file(toc.len() as u64, created), TOC, toc)?;
    for it in items {
        match it {
            Item::Dir(path) => {
                let mut h = header(tar::EntryType::Directory, 0, 0o755, created);
                b.append_data(&mut h, path, io::empty())?;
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
                if f.metadata()?.len() != *size {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{path}: sha256:{} is not whole in the store", sha256.hex()),
                    ));
                }
                b.append_data(&mut file(*size, *mtime), path, Whole::new(f, *size))?;
            }
            Item::Made { path, body, mtime } => {
                b.append_data(&mut file(body.len() as u64, *mtime), path, &body[..])?;
            }
            Item::Link { path, target } => {
                let mut h = header(tar::EntryType::Symlink, 0, 0o777, created);
                b.append_link(&mut h, path, relative(path, target))?;
            }
        }
    }
    Ok(())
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
    let r = write_tar(&mut pipe, store, toc, items, 1_700_000_000);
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
    fn a_tar_holds_the_toc_then_the_tree() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(d.path().join("store"));
        let (hello, n) = stored(&store, b"hello\n");
        let long = format!(
            "dists/noble/main/binary-amd64/by-hash/SHA512/{}",
            "a".repeat(128)
        );
        let items = vec![
            Item::Dir("dists".into()),
            Item::Blob {
                path: long.clone(),
                sha256: hello,
                size: n,
                mtime: 1_600_000_000,
            },
            Item::Made {
                path: "key.asc".into(),
                body: b"key\n".to_vec(),
                mtime: 1_600_000_000,
            },
            Item::Link {
                path: "a/latest".into(),
                target: "dists/x".into(),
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
            (long, "hello\n".into(), None),
            ("key.asc".into(), "key\n".into(), None),
            ("a/latest".into(), String::new(), Some("../dists/x".into())),
        ];
        assert_eq!(seen, want);
    }

    /// A file of the store shorter than its entry says, or not there:
    /// the tar fails, and is not ended as if whole.
    #[test]
    fn a_damaged_blob_fails_the_tar() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(d.path().join("store"));
        let (hello, n) = stored(&store, b"hello\n");
        let short = Item::Blob {
            path: "x".into(),
            sha256: hello,
            size: n + 1,
            mtime: 0,
        };
        let gone = Item::Blob {
            path: "y".into(),
            sha256: Digest::of(b"other"),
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

    #[test]
    fn links_are_relative() {
        assert_eq!(relative("latest", "v1/x"), "v1/x");
        assert_eq!(relative("a/b/latest", "c/v1"), "../../c/v1");
    }
}
