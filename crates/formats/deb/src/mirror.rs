// SPDX-License-Identifier: AGPL-3.0-only

//! A deb mirror's versions by package: what the indexes a sync's tree
//! holds list (its dists' `Packages` and `Sources`), as a package diff
//! of two of its versions compares them
//! ([`pkgpod_engine::Engine::package_diff`]). A mirror's tree holds the
//! upstream's pool as it is, whose files name no package the catalog
//! reads.
//!
//! Only the components a change touches are read, in each version
//! alike: an architecture-independent package is listed in each
//! architecture's index, and is one package of its component. What an
//! index lists is kept, by its blob's sha256 ([`LISTS`]): two versions
//! share most of their indexes, and a diff is viewed again and again.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use pkgpod_base::Digest;
use pkgpod_base::store::Store;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Error, Indexed, Objects, Result};

/// The forms of an index, the first one a tree has read (the smallest).
const FORMS: [&str; 3] = [".xz", ".gz", ""];

/// A package as an index lists it, of no place: its name, version,
/// architecture where it names one, and its file's sha256 (a source
/// package's, its .dsc's).
type Stanza = (String, String, Option<String>, Option<Digest>);

/// An index read: its blob's sha256, its form, and whether it is a
/// `Sources`.
type ListKey = (Digest, &'static str, bool);

/// Packages the lists kept hold at most, all together, and how many
/// lists are kept at most.
const KEPT_PACKAGES: usize = 500_000;
const KEPT_LISTS: usize = 256;

/// Indexes' packages read, the last used last ([`Lists`]).
static LISTS: Mutex<Lists> = Mutex::new(Lists::new(KEPT_PACKAGES, KEPT_LISTS));

/// Lists of packages read, by their index ([`ListKey`]), the last used
/// last; the oldest go past `packages` packages or `lists` lists in all
/// (but the newest).
struct Lists {
    kept: Vec<(ListKey, Arc<Vec<Stanza>>)>,
    packages: usize,
    lists: usize,
}

impl Lists {
    const fn new(packages: usize, lists: usize) -> Lists {
        Lists {
            kept: Vec::new(),
            packages,
            lists,
        }
    }

    fn get(&mut self, key: &ListKey) -> Option<Arc<Vec<Stanza>>> {
        let i = self.kept.iter().position(|(k, _)| k == key)?;
        let hit = self.kept.remove(i);
        let list = hit.1.clone();
        self.kept.push(hit);
        Some(list)
    }

    fn put(&mut self, key: ListKey, list: Arc<Vec<Stanza>>) {
        if self.get(&key).is_some() {
            return;
        }
        self.kept.push((key, list));
        while self.kept.len() > 1
            && (self.kept.len() > self.lists
                || self.kept.iter().map(|(_, l)| l.len()).sum::<usize>() > self.packages)
        {
            self.kept.remove(0);
        }
    }
}

/// What index `key` lists: kept ([`LISTS`]), else read by `read`, and
/// kept.
fn kept(key: ListKey, read: impl FnOnce() -> Result<Vec<Stanza>>) -> Result<Arc<Vec<Stanza>>> {
    let lists = || LISTS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(l) = lists().get(&key) {
        return Ok(l);
    }
    let l = Arc::new(read()?);
    lists().put(key, l.clone());
    Ok(l)
}

/// The component directory a path of a mirror's tree lies in
/// (`dists/<dist>/<component>`, either of which may have a slash): the
/// directory above its `binary-<arch>` or `source` segment under
/// `dists/`. None for a path in no such directory (a dist's Release,
/// its translations, the pool).
fn component_dir(path: &str) -> Option<String> {
    let segs: Vec<&str> = path.split('/').collect();
    if segs.first() != Some(&"dists") {
        return None;
    }
    let at = (3..segs.len()).find(|&i| segs[i].starts_with("binary-") || segs[i] == "source")?;
    Some(segs[..at].join("/"))
}

/// The packages of the components of mirror tree `root` (its blobs in
/// `store`) that one of `changed` lies in ([`component_dir`]), each
/// index read in the first form the tree has ([`FORMS`]): a binary
/// package's place `<dist>/<component> <arch>` (its own architecture,
/// as a hosted repository names it), a source package's
/// `<dist>/<component> source`.
pub fn packages(
    objects: &Objects,
    store: &Store,
    root: &Digest,
    changed: &[String],
) -> Result<Vec<Indexed>> {
    let dirs: BTreeSet<String> = changed.iter().filter_map(|p| component_dir(p)).collect();
    let mut out = Vec::new();
    for dir in dirs {
        let Some(t) = objects.dir(root, &dir)? else {
            continue;
        };
        let place = dir.strip_prefix("dists/").unwrap_or(&dir);
        for (name, e) in t.iter() {
            if !e.is_dir() {
                continue;
            }
            let file = match name.as_str() {
                "source" => "Sources",
                n if n.starts_with("binary-") => "Packages",
                _ => continue,
            };
            let source = file == "Sources";
            for form in FORMS {
                let path = format!("{dir}/{name}/{file}{form}");
                let Some(Entry::Blob { sha256, .. }) = objects.resolve(root, &path)? else {
                    continue;
                };
                let stanzas = kept((sha256, form, source), || {
                    let bytes = store.read(&sha256)?;
                    let text = crate::deps::unpack(&path, bytes).map_err(Error::Invalid)?;
                    Ok(parse(&text, source))
                })?;
                out.extend(listed(place, name, &stanzas));
                break;
            }
        }
    }
    Ok(out)
}

/// The packages `stanzas` of the index of directory `dir`
/// (`binary-<arch>` or `source`) of component `place`
/// (`<dist>/<component>`): a binary one at its own architecture, else
/// the directory's.
fn listed(place: &str, dir: &str, stanzas: &[Stanza]) -> Vec<Indexed> {
    let source = dir == "source";
    let own = dir.strip_prefix("binary-").unwrap_or(dir);
    stanzas
        .iter()
        .map(|(name, version, arch, sha256)| {
            let arch = match arch {
                _ if source => "source".to_string(),
                Some(a) => a.clone(),
                None => own.to_string(),
            };
            Indexed {
                place: format!("{place} {arch}"),
                name: name.clone(),
                version: version.clone(),
                arch: Some(arch),
                sha256: *sha256,
            }
        })
        .collect()
}

/// The packages packages index `text` lists (a `Sources` one if
/// `source`).
fn parse(text: &str, source: bool) -> Vec<Stanza> {
    let mut out = Vec::new();
    let mut para: Vec<&str> = Vec::new();
    for line in text.lines().chain([""]) {
        if !line.trim().is_empty() {
            para.push(line);
            continue;
        }
        out.extend(stanza(&para, source));
        para.clear();
    }
    out
}

/// A paragraph's package ([`Stanza`]); none without a name and a
/// version.
fn stanza(lines: &[&str], source: bool) -> Option<Stanza> {
    let (mut name, mut version, mut arch, mut sha) = (None, None, None, None);
    let mut sums = false;
    for line in lines {
        if line.starts_with([' ', '\t']) {
            let mut w = line.split_whitespace();
            if sums
                && let (Some(h), Some(_), Some(f)) = (w.next(), w.next(), w.next())
                && f.ends_with(".dsc")
            {
                sha = h.parse::<Digest>().ok();
            }
            continue;
        }
        sums = false;
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k.to_ascii_lowercase().as_str() {
            "package" => name = Some(v.to_string()),
            "version" => version = Some(v.to_string()),
            "architecture" if !source => arch = Some(v.to_string()),
            "sha256" if !source => sha = v.parse::<Digest>().ok(),
            "checksums-sha256" if source => sums = true,
            _ => {}
        }
    }
    Some((name?, version?, arch, sha))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A change's component: the directory above its index directory,
    /// a dist or a component with a slash too; none for what lies in
    /// no index directory.
    #[test]
    fn mirror_index_component_dir() {
        let rows = [
            (
                "dists/stable/main/binary-amd64/Packages.xz",
                Some("dists/stable/main"),
            ),
            (
                "dists/stable/main/binary-amd64/by-hash/SHA256/0a",
                Some("dists/stable/main"),
            ),
            (
                "dists/old/updates/main/source/Sources.gz",
                Some("dists/old/updates/main"),
            ),
            (
                "dists/stable/main/debian-installer/binary-arm64/Packages",
                Some("dists/stable/main/debian-installer"),
            ),
            ("dists/stable/Release", None),
            ("dists/stable/main/i18n/Translation-en", None),
            ("dists/binary-amd64/Packages", None),
            ("pool/main/h/hello/hello_1.0_amd64.deb", None),
        ];
        for (path, want) in rows {
            assert_eq!(component_dir(path).as_deref(), want, "{path}");
        }
    }

    /// An index is read once while its list is kept; the lists kept
    /// are the last used, within their bounds of packages and of lists
    /// (the newest is kept, whatever its size).
    #[test]
    fn mirror_index_lists_are_kept_within_bounds() {
        let mut reads = 0;
        let key = (Digest([0xa5; 32]), "", true);
        for _ in 0..2 {
            let got = kept(key, || {
                reads += 1;
                Ok(parse("Package: hello\nVersion: 1.0.0\n", true))
            });
            assert_eq!(got.unwrap().len(), 1);
        }
        assert_eq!(reads, 1);

        let list = |n: usize| Arc::new(vec![("acme".into(), "1.0.0".into(), None, None); n]);
        let key = |b: u8| (Digest([b; 32]), ".xz", false);
        let mut l = Lists::new(10, 3);
        l.put(key(1), list(4));
        l.put(key(2), list(4));
        assert!(l.get(&key(1)).is_some());
        // Past 10 packages: the one used longest ago goes.
        l.put(key(3), list(4));
        assert!(l.get(&key(2)).is_none());
        assert!(l.get(&key(1)).is_some() && l.get(&key(3)).is_some());
        // Past 3 lists.
        l.put(key(4), list(0));
        l.put(key(5), list(0));
        assert!(l.get(&key(1)).is_none() && l.get(&key(3)).is_some());
        l.put(key(9), list(20));
        assert_eq!(l.kept.len(), 1);
        assert!(l.get(&key(9)).is_some());
    }

    /// An index's packages: a binary one at its own architecture (an
    /// `all` one in an architecture's index too), its .deb's sum; a
    /// source one at `source`, its .dsc's; a paragraph without a name or
    /// a version is none.
    #[test]
    fn mirror_index_lists_packages() {
        let sum = "a".repeat(64);
        let packages = format!(
            "Package: hello\nVersion: 1.0\nArchitecture: amd64\nSHA256: {sum}\n\
             Description: hi\n there\n\nPackage: doc\nVersion: 2:1.1\n\
             Architecture: all\n\nPackage: broken\n\n"
        );
        let got = listed("stable/main", "binary-amd64", &parse(&packages, false));
        let want = [
            ("stable/main amd64", "hello", "1.0", "amd64", Some(&sum)),
            ("stable/main all", "doc", "2:1.1", "all", None),
        ];
        assert_eq!(got.len(), want.len(), "{got:?}");
        for (g, (place, name, version, arch, sha)) in got.iter().zip(want) {
            assert_eq!(
                (g.place.as_str(), g.name.as_str(), g.version.as_str()),
                (place, name, version)
            );
            assert_eq!(g.arch.as_deref(), Some(arch));
            assert_eq!(g.sha256.map(|d| d.hex()).as_ref(), sha);
        }
        let dsc = "b".repeat(64);
        let sources = format!(
            "Package: hello\nVersion: 1.0\nArchitecture: any\nChecksums-Sha256:\n \
             {sum} 10 hello_1.0.tar.xz\n {dsc} 20 hello_1.0.dsc\nFormat: 3.0 (native)\n"
        );
        let got = listed("stable/main", "source", &parse(&sources, true));
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            (got[0].place.as_str(), got[0].arch.as_deref()),
            ("stable/main source", Some("source"))
        );
        assert_eq!(got[0].sha256.map(|d| d.hex()), Some(dsc));
    }
}
