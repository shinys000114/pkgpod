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
//! architecture's index, and is one package of its component.

use std::collections::BTreeSet;

use pkgpod_base::Digest;
use pkgpod_base::store::Store;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Error, Indexed, Objects, Result};

/// The forms of an index, the first one a tree has read (the smallest).
const FORMS: [&str; 3] = [".xz", ".gz", ""];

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
            for form in FORMS {
                let path = format!("{dir}/{name}/{file}{form}");
                let Some(Entry::Blob { sha256, .. }) = objects.resolve(root, &path)? else {
                    continue;
                };
                let bytes = store.read(&sha256)?;
                let text = crate::deps::unpack(&path, bytes).map_err(Error::Invalid)?;
                out.extend(listed(place, name, &text));
                break;
            }
        }
    }
    Ok(out)
}

/// The packages index `text` of directory `dir` (`binary-<arch>` or
/// `source`) of component `place` (`<dist>/<component>`) lists.
fn listed(place: &str, dir: &str, text: &str) -> Vec<Indexed> {
    let source = dir == "source";
    let own = dir.strip_prefix("binary-").unwrap_or(dir);
    let mut out = Vec::new();
    let mut para: Vec<&str> = Vec::new();
    for line in text.lines().chain([""]) {
        if !line.trim().is_empty() {
            para.push(line);
            continue;
        }
        if let Some(p) = stanza(&para, source) {
            let arch = if source {
                "source".to_string()
            } else {
                p.2.unwrap_or_else(|| own.to_string())
            };
            out.push(Indexed {
                place: format!("{place} {arch}"),
                name: p.0,
                version: p.1,
                arch: Some(arch),
                sha256: p.3,
            });
        }
        para.clear();
    }
    out
}

/// A paragraph's package: its name, version, architecture where it
/// names one, and its file's sha256 (a source package's, its .dsc's);
/// none without a name and a version.
#[allow(clippy::type_complexity)]
fn stanza(
    lines: &[&str],
    source: bool,
) -> Option<(String, String, Option<String>, Option<Digest>)> {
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
        let got = listed("stable/main", "binary-amd64", &packages);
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
        let got = listed("stable/main", "source", &sources);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            (got[0].place.as_str(), got[0].arch.as_deref()),
            ("stable/main source", Some("source"))
        );
        assert_eq!(got[0].sha256.map(|d| d.hex()), Some(dsc));
    }
}
