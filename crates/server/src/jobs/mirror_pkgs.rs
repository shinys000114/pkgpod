// SPDX-License-Identifier: AGPL-3.0-only

//! What a deb mirror holds: its own `Packages` indexes, read from the
//! received tree.

use std::path::{Path as FsPath, PathBuf};

/// The dists of a received apt tree: those with a `Release` or an
/// `InRelease`, sorted.
pub(crate) fn dist_names(tree: &FsPath) -> Vec<String> {
    let mut dists: Vec<String> = std::fs::read_dir(tree.join("dists"))
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    e.path().join("Release").is_file() || e.path().join("InRelease").is_file()
                })
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    dists.sort();
    dists
}

/// The `Packages` indexes a received apt tree keeps of `dists`: (dist,
/// component, architecture) of each its dists' `Release` (else
/// `InRelease`) lists and the tree has (a mirror syncs only the
/// architectures and components it is set to), sorted. Names that are
/// no plain directory name are left out.
pub(crate) fn kept_indexes(tree: &FsPath, dists: &[String]) -> Vec<(String, String, String)> {
    let plain = |x: &str| !x.is_empty() && !x.contains(['/', '\\', '\0']) && x != "." && x != "..";
    let mut out = Vec::new();
    for d in dists.iter().filter(|d| plain(d)) {
        let dir = tree.join("dists").join(d);
        let Ok(text) = read_head(&dir.join("Release"), 16 << 10)
            .or_else(|_| read_head(&dir.join("InRelease"), 16 << 10))
        else {
            continue;
        };
        let list = |key: &str| -> Vec<String> {
            text.lines()
                .filter_map(|l| l.strip_prefix(key))
                .flat_map(str::split_whitespace)
                .map(|x| x.rsplit('/').next().unwrap_or(x).to_string())
                .filter(|x| plain(x))
                .collect()
        };
        let archs = list("Architectures:");
        for c in list("Components:") {
            for a in &archs {
                let at = dir.join(&c).join(format!("binary-{a}"));
                let there = ["Packages.xz", "Packages.gz", "Packages"]
                    .iter()
                    .any(|f| at.join(f).is_file());
                let k = (d.clone(), c.clone(), a.clone());
                if there && !out.contains(&k) {
                    out.push(k);
                }
            }
        }
    }
    out.sort();
    out
}

fn read_head(p: &FsPath, max: usize) -> std::io::Result<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(p)?
        .take(max as u64)
        .read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// A package of an RPM, Arch or Alpine index.
pub(crate) struct Pkg {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub size: u64,
    /// Its file, as a path in the tree.
    pub filename: String,
    /// The names it depends on by name, each with how it says so
    /// ([`super::mirror_index::dep_name`]).
    pub depends: Vec<(String, String)>,
}

/// Of `clauses`, those of `format` that name a package by its name:
/// (the name, the clause).
fn named(format: &str, clauses: Vec<String>) -> Vec<(String, String)> {
    clauses
        .into_iter()
        .filter_map(|c| Some((super::mirror_index::dep_name(format, &c)?.to_string(), c)))
        .collect()
}

/// The text of a `Packages` index in `dir` (any compression), if any.
pub(crate) fn read_packages(dir: &std::path::Path) -> Result<Option<String>, String> {
    for ext in ["xz", "gz", ""] {
        let p = if ext.is_empty() {
            dir.join("Packages")
        } else {
            dir.join(format!("Packages.{ext}"))
        };
        if let Ok(data) = std::fs::read(&p) {
            return pkgpod_mirror::release::decompress(ext, &data)
                .map(Some)
                .map_err(|e| format!("{}: {e}", p.display()));
        }
    }
    Ok(None)
}

/// The text of a `Sources` index in `dir` (any compression), if any.
pub(crate) fn read_sources(dir: &std::path::Path) -> Result<Option<String>, String> {
    for ext in ["xz", "gz", ""] {
        let p = if ext.is_empty() {
            dir.join("Sources")
        } else {
            dir.join(format!("Sources.{ext}"))
        };
        if let Ok(data) = std::fs::read(&p) {
            return pkgpod_mirror::release::decompress(ext, &data)
                .map(Some)
                .map_err(|e| format!("{}: {e}", p.display()));
        }
    }
    Ok(None)
}

// ---- dnf, Arch and Alpine mirrors ----

/// Where an RPM, Arch or Alpine mirror's indexes are: (what it is called,
/// the index file). As its settings name them (an http mirror), or as
/// found in the tree (an rsync one); only those there.
pub(crate) fn index_places(r: &pkgpod_engine::RepoInfo) -> Vec<(String, PathBuf)> {
    let tree = r.tree_dir();
    let list = |k: &str| r.setting_list(k);
    let mut out: Vec<(String, PathBuf)> = match r.format.as_str() {
        "rpm" => {
            let repos = list("repos");
            repos
                .iter()
                .map(|x| x.trim_matches('/').to_string())
                .filter(|x| !x.is_empty())
                .map(|x| (x.clone(), tree.join(&x).join("repodata/repomd.xml")))
                .collect()
        }
        "arch" => {
            let layout = match r.setting_str("layout").trim() {
                "" => "$repo/os/$arch".to_string(),
                l => l.trim_matches('/').to_string(),
            };
            let mut v = Vec::new();
            for repo in list("repos") {
                for arch in list("architectures") {
                    let dir = layout.replace("$repo", &repo).replace("$arch", &arch);
                    v.push((
                        format!("{repo} ({arch})"),
                        tree.join(dir).join(format!("{repo}.db")),
                    ));
                }
            }
            v
        }
        "apk" => {
            let mut v = Vec::new();
            for b in list("branches") {
                for repo in list("repos") {
                    for a in list("architectures") {
                        let dir = format!("{b}/{repo}/{a}");
                        v.push((dir.clone(), tree.join(dir).join("APKINDEX.tar.gz")));
                    }
                }
            }
            v
        }
        _ => Vec::new(),
    };
    if out.is_empty() {
        out = found_places(&r.format, &tree);
    }
    out.retain(|(_, p)| inside_tree(&tree, p) && p.is_file());
    out
}

fn inside_tree(tree: &FsPath, p: &FsPath) -> bool {
    !p.strip_prefix(tree)
        .map(|rel| {
            rel.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        })
        .unwrap_or(true)
}

/// Indexes found in a received tree (an rsync mirror names none), a few
/// levels deep.
fn found_places(format: &str, tree: &FsPath) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![(tree.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let rel = dir
            .strip_prefix(tree)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(ft) = e.file_type() else { continue };
            if name.starts_with('.') {
                continue;
            }
            if ft.is_dir() {
                if format == "rpm" && name == "repodata" {
                    let p = e.path().join("repomd.xml");
                    if p.is_file() {
                        out.push((
                            if rel.is_empty() {
                                "/".into()
                            } else {
                                rel.clone()
                            },
                            p,
                        ));
                    }
                } else if depth < 6 && !matches!(name.as_str(), "Packages" | "isos" | "images") {
                    stack.push((e.path(), depth + 1));
                }
            } else if format == "arch" && name.ends_with(".db") {
                out.push((
                    format!("{} ({rel})", name.trim_end_matches(".db")),
                    e.path(),
                ));
            } else if format == "apk" && name == "APKINDEX.tar.gz" {
                out.push((rel.clone(), e.path()));
            }
        }
    }
    out.sort();
    out
}

/// The packages an RPM, Arch or Alpine index names; the files as paths
/// in the tree. Read where a mirror's listing is made
/// ([`super::mirror_index`]), never in a request.
pub(crate) fn read_index(format: &str, tree: &FsPath, index: &FsPath) -> Result<Vec<Pkg>, String> {
    let dir = index.parent().unwrap_or(tree);
    let rel = |p: &str| {
        dir.join(p)
            .strip_prefix(tree)
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let err = |e: pkgpod_mirror::Error| e.to_string();
    let out: Vec<Pkg> = match format {
        "rpm" => {
            // index: <repo>/repodata/repomd.xml; hrefs are from <repo>/.
            let repo = dir.parent().unwrap_or(tree);
            let data = std::fs::read(index).map_err(|e| e.to_string())?;
            let primary = pkgpod_mirror::rpm::parse_repomd(&data)
                .map_err(err)?
                .into_iter()
                .find(|d| d.kind == "primary")
                .ok_or("no primary")?;
            pkgpod_mirror::safe_rel(&primary.href).map_err(err)?;
            let f =
                pkgpod_mirror::rpm::open_decompressed(&repo.join(&primary.href)).map_err(err)?;
            pkgpod_mirror::rpm::parse_primary_with(f, true)
                .map_err(err)?
                .into_iter()
                .map(|p| Pkg {
                    filename: repo
                        .join(&p.href)
                        .strip_prefix(tree)
                        .map(|x| x.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    depends: named("rpm", p.requires),
                    name: p.name,
                    version: p.version,
                    arch: p.arch,
                    size: p.size,
                })
                .collect()
        }
        "arch" => {
            let data = std::fs::read(index).map_err(|e| e.to_string())?;
            pkgpod_mirror::arch::parse_db(&data)
                .map_err(err)?
                .into_iter()
                .map(|p| Pkg {
                    filename: rel(&p.filename),
                    depends: named("arch", p.depends),
                    name: p.name,
                    version: p.version,
                    arch: p.arch,
                    size: p.size,
                })
                .collect()
        }
        "apk" => {
            let data = std::fs::read(index).map_err(|e| e.to_string())?;
            pkgpod_mirror::apk::parse_index(&data)
                .map_err(err)?
                .into_iter()
                .map(|p| Pkg {
                    filename: rel(&p.file),
                    depends: named("apk", p.depends),
                    name: p.name,
                    version: p.version,
                    arch: p.arch,
                    size: p.size,
                })
                .collect()
        }
        _ => return Err(format!("{format}: no index to read")),
    };
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn repo(
        format: &str,
        storage: &FsPath,
        settings: serde_json::Value,
    ) -> pkgpod_engine::RepoInfo {
        pkgpod_engine::RepoInfo {
            id: 1,
            name: "m".into(),
            format: format.into(),
            kind: pkgpod_engine::Kind::Mirror,
            storage: "main".into(),
            storage_path: storage.to_path_buf(),
            settings,
            current: None,
            created: 0,
        }
    }

    fn touch(p: &FsPath) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"x").unwrap();
    }

    #[test]
    fn indexes_as_set_or_as_found_in_an_rsync_tree() {
        let d = tempfile::tempdir().unwrap();
        let tree = d.path().join("trees/m");
        touch(&tree.join("9/BaseOS/x86_64/os/repodata/repomd.xml"));
        touch(&tree.join("9/AppStream/x86_64/os/repodata/repomd.xml"));
        touch(&tree.join("core/os/x86_64/core.db"));
        touch(&tree.join("v3.22/main/x86_64/APKINDEX.tar.gz"));
        // Set: only those named, and there.
        let r = repo(
            "rpm",
            d.path(),
            json!({"repos": ["9/BaseOS/x86_64/os", "9/none"]}),
        );
        let p: Vec<String> = index_places(&r).into_iter().map(|x| x.0).collect();
        assert_eq!(p, ["9/BaseOS/x86_64/os"]);
        let r = repo("rpm", d.path(), json!({"repos": ["../../escape"]}));
        assert!(index_places(&r).is_empty());
        // Found (an rsync mirror names none).
        let r = repo("rpm", d.path(), json!({}));
        let p: Vec<String> = index_places(&r).into_iter().map(|x| x.0).collect();
        assert_eq!(p, ["9/AppStream/x86_64/os", "9/BaseOS/x86_64/os"]);
        let r = repo("arch", d.path(), json!({}));
        assert_eq!(index_places(&r)[0].0, "core (core/os/x86_64)");
        let r = repo("apk", d.path(), json!({}));
        assert_eq!(index_places(&r)[0].0, "v3.22/main/x86_64");
    }

    /// A deb tree's indexes are those its Release lists and it has: an
    /// upstream's other architectures and components, not synced, are
    /// none; names that leave their directory are none.
    #[test]
    fn kept_indexes_are_those_received() {
        let d = tempfile::tempdir().unwrap();
        let dists = d.path().join("dists");
        let write = |p: &str, text: &str| {
            touch(&dists.join(p));
            std::fs::write(dists.join(p), text).unwrap();
        };
        write(
            "stable/Release",
            "Suite: stable\nComponents: main contrib ..\nArchitectures: amd64 arm64 ..\n",
        );
        touch(&dists.join("stable/main/binary-amd64/Packages.xz"));
        touch(&dists.join("stable/contrib/binary-amd64/Packages"));
        touch(&dists.join("binary-amd64/Packages"));
        // An InRelease alone says what it lists too.
        write(
            "next/InRelease",
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nComponents: main\nArchitectures: arm64\n",
        );
        touch(&dists.join("next/main/binary-arm64/Packages.gz"));
        let k = |d: &str, c: &str, a: &str| (d.to_string(), c.to_string(), a.to_string());
        assert_eq!(
            kept_indexes(d.path(), &dist_names(d.path())),
            [
                k("next", "main", "arm64"),
                k("stable", "contrib", "amd64"),
                k("stable", "main", "amd64")
            ]
        );
    }
}
