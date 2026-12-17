// SPDX-License-Identifier: AGPL-3.0-only
//! Resolve package identities from immutable bytes, before creating any public
//! paths. Stable ordering chooses a representative only for equivalent objects.

use super::{Service, guide, registry};
use crate::error::{ApiResult, bad, internal};
use pkgpod_model::{DistributionInput, Entry, GroupInput, GroupPreview, Origin, Selection};
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    io::BufReader,
    sync::Arc,
};

#[derive(Clone)]
struct Identity {
    name: String,
    version: String,
    architecture: String,
}
struct Candidate {
    id: Arc<Identity>,
    origin: Origin,
}

fn compare(format: &str, a: &Identity, b: &Identity) -> Ordering {
    a.name
        .cmp(&b.name)
        .then_with(|| a.architecture.cmp(&b.architecture))
        .then_with(|| match format {
            "deb" => pkgpod_deb::compare_versions(&a.version, &b.version),
            "rpm" => pkgpod_rpm::compare_evr(&a.version, &b.version),
            _ => Ordering::Equal,
        })
}

fn destination(config: &DistributionInput, file: &Entry) -> ApiResult<String> {
    let hash = &file.sha256;
    match config.format.as_str() {
        f if matches!(f, "files" | "oci") || registry::supports(f) => Ok(file.path.clone()),
        "deb" => {
            let (component, tail) = file
                .path
                .strip_prefix("pool/")
                .and_then(|p| p.split_once('/'))
                .ok_or_else(|| bad("Expected pool/COMPONENT/NAME.deb"))?;
            if !config.components.iter().any(|c| c == component) {
                return Err(bad("Expected a selected APT component"));
            }
            if !tail.ends_with(".deb") {
                if config.architectures.iter().any(|a| a == "source") {
                    // A .dsc references companions by their literal basenames.
                    return Ok(file.path.clone());
                }
                return Err(bad("Expected a .deb or a selected source index"));
            }
            Ok(format!("pool/{component}/{hash}.deb"))
        }
        "rpm" if file.path.starts_with("Packages/") && file.path.ends_with(".rpm") => {
            Ok(format!("Packages/{hash}.rpm"))
        }
        "rpm" => Err(bad("Expected Packages/NAME.rpm")),
        _ => Err(bad("Unknown group format")),
    }
}

async fn inspect(s: &Service, file: Entry, deb: bool) -> ApiResult<Identity> {
    let reader = s
        .store
        .read(&file.sha256, file.size, None)
        .await?
        .reader
        .into_inner()
        .into_std()
        .await;
    tokio::task::spawn_blocking(move || {
        let reader = BufReader::new(reader);
        let (id, digest, size) = if deb {
            let component = file
                .path
                .split('/')
                .nth(1)
                .ok_or_else(|| bad("Missing APT component"))?;
            let pkg = pkgpod_deb::Package::read(reader, &file.path, component).map_err(bad)?;
            (
                Identity {
                    name: pkg.name,
                    version: pkg.version,
                    architecture: pkg.architecture,
                },
                pkg.sha256,
                pkg.size,
            )
        } else {
            let pkg = pkgpod_rpm::read(reader, &file.path).map_err(bad)?;
            (
                Identity {
                    version: pkg.evr(),
                    name: pkg.name,
                    architecture: pkg.architecture,
                },
                pkg.sha256,
                pkg.size,
            )
        };
        if digest != file.sha256 || size != file.size {
            return Err(bad("Package content does not match its pinned version"));
        }
        Ok(id)
    })
    .await
    .map_err(internal)?
}

pub(super) async fn resolve(
    s: &Service,
    input: GroupInput,
    origins: Vec<Origin>,
) -> ApiResult<GroupPreview> {
    let config = &input.config;
    let by_path =
        matches!(config.format.as_str(), "files" | "oci") || registry::supports(&config.format);
    let mut objects = HashMap::new();
    let mut files = HashSet::new();
    let mut candidates = Vec::with_capacity(origins.len());
    for origin in origins {
        let file = &origin.file;
        let key = (file.sha256.clone(), file.size);
        let source = config.format == "deb" && !file.path.ends_with(".deb");
        let id = if by_path || source {
            if source {
                destination(config, file)?;
            }
            if files.insert(key) {
                s.store.verify(&file.sha256, file.size).await?;
            }
            Arc::new(Identity {
                name: file.path.clone(),
                version: String::new(),
                architecture: if source {
                    "source".into()
                } else {
                    String::new()
                },
            })
        } else {
            // Validate member placement even when another member already
            // supplied this digest. Parse and hash each distinct object once.
            let path = destination(config, file)?;
            if let Some(id) = objects.get(&key) {
                Arc::clone(id)
            } else {
                let deb = config.format == "deb";
                let id = Arc::new(
                    inspect(
                        s,
                        Entry {
                            path,
                            ..file.clone()
                        },
                        deb,
                    )
                    .await?,
                );
                if deb
                    && id.architecture != "all"
                    && !config.architectures.contains(&id.architecture)
                {
                    return Err(bad("Package architecture is outside the selected suite"));
                }
                objects.insert(key, Arc::clone(&id));
                id
            }
        };
        candidates.push(Candidate { id, origin });
    }
    tokio::task::spawn_blocking(move || choose(input, candidates))
        .await
        .map_err(internal)?
}

fn same_bytes(a: &Candidate, b: &Candidate) -> bool {
    let a = &a.origin.file;
    let b = &b.origin.file;
    a.sha256 == b.sha256 && a.size == b.size
}

fn winner<'a>(group: &'a [Candidate], preferred: Option<&str>) -> Option<&'a Candidate> {
    let first = group.first()?;
    if group.iter().all(|item| same_bytes(item, first)) {
        return Some(first);
    }
    // Never pick an arbitrary file if the preferred member itself contains
    // conflicting copies, or if it has no candidate for this exact identity.
    let repo = preferred?;
    let mut matches = group.iter().filter(|item| item.origin.repo == repo);
    let candidate = matches.next()?;
    matches
        .all(|item| same_bytes(item, candidate))
        .then_some(candidate)
}

fn choose(input: GroupInput, mut entries: Vec<Candidate>) -> ApiResult<GroupPreview> {
    let config = &input.config;
    let preferred: HashMap<_, _> = input
        .preferred
        .iter()
        .map(|p| (&p.package, &p.repo))
        .collect();
    entries.sort_unstable_by(|a, b| {
        let (x, y) = (&a.origin, &b.origin);
        compare(&config.format, &a.id, &b.id)
            .then_with(|| x.repo.cmp(&y.repo))
            .then_with(|| x.version.cmp(&y.version))
            .then_with(|| x.file.path.cmp(&y.file.path))
            .then_with(|| x.file.sha256.cmp(&y.file.sha256))
    });
    let mut choices = Vec::new();
    let mut paths = HashSet::new();
    let mut conflicts = 0;
    let prefix = guide::prefix(config);
    for group in entries.chunk_by(|a, b| compare(&config.format, &a.id, &b.id).is_eq()) {
        let rule = preferred.get(&group[0].id.name).copied();
        let selected = winner(group, rule.map(String::as_str));
        let id = &selected.unwrap_or(&group[0]).id;
        let path = if let Some(chosen) = selected {
            let path = destination(config, &chosen.origin.file)?;
            let full = format!("{prefix}{path}");
            guide::check_mount(&full)?;
            if !paths.insert(full) {
                return Err(bad(format!("Multiple packages at group path {path}")));
            }
            path
        } else {
            conflicts += 1;
            String::new()
        };
        choices.push(Selection {
            package: id.name.clone(),
            version: id.version.clone(),
            architecture: id.architecture.clone(),
            candidates: group.iter().map(|c| c.origin.clone()).collect(),
            preferred: rule.cloned(),
            selected: selected.map(|c| c.origin.clone()),
            path,
        });
    }
    Ok(GroupPreview {
        input,
        choices,
        conflicts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_model::{GroupMember, Preference};

    fn request(format: &str, preferred: Option<&str>) -> GroupInput {
        GroupInput {
            live_proxy: String::new(),
            write_target: String::new(),
            name: "group".into(),
            members: ["a", "b", "c"]
                .map(|repo| GroupMember {
                    repo: repo.into(),
                    version: 1,
                })
                .to_vec(),
            preferred: preferred
                .into_iter()
                .map(|repo| Preference {
                    package: "tool".into(),
                    repo: repo.into(),
                })
                .collect(),
            config: DistributionInput {
                format: format.into(),
                host: "example.test".into(),
                prefix: "archive".into(),
                version: 0,
                apt_selections: Vec::new(),
                additional_suites: Vec::new(),
                suite: "stable".into(),
                components: vec!["main".into()],
                architectures: vec!["amd64".into()],
                key: "archive".into(),
                host_key: true,
                repo_key: false,
                apt_policy: None,
                key_routes: None,
                central_key: false,
            },
        }
    }

    fn entry(repo: &str, version: &str, hash: &str, path: &str) -> Candidate {
        Candidate {
            id: Arc::new(Identity {
                name: "tool".into(),
                architecture: "amd64".into(),
                version: version.into(),
            }),
            origin: Origin {
                repo: repo.into(),
                version: 1,
                file: Entry {
                    size: 8,
                    sha256: hash.repeat(64),
                    path: path.into(),
                },
            },
        }
    }

    fn preview(input: GroupInput, entries: Vec<Candidate>) -> GroupPreview {
        choose(input, entries).unwrap_or_else(|err| panic!("{}", err.2))
    }

    #[test]
    fn identical_objects_retain_all_provenance_in_either_order() {
        let items = || {
            vec![
                entry("b", "1", "a", "pool/main/b.deb"),
                entry("a", "1", "a", "pool/main/a.deb"),
            ]
        };
        let first = preview(request("deb", None), items());
        let second = preview(request("deb", None), items().into_iter().rev().collect());
        assert_eq!(first, second);
        assert_eq!(first.conflicts, 0);
        let choice = &first.choices[0];
        assert_eq!(choice.candidates.len(), 2);
        assert_eq!(choice.path, format!("pool/main/{}.deb", "a".repeat(64)));
        assert_eq!(choice.selected.as_ref().unwrap().repo, "a");
    }

    #[test]
    fn native_version_equivalence_requires_explicit_resolution() {
        for (format, x, y, a, b) in [
            (
                "deb",
                "1.01",
                "0:1.1-0",
                "pool/main/a.deb",
                "pool/main/b.deb",
            ),
            (
                "rpm",
                "1.01-2",
                "1.1-02",
                "Packages/a.rpm",
                "Packages/b.rpm",
            ),
        ] {
            let items = || vec![entry("b", y, "b", b), entry("a", x, "a", a)];
            let unresolved = preview(request(format, None), items());
            assert_eq!(unresolved.conflicts, 1);
            assert!(unresolved.choices[0].selected.is_none());
            assert!(unresolved.choices[0].path.is_empty());
            let resolved = preview(request(format, Some("b")), items());
            let choice = &resolved.choices[0];
            assert_eq!(resolved.conflicts, 0);
            assert_eq!(choice.version, y);
            assert_eq!(choice.selected.as_ref().unwrap().repo, "b");
            assert!(
                choice
                    .path
                    .ends_with(&format!("{}.{}", "b".repeat(64), format))
            );
            assert_eq!(
                resolved,
                preview(
                    request(format, Some("b")),
                    items().into_iter().rev().collect()
                )
            );
            assert_eq!(preview(request(format, Some("c")), items()).conflicts, 1);
        }
    }

    #[test]
    fn ambiguous_source_does_not_win_and_other_versions_remain_visible() {
        let all = preview(
            request("rpm", Some("a")),
            vec![
                entry("a", "1-1", "a", "Packages/first.rpm"),
                entry("a", "1-1", "b", "Packages/second.rpm"),
                entry("b", "2-1", "c", "Packages/third.rpm"),
            ],
        );
        assert_eq!(all.conflicts, 1);
        assert!(all.choices[0].selected.is_none());
        assert_eq!(all.choices[1].selected.as_ref().unwrap().repo, "b");
    }

    #[test]
    fn a_public_path_cannot_map_to_two_distinct_identities() {
        let mut other = entry("b", "1", "b", "same");
        Arc::make_mut(&mut other.id).name = "other".into();
        assert!(
            choose(
                request("files", None),
                vec![entry("a", "1", "a", "same"), other]
            )
            .is_err()
        );
    }

    #[test]
    fn registry_preference_is_scoped_to_the_exact_input_path() {
        for format in pkgpod_registry::FORMATS
            .iter()
            .copied()
            .chain(["terraform"])
        {
            let items = || {
                [
                    ("a", "a", "one/tool"),
                    ("b", "b", "one/tool"),
                    ("b", "a", "two/tool"),
                ]
                .map(|(repo, hash, path)| {
                    let mut item = entry(repo, "", hash, path);
                    let id = Arc::make_mut(&mut item.id);
                    id.name = path.into();
                    id.architecture.clear();
                    item
                })
                .into()
            };
            let mut input = request(format, Some("b"));
            // A basename preference must not resolve a path in a subdirectory.
            assert_eq!(preview(input.clone(), items()).conflicts, 1);
            input.preferred[0].package = "one/tool".into();
            let resolved = preview(input, items());
            assert_eq!(resolved.conflicts, 0);
            assert_eq!(resolved.choices.len(), 2);
            let first = &resolved.choices[0];
            assert_eq!(first.path, "one/tool");
            assert_eq!(first.selected.as_ref().unwrap().repo, "b");
            assert_eq!(resolved.choices[1].path, "two/tool");
        }
    }
}
