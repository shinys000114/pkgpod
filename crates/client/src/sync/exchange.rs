// SPDX-License-Identifier: AGPL-3.0-only
//! Reviewed, restartable transfers of ordinary directories. The server never
//! receives a local filesystem path. Only a publication advances the cursor.
use super::{
    Api, Entry, Error, File, Filters, Path, PathBuf, Publish, ReadPin, Result, Snapshot, Tree,
    Version, ensure_parent, fs, io, print_json, read, relative, scan_selected, scope,
    scoped_snapshot, stage_entry, transfer,
};
use clap::Subcommand;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, io::Write};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Preview an additive directory import. Apply or resume with the original version and digest.
    Import {
        local: PathBuf,
        #[arg(value_name = "REPO:/DIRECTORY/")]
        remote: String,
        /// Original base version, including when resuming.
        #[arg(long)]
        expected_version: Option<u64>,
        /// Allow changes to existing paths. Destination-only paths are always kept.
        #[arg(long)]
        replace: bool,
        /// Maximum number of changes per visible version.
        #[arg(long,default_value_t=1000,value_parser=clap::value_parser!(u16).range(1..=1000))]
        batch_size: u16,
        #[command(flatten)]
        filters: Filters,
        /// Publish the reviewed batches. Omit for a read-only preview.
        #[arg(long, requires = "expected_version", value_name = "DIGEST")]
        apply: Option<String>,
    },
    /// Preview a pinned export. Existing files must already match.
    Export {
        #[arg(value_name = "REPO:/DIRECTORY/")]
        remote: String,
        local: PathBuf,
        #[command(flatten)]
        pin: ReadPin,
        #[command(flatten)]
        filters: Filters,
        /// Write missing files only. Repeat to resume the reviewed export.
        #[arg(long, value_name = "DIGEST")]
        apply: Option<String>,
    },
    /// Compare local files with a snapshot by relative path, size and SHA-256.
    Compare {
        local: PathBuf,
        #[arg(value_name = "REPO:/DIRECTORY/")]
        remote: String,
        #[command(flatten)]
        pin: ReadPin,
        #[command(flatten)]
        filters: Filters,
        /// Also stream and hash every selected remote file, including remote-only paths.
        #[arg(long)]
        verify: bool,
        /// Exit with a conflict after printing the report if the trees differ.
        #[arg(long)]
        check: bool,
    },
}

#[derive(Serialize)]
struct Inventory {
    files: usize,
    bytes: u64,
    sha256: String,
}

fn hash(value: &impl Serialize) -> Result<String> {
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(value).map_err(io::Error::other)?,
    )))
}

fn inventory(tree: &Tree) -> Result<Inventory> {
    // Relative names keep the fingerprint portable across repository scopes.
    let mut hasher = Sha256::new();
    for (key, file) in tree {
        hasher.update((key.len() as u64).to_be_bytes());
        hasher.update(key.as_bytes());
        hasher.update(file.size.to_be_bytes());
        hasher.update(file.sha256.as_bytes());
    }
    Ok(Inventory {
        files: tree.len(),
        bytes: tree
            .values()
            .try_fold(0u64, |sum, f| sum.checked_add(f.size))
            .ok_or_else(|| Error::protocol("inventory size overflow"))?,
        sha256: hex::encode(hasher.finalize()),
    })
}

#[derive(Serialize)]
struct Difference<'a> {
    local: &'a Entry,
    remote: &'a Entry,
}

#[derive(Serialize)]
struct Report<'a> {
    action: &'static str,
    repo: &'a str,
    scope: &'a str,
    version: u64,
    local: Inventory,
    remote: Inventory,
    equal: bool,
    only_local: Vec<&'a Entry>,
    only_remote: Vec<&'a Entry>,
    changed: Vec<Difference<'a>>,
    verified_bodies: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<Plan>,
}

#[derive(Serialize)]
struct Plan {
    digest: String,
    blocked: bool,
    transfer_bytes: u64,
    batches: usize,
    replayed: usize,
    completed_version: Option<u64>,
}

impl Report<'_> {
    fn show(&self, json: bool) -> Result<()> {
        if json {
            return print_json(self);
        }
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "{} {}:/{} v{}",
            self.action, self.repo, self.scope, self.version
        )?;
        for (label, summary) in [("LOCAL", &self.local), ("REMOTE", &self.remote)] {
            writeln!(
                out,
                "{label}\t{} files\t{} bytes\t{}",
                summary.files, summary.bytes, summary.sha256
            )?;
        }
        for (label, entries) in [
            ("LOCAL ONLY", &self.only_local),
            ("REMOTE ONLY", &self.only_remote),
        ] {
            for f in entries {
                writeln!(out, "{label}\t{}", f.path)?;
            }
        }
        for diff in &self.changed {
            writeln!(out, "CHANGED\t{}", diff.local.path)?;
        }
        writeln!(
            out,
            "Equal: {}  Verified bodies: {}",
            self.equal, self.verified_bodies
        )?;
        if let Some(plan) = &self.plan {
            writeln!(
                out,
                "{} transfer bytes, {} publication batches, {} replayed",
                plan.transfer_bytes, plan.batches, plan.replayed
            )?;
            if plan.blocked {
                writeln!(out, "Blocked by differing destination files")?;
            }
            if let Some(v) = plan.completed_version {
                writeln!(out, "Completed at v{v}")?;
            } else {
                writeln!(out, "SHA256\t{}", plan.digest)?;
            }
        }
        Ok(())
    }
}

fn select(state: Snapshot, prefix: &str, filters: &Filters) -> Result<Tree> {
    let mut files = Tree::new();
    for f in state.files {
        if let Some(key) = f.path.strip_prefix(prefix)
            && filters.matches(key)
        {
            relative(key)?;
            files.insert(key.to_owned(), f);
        }
    }
    Ok(files)
}

// Bound both wire limits, including escaped UTF-8 names. Reserve more than
// the encoded envelope with an 80-byte request ID and a u64 base.
const PUT_BUDGET: usize = pkgpod_model::MAX_JSON_BYTES - 256;
fn batches<'a>(local: &'a Tree, remote: &Tree, limit: usize) -> Result<Vec<Vec<&'a Entry>>> {
    let mut all = Vec::new();
    let mut batch = Vec::new();
    let mut bytes = 0;
    for (key, f) in local {
        if remote.get(key) == Some(f) {
            continue;
        }
        if f.size > transfer::MAX_UPLOAD {
            return Err(Error::input(format!(
                "{} exceeds the 10 GiB object limit",
                f.path
            )));
        }
        let size = serde_json::to_vec(f).map_err(io::Error::other)?.len() + 1;
        if batch.len() == limit || bytes + size > PUT_BUDGET {
            all.push(std::mem::take(&mut batch));
            bytes = 0;
        }
        batch.push(f);
        bytes += size;
    }
    if !batch.is_empty() {
        all.push(batch);
    }
    Ok(all)
}

struct Target<'a> {
    api: &'a Api,
    name: &'a str,
    prefix: &'a str,
    root: &'a Path,
    filters: &'a Filters,
    version: u64,
}

impl Target<'_> {
    async fn import(
        &self,
        plan: &mut Plan,
        batches: Vec<Vec<&Entry>>,
        local: &Tree,
        remote: &Tree,
    ) -> Result<()> {
        let api = self.api;
        let state = scoped_snapshot(api, self.name, None, self.prefix).await?;
        let head = state.version;
        let current = select(state, self.prefix, self.filters)?;
        let mut base = self.version;
        if head < base {
            return Err(Error::conflict(
                "repository head precedes the selected version",
            ));
        }
        for (index, batch) in batches.into_iter().enumerate() {
            // A stale base can succeed only as a replay of the identical
            // request by the same principal. Never stage data for a replay.
            let replay = base < head;
            if replay {
                for entry in &batch {
                    let key = entry.path.strip_prefix(self.prefix).unwrap();
                    if current.get(key) != Some(*entry) {
                        return Err(Error::conflict(
                            "repository diverged from the reviewed import",
                        ));
                    }
                }
            } else {
                let mut seen = HashSet::new();
                for entry in &batch {
                    if seen.insert(&entry.sha256) {
                        stage_entry(api, self.name, self.root, self.prefix, entry).await?;
                    }
                }
            }
            let op = Publish {
                request_id: format!("import-{}-{index:08x}", plan.digest),
                base,
                put: batch.into_iter().cloned().collect(),
                delete: vec![],
            };
            let result: Version =
                read(api.client.post(api.repo(self.name, "publish")?).json(&op)).await?;
            if result.request_id != op.request_id
                || result.version <= base
                || (replay && result.version > head)
            {
                return Err(Error::protocol("unexpected batch receipt"));
            }
            base = result.version;
            plan.replayed += usize::from(replay);
        }
        drop(current);
        let actual = scoped_snapshot(api, self.name, None, self.prefix).await?;
        if actual.version != base {
            return Err(Error::conflict("repository changed during import"));
        }
        let current = select(actual, self.prefix, self.filters)?;
        if local.iter().any(|(k, v)| current.get(k) != Some(v))
            || remote
                .iter()
                .any(|(k, v)| !local.contains_key(k) && current.get(k) != Some(v))
            || current
                .keys()
                .any(|k| !local.contains_key(k) && !remote.contains_key(k))
        {
            return Err(Error::protocol(
                "published inventory differs from the reviewed import",
            ));
        }
        plan.completed_version = Some(base);
        Ok(())
    }

    async fn export(&self, missing: &[&Entry]) -> Result<()> {
        fs::create_dir_all(self.root)?;
        for entry in missing {
            let key = entry.path.strip_prefix(self.prefix).unwrap();
            ensure_parent(self.root, key)?;
            let output = self.root.join(key);
            let temp = tempfile::NamedTempFile::new_in(output.parent().unwrap())?;
            let mut file = File::from_std(temp.reopen()?);
            transfer::receive(self.api, self.name, self.version, entry, &mut file).await?;
            drop(file);
            temp.persist_noclobber(output).map_err(|e| e.error)?;
        }
        Ok(())
    }
}

fn approve(plan: &Plan, digest: &str) -> Result<()> {
    if plan.digest != digest {
        return Err(Error::input("plan changed, repeat the preview"));
    }
    if plan.blocked {
        return Err(Error::input(
            "destination contains differing files, review the conflicts",
        ));
    }
    Ok(())
}

pub(crate) async fn run(api: &Api, command: Command, json: bool) -> Result<()> {
    let (action, remote, root, filters) = match &command {
        Command::Compare {
            remote,
            local,
            filters,
            ..
        } => ("compare", remote, local, filters),
        Command::Import {
            remote,
            local,
            filters,
            ..
        } => ("import", remote, local, filters),
        Command::Export {
            remote,
            local,
            filters,
            ..
        } => ("export", remote, local, filters),
    };
    let (name, prefix) = scope(remote)?;
    filters.validate()?;
    let pin = match &command {
        Command::Import {
            expected_version, ..
        } => *expected_version,
        Command::Export { pin, .. } | Command::Compare { pin, .. } => {
            pin.resolve(api, name).await?
        }
    };
    let state = scoped_snapshot(api, name, pin, &prefix).await?;
    let version = state.version;
    let target = Target {
        api,
        name,
        prefix: &prefix,
        root,
        filters,
        version,
    };
    let remote = select(state, &prefix, filters)?;
    let local = scan_selected(root, &prefix, action == "export", filters).await?;
    let mut report = Report {
        action,
        repo: name,
        scope: &prefix,
        version,
        local: inventory(&local)?,
        remote: inventory(&remote)?,
        equal: local == remote,
        only_local: local
            .iter()
            .filter(|(key, _)| !remote.contains_key(*key))
            .map(|(_, f)| f)
            .collect(),
        only_remote: remote
            .iter()
            .filter(|(key, _)| !local.contains_key(*key))
            .map(|(_, f)| f)
            .collect(),
        changed: local
            .iter()
            .filter_map(|(key, l)| {
                remote.get(key).filter(|r| *r != l).map(|r| Difference {
                    local: l,
                    remote: r,
                })
            })
            .collect(),
        verified_bodies: 0,
        plan: None,
    };
    if let Command::Compare { verify, check, .. } = &command {
        if *verify {
            for entry in remote.values() {
                transfer::verify_body(api, name, version, entry).await?;
                report.verified_bodies += 1;
            }
        }
        report.show(json)?;
        if *check && !report.equal {
            return Err(Error::conflict("file inventories differ"));
        }
        return Ok(());
    }
    let identity = (
        "pkgpod-directory-v1",
        action,
        api.root.as_str(),
        name,
        &prefix,
        version,
        std::path::absolute(root)?,
        &filters.include,
        &filters.exclude,
        &report.remote.sha256,
    );
    let mut plan = Plan {
        digest: String::new(),
        blocked: !report.changed.is_empty(),
        transfer_bytes: 0,
        batches: 0,
        replayed: 0,
        completed_version: None,
    };
    if let Command::Import {
        batch_size,
        replace,
        apply,
        ..
    } = &command
    {
        let batches = batches(
            &local,
            &remote,
            usize::from(*batch_size).min(pkgpod_model::MAX_PUBLISH_CHANGES),
        )?;
        let sizes: Vec<_> = batches.iter().map(Vec::len).collect();
        plan.digest = hash(&(identity, &report.local.sha256, batch_size, replace, sizes))?;
        plan.blocked &= !replace;
        plan.batches = batches.len();
        for batch in &batches {
            let mut seen = HashSet::new();
            for entry in batch {
                if seen.insert(&entry.sha256) {
                    plan.transfer_bytes += entry.size;
                }
            }
        }
        if let Some(digest) = apply {
            approve(&plan, digest)?;
            target.import(&mut plan, batches, &local, &remote).await?;
        }
    } else if let Command::Export { apply, .. } = &command {
        // Existing files may only reduce work: they can never authorize a
        // replacement. Check the entire selected layout before any writes.
        for key in remote.keys() {
            if root.join(key).is_dir()
                || key
                    .match_indices('/')
                    .any(|(i, _)| root.join(&key[..i]).is_file() || remote.contains_key(&key[..i]))
            {
                return Err(Error::input(format!("file/directory conflict: {key}")));
            }
        }
        plan.digest = hash(&identity)?;
        plan.transfer_bytes = report.only_remote.iter().map(|f| f.size).sum();
        if let Some(digest) = apply {
            approve(&plan, digest)?;
            target.export(&report.only_remote).await?;
            plan.completed_version = Some(version);
        }
    }
    report.plan = Some(plan);
    report.show(json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_paths_split_before_the_encoded_request_limit() {
        let mut local = Tree::new();
        let dir = format!("{}/", "\"".repeat(250)).repeat(15);
        for index in 0..400 {
            let path = format!("{dir}{index}");
            assert!(pkgpod_model::valid_path(&path));
            local.insert(
                path.clone(),
                Entry {
                    path,
                    sha256: "a".repeat(64),
                    size: 0,
                },
            );
        }
        let parts = batches(&local, &Tree::new(), 1000).unwrap();
        assert_eq!(parts.len(), 2);
        for batch in parts {
            let op = Publish {
                base: u64::MAX,
                request_id: "x".repeat(80),
                put: batch.into_iter().cloned().collect(),
                delete: vec![],
            };
            assert!(serde_json::to_vec(&op).unwrap().len() <= pkgpod_model::MAX_JSON_BYTES);
        }
    }
}
