// SPDX-License-Identifier: AGPL-3.0-only
//! One-way reconciliation. Hash both sides before doing any work. Only the
//! server can publish a directory atomically. Local replacements are per file.
use crate::{
    args::{Commit, ReadPin},
    display::{print, print_json},
    http::{Api, Error, Result, file_path, read, repo_name, request_id},
    transfer,
};
use clap::{Args, Subcommand};
use pkgpod_model::{Entry, Publish, Restore, Snapshot, Version};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
use tokio::fs::File;

pub(crate) mod exchange;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Publish a directory's contents in one version, preserving other files by default.
    Push {
        local: PathBuf,
        #[arg(value_name = "REPO:/DIRECTORY/")]
        remote: String,
        /// Reject a different current version.
        #[arg(long)]
        expected_version: Option<u64>,
        /// Defaults to a deterministic ID derived from both inventories.
        #[arg(long)]
        request_id: Option<String>,
        #[command(flatten)]
        filters: Filters,
        #[command(flatten)]
        review: Review,
    },
    /// Copy one pinned snapshot to disk with per-file atomic replacement.
    Pull {
        #[arg(value_name = "REPO:/DIRECTORY/")]
        remote: String,
        local: PathBuf,
        #[command(flatten)]
        pin: ReadPin,
        #[command(flatten)]
        filters: Filters,
        #[command(flatten)]
        review: Review,
    },
    /// Restore one file or a directory ending in / from an earlier snapshot.
    Restore {
        name: String,
        path: String,
        #[arg(long, visible_alias = "from-version")]
        repo_version: u64,
        #[command(flatten)]
        commit: Commit,
        #[command(flatten)]
        review: Review,
    },
}

#[derive(Debug, Args, Default)]
pub struct Filters {
    /// Include only this relative file or subtree. Repeat for more.
    #[arg(long)]
    include: Vec<String>,
    /// Keep this relative file or subtree untouched. Repeat for more.
    #[arg(long)]
    exclude: Vec<String>,
}

#[derive(Debug, Args)]
pub struct Review {
    /// Allow a reviewed deletion when no source files were selected.
    #[arg(long, requires = "delete")]
    allow_empty: bool,
    /// Show resolved changes and a review digest without writing.
    #[arg(long, visible_alias = "plan", conflicts_with = "apply")]
    dry_run: bool,
    /// Remove destination-only files in scope. Requires --dry-run or --apply DIGEST.
    #[arg(long)]
    delete: bool,
    /// Require both inventories to match an earlier dry run.
    #[arg(long, value_name = "DIGEST")]
    apply: Option<String>,
}

impl Filters {
    fn validate(&self) -> Result<()> {
        for filter in self.include.iter().chain(&self.exclude) {
            file_path(filter.strip_suffix('/').unwrap_or(filter))?;
        }
        Ok(())
    }

    fn matches(&self, key: &str) -> bool {
        let within = |path: &String| {
            let path = path.strip_suffix('/').unwrap_or(path);
            key == path
                || key
                    .strip_prefix(path)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        (self.include.is_empty() || self.include.iter().any(within))
            && !self.exclude.iter().any(within)
    }
}

type Tree = BTreeMap<String, Entry>;

pub(crate) async fn selected_snapshot(
    api: &Api,
    name: &str,
    version: Option<u64>,
    path: &str,
) -> Result<Snapshot> {
    if path == "/" || path.ends_with('/') {
        return scoped_snapshot(api, name, version, if path == "/" { "" } else { path }).await;
    }
    inventory(api, name, version, "exact", path).await
}

async fn scoped_snapshot(
    api: &Api,
    name: &str,
    version: Option<u64>,
    prefix: &str,
) -> Result<Snapshot> {
    inventory(api, name, version, "prefix", prefix).await
}

async fn inventory(
    api: &Api,
    name: &str,
    version: Option<u64>,
    mode: &str,
    prefix: &str,
) -> Result<Snapshot> {
    let mut req = api.client.get(api.repo(name, "files")?);
    if !prefix.is_empty() {
        req = req.query(&[("mode", mode), ("q", prefix)]);
    }
    if let Some(v) = version {
        req = req.query(&[("version", v)]);
    }
    let state: Snapshot = read(req).await?;
    if version.is_some_and(|v| v != state.version) {
        return Err(Error::protocol("wrong repository version"));
    }
    let mut seen = HashSet::new();
    for file in &state.files {
        file_path(&file.path)?;
        if !seen.insert(&file.path)
            || file.sha256.len() != 64
            || !file
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err(Error::protocol("invalid file inventory"));
        }
    }
    Ok(state)
}

fn scope(remote: &str) -> Result<(&str, String)> {
    let (name, path) = remote
        .split_once(":/")
        .ok_or_else(|| Error::input("expected REPO:/DIRECTORY/"))?;
    repo_name(name)?;
    if path.is_empty() {
        return Ok((name, String::new()));
    }
    let dir = path.strip_suffix('/').unwrap_or(path);
    file_path(dir)?;
    Ok((name, format!("{dir}/")))
}

fn relative(key: &str) -> Result<()> {
    if Path::new(key)
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(Error::input(format!("not a local relative path: {key}")));
    }
    #[cfg(windows)]
    if key
        .split('/')
        .any(|part| part.contains(':') || part.ends_with(['.', ' ']))
    {
        return Err(Error::input(format!("not a local relative path: {key}")));
    }
    Ok(())
}

async fn scan(root: &Path, prefix: &str, allow_missing: bool) -> Result<Tree> {
    scan_selected(root, prefix, allow_missing, &Filters::default()).await
}

async fn scan_selected(
    root: &Path,
    prefix: &str,
    allow_missing: bool,
    filters: &Filters,
) -> Result<Tree> {
    if allow_missing
        && fs::symlink_metadata(root).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    {
        return Ok(Tree::new());
    }
    let mut dirs = vec![String::new()];
    let mut tree = Tree::new();
    while let Some(dir) = dirs.pop() {
        let parent = root.join(&dir);
        if !parent.symlink_metadata()?.is_dir() {
            return Err(Error::input(format!(
                "expected a directory: {}",
                parent.display()
            )));
        }
        for item in fs::read_dir(parent)? {
            let item = item?;
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| Error::input("expected UTF-8 file names"))?;
            let key = format!("{dir}{name}");
            let path = format!("{prefix}{key}");
            file_path(&path)?;
            let kind = item.file_type()?;
            if kind.is_dir() {
                dirs.push(format!("{key}/"));
            } else if kind.is_file() {
                if !filters.matches(&key) {
                    continue;
                }
                let mut file = File::open(item.path()).await?;
                let size = file.metadata().await?.len();
                let blob = transfer::describe(&mut file, size).await?;
                tree.insert(
                    key,
                    Entry {
                        path,
                        size,
                        sha256: blob.sha256,
                    },
                );
            } else {
                return Err(Error::input(format!(
                    "expected a regular file or directory: {key}"
                )));
            }
        }
    }
    Ok(tree)
}

#[derive(serde::Serialize)]
struct Plan<'a> {
    action: &'static str,
    repo: &'a str,
    scope: &'a str,
    local: Option<&'a Path>,
    version: u64,
    restore_from: Option<u64>,
    add: Vec<&'a Entry>,
    replace: Vec<&'a Entry>,
    delete: Vec<&'a str>,
    keep: Vec<&'a str>,
    unchanged: Vec<&'a str>,
    excluded: Vec<&'a str>,
    transfer_bytes: u64,
    digest: String,
}

impl<'a> Plan<'a> {
    fn compare(
        &mut self,
        source: &'a Tree,
        dest: &'a Tree,
        filters: &Filters,
        review: &Review,
    ) -> Result<()> {
        let mut hashes = HashSet::new();
        let keys: BTreeSet<_> = source.keys().chain(dest.keys()).collect();
        for key in keys {
            let from = source.get(key);
            let to = dest.get(key);
            let path = from.or(to).unwrap().path.as_str();
            if !filters.matches(key) {
                self.excluded.push(path);
                continue;
            }
            let Some(file) = from else {
                if review.delete {
                    self.delete.push(path)
                } else {
                    self.keep.push(path)
                }
                continue;
            };
            if from == to {
                self.unchanged.push(path);
                continue;
            }
            if self.action == "push" && file.size > transfer::MAX_UPLOAD {
                return Err(Error::input(format!(
                    "{path} exceeds the 10 GiB object limit"
                )));
            }
            if to.is_some() {
                self.replace.push(file)
            } else {
                self.add.push(file)
            }
            if self.action == "pull" || (self.action == "push" && hashes.insert(&file.sha256)) {
                self.transfer_bytes = self
                    .transfer_bytes
                    .checked_add(file.size)
                    .ok_or_else(|| Error::input("transfer size overflow"))?;
            }
        }
        if self.action == "push"
            && self.add.len() + self.replace.len() + self.delete.len()
                > pkgpod_model::MAX_PUBLISH_CHANGES
        {
            return Err(Error::input(
                "a single publication supports up to 1000 changes",
            ));
        }
        Ok(())
    }

    fn approved(&self, review: &Review, json: bool) -> Result<bool> {
        if review.dry_run {
            self.show(json)?;
            return Ok(false);
        }
        if review.delete && review.apply.is_none() {
            return Err(Error::input(
                "preview --delete with --dry-run then use --apply DIGEST",
            ));
        }
        if review.apply.as_ref().is_some_and(|id| id != &self.digest) {
            return Err(Error::input("plan changed, repeat --dry-run"));
        }
        if !review.allow_empty
            && !self.delete.is_empty()
            && self.add.is_empty()
            && self.replace.is_empty()
            && self.unchanged.is_empty()
        {
            return Err(Error::input(
                "empty source, verify the path and use --allow-empty to confirm",
            ));
        }
        Ok(true)
    }

    fn show(&self, json: bool) -> Result<()> {
        if json {
            return print_json(self);
        }
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "{} {} v{}  {} bytes",
            self.action, self.repo, self.version, self.transfer_bytes
        )?;
        for f in &self.add {
            writeln!(out, "ADD\t{}", f.path)?;
        }
        for f in &self.replace {
            writeln!(out, "REPLACE\t{}", f.path)?;
        }
        for (label, paths) in [
            ("KEEP", &self.keep),
            ("UNCHANGED", &self.unchanged),
            ("EXCLUDE", &self.excluded),
            ("DELETE", &self.delete),
        ] {
            for path in paths {
                writeln!(out, "{label}\t{path}")?;
            }
        }
        writeln!(out, "SHA256\t{}", self.digest)?;
        Ok(())
    }

    fn changes(&self) -> impl Iterator<Item = &Entry> {
        self.add.iter().chain(&self.replace).copied()
    }
}

async fn stage_entry(api: &Api, repo: &str, root: &Path, scope: &str, file: &Entry) -> Result<()> {
    let key = file.path.strip_prefix(scope).unwrap();
    for dir in std::iter::once(root.to_path_buf())
        .chain(key.match_indices('/').map(|(i, _)| root.join(&key[..i])))
    {
        if !dir.symlink_metadata()?.is_dir() {
            return Err(Error::input("source directory changed"));
        }
    }
    let path = root.join(key);
    if !path.symlink_metadata()?.is_file() {
        return Err(Error::input("source type changed"));
    }
    let blob = transfer::stage(api, repo, &path).await?;
    if blob.sha256 != file.sha256 || blob.size != file.size {
        return Err(Error::input(format!("source changed: {}", file.path)));
    }
    Ok(())
}

async fn push(
    api: &Api,
    root: &Path,
    plan: &Plan<'_>,
    local: &Tree,
    id: Option<String>,
    json: bool,
) -> Result<()> {
    let id = id.unwrap_or_else(|| format!("sync-{}", plan.digest));
    request_id(&id)?;
    let mut hashes = HashSet::new();
    let mut put = Vec::new();
    for file in plan.changes() {
        if hashes.insert(&file.sha256) {
            stage_entry(api, plan.repo, root, plan.scope, file).await?;
        }
        put.push(file.clone());
    }
    if &scan(root, plan.scope, false).await? != local {
        return Err(Error::input(
            "source changed during upload, repeat the preview",
        ));
    }
    if put.is_empty() && plan.delete.is_empty() {
        let head: Snapshot = read(
            api.client
                .get(api.repo(plan.repo, "files")?)
                .query(&[("limit", 1)]),
        )
        .await?;
        if head.version != plan.version {
            return Err(Error::input(
                "repository version changed, repeat the preview",
            ));
        }
        return plan.show(json);
    }
    let op = Publish {
        base: plan.version,
        request_id: id,
        put,
        delete: plan.delete.iter().map(|path| path.to_string()).collect(),
    };
    let result: Version = read(api.client.post(api.repo(plan.repo, "publish")?).json(&op)).await?;
    print(&result, json)
}

fn ensure_parent(root: &Path, key: &str) -> Result<()> {
    if !root.symlink_metadata()?.is_dir() {
        return Err(Error::input("destination directory changed"));
    }
    let mut parent = root.to_owned();
    let mut parts = key.split('/').peekable();
    while let Some(segment) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        parent.push(segment);
        if let Err(e) = fs::create_dir(&parent)
            && e.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(e.into());
        }
        if !parent.symlink_metadata()?.is_dir() {
            return Err(Error::input("destination directory changed"));
        }
    }
    Ok(())
}

async fn pull(api: &Api, root: &Path, plan: &Plan<'_>, local: &Tree, json: bool) -> Result<()> {
    // Finish all network reads and hash checks before changing existing files.
    fs::create_dir_all(root)?;
    let stage = tempfile::tempdir_in(root)?;
    for file in plan.changes() {
        let key = file.path.strip_prefix(plan.scope).unwrap();
        let target = stage.path().join(key);
        fs::create_dir_all(target.parent().unwrap())?;
        let mut handle = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(target)
            .await?;
        transfer::receive(api, plan.repo, plan.version, file, &mut handle).await?;
    }
    for file in plan.changes() {
        let key = file.path.strip_prefix(plan.scope).unwrap();
        let target = root.join(key);
        ensure_parent(root, key)?;
        let src = stage.path().join(key);
        if let Some(old) = local.get(key) {
            unchanged(&target, old).await?;
            fs::rename(src, target)?;
        } else {
            fs::hard_link(src, target)?;
        }
    }
    for path in &plan.delete {
        let key = path.strip_prefix(plan.scope).unwrap();
        let target = root.join(key);
        unchanged(&target, &local[key]).await?;
        fs::remove_file(target)?;
    }
    plan.show(json)
}

async fn unchanged(path: &Path, expected: &Entry) -> Result<()> {
    if path.symlink_metadata()?.is_file() {
        let mut file = File::open(path).await?;
        if file.metadata().await?.len() == expected.size
            && transfer::describe(&mut file, expected.size).await?.sha256 == expected.sha256
        {
            return Ok(());
        }
    }
    Err(Error::input(format!(
        "destination changed: {}",
        path.display()
    )))
}

pub(crate) async fn run(api: &Api, command: Command, json: bool) -> Result<()> {
    let defaults = Filters::default();
    let mut id = None;
    let mut restore = None;
    let (action, repo, scope, root, requested, filters, review) = match &command {
        Command::Push {
            remote,
            local,
            expected_version,
            request_id,
            filters,
            review,
        } => {
            let (name, prefix) = scope(remote)?;
            id = request_id.clone();
            (
                "push",
                name,
                prefix,
                Some(local.as_path()),
                *expected_version,
                filters,
                review,
            )
        }
        Command::Pull {
            remote,
            local,
            pin,
            filters,
            review,
        } => {
            let (name, prefix) = scope(remote)?;
            (
                "pull",
                name,
                prefix,
                Some(local.as_path()),
                pin.resolve(api, name).await?,
                filters,
                review,
            )
        }
        Command::Restore {
            name,
            path,
            repo_version,
            commit,
            review,
        } => {
            let op = Restore {
                base: commit.expected_version,
                target: *repo_version,
                request_id: commit.request_id.clone(),
                path: path.clone(),
                delete: review.delete,
            };
            op.validate().map_err(|e| Error::input(e.to_string()))?;
            restore = Some(op);
            (
                "restore",
                name.as_str(),
                path.clone(),
                None,
                Some(commit.expected_version),
                &defaults,
                review,
            )
        }
    };
    filters.validate()?;
    let state = if restore.is_some() {
        selected_snapshot(api, repo, requested, &scope).await?
    } else {
        scoped_snapshot(api, repo, requested, &scope).await?
    };
    let mut remote = Tree::new();
    for file in state.files {
        if let Some(op) = &restore {
            if op.includes(&file.path) {
                remote.insert(file.path.clone(), file);
            }
        } else if let Some(key) = file.path.strip_prefix(&scope)
            && !key.is_empty()
        {
            relative(key)?;
            remote.insert(key.to_owned(), file);
        }
    }
    let local = if let Some(root) = root {
        scan(root, &scope, action == "pull").await?
    } else {
        let op = restore.as_ref().unwrap();
        let pinned = selected_snapshot(api, repo, Some(op.target), &op.path).await?;
        let mut selected = Tree::new();
        for file in pinned
            .files
            .into_iter()
            .filter(|file| op.includes(&file.path))
        {
            selected.insert(file.path.clone(), file);
        }
        if selected.is_empty() {
            return Err(Error::input(
                "selected file or folder does not exist at that version",
            ));
        }
        selected
    };
    let mut plan = Plan {
        action,
        repo,
        scope: &scope,
        local: root,
        version: state.version,
        restore_from: restore.as_ref().map(|op| op.target),
        add: vec![],
        replace: vec![],
        delete: vec![],
        keep: vec![],
        unchanged: vec![],
        excluded: vec![],
        transfer_bytes: 0,
        digest: String::new(),
    };
    let (from, to) = if action == "pull" {
        (&remote, &local)
    } else {
        (&local, &remote)
    };
    plan.compare(from, to, filters, review)?;
    if action == "pull" {
        // Reject file/directory conflicts before the first local replacement.
        // Do not remove an existing directory to make room for a file.
        let dir = root.unwrap();
        for file in plan.changes() {
            let key = file.path.strip_prefix(&scope).unwrap();
            if dir.join(key).is_dir()
                || key.match_indices('/').any(|(i, _)| {
                    let parent = &key[..i];
                    local.contains_key(parent)
                        || (filters.matches(parent) && remote.contains_key(parent))
                })
            {
                return Err(Error::input(format!("file/directory conflict: {key}")));
            }
        }
    }
    let location = root.map(std::path::absolute).transpose()?;
    let data = serde_json::to_vec(&(api.root.as_str(), location, &plan, from, to, review.delete))
        .map_err(io::Error::other)?;
    plan.digest = hex::encode(Sha256::digest(data));
    if !plan.approved(review, json)? {
        return Ok(());
    }
    if let Some(op) = restore {
        let result: Version = read(api.client.post(api.repo(repo, "restore")?).json(&op)).await?;
        return print(&result, json);
    }
    let root = root.unwrap();
    if action == "push" {
        push(api, root, &plan, &local, id, json).await
    } else {
        pull(api, root, &plan, &local, json).await
    }
}
