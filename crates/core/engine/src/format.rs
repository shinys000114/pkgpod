// SPDX-License-Identifier: AGPL-3.0-only

//! What a format brings to the engine.
//!
//! Formats are crates compiled into pkgpod. The engine keeps their
//! repositories' versions, labels, history and garbage; a format says
//! what the paths of its trees mean, how uploads and operations change
//! them, and what clients are served for a version.

use std::collections::BTreeMap;
use std::path::PathBuf;

use pkgpod_base::Digest;
use pkgpod_base::store::Store;
use serde::Serialize;
use serde_json::Value;

use crate::settings::{Addresses, Field};
use crate::tree::{Change, Edit, Entry, Objects};
use crate::{Engine, Kind, Result};

/// A repository as formats see it.
#[derive(Debug, Clone, Serialize)]
pub struct RepoInfo {
    pub id: i64,
    pub name: String,
    pub format: String,
    pub kind: Kind,
    pub storage: String,
    #[serde(skip)]
    pub storage_path: PathBuf,
    /// Settings with defaults filled in.
    pub settings: Value,
    /// Id of the current version (`None` for groups, proxies and
    /// mirrors that keep no versions, or have made none yet).
    pub current: Option<i64>,
    pub created: i64,
}

impl RepoInfo {
    pub fn store(&self) -> Store {
        Store::new(self.storage_path.join("store"))
    }

    /// Whether it is a mirror whose syncs are kept as versions (its
    /// setting `versions`): its received tree is served as it is now,
    /// its versions from its store ([`crate::Engine::commit_sync`]).
    pub fn versioned_mirror(&self) -> bool {
        self.kind == Kind::Mirror && self.setting_bool("versions")
    }

    /// Whether it makes versions now: a hosted repository, or a
    /// versioned mirror ([`RepoInfo::versioned_mirror`]).
    pub fn makes_versions(&self) -> bool {
        self.kind.versioned() || self.versioned_mirror()
    }

    /// Where a mirror's received tree lies.
    pub fn tree_dir(&self) -> PathBuf {
        self.storage_path.join("trees").join(&self.name)
    }

    pub fn setting_str(&self, name: &str) -> &str {
        self.settings
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
    }

    pub fn setting_bool(&self, name: &str) -> bool {
        self.settings
            .get(name)
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub fn setting_list(&self, name: &str) -> Vec<String> {
        self.settings
            .get(name)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Context of an operation or upload.
pub struct Cx<'a> {
    pub repo: &'a RepoInfo,
    pub store: &'a Store,
    pub actor: &'a str,
}

/// A file uploaded into the repository's store, to be taken in.
#[derive(Debug, Clone)]
pub struct Upload {
    pub sha256: Digest,
    pub size: u64,
    /// The name the client gave it, if any.
    pub filename: Option<String>,
}

/// Signs generated indexes; the server provides it.
pub trait Signer: Send + Sync {
    /// Clearsigned `data`; `key` is the repository's key, `None` for the
    /// server's default.
    fn clearsign(&self, key: Option<&str>, data: &[u8]) -> Result<Vec<u8>>;
    /// Armored detached signature of `data`.
    fn detach_sign(&self, key: Option<&str>, data: &[u8]) -> Result<Vec<u8>>;
    /// What identifies the key that `key` resolves to now (its
    /// fingerprint), so publishing notices when the key changes.
    fn key_id(&self, key: Option<&str>) -> Option<String> {
        let _ = key;
        None
    }
    /// The keys `key` signs with now, in a list (the server's, during a
    /// rotation of the key: the old one, then the one it goes to), by
    /// their primary fingerprints; empty when none is read. The `_all`
    /// methods sign with each; the others with the first alone, for
    /// clients that refuse a signature by a key they do not hold (pacman
    /// wants each signature good; rpm's own parser takes one).
    fn fingerprints(&self, key: Option<&str>) -> Vec<String> {
        self.key_id(key).into_iter().collect()
    }
    /// `data` clearsigned by each key of [`Signer::fingerprints`], in
    /// one message: apt takes it signed by any key it trusts.
    fn clearsign_all(&self, key: Option<&str>, data: &[u8]) -> Result<Vec<u8>> {
        self.clearsign(key, data)
    }
    /// One armored detached signature of `data` holding a signature of
    /// each key of [`Signer::fingerprints`].
    fn detach_sign_all(&self, key: Option<&str>, data: &[u8]) -> Result<Vec<u8>> {
        self.detach_sign(key, data)
    }
    /// The public keys of [`Signer::fingerprints`], in one armored
    /// block: a client that imports the file trusts each (during a
    /// rotation, both, so the next key's signatures are taken when it
    /// signs alone).
    fn public_keys(&self, key: Option<&str>) -> Result<Vec<u8>> {
        let _ = key;
        Err(crate::Error::Invalid("no public key".into()))
    }
    /// Each key of [`Signer::fingerprints`] by itself: its fingerprint
    /// and its public key, armored. For clients given a list of keys
    /// (terraform's `gpg_public_keys`).
    fn public_key_list(&self, key: Option<&str>) -> Result<Vec<(String, Vec<u8>)>> {
        let _ = key;
        Err(crate::Error::Invalid("no public key".into()))
    }
    /// This signer with the keys it signs with read once and kept while
    /// it lives: a publish takes one, so every file it makes is signed
    /// by the same keys and names the same (the end of a rotation
    /// between two reads would sign a Release by one key and name both).
    /// None: this one reads them once already.
    fn pinned(&self) -> Option<Box<dyn Signer + '_>> {
        None
    }
    /// For formats that sign with a bare RSA key (apk): the key's file
    /// name as clients keep it (`<name>.rsa.pub`) and the PKCS#1 v1.5
    /// signature of the SHA-256 of `data`.
    fn rsa_sign(&self, data: &[u8]) -> Result<(String, Vec<u8>)> {
        let _ = data;
        Err(crate::Error::Invalid("no RSA signing key".into()))
    }
    /// That RSA key's file name and public key (PEM).
    fn rsa_public_key(&self) -> Result<(String, Vec<u8>)> {
        Err(crate::Error::Invalid("no RSA signing key".into()))
    }
    /// For formats that sign with usign (opkg): the key's number (16 hex
    /// digits, its fingerprint) and the signature file of `data`.
    fn usign_sign(&self, data: &[u8]) -> Result<(String, Vec<u8>)> {
        let _ = data;
        Err(crate::Error::Invalid("no usign key".into()))
    }
    /// That key's number and public key file.
    fn usign_public_key(&self) -> Result<(String, Vec<u8>)> {
        Err(crate::Error::Invalid("no usign key".into()))
    }
}

/// A signer that has no key.
pub struct NoSigner;

impl Signer for NoSigner {
    fn clearsign(&self, _: Option<&str>, _: &[u8]) -> Result<Vec<u8>> {
        Err(crate::Error::Invalid("no signing key is configured".into()))
    }
    fn detach_sign(&self, _: Option<&str>, _: &[u8]) -> Result<Vec<u8>> {
        Err(crate::Error::Invalid("no signing key is configured".into()))
    }
}

/// Context of publishing a version: building what clients are served.
pub struct PublishCx<'a> {
    pub repo: &'a RepoInfo,
    pub store: &'a Store,
    pub objects: &'a Objects,
    /// The version's state tree.
    pub root: Digest,
    /// The version's number in the repository and its time.
    pub seq: i64,
    pub created: i64,
    pub signer: &'a dyn Signer,
    /// The tree served for the previous version, for reusing what did
    /// not change.
    pub prev_view: Option<Digest>,
}

impl PublishCx<'_> {
    /// The repository's signing key (`None`: the server's default).
    pub fn key(&self) -> Option<&str> {
        Some(self.repo.setting_str("key")).filter(|k| !k.is_empty())
    }
}

/// What a format checks the tree a change makes with
/// ([`Format::check`]).
pub struct CheckCx<'a> {
    /// Other repositories are read through it (their current versions,
    /// a mirror's tree).
    pub engine: &'a Engine,
    pub repo: &'a RepoInfo,
    /// The state tree the change was made on, and what the checks of
    /// that version found (none: they did not run).
    pub base: Digest,
    pub base_checks: Option<&'a Value>,
    /// The state tree the change makes, and its changes from `base`.
    pub root: Digest,
    pub changes: &'a [Change],
    /// Of the repositories the checks read, those who makes the change
    /// may read ([`crate::Actor::reads`]); none: every one. What the
    /// checks tell of the change must say nothing of one it may not
    /// read (found as if it were not there); what they keep, and what
    /// refuses the change, may read it.
    pub reads: Option<&'a std::collections::BTreeSet<String>>,
}

impl CheckCx<'_> {
    /// Whether who makes the change may read repository `name`.
    pub fn reads(&self, name: &str) -> bool {
        self.reads.is_none_or(|r| r.contains(name))
    }
}

/// What a format's checks found of the tree a change makes
/// ([`Format::check`]).
#[derive(Debug, Clone, Default)]
pub struct Checked {
    /// Kept with the version the change makes ([`crate::Engine::checks`]).
    pub found: Value,
    /// Told with its plan, or with its upload's answer: the problems the
    /// change adds.
    pub warnings: Vec<String>,
    /// Why the change is refused, where the repository's settings say
    /// that the problems it adds refuse it. An import, a rollback and a
    /// cleanup are not refused.
    pub refuse: Option<String>,
}

/// A row of the catalog: what search and the console list.
#[derive(Debug, Clone, Serialize)]
pub struct Item {
    pub name: String,
    pub version: String,
    /// Format-specific short text (a deb's dist/component/arch).
    pub extra: String,
}

/// A package a mirror's version lists in the indexes its tree holds
/// and another does not ([`Format::index_diff`]): what a package diff of
/// its versions compares, its tree's paths naming no package the catalog
/// reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Indexed {
    /// Where clients pick its versions from, as a hosted repository's
    /// place is named ([`Format::cleanup_place`]).
    pub place: String,
    pub name: String,
    pub version: String,
    /// Of its file, where the index says one.
    pub arch: Option<String>,
    /// Its file's sha256, where the index gives one: a version of the
    /// same number with another is a rebuild.
    pub sha256: Option<Digest>,
}

/// An operation a format offers on its repositories.
#[derive(Debug, Clone, Serialize)]
pub struct OpSpec {
    pub name: &'static str,
    pub help: &'static str,
    pub params: Vec<Field>,
}

/// What the console's forms offer for a repository in a given state.
/// Keys are `<form>.<field>`, the form being an operation's name or
/// `upload`.
#[derive(Debug, Clone, Default)]
pub struct FormHints {
    /// Values to pick from (a field still takes any value).
    pub suggest: BTreeMap<String, Vec<String>>,
    /// When the field takes one of these values, the other fields of its
    /// form are filled in with these (a dist's settings when its name is
    /// picked to change it).
    pub prefill: BTreeMap<String, BTreeMap<String, Value>>,
}

pub trait Format: Send + Sync {
    /// Short name (`deb`).
    fn id(&self) -> &'static str;
    /// Name for people (`Debian`).
    fn title(&self) -> &'static str;
    /// Kinds of repository this format supports.
    fn kinds(&self) -> &'static [Kind];
    /// Settings of its repositories of a kind, besides the common ones.
    fn settings(&self, kind: Kind) -> Vec<Field> {
        let _ = kind;
        vec![]
    }
    /// Rules across settings (checked after their fields are), for a
    /// repository of `kind` being made or changed. An address is read
    /// from `addrs`, parsed, never from its text in `settings`.
    fn check_settings(&self, kind: Kind, settings: &Value, addrs: &Addresses) -> Result<()> {
        let _ = (kind, settings, addrs);
        Ok(())
    }
    /// Operations on its repositories' trees.
    fn ops(&self) -> Vec<OpSpec> {
        vec![]
    }
    /// Applies operation `op` (one of [`Format::ops`]) to `edit`; returns
    /// a one-line summary for the version.
    fn op(&self, cx: &Cx, op: &str, params: &Value, edit: &mut Edit) -> Result<String> {
        let _ = (cx, params, edit);
        Err(crate::Error::Invalid(format!(
            "{} repositories have no operation {op}",
            self.id()
        )))
    }
    /// Parameters of an upload to a repository whose current state is
    /// `root` (for the console's form; the CLI passes them as text).
    fn upload_fields(&self, objects: &Objects, root: &Digest) -> Vec<Field> {
        let _ = (objects, root);
        vec![]
    }
    /// Prefixes of the upload parameters a format names freely, which
    /// no field lists (files: `meta.` for a file's own metadata); the
    /// format checks them itself.
    fn upload_prefixes(&self) -> &'static [&'static str] {
        &[]
    }
    /// What the console's forms of a repository whose current state is
    /// `root` offer: existing names to pick, values to fill in.
    fn form_hints(&self, objects: &Objects, root: &Digest) -> FormHints {
        let _ = (objects, root);
        FormHints::default()
    }
    /// Takes in an uploaded file; returns a summary.
    fn ingest(&self, cx: &Cx, up: &Upload, params: &Value, edit: &mut Edit) -> Result<String> {
        let _ = (cx, up, params, edit);
        Err(crate::Error::Invalid(format!(
            "{} repositories take no uploads",
            self.id()
        )))
    }
    /// Takes in the files of one upload together (a source package and
    /// its parts); by default each on its own, in one version.
    fn ingest_batch(
        &self,
        cx: &Cx,
        ups: &[Upload],
        params: &Value,
        edit: &mut Edit,
    ) -> Result<String> {
        let mut out = Vec::new();
        for up in ups {
            out.push(self.ingest(cx, up, params, edit)?);
        }
        Ok(out.join("; "))
    }
    /// Builds what clients are served for a version (a tree); `None`
    /// serves the state tree as it is.
    fn publish(&self, cx: &PublishCx) -> Result<Option<Digest>> {
        let _ = cx;
        Ok(None)
    }
    /// Orders two versions of a package as the format's clients do
    /// (the newest greatest).
    fn version_cmp(&self, a: &str, b: &str) -> std::cmp::Ordering {
        crate::version::cmp(a, b)
    }
    /// Whether proxy repositories of this format are served.
    fn proxy(&self) -> bool {
        false
    }
    /// The public registry a proxy of this format fetches from unless
    /// told otherwise.
    fn proxy_upstream(&self) -> &'static str {
        ""
    }
    /// Whether group repositories of this format are served.
    fn groups(&self) -> bool {
        false
    }
    /// Whether a group of this format may have a deploy member (its
    /// `deploy`): its first member, hosted, that the writes made
    /// through the group go to. Only a format whose every write of a
    /// request passes that request's writer may, as the group's guard
    /// is there ([`crate::group::Via`]).
    fn deploys(&self) -> bool {
        false
    }
    /// Whether a group of this format may pin a member at one of its
    /// labels (`name@label` in its `members`), a hosted one or a mirror
    /// that keeps its syncs as versions ([`RepoInfo::versioned_mirror`]),
    /// to read it as of the version the label names
    /// ([`crate::group::member_entry`]): a
    /// format whose groups the server reads through its members' served
    /// versions. One whose groups read their members' current versions
    /// themselves (OCI's registry) may not.
    fn pins(&self) -> bool {
        self.groups()
    }
    /// The canonical key of package `name`, as its catalog rows name it
    /// ([`Item::name`]): one for each package its clients take as the
    /// same (a pypi project's PEP 503 name), the same a group's rules
    /// give a request for it and its proxy's name of it. A hosted
    /// repository keeps the key of every package it has held (its
    /// `names` rows), and a group the keys of a member that left it.
    /// `None`: the format keeps none (one without groups, files).
    fn name_key(&self, name: &str) -> Option<String> {
        let _ = name;
        None
    }
    /// Whether cleanup rules may remove this format's package versions:
    /// only where the version order is the clients' and removing one
    /// leaves nothing of it behind.
    fn cleanup(&self) -> bool {
        false
    }
    /// A pre-release version (for the cleanup rule on them).
    fn prerelease(&self, v: &str) -> bool {
        let _ = v;
        false
    }
    /// Where clients pick a package's versions from (a dist, a group):
    /// cleanup keeps each place's newest. `extra` is the catalog row's.
    fn cleanup_place(&self, path: &str, extra: &str) -> String {
        let _ = (path, extra);
        String::new()
    }
    /// Removes the package version at catalog row `path`, with what goes
    /// with it.
    fn remove_version(&self, edit: &mut Edit, path: &str) -> Result<()> {
        if edit.remove(path)? {
            Ok(())
        } else {
            Err(crate::Error::NotFound(format!("no {path}")))
        }
    }
    /// The catalog row for a leaf of a state tree, if it is a package.
    fn catalog(&self, path: &str, entry: &Entry) -> Option<Item> {
        let _ = (path, entry);
        None
    }
    /// The package a leaf of a state tree is a file of, by the name its
    /// catalog row gives the package: what a write through a group is
    /// guarded by ([`crate::group::Via`]). Its own row's name where it
    /// has one; a format whose catalog names a package by one of its
    /// files names it by the others too (maven's jar, of the artifact
    /// its pom names), which a client may send first.
    fn package_of(&self, path: &str, entry: &Entry) -> Option<String> {
        self.catalog(path, entry).map(|it| it.name)
    }
    /// Further blobs a blob entry references (an OCI manifest's layers),
    /// kept by garbage collection while the entry is.
    fn references(&self, entry: &Entry, store: &Store) -> Vec<Digest> {
        let _ = (entry, store);
        vec![]
    }
    /// Checks a promotion or copy of `paths` into a repository whose tree
    /// is `edit`; formats with rules across paths (one content per pool
    /// file) refuse here.
    fn check_copy(&self, edit: &mut Edit, paths: &[(String, Entry)]) -> Result<()> {
        let _ = (edit, paths);
        Ok(())
    }
    /// The architecture of the package a leaf of a state tree is a file
    /// of, where the format says one (a package diff's column).
    fn package_arch(&self, path: &str, entry: &Entry) -> Option<String> {
        let _ = (path, entry);
        None
    }
    /// Checks the tree a change of a repository would make (a plan, an
    /// upload, any change that is previewed): what it finds is kept
    /// with the version, the problems the change adds are told with it,
    /// and may refuse it. `None`: the format checks nothing.
    fn check(&self, cx: &CheckCx) -> Result<Option<Checked>> {
        let _ = cx;
        Ok(None)
    }
    /// Reads ahead what [`Format::check`] of a change of repository
    /// `repo` will read that the change does not make (other
    /// repositories' indexes, kept read), before the change takes the
    /// repository's lock and the collection's ([`crate::Engine::change`]):
    /// the check, made under them, then finds it read. What does not
    /// read is left to the check to tell. So too what its publish reads
    /// of the blobs the repository holds (a deb package's files, kept
    /// beside it in the store once read). Nothing by default.
    fn ready_check(&self, engine: &Engine, repo: &RepoInfo) {
        let _ = (engine, repo);
    }
    /// The directories of a mirror's tree the indexes
    /// [`Format::index_diff`] reads lie under (a deb mirror's `dists`): a
    /// package diff of two of its versions compares these alone, never
    /// the files beside them (the pool, of which syncs far apart change
    /// every file). None: the whole trees are compared.
    fn index_dirs(&self) -> &'static [&'static str] {
        &[]
    }
    /// The packages two versions of a mirror (the trees `roots`, their
    /// blobs in `store`) list differently in the indexes they hold, where
    /// their paths name no package [`Format::catalog`] reads (a deb
    /// mirror's dists' Packages): of the indexes `changed` touches (the
    /// paths of [`Format::index_dirs`] a diff of the two found changed),
    /// those the first lists and the second does not, and the other way
    /// round. Bounded as the format chooses: refused
    /// ([`crate::Error::Invalid`]) where they differ by too much, or take
    /// too long, to compare so. `None`: the format reads no mirror's
    /// indexes.
    fn index_diff(
        &self,
        objects: &Objects,
        store: &Store,
        roots: [&Digest; 2],
        changed: &[String],
    ) -> Result<Option<[Vec<Indexed>; 2]>> {
        let _ = (objects, store, roots, changed);
        Ok(None)
    }
}
