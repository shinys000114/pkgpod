// SPDX-License-Identifier: AGPL-3.0-only

//! The OCI format: container images and other OCI artifacts, as a
//! registry (the distribution spec's `/v2/` API) serves them.
//!
//! State tree, per image (a name such as `app` or `team/app`):
//!
//! ```text
//! <image>/_manifests/sha256:<hex>   the manifest or index, as pushed;
//!                                   metadata: mediaType, the blobs and
//!                                   child manifests it names, subject
//! <image>/_tags/<tag>               a ref to a manifest path
//! ```
//!
//! Layers and configs are blobs of the content store that manifests
//! reference ([`Format::references`] keeps them through GC). A version
//! is valid only if every tag names a manifest of its image and every
//! index's children are there; that is checked when it is published.
//!
//! Where a repository checks uploads ([`pkgpod_engine::gate`]), a push
//! by tag is checked as the image the tag names, and one by digest alone
//! as the manifest it puts ([`Format::gate_input`]): pulled by its
//! digest, or listed as a referrer, it is published as a tag's image
//! is. The checks read its manifests, and the configs and layers they
//! name ([`named_blobs`]); of an index's push, not a child a gate judged
//! already, nor one held for review, which the push is held with
//! ([`gate_apart`]).

pub mod protocol;

use std::collections::{BTreeMap, BTreeSet};

use pkgpod_base::Digest;
use pkgpod_base::addr::Address;
use pkgpod_base::store::Store;
use pkgpod_engine::format::{OpSpec, PublishCx};
use pkgpod_engine::gate::GateInput;
use pkgpod_engine::settings::{Addresses, Field};
use pkgpod_engine::tree::{Change, Edit, Entry, Objects};
use pkgpod_engine::{Cx, Error, Format, Item, Kind, Result, Upload};
use serde_json::{Value, json};

pub struct Oci;

pub const MANIFESTS: &str = "_manifests";
pub const TAGS: &str = "_tags";

/// In the meta of a file the gate is given ([`Format::gate_input`]):
/// the scanner reads it within limits of its own, as a file uploaded
/// alone (an image's layer).
pub const GATE_ALONE: &str = "alone";
/// In the meta of a file the gate is given: why it is not read (a
/// foreign layer, an encrypted one). No hook is given it.
pub const GATE_UNREAD: &str = "unread";
/// In the meta of a manifest the gate is given: an index's child (one a
/// manifest of the push lists), not a manifest the push names itself.
/// [`CHILD_HELD`] where the push puts it, as it takes a child pushed by
/// its digest and held for review from that held change (one the tree
/// has is not put again); else [`CHILD_NAMED`]. The server leaves out a
/// child a gate judged already, or one held, with what is given under
/// it ([`gate_apart`]).
pub const GATE_CHILD: &str = "child";
/// An index's child the push takes from a held change ([`GATE_CHILD`]).
pub const CHILD_HELD: &str = "held";
/// An index's child the tree has ([`GATE_CHILD`]).
pub const CHILD_NAMED: &str = "named";

pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
pub const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";

/// Largest manifest taken.
pub const MAX_MANIFEST: usize = 4 << 20;

fn is_index(media_type: &str) -> bool {
    media_type == OCI_INDEX || media_type == DOCKER_LIST
}

/// `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*`
fn component_ok(c: &str) -> bool {
    let b = c.as_bytes();
    if b.is_empty() || !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        let x = b[i];
        if x.is_ascii_lowercase() || x.is_ascii_digit() {
            i += 1;
            continue;
        }
        // A separator: ".", "_", "__" or a run of "-", between
        // alphanumerics.
        let start = i;
        match x {
            b'.' => i += 1,
            b'_' => {
                i += 1;
                if i < b.len() && b[i] == b'_' {
                    i += 1;
                }
            }
            b'-' => {
                while i < b.len() && b[i] == b'-' {
                    i += 1;
                }
            }
            _ => return false,
        }
        if start == 0 || i >= b.len() || !b[i].is_ascii_alphanumeric() {
            return false;
        }
    }
    true
}

/// An image name: lowercase components separated by `/`, at most 255
/// bytes.
pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 255 || !name.split('/').all(component_ok) {
        return Err(Error::Invalid(format!("{name:?} is not an image name")));
    }
    Ok(())
}

/// A tag: `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`.
pub fn check_tag(tag: &str) -> Result<()> {
    let b = tag.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphanumeric() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!("{tag:?} is not a tag")))
    }
}

/// A `sha256:<hex>` digest (the only algorithm taken).
pub fn parse_digest(s: &str) -> Result<Digest> {
    let hex = s
        .strip_prefix("sha256:")
        .ok_or_else(|| Error::Invalid(format!("{s:?}: only sha256 digests are taken")))?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Invalid(format!("{s:?} is not a sha256 digest")));
    }
    hex.parse()
        .map_err(|_| Error::Invalid(format!("{s:?} is not a sha256 digest")))
}

pub fn manifest_path(image: &str, d: &Digest) -> String {
    format!("{image}/{MANIFESTS}/sha256:{}", d.hex())
}

pub fn tag_path(image: &str, tag: &str) -> String {
    format!("{image}/{TAGS}/{tag}")
}

/// The summary of a push of manifest `d` of `image`, by tag `tag` or by
/// its digest alone.
pub fn push_summary(image: &str, tag: Option<&str>, d: &Digest) -> String {
    let short = &d.hex()[..12];
    match tag {
        Some(t) => format!("push {image}:{t} (sha256:{short})"),
        None => format!("push {image}@sha256:{short}"),
    }
}

/// (image, `_manifests` or `_tags`, name) of a state path.
pub fn split_path(p: &str) -> Option<(&str, &str, &str)> {
    let (rest, name) = p.rsplit_once('/')?;
    let (image, kind) = rest.rsplit_once('/')?;
    (kind == MANIFESTS || kind == TAGS).then_some((image, kind, name))
}

/// What a manifest says, as kept with it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Parsed {
    pub media_type: String,
    /// Config and layers (manifests), stored in the content store.
    pub blobs: Vec<Digest>,
    /// Layers with `urls`: fetched from elsewhere, need not be here.
    pub foreign: Vec<Digest>,
    /// Manifests an index lists.
    pub children: Vec<Digest>,
    pub subject: Option<Digest>,
    pub artifact_type: Option<String>,
}

impl Parsed {
    pub fn meta(&self) -> Value {
        let hex = |v: &[Digest]| v.iter().map(Digest::hex).collect::<Vec<_>>();
        let mut m = json!({
            "mediaType": self.media_type,
            "blobs": hex(&self.blobs),
            "children": hex(&self.children),
        });
        if !self.foreign.is_empty() {
            m["foreign"] = json!(hex(&self.foreign));
        }
        if let Some(s) = &self.subject {
            m["subject"] = json!(s.hex());
        }
        if let Some(t) = &self.artifact_type {
            m["artifactType"] = json!(t);
        }
        m
    }

    pub fn from_meta(m: &Value) -> Parsed {
        let list = |k: &str| -> Vec<Digest> {
            m.get(k)
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|x| x.as_str()?.parse().ok()).collect())
                .unwrap_or_default()
        };
        Parsed {
            media_type: m
                .get("mediaType")
                .and_then(Value::as_str)
                .unwrap_or(OCI_MANIFEST)
                .to_string(),
            blobs: list("blobs"),
            foreign: list("foreign"),
            children: list("children"),
            subject: m
                .get("subject")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok()),
            artifact_type: m
                .get("artifactType")
                .and_then(Value::as_str)
                .map(String::from),
        }
    }

    pub fn is_index(&self) -> bool {
        is_index(&self.media_type)
    }
}

/// Reads a manifest or index as pushed with `content_type`.
pub fn parse_manifest(body: &[u8], content_type: Option<&str>) -> Result<Parsed> {
    if body.len() > MAX_MANIFEST {
        return Err(Error::Invalid("the manifest is larger than 4 MiB".into()));
    }
    let v: Value = serde_json::from_slice(body)
        .map_err(|e| Error::Invalid(format!("the manifest is not JSON: {e}")))?;
    if !v.is_object() {
        return Err(Error::Invalid("the manifest is not a JSON object".into()));
    }
    if v.get("schemaVersion").and_then(Value::as_i64) != Some(2) {
        return Err(Error::Invalid(
            "only schemaVersion 2 manifests are taken".into(),
        ));
    }
    let header = content_type
        .map(|c| c.split(';').next().unwrap_or("").trim())
        .filter(|c| !c.is_empty() && *c != "application/json" && *c != "application/octet-stream");
    let field = v.get("mediaType").and_then(Value::as_str);
    if let (Some(h), Some(f)) = (header, field)
        && h != f
    {
        return Err(Error::Invalid(format!(
            "Content-Type {h} and mediaType {f} differ"
        )));
    }
    let media_type = field.or(header).map(String::from).unwrap_or_else(|| {
        if v.get("manifests").is_some() {
            OCI_INDEX.into()
        } else {
            OCI_MANIFEST.into()
        }
    });
    let digest_of = |d: &Value, what: &str| -> Result<Digest> {
        parse_digest(
            d.get("digest")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::Invalid(format!("{what} has no digest")))?,
        )
    };
    let mut p = Parsed {
        media_type,
        artifact_type: v
            .get("artifactType")
            .and_then(Value::as_str)
            .map(String::from),
        ..Parsed::default()
    };
    if let Some(s) = v.get("subject") {
        p.subject = Some(digest_of(s, "the subject")?);
    }
    if p.is_index() {
        for m in v
            .get("manifests")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            p.children.push(digest_of(m, "a manifest of the index")?);
        }
    } else {
        let config = v
            .get("config")
            .ok_or_else(|| Error::Invalid("the manifest has no config".into()))?;
        p.blobs.push(digest_of(config, "the config")?);
        for l in v
            .get("layers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let d = digest_of(l, "a layer")?;
            if l.get("urls")
                .is_some_and(|u| u.as_array().is_some_and(|a| !a.is_empty()))
            {
                p.foreign.push(d);
            } else {
                p.blobs.push(d);
            }
        }
    }
    Ok(p)
}

/// A blob an image manifest names, its config or a layer, as the checks
/// read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub digest: Digest,
    pub media_type: String,
    /// A layer, not the config.
    pub layer: bool,
    /// Why it is not read: a foreign layer (it has `urls`, kept
    /// elsewhere), an encrypted one. Any other is read by its bytes,
    /// whatever its media type says.
    pub unread: Option<&'static str>,
}

/// The config and layers an image manifest's `body` names, in its
/// order: none of an index, or of what is not a manifest.
pub fn named_blobs(body: &[u8]) -> Vec<Named> {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return Vec::new();
    };
    let one = |d: &Value, layer: bool| -> Option<Named> {
        let digest = parse_digest(d.get("digest")?.as_str()?).ok()?;
        let media_type = d.get("mediaType").and_then(Value::as_str).unwrap_or("");
        let foreign = d
            .get("urls")
            .is_some_and(|u| u.as_array().is_some_and(|a| !a.is_empty()));
        let unread = if foreign {
            Some("a foreign layer, kept elsewhere: not read")
        } else if media_type.contains("+encrypted") {
            Some("an encrypted layer: not read")
        } else {
            None
        };
        Some(Named {
            digest,
            media_type: media_type.to_string(),
            layer,
            unread,
        })
    };
    let mut out: Vec<Named> = v
        .get("config")
        .and_then(|c| one(c, false))
        .into_iter()
        .collect();
    for l in v
        .get("layers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        out.extend(one(l, true));
    }
    out
}

/// The config and layers manifest `manifest` (an entry of the tree)
/// names, read from its body in `store`; where that cannot be read,
/// those its metadata keeps (with no media types).
pub fn named_by(store: &Store, manifest: &Entry) -> Vec<Named> {
    let Entry::Blob { sha256, size, meta } = manifest else {
        return Vec::new();
    };
    let p = Parsed::from_meta(meta);
    if p.is_index() {
        return Vec::new();
    }
    if *size <= MAX_MANIFEST as u64
        && let Ok(body) = std::fs::read(store.path(sha256))
    {
        return named_blobs(&body);
    }
    let named = |(i, d): (usize, &Digest)| Named {
        digest: *d,
        media_type: String::new(),
        layer: i > 0,
        unread: None,
    };
    let mut out: Vec<Named> = p.blobs.iter().enumerate().map(named).collect();
    out.extend(p.foreign.iter().map(|d| Named {
        unread: Some("a foreign layer, kept elsewhere: not read"),
        ..named((1, d))
    }));
    out
}

/// Where the checks name blob `d` of the manifest at `manifest_path`:
/// as a file in it, `<image>/_manifests/sha256:<hex>!sha256:<hex>`.
pub fn blob_label(manifest_path: &str, d: &Digest) -> String {
    format!("{manifest_path}!sha256:{}", d.hex())
}

/// Of a push's gate input `files` ([`Format::gate_input`]), those the
/// checks read. Each index's child ([`GATE_CHILD`]) that `leave` (given
/// its path, its digest, and whether the push takes it from a held
/// change) says to leave out goes, with the configs and layers given
/// under it ([`blob_label`]): judged with it, or held with it. The
/// manifests the push names itself stay.
pub fn gate_apart(
    files: &[Change],
    mut leave: impl FnMut(&str, &Digest, bool) -> bool,
) -> Vec<Change> {
    let mut gone = BTreeSet::new();
    for c in files {
        if let Some(Entry::Blob { sha256, meta, .. }) = &c.new
            && let Some(child) = meta.get(GATE_CHILD).and_then(Value::as_str)
            && leave(&c.path, sha256, child == CHILD_HELD)
        {
            gone.insert(c.path.as_str());
        }
    }
    // A config's or a layer's label is its manifest's path, then `!`.
    files
        .iter()
        .filter(|c| !gone.contains(c.path.split('!').next().unwrap_or_default()))
        .cloned()
        .collect()
}

/// Images of a tree and, for each, its manifests (digest -> parsed) and
/// tags (tag -> digest named).
#[derive(Default)]
pub struct Images {
    pub manifests: BTreeMap<String, BTreeMap<Digest, Parsed>>,
    pub tags: BTreeMap<String, BTreeMap<String, String>>,
}

impl Images {
    pub fn of(leaves: &[(String, Entry)]) -> Images {
        let mut out = Images::default();
        for (p, e) in leaves {
            let Some((image, kind, name)) = split_path(p) else {
                continue;
            };
            match (kind, e) {
                (MANIFESTS, Entry::Blob { meta, .. }) => {
                    if let Ok(d) = parse_digest(name) {
                        out.manifests
                            .entry(image.to_string())
                            .or_default()
                            .insert(d, Parsed::from_meta(meta));
                    }
                }
                (TAGS, Entry::Ref { target }) => {
                    out.tags
                        .entry(image.to_string())
                        .or_default()
                        .insert(name.to_string(), target.clone());
                }
                _ => {}
            }
        }
        out
    }

    /// What is wrong, if anything: a tag naming no manifest of its
    /// image, an index without its children.
    pub fn problem(&self) -> Option<String> {
        let none = BTreeMap::new();
        for (image, tags) in &self.tags {
            let ms = self.manifests.get(image).unwrap_or(&none);
            for (tag, target) in tags {
                let ok = split_path(target).is_some_and(|(i, k, n)| {
                    i == image
                        && k == MANIFESTS
                        && parse_digest(n).is_ok_and(|d| ms.contains_key(&d))
                });
                if !ok {
                    return Some(format!("{image}:{tag} names {target}, which is not there"));
                }
            }
        }
        for (image, ms) in &self.manifests {
            for (d, p) in ms {
                for c in &p.children {
                    if !ms.contains_key(c) {
                        return Some(format!(
                            "{image}@sha256:{} lists sha256:{}, which is not there",
                            d.hex(),
                            c.hex()
                        ));
                    }
                }
            }
        }
        None
    }

    /// Manifests of `image` reachable from its tags (through indexes),
    /// and those whose subject is reachable (signatures, SBOMs).
    pub fn reachable(&self, image: &str) -> BTreeSet<Digest> {
        let none = BTreeMap::new();
        let ms = self.manifests.get(image).unwrap_or(&none);
        let mut keep: BTreeSet<Digest> = BTreeSet::new();
        let mut todo: Vec<Digest> = self
            .tags
            .get(image)
            .into_iter()
            .flatten()
            .filter_map(|(_, t)| split_path(t).and_then(|(_, _, n)| parse_digest(n).ok()))
            .collect();
        loop {
            while let Some(d) = todo.pop() {
                if keep.insert(d)
                    && let Some(p) = ms.get(&d)
                {
                    todo.extend(p.children.iter().copied());
                }
            }
            // Referrers of what is kept.
            for (d, p) in ms {
                if !keep.contains(d) && p.subject.is_some_and(|s| keep.contains(&s)) {
                    todo.push(*d);
                }
            }
            if todo.is_empty() {
                return keep;
            }
        }
    }

    /// Manifests of `image` in tree `root` that its tags reach
    /// ([`Images::reachable`]), the tags at the paths `except` left out:
    /// what is served of it. Reads its tags and manifests alone.
    pub fn served(
        objects: &Objects,
        root: &Digest,
        image: &str,
        except: &BTreeSet<&str>,
    ) -> Result<BTreeSet<Digest>> {
        let mut leaves = objects.walk(root, &format!("{image}/{TAGS}"))?;
        leaves.retain(|(p, _)| !except.contains(p.as_str()));
        leaves.extend(objects.walk(root, &format!("{image}/{MANIFESTS}"))?);
        Ok(Images::of(&leaves).reachable(image))
    }
}

impl Format for Oci {
    fn groups(&self) -> bool {
        true
    }

    /// The registry reads a group's members' current versions (it has
    /// no label addresses yet): no member is pinned at a label.
    fn pins(&self) -> bool {
        false
    }

    /// An image's name (its path in the repository).
    fn name_key(&self, name: &str) -> Option<String> {
        Some(name.to_string())
    }

    fn proxy(&self) -> bool {
        true
    }

    fn proxy_upstream(&self) -> &'static str {
        "docker.io"
    }

    fn id(&self) -> &'static str {
        "oci"
    }

    fn title(&self) -> &'static str {
        "OCI images"
    }

    fn kinds(&self) -> &'static [Kind] {
        &[Kind::Hosted]
    }

    fn settings(&self, _kind: Kind) -> Vec<Field> {
        vec![Field::list(
            "immutable_tags",
            "Tags that are not moved or deleted once pushed (a * at the end matches the rest; image:tag names one image's): v*, 1.*.",
        )]
    }

    fn check_settings(&self, _kind: Kind, _settings: &Value, addrs: &Addresses) -> Result<()> {
        // A host root, or a host and a path whose components are image
        // name components (the first part of every image name).
        for u in addrs.all("urls") {
            let Address::Http(h) = u else { continue };
            let path = h.segments().join("/");
            if !path.is_empty() && check_name(&path).is_err() {
                return Err(Error::Invalid(format!(
                    "{u}: an OCI repository's address is a host root, or a path of image name components (lowercase)"
                )));
            }
        }
        Ok(())
    }

    fn ops(&self) -> Vec<OpSpec> {
        vec![
            OpSpec {
                name: "untag",
                help: "Remove a tag (the manifest stays until pruned).",
                params: vec![
                    Field::text("image", "", "The image (team/app)."),
                    Field::text("tag", "", "The tag."),
                ],
            },
            OpSpec {
                name: "prune",
                help: "Remove manifests no tag reaches (through indexes, or as their subject's referrers).",
                params: vec![Field::text("image", "", "Only this image; empty: all.")],
            },
        ]
    }

    fn op(&self, _cx: &Cx, op: &str, p: &Value, e: &mut Edit) -> Result<String> {
        let s = |k: &str| {
            p.get(k)
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string()
        };
        match op {
            "untag" => {
                let (image, tag) = (s("image"), s("tag"));
                check_name(&image)?;
                check_tag(&tag)?;
                if !e.remove(&tag_path(&image, &tag))? {
                    return Err(Error::NotFound(format!("no tag {image}:{tag}")));
                }
                Ok(format!("untagged {image}:{tag}"))
            }
            "prune" => {
                let only = s("image");
                let leaves = e.walk("")?;
                let images = Images::of(&leaves);
                let mut gone = 0;
                for (image, ms) in &images.manifests {
                    if !only.is_empty() && *image != only {
                        continue;
                    }
                    let keep = images.reachable(image);
                    for d in ms.keys().filter(|d| !keep.contains(d)) {
                        e.remove(&manifest_path(image, d))?;
                        gone += 1;
                    }
                }
                if gone == 0 {
                    return Err(Error::NotFound(
                        "every manifest is reached from a tag".into(),
                    ));
                }
                Ok(format!("pruned {gone} manifest(s)"))
            }
            _ => Err(Error::Invalid(format!(
                "OCI repositories have no operation {op}"
            ))),
        }
    }

    fn ingest(&self, _cx: &Cx, _up: &Upload, _p: &Value, _e: &mut Edit) -> Result<String> {
        Err(Error::Invalid(
            "images are pushed with an OCI client (docker push, oras push) to the registry".into(),
        ))
    }

    fn references(&self, entry: &Entry, _store: &pkgpod_base::store::Store) -> Vec<Digest> {
        match entry {
            Entry::Blob { meta, .. } if meta.get("mediaType").is_some() => {
                Parsed::from_meta(meta).blobs
            }
            _ => vec![],
        }
    }

    /// A row per tag: the image, the tag, the digest.
    fn catalog(&self, path: &str, entry: &Entry) -> Option<Item> {
        let (image, kind, tag) = split_path(path)?;
        let Entry::Ref { target } = entry else {
            return None;
        };
        (kind == TAGS).then(|| Item {
            name: image.to_string(),
            version: tag.to_string(),
            extra: split_path(target).map_or(String::new(), |x| x.2.to_string()),
        })
    }

    /// A tag: a push of another manifest under it moves it.
    fn pointer_path(&self, path: &str) -> bool {
        split_path(path).is_some_and(|(_, kind, _)| kind == TAGS)
    }

    /// A push by tag ([`push_summary`]) whose tag was left as another
    /// change moved it: a push of the manifest by its digest.
    fn summary_without(&self, summary: &str, path: &str) -> String {
        let Some((image, TAGS, tag)) = split_path(path) else {
            return summary.to_string();
        };
        let Some(rest) = summary.strip_prefix(&format!("push {image}:{tag} (")) else {
            return summary.to_string();
        };
        match rest.split_once(')') {
            Some((digest, after)) if digest.starts_with("sha256:") => {
                format!("push {image}@{digest}{after}")
            }
            _ => summary.to_string(),
        }
    }

    fn publish(&self, cx: &PublishCx) -> Result<Option<Digest>> {
        let leaves = cx.objects.walk(&cx.root, "")?;
        if let Some(p) = Images::of(&leaves).problem() {
            return Err(Error::Invalid(p));
        }
        Ok(None)
    }

    /// A push by tag is checked as the image the tag names in `root`:
    /// its manifest, an index's children, and the configs and layers
    /// they name, each once, as a file in the manifest that names it
    /// first ([`blob_label`]; no path of the tree). A push by digest
    /// alone (an index's child, a signature or an SBOM of a subject) is
    /// checked so as the manifest it puts, which is pulled by its digest
    /// once it is there. An index's child is marked so ([`GATE_CHILD`]),
    /// for the server to leave out one a gate judged already, or one held
    /// ([`gate_apart`]). A layer is read within limits of its own
    /// ([`GATE_ALONE`]); one not read ([`Named::unread`], or not in the
    /// store) is told with why ([`GATE_UNREAD`]). Held, it keeps the
    /// manifests of that image no other tag reaches, which a digest push
    /// put before it and `prune` may take before it is released.
    fn gate_input(
        &self,
        store: &Store,
        objects: &Objects,
        root: &Digest,
        changes: &[Change],
    ) -> Result<Option<GateInput>> {
        let own: BTreeSet<&str> = changes.iter().map(|c| c.path.as_str()).collect();
        let mut input = GateInput::default();
        let mut seen = BTreeSet::new();
        let mut blobs_seen = BTreeSet::new();
        let mut served: BTreeMap<&str, BTreeSet<Digest>> = BTreeMap::new();
        // The manifests an index lists: its children.
        let mut listed = BTreeSet::new();
        // The manifests the tags name first, then those put by digest
        // alone (one a tag's image reaches is read with it, once).
        let tagged = changes
            .iter()
            .filter_map(|c| match (&c.new, split_path(&c.path)) {
                (Some(Entry::Ref { target }), Some((image, TAGS, _))) => Some((image, target)),
                _ => None,
            });
        let put = changes
            .iter()
            .filter_map(|c| match (&c.new, split_path(&c.path)) {
                (Some(Entry::Blob { .. }), Some((image, MANIFESTS, _))) => Some((image, &c.path)),
                _ => None,
            });
        for (image, target) in tagged.chain(put) {
            if !served.contains_key(image) {
                let s = Images::served(objects, root, image, &own)?;
                served.insert(image, s);
            }
            let mut todo = vec![target.clone()];
            while let Some(path) = todo.pop() {
                if !seen.insert(path.clone()) {
                    continue;
                }
                let Some(e) = objects.resolve(root, &path)? else {
                    continue;
                };
                let Entry::Blob { meta, .. } = &e else {
                    continue;
                };
                let p = Parsed::from_meta(meta);
                todo.extend(p.children.iter().rev().map(|d| manifest_path(image, d)));
                listed.extend(p.children.iter().map(|d| manifest_path(image, d)));
                let d = split_path(&path).and_then(|(_, _, n)| parse_digest(n).ok());
                let named = named_by(store, &e);
                let put = Change {
                    path,
                    old: None,
                    new: Some(e),
                };
                if !own.contains(put.path.as_str())
                    && d.is_some_and(|d| !served.get(image).is_some_and(|s| s.contains(&d)))
                {
                    input.keep.push(put.clone());
                }
                let at = put.path.clone();
                input.files.push(put);
                for n in named {
                    if !blobs_seen.insert(n.digest) {
                        continue;
                    }
                    let size = std::fs::metadata(store.path(&n.digest))
                        .ok()
                        .map(|m| m.len());
                    let mut meta = json!({"mediaType": n.media_type});
                    match (n.unread, size) {
                        (Some(why), _) => meta[GATE_UNREAD] = json!(why),
                        (None, None) => meta[GATE_UNREAD] = json!("not stored here: not read"),
                        (None, Some(_)) if n.layer => meta[GATE_ALONE] = json!(true),
                        (None, Some(_)) => {}
                    }
                    input.files.push(Change {
                        path: blob_label(&at, &n.digest),
                        old: None,
                        new: Some(Entry::blob(n.digest, size.unwrap_or(0), meta)),
                    });
                }
            }
        }
        // The children, whichever manifest of the push was walked first;
        // what is kept of them when held is not marked.
        for f in &mut input.files {
            let held = own.contains(f.path.as_str());
            if let (true, Some(Entry::Blob { meta, .. })) = (listed.contains(&f.path), &mut f.new)
                && let Some(m) = meta.as_object_mut()
            {
                let child = if held { CHILD_HELD } else { CHILD_NAMED };
                m.insert(GATE_CHILD.into(), json!(child));
            }
        }
        Ok(Some(input))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An OCI repository's own address is a host root or a path of
    /// image name components, read from the parsed address (its path
    /// as served, the host's case and a default port aside).
    #[test]
    fn addr_setting_oci_urls_are_name_components() {
        let check = |urls: Value| {
            let fields = pkgpod_engine::settings::common(Kind::Hosted);
            let (s, a) = pkgpod_engine::settings::read(&fields, &json!({ "urls": urls }))?;
            Oci.check_settings(Kind::Hosted, &s, &a)
        };
        check(json!([
            "https://Reg.example.org:443",
            "http://reg.example.org/team/x/"
        ]))
        .unwrap();
        for bad in [
            "https://reg.example.org/Team/",
            "https://reg.example.org/a_/",
        ] {
            let e = check(json!([bad])).unwrap_err().to_string();
            assert!(e.contains("image name components"), "{bad}: {e}");
        }
    }

    /// The gate input of an index's push marks its children: one the
    /// tree has as named, one the push puts (taken from a held change)
    /// as held, whichever manifest of the push is walked first; the
    /// index itself and what is kept when held are not marked. Left out
    /// ([`gate_apart`]), a child goes with the config and layers given
    /// under it; the index stays.
    #[test]
    fn an_index_s_children_are_marked_and_left_out() {
        use pkgpod_engine::{Engine, NewRepo, Origin};
        use std::sync::Arc;
        let dir = std::env::temp_dir().join(format!(
            "pkgpod-oci-children-{}-{}",
            std::process::id(),
            pkgpod_base::random_hex(8)
        ));
        let db = Arc::new(pkgpod_base::db::Db::open(&dir.join("pkgpod.db")).unwrap());
        let e = Engine::open(
            db,
            &dir.join("main"),
            vec![Arc::new(Oci)],
            Arc::new(pkgpod_engine::format::NoSigner),
        )
        .unwrap();
        let n = NewRepo {
            name: "img".into(),
            format: "oci".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = e.create_repo(n, "test").unwrap();
        let store = r.store();
        let put = |b: &[u8]| store.put_bytes(b).unwrap().0;
        let hex = |d: &Digest| format!("sha256:{}", d.hex());
        let cfg = put(b"{}");
        // A manifest of one layer, stored: its path and entry.
        let image = |layer: &[u8]| {
            let l = put(layer);
            let body = json!({"schemaVersion": 2, "mediaType": OCI_MANIFEST,
                "config": {"digest": hex(&cfg), "size": 2},
                "layers": [{"digest": hex(&l), "size": layer.len()}]})
            .to_string();
            let (d, size) = store.put_bytes(body.as_bytes()).unwrap();
            let p = parse_manifest(body.as_bytes(), None).unwrap();
            (d, Entry::blob(d, size, p.meta()))
        };
        let index = |children: &[Digest]| {
            let ms: Vec<Value> = children
                .iter()
                .map(|c| json!({"mediaType": OCI_MANIFEST, "digest": hex(c), "size": 1}))
                .collect();
            let body =
                json!({"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": ms}).to_string();
            let (d, size) = store.put_bytes(body.as_bytes()).unwrap();
            let p = parse_manifest(body.as_bytes(), None).unwrap();
            (d, Entry::blob(d, size, p.meta()))
        };
        let push = |puts: Vec<(String, Entry)>| {
            let o = e
                .change(&r, "alice", |_, ed| {
                    ed.set_origin(Origin::Upload);
                    for (p, x) in puts {
                        ed.put(&p, x)?;
                    }
                    Ok("push".into())
                })
                .unwrap();
            let now = e.repo("img").unwrap();
            let root = e.current(&now).unwrap().unwrap().root;
            Oci.gate_input(&store, e.objects(), &root, &o.changes)
                .unwrap()
                .unwrap()
        };
        let child = |path: &str, input: &pkgpod_engine::gate::GateInput| -> Option<String> {
            let f = input.files.iter().find(|f| f.path == path)?;
            match &f.new {
                Some(Entry::Blob { meta, .. }) => meta[GATE_CHILD].as_str().map(String::from),
                _ => None,
            }
        };
        let (a, ea) = image(b"amd64 layer");
        let (b, eb) = image(b"arm64 layer");
        let (pa, pb) = (manifest_path("app", &a), manifest_path("app", &b));
        push(vec![(pa.clone(), ea)]);

        // By its tag, with a child it takes from a held change.
        let (x, ex) = index(&[a, b]);
        let px = manifest_path("app", &x);
        let tag = Entry::Ref { target: px.clone() };
        let input = push(vec![
            (pb.clone(), eb),
            (px.clone(), ex),
            (tag_path("app", "multi"), tag),
        ]);
        assert_eq!(child(&px, &input), None);
        assert_eq!(child(&pa, &input).as_deref(), Some(CHILD_NAMED));
        assert_eq!(child(&pb, &input).as_deref(), Some(CHILD_HELD));
        let kept: Vec<&str> = input.keep.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(kept, [pa.as_str()]);
        assert!(input.keep.iter().all(|c| match &c.new {
            Some(Entry::Blob { meta, .. }) => meta.get(GATE_CHILD).is_none(),
            _ => false,
        }));
        let paths =
            |files: Vec<Change>| -> Vec<String> { files.into_iter().map(|c| c.path).collect() };
        let all = paths(input.files.clone());
        assert_eq!(paths(gate_apart(&input.files, |_, _, _| false)), all);
        let mut asked = Vec::new();
        let left = gate_apart(&input.files, |p, d, held| {
            asked.push((p.to_string(), *d, held));
            true
        });
        assert_eq!(paths(left), std::slice::from_ref(&px));
        asked.sort();
        let mut want = vec![(pa.clone(), a, false), (pb.clone(), b, true)];
        want.sort();
        assert_eq!(asked, want);
        // The held one left out alone: the other child, its config and
        // its layer stay.
        let left = paths(gate_apart(&input.files, |_, _, held| held));
        assert!(left.contains(&pa) && !left.contains(&pb), "{left:?}");
        assert!(left.iter().any(|p| p.starts_with(&format!("{pa}!"))));
        assert!(!left.iter().any(|p| p.starts_with(&format!("{pb}!"))));

        // By its digest alone, with a child it takes: held, whichever
        // the push walks first.
        let (c, ec) = image(b"riscv layer");
        let pc = manifest_path("app", &c);
        let (y, ey) = index(&[c]);
        let py = manifest_path("app", &y);
        let input = push(vec![(pc.clone(), ec), (py.clone(), ey)]);
        assert_eq!(child(&py, &input), None);
        assert_eq!(child(&pc, &input).as_deref(), Some(CHILD_HELD));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tags_are_pointers() {
        let m = format!("team/app/_manifests/sha256:{}", "a".repeat(64));
        for (path, pointer) in [
            ("app/_tags/latest", true),
            ("team/app/_tags/v1.0", true),
            (m.as_str(), false),
            ("app", false),
        ] {
            assert_eq!(Oci.pointer_path(path), pointer, "{path}");
        }
    }

    /// A push by tag whose tag a held change's release left (another
    /// change moved it meanwhile) is said as a push of its manifest by
    /// its digest; another path, or another tag's or image's, leaves
    /// the summary as it is.
    #[test]
    fn a_push_whose_tag_was_left_is_a_push_by_digest() {
        let d: Digest = "ab".repeat(32).parse().unwrap();
        let short = format!("sha256:{}", &d.hex()[..12]);
        let pushed = push_summary("team/app", Some("1.0"), &d);
        assert_eq!(pushed, format!("push team/app:1.0 ({short})"));
        let by_digest = push_summary("team/app", None, &d);
        assert_eq!(by_digest, format!("push team/app@{short}"));
        assert_eq!(
            Oci.summary_without(&pushed, &tag_path("team/app", "1.0")),
            by_digest
        );
        let released = format!("{pushed} (held change 3, released by admin)");
        assert_eq!(
            Oci.summary_without(&released, &tag_path("team/app", "1.0")),
            format!("{by_digest} (held change 3, released by admin)")
        );
        for other in [
            tag_path("team/app", "1.1"),
            tag_path("app", "1.0"),
            tag_path("team/app/x", "1.0"),
            manifest_path("team/app", &d),
            "team/app".to_string(),
        ] {
            assert_eq!(Oci.summary_without(&pushed, &other), pushed, "{other}");
        }
        assert_eq!(
            Oci.summary_without(&by_digest, &tag_path("team/app", "1.0")),
            by_digest
        );
    }

    #[test]
    fn names_and_tags() {
        for ok in ["app", "team/app", "a.b_c__d-e---f/x9", "library/ubuntu"] {
            check_name(ok).unwrap();
        }
        for bad in [
            "", "App", "a//b", "-a", "a-", "a___b", "_x", "a/_tags", "a..b",
        ] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        check_tag("v1.0_rc-2").unwrap();
        for bad in ["", ".x", "-x", "a/b", &"x".repeat(129)] {
            assert!(check_tag(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn digests() {
        let h = "a".repeat(64);
        parse_digest(&format!("sha256:{h}")).unwrap();
        assert!(parse_digest(&h).is_err());
        assert!(parse_digest(&format!("sha512:{h}")).is_err());
        assert!(parse_digest(&format!("sha256:{}", "A".repeat(64))).is_err());
    }

    /// The checks read an image manifest's config and layers, in its
    /// order, by their bytes whatever their type; not a foreign layer
    /// or an encrypted one. Of an index, none.
    #[test]
    fn blobs_a_manifest_names() {
        let d = |c: char| format!("sha256:{}", c.to_string().repeat(64));
        let m = format!(
            r#"{{"schemaVersion":2,"config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":1}},"layers":[
            {{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{}","size":2}},
            {{"mediaType":"application/vnd.acme.notes","digest":"{}","size":2}},
            {{"mediaType":"application/vnd.docker.image.rootfs.foreign.diff.tar.gzip","digest":"{}","size":3,"urls":["https://x"]}},
            {{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip+encrypted","digest":"{}","size":3}}]}}"#,
            d('a'),
            d('b'),
            d('c'),
            d('d'),
            d('e')
        );
        let got: Vec<(String, bool, Option<&str>)> = named_blobs(m.as_bytes())
            .into_iter()
            .map(|n| (format!("sha256:{}", n.digest.hex()), n.layer, n.unread))
            .collect();
        assert_eq!(
            got,
            [
                (d('a'), false, None),
                (d('b'), true, None),
                (d('c'), true, None),
                (
                    d('d'),
                    true,
                    Some("a foreign layer, kept elsewhere: not read")
                ),
                (d('e'), true, Some("an encrypted layer: not read")),
            ]
        );
        let i = format!(
            r#"{{"schemaVersion":2,"manifests":[{{"digest":"{}"}}]}}"#,
            d('f')
        );
        assert!(named_blobs(i.as_bytes()).is_empty());
        assert!(named_blobs(b"not json").is_empty());
        let a: Digest = d('a').parse().unwrap();
        assert_eq!(
            blob_label(&manifest_path("img/app", &a), &a),
            format!("img/app/_manifests/{}!{}", d('a'), d('a'))
        );
    }

    #[test]
    fn manifests() {
        let d = |c: char| format!("sha256:{}", c.to_string().repeat(64));
        let m = format!(
            r#"{{"schemaVersion":2,"mediaType":"{OCI_MANIFEST}","config":{{"digest":"{}","size":1}},"layers":[{{"digest":"{}","size":2}},{{"digest":"{}","size":3,"urls":["https://x"]}}],"subject":{{"digest":"{}","size":4}}}}"#,
            d('a'),
            d('b'),
            d('c'),
            d('d')
        );
        let p = parse_manifest(m.as_bytes(), Some(OCI_MANIFEST)).unwrap();
        assert_eq!(p.blobs.len(), 2);
        assert_eq!(p.foreign.len(), 1);
        assert!(p.subject.is_some());
        assert_eq!(Parsed::from_meta(&p.meta()), p);
        assert!(
            parse_manifest(m.as_bytes(), Some(OCI_INDEX)).is_err(),
            "types differ"
        );
        let i = format!(
            r#"{{"schemaVersion":2,"manifests":[{{"digest":"{}","size":1}}]}}"#,
            d('e')
        );
        let p = parse_manifest(i.as_bytes(), None).unwrap();
        assert!(p.is_index());
        assert_eq!(p.children.len(), 1);
        assert!(parse_manifest(b"{\"schemaVersion\":1}", None).is_err());
    }

    #[test]
    fn validity_and_reach() {
        let a: Digest = "a".repeat(64).parse().unwrap();
        let b: Digest = "b".repeat(64).parse().unwrap();
        let c: Digest = "c".repeat(64).parse().unwrap();
        let index = Parsed {
            media_type: OCI_INDEX.into(),
            children: vec![b],
            ..Parsed::default()
        };
        let sig = Parsed {
            subject: Some(a),
            ..Parsed::default()
        };
        let blob = |p: &Parsed| Entry::Blob {
            sha256: a,
            size: 1,
            meta: p.meta(),
        };
        let mut leaves = vec![
            (manifest_path("app", &a), blob(&index)),
            (manifest_path("app", &b), blob(&Parsed::default())),
            (manifest_path("app", &c), blob(&sig)),
            (
                tag_path("app", "1"),
                Entry::Ref {
                    target: manifest_path("app", &a),
                },
            ),
        ];
        let im = Images::of(&leaves);
        assert_eq!(im.problem(), None);
        assert_eq!(im.reachable("app").len(), 3, "index, child, referrer");
        leaves.remove(1);
        assert!(Images::of(&leaves).problem().unwrap().contains("lists"));
        leaves.push((
            tag_path("app", "2"),
            Entry::Ref {
                target: manifest_path("other", &a),
            },
        ));
        assert!(Images::of(&leaves).problem().is_some());
    }
}
