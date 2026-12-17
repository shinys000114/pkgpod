// SPDX-License-Identifier: AGPL-3.0-only
//! Import an explicit selection of image references. Resolve tags once,
//! then follow immutable descriptors. A proxy records the same digest graph
//! as a mirror but defers its config and layer downloads.
use super::{Descriptor, Document, INDEX, LIMIT, TYPES, prepare};
use crate::{
    error::{ApiResult, bad},
    oci::{Image, digest, parse_image, valid_tag},
    source::{Remote, upstream},
};
use pkgpod_model::{Entry, SourceInput};
use pkgpod_storage::Store;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet, VecDeque};

const MAX_LINKS: usize = 10_000;
const MAX_REQUESTS: usize = 512;
const MAX_METADATA: usize = 128 << 20;

struct Request {
    image: Image,
    reference: String,
    descriptor: Option<Descriptor>,
    subject: Option<String>,
}

fn selector(repo: &str, value: &str) -> ApiResult<Request> {
    let invalid = || bad("Expected OCI image:tag or image@sha256:digest");
    let (name, reference) = if let Some((name, reference)) = value.split_once('@') {
        digest(reference).map_err(|_| invalid())?;
        (name, reference)
    } else {
        value
            .rsplit_once(':')
            .filter(|(_, tag)| valid_tag(tag))
            .ok_or_else(invalid)?
    };
    let image = parse_image(&format!("{repo}/{name}")).map_err(|_| invalid())?;
    Ok(Request {
        image,
        reference: reference.into(),
        descriptor: None,
        subject: None,
    })
}

pub(crate) fn check_images(input: &SourceInput) -> ApiResult<()> {
    if input.pull_through() {
        if input.interval != 0 {
            return Err(bad(
                "Pull-through proxies refresh tags on demand. Use interval 0",
            ));
        }
        return Ok(());
    }
    let mut unique = HashSet::new();
    if !(1..=64).contains(&input.images.len())
        || !input.images.iter().all(|image| unique.insert(image))
    {
        return Err(bad("Choose 1–64 distinct OCI image references"));
    }
    for value in &input.images {
        selector(&input.name, value)?;
    }
    Ok(())
}

fn marker(media: &str) -> ApiResult<&'static str> {
    TYPES
        .iter()
        .find(|t| t.0 == media)
        .map(|t| t.1)
        .ok_or_else(|| upstream("Unsupported child manifest type"))
}

fn add(entries: &mut BTreeMap<String, Entry>, entry: Entry) -> ApiResult<()> {
    if let Some(prior) = entries.get(&entry.path) {
        if prior != &entry {
            return Err(upstream("Inconsistent OCI links"));
        }
    } else {
        if entries.len() >= MAX_LINKS {
            return Err(upstream("Too many OCI links"));
        }
        entries.insert(entry.path.clone(), entry);
    }
    Ok(())
}

impl Request {
    fn check(&self, entries: &BTreeMap<String, Entry>) -> ApiResult<bool> {
        let Ok(sha) = digest(&self.reference) else {
            return Ok(false);
        };
        let Some(entry) = entries.get(&self.image.path(&format!("manifests/{sha}"))) else {
            return Ok(false);
        };
        if let Some(d) = &self.descriptor {
            let code = marker(&d.media_type)?;
            if entry.size != d.size
                || !entries.contains_key(&self.image.path(&format!("media/{sha}/{code}")))
            {
                return Err(upstream(
                    "OCI descriptor does not match the downloaded manifest",
                ));
            }
        }
        if let Some(subject) = &self.subject
            && !entries.contains_key(&self.image.path(&format!("referrers/{subject}/{sha}")))
        {
            return Err(upstream("OCI referrer subject mismatch"));
        }
        Ok(true)
    }
}

fn enqueue(
    queue: &mut VecDeque<Request>,
    image: &Image,
    descriptor: Descriptor,
    subject: Option<String>,
) -> ApiResult<()> {
    if queue.len() >= MAX_LINKS {
        return Err(upstream("Too many OCI descriptors"));
    }
    queue.push_back(Request {
        image: image.clone(),
        reference: descriptor.digest.clone(),
        descriptor: Some(descriptor),
        subject,
    });
    Ok(())
}

pub(crate) async fn fetch(
    store: &Store,
    remote: &Remote,
    input: &SourceInput,
) -> ApiResult<Vec<Entry>> {
    check_images(input)?;
    let mut queue = input
        .images
        .iter()
        .map(|s| selector(&input.name, s))
        .collect::<ApiResult<VecDeque<_>>>()?;
    let accept = TYPES.iter().map(|t| t.0).collect::<Vec<_>>().join(", ");
    let mut entries = BTreeMap::new();
    let mut total = 0;
    let mut count = 0;
    while let Some(task) = queue.pop_front() {
        if task.check(&entries)? {
            continue;
        }
        count += 1;
        if count > MAX_REQUESTS {
            return Err(upstream("Too many OCI manifests"));
        }
        let image = &task.image;
        let path = format!("{}/manifests/{}", image.name, task.reference);
        let (bytes, header) = remote
            .registry(&input.url, &path, &accept, LIMIT as u64, false)
            .await?
            .ok_or_else(|| upstream("Missing OCI manifest"))?;
        total += bytes.len();
        if total > MAX_METADATA {
            return Err(upstream("OCI metadata exceeds 128 MiB"));
        }
        let (doc, media) = Document::parse(&bytes, Some(&header)).map_err(|e| upstream(e.2))?;
        let sha = hex::encode(Sha256::digest(&bytes));
        if task.reference.starts_with("sha256:") && task.reference[7..] != sha {
            return Err(upstream("Registry returned a different manifest digest"));
        }
        let size = bytes.len() as u64;
        let existing = entries.contains_key(&image.path(&format!("manifests/{sha}")));
        if existing
            && !entries.contains_key(&image.path(&format!("media/{sha}/{}", marker(media)?)))
        {
            return Err(upstream("OCI digest has conflicting media types"));
        }
        // Build the same links as a hosted push. Child descriptors are
        // provisional until their size, digest and media type are checked.
        let mut refs = BTreeMap::new();
        for d in doc.references() {
            let hex = digest(&d.digest).map_err(|e| upstream(e.2))?;
            let link = |path: String| Entry {
                path: image.path(&path),
                sha256: hex.into(),
                size: d.size,
            };
            if doc.manifests.is_some() {
                add(&mut refs, link(format!("manifests/{hex}")))?;
                add(
                    &mut refs,
                    link(format!("media/{hex}/{}", marker(&d.media_type)?)),
                )?;
            } else {
                let blob = link(format!("blobs/{hex}"));
                add(&mut refs, blob.clone())?;
                add(&mut entries, blob)?;
            }
        }
        let files = refs
            .iter()
            .map(|(path, entry)| (path.as_str(), entry))
            .collect();
        let (links, _) = prepare(image, &task.reference, &sha, size, &doc, media, &files)
            .map_err(|e| upstream(e.2))?;
        for link in links {
            add(&mut entries, link)?;
        }
        task.check(&entries)?;
        if existing {
            continue;
        }
        store.put_verified(&bytes[..], size, &sha).await?;
        for child in doc.manifests.unwrap_or_default() {
            enqueue(&mut queue, image, child, None)?;
        }
        let path = format!("{}/referrers/sha256:{sha}", image.name);
        if let Some((body, header)) = remote
            .registry(&input.url, &path, INDEX, LIMIT as u64, true)
            .await?
        {
            total += body.len();
            if total > MAX_METADATA {
                return Err(upstream("OCI metadata exceeds 128 MiB"));
            }
            let (index, media) =
                Document::parse(&body, Some(&header)).map_err(|e| upstream(e.2))?;
            if media != INDEX {
                return Err(upstream("Expected an OCI referrers index"));
            }
            for descriptor in index.manifests.unwrap_or_default() {
                enqueue(&mut queue, image, descriptor, Some(sha.clone()))?;
            }
        }
    }
    Ok(entries.into_values().collect())
}
