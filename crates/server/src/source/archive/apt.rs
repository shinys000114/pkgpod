// SPDX-License-Identifier: AGPL-3.0-only
//! Validate one signed catalog before downloading its pool. Index and package
//! objects are reusable across attempts, even after an interrupted first sync.
use super::{
    ApiResult, Archive, Entry, MANIFEST, Service, SourceInput, internal, parse, save, upstream,
};
use futures_util::TryStreamExt;
use pkgpod_deb::upstream::{MAX_STREAM_INDEX, StreamIndex, stream_index};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use tokio::io::{AsyncWriteExt, DuplexStream};

pub(in crate::source) const MAX_FILES: usize = pkgpod_deb::upstream::MAX_STREAM_RECORDS;
const MAX_POOL_BYTES: usize = super::MAX_MOUNTED_BYTES;
const EXPANSION: u64 = 8 << 30;

// Keep the limits on the entire import. A suite selection must not
// multiply the work or memory allowed for an individual source.
#[derive(Default)]
struct AptBudget {
    releases: u64,
    indexes: u64,
    expanded: u64,
    targets: usize,
    paths: usize,
    pool: BTreeMap<String, (u64, String)>,
}

impl AptBudget {
    fn add(&mut self, files: Vec<Entry>) -> ApiResult<()> {
        for file in files {
            if let Some((size, digest)) = self.pool.get(&file.path) {
                if *size != file.size || *digest != file.sha256 {
                    return Err(upstream("Ambiguous source path"));
                }
                continue;
            }
            self.paths += file.path.len();
            if self.pool.len() >= MAX_FILES || self.paths > MAX_POOL_BYTES {
                return Err(upstream(format!(
                    "Select at most {MAX_FILES} APT files and {} MiB of paths",
                    MAX_POOL_BYTES >> 20
                )));
            }
            self.pool.insert(file.path, (file.size, file.sha256));
        }
        Ok(())
    }

    fn release(&mut self, data: &[u8]) -> ApiResult<()> {
        self.releases += data.len() as u64;
        if self.releases > 128 << 20 {
            return Err(upstream("Selected APT releases exceed the metadata limit"));
        }
        Ok(())
    }
}

pub(super) async fn read(s: &Service, input: &SourceInput) -> ApiResult<Archive> {
    let mut out = Archive::default();
    let mut budget = AptBudget::default();
    for suite in input.config.apt_suites() {
        apt_suite(s, input, suite, &mut budget, &mut out).await?;
    }
    out.files = budget
        .pool
        .into_iter()
        .map(|(path, (size, sha256))| Entry { path, size, sha256 })
        .collect();
    Ok(out)
}

mod inspect;
pub use inspect::InspectApt;

struct VerifiedRelease {
    fingerprint: String,
    indexes: Vec<Entry>,
    by_hash: bool,
}

fn verified_release(
    key: &str,
    suite: &str,
    signed: Option<Vec<u8>>,
    detached: Option<(Vec<u8>, Vec<u8>)>,
) -> Result<VerifiedRelease, String> {
    let mut verified = signed
        .map(|data| pkgpod_sign::verify_clear(key, &data))
        .transpose()?;
    if let Some((release, signature)) = detached {
        let fingerprint = pkgpod_sign::verify_detached(key, &release, &signature)?;
        if let Some((signer, clear)) = &verified
            && (*signer != fingerprint
                || std::str::from_utf8(clear)
                    .map_err(|_| "Invalid InRelease text")?
                    .lines()
                    .ne(std::str::from_utf8(&release)
                        .map_err(|_| "Invalid Release text")?
                        .lines()))
        {
            return Err("InRelease and Release disagree".into());
        }
        verified = Some((fingerprint, release));
    }
    let (fingerprint, release) = verified.ok_or("Missing signed APT Release")?;
    let text = std::str::from_utf8(&release).map_err(|_| "Invalid APT Release text")?;
    if !text.lines().any(|v| {
        v.strip_prefix("Suite:")
            .or_else(|| v.strip_prefix("Codename:"))
            .is_some_and(|s| s.trim() == suite)
    }) {
        return Err("Unexpected APT suite".into());
    }
    let by_hash = text.lines().any(|line| {
        line.split_once(':').is_some_and(|(key, value)| {
            key.eq_ignore_ascii_case("Acquire-By-Hash") && value.trim().eq_ignore_ascii_case("yes")
        })
    });
    Ok(VerifiedRelease {
        fingerprint,
        indexes: pkgpod_deb::upstream::indexes(&release)?,
        by_hash,
    })
}

fn select(
    indexes: Vec<Entry>,
    components: &[String],
    architectures: &[String],
    budget: &mut AptBudget,
) -> ApiResult<BTreeMap<String, Vec<Entry>>> {
    // A Release can include the digest of a plain index even
    // when only the compressed forms are available on the server.
    let mut variants = BTreeMap::<String, Vec<Entry>>::new();
    for entry in indexes {
        let Some((parent, _)) = entry.path.rsplit_once('/') else {
            continue;
        };
        let Some((component, arch)) = parent
            .split_once("/binary-")
            .or_else(|| parent.strip_suffix("/source").map(|comp| (comp, "source")))
        else {
            continue;
        };
        if !components.iter().any(|v| v == component)
            || !(architectures.iter().any(|v| v == arch)
                || arch == "all" && architectures.iter().any(|v| v != "source"))
        {
            continue;
        }
        budget.indexes = budget.indexes.saturating_add(entry.size);
        let max = if entry.path.ends_with("/Packages") || entry.path.ends_with("/Sources") {
            MAX_STREAM_INDEX
        } else {
            128 << 20
        };
        if entry.size > max || budget.indexes > 4 << 30 {
            return Err(upstream(
                "Select fewer APT suites, components or architectures",
            ));
        }
        variants.entry(parent.to_owned()).or_default().push(entry);
        if budget.targets + variants.len() > 4096 {
            return Err(upstream("Too many APT index variants"));
        }
    }
    if variants.is_empty()
        || components.iter().any(|comp| {
            architectures.iter().any(|arch| match arch.as_str() {
                "source" => !variants.contains_key(&format!("{comp}/source")),
                "all" if architectures.iter().any(|v| v != "all" && v != "source") => false,
                _ => !variants.contains_key(&format!("{comp}/binary-{arch}")),
            })
        })
    {
        return Err(upstream("Selected APT indexes are absent"));
    }
    budget.targets += variants.len();
    Ok(variants)
}

async fn apt_suite(
    s: &Service,
    input: &SourceInput,
    suite: &str,
    budget: &mut AptBudget,
    out: &mut Archive,
) -> ApiResult<()> {
    let (components, architectures) = input.config.apt_selection(suite);
    let dir = format!("dists/{suite}/");
    let inline = format!("{dir}InRelease");
    let detached = format!("{dir}Release.gpg");
    let release_path = format!("{dir}Release");
    let signed = s
        .remote
        .optional_metadata(&input.url, &inline, MANIFEST)
        .await?;
    let signature = s
        .remote
        .optional_metadata(&input.url, &detached, 256 << 10)
        .await?;
    if let Some(data) = &signed {
        budget.release(data)?;
        out.entries.push(save(s, inline, data).await?);
    }
    let detached_pair = if let Some(signature) = signature {
        let release = s
            .remote
            .metadata(&input.url, &release_path, MANIFEST)
            .await?;
        budget.release(&signature)?;
        budget.release(&release)?;
        out.entries.push(save(s, detached, &signature).await?);
        out.entries.push(save(s, release_path, &release).await?);
        Some((release, signature))
    } else {
        None
    };
    let key = input.key_armor.clone();
    let suite = suite.to_owned();
    let release = parse(move || verified_release(&key, &suite, signed, detached_pair)).await?;
    if !out.fingerprint.is_empty() && out.fingerprint != release.fingerprint {
        return Err(upstream("Selected APT releases have different signers"));
    }
    out.fingerprint = release.fingerprint;
    let by_hash = release.by_hash;
    let variants = select(release.indexes, components, architectures, budget)?;
    let mut aliases = HashSet::new();
    for (parent, mut entries) in variants {
        let source = parent.ends_with("/source");
        let suffix = if source { "/Sources" } else { "/Packages" };
        entries.sort_by_key(|e| e.path.ends_with(suffix));
        let plain = entries.last().filter(|e| e.path.ends_with(suffix)).cloned();
        let mut expanded = None;
        for mut entry in entries {
            let alias = format!("{dir}{parent}/by-hash/SHA256/{}", entry.sha256);
            entry.path.insert_str(0, &dir);
            // A signed plain file may not exist at the origin. Materialize it
            // directly from the first compressed variant, even on a cold sync.
            if expanded.is_none() || !entry.path.ends_with(suffix) {
                fetch_index(s, input, &entry, by_hash.then_some(&alias)).await?;
                let first = expanded.is_none();
                let remaining = EXPANSION - budget.expanded;
                let limit = plain.as_ref().map_or(remaining, |e| e.size.min(remaining));
                let stream = decode(s, &entry, first, plain.as_ref(), limit).await?;
                budget.expanded += stream.size;
                if let Some(expected) = &plain
                    && (stream.size != expected.size || stream.sha256 != expected.sha256)
                {
                    return Err(upstream("APT index differs from signed checksum"));
                }
                let identity = (stream.size, stream.sha256);
                if expanded.as_ref().is_some_and(|e| *e != identity) {
                    return Err(upstream("APT index variants disagree"));
                }
                expanded = Some(identity);
                budget.add(stream.files)?;
            }
            if aliases.insert(alias.clone()) {
                out.entries.push(Entry {
                    path: alias,
                    ..entry.clone()
                });
            }
            out.entries.push(entry);
        }
    }
    Ok(())
}

async fn cached(s: &Service, entry: &Entry) -> ApiResult<bool> {
    match s.store.verify(&entry.sha256, entry.size).await {
        Ok(()) => Ok(true),
        Err(pkgpod_storage::Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

// Never request an index on a cache hit. Its digest and length come from
// the freshly verified Release. Only a 404 permits a by-hash fallback.
async fn fetch_index(
    s: &Service,
    input: &SourceInput,
    entry: &Entry,
    alias: Option<&str>,
) -> ApiResult<()> {
    if cached(s, entry).await? {
        return Ok(());
    }
    if input.url.starts_with("rsync://") {
        return s.remote.ensure(&s.store, entry, Some(&input.url)).await;
    }
    let _permit = s.remote.requests.acquire().await.map_err(internal)?;
    let response = if let Some(alias) = alias
        && let Some(response) = s.remote.response(&input.url, alias, entry.size).await?
    {
        response
    } else {
        s.remote
            .response(&input.url, &entry.path, entry.size)
            .await?
            .ok_or_else(|| upstream(format!("Missing upstream index {}", entry.path)))?
    };
    let reader = tokio_util::io::StreamReader::new(Box::pin(
        response
            .bytes_stream()
            .and_then(crate::traffic::received)
            .map_err(io::Error::other),
    ));
    s.store
        .put_verified(reader, entry.size, &entry.sha256)
        .await
        .map_err(|_| upstream("Unable to store index matching signed metadata"))?;
    Ok(())
}

// Used only on a blocking decoder thread. The bounded pipe backpressures
// the decoder while the storage layer reserves and commits actual bytes.
struct Pipe(DuplexStream);
impl io::Write for Pipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        tokio::runtime::Handle::current().block_on(self.0.write(bytes))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn decode(
    s: &Service,
    entry: &Entry,
    first: bool,
    plain: Option<&Entry>,
    limit: u64,
) -> ApiResult<StreamIndex> {
    let file = s
        .store
        .read(&entry.sha256, entry.size, None)
        .await?
        .reader
        .into_inner()
        .into_std()
        .await;
    let path = entry.path.clone();
    if first
        && let Some(target) = plain
        && target.sha256 != entry.sha256
        && !cached(s, target).await?
    {
        let (reader, writer) = tokio::io::duplex(256 << 10);
        let (decoded, stored) = tokio::join!(
            parse(move || stream_index(&path, file, Pipe(writer), limit, true)),
            s.store.put_verified(reader, target.size, &target.sha256),
        );
        let result = decoded?;
        stored.map_err(|_| upstream("Unable to store plain index matching signed checksum"))?;
        Ok(result)
    } else {
        parse(move || stream_index(&path, file, io::sink(), limit, first)).await
    }
}

// Reuse the previous verification only for unchanged paths. If any new
// path refers to an existing object, verify its bytes once in this attempt.
fn pool_tasks(files: &[Entry], mut prior: Vec<Entry>) -> Vec<(&Entry, bool)> {
    prior.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let mut previous = prior.into_iter().peekable();
    let mut slots = HashMap::new();
    let mut tasks: Vec<(&Entry, bool)> = Vec::new();
    for file in files {
        while previous.peek().is_some_and(|p| p.path < file.path) {
            previous.next();
        }
        let unchanged = previous.peek() == Some(file);
        let slot = slots.entry((&file.sha256, file.size)).or_insert_with(|| {
            tasks.push((file, unchanged));
            tasks.len() - 1
        });
        tasks[*slot].1 &= unchanged;
    }
    tasks
}

async fn ensure(s: &Service, input: &SourceInput, file: &Entry, unchanged: bool) -> ApiResult<()> {
    if unchanged && s.store.check_present(&file.sha256, file.size).await? {
        return Ok(());
    }
    s.remote.ensure(&s.store, file, Some(&input.url)).await
}

pub(super) async fn mirror(s: &Service, input: &SourceInput, files: &[Entry]) -> ApiResult<()> {
    let prior = if input.config.version > 0 {
        let name = input.name.clone();
        let version = input.config.version;
        s.query(move |db| db.source_files(&name, version)).await?
    } else {
        Vec::new()
    };
    // Wait for each bounded batch to finish so completed transfers remain
    // durable even if a sibling needs a retry.
    for batch in pool_tasks(files, prior).chunks(4) {
        let pending = batch
            .iter()
            .map(|&(file, same)| ensure(s, input, file, same));
        for result in futures_util::future::join_all(pending).await {
            result?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_paths_force_verification_and_aliases_share_work() {
        let entry = |path: &str, digest: &str| Entry {
            path: path.to_owned(),
            size: 1,
            sha256: digest.repeat(64),
        };
        let old = vec![
            entry("d", "4"),
            entry("a", "1"),
            entry("b", "2"),
            entry("c", "3"),
        ];
        let new = vec![
            entry("a", "1"),
            entry("b", "2"),
            entry("d", "5"),
            entry("e", "2"),
        ];
        let tasks = pool_tasks(&new, old);
        assert_eq!(
            tasks,
            vec![(&new[0], true), (&new[1], false), (&new[2], false)]
        );
        assert!(pool_tasks(&new, Vec::new()).iter().all(|(_, same)| !same));
    }
}
