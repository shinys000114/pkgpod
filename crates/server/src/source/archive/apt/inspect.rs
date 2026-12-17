// SPDX-License-Identifier: AGPL-3.0-only
//! Size a proposed source from one local, signed representation per index.
//! This never opens the running catalog or fetches a package.
use super::super::{MAX_MOUNTED_BYTES, MAX_MOUNTED_PATH};
use super::{
    AptBudget, EXPANSION, MANIFEST, MAX_FILES, MAX_POOL_BYTES, select, stream_index,
    verified_release,
};
use pkgpod_model::{AptSelection, Entry, MAX_FILE_BYTES};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(clap::Args)]
pub struct InspectApt {
    /// Local snapshot containing dists/. No pool/ directory is required.
    #[arg(long)]
    tree: PathBuf,
    /// One independently trusted ASCII-armored public certificate.
    #[arg(long)]
    key_armor: PathBuf,
    /// Include a suite. Repeat for additional suites in the same source.
    #[arg(long, required = true, value_name = "SUITE:COMPONENTS:ARCHES")]
    apt_selection: Vec<AptSelection>,
    /// Account for this public path prefix when sizing the catalog.
    #[arg(long, default_value = "")]
    prefix: String,
}

#[derive(Serialize, Default)]
struct Report {
    fingerprint: String,
    suites: Vec<Suite>,
    targets: usize,
    declared_index_bytes: u64,
    projected_expanded_bytes: u64,
    files: usize,
    logical_bytes: u64,
    distinct_objects: usize,
    object_bytes: u64,
    largest_file_bytes: u64,
    limit_exceeded: Vec<&'static str>,
}

#[derive(Serialize)]
struct Suite {
    suite: String,
    targets: usize,
    additional_files: usize,
    additional_bytes: u64,
}

fn open(root: &Path, name: &str) -> Result<Option<File>, String> {
    let path = match root.join(name).canonicalize() {
        Ok(path) => path,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{name}: {e}")),
    };
    if !path.starts_with(root) || !path.is_file() {
        return Err(format!("Expected a regular file in this snapshot: {name}"));
    }
    File::open(path)
        .map(Some)
        .map_err(|e| format!("{name}: {e}"))
}

fn small(file: File, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("Local metadata exceeds size limit".into());
    }
    Ok(bytes)
}

fn index(
    root: &Path,
    base: &str,
    group: &str,
    variants: &mut [Entry],
    budget: &mut AptBudget,
) -> Result<Vec<Entry>, String> {
    // Prefer one compact signed representation. The online importer also
    // verifies agreement between every compression variant it serves.
    variants.sort_by_key(|e| e.size);
    let plain = variants
        .iter()
        .find(|e| e.path.ends_with("/Packages") || e.path.ends_with("/Sources"));
    let representations = (variants.len() - usize::from(plain.is_some())).max(1) as u64;
    for entry in variants.iter() {
        let path = format!("{base}/{}", entry.path);
        let alias = format!("{base}/{group}/by-hash/SHA256/{}", entry.sha256);
        let mut file = match open(root, &path)? {
            Some(f) => f,
            None => match open(root, &alias)? {
                Some(f) => f,
                None => continue,
            },
        };
        let mut digest = Sha256::new();
        let mut buf = [0; 65536];
        let mut count = 0;
        let mut reader = (&mut file).take(entry.size + 1);
        loop {
            let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            count += n as u64;
            digest.update(&buf[..n]);
        }
        if count != entry.size || hex::encode(digest.finalize()) != entry.sha256 {
            return Err(format!("Index does not match signed metadata: {path}"));
        }
        file.rewind().map_err(|e| e.to_string())?;
        let decoded = stream_index(
            &entry.path,
            file.take(entry.size),
            io::sink(),
            (EXPANSION - budget.expanded) / representations,
            true,
        )?;
        if plain.is_some_and(|p| p.size != decoded.size || p.sha256 != decoded.sha256) {
            return Err(format!("Plain index checksum mismatch: {path}"));
        }
        budget.expanded += decoded.size * representations;
        return Ok(decoded.files);
    }
    Err(format!("No local index for {base}/{group}"))
}

impl InspectApt {
    fn inspect(self) -> Result<Report, String> {
        let root = self.tree.canonicalize().map_err(|e| e.to_string())?;
        let key = File::open(self.key_armor).map_err(|e| e.to_string())?;
        let key = String::from_utf8(small(key, 256 << 10)?).map_err(|e| e.to_string())?;
        let prefix = if self.prefix.is_empty() {
            0
        } else if pkgpod_model::valid_path(&self.prefix) {
            self.prefix.len() + 1
        } else {
            return Err("Invalid distribution prefix".into());
        };
        let mut report = Report::default();
        let mut budget = AptBudget::default();
        let mut names = HashSet::new();
        // Fixed-size keys bound memory even when a plan exceeds the live
        // file limit. Keep counting so operators can size a smaller selection.
        let mut paths = HashMap::new();
        let mut objects = HashMap::new();
        let mut longest = 0;
        if self.apt_selection.len() > 128 {
            return Err("Choose up to 128 suites".into());
        }
        for s in self.apt_selection {
            if !names.insert(s.suite.clone()) {
                return Err("Repeated suite".into());
            }
            let base = format!("dists/{}", s.suite);
            let mut read = |name: &str, limit| {
                let data = open(&root, &format!("{base}/{name}"))?
                    .map(|file| small(file, limit))
                    .transpose()?;
                if let Some(bytes) = &data {
                    budget.release(bytes).map_err(|e| e.2)?;
                }
                Ok::<_, String>(data)
            };
            let inline = read("InRelease", MANIFEST)?;
            let detached = match read("Release.gpg", 256 << 10)? {
                Some(sig) => Some((read("Release", MANIFEST)?.ok_or("Missing Release")?, sig)),
                None => None,
            };
            let signed = verified_release(&key, &s.suite, inline, detached)
                .map_err(|e| format!("{}: {e}", s.suite))?;
            if !report.fingerprint.is_empty() && report.fingerprint != signed.fingerprint {
                return Err("Selected APT releases have different signers".into());
            }
            report.fingerprint = signed.fingerprint;
            let groups = select(signed.indexes, &s.components, &s.architectures, &mut budget)
                .map_err(|e| format!("{}: {}", s.suite, e.2))?;
            let targets = groups.len();
            let (before, bytes) = (paths.len(), report.logical_bytes);
            for (group, mut variants) in groups {
                for file in index(&root, &base, &group, &mut variants, &mut budget)? {
                    let path: [u8; 32] = Sha256::digest(file.path.as_bytes()).into();
                    let mut hash = [0u8; 32];
                    hex::decode_to_slice(&file.sha256, &mut hash).map_err(|e| e.to_string())?;
                    if let Some(prior) = paths.insert(path, (hash, file.size)) {
                        if prior != (hash, file.size) {
                            return Err(format!("Conflicting pool path: {}", file.path));
                        }
                        continue;
                    }
                    if paths.len() > 2 * MAX_FILES {
                        return Err("Inspect at most two million paths per invocation".into());
                    }
                    longest = longest.max(file.path.len());
                    budget.paths += file.path.len();
                    report.logical_bytes = report
                        .logical_bytes
                        .checked_add(file.size)
                        .ok_or("Size overflow")?;
                    report.largest_file_bytes = report.largest_file_bytes.max(file.size);
                    match objects.insert(hash, file.size) {
                        Some(n) if n != file.size => {
                            return Err("Inconsistent size for package digest".into());
                        }
                        None => report.object_bytes += file.size,
                        _ => (),
                    }
                }
            }
            report.suites.push(Suite {
                suite: s.suite,
                targets,
                additional_files: paths.len() - before,
                additional_bytes: report.logical_bytes - bytes,
            });
        }
        report.files = paths.len();
        report.distinct_objects = objects.len();
        report.targets = budget.targets;
        report.declared_index_bytes = budget.indexes;
        report.projected_expanded_bytes = budget.expanded;
        for (over, name) in [
            (report.files > MAX_FILES, "file_count"),
            (report.largest_file_bytes > MAX_FILE_BYTES, "object_size"),
            (budget.paths > MAX_POOL_BYTES, "pool_paths"),
            (
                budget.paths + prefix * report.files > MAX_MOUNTED_BYTES
                    || longest + prefix > MAX_MOUNTED_PATH,
                "mounted_paths",
            ),
        ] {
            if over {
                report.limit_exceeded.push(name);
            }
        }
        Ok(report)
    }

    pub fn run(self, json: bool) -> ExitCode {
        match self.inspect() {
            Ok(report) => {
                if json {
                    println!("{}", serde_json::json!(report));
                } else {
                    println!(
                        "{} suites, {} targets, {} files, {} logical bytes, {} unique object bytes",
                        report.suites.len(),
                        report.targets,
                        report.files,
                        report.logical_bytes,
                        report.object_bytes
                    );
                    for name in &report.limit_exceeded {
                        eprintln!("Exceeded {name}");
                    }
                }
                if report.limit_exceeded.is_empty() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(3)
                }
            }
            Err(message) => {
                if json {
                    eprintln!(
                        "{}",
                        serde_json::json!({"code":"inspection_failed","message":message})
                    );
                } else {
                    eprintln!("pkgpod: {message}");
                }
                ExitCode::FAILURE
            }
        }
    }
}
