// SPDX-License-Identifier: AGPL-3.0-only
//! Resolve source sets before staging a publication. An omitted file may
//! already exist at the pinned base. Never look up a moving head here.
use crate::args::Upload;
use crate::display::{DisplayRows, print};
use crate::http::{Api, Error, Result, file_path, read};
use crate::transfer::{MAX_UPLOAD, describe};
use pkgpod_model::{
    Entry, Snapshot,
    dsc::{self, Descriptor},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::{Path, PathBuf},
};
use tokio::{
    fs::{self, File},
    io::AsyncReadExt,
};

async fn descriptor(path: &Path, dir: &str) -> Result<(Descriptor, Vec<u8>)> {
    let metadata = fs::metadata(path)
        .await
        .map_err(|e| Error::input(format!("{}: {e}", path.display())))?;
    if !metadata.is_file() || metadata.len() > dsc::MAX_DSC as u64 {
        return Err(Error::input(
            "Expected a regular .dsc file of at most 1 MiB",
        ));
    }
    let file = File::open(path).await?;
    let mut data = Vec::new();
    file.take(dsc::MAX_DSC as u64 + 1)
        .read_to_end(&mut data)
        .await?;
    let body =
        std::str::from_utf8(&data).map_err(|_| Error::input("Expected a UTF-8 .dsc file"))?;
    let source =
        dsc::parse(body, dir).map_err(|e| Error::input(format!("{}: {e}", path.display())))?;
    Ok((source, data))
}

// Use the parsed bytes, a disposable home and the operator's public keys.
// Never consult the local user's keyring or fetch signing keys.
fn verify(data: &[u8], ring: &Path) -> Result<String> {
    let home = tempfile::tempdir()?;
    let document = home.path().join("source.dsc");
    let keys = home.path().join("keys.gpg");
    std::fs::write(&document, data)?;
    std::fs::copy(ring, &keys)?;
    let result = std::process::Command::new("gpg")
        .args(["--no-options", "--batch", "--no-autostart", "--homedir"])
        .arg(home.path())
        .args([
            "--no-auto-key-import",
            "--no-auto-key-retrieve",
            "--no-default-keyring",
            "--keyring",
        ])
        .arg(keys)
        .args(["--status-fd", "1", "--verify"])
        .arg(document)
        .output()
        .map_err(|e| Error::input(format!("Cannot run gpg to verify the descriptor: {e}")))?;
    let status = String::from_utf8_lossy(&result.stdout);
    let signer = status
        .lines()
        .filter_map(|line| line.strip_prefix("[GNUPG:] VALIDSIG "))
        .find_map(|line| line.split_whitespace().next());
    if result.status.success()
        && let Some(id) = signer
        && matches!(id.len(), 40 | 64)
        && id.bytes().all(|b| b.is_ascii_hexdigit())
        && !status.lines().any(|row| {
            matches!(
                row.split_whitespace().nth(1),
                Some("EXPKEYSIG" | "EXPSIG" | "REVKEYSIG")
            )
        })
    {
        return Ok(id.to_owned());
    }
    Err(Error::input(
        "GnuPG could not verify the .dsc signature with the supplied public keyring",
    ))
}

#[derive(serde::Serialize)]
struct Description {
    source: String,
    version: String,
    clear_signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_signer: Option<String>,
    files: Vec<Entry>,
}

impl DisplayRows for Description {
    fn header(&self) -> String {
        let signature = match &self.verified_signer {
            Some(id) => format!("signature verified with {id}"),
            None if self.clear_signed => "clear-signed, signature not verified".into(),
            None => "unsigned".into(),
        };
        format!(
            "{} {} ({signature})\nSIZE\tSHA256\tFILE",
            self.source, self.version
        )
    }

    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for entry in &self.files {
            writeln!(out, "{}\t{}\t{}", entry.size, entry.sha256, entry.path)?;
        }
        Ok(())
    }
}

pub(crate) async fn inspect(path: &Path, keyring: Option<&Path>, json: bool) -> Result<()> {
    let (info, data) = descriptor(path, "").await?;
    let verified_signer = if let Some(keys) = keyring {
        if !info.clear_signed {
            return Err(Error::input(
                "Expected a clear-signed .dsc for verification",
            ));
        }
        Some(verify(&data, keys)?)
    } else {
        None
    };
    print(
        &Description {
            source: info.source,
            version: info.version,
            clear_signed: info.clear_signed,
            verified_signer,
            files: info.sums.into_values().collect(),
        },
        json,
    )
}

pub(crate) async fn collect(
    api: &Api,
    repo: &str,
    base: u64,
    uploads: &mut Vec<Upload>,
    deletes: &[String],
) -> Result<BTreeMap<String, Entry>> {
    let mut expected = BTreeMap::new();
    let mut extra = BTreeMap::<String, PathBuf>::new();
    let mut prior = None;
    for upload in uploads.iter().filter(|u| u.path.ends_with(".dsc")) {
        let dir = upload.path.rsplit_once('/').map_or("", |(d, _)| d);
        let (info, data) = descriptor(&upload.local, dir).await?;
        let entry = Entry {
            path: upload.path.clone(),
            sha256: hex::encode(Sha256::digest(&data)),
            size: data.len() as u64,
        };
        expected.insert(entry.path.clone(), entry);
        for (name, part) in info.sums {
            let path = &part.path;
            file_path(path)?;
            if deletes.contains(path) {
                return Err(Error::input(format!("Cannot delete source input {path}")));
            }
            if let Some(existing) = expected.get(path) {
                if existing != &part {
                    return Err(Error::input(format!(
                        "Conflicting source checksums for {path}"
                    )));
                }
                continue;
            }
            if Path::new(&name).file_name() != Some(name.as_ref()) {
                return Err(Error::input(format!("Expected a local filename: {name}")));
            }
            let explicit = uploads.iter().find(|u| u.path == *path);
            let local =
                explicit.map_or_else(|| upload.local.with_file_name(&name), |u| u.local.clone());
            let metadata = match fs::symlink_metadata(&local).await {
                Ok(info) => info,
                Err(e) if e.kind() == io::ErrorKind::NotFound && explicit.is_none() && base > 0 => {
                    if prior.is_none() {
                        let snapshot: Snapshot = read(
                            api.client
                                .get(api.repo(repo, "files")?)
                                .query(&[("version", base)]),
                        )
                        .await?;
                        if snapshot.version != base {
                            return Err(Error::protocol("Unexpected source base version"));
                        }
                        prior = Some(snapshot);
                    }
                    if prior.as_ref().is_some_and(|s| s.files.contains(&part)) {
                        expected.insert(path.clone(), part);
                        continue;
                    }
                    return Err(Error::input(format!(
                        "Missing {path} beside the descriptor or in version {base}"
                    )));
                }
                Err(e) => return Err(Error::input(format!("{}: {e}", local.display()))),
            };
            if !metadata.is_file() || part.size > MAX_UPLOAD || metadata.len() != part.size {
                return Err(Error::input(format!(
                    "Expected a regular source file {path} with the declared size"
                )));
            }
            let mut file = File::open(&local).await?;
            if describe(&mut file, part.size).await?.sha256 != part.sha256 {
                return Err(Error::input(format!("Source SHA256 differs for {path}")));
            }
            if explicit.is_none() {
                if uploads.len() + extra.len() + deletes.len() >= 1000 {
                    return Err(Error::input(
                        "publish accepts up to 1000 changes including source archives",
                    ));
                }
                extra.insert(path.clone(), local);
            }
            expected.insert(path.clone(), part);
        }
    }
    uploads.extend(
        extra
            .into_iter()
            .map(|(path, local)| Upload { path, local }),
    );
    Ok(expected)
}
