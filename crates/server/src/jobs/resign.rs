// SPDX-License-Identifier: AGPL-3.0-only

//! Re-signed deb mirrors: the received tree stays as the upstream has it
//! (its signature was checked by the sync), and the Release files are
//! served signed with our key instead. Signatures are made when first
//! asked for and kept by the Release text and the keys' fingerprints, so
//! a sync that switches a dist, or a change of key, is followed with no
//! step of its own and no window where the upstream's signature shows.
//! During a rotation of the key both keys sign, and `key.asc` has both.
//!
//! A hosted repository's versions at their snapshot addresses (a
//! label's, a number's, a time's) are signed so too: the Release a
//! version holds, without its `Valid-Until` (a snapshot does not
//! expire), signed by the repository's key as it is now, so that a key
//! rotated since is followed and no old key is needed. So are a
//! re-signed mirror's versions (one that keeps its syncs): the
//! upstream's Release its version holds, checked against the keyring.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pkgpod_base::Digest;
use pkgpod_engine::Signer;

use crate::auth::keys::Keys;
use crate::{Error, Result};

/// A dist's Release files as served.
pub struct Signed {
    pub release: Vec<u8>,
    pub inrelease: Vec<u8>,
    pub gpg: Vec<u8>,
}

/// Signatures and public keys made so far. A signature is kept by what
/// it was made for (a mirror's dist directory, with the digests of its
/// keyring and files; none for a stored Release, with its text's) and
/// the fingerprints of the keys that made it.
#[derive(Default)]
pub struct Resigner {
    signed: Mutex<HashMap<(PathBuf, String, String), Arc<Signed>>>,
    public: Mutex<HashMap<String, Arc<Vec<u8>>>>,
}

/// Entries kept before the cache starts over (a few per dist and key).
const KEEP: usize = 512;

/// A dist's InRelease, Release and Release.gpg, those there.
pub type ReleaseFiles<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, Option<&'a [u8]>);

/// The names served from a re-signed dist instead of the tree's.
pub fn replaced(name: &str) -> bool {
    matches!(name, "InRelease" | "Release" | "Release.gpg")
}

impl Resigner {
    /// The Release files of the dist in `dir`, checked against `keyring`
    /// (the upstream's, armored) and signed with `key`; `None` when the
    /// dist has none. What lies in the tree is checked again here, not
    /// trusted: it may have been received before the keyring was set.
    pub fn dist(
        &self,
        keys: &Keys,
        key: Option<&str>,
        keyring: &str,
        dir: &Path,
    ) -> Result<Option<Arc<Signed>>> {
        let read = |name: &str| match std::fs::read(dir.join(name)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Invalid(format!("{}/{name}: {e}", dir.display()))),
        };
        let (inrelease, release, gpg) =
            (read("InRelease")?, read("Release")?, read("Release.gpg")?);
        if inrelease.is_none() && release.is_none() {
            return Ok(None);
        }
        let fpr = Some(keys.fingerprints(key).join(","))
            .filter(|f| !f.is_empty())
            .ok_or_else(|| Error::Invalid("no signing key: add one, or turn resign off".into()))?;
        let mut h = Digest::of(keyring.as_bytes()).hex();
        for b in [&inrelease, &release, &gpg] {
            h.push(':');
            h.push_str(
                &b.as_deref()
                    .map(|b| Digest::of(b).hex())
                    .unwrap_or_default(),
            );
        }
        let k = (dir.to_path_buf(), h, fpr);
        // Held while checking and signing, so parallel clients after a
        // sync do it once.
        let mut m = self.signed.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = m.get(&k) {
            return Ok(Some(s.clone()));
        }
        let where_ = dir.display().to_string();
        let files = (inrelease.as_deref(), release.as_deref(), gpg.as_deref());
        let text = upstream_release(keyring, files, &where_)?;
        let inrelease = keys.clearsign_all(key, &text)?;
        let gpg = keys.detach_sign_all(key, &text)?;
        let s = Arc::new(Signed {
            release: text,
            inrelease,
            gpg,
        });
        if m.len() >= KEEP {
            m.clear();
        }
        m.insert(k, s.clone());
        Ok(Some(s))
    }

    /// The Release files of a dist of a hosted repository's version at a
    /// snapshot address, from the `release` the version holds: without
    /// its `Valid-Until`, its `Signed-By` naming the keys that sign now
    /// (during a rotation, as a version published now would), signed
    /// with `key` as it is now ([`snapshot_release`]).
    pub fn snapshot(&self, keys: &Keys, key: Option<&str>, release: &[u8]) -> Result<Arc<Signed>> {
        let fprs = keys.fingerprints(key);
        let fpr = Some(fprs.join(","))
            .filter(|f| !f.is_empty())
            .ok_or_else(|| Error::Invalid("no signing key".into()))?;
        let k = (PathBuf::new(), Digest::of(release).hex(), fpr);
        let mut m = self.signed.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = m.get(&k) {
            return Ok(s.clone());
        }
        let signed_by = if fprs.len() > 1 { fprs } else { Vec::new() };
        let text = snapshot_release(release, &signed_by);
        let inrelease = keys.clearsign_all(key, &text)?;
        let gpg = keys.detach_sign_all(key, &text)?;
        let s = Arc::new(Signed {
            release: text,
            inrelease,
            gpg,
        });
        if m.len() >= KEEP {
            m.clear();
        }
        m.insert(k, s.clone());
        Ok(s)
    }

    /// The Release files of a dist of a re-signed mirror's version at a
    /// snapshot address, from the upstream's the version holds
    /// (`files`: its InRelease, Release and Release.gpg, those there),
    /// checked against `keyring` as the tree's are (a version may have
    /// been made before the keyring was set): without its `Valid-Until`,
    /// signed with `key` as it is now, as a hosted version's are
    /// ([`Resigner::snapshot`]). `None` where the dist has none; `what`
    /// names it in an error.
    pub fn mirror_snapshot(
        &self,
        keys: &Keys,
        key: Option<&str>,
        keyring: &str,
        files: ReleaseFiles<'_>,
        what: &str,
    ) -> Result<Option<Arc<Signed>>> {
        if files.0.is_none() && files.1.is_none() {
            return Ok(None);
        }
        let fprs = keys.fingerprints(key);
        let fpr = Some(fprs.join(","))
            .filter(|f| !f.is_empty())
            .ok_or_else(|| Error::Invalid("no signing key: add one, or turn resign off".into()))?;
        let mut h = Digest::of(keyring.as_bytes()).hex();
        for b in [files.0, files.1, files.2] {
            h.push(':');
            h.push_str(&b.map(|b| Digest::of(b).hex()).unwrap_or_default());
        }
        // Apart from the dists of trees, whose keys are their paths.
        let k = (PathBuf::from("@snapshot"), h, fpr);
        let mut m = self.signed.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = m.get(&k) {
            return Ok(Some(s.clone()));
        }
        let text = upstream_release(keyring, files, what)?;
        let signed_by = if fprs.len() > 1 { fprs } else { Vec::new() };
        let text = snapshot_release(&text, &signed_by);
        let inrelease = keys.clearsign_all(key, &text)?;
        let gpg = keys.detach_sign_all(key, &text)?;
        let s = Arc::new(Signed {
            release: text,
            inrelease,
            gpg,
        });
        if m.len() >= KEEP {
            m.clear();
        }
        m.insert(k, s.clone());
        Ok(Some(s))
    }

    /// The armored public keys clients trust.
    pub fn public_key(&self, keys: &Keys, key: Option<&str>) -> Result<Arc<Vec<u8>>> {
        let fpr = Some(keys.fingerprints(key).join(","))
            .filter(|f| !f.is_empty())
            .ok_or_else(|| Error::Invalid("no signing key".into()))?;
        let mut m = self.public.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = m.get(&fpr) {
            return Ok(p.clone());
        }
        let p = Arc::new(keys.public_keys(key)?);
        m.insert(fpr, p.clone());
        Ok(p)
    }
}

/// The Release text of an upstream's dist (`files`: its InRelease,
/// Release and Release.gpg, those there), its signature checked against
/// `keyring` (armored); `what` names the dist in an error.
fn upstream_release(keyring: &str, files: ReleaseFiles<'_>, what: &str) -> Result<Vec<u8>> {
    let kr = pkgpod_deb::verify::Keyring::from_bytes(keyring.trim().as_bytes())
        .map_err(|e| Error::Invalid(format!("keyring: {e}")))?;
    let bad = |e: pkgpod_deb::Error| {
        Error::Invalid(format!(
            "{what}: the upstream's signature does not check: {e}"
        ))
    };
    Ok(match files {
        (Some(ir), _, _) => pkgpod_deb::verify::verify_inrelease(&kr, ir)
            .map_err(bad)?
            .into_bytes(),
        (None, Some(r), Some(g)) => {
            pkgpod_deb::verify::verify_detached(&kr, r, g).map_err(bad)?;
            r.to_vec()
        }
        _ => {
            return Err(Error::Invalid(format!(
                "{what}: Release without a signature"
            )));
        }
    })
}

/// A dist's Release text as a snapshot address serves it: without its
/// `Valid-Until` line, and with `Signed-By` naming `signed_by` (none
/// where it is empty) in place of the one it had, where a version
/// published now has it (before `Architectures`, else before the first
/// table of hashes, else last); the rest as it is, byte for byte. Both
/// fields are one line each.
pub fn snapshot_release(text: &[u8], signed_by: &[String]) -> Vec<u8> {
    let field = |l: &[u8], name: &str| {
        l.len() > name.len()
            && l[..name.len()].eq_ignore_ascii_case(name.as_bytes())
            && l[name.len()] == b':'
    };
    let before = ["Architectures", "MD5Sum", "SHA1", "SHA256", "SHA512"];
    let line = format!("Signed-By: {}\n", signed_by.join(","));
    let mut put = signed_by.is_empty();
    let mut out = Vec::with_capacity(text.len() + line.len());
    for l in text.split_inclusive(|b| *b == b'\n') {
        if field(l, "Valid-Until") || field(l, "Signed-By") {
            continue;
        }
        if !put && before.iter().any(|f| field(l, f)) {
            out.extend_from_slice(line.as_bytes());
            put = true;
        }
        out.extend_from_slice(l);
    }
    if !put {
        if out.last().is_some_and(|b| *b != b'\n') {
            out.push(b'\n');
        }
        out.extend_from_slice(line.as_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A snapshot's Release loses its Valid-Until and names the keys that
    /// sign now, where a version published now would; the rest stays.
    #[test]
    fn snapshot_release_drops_valid_until() {
        let text = "Origin: acme\nSuite: noble\nDate: Fri, 04 Dec 2026 00:00:00 UTC\n\
                    Valid-Until: Fri, 11 Dec 2026 00:00:00 UTC\nAcquire-By-Hash: yes\n\
                    Signed-By: AAAA,BBBB\nArchitectures: amd64\nComponents: main\n\
                    SHA256:\n 0123 10 main/binary-amd64/Packages\n";
        let none = String::from_utf8(snapshot_release(text.as_bytes(), &[])).unwrap();
        assert_eq!(
            none,
            "Origin: acme\nSuite: noble\nDate: Fri, 04 Dec 2026 00:00:00 UTC\n\
             Acquire-By-Hash: yes\nArchitectures: amd64\nComponents: main\n\
             SHA256:\n 0123 10 main/binary-amd64/Packages\n"
        );
        let two = ["CCCC".to_string(), "DDDD".to_string()];
        let both = String::from_utf8(snapshot_release(text.as_bytes(), &two)).unwrap();
        assert_eq!(
            both,
            none.replace("Architectures:", "Signed-By: CCCC,DDDD\nArchitectures:")
        );
        // Without Architectures, before the first table; else last.
        let short = "Suite: noble\nMD5Sum:\n 0123 10 Packages\n";
        let got = String::from_utf8(snapshot_release(short.as_bytes(), &two)).unwrap();
        assert_eq!(
            got,
            "Suite: noble\nSigned-By: CCCC,DDDD\nMD5Sum:\n 0123 10 Packages\n"
        );
        let bare = String::from_utf8(snapshot_release(b"Suite: noble", &two)).unwrap();
        assert_eq!(bare, "Suite: noble\nSigned-By: CCCC,DDDD\n");
    }
}
