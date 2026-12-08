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
//! upstream's Release its version holds, checked against the keyring as
//! the version was made (`checked_releases()`, recorded with it), so
//! that a keyring changed since (the upstream's key rotated, the old
//! one dropped) still serves the syncs kept; one not recorded so is
//! checked against the keyring as it is now.
//!
//! A re-signed Release names what we sign it with, not the upstream: its
//! `Signed-By` (the keys that sign the next one) is ours during a
//! rotation and none otherwise, as a hosted one's; and a mirror that
//! keeps its syncs, with an address, names where its snapshots are
//! (`Snapshots:`, [`pkgpod_deb::format::mirror_snapshots`]) in place of
//! the upstream's, where the Release has an Origin or a Label (apt reads
//! the field only then).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use pkgpod_base::Digest;
use pkgpod_deb::sign::{PgpKey, Signer as _};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Objects, RepoInfo};

use crate::auth::keys::Keys;
use crate::{Error, Result};

/// A dist's Release files as served.
pub struct Signed {
    pub release: Vec<u8>,
    pub inrelease: Vec<u8>,
    pub gpg: Vec<u8>,
}

/// What a signature is kept by: what it was made for (a mirror's dist
/// directory, with the digests of its keyring and files; none for a
/// stored Release, with its text's) and the fingerprints of the keys
/// that made it.
type Made = (PathBuf, String, String);

/// One kept signature: empty while it is made, or where making it
/// failed (it is made again at the next request).
type Slot = Arc<Mutex<Option<Arc<Signed>>>>;

/// The kept signatures, each with when it was last used (a count of
/// uses), the least recently used going first when [`KEEP`] are kept.
#[derive(Default)]
struct Kept {
    slots: HashMap<Made, (u64, Slot)>,
    uses: u64,
}

/// Signatures made so far, kept by what each was made for and the keys
/// that made it, and the repositories whose failure to sign was logged.
/// The public keys are not kept: a key imported again under its
/// fingerprint (its expiry extended, new self-signatures) is served as
/// it is now.
#[derive(Default)]
pub struct Resigner {
    signed: Mutex<Kept>,
    warned: Mutex<HashSet<String>>,
}

/// Signatures kept at most (a few per dist and key).
const KEEP: usize = 512;

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The keys that sign for `key` now, read once, and their fingerprints
/// joined (what a signature is kept by): both come of one reading, so a
/// signature is never kept as the two keys' that one made.
fn signers_now(keys: &Keys, key: Option<&str>) -> Result<(Vec<Arc<PgpKey>>, String)> {
    let s = keys.signers(key)?;
    let fpr = pkgpod_deb::sign::fingerprints(&s).join(",");
    Ok((s, fpr))
}

/// `text` clearsigned and signed (detached) by each of `signers`.
fn signed_by(signers: &[Arc<PgpKey>], text: Vec<u8>) -> Result<Signed> {
    let sign = |e: pkgpod_deb::Error| Error::Engine(pkgpod_engine::Error::from(e));
    Ok(Signed {
        inrelease: signers.clearsign(&text).map_err(sign)?,
        gpg: signers.detach_sign(&text).map_err(sign)?,
        release: text,
    })
}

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
    /// Its `Signed-By` is ours, and so is its `Snapshots:`, `snapshots`
    /// where it is some and the Release has an Origin or a Label.
    pub fn dist(
        &self,
        keys: &Keys,
        key: Option<&str>,
        keyring: &str,
        dir: &Path,
        snapshots: Option<&str>,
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
        let (signers, fpr) = signers_now(keys, key)?;
        let mut h = Digest::of(keyring.as_bytes()).hex();
        for b in [&inrelease, &release, &gpg] {
            h.push(':');
            h.push_str(
                &b.as_deref()
                    .map(|b| Digest::of(b).hex())
                    .unwrap_or_default(),
            );
        }
        h.push(':');
        h.push_str(snapshots.unwrap_or_default());
        let k = (dir.to_path_buf(), h, fpr);
        let s = self.kept(k, || {
            let where_ = dir.display().to_string();
            let files = (inrelease.as_deref(), release.as_deref(), gpg.as_deref());
            let text = upstream_release(keyring, files, &where_)?;
            let ours = Ours {
                valid_until: true,
                signed_by: &named(&signers),
                upstream: true,
                snapshots,
            };
            signed_by(&signers, restamped(&text, &ours))
        })?;
        Ok(Some(s))
    }

    /// The signature kept for `k`, else the one `make` makes, then kept.
    /// The cache's lock is held only to find or add the entry, and the
    /// entry's own while it is made: parallel clients after a sync make
    /// it once, and a signature of another dist or key is not held up
    /// meanwhile. Where [`KEEP`] are kept the least recently used goes.
    fn kept(&self, k: Made, make: impl FnOnce() -> Result<Signed>) -> Result<Arc<Signed>> {
        let slot = {
            let mut c = held(&self.signed);
            c.uses += 1;
            let now = c.uses;
            if let Some((used, slot)) = c.slots.get_mut(&k) {
                *used = now;
                slot.clone()
            } else {
                if c.slots.len() >= KEEP
                    && let Some(old) = c
                        .slots
                        .iter()
                        .min_by_key(|(_, (used, _))| *used)
                        .map(|(k, _)| k.clone())
                {
                    c.slots.remove(&old);
                }
                let slot = Slot::default();
                c.slots.insert(k, (now, slot.clone()));
                slot
            }
        };
        let mut s = held(&slot);
        if let Some(made) = &*s {
            return Ok(made.clone());
        }
        let made = Arc::new(make()?);
        *s = Some(made.clone());
        Ok(made)
    }

    /// Whether a failure to sign what repository `repo` serves is to be
    /// logged: the first since it last signed, not every request's.
    pub fn warn_once(&self, repo: &str) -> bool {
        held(&self.warned).insert(repo.to_string())
    }

    /// Repository `repo` signed again: its next failure is logged.
    pub fn signed_again(&self, repo: &str) {
        let mut w = held(&self.warned);
        if !w.is_empty() {
            w.remove(repo);
        }
    }

    /// The Release files of a dist of a hosted repository's version at a
    /// snapshot address, from the `release` the version holds: without
    /// its `Valid-Until`, its `Signed-By` naming the keys that sign now
    /// (during a rotation, as a version published now would), signed
    /// with `key` as it is now ([`snapshot_release`]).
    pub fn snapshot(&self, keys: &Keys, key: Option<&str>, release: &[u8]) -> Result<Arc<Signed>> {
        let (signers, fpr) = signers_now(keys, key)?;
        let k = (PathBuf::new(), Digest::of(release).hex(), fpr);
        self.kept(k, || {
            let text = snapshot_release(release, &named(&signers));
            signed_by(&signers, text)
        })
    }

    /// The Release files of a dist of a re-signed mirror's version at a
    /// snapshot address, from the upstream's the version holds
    /// (`files`: its InRelease, Release and Release.gpg, those there):
    /// one the version recorded as checked as it was made (`checked`,
    /// by its sha256: the file its text is taken from, its InRelease
    /// where there is one, `checked_releases()`) is not checked again;
    /// another is checked against `keyring` as the tree's are (a version
    /// made before the keyring was set, or whose files did not check
    /// then). Without its `Valid-Until`, signed with `key` as it is now,
    /// as a hosted version's are ([`Resigner::snapshot`]), its
    /// `Snapshots:` `snapshots` where it is some, as the tree's
    /// ([`Resigner::dist`]). `None` where the dist has none; `what` names
    /// it in an error.
    #[allow(clippy::too_many_arguments)]
    pub fn mirror_snapshot(
        &self,
        keys: &Keys,
        key: Option<&str>,
        keyring: &str,
        files: ReleaseFiles<'_>,
        checked: &[Digest],
        what: &str,
        snapshots: Option<&str>,
    ) -> Result<Option<Arc<Signed>>> {
        if files.0.is_none() && files.1.is_none() {
            return Ok(None);
        }
        let (signers, fpr) = signers_now(keys, key)?;
        let sums = [files.0, files.1, files.2].map(|b| b.map(Digest::of));
        let trusted = sums[0].or(sums[1]).is_some_and(|d| checked.contains(&d));
        // Checked as it was made: whatever the keyring is now.
        let mut h = match trusted {
            true => "checked".to_string(),
            false => Digest::of(keyring.as_bytes()).hex(),
        };
        for d in sums {
            h.push(':');
            h.push_str(&d.map(|d| d.hex()).unwrap_or_default());
        }
        h.push(':');
        h.push_str(snapshots.unwrap_or_default());
        // Apart from the dists of trees, whose keys are their paths.
        let k = (PathBuf::from("@snapshot"), h, fpr);
        let s = self.kept(k, || {
            let text = match trusted {
                true => release_text(files, what)?,
                false => upstream_release(keyring, files, what)?,
            };
            let ours = Ours {
                valid_until: false,
                signed_by: &named(&signers),
                upstream: true,
                snapshots,
            };
            signed_by(&signers, restamped(&text, &ours))
        })?;
        Ok(Some(s))
    }

    /// The armored public keys clients trust, as the keys are now.
    pub fn public_key(&self, keys: &Keys, key: Option<&str>) -> Result<Vec<u8>> {
        let signers = keys.signers(key)?;
        pkgpod_deb::sign::armored_public_keys(&signers)
            .map_err(|e| Error::Engine(pkgpod_engine::Error::from(e)))
    }
}

/// What a Release signed by us names in `Signed-By`: the keys that sign
/// it during a rotation, none otherwise ([`restamped`]).
fn named(signers: &[Arc<PgpKey>]) -> Vec<String> {
    match signers {
        [_, _, ..] => pkgpod_deb::sign::fingerprints(signers),
        _ => Vec::new(),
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

/// The Release text of an upstream's dist (`files`: its InRelease,
/// Release and Release.gpg, those there) whose signature was checked
/// before ([`checked_releases`]): its InRelease's signed text, else its
/// Release; `what` names the dist in an error.
fn release_text(files: ReleaseFiles<'_>, what: &str) -> Result<Vec<u8>> {
    match files {
        (Some(ir), _, _) => pkgpod_deb::verify::inrelease_text_unverified(ir)
            .map(String::into_bytes)
            .map_err(|e| Error::Invalid(format!("{what}: {e}"))),
        (None, Some(r), _) => Ok(r.to_vec()),
        _ => Err(Error::Invalid(format!("{what}: no Release"))),
    }
}

/// The Release files of version tree `root` of re-signed deb mirror `r`
/// (its received tree as an ingest read it) that check against its
/// keyring as it is now, as the version is made: of each dist its
/// `dists` names (a link followed), the sha256 of the file its text is
/// taken from (its InRelease, else its Release, with Release.gpg), as
/// [`Resigner::mirror_snapshot`] takes them. A file is read from the
/// tree, else the store, as the version names it (its bytes checked
/// against its sha256). A dist whose files do not check is left out,
/// the log says so: its snapshot addresses check it against the
/// keyring as they are asked, as they would without the record.
pub(crate) fn checked_releases(
    r: &RepoInfo,
    objects: &Objects,
    root: &Digest,
    log: &dyn Fn(&str),
) -> Vec<Digest> {
    let keyring = r.setting_str("keyring");
    if keyring.trim().is_empty() {
        return Vec::new();
    }
    let (tree, store) = (r.tree_dir(), r.store());
    let read = |path: &str| -> Option<(Digest, Vec<u8>)> {
        let Ok(Some((at, Entry::Blob { sha256, .. }))) = objects.follow(root, path) else {
            return None;
        };
        let whole = |b: &Vec<u8>| Digest::of(b) == sha256;
        let bytes = std::fs::read(tree.join(&at))
            .ok()
            .filter(whole)
            .or_else(|| store.read(&sha256).ok().filter(whole))?;
        Some((sha256, bytes))
    };
    let mut out = Vec::new();
    for d in r.setting_list("dists") {
        let Ok(Some((dir, Entry::Dir { .. }))) = objects.follow(root, &format!("dists/{d}")) else {
            continue;
        };
        let [ir, rel, gpg] =
            ["InRelease", "Release", "Release.gpg"].map(|f| read(&format!("{dir}/{f}")));
        let Some((text, _)) = ir.as_ref().or(rel.as_ref()) else {
            continue;
        };
        let files = (bytes_of(&ir), bytes_of(&rel), bytes_of(&gpg));
        match upstream_release(keyring, files, &format!("dists/{d}")) {
            Ok(_) => out.push(*text),
            Err(e) => log(&format!(
                "versions: {e}: its snapshot addresses check it against the keyring as they are asked"
            )),
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The bytes of a file read with its sha256, if it was there.
fn bytes_of(f: &Option<(Digest, Vec<u8>)>) -> Option<&[u8]> {
    f.as_ref().map(|(_, b)| b.as_slice())
}

/// A dist's Release text as a snapshot address serves it: without its
/// `Valid-Until` line, and with `Signed-By` naming `signed_by` (none
/// where it is empty) in place of the one it had; the rest as it is,
/// byte for byte.
pub fn snapshot_release(text: &[u8], signed_by: &[String]) -> Vec<u8> {
    let ours = Ours {
        valid_until: false,
        signed_by,
        upstream: false,
        snapshots: None,
    };
    restamped(text, &ours)
}

/// What a Release text served signed by us has of ours ([`restamped`]).
struct Ours<'a> {
    /// Its `Valid-Until` kept (the current address's), or left out (a
    /// snapshot's, which does not expire).
    valid_until: bool,
    /// The keys `Signed-By` names: those that sign during a rotation,
    /// none otherwise ([`named`]).
    signed_by: &'a [String],
    /// The text is an upstream's (a re-signed mirror's): its own
    /// `Snapshots:` goes, ours or none in its place, as it names the
    /// upstream's snapshots, whose Release files our key does not sign.
    /// A hosted version's own stays where `snapshots` is none.
    upstream: bool,
    /// The `Snapshots:` field in place of the one it has (some: a
    /// mirror's, [`pkgpod_deb::format::mirror_snapshots`]).
    snapshots: Option<&'a str>,
}

/// A dist's Release `text` with `ours`: its `Signed-By` left out (an
/// upstream's names its keys, which sign none of ours), and `Valid-Until`
/// where `ours` says; `Snapshots:` and `Signed-By` put where a version
/// published now has them (before `Architectures`, else before the
/// first table of hashes, else last), the former only where the text
/// has an Origin or a Label, which apt reads it with (its own then left
/// out, as an upstream's always is); the rest as it is, byte for byte.
/// A field left out goes with its continuation lines.
fn restamped(text: &[u8], ours: &Ours) -> Vec<u8> {
    let field = |l: &[u8], name: &str| {
        l.len() > name.len()
            && l[..name.len()].eq_ignore_ascii_case(name.as_bytes())
            && l[name.len()] == b':'
    };
    let lines: Vec<&[u8]> = text.split_inclusive(|b| *b == b'\n').collect();
    let named = pkgpod_deb::format::release_named(text);
    let snapshots = ours.snapshots.filter(|_| named);
    let mut gone = vec!["Signed-By"];
    if !ours.valid_until {
        gone.push("Valid-Until");
    }
    if snapshots.is_some() || ours.upstream {
        gone.push("Snapshots");
    }
    let mut add = String::new();
    if let Some(s) = snapshots {
        add.push_str(&format!("Snapshots: {s}\n"));
    }
    if !ours.signed_by.is_empty() {
        add.push_str(&format!("Signed-By: {}\n", ours.signed_by.join(",")));
    }
    let before = ["Architectures", "MD5Sum", "SHA1", "SHA256", "SHA512"];
    let mut put = add.is_empty();
    let mut skipping = false;
    let mut out = Vec::with_capacity(text.len() + add.len());
    for l in lines {
        if l.starts_with(b" ") || l.starts_with(b"\t") {
            if !skipping {
                out.extend_from_slice(l);
            }
            continue;
        }
        skipping = gone.iter().any(|f| field(l, f));
        if skipping {
            continue;
        }
        if !put && before.iter().any(|f| field(l, f)) {
            out.extend_from_slice(add.as_bytes());
            put = true;
        }
        out.extend_from_slice(l);
    }
    if !put {
        if out.last().is_some_and(|b| *b != b'\n') {
            out.push(b'\n');
        }
        out.extend_from_slice(add.as_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn made(text: &str) -> Result<Signed> {
        Ok(Signed {
            release: text.as_bytes().to_vec(),
            inrelease: Vec::new(),
            gpg: Vec::new(),
        })
    }

    fn at(n: usize) -> Made {
        (PathBuf::new(), n.to_string(), "AAAA".into())
    }

    /// The signatures kept: once [`KEEP`] are, the least recently used
    /// goes, not every one; one that failed is made again; one being
    /// made holds up no other (each entry has its own lock).
    #[test]
    fn key_resigner_keeps_the_recently_used() {
        let r = Resigner::default();
        for n in 0..KEEP {
            r.kept(at(n), || made("first")).unwrap();
        }
        // Used again: kept when the next one comes.
        r.kept(at(0), || panic!("kept")).unwrap();
        r.kept(at(KEEP), || made("first")).unwrap();
        assert_eq!(held(&r.signed).slots.len(), KEEP);
        let again = |n: usize| {
            let mut made_again = false;
            r.kept(at(n), || {
                made_again = true;
                made("again")
            })
            .unwrap();
            made_again
        };
        assert!(!again(0) && !again(2) && !again(KEEP));
        assert!(again(1), "the least recently used went");
        let failed = r.kept(at(KEEP + 1), || Err(Error::Invalid("no key".into())));
        assert!(failed.is_err());
        assert!(again(KEEP + 1), "a failure is not kept");
        // One being made holds up no other.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|s| {
            let r = &r;
            let slow = s.spawn(move || {
                r.kept(at(9000), || {
                    rx.recv_timeout(std::time::Duration::from_secs(30)).unwrap();
                    made("slow")
                })
            });
            r.kept(at(9001), || made("fast")).unwrap();
            tx.send(()).unwrap();
            let slow = slow.join().unwrap().unwrap();
            assert_eq!(slow.release, b"slow");
        });
    }

    /// A failure to sign is logged once for a repository, until it
    /// signs again.
    #[test]
    fn key_resigner_failure_is_warned_once() {
        let r = Resigner::default();
        assert!(r.warn_once("ppa") && !r.warn_once("ppa"));
        assert!(r.warn_once("other"));
        r.signed_again("ppa");
        assert!(r.warn_once("ppa") && !r.warn_once("other"));
    }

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

    /// A re-signed Release of an upstream that lists SHA512 alone (as
    /// Ubuntu's newest, its Acquire-By-Hash after the table) lists what
    /// the upstream listed, byte for byte: ours goes before its
    /// Architectures, no other table is added.
    #[test]
    fn a_resigned_sha512_only_release_lists_what_the_upstream_listed() {
        let table = format!(
            "SHA512:\n {} 1234 main/binary-amd64/Packages.xz\n {} 56 main/source/Sources.xz\n",
            "a".repeat(128),
            "b".repeat(128)
        );
        let text = format!(
            "Origin: Acme\nLabel: Acme\nSuite: tenacious\nVersion: 27.04\nCodename: tenacious\n\
             Date: Tue, 08 Dec 2026 00:00:00 UTC\nArchitectures: amd64\nComponents: main\n\
             Description: Acme 27.04\n{table}Acquire-By-Hash: yes\n"
        );
        let two = ["CCCC".to_string(), "DDDD".to_string()];
        let o = Ours {
            valid_until: true,
            signed_by: &two,
            upstream: true,
            snapshots: None,
        };
        let got = String::from_utf8(restamped(text.as_bytes(), &o)).unwrap();
        let want = text.replace("Architectures:", "Signed-By: CCCC,DDDD\nArchitectures:");
        assert_eq!(got, want);
        assert!(got.contains(&table) && !got.contains("SHA256"), "{got}");
    }

    /// A re-signed mirror's Release names its own snapshots in place of
    /// the upstream's, before the keys that sign it, where it has an
    /// Origin or a Label; the upstream's Signed-By (and its folded
    /// lines) goes, the current address keeps Valid-Until, a snapshot
    /// address does not. Without an Origin or a Label, or without a
    /// line of ours (a mirror that keeps no syncs), the upstream's
    /// Snapshots goes all the same: our key does not sign what it names.
    /// A hosted version's own stays.
    #[test]
    fn snapshot_line_of_a_resigned_mirror_release() {
        let text = "Origin: Debian\nSuite: stable\nValid-Until: Fri, 11 Dec 2026 00:00:00 UTC\n\
                    Snapshots: https://snapshot.example.org/@SNAPSHOTID@/\n\
                    Signed-By: AAAA,\n BBBB\nArchitectures: amd64\n\
                    SHA256:\n 0123 10 main/binary-amd64/Packages\n";
        let at = "https://pkg.example.org/debian/@@SNAPSHOTID@/";
        let ours = |valid_until: bool, signed_by: &[String], snapshots: Option<&str>| {
            let o = Ours {
                valid_until,
                signed_by,
                upstream: true,
                snapshots,
            };
            String::from_utf8(restamped(text.as_bytes(), &o)).unwrap()
        };
        let tree = ours(true, &[], Some(at));
        assert_eq!(
            tree,
            format!(
                "Origin: Debian\nSuite: stable\nValid-Until: Fri, 11 Dec 2026 00:00:00 UTC\n\
                 Snapshots: {at}\nArchitectures: amd64\n\
                 SHA256:\n 0123 10 main/binary-amd64/Packages\n"
            )
        );
        let two = ["CCCC".to_string(), "DDDD".to_string()];
        let snap = ours(false, &two, Some(at));
        let want = tree
            .replace("Valid-Until: Fri, 11 Dec 2026 00:00:00 UTC\n", "")
            .replace("Architectures:", "Signed-By: CCCC,DDDD\nArchitectures:");
        assert_eq!(snap, want);
        // No line of ours: the upstream's goes too.
        let none = ours(true, &[], None);
        assert_eq!(none, tree.replace(&format!("Snapshots: {at}\n"), ""));
        assert!(!none.contains("BBBB"), "{none}");
        // Neither an Origin nor a Label: apt would not read ours.
        let bare = text.replace("Origin: Debian\n", "");
        let o = Ours {
            valid_until: true,
            signed_by: &[],
            upstream: true,
            snapshots: Some(at),
        };
        let got = String::from_utf8(restamped(bare.as_bytes(), &o)).unwrap();
        assert!(!got.contains("Snapshots:"), "{got}");
        // A hosted version's own stays.
        let hosted = snapshot_release(text.as_bytes(), &[]);
        let hosted = String::from_utf8(hosted).unwrap();
        assert!(
            hosted.contains("Snapshots: https://snapshot.example.org/"),
            "{hosted}"
        );
        let labelled = format!("Label: Debian\n{bare}");
        let got = String::from_utf8(restamped(labelled.as_bytes(), &o)).unwrap();
        assert!(got.contains(&format!("Snapshots: {at}\n")), "{got}");
        assert_eq!(got.matches("Snapshots:").count(), 1, "{got}");
    }
}
