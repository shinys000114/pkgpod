// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use pgp::composed::SignedPublicKey;
use std::process::Command;

const UID: &str = "Local Test <test@example.invalid>";
const RELEASE: &[u8] = b"Origin: pkgpod\nSuite: stable\nArchitectures: amd64\n";
const RPM: &[u8] = b"<repomd><revision>7</revision></repomd>\n";

fn verify_signatures(ring: &Keyring, id: &str) -> SignedPublicKey {
    let cert = ring.armor(id).unwrap();
    assert!(cert.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    let (public, _) = SignedPublicKey::from_armor_single(&cert[..]).unwrap();
    assert_eq!(public.version(), KeyVersion::V4);
    public.verify_bindings().unwrap();
    let armor = std::str::from_utf8(&cert).unwrap();
    let fingerprint = ring.public(id).unwrap().fingerprint;
    let inline = ring.sign(id, RELEASE, true).unwrap();
    let (signer, body) = verify_clear(armor, &inline).unwrap();
    assert_eq!(signer, fingerprint);
    assert_eq!(body, RELEASE);
    let (signed, _) = CleartextSignedMessage::from_armor(&inline[..]).unwrap();
    signed.verify(&public.primary_key).unwrap();
    for data in [RELEASE, RPM] {
        let detached = ring.sign(id, data, false).unwrap();
        let (sig, _) = DetachedSignature::from_armor_single(&detached[..]).unwrap();
        assert_eq!(
            verify_detached(armor, data, &detached).unwrap(),
            fingerprint
        );
        assert_eq!(
            verify_detached(armor, data, &sig.to_bytes().unwrap()).unwrap(),
            fingerprint
        );
        assert!(verify_detached(armor, b"changed", &detached).is_err());
        sig.verify(&public.primary_key, data).unwrap();
        assert!(sig.verify(&public.primary_key, b"changed").is_err());
    }
    public
}

#[test]
#[ignore = "requires GnuPG on PATH; generates a test-only RSA3072 key"]
fn gpg_verifies_rsa_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let ring = Keyring::open(dir.join("keys")).unwrap();
    let start = std::time::Instant::now();
    let key = ring.generate("test", UID).unwrap();
    eprintln!("RSA creation took {:?}", start.elapsed());
    let public = verify_signatures(&ring, &key.id);
    fs::write(dir.join("public.gpg"), public.to_bytes().unwrap()).unwrap();
    fs::write(
        dir.join("InRelease"),
        ring.sign("test", RELEASE, true).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("Release"), RELEASE).unwrap();
    fs::write(
        dir.join("Release.gpg"),
        ring.sign("test", RELEASE, false).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("repomd.xml"), RPM).unwrap();
    fs::write(
        dir.join("repomd.xml.asc"),
        ring.sign("test", RPM, false).unwrap(),
    )
    .unwrap();
    for files in [
        &["InRelease"][..],
        &["Release.gpg", "Release"],
        &["repomd.xml.asc", "repomd.xml"],
    ] {
        let result = Command::new("gpg")
            .env("GNUPGHOME", dir)
            .current_dir(dir)
            .args([
                "--no-options",
                "--batch",
                "--no-default-keyring",
                "--keyring",
                "public.gpg",
                "--status-fd=1",
                "--verify",
            ])
            .args(files)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        assert!(
            String::from_utf8_lossy(&result.stdout)
                .contains(&format!("VALIDSIG {}", key.fingerprint))
        );
    }
}

#[test]
fn persists_and_exports_only_public_identity() {
    let dir = tempfile::tempdir().unwrap();
    let ring = Keyring::open(dir.path()).unwrap();
    let key = ring
        .create("archive.v1", UID, KeyType::Ed25519Legacy)
        .unwrap();
    assert_eq!(key.uid, UID);
    assert_eq!(key.fingerprint.len(), 40);
    let store = Keyring::open(dir.path()).unwrap();
    assert_eq!(store.list().unwrap(), vec![key.clone()]);
    let public = verify_signatures(&store, &key.id);
    assert_eq!(
        public.fingerprint().to_string().to_ascii_uppercase(),
        key.fingerprint
    );
    assert!(store.sign(&key.id, b"\xff", true).is_err());
    assert!(store.sign(&key.id, b"invalid \n", true).is_err());
    assert!(store.generate(&key.id, "other").is_err());
    assert_eq!(store.public(&key.id).unwrap(), key);
}

#[test]
fn concurrent_creation_never_replaces_a_published_key() {
    let dir = tempfile::tempdir().unwrap();
    let ring = Keyring::open(dir.path()).unwrap();
    let start = std::sync::Barrier::new(2);
    let winners = std::thread::scope(|s| {
        let steps = ["A", "B"].map(|uid| {
            s.spawn(|| {
                start.wait();
                ring.create("same", uid, KeyType::Ed25519Legacy)
            })
        });
        steps
            .into_iter()
            .filter_map(|t| t.join().unwrap().ok())
            .collect::<Vec<_>>()
    });
    assert_eq!(winners.len(), 1);
    assert_eq!(ring.list().unwrap(), winners);
    assert_eq!(fs::read_dir(&ring.directory).unwrap().count(), 1);
}

#[test]
fn ignores_uncommitted_files_and_rejects_invalid_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let ring = Keyring::open(dir.path()).unwrap();
    let _staged = tempfile::NamedTempFile::new_in(&ring.directory).unwrap();
    for id in ["", "bad/name", ".", "..", "name\n"] {
        assert!(ring.generate(id, UID).is_err());
    }
    assert!(ring.generate("valid", "  ").is_err());
    assert!(ring.generate("valid", "two\nlines").is_err());
    assert!(ring.list().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn owner_only_persistence() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let ring = Keyring::open(dir.path()).unwrap();
    ring.create("owner", UID, KeyType::Ed25519Legacy).unwrap();
    let key = ring.path("owner").unwrap();
    for path in [&ring.directory, &key] {
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
}

#[test]
fn accepts_bound_signing_subkeys_and_reports_primary_fingerprint() {
    use pgp::composed::SubkeyParamsBuilder;
    let subkey = SubkeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_sign(true)
        .build()
        .unwrap();
    let cert = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(false)
        .primary_user_id(UID.into())
        .subkey(subkey)
        .build()
        .unwrap()
        .generate(OsRng)
        .unwrap();
    let armor = cert
        .to_public_key()
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    let fingerprint = cert.fingerprint().to_string().to_ascii_uppercase();
    let signer = &cert.secret_subkeys[0].key;
    let signature = DetachedSignature::sign_binary_data(
        OsRng,
        signer,
        &Password::empty(),
        HashAlgorithm::Sha256,
        RPM,
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    assert_eq!(
        verify_detached(&armor, RPM, &signature).unwrap(),
        fingerprint
    );
    let text = std::str::from_utf8(RELEASE).unwrap();
    let signed = CleartextSignedMessage::sign(OsRng, text, signer, &Password::empty())
        .unwrap()
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    let (issuer, bytes) = verify_clear(&armor, &signed).unwrap();
    assert_eq!(issuer, fingerprint);
    assert_eq!(bytes, RELEASE);
}

#[test]
fn upstream_requires_the_configured_certificate_and_signed_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let ring = Keyring::open(dir.path()).unwrap();
    ring.create("first", UID, KeyType::Ed25519Legacy).unwrap();
    ring.create("second", UID, KeyType::Ed25519Legacy).unwrap();
    let first = String::from_utf8(ring.armor("first").unwrap()).unwrap();
    let second = String::from_utf8(ring.armor("second").unwrap()).unwrap();
    let signed = ring.sign("first", RELEASE, true).unwrap();
    assert!(verify_clear(&second, &signed).is_err());
    assert!(verify_clear(&first, RELEASE).is_err());
    let edited = String::from_utf8(signed)
        .unwrap()
        .replace("stable", "testing");
    assert!(verify_clear(&first, edited.as_bytes()).is_err());
    let detached = ring.sign("first", RPM, false).unwrap();
    assert!(verify_detached(&second, RPM, &detached).is_err());
}

#[test]
fn register_existing_key_checks_fingerprint_and_preserves_existing_ids() {
    let dir = tempfile::tempdir().unwrap();
    let original = Keyring::open(dir.path().join("original")).unwrap();
    let key = original
        .create("archive", UID, KeyType::Ed25519Legacy)
        .unwrap();
    let source = original.path("archive").unwrap();
    let target = Keyring::open(dir.path().join("target")).unwrap();
    assert!(target.import("copy", &source, "0000").is_err());
    assert!(target.list().unwrap().is_empty());
    let copy = target.import("copy", &source, &key.fingerprint).unwrap();
    assert_eq!(copy.fingerprint, key.fingerprint);
    assert_eq!(
        target.armor("copy").unwrap(),
        original.armor("archive").unwrap()
    );
    assert!(target.import("copy", &source, &key.fingerprint).is_err());
    verify_signatures(&target, "copy");

    let mut armor = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
    load(&source)
        .unwrap()
        .to_armored_writer(armor.as_file_mut(), ArmorOptions::default())
        .unwrap();
    let registered = target
        .import("armored", armor.path(), &key.fingerprint)
        .unwrap();
    assert_eq!(registered.fingerprint, key.fingerprint);
    verify_signatures(&target, "armored");
}
