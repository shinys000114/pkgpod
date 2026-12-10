// SPDX-License-Identifier: AGPL-3.0-only

//! The deb format on the engine: dists, uploads, published indexes,
//! signatures, reuse of unchanged dists, operations.

use std::path::Path;
use std::sync::Arc;

use pkgpod_base::db::Db;
use pkgpod_deb::sign::{PgpKey, Signer as _};
use pkgpod_deb::testutil::{TestKey, build_deb, have};
use pkgpod_deb::verify::{Keyring, verify_inrelease};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Engine, Error, Kind, NewRepo, Upload};
use serde_json::{Value, json};

struct Gpg(PgpKey);

impl pkgpod_engine::Signer for Gpg {
    fn clearsign(&self, _: Option<&str>, d: &[u8]) -> pkgpod_engine::Result<Vec<u8>> {
        Ok(self.0.clearsign(d)?)
    }
    fn detach_sign(&self, _: Option<&str>, d: &[u8]) -> pkgpod_engine::Result<Vec<u8>> {
        Ok(self.0.detach_sign(d)?)
    }
}

struct Fx {
    dir: tempfile::TempDir,
    e: Engine,
    key: TestKey,
}

fn fx() -> Option<Fx> {
    if !have("dpkg-deb") {
        return None;
    }
    let key = TestKey::new()?;
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(Db::open(&dir.path().join("pkgpod.db")).unwrap());
    let e = Engine::open(
        db,
        &dir.path().join("main"),
        vec![Arc::new(pkgpod_deb::Deb)],
        Arc::new(Gpg(key.signer())),
    )
    .unwrap();
    e.create_repo(
        NewRepo {
            name: "ppa".into(),
            format: "deb".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({"origin": "test", "label": "test"}),
        },
        "t",
    )
    .unwrap();
    Some(Fx { dir, e, key })
}

impl Fx {
    fn op(&self, op: &str, p: Value) -> pkgpod_engine::Result<Option<i64>> {
        let (_, out) = self.e.op("ppa", op, &p, "t", true)?;
        Ok(out.unwrap().version.map(|v| v.seq))
    }

    fn upload(&self, deb: &Path, p: Value) -> pkgpod_engine::Result<Option<i64>> {
        self.upload_by(deb, p, false)
    }

    /// [`Fx::upload`] by an admin of the repository, or not.
    fn upload_by(&self, deb: &Path, p: Value, admin: bool) -> pkgpod_engine::Result<Option<i64>> {
        let r = self.e.repo("ppa").unwrap();
        let (sha256, size) = r.store().put_file(deb).unwrap();
        let up = Upload {
            sha256,
            size,
            filename: None,
        };
        let by = pkgpod_engine::Actor {
            name: "t",
            reads: None,
            admin,
        };
        Ok(self.e.upload(&r, &up, &p, by)?.version.map(|v| v.seq))
    }

    fn upload_bytes(
        &self,
        filename: Option<&str>,
        data: &[u8],
        p: Value,
    ) -> pkgpod_engine::Result<Option<i64>> {
        let r = self.e.repo("ppa").unwrap();
        let (sha256, size) = r.store().put_bytes(data).unwrap();
        let up = Upload {
            sha256,
            size,
            filename: filename.map(String::from),
        };
        Ok(self.e.upload(&r, &up, &p, "t")?.version.map(|v| v.seq))
    }

    fn served(&self, path: &str) -> Option<Vec<u8>> {
        let r = self.e.repo("ppa").unwrap();
        let v = self.e.current(&r).unwrap().unwrap();
        match self.e.objects().resolve(&v.served(), path).unwrap()? {
            Entry::Blob { sha256, .. } => Some(r.store().read(&sha256).unwrap()),
            _ => None,
        }
    }

    fn served_at(&self, seq: i64, path: &str) -> Option<Entry> {
        let v = self.e.version("ppa", seq).unwrap();
        self.e.objects().resolve(&v.served(), path).unwrap()
    }
}

#[test]
fn numbers_out_of_range_are_refused() {
    // Valid-Until that many days on is past what a date holds: every
    // publish of the repository would fail.
    use pkgpod_engine::Format as _;
    use pkgpod_engine::settings::check;
    let hosted = pkgpod_deb::Deb.settings(Kind::Hosted);
    assert!(check(&hosted, &json!({"valid_days": 1_000_000_000i64})).is_err());
    assert!(check(&hosted, &json!({"valid_days": 36500})).is_ok());
    let mirror = pkgpod_deb::Deb.settings(Kind::Mirror);
    assert!(check(&mirror, &json!({"bwlimit": -1})).is_err());
    assert!(check(&mirror, &json!({"parallel": 1_000_000})).is_err());
}

#[test]
fn publish_signed_indexes_and_reuse() {
    let Some(f) = fx() else { return };
    // No dists yet: uploads are refused.
    let early = build_deb(f.dir.path(), "early", "1", "all", "gzip", "");
    assert!(f.upload(&early, json!({})).is_err());
    f.op(
        "dist-set",
        json!({"name": "noble", "components": ["main", "extra"]}),
    )
    .unwrap();
    f.op(
        "dist-set",
        json!({"name": "jammy", "architectures": ["amd64", "arm64"]}),
    )
    .unwrap();
    let hello = build_deb(f.dir.path(), "hello", "1.0-1", "amd64", "xz", "");
    let v = f.upload(&hello, json!({})).unwrap().unwrap();

    // Both dists got it, in main.
    let pk =
        String::from_utf8(f.served("dists/noble/main/binary-amd64/Packages").unwrap()).unwrap();
    assert!(pk.contains("Package: hello\n"), "{pk}");
    assert!(pk.contains("Filename: pool/main/h/hello/hello_1.0-1_amd64.deb\n"));
    assert!(
        f.served("pool/main/h/hello/hello_1.0-1_amd64.deb")
            .is_some()
    );
    let empty = f.served("dists/noble/extra/binary-amd64/Packages").unwrap();
    assert!(empty.is_empty());
    assert!(
        f.served("dists/jammy/main/binary-arm64/Packages")
            .unwrap()
            .is_empty()
    );

    // Signed by the key, with by-hash.
    let inrel = f.served("dists/noble/InRelease").unwrap();
    let kr = Keyring::from_bytes(&f.key.public).unwrap();
    let text = verify_inrelease(&kr, &inrel).unwrap();
    assert!(
        text.contains("Origin: test\n") && text.contains("Acquire-By-Hash: yes\n"),
        "{text}"
    );
    assert!(text.contains("Components: main extra\n"));
    let sha = pkgpod_base::Digest::of(pk.as_bytes()).hex();
    assert!(
        f.served(&format!(
            "dists/noble/main/binary-amd64/by-hash/SHA256/{sha}"
        ))
        .is_some()
    );

    // An upload to jammy only leaves noble as it was (same subtree).
    let world = build_deb(f.dir.path(), "world", "2.0", "arm64", "gzip", "");
    let v2 = f
        .upload(&world, json!({"dists": ["jammy"]}))
        .unwrap()
        .unwrap();
    assert_eq!(
        f.served_at(v, "dists/noble"),
        f.served_at(v2, "dists/noble")
    );
    assert_ne!(
        f.served_at(v, "dists/jammy"),
        f.served_at(v2, "dists/jammy")
    );
    // noble does not publish arm64: world is not in its tree.
    assert!(f.served("dists/noble/main/binary-arm64/Packages").is_none());

    // The same upload again is no new version.
    assert_eq!(f.upload(&world, json!({"dists": ["jammy"]})).unwrap(), None);

    // arm64 cannot go where only amd64 is published... jammy has both;
    // a dist with explicit architectures refuses others.
    f.op(
        "dist-set",
        json!({"name": "only", "architectures": ["amd64"]}),
    )
    .unwrap();
    assert!(f.upload(&world, json!({"dists": ["only"]})).is_err());
}

#[test]
fn conflicts_operations_and_rollback() {
    let Some(f) = fx() else { return };
    f.op("dist-set", json!({"name": "a"})).unwrap();
    f.op("dist-set", json!({"name": "b"})).unwrap();
    let one = build_deb(f.dir.path(), "tool", "1.0", "all", "gzip", "");
    f.upload(&one, json!({"dists": ["a"]})).unwrap();
    // Same name and version, other content.
    let other_dir = f.dir.path().join("other");
    std::fs::create_dir_all(&other_dir).unwrap();
    let two = build_deb(&other_dir, "tool", "1.0", "all", "xz", "Depends: libc6\n");
    let err = f.upload(&two, json!({"dists": ["b"]})).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err}");
    // With replace it replaces everywhere: by an admin of the
    // repository (replace=admin, its default).
    let err = f
        .upload(&two, json!({"dists": ["b"], "replace": true}))
        .unwrap_err();
    assert!(err.to_string().contains("replace=admin"), "{err}");
    f.upload_by(&two, json!({"dists": ["b"], "replace": true}), true)
        .unwrap();
    let pa = String::from_utf8(f.served("dists/a/main/binary-all/Packages").unwrap()).unwrap();
    assert!(pa.contains("Depends: libc6"), "{pa}");
    // Only arch:all packages: an index for "all", listed in the Release,
    // and none made up for amd64.
    let rel = String::from_utf8(f.served("dists/a/Release").unwrap()).unwrap();
    assert!(rel.contains("Architectures: all\n"), "{rel}");
    assert!(f.served("dists/a/main/binary-amd64/Packages").is_none());

    // Copy b -> new dist c, remove from a.
    f.op("dist-set", json!({"name": "c"})).unwrap();
    f.op(
        "copy",
        json!({"from": "b", "to": "c", "packages": ["tool"]}),
    )
    .unwrap();
    assert!(f.served("dists/c/main/binary-all/Packages").unwrap().len() > 10);
    let before = f
        .op("remove", json!({"packages": ["tool_1.0"], "dists": ["a"]}))
        .unwrap()
        .unwrap();
    assert!(
        f.served("dists/a/main/binary-all/Packages")
            .unwrap()
            .is_empty()
    );
    assert!(f.op("remove", json!({"packages": ["nothing"]})).is_err());

    // The catalog sees the current state.
    let hits = f.e.search("too", Some("ppa"), 10).unwrap();
    assert_eq!(hits.len(), 2);

    // Rollback to before the removal: a new version, freshly signed (a
    // second later: Release dates are to the second).
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let plan = f.e.plan_rollback("ppa", before - 1, "t").unwrap();
    let v = f.e.apply(&plan, "t").unwrap().version.unwrap();
    assert_eq!(v.root, f.e.version("ppa", before - 1).unwrap().root);
    assert_ne!(
        f.served_at(v.seq, "dists/a/Release"),
        f.served_at(before - 1, "dists/a/Release"),
        "a rollback publishes with a new date"
    );
    assert!(
        String::from_utf8(f.served("dists/a/main/binary-all/Packages").unwrap())
            .unwrap()
            .contains("tool")
    );

    // Components dropped from a dist go with their packages.
    f.op("dist-set", json!({"name": "a", "components": ["other"]}))
        .unwrap();
    assert!(f.served("dists/a/main/binary-all/Packages").is_none());
    assert!(f.op("dist-set", json!({"name": "bad/name"})).is_err());

    // Changing one thing of a dist keeps the others; the version says
    // what changed.
    f.op(
        "dist-set",
        json!({"name": "c", "components": ["main", "extra"], "origin": "O"}),
    )
    .unwrap();
    f.op("dist-set", json!({"name": "c", "label": "L"}))
        .unwrap();
    let rel = String::from_utf8(f.served("dists/c/Release").unwrap()).unwrap();
    assert!(
        rel.contains("Components: main extra\n")
            && rel.contains("Origin: O\n")
            && rel.contains("Label: L\n"),
        "{rel}"
    );
    let v = f.e.versions("ppa").unwrap();
    assert!(
        v.iter().any(|v| v.summary == "dist c: label - -> L"),
        "{:?}",
        v.iter().map(|v| &v.summary).collect::<Vec<_>>()
    );
    // Several dists at once get the same settings.
    f.op(
        "dist-set",
        json!({"name": "x y", "components": ["main", "rt"]}),
    )
    .unwrap();
    for d in ["x", "y"] {
        let rel = String::from_utf8(f.served(&format!("dists/{d}/Release")).unwrap()).unwrap();
        assert!(rel.contains("Components: main rt\n"), "{d}: {rel}");
    }
    assert!(
        pkgpod_deb::format::parse_dist_groups("a b: main\nc")
            .unwrap()
            .len()
            == 3
    );
    assert!(pkgpod_deb::format::parse_dist_groups(": main").is_err());
    assert!(pkgpod_deb::format::parse_dist_groups("a\na").is_err());
    // An empty value is the default again.
    f.op("dist-set", json!({"name": "c", "components": ""}))
        .unwrap();
    let rel = String::from_utf8(f.served("dists/c/Release").unwrap()).unwrap();
    assert!(rel.contains("Components: main\n"), "{rel}");
    assert!(f.op("dist-remove", json!({"name": "zzz"})).is_err());
}

/// A `.deb` made by hand around `control` (dpkg-deb refuses to build
/// the broken ones).
fn raw_deb(control: &[u8]) -> Vec<u8> {
    let tgz = |name: &str, data: &[u8]| {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        b.append_data(&mut h, name, data).unwrap();
        b.into_inner().unwrap().finish().unwrap()
    };
    let mut a = ar::Builder::new(Vec::new());
    for (name, data) in [
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.gz", tgz("./control", control)),
        ("data.tar.gz", tgz("./marker", b"x")),
    ] {
        a.append(
            &ar::Header::new(name.as_bytes().to_vec(), data.len() as u64),
            &data[..],
        )
        .unwrap();
    }
    a.into_inner().unwrap()
}

fn control(name: &str, version: &str, arch: &str, extra: &str) -> Vec<u8> {
    format!(
        "Package: {name}\nVersion: {version}\nArchitecture: {arch}\nMaintainer: T <t@example.invalid>\n{extra}Description: d\n"
    )
    .into_bytes()
}

#[test]
fn control_file_is_bounded() {
    let Some(f) = fx() else { return };
    f.op("dist-set", json!({"name": "noble"})).unwrap();
    f.upload_bytes(None, &raw_deb(&control("small", "1", "all", "")), json!({}))
        .unwrap();
    // A control file a little over 1 MiB (it may inflate to gigabytes:
    // none of it is kept).
    let big = format!("X-Padding: {}\n", "a".repeat(1 << 20));
    let err = f
        .upload_bytes(None, &raw_deb(&control("big", "1", "all", &big)), json!({}))
        .unwrap_err();
    assert!(err.to_string().contains("larger than 1 MiB"), "{err}");
}

#[test]
fn package_fields_follow_dpkg() {
    let Some(f) = fx() else { return };
    f.op("dist-set", json!({"name": "noble"})).unwrap();
    let up = |name: &str, version: &str, arch: &str, extra: &str| {
        f.upload_bytes(
            Some("x.deb"),
            &raw_deb(&control(name, version, arch, extra)),
            json!({}),
        )
    };
    up("ok-name+1.0", "1:2.0~rc1+dfsg-1ubuntu0.1", "amd64", "").unwrap();
    up("two", "2:1.0:3-4-5", "arm64", "").unwrap();
    for (name, version, arch, extra, field) in [
        ("a/b", "1.0", "all", "Source: ab\n", "Package"),
        ("he_llo", "1.0", "all", "", "Package"),
        ("-x", "1.0", "all", "", "Package"),
        ("hello", "a1.0", "all", "", "Version"),
        ("hello", "1.0/2", "all", "", "Version"),
        ("hello", "x:1.0", "all", "", "Version"),
        ("hello", "1.0-", "all", "", "Version"),
        ("hello", "1.0-a_b", "all", "", "Version"),
        ("hello", "99999999999:1", "all", "", "Version"),
        ("hello", "1.0", "amd64 arm64", "", "Architecture"),
        ("hello", "1.0", "am_d64", "", "Architecture"),
    ] {
        let err = up(name, version, arch, extra).unwrap_err();
        assert!(
            matches!(err, Error::Invalid(_))
                && err.to_string().contains(&format!("invalid {field}")),
            "{name} {version} {arch}: {err}"
        );
    }
    // apt still reads the dist.
    let pk =
        String::from_utf8(f.served("dists/noble/main/binary-amd64/Packages").unwrap()).unwrap();
    assert!(
        pk.contains("Package: ok-name+1.0\n") && !pk.contains("hello"),
        "{pk}"
    );
}

#[test]
fn upload_errors_name_the_upload_not_the_store() {
    let Some(f) = fx() else { return };
    f.op("dist-set", json!({"name": "noble"})).unwrap();
    let bad = raw_deb(b"Package: x\nno colon here\n");
    let store = f.dir.path().display().to_string();
    let err = f
        .upload_bytes(Some("bad_1_all.deb"), &bad, json!({}))
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("bad_1_all.deb: ") && !err.contains(&store),
        "{err}"
    );
    let err = f
        .upload_bytes(None, &bad, json!({}))
        .unwrap_err()
        .to_string();
    assert!(err.contains("line 2") && !err.contains(&store), "{err}");
}

#[test]
fn by_hash_for_the_hashes_apt_asks_for() {
    let Some(f) = fx() else { return };
    f.op("dist-set", json!({"name": "noble"})).unwrap();
    let hello = build_deb(f.dir.path(), "hello", "1.0-1", "amd64", "xz", "");
    f.upload(&hello, json!({})).unwrap();
    let rel = String::from_utf8(f.served("dists/noble/Release").unwrap()).unwrap();
    // apt fetches an index by the strongest hash the Release lists
    // (SHA512), or SHA256 when told to.
    let mut n = 0;
    for family in ["SHA256", "SHA512"] {
        let list = rel
            .split(&format!("\n{family}:\n"))
            .nth(1)
            .unwrap_or_else(|| panic!("no {family} in {rel}"));
        for line in list.lines().take_while(|l| l.starts_with(' ')) {
            let w: Vec<&str> = line.split_whitespace().collect();
            let (hash, path) = (w[0], w[2]);
            if path.ends_with("/Release") {
                continue;
            }
            let dir = path.rsplit_once('/').unwrap().0;
            let got = f
                .served(&format!("dists/noble/{dir}/by-hash/{family}/{hash}"))
                .unwrap_or_else(|| panic!("no by-hash/{family} for {path}"));
            assert_eq!(got, f.served(&format!("dists/noble/{path}")).unwrap());
            n += 1;
        }
    }
    assert!(n >= 12, "{n}");
}

#[test]
fn valid_until_goes_with_valid_days() {
    let Some(f) = fx() else { return };
    f.op("dist-set", json!({"name": "noble"})).unwrap();
    f.e.update_settings("ppa", &json!({"valid_days": 7}))
        .unwrap();
    f.e.republish("ppa", "t").unwrap();
    let rel = String::from_utf8(f.served("dists/noble/Release").unwrap()).unwrap();
    assert!(rel.contains("\nValid-Until: "), "{rel}");
    f.e.update_settings("ppa", &json!({"valid_days": 0}))
        .unwrap();
    f.e.republish("ppa", "t").unwrap();
    let rel = String::from_utf8(f.served("dists/noble/Release").unwrap()).unwrap();
    assert!(!rel.contains("Valid-Until"), "{rel}");
}

#[test]
fn release_fields_are_one_line() {
    let Some(f) = fx() else { return };
    for k in ["suite", "codename", "origin", "label", "description"] {
        let err = f
            .op(
                "dist-set",
                json!({"name": "noble", k: "x\nNotAutomatic: yes"}),
            )
            .unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{k}: {err}");
    }
    for k in ["origin", "label"] {
        let err =
            f.e.update_settings("ppa", &json!({k: "x\nNotAutomatic: yes"}))
                .unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{k}: {err}");
    }
    f.op(
        "dist-set",
        json!({"name": "noble", "label": "Team packages"}),
    )
    .unwrap();
    let rel = String::from_utf8(f.served("dists/noble/Release").unwrap()).unwrap();
    assert!(
        !rel.contains("NotAutomatic") && rel.contains("Label: Team packages\n"),
        "{rel}"
    );
}

#[test]
fn move_into_the_same_dist_is_refused() {
    let Some(f) = fx() else { return };
    f.op("dist-set", json!({"name": "a"})).unwrap();
    let one = build_deb(f.dir.path(), "tool", "1.0", "all", "gzip", "");
    f.upload(&one, json!({})).unwrap();
    for op in ["move", "copy"] {
        let err = f
            .op(op, json!({"from": "a", "to": "a", "packages": ["tool"]}))
            .unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{op}: {err}");
    }
    let pk = String::from_utf8(f.served("dists/a/main/binary-all/Packages").unwrap()).unwrap();
    assert!(pk.contains("Package: tool\n"), "{pk}");
}

#[test]
fn copy_and_promote_keep_to_the_target_architectures() {
    let Some(f) = fx() else { return };
    f.op("dist-set", json!({"name": "wide"})).unwrap();
    f.op(
        "dist-set",
        json!({"name": "only", "architectures": ["amd64"]}),
    )
    .unwrap();
    let world = build_deb(f.dir.path(), "world", "2.0", "arm64", "gzip", "");
    let tool = build_deb(f.dir.path(), "tool", "1.0", "all", "gzip", "");
    f.upload(&world, json!({"dists": ["wide"]})).unwrap();
    f.upload(&tool, json!({"dists": ["wide"]})).unwrap();
    for op in ["copy", "move"] {
        let err = f
            .op(
                op,
                json!({"from": "wide", "to": "only", "packages": ["world"]}),
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::Invalid(_)) && err.to_string().contains("publishes amd64"),
            "{op}: {err}"
        );
    }
    // arch:all goes anywhere.
    f.op(
        "copy",
        json!({"from": "wide", "to": "only", "packages": ["tool"]}),
    )
    .unwrap();

    // Promotion into another repository's dist of the same name.
    f.e.create_repo(
        NewRepo {
            name: "stable".into(),
            format: "deb".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        },
        "t",
    )
    .unwrap();
    f.e.op(
        "stable",
        "dist-set",
        &json!({"name": "wide", "architectures": ["amd64"]}),
        "t",
        true,
    )
    .unwrap();
    let paths = |p: &str| vec![format!("dists/wide/main/{p}")];
    let err =
        f.e.plan_promote("ppa", None, &paths("world_2.0_arm64.deb"), "stable", "t")
            .unwrap_err();
    assert!(err.to_string().contains("publishes amd64"), "{err}");
    f.e.plan_promote("ppa", None, &paths("tool_1.0_all.deb"), "stable", "t")
        .unwrap();
}

#[test]
fn dist_set_keeps_the_architectures_of_what_the_dist_holds() {
    let Some(f) = fx() else { return };
    f.op(
        "dist-set",
        json!({"name": "noble", "components": ["main", "extra"]}),
    )
    .unwrap();
    let hello = build_deb(f.dir.path(), "hello", "1.0", "amd64", "gzip", "");
    let world = build_deb(f.dir.path(), "world", "2.0", "arm64", "gzip", "");
    let tool = build_deb(f.dir.path(), "tool", "1.0", "all", "gzip", "");
    f.upload(&hello, json!({})).unwrap();
    f.upload(&world, json!({"component": "extra"})).unwrap();
    f.upload(&tool, json!({})).unwrap();
    // world would be in no index: refused, and named.
    let err = f
        .op(
            "dist-set",
            json!({"name": "noble", "architectures": ["amd64"]}),
        )
        .unwrap_err();
    assert!(
        matches!(err, Error::Invalid(_)) && err.to_string().contains("world_2.0_arm64.deb (arm64)"),
        "{err}"
    );
    let pk =
        String::from_utf8(f.served("dists/noble/extra/binary-arm64/Packages").unwrap()).unwrap();
    assert!(pk.contains("Package: world\n"), "{pk}");
    // With its architecture, or with its component dropped, it goes.
    f.op(
        "dist-set",
        json!({"name": "noble", "architectures": ["amd64", "arm64"]}),
    )
    .unwrap();
    f.op(
        "dist-set",
        json!({"name": "noble", "components": ["main"], "architectures": ["amd64"]}),
    )
    .unwrap();
    let rel = String::from_utf8(f.served("dists/noble/Release").unwrap()).unwrap();
    assert!(rel.contains("Architectures: amd64 all\n"), "{rel}");
}

/// A repository made with `pool_layout=digest` puts each package one
/// directory further, named by its sha256; the layout stays the one a
/// repository was first published with: a change fails at its publish
/// (which the server takes back).
#[test]
fn deb_pool_layout_by_digest_chosen_once() {
    let Some(f) = fx() else { return };
    f.op("dist-set", json!({"name": "noble"})).unwrap();
    let refused = |repo: &str, layout: &str| {
        f.e.update_settings(repo, &json!({"pool_layout": layout}))
            .unwrap();
        let err = f.e.republish(repo, "t").unwrap_err();
        let said = err.to_string();
        assert!(
            matches!(err, Error::Invalid(_)) && said.contains("pool_layout"),
            "{said}"
        );
    };
    refused("ppa", "digest");
    assert!(
        f.e.update_settings("ppa", &json!({"pool_layout": "x"}))
            .is_err()
    );

    f.e.create_repo(
        NewRepo {
            name: "dig".into(),
            format: "deb".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({"pool_layout": "digest"}),
        },
        "t",
    )
    .unwrap();
    f.e.op("dig", "dist-set", &json!({"name": "noble"}), "t", true)
        .unwrap();
    let hello = build_deb(f.dir.path(), "hello", "1.0-1", "amd64", "xz", "");
    let r = f.e.repo("dig").unwrap();
    let (sha256, size) = r.store().put_file(&hello).unwrap();
    let up = Upload {
        sha256,
        size,
        filename: None,
    };
    f.e.upload(&r, &up, &json!({}), "t").unwrap();
    let served = |path: &str| {
        let r = f.e.repo("dig").unwrap();
        let v = f.e.current(&r).unwrap().unwrap();
        match f.e.objects().resolve(&v.served(), path).unwrap() {
            Some(Entry::Blob { sha256, .. }) => Some(r.store().read(&sha256).unwrap()),
            _ => None,
        }
    };
    let pk = served("dists/noble/main/binary-amd64/Packages").unwrap();
    let pk = String::from_utf8(pk).unwrap();
    let at = format!("pool/main/h/hello/{}/hello_1.0-1_amd64.deb", sha256.hex());
    assert!(pk.contains(&format!("Filename: {at}\n")), "{pk}");
    assert_eq!(served(&at).unwrap(), std::fs::read(&hello).unwrap());
    assert!(served("pool/main/h/hello/hello_1.0-1_amd64.deb").is_none());
    refused("dig", "name");
}

/// What a version keeps of its dependency check is bounded (how many
/// needs nothing meets, the first of them), and kept once: a version
/// that found the same (a republish) shares it.
#[test]
fn deps_kept_bounded_and_shared() {
    let Some(f) = fx() else { return };
    f.op(
        "dist-set",
        json!({"name": "noble", "architectures": ["amd64"]}),
    )
    .unwrap();
    let needs: Vec<String> = (1..=25).map(|i| format!("libnone{i:02}")).collect();
    let depends = format!("Depends: {}\n", needs.join(", "));
    let deb = raw_deb(&control("hello", "1.0", "amd64", &depends));
    let n = f.upload_bytes(None, &deb, json!({})).unwrap().unwrap();
    let found = |n: i64| f.e.checks("ppa", Some(n)).unwrap().remove(&n).unwrap();
    let d = &found(n)["deps"]["dists"]["noble"];
    assert_eq!(d["packages"], 1);
    assert_eq!(d["unmet"], 25);
    let kept = d["missing"].as_array().unwrap();
    assert_eq!(kept.len(), pkgpod_deb::deps::MAX_KEPT);
    assert_eq!(kept[0]["needs"], "libnone01");
    // Published again (its Label changed): the same found, no new row.
    let rows = || -> i64 {
        f.e.db()
            .read(|c| c.query_row("SELECT count(*) FROM checks", [], |r| r.get(0)))
            .unwrap()
    };
    let before = rows();
    f.e.update_settings("ppa", &json!({"label": "other"}))
        .unwrap();
    let again = f.e.republish("ppa", "t").unwrap().unwrap().seq;
    assert!(again > n);
    assert_eq!(found(again), found(n));
    assert_eq!(rows(), before);
}

/// A deps_from repository who makes a change may not read is left out
/// of what it is told: its warnings, found as if that one were not
/// there, and what a hotfix pulls, say nothing of what that one holds.
/// What the check keeps, and what deps_check=block refuses, read every
/// one: a writer that may not read it (a CI publisher's token) is
/// refused for a need nothing meets, its refusal naming no note of it,
/// and not for one only it meets; whoever reads every one (a job) is
/// checked with it.
#[test]
fn deps_from_unread_is_left_out() {
    let Some(f) = fx() else { return };
    let amd64 = json!({"name": "noble", "architectures": ["amd64"]});
    for name in ["corp", "ppb"] {
        f.e.create_repo(
            NewRepo {
                name: name.into(),
                format: "deb".into(),
                kind: Kind::Hosted,
                storage: None,
                settings: json!({}),
            },
            "t",
        )
        .unwrap();
    }
    for name in ["ppa", "ppb", "corp"] {
        f.e.op(name, "dist-set", &amd64, "t", true).unwrap();
    }
    let put = |repo: &str, deb: Vec<u8>, by: pkgpod_engine::Actor| {
        let r = f.e.repo(repo).unwrap();
        let (sha256, size) = r.store().put_bytes(&deb).unwrap();
        let up = Upload {
            sha256,
            size,
            filename: None,
        };
        f.e.upload(&r, &up, &json!({}), by)
    };
    put(
        "corp",
        raw_deb(&control("libsecret", "1.5", "amd64", "")),
        "t".into(),
    )
    .unwrap();
    // ppa takes from corp, which holds libsecret; ppb from nothing.
    f.e.update_settings("ppa", &json!({"deps_from": ["corp"]}))
        .unwrap();
    let none = std::collections::BTreeSet::new();
    let writer = pkgpod_engine::Actor::reading("w", &none);
    let probe = |repo: &str, by| {
        let deb = raw_deb(&control(
            "probe",
            "1.0",
            "amd64",
            "Depends: libsecret (>= 1.2)\n",
        ));
        put(repo, deb, by).unwrap().warnings
    };
    let told = probe("ppa", writer);
    assert!(
        told[0].starts_with("probe 1.0 (amd64) in noble needs libsecret (>= 1.2)"),
        "{told:?}"
    );
    assert_eq!(
        told[1],
        "1 deps_from repository was left out of these warnings: you may not read it"
    );
    assert!(told.iter().all(|w| !w.contains("corp")), "{told:?}");
    // As if ppb, whose deps_from holds nothing, were told it.
    assert_eq!(probe("ppb", writer)[0], told[0]);
    // What it kept read corp: the need is met there.
    let ppa = f.e.repo("ppa").unwrap();
    let n = f.e.current(&ppa).unwrap().unwrap().seq;
    let kept = f.e.checks("ppa", Some(n)).unwrap().remove(&n).unwrap();
    let d = &kept["deps"]["dists"]["noble"];
    assert_eq!(
        (&d["unmet"], &d["from"]),
        (&json!(0), &json!(["corp/noble"]))
    );
    // deps_check=block reads corp too: what only it meets is taken,
    // what nothing meets refused, corp named in neither answer.
    f.e.update_settings("ppa", &json!({"deps_check": "block"}))
        .unwrap();
    let deb = raw_deb(&control("other", "1.0", "amd64", "Depends: libsecret\n"));
    let out = put("ppa", deb, writer).unwrap();
    assert!(out.version.is_some());
    assert!(
        out.warnings.iter().all(|w| !w.contains("corp")),
        "{:?}",
        out.warnings
    );
    assert!(
        out.warnings.iter().all(|w| !w.contains("not refused")),
        "{:?}",
        out.warnings
    );
    let deb = raw_deb(&control("orphan", "1.0", "amd64", "Depends: libnothing\n"));
    let err = put("ppa", deb, writer).unwrap_err().to_string();
    assert!(
        err.contains("orphan 1.0 (amd64) in noble needs libnothing"),
        "{err}"
    );
    assert!(!err.contains("corp"), "{err}");
    // Who reads corp is checked with it: met, nothing told.
    let reads: std::collections::BTreeSet<String> = ["corp".to_string()].into();
    let reader = pkgpod_engine::Actor::reading("r", &reads);
    let deb = raw_deb(&control("third", "1.0", "amd64", "Depends: libsecret\n"));
    assert!(put("ppa", deb, reader).unwrap().warnings.is_empty());
    // What a hotfix pulls: what corp meets, to one who may not read it,
    // is unmet.
    let r = f.e.repo("ppa").unwrap();
    let v = f.e.current(&r).unwrap().unwrap();
    let mut e = pkgpod_engine::Edit::new(f.e.objects(), v.root);
    let unmet = |e: &mut pkgpod_engine::Edit, reads| {
        pkgpod_deb::deps::unmet_in(&f.e, &r, e, reads)
            .unwrap()
            .into_iter()
            .map(|(_, m)| m.package)
            .collect::<Vec<_>>()
    };
    assert!(unmet(&mut e, None).is_empty());
    assert_eq!(unmet(&mut e, Some(&none)), ["other", "probe", "third"]);
}

/// The indexes of a deps_from mirror's dists are read before a change
/// takes the repository's lock and the collection's (`deps::ready`, as
/// the engine calls it first): the check made under them finds them
/// read, by the sha256 their Release lists, and reads no file there (one
/// changed on disk since is not read again).
#[test]
fn deps_from_indexes_are_read_before_the_locks() {
    let Some(f) = fx() else { return };
    f.op(
        "dist-set",
        json!({"name": "noble", "architectures": ["amd64"]}),
    )
    .unwrap();
    f.e.create_repo(
        NewRepo {
            name: "upstream".into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: None,
            settings: json!({"source": "http://127.0.0.1:9/", "dists": ["noble"]}),
        },
        "t",
    )
    .unwrap();
    let tree = f.e.repo("upstream").unwrap().tree_dir().join("dists/noble");
    let index = tree.join("main/binary-amd64/Packages");
    let packages = "Package: libready-probe\nVersion: 1\nArchitecture: amd64\n";
    std::fs::create_dir_all(index.parent().unwrap()).unwrap();
    std::fs::write(&index, packages).unwrap();
    let rel = format!(
        "Suite: noble\nComponents: main\nArchitectures: amd64\nSHA256:\n {} {} main/binary-amd64/Packages\n",
        pkgpod_base::Digest::of(packages.as_bytes()).hex(),
        packages.len()
    );
    std::fs::write(tree.join("Release"), rel).unwrap();
    let settings = json!({"deps_from": ["upstream"], "deps_check": "block"});
    f.e.update_settings("ppa", &settings).unwrap();
    let r = f.e.repo("ppa").unwrap();
    pkgpod_deb::deps::ready(&f.e, &r);
    std::fs::write(&index, "Package: other\n").unwrap();
    let deb = raw_deb(&control(
        "tool",
        "1.0",
        "amd64",
        "Depends: libready-probe\n",
    ));
    let (sha256, size) = r.store().put_bytes(&deb).unwrap();
    let up = Upload {
        sha256,
        size,
        filename: None,
    };
    let out = f.e.upload(&r, &up, &json!({}), "t").unwrap();
    assert!(out.version.is_some());
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
}

/// What a change adds is judged by package name and need, not version:
/// a package's next version that needs what nothing meets, as the one
/// before did, is neither told nor refused. A deps_from mirror's dist
/// with no index for an architecture is told, and still refuses; one
/// whose index does not read, or whose Release names a path out of its
/// dist, is told and refuses nothing.
#[test]
fn deps_added_by_name_and_deps_from_read_whole() {
    let Some(f) = fx() else { return };
    let archs = json!({"name": "noble", "architectures": ["amd64", "arm64"]});
    f.op("dist-set", archs).unwrap();
    let put = |name: &str, version: &str, arch: &str, needs: &str| {
        let extra = format!("Depends: {needs}\n");
        let deb = raw_deb(&control(name, version, arch, &extra));
        f.upload_bytes(None, &deb, json!({}))
    };
    put("hello", "1.0", "amd64", "libvendor").unwrap();
    f.e.update_settings("ppa", &json!({"deps_check": "block"}))
        .unwrap();
    // Its next version, the same need: taken.
    put("hello", "1.1", "amd64", "libvendor").unwrap();
    // A need it did not have, a new package's: refused.
    let err = put("hello", "1.2", "amd64", "libvendor, libother").unwrap_err();
    assert!(err.to_string().contains("needs libother"), "{err}");
    let err = put("tool", "1.0", "amd64", "libvendor").unwrap_err();
    assert!(err.to_string().contains("tool 1.0 (amd64)"), "{err}");

    // A mirror of amd64 alone, of which ppa takes its dependencies.
    f.e.create_repo(
        NewRepo {
            name: "debian".into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: None,
            settings: json!({"source": "http://127.0.0.1:9/", "dists": ["noble"]}),
        },
        "t",
    )
    .unwrap();
    let tree = f.e.repo("debian").unwrap().tree_dir().join("dists/noble");
    let packages = "Package: libvendor\nVersion: 1\nArchitecture: amd64\n";
    let release = |comps: &str, sha: &str| {
        let rel = format!(
            "Suite: noble\nComponents: {comps}\nArchitectures: amd64 arm64\nSHA256:\n {sha} {} main/binary-amd64/Packages\n",
            packages.len()
        );
        std::fs::write(tree.join("Release"), rel).unwrap();
    };
    std::fs::create_dir_all(tree.join("main/binary-amd64")).unwrap();
    std::fs::write(tree.join("main/binary-amd64/Packages"), packages).unwrap();
    let sha = pkgpod_base::Digest::of(packages.as_bytes()).hex();
    release("main", &sha);
    f.e.update_settings("ppa", &json!({"deps_from": ["debian"]}))
        .unwrap();
    let r = f.e.repo("ppa").unwrap();
    let plan = |name: &str, arch: &str, needs: &str| {
        let extra = format!("Depends: {needs}\n");
        let deb = raw_deb(&control(name, "1.0", arch, &extra));
        let (sha256, size) = r.store().put_bytes(&deb).unwrap();
        let up = Upload {
            sha256,
            size,
            filename: None,
        };
        let f2 = pkgpod_deb::Deb;
        f.e.preview("ppa", "t", |cx, e| {
            pkgpod_engine::Format::ingest(&f2, cx, &up, &json!({}), e)
        })
    };
    // amd64 needs: met. arm64: no index, told, and refused.
    assert!(
        plan("tool", "amd64", "libvendor")
            .unwrap()
            .warnings
            .is_empty()
    );
    let err = plan("tool", "arm64", "libvendor").unwrap_err();
    let said = err.to_string();
    assert!(
        said.contains("tool 1.0 (arm64) in noble needs libvendor"),
        "{said}"
    );
    assert!(
        said.contains("deps_from debian: debian noble has no Packages for arm64"),
        "{said}"
    );
    // An index that is not what its Release says: told, nothing
    // refused.
    release("main", &"0".repeat(64));
    let p = plan("tool", "amd64", "libvendor").unwrap();
    assert!(
        p.warnings
            .iter()
            .any(|w| w.contains("changed since its Release")),
        "{:?}",
        p.warnings
    );
    assert!(
        p.warnings
            .contains(&"not refused (deps_check=block): deps_from was not read whole".into()),
        "{:?}",
        p.warnings
    );
    // A component that leaves its dist: not read, nothing refused.
    std::fs::write(
        tree.join("Release"),
        format!(
            "Components: ../x\nArchitectures: amd64\nSHA256:\n {sha} {} ../x/binary-amd64/Packages\n",
            packages.len()
        ),
    )
    .unwrap();
    let p = plan("tool", "amd64", "libvendor").unwrap();
    assert!(
        p.warnings
            .iter()
            .any(|w| w.contains("names \"../x/binary-amd64/Packages\", not a path under its dist")),
        "{:?}",
        p.warnings
    );
}

/// Each component publishes Contents-<arch>.gz of its packages' files
/// (architecture-independent ones in every architecture's, as in the
/// Packages indexes), listed in the Release; a package whose files were
/// not kept (taken in before pkgpod read them) has them read before the
/// next change of its repository takes the locks.
#[test]
fn contents_of_a_dist_by_architecture_and_of_packages_kept_before() {
    let Some(f) = fx() else { return };
    f.op(
        "dist-set",
        json!({"name": "noble", "architectures": ["amd64", "arm64"]}),
    )
    .unwrap();
    let hello = build_deb(f.dir.path(), "hello", "1.0.0", "amd64", "xz", "");
    let tool = build_deb(f.dir.path(), "tool", "1.0.0", "all", "gzip", "");
    f.upload(&hello, json!({})).unwrap();
    f.upload(&tool, json!({})).unwrap();
    let contents = |arch: &str| {
        let gz = f
            .served(&format!("dists/noble/main/Contents-{arch}.gz"))
            .unwrap();
        let mut text = String::new();
        use std::io::Read as _;
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_string(&mut text)
            .unwrap();
        text.lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        contents("amd64"),
        [
            "usr/share/hello/marker misc/hello",
            "usr/share/tool/marker misc/tool"
        ]
    );
    assert_eq!(contents("arm64"), ["usr/share/tool/marker misc/tool"]);
    assert_eq!(contents("all"), ["usr/share/tool/marker misc/tool"]);
    let rel = String::from_utf8(f.served("dists/noble/Release").unwrap()).unwrap();
    assert!(rel.contains(" main/Contents-amd64.gz\n"), "{rel}");

    // hello's list gone, as for a package taken in before: read again
    // before the next change.
    let r = f.e.repo("ppa").unwrap();
    let sha = r.store().put_file(&hello).unwrap().0;
    let side = r.store().side_path(&sha, pkgpod_deb::contents::SIDE);
    std::fs::remove_file(&side).unwrap();
    let world = build_deb(f.dir.path(), "world", "1.0.0", "arm64", "gzip", "");
    f.upload(&world, json!({})).unwrap();
    assert!(side.is_file());
    assert_eq!(contents("amd64").len(), 2, "{:?}", contents("amd64"));
}

/// The lines of dist noble's Contents file of `arch`, white space
/// folded.
fn contents_of(f: &Fx, arch: &str) -> Vec<String> {
    let gz = f
        .served(&format!("dists/noble/main/Contents-{arch}.gz"))
        .unwrap();
    let mut text = String::new();
    use std::io::Read as _;
    flate2::read::GzDecoder::new(&gz[..])
        .read_to_string(&mut text)
        .unwrap();
    text.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// A version builds only the Contents files whose packages, or their
/// lists, changed: the others are the previous version's (a list
/// changed in place without its length is not seen), and one built
/// again reads the lists as they are now.
#[test]
fn contents_are_built_again_only_where_their_packages_changed() {
    let Some(f) = fx() else { return };
    f.op(
        "dist-set",
        json!({"name": "noble", "architectures": ["amd64", "arm64"]}),
    )
    .unwrap();
    let hello = build_deb(f.dir.path(), "hello", "1.0.0", "amd64", "xz", "");
    let tool = build_deb(f.dir.path(), "tool", "1.0.0", "all", "gzip", "");
    f.upload(&hello, json!({})).unwrap();
    f.upload(&tool, json!({})).unwrap();
    let both = [
        "usr/share/hello/marker misc/hello",
        "usr/share/tool/marker misc/tool",
    ];
    assert_eq!(contents_of(&f, "amd64"), both);
    let r = f.e.repo("ppa").unwrap();
    let sha = r.store().put_file(&hello).unwrap().0;
    let side = r.store().side_path(&sha, pkgpod_deb::contents::SIDE);
    let len = std::fs::metadata(&side).unwrap().len() as usize;
    // hello's list said otherwise, at the same length: amd64's Contents
    // is not built again for a package of arm64.
    let same = format!("no list: {}\n", "x".repeat(len - 10));
    std::fs::write(&side, &same).unwrap();
    let world = build_deb(f.dir.path(), "world", "1.0.0", "arm64", "gzip", "");
    f.upload(&world, json!({})).unwrap();
    assert_eq!(contents_of(&f, "amd64"), both);
    assert_eq!(
        contents_of(&f, "arm64"),
        [
            "usr/share/tool/marker misc/tool",
            "usr/share/world/marker misc/world"
        ]
    );
    // Of another length: built again, of the list as it is.
    std::fs::write(&side, "no list: gone\n").unwrap();
    let acme = build_deb(f.dir.path(), "acme", "1.0.0", "arm64", "gzip", "");
    f.upload(&acme, json!({})).unwrap();
    assert_eq!(
        contents_of(&f, "amd64"),
        ["usr/share/tool/marker misc/tool"]
    );
}

/// A list cut short (empty, or not whole, as a crash may leave one) is
/// read from the package again: an empty one before the next change
/// takes the locks, one that cannot be read as its Contents is built.
#[test]
fn contents_lists_cut_short_are_read_again() {
    let Some(f) = fx() else { return };
    f.op(
        "dist-set",
        json!({"name": "noble", "architectures": ["amd64"]}),
    )
    .unwrap();
    let hello = build_deb(f.dir.path(), "hello", "1.0.0", "amd64", "xz", "");
    f.upload(&hello, json!({})).unwrap();
    let r = f.e.repo("ppa").unwrap();
    let sha = r.store().put_file(&hello).unwrap().0;
    let side = r.store().side_path(&sha, pkgpod_deb::contents::SIDE);
    let listed = Some(Ok(vec!["usr/share/hello/marker".to_string()]));
    for (cut, next) in [(&b""[..], "tool"), (&[0x1f, 0x8b, 8, 0][..], "acme")] {
        std::fs::write(&side, cut).unwrap();
        let deb = build_deb(f.dir.path(), next, "1.0.0", "all", "gzip", "");
        f.upload(&deb, json!({})).unwrap();
        assert_eq!(pkgpod_deb::contents::files_of(&r.store(), &sha), listed);
        let lines = contents_of(&f, "amd64");
        assert!(
            lines.contains(&"usr/share/hello/marker misc/hello".to_string()),
            "{lines:?}"
        );
    }
}

/// A package whose files were not kept has them read before the next
/// change of its repository takes the locks, whichever dist the change
/// touches: the dists it leaves as they were are not published again,
/// yet their packages are listed for the next version that publishes
/// them.
#[test]
fn contents_of_packages_kept_before_are_read_before_any_change() {
    let Some(f) = fx() else { return };
    for d in ["noble", "jammy"] {
        f.op("dist-set", json!({"name": d, "architectures": ["amd64"]}))
            .unwrap();
    }
    let hello = build_deb(f.dir.path(), "hello", "1.0.0", "amd64", "xz", "");
    f.upload(&hello, json!({"dists": ["noble"]})).unwrap();
    let r = f.e.repo("ppa").unwrap();
    let sha = r.store().put_file(&hello).unwrap().0;
    let side = r.store().side_path(&sha, pkgpod_deb::contents::SIDE);
    std::fs::remove_file(&side).unwrap();
    let world = build_deb(f.dir.path(), "world", "1.0.0", "amd64", "gzip", "");
    f.upload(&world, json!({"dists": ["jammy"]})).unwrap();
    let listed = Some(Ok(vec!["usr/share/hello/marker".to_string()]));
    assert_eq!(pkgpod_deb::contents::files_of(&r.store(), &sha), listed);
}

/// A version left out (by its catalog row's name and version) goes from
/// its dist's Packages and Contents, its file in the pool still; with
/// none left out they are the engine's. A dist published with some left
/// out is not reused without them.
#[test]
fn versions_left_out_of_the_indexes() {
    use pkgpod_engine::format::{Hidden, publish_hiding};
    let Some(f) = fx() else { return };
    f.op(
        "dist-set",
        json!({"name": "noble", "architectures": ["amd64"]}),
    )
    .unwrap();
    for (name, v) in [("hello", "1.0-1"), ("hello", "1.1-1"), ("world", "2.0")] {
        let deb = build_deb(f.dir.path(), name, v, "amd64", "gzip", "");
        f.upload(&deb, json!({})).unwrap().unwrap();
    }
    let r = f.e.repo("ppa").unwrap();
    let v = f.e.current(&r).unwrap().unwrap();
    let signer = Gpg(f.key.signer());
    let view = |prev, hidden: &Hidden| {
        publish_hiding(&f.e, &r, &v, &signer, prev, hidden)
            .unwrap()
            .unwrap()
    };
    let read = |view, path: &str| match f.e.objects().resolve(&view, path).unwrap() {
        Some(Entry::Blob { sha256, .. }) => Some(r.store().read(&sha256).unwrap()),
        _ => None,
    };
    let packages = |view| {
        String::from_utf8(read(view, "dists/noble/main/binary-amd64/Packages").unwrap()).unwrap()
    };
    let contents = |view| {
        let gz = read(view, "dists/noble/main/Contents-amd64.gz").unwrap();
        let mut text = String::new();
        use std::io::Read as _;
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_string(&mut text)
            .unwrap();
        text
    };
    let all = view(None, Hidden::none());
    let served = f.served("dists/noble/main/binary-amd64/Packages").unwrap();
    assert_eq!(packages(all).as_bytes(), served);
    assert!(packages(all).contains("Version: 1.1-1\n"));
    assert!(contents(all).contains("usr/share/world/marker"));
    let some: Hidden = [("hello", "1.1-1"), ("world", "2.0")].into_iter().collect();
    let left = view(Some(all), &some);
    let text = packages(left);
    assert!(text.contains("Version: 1.0-1\n"), "{text}");
    assert!(!text.contains("1.1-1") && !text.contains("world"), "{text}");
    assert!(!contents(left).contains("world"), "{}", contents(left));
    assert!(contents(left).contains("usr/share/hello/marker"));
    for pool in [
        "pool/main/h/hello/hello_1.1-1_amd64.deb",
        "pool/main/w/world/world_2.0_amd64.deb",
    ] {
        assert!(read(left, pool).is_some(), "{pool}");
    }
    let again = view(Some(left), Hidden::none());
    assert_eq!(packages(again), packages(all));
}
