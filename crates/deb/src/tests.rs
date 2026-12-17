// SPDX-License-Identifier: AGPL-3.0-only
use super::{Package, build};
use sha2::{Digest, Sha256};
use std::io::Read;

fn control(arch: &str, version: &str) -> String {
    format!(
        "Package: sample\nVersion: {version}\nArchitecture: {arch}\nMaintainer: CI <ci@example.test>\nDescription: Test fixture\n second line\n"
    )
}

fn archive(control: &str) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(control.len() as u64);
    header.set_mode(0o644);
    tar.append_data(&mut header, "./control", control.as_bytes())
        .unwrap();
    let data = tar.into_inner().unwrap();
    let mut ar = ar::Builder::new(Vec::new());
    for (name, bytes) in [
        ("debian-binary", &b"2.0\n"[..]),
        ("control.tar", &data),
        ("data.tar", &[0; 1024]),
    ] {
        ar.append(&ar::Header::new(name.into(), bytes.len() as u64), bytes)
            .unwrap();
    }
    ar.into_inner().unwrap()
}

fn package(arch: &str, version: &str, path: &str) -> Package {
    let bytes = archive(&control(arch, version));
    Package::read(bytes.as_slice(), path, "main").unwrap()
}

fn compile(
    arches: &[&str],
    packages: Vec<Package>,
) -> Result<std::collections::BTreeMap<String, Vec<u8>>, String> {
    let arches: Vec<String> = arches.iter().map(|s| s.to_string()).collect();
    build("noble", &["main".into()], &arches, packages, 1_750_000_000)
}

#[test]
fn package_metadata_describes_actual_published_bytes() {
    let mut text = control("amd64", "1:2.4~rc1-3");
    text.push_str("Filename: old.deb\nSize: 1\nSHA256: old\n");
    let data = archive(&text);
    let p = Package::read(&data[..], "pool/new.deb", "main").unwrap();
    assert_eq!(p.size, data.len() as u64);
    let sha256 = hex::encode(Sha256::digest(&data));
    assert_eq!(p.sha256, sha256);
    let files = compile(&["amd64"], vec![p]).unwrap();
    let plain = &files["dists/noble/main/binary-amd64/Packages"];
    let stanza = std::str::from_utf8(plain).unwrap();
    assert!(!stanza.contains("old"));
    assert!(stanza.contains("Description: Test fixture\n second line\n"));
    assert!(stanza.ends_with(&format!(
        "Filename: pool/new.deb\nSize: {}\nSHA256: {sha256}\n\n",
        data.len()
    )));
    let gz = &files["dists/noble/main/binary-amd64/Packages.gz"];
    let mut inflated = Vec::new();
    flate2::read::GzDecoder::new(&gz[..])
        .read_to_end(&mut inflated)
        .unwrap();
    assert_eq!(plain, &inflated);
    let release = std::str::from_utf8(&files["dists/noble/Release"]).unwrap();
    assert!(release.contains("Acquire-By-Hash: yes"));
    for (name, bytes) in [("Packages", plain), ("Packages.gz", gz)] {
        let hash = hex::encode(Sha256::digest(bytes));
        assert!(release.contains(&format!(
            " {hash} {} main/binary-amd64/{name}\n",
            bytes.len()
        )));
        let path = format!("dists/noble/main/binary-amd64/by-hash/SHA256/{hash}");
        assert_eq!(&files[&path], bytes);
    }
}

#[test]
fn all_architecture_can_be_dedicated_or_folded_into_each_native_index() {
    let packages = vec![
        package("all", "1", "pool/shared.deb"),
        package("amd64", "2", "pool/native.deb"),
    ];
    let native = compile(&["amd64", "arm64"], packages.clone()).unwrap();
    let index = |arch: &str| format!("dists/noble/main/binary-{arch}/Packages");
    assert!(!native.contains_key(&index("all")));
    for arch in ["amd64", "arm64"] {
        let body = std::str::from_utf8(&native[&index(arch)]).unwrap();
        assert_eq!(body.matches("Architecture: all").count(), 1);
        assert_eq!(body.contains("pool/native.deb"), arch == "amd64");
    }
    let all = compile(&["amd64", "arm64", "all"], packages).unwrap();
    assert_eq!(all[&index("all")], native[&index("arm64")]);
    assert!(all[&index("arm64")].is_empty());
    assert!(
        !std::str::from_utf8(&all[&index("amd64")])
            .unwrap()
            .contains("pool/shared.deb")
    );
}

#[test]
fn member_order_is_stable_and_conflicting_digests_block_generation() {
    let a = package("all", "1.0", "pool/a.deb");
    let b = package("all", "1.0", "pool/b.deb");
    let expected = compile(&["all"], vec![a.clone()]).unwrap();
    assert_eq!(compile(&["all"], vec![b, a.clone()]).unwrap(), expected);
    // dpkg considers the revisions 1.0-0 and 1.0 equal.
    let c = package("all", "1.0-0", "pool/c.deb");
    assert!(compile(&["all"], vec![a.clone(), c]).is_err());
    let d = package("amd64", "2", "pool/a.deb");
    assert!(compile(&["amd64"], vec![d, a]).is_err());
}

#[test]
fn rejects_incomplete_archives_and_bad_control_metadata() {
    let data = archive(&control("all", "1"));
    assert!(Package::read(&data[..data.len() - 1], "pool/sample.deb", "main").is_err());
    for text in [
        control("all", "1") + "package: duplicate\n",
        control("amd64 i386", "1"),
        control("all", "not-a-version"),
        control("all", "1") + &"a".repeat(1 << 20),
    ] {
        let data = archive(&text);
        assert!(Package::read(data.as_slice(), "pool/sample.deb", "main").is_err());
    }
}

#[test]
#[cfg(unix)]
#[ignore = "requires dpkg-deb with xz, zstd, gzip and none support"]
fn real_dpkg_control_compressions() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("package");
    std::fs::create_dir_all(root.join("DEBIAN")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(root.join("DEBIAN"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(root.join("DEBIAN/control"), control("all", "1.0-1")).unwrap();
    let file = tmp.path().join("output.deb");
    for compression in ["xz", "gzip", "zstd", "none"] {
        let result = std::process::Command::new("dpkg-deb")
            .args(["--build", "--root-owner-group"])
            .arg(format!("-Z{compression}"))
            .arg(&root)
            .arg(&file)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let data = std::fs::read(&file).unwrap();
        let pkg = Package::read(data.as_slice(), "pool/test.deb", "main").unwrap();
        assert_eq!(pkg.name, "sample");
        assert_eq!(pkg.sha256, hex::encode(Sha256::digest(data)));
    }
}

#[test]
fn source_set_is_complete_and_reproducible() {
    use crate::{SourceFiles, upstream};
    use pkgpod_model::Entry;
    let archive = b"payload";
    let sha = hex::encode(Sha256::digest(archive));
    let dsc = format!(
        "Format: 3.0 (native)\nSource: sample\nVersion: 2\nArchitecture: all\nChecksums-Sha256:\n {sha} 7 sample_2.tar.xz\n"
    );
    let file = |name: &str, bytes: &[u8]| Entry {
        path: format!("pool/main/s/{name}"),
        sha256: hex::encode(Sha256::digest(bytes)),
        size: bytes.len() as u64,
    };
    let descriptor = file("sample_2.dsc", dsc.as_bytes());
    let tar = file("sample_2.tar.xz", archive);
    let mut sources = SourceFiles::default();
    for (entry, bytes) in [(&tar, &archive[..]), (&descriptor, dsc.as_bytes())] {
        sources.push(bytes, entry).unwrap();
    }
    let packages = sources.packages().unwrap();
    assert!(compile(&["amd64"], packages.clone()).is_err());
    let source_only = compile(&["source"], packages.clone()).unwrap();
    let release = std::str::from_utf8(&source_only["dists/noble/Release"]).unwrap();
    assert!(release.lines().all(|line| line == line.trim_end()));
    assert!(!release.contains("/binary-"));
    let outputs = compile(&["amd64", "source"], packages).unwrap();
    let sources = &outputs["dists/noble/main/source/Sources"];
    assert_eq!(
        upstream::sources(sources).unwrap(),
        [descriptor.clone(), tar.clone()]
    );
    assert!(!outputs.contains_key("dists/noble/main/binary-source/Packages"));
    let release = &outputs["dists/noble/Release"];
    assert_eq!(upstream::indexes(release).unwrap().len(), 4);
    for bad in [None, Some(&b"changed"[..])] {
        let mut invalid = SourceFiles::default();
        invalid.push(dsc.as_bytes(), &descriptor).unwrap();
        if let Some(body) = bad {
            invalid.push(body, &file("sample_2.tar.xz", body)).unwrap();
        }
        assert!(invalid.packages().is_err());
    }
    let mut orphan = SourceFiles::default();
    orphan.push(&archive[..], &tar).unwrap();
    assert!(orphan.packages().is_err());
}

#[test]
fn sources_require_unique_limited_relative_paths_and_complete_hashes() {
    let hash = "ab".repeat(32);
    let valid = format!(
        "Directory: pool/main/sample\nChecksums-Sha256:\n {hash} 1 sample.dsc\n {hash} 2 sample.tar.gz"
    );
    for invalid in [
        valid.replace("pool/main", "../main"),
        valid.replace("sample.dsc", "../sample.dsc"),
        valid.replace("sample.dsc", "sample.tar.gz"),
        valid.replace("sample.dsc", "sample.bin"),
        valid.replace(&hash, "abcd"),
        format!("{valid}\n\n{}", valid.replace(" 2 ", " 1 ")),
    ] {
        assert!(crate::upstream::sources(invalid.as_bytes()).is_err());
    }
}
