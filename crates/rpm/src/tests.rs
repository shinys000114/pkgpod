// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};

fn header(tags: &[(u32, u32, u32, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0];
    let mut store = Vec::new();
    bytes.extend((tags.len() as u32).to_be_bytes());
    bytes.extend(
        tags.iter()
            .map(|x| x.3.len() as u32)
            .sum::<u32>()
            .to_be_bytes(),
    );
    for &(tag, typ, n, data) in tags {
        for value in [tag, typ, store.len() as u32, n] {
            bytes.extend(value.to_be_bytes());
        }
        store.extend_from_slice(data);
    }
    bytes.extend(store);
    bytes
}

fn fixture(payload: &[u8]) -> Vec<u8> {
    let mut lead = [0; 96];
    lead[..5].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb, 3]);
    let digest = format!("{}\0", hex::encode(Sha256::digest(payload)));
    let main = header(&[
        (1000, 6, 1, b"example\0"),
        (1001, 6, 1, b"1.0\0"),
        (1002, 6, 1, b"2\0"),
        (1003, 4, 1, &1u32.to_be_bytes()),
        (1004, 9, 1, b"hello & <world>\0"),
        (1022, 6, 1, b"noarch\0"),
        (1047, 8, 1, b"example\0"),
        (1112, 4, 1, &8u32.to_be_bytes()),
        (1113, 8, 1, b"1:1.0-2\0"),
        (1049, 8, 2, b"base\0rpmlib(A)\0"),
        (1048, 4, 2, &[0, 0, 2, 12, 0, 0, 0, 0]),
        (1050, 8, 2, b"3:2.0-1\0\0"),
        (1028, 4, 1, &123u32.to_be_bytes()),
        (1117, 8, 1, b"program\0"),
        (1118, 8, 1, b"/usr/bin/\0"),
        (1116, 4, 1, &0u32.to_be_bytes()),
        (5092, 8, 1, digest.as_bytes()),
        (5093, 4, 1, &8u32.to_be_bytes()),
    ]);
    let size = (main.len() + payload.len()) as u32;
    let mut bytes = lead.to_vec();
    bytes.extend(header(&[(1000, 4, 1, &size.to_be_bytes())]));
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    bytes.extend(main);
    bytes.extend(payload);
    bytes
}

fn checked_index(input: Vec<Package>) -> String {
    let output = build(input, 100).unwrap();
    assert_eq!(output.len(), 4);
    let index = std::str::from_utf8(&output["repodata/repomd.xml"]).unwrap();
    let mut primary = String::new();
    for (name, packed) in &output {
        if !name.ends_with(".gz") {
            continue;
        }
        let sum = hex::encode(Sha256::digest(packed));
        assert!(name.starts_with(&format!("repodata/{sum}-")));
        assert!(index.contains(&format!("href=\"{name}\"")));
        let mut xml = String::new();
        GzDecoder::new(packed.as_slice())
            .read_to_string(&mut xml)
            .unwrap();
        let open = hex::encode(Sha256::digest(xml.as_bytes()));
        assert!(index.contains(&open));
        assert!(index.contains(&format!("<open-size>{}</open-size>", xml.len())));
        if name.ends_with("-primary.xml.gz") {
            primary = xml;
        }
    }
    primary
}

#[test]
fn reads_dependencies_and_keeps_the_assigned_location() {
    let bytes = fixture(&[0; 70000]);
    let (files, truncated) = installed(&bytes, 10).unwrap();
    assert!(!truncated);
    assert_eq!(files[0].path, "/usr/bin/program");
    assert_eq!(files[0].size, 123);
    assert!(files[0].sha256.is_empty());
    let pkg = read(bytes.as_slice(), "Packages/a b.rpm").unwrap();
    assert_eq!(pkg.sha256, hex::encode(Sha256::digest(&bytes)));
    assert_eq!(pkg.evr(), "1:1.0-2");
    let xml = checked_index(vec![pkg]);
    assert!(xml.contains("name=\"base\" flags=\"GE\" epoch=\"3\" ver=\"2.0\" rel=\"1\" pre=\"1\""));
    assert!(xml.contains("href=\"Packages/a%20b.rpm\""));
    assert!(xml.contains("hello &amp; &lt;world&gt;"));
    assert!(xml.contains("<file>/usr/bin/program</file>"));
    assert!(!xml.contains("rpmlib("));
}

#[test]
fn duplicate_resolution_is_deterministic_and_conflicts_are_held() {
    let bytes = fixture(b"content");
    let a = read(bytes.as_slice(), "Packages/a.rpm").unwrap();
    let b = read(bytes.as_slice(), "Packages/b.rpm").unwrap();
    assert_eq!(
        build(vec![a.clone(), b.clone()], 42).unwrap(),
        build(vec![b.clone(), a.clone()], 42).unwrap()
    );
    let xml = checked_index(vec![b, a.clone()]);
    assert!(xml.contains("packages=\"1\"") && xml.contains("Packages/a.rpm"));
    let c = read(fixture(b"other").as_slice(), "Packages/c.rpm").unwrap();
    assert!(
        build(vec![a, c], 42)
            .unwrap_err()
            .contains("conflicting package")
    );
    assert!(checked_index(Vec::new()).contains("packages=\"0\""));
}

#[test]
fn incomplete_or_damaged_inputs_are_not_indexed() {
    let mut bytes = fixture(b"abc");
    for n in [0, 96, 107, 144, bytes.len() - 1] {
        assert!(read(&bytes[..n], "test.rpm").is_err());
    }
    *bytes.last_mut().unwrap() ^= 1;
    assert!(
        read(bytes.as_slice(), "test.rpm")
            .unwrap_err()
            .contains("payload digest")
    );
    let oversized = header(&[(1022, 8, u32::MAX, b"short")]);
    bytes.truncate(96);
    bytes.extend(oversized);
    assert!(
        read(bytes.as_slice(), "test.rpm")
            .unwrap_err()
            .contains("bounds")
    );
}
