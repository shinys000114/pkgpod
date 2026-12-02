// SPDX-License-Identifier: AGPL-3.0-only

//! The content types of the served trees' names as the serving module
//! wrote them for every format, kept here as they were so that what it
//! answers can be held to them while they move into the formats. Each
//! is asked of many paths: the patterns of the Cache-Control rows the
//! serving module once had for every format and their pieces, the names
//! the content types know, at the top and under one and two
//! directories, in other cases, and the paths the e2e tests and the
//! replay's seeds ask for. (The Cache-Control rows themselves are each
//! format's now: see `tree_rule`.)

use std::collections::BTreeSet;
use std::path::Path;

use super::content_type;

/// The Cache-Control rows every format's tree once had, whose patterns
/// make paths to ask.
const TABLE: [(&str, &str); 28] = [
    ("**/by-hash/**", "public, max-age=31536000, immutable"),
    ("dists/**", "no-cache"),
    ("pool/**", "no-cache"),
    ("project/trace/**", "no-cache"),
    ("**/*SUMS*", "no-cache"),
    ("**/*.sha256", "no-cache"),
    ("**/*.sha512", "no-cache"),
    // Indexes made per version: always revalidated (by ETag), so a
    // cache in between never serves one an upload replaced.
    ("**/APKINDEX.tar.gz", "no-cache"),
    ("**/repodata.json", "no-cache"),
    ("**/PACKAGES*", "no-cache"),
    ("**/repodata/repomd.xml*", "no-cache"),
    ("**/*.db", "no-cache"),
    ("**/*.db.*", "no-cache"),
    ("**/*.files", "no-cache"),
    ("**/*.files.*", "no-cache"),
    ("index.yaml", "no-cache"),
    ("versions", "no-cache"),
    ("names", "no-cache"),
    ("*specs.4.8.gz", "no-cache"),
    ("info/*", "no-cache"),
    ("**/maven-metadata.xml*", "no-cache"),
    ("**/*.md5", "no-cache"),
    ("**/*.sha1", "no-cache"),
    ("key.asc", "no-cache"),
    // ipk feeds: the index and its signature change together.
    ("**/Packages", "no-cache"),
    ("**/Packages.*", "no-cache"),
    ("key.pub", "no-cache"),
    ("**", "public, max-age=3600"),
];

/// The content type of a name as it was, with the arm that gave it.
fn was_content_type(name: &str) -> (usize, &'static str) {
    let base = name.rsplit('/').next().unwrap_or(name);
    match base.rsplit_once('.').map(|(_, e)| e) {
        _ if matches!(
            base,
            "Release" | "InRelease" | "Packages" | "Sources" | "Contents"
        ) =>
        {
            (0, "text/plain; charset=utf-8")
        }
        _ if base == "key.asc" => (1, "application/pgp-keys"),
        Some("deb" | "udeb") => (2, "application/vnd.debian.binary-package"),
        Some("gpg" | "asc") => (3, "application/pgp-signature"),
        Some("gz" | "tgz") => (4, "application/gzip"),
        Some("xz") => (5, "application/x-xz"),
        Some("zst") => (6, "application/zstd"),
        Some("bz2") => (7, "application/x-bzip2"),
        Some("json") => (8, "application/json"),
        Some("html" | "htm") => (9, "text/html; charset=utf-8"),
        Some("txt" | "md" | "sha256" | "sha512" | "sum") => (10, "text/plain; charset=utf-8"),
        Some("iso" | "img") => (11, "application/octet-stream"),
        Some("tar") => (12, "application/x-tar"),
        Some("zip") => (13, "application/zip"),
        _ if base.contains("SUMS") => (14, "text/plain; charset=utf-8"),
        _ => (15, "application/octet-stream"),
    }
}

/// A pattern's pieces made paths: `**` as nothing, one and two
/// directories; `*` as nothing, a word and a dotted word.
fn expand(pattern: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    for seg in pattern.split('/') {
        let choices: Vec<String> = if seg == "**" {
            vec![String::new(), "a".into(), "a/b".into()]
        } else {
            let mut v = vec![String::new()];
            for (i, part) in seg.split('*').enumerate() {
                v = v
                    .into_iter()
                    .flat_map(|s| {
                        let stars: &[&str] = if i == 0 { &[""] } else { &["", "x", "a.b"] };
                        stars.iter().map(move |st| format!("{s}{st}{part}"))
                    })
                    .collect();
            }
            v
        };
        out = out
            .into_iter()
            .flat_map(|s| {
                choices
                    .iter()
                    .map(move |c| match (s.is_empty(), c.is_empty()) {
                        (_, true) => s.clone(),
                        (true, false) => c.clone(),
                        (false, false) => format!("{s}/{c}"),
                    })
            })
            .collect();
    }
    out
}

/// The string literals of a source file that may be paths, with each
/// `{…}` of a format string as a word.
fn literals(src: &str) -> Vec<String> {
    // A quote as a character ('"') opens no string: taken for one, it
    // would pair each later quote of the file with the wrong one.
    let src = src.replace("'\"'", "''");
    let mut out = Vec::new();
    let mut rest = src.as_str();
    while let Some(i) = rest.find('"') {
        rest = &rest[i + 1..];
        let mut s = String::new();
        let mut chars = rest.char_indices();
        let mut end = rest.len();
        while let Some((j, c)) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '"' => {
                    end = j;
                    break;
                }
                c => s.push(c),
            }
        }
        rest = &rest[(end + 1).min(rest.len())..];
        let mut word = String::new();
        let mut depth = 0;
        for c in s.chars() {
            match c {
                '{' => {
                    if depth == 0 {
                        word.push('x');
                    }
                    depth += 1;
                }
                '}' => depth = (depth - 1).max(0),
                c if depth == 0 => word.push(c),
                _ => {}
            }
        }
        let pathlike = word.len() <= 200
            && (word.contains('/') || word.contains('.'))
            && !word.contains("://")
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._/@+~%:-".contains(c));
        if pathlike {
            out.push(word);
        }
    }
    out
}

/// The paths the e2e tests and the replay's seeds ask for (each as is,
/// and without its first one and two segments: the repository's name
/// and a label).
fn seed_paths() -> BTreeSet<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files: Vec<_> = std::fs::read_dir(root.join("crates/cli/tests/e2e"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "rs"))
        .collect();
    files.sort();
    let e2e = files.len();
    let mut in_e2e = 0;
    for dir in ["tools/replay", "tools/replay/formats"] {
        let mut py: Vec<_> = std::fs::read_dir(root.join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "py"))
            .collect();
        py.sort();
        files.extend(py);
    }
    let mut out = BTreeSet::new();
    for (i, f) in files.iter().enumerate() {
        let found = literals(&std::fs::read_to_string(f).unwrap());
        if i < e2e {
            in_e2e += found.len();
        }
        for p in found {
            let rel = p.trim_start_matches('/');
            let mut segs = rel.splitn(3, '/');
            let _ = segs.next();
            if let Some(after) = segs.next() {
                let tail = segs.next().unwrap_or("");
                out.insert(if tail.is_empty() {
                    after.to_string()
                } else {
                    format!("{after}/{tail}")
                });
                if !tail.is_empty() {
                    out.insert(tail.to_string());
                }
            }
            out.insert(p);
        }
    }
    assert!(in_e2e > 1000, "the e2e tests: {in_e2e} paths");
    assert!(out.len() > 2000, "{} seed paths", out.len());
    out
}

/// Every path to ask.
fn paths() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    // Every pattern, and its pieces, with what may follow them.
    for (p, _) in TABLE {
        names.insert(p.to_string());
        for e in expand(p) {
            for tail in ["", ".gz", ".sig", ".asc", "/x"] {
                names.insert(format!("{e}{tail}"));
            }
        }
    }
    // The names the content types know, alone and with each extension.
    let exts = [
        "", "deb", "udeb", "gpg", "asc", "gz", "tgz", "xz", "zst", "bz2", "json", "html", "htm",
        "txt", "md", "sha256", "sha512", "sum", "iso", "img", "tar", "zip", "rpm", "apk", "ipk",
        "sig", "pub", "db", "files", "xml", "yaml", "jar", "pom", "md5", "sha1", "Release",
    ];
    for base in [
        "Release",
        "InRelease",
        "Packages",
        "Sources",
        "Contents",
        "key.asc",
        "key",
        "SUMS",
        "SHA256SUMS",
        "MD5SUMS",
        "x",
        "a.tar",
        "Release.x",
        "",
    ] {
        for x in exts {
            names.insert(match (base.is_empty(), x.is_empty()) {
                (_, true) => base.to_string(),
                (true, false) => format!(".{x}"),
                (false, false) => format!("{base}.{x}"),
            });
        }
    }
    // Named by their content, or nearly.
    let hex = "0123456789abcdef".repeat(4);
    for h in [
        hex.clone(),
        hex.to_uppercase(),
        hex[1..].to_string(),
        format!("{hex}0"),
        format!("{}g", &hex[1..]),
    ] {
        for f in [
            format!("{h}-primary.xml.gz"),
            format!("{h}-x"),
            format!("{h}-"),
            h.clone(),
        ] {
            names.insert(format!("repodata/{f}"));
            names.insert(format!("repodata/x/{f}"));
            names.insert(format!("by-hash/{f}"));
            names.insert(format!("by-hashx/{f}"));
            names.insert(f);
        }
    }
    names.extend(["", "/", "a/", "by-hash", "by-hash/", "x/by-hash"].map(String::from));
    // Each at the top, under one and two directories and under those
    // the rows name; in other cases; with a leading slash.
    let mut out = BTreeSet::new();
    for n in &names {
        for case in [n.clone(), n.to_lowercase(), n.to_uppercase()] {
            for dir in [
                "",
                "a/",
                "a/b/",
                "dists/",
                "pool/",
                "project/trace/",
                "info/",
                "x/by-hash/",
                "repodata/",
                "src/contrib/",
            ] {
                out.insert(format!("{dir}{case}"));
                out.insert(format!("/{dir}{case}"));
            }
        }
    }
    for p in seed_paths() {
        for case in [p.clone(), p.to_lowercase(), p.to_uppercase()] {
            out.insert(format!("/{}", case.trim_start_matches('/')));
            out.insert(case);
        }
    }
    out
}

#[test]
fn content_types_are_as_they_were() {
    let mut arms = [0usize; 16];
    for p in &paths() {
        let (arm, was) = was_content_type(p);
        arms[arm] += 1;
        assert_eq!(content_type(p), was, "{p:?}");
    }
    for (i, n) in arms.iter().enumerate() {
        assert!(*n > 0, "arm {i} answered no name");
    }
}
