// SPDX-License-Identifier: AGPL-3.0-only

//! Maven's rules for proxies and groups, which the server's proxy and
//! group serving ask: an artifact's `maven-metadata.xml` and what a
//! SNAPSHOT directory holds (documents, which change), a release's files
//! (which do not), the `.sha1` beside a file that it must hash to; what
//! a group asks its members for, and which file says that a hosted
//! member has an artifact.

use std::collections::BTreeSet;
use std::ops::Range;

use pkgpod_base::percent::percent_encode;
use pkgpod_engine::cache::CacheKind;
use pkgpod_proto::rules::{
    Asked, BoxFuture, Doc, Expect, FallbackCx, GroupAsk, GroupRules, MAX_FILE, MAX_PEEK, Made,
    ProxyCx, ProxyRules, limit_of,
};
use sha1::Digest as _;

/// Maven's rules, for its proxies and its groups.
pub struct Rules;

/// The checksums and signature beside a file: none has one of its own.
const CHECKSUMS: &[&str] = &[".sha1", ".md5", ".sha256", ".sha512", ".asc"];

/// The checksums beside a file: a digest's hex, as long as a peek reads
/// at most ([`MAX_PEEK`]).
const DIGESTS: &[&str] = &[".sha1", ".md5", ".sha256", ".sha512"];

/// `rel`'s segments each encoded, joined by `/`.
fn joined(rel: &[String]) -> String {
    rel.iter()
        .map(|s| percent_encode(s))
        .collect::<Vec<_>>()
        .join("/")
}

/// `path` (a name's, decoded, as a group puts it together) with each
/// segment encoded as [`joined`] encodes a request's: the same cache
/// path as the request for it, and no byte of the name raw in the
/// upstream's URL (a newline the URL would drop, a '?' or '#' that
/// would cut it, a '%' read again).
fn encoded(path: &str) -> String {
    path.split('/')
        .map(percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

/// Maven's layout: `<group>/<artifact>/maven-metadata.xml` and what a
/// SNAPSHOT directory holds change (metadata); a release's files do not.
/// The name is `groupId:artifactId`.
fn classify(rel: &[String]) -> Option<Asked> {
    let (file, dirs) = rel.split_last()?;
    if dirs.len() < 2 || file.starts_with('.') {
        return None;
    }
    let path = joined(rel);
    let bare = CHECKSUMS
        .iter()
        .find_map(|c| file.strip_suffix(c))
        .unwrap_or(file);
    if bare == "maven-metadata.xml" {
        let mut d = dirs.to_vec();
        if d.last().is_some_and(|v| v.ends_with("-SNAPSHOT")) {
            d.pop();
        }
        let (artifact, group) = d.split_last()?;
        return Some(Asked {
            path,
            kind: CacheKind::Meta,
            name: format!("{}:{artifact}", group.join(".")),
            version: String::new(),
            count: false,
            url: None,
            expect: None,
        });
    }
    let [group @ .., artifact, version] = dirs else {
        return None;
    };
    if group.is_empty() || !bare.starts_with(&format!("{artifact}-")) {
        return None;
    }
    let main = bare == format!("{artifact}-{version}.jar")
        || [".war", ".aar", ".ear"]
            .iter()
            .any(|e| bare == format!("{artifact}-{version}{e}"));
    Some(Asked {
        path,
        // A SNAPSHOT's files are replaced by later builds.
        kind: if version.ends_with("-SNAPSHOT") {
            CacheKind::Meta
        } else {
            CacheKind::File
        },
        name: format!("{}:{artifact}", group.join(".")),
        version: version.clone(),
        count: main && bare == file.as_str(),
        url: None,
        expect: None,
    })
}

/// Whether cache path `path` is an artifact's `maven-metadata.xml`, or
/// a checksum of it.
fn is_metadata(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or("");
    let bare = CHECKSUMS
        .iter()
        .find_map(|c| file.strip_suffix(c))
        .unwrap_or(file);
    bare == "maven-metadata.xml"
}

/// Whether `a` is an artifact's `maven-metadata.xml`, which lists its
/// versions: not a checksum of it, nor a SNAPSHOT version's (which
/// lists its builds).
fn is_versions(a: &Asked) -> bool {
    let mut segs = a.path.rsplit('/');
    a.kind == CacheKind::Meta
        && segs.next() == Some(crate::METADATA)
        && !segs.next().is_some_and(|d| d.ends_with("-SNAPSHOT"))
}

/// XML text `s` as it reads: the five entities XML predefines.
fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Where an element found in metadata is: its value (read as XML text,
/// trimmed), the text between its tags, and what leaves it out: its
/// line, where it has one to itself, else the element.
struct Found {
    value: String,
    inner: Range<usize>,
    whole: Range<usize>,
}

/// The first `<tag>` element of `text` at or after `from` that ends
/// before `to`.
fn element(text: &str, tag: &str, from: usize, to: usize) -> Option<Found> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let start = from + text.get(from..to)?.find(&open)?;
    let inner = start + open.len()..;
    let end = inner.start + text[inner.start..to].find(&close)?;
    let past = end + close.len();
    let line = text[..start].rfind('\n').map_or(0, |n| n + 1);
    let eol = text[past..].find('\n').map(|n| past + n + 1);
    let whole = match eol {
        Some(eol) if text[line..start].trim().is_empty() && text[past..eol].trim().is_empty() => {
            line..eol
        }
        _ => start..past,
    };
    Some(Found {
        value: unescape(text[inner.start..end].trim()),
        inner: inner.start..end,
        whole,
    })
}

/// The `<version>` elements of the `<versions>` of metadata `text`, in
/// its order; none where it has no `<versions>`.
fn version_elements(text: &str) -> Option<Vec<Found>> {
    let from = text.find("<versions>")?;
    let to = from + text[from..].find("</versions>")?;
    let mut out = Vec::new();
    let mut at = from;
    while let Some(f) = element(text, "version", at, to) {
        at = f.inner.end;
        out.push(f);
    }
    Some(out)
}

/// An artifact's metadata `bytes` with the versions `hidden` left out of
/// its `<versions>`. Its `<latest>` and `<release>`, where they name one
/// left out, name instead the last version left in the list's order
/// (`<release>` the last that is no SNAPSHOT), and go where none is
/// left. Every other byte is as it was: `bytes` as they are where
/// `hidden` is empty or they list no versions. None: not UTF-8, so not
/// read.
pub fn leave_out(bytes: &[u8], hidden: &BTreeSet<String>) -> Option<Vec<u8>> {
    if hidden.is_empty() {
        return Some(bytes.to_vec());
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let Some(versions) = version_elements(text) else {
        return Some(bytes.to_vec());
    };
    let left: Vec<&str> = versions
        .iter()
        .map(|f| f.value.as_str())
        .filter(|v| !hidden.contains(*v))
        .collect();
    let latest = left.last().copied();
    let release = left
        .iter()
        .rev()
        .find(|v| !v.ends_with("-SNAPSHOT"))
        .copied();
    let mut edits: Vec<(Range<usize>, String)> = versions
        .iter()
        .filter(|f| hidden.contains(&f.value))
        .map(|f| (f.whole.clone(), String::new()))
        .collect();
    for (tag, now) in [("latest", latest), ("release", release)] {
        if let Some(f) = element(text, tag, 0, text.len())
            && hidden.contains(&f.value)
        {
            edits.push(match now {
                Some(v) => (f.inner, crate::xml(v)),
                None => (f.whole, String::new()),
            });
        }
    }
    edits.sort_by_key(|(r, _)| r.start);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (r, with) in edits {
        out.push_str(&text[at..r.start]);
        out.push_str(&with);
        at = r.end;
    }
    out.push_str(&text[at..]);
    Some(out.into_bytes())
}

/// The hex of the digest that checksum file `ext` (`md5`, `sha1`,
/// `sha256`, `sha512`) holds of `data`, as Maven writes it.
fn digest_hex(ext: &str, data: &[u8]) -> Option<String> {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    Some(match ext {
        "md5" => hex(&md5::Md5::digest(data)),
        "sha1" => hex(&sha1::Sha1::digest(data)),
        "sha256" => hex(&sha2::Sha256::digest(data)),
        "sha512" => hex(&sha2::Sha512::digest(data)),
        _ => return None,
    })
}

/// The hex digest a `.sha1` file's text gives (its first word, of 40
/// hex digits), in lower case.
fn sha1_of(text: &str) -> Option<String> {
    let hex = text.split_whitespace().next()?;
    (hex.len() == 40 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

impl ProxyRules for Rules {
    fn classify(&self, rel: &[String]) -> Option<Asked> {
        classify(rel)
    }

    /// A release's file not kept yet must hash to what the `.sha1`
    /// beside it says, where the upstream has one that says it; a
    /// checksum, a document (metadata, a SNAPSHOT's file) needs nothing
    /// from the upstream first.
    fn prepare<'a>(
        &'a self,
        cx: &'a dyn ProxyCx,
        a: &'a mut Asked,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            if a.kind != CacheKind::File || CHECKSUMS.iter().any(|c| a.path.ends_with(c)) {
                return Ok(true);
            }
            if let Some(hex) = cx
                .peek(&format!("{}.sha1", a.path))
                .await
                .as_deref()
                .and_then(sha1_of)
            {
                a.expect = Some(Expect::Sha1(hex));
            }
            Ok(true)
        })
    }

    /// A checksum beside a file is a digest's hex, as a peek reads it. A
    /// SNAPSHOT's file is asked for again as a document is, but may be
    /// as large as a release's.
    fn limit(&self, a: &Asked) -> u64 {
        if DIGESTS.iter().any(|c| a.path.ends_with(c)) {
            MAX_PEEK
        } else if a.kind == CacheKind::Meta && !is_metadata(&a.path) {
            MAX_FILE
        } else {
            limit_of(a.kind)
        }
    }

    /// An artifact's metadata's versions, in its order; Maven's
    /// metadata says no time.
    fn versions(&self, a: &Asked, bytes: &[u8]) -> Option<Vec<(String, Option<i64>)>> {
        if !is_versions(a) {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        Some(
            version_elements(text)?
                .into_iter()
                .map(|f| (f.value, None))
                .collect(),
        )
    }

    /// An artifact's metadata, served as kept unless versions are left
    /// out of it.
    fn leaves_out(&self, a: &Asked) -> bool {
        is_versions(a)
    }

    /// An artifact's metadata without the versions left out
    /// ([`leave_out`]).
    fn make(&self, a: &Asked, doc: Doc<'_>) -> Made {
        if !is_versions(a) {
            return Made::Lost;
        }
        match leave_out(doc.bytes, doc.hidden) {
            Some(b) => Made::Reply(pkgpod_proto::reply::document(
                doc.headers,
                doc.head,
                "text/xml",
                b,
            )),
            None => Made::Unreadable("the upstream's maven-metadata.xml is not UTF-8"),
        }
    }

    /// The md5, sha1, sha256 and sha512 beside an artifact's metadata
    /// are of it (the `.asc` beside it is not: a signature of the
    /// upstream's whole document, which no other can be made of here).
    fn sum_of(&self, a: &Asked) -> Option<Asked> {
        let bare = DIGESTS.iter().find_map(|c| a.path.strip_suffix(c))?;
        let doc = Asked {
            path: bare.to_string(),
            ..a.clone()
        };
        is_versions(&doc).then_some(doc)
    }

    /// The hex digest Maven writes, of the metadata made without the
    /// versions left out.
    fn sum(&self, a: &Asked, doc: &[u8], hidden: &BTreeSet<String>) -> Option<String> {
        let ext = a.path.rsplit_once('.')?.1;
        digest_hex(ext, &leave_out(doc, hidden)?)
    }

    /// Groups name a Maven artifact by its directory: its metadata says
    /// whether the upstream has it.
    fn name_doc(&self, name: &str) -> Option<String> {
        Some(format!("{}/maven-metadata.xml", encoded(name)))
    }

    /// Fallbacks taken: a release's file comes from one where the
    /// `.sha1` beside it upstream said what it hashes to.
    fn check_settings(
        &self,
        _upstream: Option<&pkgpod_base::addr::Address>,
        _fallbacks: &[&pkgpod_base::addr::Address],
    ) -> Result<(), String> {
        Ok(())
    }

    /// A file is where every Maven repository has it: at its path under
    /// the fallback's address.
    fn locate<'a>(&'a self, cx: &'a dyn FallbackCx, a: &'a Asked) -> BoxFuture<'a, Option<String>> {
        let at = (a.kind == CacheKind::File).then(|| format!("{}{}", cx.base(), a.path));
        Box::pin(async move { at })
    }

    /// The proxy (and its exclude list) names an artifact by
    /// groupId:artifactId; a directory with no group is none.
    fn proxy_name(&self, name: &str) -> Option<String> {
        coordinates(name)
    }
}

/// The `groupId:artifactId` of an artifact's directory (`com/acme/x`);
/// none for a directory with no group.
fn coordinates(dir: &str) -> Option<String> {
    let (group, artifact) = dir.rsplit_once('/')?;
    Some(format!("{}:{artifact}", group.replace('/', ".")))
}

/// The state-tree directory of a Maven path's artifact
/// (`<group>/<artifact>/<version>/<file>`, `<group>/<artifact>/maven-metadata.xml`).
fn maven_key(rel: &[String]) -> Option<String> {
    let (file, dirs) = rel.split_last()?;
    if file.starts_with("maven-metadata.xml") {
        let mut d = dirs.to_vec();
        if d.last().is_some_and(|v| v.ends_with("-SNAPSHOT")) {
            d.pop();
        }
        return (!d.is_empty()).then(|| d.join("/"));
    }
    let [.., artifact, version] = dirs else {
        return None;
    };
    file.starts_with(&format!("{artifact}-"))
        .then(|| dirs[..dirs.len() - 1].join("/"))
        .filter(|_| !version.is_empty())
}

impl GroupRules for Rules {
    /// A member's label is nothing through a group; a directory is the
    /// members' listing (the address without its slash, the redirect to
    /// it); an artifact's paths are the first member's that has it, any
    /// other the first member's that answers it.
    fn ask(&self, rel: &[String], dir_url: bool) -> GroupAsk {
        let label = rel.first().is_some_and(|f| f.starts_with('@'));
        if label {
            GroupAsk::Nothing
        } else if dir_url {
            GroupAsk::Listing
        } else if rel.is_empty() {
            GroupAsk::Slash
        } else {
            maven_key(rel).map_or(GroupAsk::First, GroupAsk::Name)
        }
    }

    /// An artifact is named `groupId:artifactId`, as its catalog rows
    /// and its proxy name it; a directory with no group as it is.
    fn canon(&self, exact: &str) -> String {
        coordinates(exact).unwrap_or_else(|| exact.to_string())
    }

    /// An artifact is a directory with its metadata (com/acme/tools may
    /// be only the way to com.acme.tools:x).
    fn name_file(&self, key: &str) -> Option<String> {
        Some(format!("{key}/maven-metadata.xml"))
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    fn rel(p: &str) -> Vec<String> {
        p.split('/').map(str::to_string).collect()
    }

    /// An artifact's metadata as Maven Central writes it.
    const META: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<metadata>
  <groupId>org.acme</groupId>
  <artifactId>up</artifactId>
  <versioning>
    <latest>2.0.0-SNAPSHOT</latest>
    <release>1.1.0</release>
    <versions>
      <version>1.0.0</version>
      <version>1.1.0</version>
      <version>2.0.0-SNAPSHOT</version>
    </versions>
    <lastUpdated>20260101000000</lastUpdated>
  </versioning>
</metadata>
";

    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// An artifact's metadata lists its versions in its order; a
    /// SNAPSHOT version's, a checksum and a file list none.
    #[test]
    fn metadata_s_versions() {
        let a = Rules
            .classify(&rel("org/acme/up/maven-metadata.xml"))
            .unwrap();
        assert_eq!(
            Rules.versions(&a, META.as_bytes()).unwrap(),
            [
                ("1.0.0".to_string(), None),
                ("1.1.0".to_string(), None),
                ("2.0.0-SNAPSHOT".to_string(), None)
            ]
        );
        assert_eq!(Rules.versions(&a, b"<metadata/>"), None);
        for p in [
            "org/acme/up/maven-metadata.xml.sha1",
            "org/acme/up/1.0-SNAPSHOT/maven-metadata.xml",
            "org/acme/up/1.0.0/up-1.0.0.jar",
        ] {
            let other = Rules.classify(&rel(p)).unwrap();
            assert_eq!(Rules.versions(&other, META.as_bytes()), None, "{p}");
            assert!(!Rules.leaves_out(&other), "{p}");
        }
        assert!(Rules.leaves_out(&a) && !Rules.makes(&a));
    }

    /// Versions left out of an artifact's metadata go from its list, and
    /// a `<latest>` or `<release>` that names one names the last left
    /// instead (a release none that is a SNAPSHOT), or goes; every other
    /// byte stays. None left out: the metadata as kept, byte for byte,
    /// and its checksums the upstream's; else the checksums beside it
    /// are of what is made.
    #[test]
    fn a_proxy_leaves_versions_out_of_metadata() {
        use pkgpod_proto::body;
        let a = Rules
            .classify(&rel("org/acme/up/maven-metadata.xml"))
            .unwrap();
        let out = |bytes: &[u8], hidden: &[&str]| {
            String::from_utf8(leave_out(bytes, &set(hidden)).unwrap()).unwrap()
        };
        assert_eq!(out(META.as_bytes(), &[]), META);
        assert_eq!(out(META.as_bytes(), &["9.9.9"]), META);
        assert_eq!(
            out(META.as_bytes(), &["1.1.0"]),
            META.replace("      <version>1.1.0</version>\n", "")
                .replace("<release>1.1.0<", "<release>1.0.0<")
        );
        assert_eq!(
            out(META.as_bytes(), &["2.0.0-SNAPSHOT"]),
            META.replace("      <version>2.0.0-SNAPSHOT</version>\n", "")
                .replace("<latest>2.0.0-SNAPSHOT<", "<latest>1.1.0<")
        );
        assert_eq!(
            out(META.as_bytes(), &["1.0.0", "1.1.0", "2.0.0-SNAPSHOT"]),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<metadata>
  <groupId>org.acme</groupId>
  <artifactId>up</artifactId>
  <versioning>
    <versions>
    </versions>
    <lastUpdated>20260101000000</lastUpdated>
  </versioning>
</metadata>
"
        );
        // On one line, and a value as XML writes it.
        let one = "<metadata><versioning><latest>2&amp;x</latest><versions><version>1</version><version> 2&amp;x </version></versions></versioning></metadata>";
        assert_eq!(
            out(one.as_bytes(), &["2&x"]),
            "<metadata><versioning><latest>1</latest><versions><version>1</version></versions></versioning></metadata>"
        );
        // What it cannot read: as kept where nothing is left out.
        let bad = b"<metadata>\xff</metadata>";
        assert_eq!(leave_out(bad, &set(&[])).unwrap(), bad);
        assert_eq!(leave_out(bad, &set(&["1"])), None);
        let h = Default::default();
        let made = |bytes: &'static [u8], hidden: &[&str]| {
            let hidden = set(hidden);
            let doc = Doc {
                bytes,
                view: false,
                base: "http://h/mp/",
                headers: &h,
                head: false,
                hidden: &hidden,
            };
            match Rules.make(&a, doc) {
                Made::Reply(r) => Ok(now(body::to_bytes(r.into_body(), 1 << 16))
                    .unwrap()
                    .to_vec()),
                Made::Unreadable(w) => Err(w),
                Made::Lost => Err("lost"),
            }
        };
        assert_eq!(made(META.as_bytes(), &[]).unwrap(), META.as_bytes());
        let body = made(META.as_bytes(), &["1.1.0"]).unwrap();
        assert_eq!(body, out(META.as_bytes(), &["1.1.0"]).as_bytes());
        assert_eq!(
            made(bad, &["1"]).err(),
            Some("the upstream's maven-metadata.xml is not UTF-8")
        );
        // The checksums beside it are of the metadata made.
        let (md5, sha1, sha512) = crate::checksums(&body[..]).unwrap();
        let sha256 = pkgpod_base::Digest::of(&body).hex();
        for (ext, want) in [
            ("md5", md5),
            ("sha1", sha1),
            ("sha256", sha256),
            ("sha512", sha512),
        ] {
            let sum = Rules
                .classify(&rel(&format!("org/acme/up/maven-metadata.xml.{ext}")))
                .unwrap();
            assert_eq!(Rules.sum_of(&sum), Some(a.clone()), "{ext}");
            let got = Rules.sum(&sum, META.as_bytes(), &set(&["1.1.0"]));
            assert_eq!(got, Some(want), "{ext}");
        }
        let (_, sha1, _) = crate::checksums(META.as_bytes()).unwrap();
        let s = Rules
            .classify(&rel("org/acme/up/maven-metadata.xml.sha1"))
            .unwrap();
        assert_eq!(Rules.sum(&s, META.as_bytes(), &set(&[])), Some(sha1));
        assert_eq!(Rules.sum(&s, bad, &set(&["1"])), None);
        for p in [
            "org/acme/up/maven-metadata.xml.asc",
            "org/acme/up/maven-metadata.xml",
            "org/acme/up/1.0-SNAPSHOT/maven-metadata.xml.sha1",
            "org/acme/up/1.0.0/up-1.0.0.jar.sha1",
        ] {
            let other = Rules.classify(&rel(p)).unwrap();
            assert_eq!(Rules.sum_of(&other), None, "{p}");
        }
    }

    /// The most a proxy fetches for a path: metadata as a document, a
    /// release's file and a SNAPSHOT's alike as a file (a SNAPSHOT's is
    /// asked for again as a document is, but may be as large), and a
    /// checksum beside either as a peek reads it, 4 KiB; a signature as
    /// a file.
    #[test]
    fn caps_what_a_proxy_fetches_by_path() {
        use pkgpod_proto::rules::MAX_META;
        let snap = "org/acme/up/1.0-SNAPSHOT";
        let jar = "org/acme/up/1.0.0/up-1.0.0.jar";
        for (p, max) in [
            ("org/acme/up/maven-metadata.xml", MAX_META),
            ("org/acme/up/maven-metadata.xml.sha1", 4 << 10),
            (&format!("{snap}/maven-metadata.xml"), MAX_META),
            (&format!("{snap}/up-1.0-20261202.1-1.jar"), MAX_FILE),
            (&format!("{snap}/up-1.0-20261202.1-1.jar.md5"), 4 << 10),
            (jar, MAX_FILE),
            (&format!("{jar}.sha1"), 4 << 10),
            (&format!("{jar}.sha256"), 4 << 10),
            (&format!("{jar}.sha512"), 4 << 10),
            (&format!("{jar}.asc"), MAX_FILE),
        ] {
            let a = Rules.classify(&rel(p)).unwrap();
            assert_eq!(Rules.limit(&a), max, "{p}");
        }
    }

    /// What each request is, as a proxy asks its upstream for it: its
    /// kind, name, cache path, version and whether it counts. The paths
    /// are those clients ask (an artifact's metadata, a SNAPSHOT's,
    /// a group's, a release's files and their checksums and signature,
    /// a SNAPSHOT build, a file of another artifact, a hidden file, too
    /// few directories, a label) and edge cases: an empty segment, a
    /// checksum of a checksum, a segment that is encoded in the path
    /// and kept raw in the name.
    #[test]
    fn what_a_proxy_asks() {
        let file = CacheKind::File;
        let meta = CacheKind::Meta;
        // Kind, name, cache path, version, counted.
        type Is = (CacheKind, &'static str, &'static str, &'static str, bool);
        let rows: &[(&str, Option<Is>)] = &[
            (
                "org/acme/up/maven-metadata.xml",
                Some((
                    meta,
                    "org.acme:up",
                    "org/acme/up/maven-metadata.xml",
                    "",
                    false,
                )),
            ),
            (
                "org/acme/up/maven-metadata.xml.sha1",
                Some((
                    meta,
                    "org.acme:up",
                    "org/acme/up/maven-metadata.xml.sha1",
                    "",
                    false,
                )),
            ),
            (
                "org/acme/up/1.1.0-SNAPSHOT/maven-metadata.xml",
                Some((
                    meta,
                    "org.acme:up",
                    "org/acme/up/1.1.0-SNAPSHOT/maven-metadata.xml",
                    "",
                    false,
                )),
            ),
            (
                "org/acme/up/1.1.0-SNAPSHOT/up-1.1.0-20260101.100000-1.jar",
                Some((
                    meta,
                    "org.acme:up",
                    "org/acme/up/1.1.0-SNAPSHOT/up-1.1.0-20260101.100000-1.jar",
                    "1.1.0-SNAPSHOT",
                    false,
                )),
            ),
            // A group's directory's metadata names its last directory
            // as an artifact of what is before it.
            (
                "org/acme/maven-metadata.xml",
                Some((meta, "org:acme", "org/acme/maven-metadata.xml", "", false)),
            ),
            ("org/maven-metadata.xml", None),
            ("maven-metadata.xml", None),
            // A SNAPSHOT directory's alone, without a group, names the
            // group's last directory with an empty group.
            (
                "x/1.0-SNAPSHOT/maven-metadata.xml",
                Some((meta, ":x", "x/1.0-SNAPSHOT/maven-metadata.xml", "", false)),
            ),
            (
                "1.0-SNAPSHOT/x/maven-metadata.xml",
                Some((
                    meta,
                    "1.0-SNAPSHOT:x",
                    "1.0-SNAPSHOT/x/maven-metadata.xml",
                    "",
                    false,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.jar",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.jar",
                    "1.0.0",
                    true,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.war",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.war",
                    "1.0.0",
                    true,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.aar",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.aar",
                    "1.0.0",
                    true,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.ear",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.ear",
                    "1.0.0",
                    true,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.pom",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.pom",
                    "1.0.0",
                    false,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.module",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.module",
                    "1.0.0",
                    false,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0-sources.jar",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0-sources.jar",
                    "1.0.0",
                    false,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0-nope.jar",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0-nope.jar",
                    "1.0.0",
                    false,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.jar.sha1",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.jar.sha1",
                    "1.0.0",
                    false,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.jar.md5",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.jar.md5",
                    "1.0.0",
                    false,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.jar.sha256",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.jar.sha256",
                    "1.0.0",
                    false,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.jar.sha512",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.jar.sha512",
                    "1.0.0",
                    false,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.jar.asc",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.jar.asc",
                    "1.0.0",
                    false,
                )),
            ),
            // One checksum's suffix is taken off, not two.
            (
                "org/acme/up/1.0.0/up-1.0.0.jar.asc.sha1",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.jar.asc.sha1",
                    "1.0.0",
                    false,
                )),
            ),
            (
                "org/acme/up/1.0.0/up-1.0.0.pom.sha1",
                Some((
                    file,
                    "org.acme:up",
                    "org/acme/up/1.0.0/up-1.0.0.pom.sha1",
                    "1.0.0",
                    false,
                )),
            ),
            (
                "com/example/deep/lib/lib/2.0.0/lib-2.0.0.jar",
                Some((
                    file,
                    "com.example.deep.lib:lib",
                    "com/example/deep/lib/lib/2.0.0/lib-2.0.0.jar",
                    "2.0.0",
                    true,
                )),
            ),
            (
                "org/acme/odd~name/1.0+build/odd~name-1.0+build.jar",
                Some((
                    file,
                    "org.acme:odd~name",
                    "org/acme/odd~name/1.0+build/odd~name-1.0+build.jar",
                    "1.0+build",
                    true,
                )),
            ),
            ("org/acme/up/1.0.0/other-1.0.0.jar", None),
            ("org/acme/up/1.0.0/.up-1.0.0.jar", None),
            ("org/acme/up/1.0.0/.sha1", None),
            ("up/1.0.0/up-1.0.0.jar", None),
            ("org/up.jar", None),
            ("up.jar", None),
            ("", None),
            // A label is a directory as any: the proxy asks for it.
            (
                "@first/org/acme/up/1.0.0/up-1.0.0.jar",
                Some((
                    file,
                    "@first.org.acme:up",
                    "@first/org/acme/up/1.0.0/up-1.0.0.jar",
                    "1.0.0",
                    true,
                )),
            ),
            // An empty segment is a directory as any.
            (
                "org//up/1.0.0/up-1.0.0.jar",
                Some((file, "org.:up", "org//up/1.0.0/up-1.0.0.jar", "1.0.0", true)),
            ),
            (
                "org/acme/up//up-.jar",
                Some((file, "org.acme:up", "org/acme/up//up-.jar", "", true)),
            ),
            (
                "org/acme//maven-metadata.xml",
                Some((meta, "org.acme:", "org/acme//maven-metadata.xml", "", false)),
            ),
        ];
        for (p, want) in rows {
            let got = Rules.classify(&rel(p));
            let got = got.as_ref().map(|a| {
                assert_eq!((&a.url, &a.expect), (&None, &None), "{p}");
                (
                    a.kind,
                    a.name.as_str(),
                    a.path.as_str(),
                    a.version.as_str(),
                    a.count,
                )
            });
            assert_eq!(got, *want, "{p}");
        }
        // A segment with what a URL cannot hold raw (a space, a '?'
        // decoded from the request) is encoded in the path asked, and
        // raw in the name.
        let a = Rules
            .classify(&v(&["org", "a b?", "hello", "maven-metadata.xml"]))
            .unwrap();
        assert_eq!(a.path, "org/a%20b%3F/hello/maven-metadata.xml");
        assert_eq!(a.name, "org.a b?:hello");
    }

    /// A group looks an artifact up by its metadata, each directory
    /// encoded, as the proxy keeps its own request for it; the proxy's
    /// exclude list reads it as groupId:artifactId, and a directory
    /// with no group names nothing.
    #[test]
    fn the_document_that_names_an_artifact() {
        let rows: &[(&str, &str, Option<&str>)] = &[
            (
                "org/acme/hello",
                "org/acme/hello/maven-metadata.xml",
                Some("org.acme:hello"),
            ),
            (
                "org/a?b/hello",
                "org/a%3Fb/hello/maven-metadata.xml",
                Some("org.a?b:hello"),
            ),
            (
                "com/example/deep/lib/lib",
                "com/example/deep/lib/lib/maven-metadata.xml",
                Some("com.example.deep.lib:lib"),
            ),
            ("org//x", "org//x/maven-metadata.xml", Some("org.:x")),
            ("x", "x/maven-metadata.xml", None),
            ("", "/maven-metadata.xml", None),
        ];
        for (name, doc, proxied) in rows {
            assert_eq!(Rules.name_doc(name).as_deref(), Some(*doc), "{name:?}");
            assert_eq!(Rules.proxy_name(name).as_deref(), *proxied, "{name:?}");
            // The proxy's own request for that document is kept at the
            // same path.
            if !name.is_empty()
                && let Some(a) = Rules.classify(&rel(&format!("{name}/maven-metadata.xml")))
            {
                assert_eq!(a.path, *doc, "{name:?}");
            }
        }
        assert_eq!(
            Rules
                .classify(&v(&["org", "a?b", "hello", "maven-metadata.xml"]))
                .map(|a| a.path),
            Rules.name_doc("org/a?b/hello")
        );
    }

    /// What a group asks its members for each request: a label
    /// nothing, a directory the listing (its address without the slash
    /// the redirect to it), an artifact's metadata, a SNAPSHOT's and a
    /// version's files the first member that has the artifact, any
    /// other path the first member that answers it.
    #[test]
    fn what_a_group_asks() {
        let name = |s: &str| GroupAsk::Name(s.into());
        let rows: &[(&str, GroupAsk)] = &[
            ("org/acme/hello/maven-metadata.xml", name("org/acme/hello")),
            (
                "org/acme/hello/maven-metadata.xml.sha1",
                name("org/acme/hello"),
            ),
            (
                "org/acme/hello/maven-metadata.xml.md5",
                name("org/acme/hello"),
            ),
            (
                "org/acme/hello/1.2.0-SNAPSHOT/maven-metadata.xml",
                name("org/acme/hello"),
            ),
            (
                "org/acme/hello/1.2.0-SNAPSHOT/hello-1.2.0-20260102.100000-2.jar",
                name("org/acme/hello"),
            ),
            (
                "org/acme/hello/1.0.0/hello-1.0.0.jar",
                name("org/acme/hello"),
            ),
            (
                "org/acme/hello/1.0.0/hello-1.0.0.jar.sha1",
                name("org/acme/hello"),
            ),
            (
                "org/acme/hello/1.0.0/hello-1.0.0.pom",
                name("org/acme/hello"),
            ),
            (
                "org/acme/plugins/maven-metadata.xml",
                name("org/acme/plugins"),
            ),
            ("org/acme/maven-metadata.xml", name("org/acme")),
            ("x/maven-metadata.xml", name("x")),
            ("hello/1.0/hello-1.0.jar", name("hello")),
            // A name the metadata's begins with is the metadata's.
            ("org/acme/hello/maven-metadata.xmlx", name("org/acme/hello")),
            ("maven-metadata.xml", GroupAsk::First),
            ("1.0-SNAPSHOT/maven-metadata.xml", GroupAsk::First),
            ("org/acme/hello/1.0.0/other-1.0.0.jar", GroupAsk::First),
            ("org/acme/hello", GroupAsk::First),
            ("org/acme", GroupAsk::First),
            ("hello-1.0.jar", GroupAsk::First),
            // An empty version is none.
            ("org/acme/hello//hello-.jar", GroupAsk::First),
            // An empty directory is a directory as any.
            ("org//hello/1.0/hello-1.0.jar", name("org//hello")),
            (
                "@first/org/acme/hello/maven-metadata.xml",
                GroupAsk::Nothing,
            ),
            (
                "@first/org/acme/hello/1.0.0/hello-1.0.0.jar",
                GroupAsk::Nothing,
            ),
            ("@first", GroupAsk::Nothing),
            // A label further in is a directory as any.
            (
                "org/@first/hello/maven-metadata.xml",
                name("org/@first/hello"),
            ),
        ];
        for (p, want) in rows {
            assert_eq!(&Rules.ask(&rel(p), false), want, "{p}");
        }
        // With its slash, a directory is the members' listing; the
        // address without it, the redirect to it.
        for p in [
            "org/acme/hello",
            "org/acme",
            "missing",
            "org/acme/hello/1.0.0",
        ] {
            assert_eq!(Rules.ask(&rel(p), true), GroupAsk::Listing, "{p}");
        }
        assert_eq!(Rules.ask(&[], true), GroupAsk::Listing);
        assert_eq!(Rules.ask(&[], false), GroupAsk::Slash);
        assert_eq!(Rules.ask(&rel("@first"), true), GroupAsk::Nothing);
        // A group of maven has no note: its address is the listing.
        assert_eq!(Rules.note("g", "http://127.0.0.1:1/g/"), None);
    }

    /// A hosted member has an artifact where its metadata is.
    #[test]
    fn a_hosted_member_has_an_artifact_by_its_metadata() {
        assert_eq!(
            Rules.name_file("org/acme/hello").as_deref(),
            Some("org/acme/hello/maven-metadata.xml")
        );
    }

    /// The proxy a test's rules prepare for: the `.sha1` texts its
    /// upstream answers, by path, and the paths it was asked.
    struct Fake {
        sums: Vec<(&'static str, String)>,
        asked: Mutex<Vec<String>>,
    }

    impl ProxyCx for Fake {
        fn base(&self) -> &str {
            "https://up.example/maven/"
        }

        fn doc<'a>(&'a self, a: &'a Asked) -> BoxFuture<'a, Result<Option<Vec<u8>>, String>> {
            panic!("no document is read for {}", a.path)
        }

        fn peek<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Option<String>> {
            self.asked.lock().unwrap().push(path.to_string());
            let t = self
                .sums
                .iter()
                .find(|(p, _)| *p == path)
                .map(|(_, t)| t.clone());
            Box::pin(async move { t })
        }
    }

    /// `f`'s answer: the fake proxy's futures are ready at once.
    fn now<T>(f: impl Future<Output = T>) -> T {
        let mut f = std::pin::pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(t) => t,
            Poll::Pending => panic!("not ready"),
        }
    }

    /// A release's file not kept yet must hash to what the `.sha1`
    /// beside it says (its first word, of 40 hex digits, in lower case):
    /// one the upstream has not, or that says no such digest, leaves it
    /// to be fetched as it is. A checksum, a signature, a SNAPSHOT's
    /// file and metadata ask the upstream nothing first. The file is
    /// there all the same.
    #[test]
    fn a_release_s_file_hashes_to_its_sha1() {
        let up = "org/acme/up/1.0.0/up-1.0.0";
        let sum = "AB".repeat(20);
        let fake = || Fake {
            sums: vec![
                (
                    "org/acme/up/1.0.0/up-1.0.0.jar.sha1",
                    format!("{sum}  up-1.0.0.jar\n"),
                ),
                ("org/acme/up/1.0.0/up-1.0.0.pom.sha1", "abc\n".into()),
                ("org/acme/up/1.0.0/up-1.0.0.war.sha1", "g".repeat(40)),
                ("org/acme/up/1.0.0/up-1.0.0-sources.jar.sha1", String::new()),
            ],
            asked: Mutex::new(Vec::new()),
        };
        let rows: &[(String, Option<Expect>, &[&str])] = &[
            (
                format!("{up}.jar"),
                Some(Expect::Sha1(sum.to_ascii_lowercase())),
                &["org/acme/up/1.0.0/up-1.0.0.jar.sha1"],
            ),
            (
                format!("{up}.pom"),
                None,
                &["org/acme/up/1.0.0/up-1.0.0.pom.sha1"],
            ),
            (
                format!("{up}.war"),
                None,
                &["org/acme/up/1.0.0/up-1.0.0.war.sha1"],
            ),
            (
                format!("{up}-sources.jar"),
                None,
                &["org/acme/up/1.0.0/up-1.0.0-sources.jar.sha1"],
            ),
            (
                format!("{up}.ear"),
                None,
                &["org/acme/up/1.0.0/up-1.0.0.ear.sha1"],
            ),
            (format!("{up}.jar.sha1"), None, &[]),
            (format!("{up}.jar.md5"), None, &[]),
            (format!("{up}.jar.sha256"), None, &[]),
            (format!("{up}.jar.sha512"), None, &[]),
            (format!("{up}.jar.asc"), None, &[]),
            ("org/acme/up/maven-metadata.xml".into(), None, &[]),
            (
                "org/acme/up/1.1.0-SNAPSHOT/up-1.1.0-20260101.100000-1.jar".into(),
                None,
                &[],
            ),
        ];
        for (p, want, asked) in rows {
            let cx = fake();
            let mut a = Rules.classify(&rel(p)).unwrap();
            let r = now(Rules.prepare(&cx, &mut a));
            assert_eq!(r, Ok(true), "{p}");
            assert_eq!(&a.expect, want, "{p}");
            assert_eq!(*cx.asked.lock().unwrap(), *asked, "{p}");
            assert_eq!(a.url, None, "{p}");
        }
        // An encoded name is asked for as the cache path has it.
        let cx = fake();
        let mut a = Rules
            .classify(&v(&["org", "a?b", "up", "1.0.0", "up-1.0.0.jar"]))
            .unwrap();
        assert_eq!(now(Rules.prepare(&cx, &mut a)), Ok(true));
        assert_eq!(
            *cx.asked.lock().unwrap(),
            ["org/a%3Fb/up/1.0.0/up-1.0.0.jar.sha1"]
        );
    }

    /// The digest of a `.sha1`'s text: its first word, of 40 hex
    /// digits, in lower case.
    #[test]
    fn a_sha1_file_s_digest() {
        let ab = "ab".repeat(20);
        let rows: &[(String, Option<String>)] = &[
            (ab.clone(), Some(ab.clone())),
            ("AB".repeat(20), Some(ab.clone())),
            (format!("  {ab}  hello-1.0.0.jar\n"), Some(ab.clone())),
            (format!("{ab}\r\n"), Some(ab.clone())),
            ("ab".repeat(21), None),
            ("ab".repeat(19), None),
            ("g".repeat(40), None),
            (format!("hello-1.0.0.jar {ab}"), None),
            (String::new(), None),
            ("\n".into(), None),
        ];
        for (t, want) in rows {
            assert_eq!(sha1_of(t), *want, "{t:?}");
        }
    }

    /// A fallback at `base` whose every document is `doc` (none: none),
    /// noting what it was asked, in what.
    struct Fb {
        base: &'static str,
        doc: Option<Vec<u8>>,
        asked: std::sync::Mutex<Vec<(String, Option<&'static str>)>>,
    }

    impl pkgpod_proto::rules::FallbackCx for Fb {
        fn base(&self) -> &str {
            self.base
        }

        fn get<'a>(
            &'a self,
            url: &'a str,
            accept: Option<&'static str>,
            _limit: u64,
        ) -> BoxFuture<'a, Option<Vec<u8>>> {
            self.asked.lock().unwrap().push((url.to_string(), accept));
            let doc = self.doc.clone();
            Box::pin(async move { doc })
        }
    }

    fn fb(base: &'static str, doc: Option<&[u8]>) -> Fb {
        Fb {
            base,
            doc: doc.map(<[u8]>::to_vec),
            asked: Default::default(),
        }
    }

    /// Where `a` is at `cx`, as the rules find it.
    fn located(cx: &Fb, a: &Asked) -> Option<String> {
        let mut f = Rules.locate(cx, a);
        let mut w = std::task::Context::from_waker(std::task::Waker::noop());
        match std::future::Future::poll(f.as_mut(), &mut w) {
            std::task::Poll::Ready(at) => at,
            std::task::Poll::Pending => panic!("not ready"),
        }
    }

    /// A release's file whose `.sha1` the upstream gave is at its path
    /// under a fallback, as at every Maven repository; metadata comes
    /// from no fallback. Fallbacks are taken.
    #[test]
    fn fallback_a_file_is_at_its_path_there() {
        let at = fb("http://127.0.0.1:9/maven2/", None);
        let mut a = Rules
            .classify(&rel("org/acme/up/1.0.0/up-1.0.0.jar"))
            .unwrap();
        a.expect = Some(Expect::Sha1("00".repeat(20)));
        assert_eq!(
            located(&at, &a).as_deref(),
            Some("http://127.0.0.1:9/maven2/org/acme/up/1.0.0/up-1.0.0.jar")
        );
        let meta = Rules
            .classify(&rel("org/acme/up/maven-metadata.xml"))
            .unwrap();
        assert_eq!(located(&at, &meta), None);
        let up = pkgpod_base::addr::Address::parse(
            "http://127.0.0.1:9/maven2/",
            pkgpod_base::addr::Use::ProxyUpstream { format: "maven" },
        )
        .unwrap();
        assert_eq!(Rules.check_settings(Some(&up), &[&up]), Ok(()));
    }
}
