// SPDX-License-Identifier: AGPL-3.0-only

//! go's rules for proxies and groups, which the server's proxy and
//! group serving ask: a module's version list and `@latest` (documents,
//! at the module proxy's paths) and a version's .info, .mod and .zip
//! (files, the .zip a download); what a group asks its members for, and
//! the lines of its note that set GOPROXY.

use std::collections::BTreeSet;

use http::StatusCode;
use pkgpod_base::percent::percent_encode;
use pkgpod_engine::cache::CacheKind;
use pkgpod_proto::body::Response;
use pkgpod_proto::rules::{Asked, Doc, GroupAsk, GroupRules, Made, ProxyRules, rfc3339};
use serde_json::Value;

/// go's rules, for its proxies and its groups.
pub struct Rules;

/// `rel`'s segments each encoded, joined by `/`.
fn joined(rel: &[String]) -> String {
    rel.iter()
        .map(|s| percent_encode(s))
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether `segs`, a go path's part before `@v` or `@latest`, name a
/// module: some, and none a label. A module path holds no '@', so
/// `@first/<module>` (or a label at any other place) names none, and is
/// asked of no member and no upstream.
pub fn module<S: AsRef<str>>(segs: &[S]) -> bool {
    !segs.is_empty() && !segs.iter().any(|s| s.as_ref().starts_with('@'))
}

/// Go's module proxy protocol: `<module>/@v/list`, `<module>/@latest`
/// (metadata), `<module>/@v/<version>.info|.mod|.zip` (files). A file's
/// version is as its list and the states name it: its path's escaped
/// capitals (`v1.0.0-!r!c1`) unescaped (`v1.0.0-RC1`); one not escaped
/// as go escapes is as it is.
fn classify(rel: &[String]) -> Option<Asked> {
    let at = rel.iter().position(|s| s == "@v" || s == "@latest")?;
    if !module(&rel[..at]) {
        return None;
    }
    let name = rel[..at].join("/");
    let path = joined(rel);
    match &rel[at..] {
        [l] if l == "@latest" => Some(Asked {
            path,
            kind: CacheKind::Meta,
            name,
            version: String::new(),
            count: false,
            url: None,
            expect: None,
        }),
        [v, l] if v == "@v" && l == "list" => Some(Asked {
            path,
            kind: CacheKind::Meta,
            name,
            version: String::new(),
            count: false,
            url: None,
            expect: None,
        }),
        [v, f] if v == "@v" => {
            let (ver, ext) = f.rsplit_once('.')?;
            if !matches!(ext, "info" | "mod" | "zip") || !ver.starts_with('v') {
                return None;
            }
            Some(Asked {
                path,
                kind: CacheKind::File,
                name,
                version: crate::unescape(ver).unwrap_or_else(|| ver.to_string()),
                count: ext == "zip",
                url: None,
                expect: None,
            })
        }
        _ => None,
    }
}

/// Whether `a` is a module's version list, `<module>/@v/list`.
fn is_list(a: &Asked) -> bool {
    a.kind == CacheKind::Meta && a.path.ends_with("/@v/list")
}

/// Whether `a` is a module's `<module>/@latest`.
fn is_latest(a: &Asked) -> bool {
    a.kind == CacheKind::Meta && a.path.ends_with("/@latest")
}

/// The version and time of an `@latest` or a `@v/<version>.info` body
/// (`{"Version": …, "Time": …}`): the time in seconds since the Unix
/// epoch, where it gives one. None: not such a body.
pub fn read_info(body: &[u8]) -> Option<(String, Option<i64>)> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let version = v.get("Version")?.as_str()?.to_string();
    Some((version, v["Time"].as_str().and_then(rfc3339)))
}

/// The time a `@v/<version>.info` body says the version was made at,
/// in seconds since the Unix epoch: what a module's version list, which
/// says no time, is read with.
pub fn info_time(body: &[u8]) -> Option<i64> {
    read_info(body)?.1
}

/// Version list `bytes` with the lines of the versions `hidden` left
/// out, every other line as it is: `bytes` as they are where `hidden`
/// is empty.
pub fn leave_out(bytes: &[u8], hidden: &BTreeSet<String>) -> Vec<u8> {
    if hidden.is_empty() {
        return bytes.to_vec();
    }
    bytes
        .split_inclusive(|b| *b == b'\n')
        .filter(|l| !std::str::from_utf8(l).is_ok_and(|l| hidden.contains(l.trim())))
        .flatten()
        .copied()
        .collect()
}

impl ProxyRules for Rules {
    fn classify(&self, rel: &[String]) -> Option<Asked> {
        classify(rel)
    }

    /// A version list's versions, a line each, with no time; `@latest`'s
    /// one, with its time.
    fn versions(&self, a: &Asked, bytes: &[u8]) -> Option<Vec<(String, Option<i64>)>> {
        if is_list(a) {
            let text = std::str::from_utf8(bytes).ok()?;
            Some(
                text.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(|l| (l.to_string(), None))
                    .collect(),
            )
        } else if is_latest(a) {
            read_info(bytes).map(|i| vec![i])
        } else {
            None
        }
    }

    /// A version list and `@latest`, served as kept unless versions are
    /// left out of them.
    fn leaves_out(&self, a: &Asked) -> bool {
        is_list(a) || is_latest(a)
    }

    /// A version list without the lines of the versions left out; an
    /// `@latest` that names one is none (404: go then reads the list).
    /// As the hosted proxy answers its own.
    fn make(&self, a: &Asked, doc: Doc<'_>) -> Made {
        let body = if is_list(a) {
            leave_out(doc.bytes, doc.hidden)
        } else if is_latest(a) {
            if !doc.hidden.is_empty()
                && read_info(doc.bytes).is_some_and(|(v, _)| doc.hidden.contains(&v))
            {
                return Made::Lost;
            }
            doc.bytes.to_vec()
        } else {
            return Made::Lost;
        };
        let ct = match is_list(a) {
            true => "text/plain; charset=utf-8",
            false => "application/json",
        };
        Made::Reply(pkgpod_proto::reply::document(
            doc.headers,
            doc.head,
            ct,
            body,
        ))
    }

    /// A module's version list: the upstream has a module if it lists
    /// its versions.
    fn name_doc(&self, name: &str) -> Option<String> {
        let segs: Vec<&str> = name.split('/').collect();
        module(&segs).then(|| {
            let path: Vec<String> = segs.iter().map(|s| percent_encode(s)).collect();
            format!("{}/@v/list", path.join("/"))
        })
    }
}

impl GroupRules for Rules {
    fn ask(&self, rel: &[String], _dir_url: bool) -> GroupAsk {
        if rel.is_empty() {
            return GroupAsk::Note;
        }
        let label = rel.first().is_some_and(|f| f.starts_with('@'));
        // A module path holds no '@': a label anywhere before @v or
        // @latest (`@first/<module>`, `<a>/@first/<b>`) names no module,
        // and is not asked of the members (nor of a proxy's upstream).
        match rel.iter().position(|s| s == "@v" || s == "@latest") {
            Some(i) if module(&rel[..i]) => GroupAsk::Name(rel[..i].join("/")),
            Some(_) => GroupAsk::Nothing,
            None if label => GroupAsk::Nothing,
            None => GroupAsk::First,
        }
    }

    /// A module's path as its proxy paths escape it: an upper-case
    /// letter a client sent as it is is escaped.
    fn canon(&self, exact: &str) -> String {
        crate::escape(exact)
    }

    /// A module path and every one a segment shorter: a module nested
    /// in one the group holds is the group's too.
    fn held_keys(&self, canon: &str) -> Vec<String> {
        let segs: Vec<&str> = canon.split('/').collect();
        (1..=segs.len()).map(|n| segs[..n].join("/")).collect()
    }

    /// The version directory, `<module>/@v`, of every module path a
    /// segment shorter: a path inside a module a hosted member has is
    /// one of its packages, which go asks for as a module too
    /// (`example.com/acme/tool/sub` of `example.com/acme/tool`), and
    /// must be told that no such module is there (404) to go on to the
    /// shorter one. A directory alone is no module: `example.com/acme`
    /// is a directory wherever `example.com/acme/tool` is a module.
    fn enclosing(&self, canon: &str) -> Vec<String> {
        let segs: Vec<&str> = canon.split('/').collect();
        (1..segs.len())
            .map(|n| format!("{}/@v", segs[..n].join("/")))
            .collect()
    }

    /// The module path itself: a path that is a directory in a hosted
    /// member's tree, and none of its modules, is the way to one nested
    /// in it (`example.com/acme` of `example.com/acme/tool`), which go
    /// asks for as a module on its way to a package. The group answers
    /// it 404 and asks no proxy's upstream for it, so a public proxy is
    /// never told the paths of a team's own modules (and a public
    /// module at such a path does not come through the group).
    fn above(&self, canon: &str) -> Vec<String> {
        vec![canon.to_string()]
    }

    /// A module is its version directory, `<module>/@v`: a hosted
    /// member whose tree has `example.com/acme/tool/sub` has no module
    /// `example.com/acme/tool`, which a later hosted member may have
    /// (a path above a hosted module is asked of no proxy: see
    /// [`GroupRules::above`]).
    fn name_file(&self, key: &str) -> Option<String> {
        Some(format!("{}/@v", crate::escape(key)))
    }

    /// 403: go goes on to the next entry of a GOPROXY list (`,direct`)
    /// on 404 and 410 alone, so a name the group keeps or blocks is not
    /// looked up elsewhere (but a path inside a module a hosted member
    /// has is a 404: see [`GroupRules::enclosing`]).
    fn refused(&self, words: &str) -> Response {
        pkgpod_proto::reply::text(StatusCode::FORBIDDEN, format!("{words}\n"))
    }

    fn note(&self, _group: &str, base: &str) -> Option<String> {
        Some(format!(
            "  GOPROXY={base}\n  GONOSUMDB=<your module prefix>\n"
        ))
    }

    /// A module's zip, as `git archive` makes it, PUT at the address.
    fn publish(&self, _group: &str, base: &str) -> Option<String> {
        Some(format!(
            "  curl -u token:<token> -T module.zip {base}upload\n"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    fn rel(p: &str) -> Vec<String> {
        p.split('/').map(str::to_string).collect()
    }

    /// A version list's versions, a line each, and `@latest`'s with its
    /// time, as a `.info`'s is read. Left out, a list's lines go, every
    /// other byte kept, and an `@latest` that names one is none; none
    /// left out, each as kept, byte for byte. A file is neither.
    #[tokio::test]
    async fn a_proxy_leaves_versions_out() {
        use pkgpod_proto::body;
        let list = Rules.classify(&rel("example.com/hello/@v/list")).unwrap();
        let latest = Rules.classify(&rel("example.com/hello/@latest")).unwrap();
        let zip = Rules
            .classify(&rel("example.com/hello/@v/v1.0.0.zip"))
            .unwrap();
        let text = "v1.0.0\nv1.1.0\n\nv2.0.0";
        let at = r#"{"Version":"v1.1.0","Time":"2026-01-01T00:00:00Z"}"#;
        assert_eq!(
            Rules.versions(&list, text.as_bytes()).unwrap(),
            [
                ("v1.0.0".to_string(), None),
                ("v1.1.0".to_string(), None),
                ("v2.0.0".to_string(), None)
            ]
        );
        assert_eq!(
            Rules.versions(&latest, at.as_bytes()).unwrap(),
            [("v1.1.0".to_string(), Some(1_767_225_600))]
        );
        assert_eq!(info_time(at.as_bytes()), Some(1_767_225_600));
        assert_eq!(info_time(br#"{"Version":"v1.1.0"}"#), None);
        assert_eq!(info_time(b"v1.1.0"), None);
        assert_eq!(Rules.versions(&zip, text.as_bytes()), None);
        assert!(Rules.leaves_out(&list) && Rules.leaves_out(&latest) && !Rules.leaves_out(&zip));
        assert!(!Rules.makes(&list) && !Rules.makes(&latest));
        let h = http::HeaderMap::new();
        let made = |a: &Asked, bytes: &'static str, hidden: &[&str]| {
            let hidden: BTreeSet<String> = hidden.iter().map(|x| x.to_string()).collect();
            let doc = Doc {
                bytes: bytes.as_bytes(),
                view: false,
                base: "http://h/gp/",
                headers: &h,
                head: false,
                hidden: &hidden,
            };
            let made = Rules.make(a, doc);
            async move {
                match made {
                    Made::Reply(r) => {
                        let ct = r.headers()[http::header::CONTENT_TYPE].clone();
                        let b = body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
                        Some((ct, String::from_utf8(b.to_vec()).unwrap()))
                    }
                    _ => None,
                }
            }
        };
        let (ct, b) = made(&list, text, &[]).await.unwrap();
        assert_eq!(
            (ct.to_str().unwrap(), b.as_str()),
            ("text/plain; charset=utf-8", text)
        );
        assert_eq!(
            made(&list, text, &["v1.1.0"]).await.unwrap().1,
            "v1.0.0\n\nv2.0.0"
        );
        assert_eq!(
            made(&list, text, &["v2.0.0"]).await.unwrap().1,
            "v1.0.0\nv1.1.0\n\n"
        );
        let (ct, b) = made(&latest, at, &[]).await.unwrap();
        assert_eq!((ct.to_str().unwrap(), b.as_str()), ("application/json", at));
        assert_eq!(made(&latest, at, &["v2.0.0"]).await.unwrap().1, at);
        assert_eq!(made(&latest, at, &["v1.1.0"]).await, None);
        assert_eq!(made(&zip, text, &[]).await, None);
    }

    /// What each request is, as a proxy asks its upstream for it: its
    /// kind, module, cache path, version and whether it counts. The
    /// paths are those clients ask (an escaped upper-case letter, a
    /// pseudo-version, no extension or another, a version not starting
    /// with 'v', a label at any place, no module) and edge cases: an
    /// empty segment, a segment that is encoded in the path and kept
    /// raw in the module's name.
    #[test]
    fn what_a_proxy_asks() {
        let file = CacheKind::File;
        let meta = CacheKind::Meta;
        // Kind, module, cache path, version, counted.
        type Is = (CacheKind, &'static str, &'static str, &'static str, bool);
        let rows: &[(&str, Option<Is>)] = &[
            (
                "example.com/hello/@v/list",
                Some((
                    meta,
                    "example.com/hello",
                    "example.com/hello/@v/list",
                    "",
                    false,
                )),
            ),
            (
                "example.com/hello/@latest",
                Some((
                    meta,
                    "example.com/hello",
                    "example.com/hello/@latest",
                    "",
                    false,
                )),
            ),
            (
                "example.com/hello/@v/v1.0.0.info",
                Some((
                    file,
                    "example.com/hello",
                    "example.com/hello/@v/v1.0.0.info",
                    "v1.0.0",
                    false,
                )),
            ),
            (
                "example.com/hello/@v/v1.0.0.mod",
                Some((
                    file,
                    "example.com/hello",
                    "example.com/hello/@v/v1.0.0.mod",
                    "v1.0.0",
                    false,
                )),
            ),
            (
                "example.com/hello/@v/v1.0.0.zip",
                Some((
                    file,
                    "example.com/hello",
                    "example.com/hello/@v/v1.0.0.zip",
                    "v1.0.0",
                    true,
                )),
            ),
            (
                "example.com/hello/@v/v0.0.0-20260101000000-abcdefabcdef.zip",
                Some((
                    file,
                    "example.com/hello",
                    "example.com/hello/@v/v0.0.0-20260101000000-abcdefabcdef.zip",
                    "v0.0.0-20260101000000-abcdefabcdef",
                    true,
                )),
            ),
            (
                "example.com/!upper/@v/list",
                Some((
                    meta,
                    "example.com/!upper",
                    "example.com/%21upper/@v/list",
                    "",
                    false,
                )),
            ),
            (
                "example.com/!upper/@v/v1.0.0.mod",
                Some((
                    file,
                    "example.com/!upper",
                    "example.com/%21upper/@v/v1.0.0.mod",
                    "v1.0.0",
                    false,
                )),
            ),
            (
                "example.com/Upper/@v/list",
                Some((
                    meta,
                    "example.com/Upper",
                    "example.com/Upper/@v/list",
                    "",
                    false,
                )),
            ),
            ("example.com/hello/@v/!v1.0.0.info", None),
            ("example.com/hello/@v/V1.0.0.info", None),
            ("example.com/hello/@v/v1.0.0", None),
            ("example.com/hello/@v/v1.0.0.exe", None),
            ("example.com/hello/@v/nodot", None),
            ("example.com/hello/@v/", None),
            ("example.com/hello/@v", None),
            ("example.com/hello/@v/list/x", None),
            ("example.com/hello/@latest/x", None),
            ("example.com/hello", None),
            ("@v/list", None),
            ("@latest", None),
            ("@first/example.com/hello/@v/list", None),
            ("@first/example.com/hello/@latest", None),
            ("@nope/example.com/hello/@v/list", None),
            ("example.com/@first/hello/@v/v1.0.0.info", None),
            ("example.com/hello/@first/@v/list", None),
            // A label after @v is the file's name, not the module's.
            ("example.com/hello/@v/@first", None),
            // An empty segment is a module path's element as any.
            (
                "example.com//hello/@v/list",
                Some((
                    meta,
                    "example.com//hello",
                    "example.com//hello/@v/list",
                    "",
                    false,
                )),
            ),
            ("/@latest", Some((meta, "", "/@latest", "", false))),
            ("example.com/hello/@v/.zip", None),
            (
                "example.com/hello/@v/v.zip",
                Some((
                    file,
                    "example.com/hello",
                    "example.com/hello/@v/v.zip",
                    "v",
                    true,
                )),
            ),
            // A version's capitals, escaped in its path, as its list and
            // its states name it; one not escaped as go escapes, as it is.
            (
                "example.com/hello/@v/v1.0.0-!r!c1.zip",
                Some((
                    file,
                    "example.com/hello",
                    "example.com/hello/@v/v1.0.0-%21r%21c1.zip",
                    "v1.0.0-RC1",
                    true,
                )),
            ),
            (
                "example.com/hello/@v/v1.0.0-!R.info",
                Some((
                    file,
                    "example.com/hello",
                    "example.com/hello/@v/v1.0.0-%21R.info",
                    "v1.0.0-!R",
                    false,
                )),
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
        // raw in the module's name.
        let a = Rules
            .classify(&v(&["example.com", "a b?", "@v", "list"]))
            .unwrap();
        assert_eq!(a.path, "example.com/a%20b%3F/@v/list");
        assert_eq!(a.name, "example.com/a b?");
    }

    /// A group looks a module up by its version list, each element
    /// encoded; a name with a label in it, or none, is no module.
    #[test]
    fn the_document_that_names_a_module() {
        let rows: &[(&str, Option<&str>)] = &[
            ("example.com/hello", Some("example.com/hello/@v/list")),
            ("example.com/!upper", Some("example.com/%21upper/@v/list")),
            ("example.com/a b", Some("example.com/a%20b/@v/list")),
            ("example.com//hello", Some("example.com//hello/@v/list")),
            ("", Some("/@v/list")),
            ("@x/example.com/hello", None),
            ("example.com/@x/hello", None),
            ("@x", None),
        ];
        for (name, want) in rows {
            assert_eq!(Rules.name_doc(name).as_deref(), *want, "{name:?}");
        }
    }

    /// What a group asks its members for each request: the note at its
    /// address, a module's paths of the first member that has it, a
    /// label before @v or @latest nothing (no member and no upstream is
    /// asked for "@first/example.com/hello"), any other path of the
    /// first member that answers it; with its slash or without alike.
    #[test]
    fn what_a_group_asks() {
        let name = |s: &str| GroupAsk::Name(s.into());
        let rows: &[(&str, GroupAsk)] = &[
            ("example.com/hello/@v/list", name("example.com/hello")),
            ("example.com/hello/@latest", name("example.com/hello")),
            (
                "example.com/hello/@v/v1.0.0.info",
                name("example.com/hello"),
            ),
            ("example.com/hello/@v/v1.0.0.zip", name("example.com/hello")),
            ("example.com/hello/@v/v1.0.0.exe", name("example.com/hello")),
            ("example.com/hello/@v/", name("example.com/hello")),
            ("example.com/hello/@v", name("example.com/hello")),
            ("example.com/hello/@v/@first", name("example.com/hello")),
            ("example.com/!upper/@v/list", name("example.com/!upper")),
            ("example.com/Upper/@v/list", name("example.com/Upper")),
            ("example.com//hello/@v/list", name("example.com//hello")),
            ("/@latest", name("")),
            ("@first/example.com/hello/@v/list", GroupAsk::Nothing),
            ("@first/example.com/hello/@latest", GroupAsk::Nothing),
            ("example.com/@first/hello/@v/list", GroupAsk::Nothing),
            ("example.com/hello/@first/@latest", GroupAsk::Nothing),
            ("@first/@v/list", GroupAsk::Nothing),
            ("@first/@latest", GroupAsk::Nothing),
            ("@nope/example.com/hello/@v/list", GroupAsk::Nothing),
            ("@v/list", GroupAsk::Nothing),
            ("@latest", GroupAsk::Nothing),
            ("@first", GroupAsk::Nothing),
            ("@first/", GroupAsk::Nothing),
            ("example.com/hello", GroupAsk::First),
            ("example.com/hello/@first", GroupAsk::First),
            ("", GroupAsk::First),
        ];
        for (p, want) in rows {
            for dir_url in [false, true] {
                assert_eq!(&Rules.ask(&rel(p), dir_url), want, "{p} {dir_url}");
            }
        }
        for dir_url in [false, true] {
            assert_eq!(Rules.ask(&[], dir_url), GroupAsk::Note);
        }
    }

    /// A name a go group keeps lies inside the modules a segment shorter
    /// (their version directories, in the tree's escaped form), never
    /// inside itself; a one-segment path inside none.
    #[test]
    fn go_group_names_lie_inside_shorter_modules() {
        assert_eq!(
            Rules.enclosing("example.com/!acme/tool/sub"),
            [
                "example.com/@v",
                "example.com/!acme/@v",
                "example.com/!acme/tool/@v"
            ]
        );
        assert_eq!(Rules.enclosing("example.com/hello"), ["example.com/@v"]);
        assert!(Rules.enclosing("example.com").is_empty());
        assert!(Rules.enclosing("").is_empty());
    }

    /// A go group's name lies above a hosted member's modules where its
    /// own path (in the tree's escaped form, as the key has it) is a
    /// directory of the member's tree: the way to a module nested in it.
    #[test]
    fn go_group_names_lie_above_modules_at_their_own_path() {
        for canon in ["example.com", "example.com/!acme", "example.com/acme/tool"] {
            assert_eq!(Rules.above(canon), [canon], "{canon}");
        }
        assert_eq!(
            Rules.above(&Rules.canon("example.com/Acme")),
            ["example.com/!acme"]
        );
    }

    /// A group's note tells go where to read through it, and that the
    /// checksum database does not know the team's own modules.
    #[test]
    fn a_group_s_note() {
        assert_eq!(
            Rules.note("acme", "http://127.0.0.1:1/acme/").as_deref(),
            Some("  GOPROXY=http://127.0.0.1:1/acme/\n  GONOSUMDB=<your module prefix>\n")
        );
    }
}
