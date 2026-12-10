// SPDX-License-Identifier: AGPL-3.0-only

//! npm's rules for proxies and groups, which the server's proxy and
//! group serving ask: a package's packument (a document, its tarball
//! URLs made the proxy's when served; its dist-tags read from it) and
//! its tarballs (files, fetched from where the packument says and
//! checked against its integrity); what a group asks its members for,
//! and how it merges and pages their searches.

use std::collections::BTreeSet;

use http::{HeaderValue, header};
use pkgpod_base::percent::{percent_decode, percent_encode};
use pkgpod_engine::cache::CacheKind;
use pkgpod_proto::body::{self, Response};
use pkgpod_proto::rules::{
    Asked, BoxFuture, Doc, Expect, FallbackCx, GroupAsk, GroupRules, Made, ProxyCx, ProxyRules,
    rfc3339,
};
use serde_json::{Value, json};

/// npm's rules, for its proxies and its groups.
pub struct Rules;

/// The most hits a group asks each member of its search for: the
/// largest page the hosted search answers (its size), so one request a
/// member, and at most this many of its hits in the merge.
pub const SEARCH_MAX: usize = 250;

/// A package name as a path segment (`@scope%2fname`).
fn name_path(pkg: &str) -> String {
    percent_encode(pkg)
}

/// A package's document (metadata, its tarball URLs made ours when
/// served) and its tarballs (files, fetched from where the document
/// says). A lone scope (`@first`) names no package, nor does npm's own
/// `-`: nothing to ask the upstream for.
fn classify(rel: &[String]) -> Option<Asked> {
    let (pkg, rest) = match rel {
        [s, n, rest @ ..] if s.starts_with('@') => (format!("{s}/{n}"), rest),
        [n, rest @ ..] if !n.starts_with(['-', '@']) => (n.clone(), rest),
        _ => return None,
    };
    match rest {
        [] => Some(Asked {
            path: name_path(&pkg),
            kind: CacheKind::Meta,
            name: pkg,
            version: String::new(),
            count: false,
            url: None,
            expect: None,
        }),
        [d, file] if d == "-" && file.ends_with(".tgz") => {
            let short = pkg.rsplit('/').next().unwrap_or(&pkg).to_string();
            let version = file
                .strip_prefix(&format!("{short}-"))
                .and_then(|v| v.strip_suffix(".tgz"))
                .unwrap_or("")
                .to_string();
            Some(Asked {
                path: format!("{}/-/{}", name_path(&pkg), percent_encode(file)),
                kind: CacheKind::File,
                name: pkg,
                version,
                count: true,
                url: None,
                expect: None,
            })
        }
        _ => None,
    }
}

/// `-/package/<name>/dist-tags` (a scoped name as `@scope/name`, or
/// `@scope%2fname`, which comes split the same): the segments of the
/// name, whose packument holds the tags.
fn dist_tags(rel: &[String]) -> Option<&[String]> {
    match rel {
        [d, p, name @ .., t] if d == "-" && p == "package" && t == "dist-tags" => match name {
            [_] => Some(name),
            [s, _] if s.starts_with('@') => Some(name),
            _ => None,
        },
        _ => None,
    }
}

/// A write to npm's own endpoints at a group or a proxy is the hosted
/// registry's 404: dist-tag add and rm because neither takes any, the
/// rest as a hosted registry's is (`npm audit`'s POSTs are not writes:
/// [`crate::protocol::query`]).
fn own_write(rel: &[String]) -> Option<Response> {
    (rel.first().map(String::as_str) == Some("-")).then(crate::protocol::not_found)
}

/// A package's dist-tags, as the hosted registry answers them: JSON,
/// asked for again each time, a HEAD saying its length.
fn tags_reply(t: &Value) -> Response {
    let mut r = Response::new(body::full(t.to_string()));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    pkgpod_proto::cache::set(h, pkgpod_proto::cache::Class::Index, http::StatusCode::OK);
    r
}

/// Where tarball `a` is upstream and what it must hash to, as its
/// packument (`doc`) says: its version there, the URL of the version
/// whose tarball has its file name, and its sha512 integrity (else its
/// shasum). False where no version's has it.
fn tarball(a: &mut Asked, doc: &Value) -> bool {
    let file = a.path.rsplit('/').next().unwrap_or("").to_string();
    let file = String::from_utf8_lossy(&percent_decode(&file)).into_owned();
    for (ver, m) in doc["versions"].as_object().into_iter().flatten() {
        let Some(t) = m["dist"]["tarball"].as_str() else {
            continue;
        };
        if t.rsplit('/').next() != Some(file.as_str())
            || !(t.starts_with("https://") || t.starts_with("http://"))
        {
            continue;
        }
        a.url = Some(t.to_string());
        a.version = ver.clone();
        a.expect = m["dist"]["integrity"]
            .as_str()
            .and_then(|i| i.strip_prefix("sha512-"))
            .and_then(|b| {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.decode(b).ok()
            })
            .map(Expect::Sha512)
            .or_else(|| {
                m["dist"]["shasum"]
                    .as_str()
                    .map(|h| Expect::Sha1(h.to_ascii_lowercase()))
            });
        return true;
    }
    false
}

/// Packument `v` with the versions `hidden` left out: of its versions
/// and its times, and of its dist-tags. `latest`, where it names one,
/// names the highest release left instead (else the highest version
/// left; else it goes); any other tag that names one goes. Nothing
/// changes where `hidden` is empty.
pub fn leave_out(v: &mut Value, hidden: &BTreeSet<String>) {
    if hidden.is_empty() {
        return;
    }
    for key in ["versions", "time"] {
        if let Some(o) = v.get_mut(key).and_then(Value::as_object_mut) {
            o.retain(|k, _| !hidden.contains(k));
        }
    }
    let left: Vec<&String> = v["versions"]
        .as_object()
        .map(|o| o.keys().collect())
        .unwrap_or_default();
    let highest = |release: bool| {
        left.iter()
            .filter(|x| !release || !pkgpod_engine::version::semver_pre(x))
            .max_by(|a, b| crate::compare(a, b))
            .map(|x| (*x).clone())
    };
    let top = highest(true).or_else(|| highest(false));
    let Some(tags) = v.get_mut("dist-tags").and_then(Value::as_object_mut) else {
        return;
    };
    let gone = |x: &Value| x.as_str().is_some_and(|x| hidden.contains(x));
    tags.retain(|t, x| !gone(x) || (t == "latest" && top.is_some()));
    if let (Some(l), Some(top)) = (tags.get_mut("latest"), top)
        && gone(l)
    {
        *l = json!(top);
    }
}

impl ProxyRules for Rules {
    fn classify(&self, rel: &[String]) -> Option<Asked> {
        classify(rel)
    }

    /// A packument's versions, each published when its `time` says.
    fn versions(&self, a: &Asked, bytes: &[u8]) -> Option<Vec<(String, Option<i64>)>> {
        if a.kind != CacheKind::Meta {
            return None;
        }
        let v: Value = serde_json::from_slice(bytes).ok()?;
        let vs = v.get("versions")?.as_object()?;
        Some(
            vs.keys()
                .map(|k| (k.clone(), v["time"][k].as_str().and_then(rfc3339)))
                .collect(),
        )
    }

    /// Of a packument and of the dist-tags read from it.
    fn leaves_out(&self, a: &Asked) -> bool {
        a.kind == CacheKind::Meta
    }

    /// A package's dist-tags are its packument's, read as that is
    /// (kept, renewed, never asked for an excluded name).
    fn view<'r>(&self, rel: &'r [String]) -> Option<&'r [String]> {
        dist_tags(rel)
    }

    /// A tarball not kept yet: where its packument says it is, and what
    /// it must hash to.
    fn prepare<'a>(
        &'a self,
        cx: &'a dyn ProxyCx,
        a: &'a mut Asked,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            if a.kind != CacheKind::File {
                return Ok(true);
            }
            let doc = Asked {
                path: name_path(&a.name),
                kind: CacheKind::Meta,
                name: a.name.clone(),
                version: String::new(),
                count: false,
                url: None,
                expect: None,
            };
            let Some(b) = cx.doc(&doc).await? else {
                return Ok(false);
            };
            let Ok(v) = serde_json::from_slice::<Value>(&b) else {
                return Ok(false);
            };
            Ok(tarball(a, &v))
        })
    }

    fn makes(&self, a: &Asked) -> bool {
        a.kind == CacheKind::Meta
    }

    /// A packument with its tarballs through the proxy, as the hosted
    /// registry answers its own: revalidated by an ETag of the body
    /// sent; or its dist-tags. The versions left out are left out of
    /// both ([`leave_out`]).
    fn make(&self, a: &Asked, doc: Doc<'_>) -> Made {
        let Ok(mut v) = serde_json::from_slice::<Value>(doc.bytes) else {
            return Made::Unreadable("the upstream's document is not JSON");
        };
        leave_out(&mut v, doc.hidden);
        if doc.view {
            return match v.get("dist-tags").filter(|t| t.is_object()) {
                Some(t) => Made::Reply(tags_reply(t)),
                None => Made::Lost,
            };
        }
        if let Some(vs) = v["versions"].as_object_mut() {
            for m in vs.values_mut() {
                let file = m["dist"]["tarball"]
                    .as_str()
                    .and_then(|t| t.rsplit('/').next())
                    .map(String::from);
                if let Some(f) = file {
                    m["dist"]["tarball"] =
                        json!(format!("{}{}/-/{f}", doc.base, name_path(&a.name)));
                }
            }
        }
        Made::Reply(pkgpod_proto::reply::document(
            doc.headers,
            doc.head,
            "application/json",
            v.to_string(),
        ))
    }

    fn name_doc(&self, name: &str) -> Option<String> {
        Some(name_path(name))
    }

    fn own_write(&self, rel: &[String]) -> Option<Response> {
        own_write(rel)
    }

    fn not_found(&self) -> Option<Response> {
        Some(crate::protocol::not_found())
    }

    /// Fallbacks taken: a tarball's integrity is known before it is
    /// fetched.
    fn check_settings(
        &self,
        _upstream: Option<&pkgpod_base::addr::Address>,
        _fallbacks: &[&pkgpod_base::addr::Address],
    ) -> Result<(), String> {
        Ok(())
    }

    /// A tarball is where every npm registry has it: `<name>/-/<file>`
    /// under the fallback's address.
    fn locate<'a>(&'a self, cx: &'a dyn FallbackCx, a: &'a Asked) -> BoxFuture<'a, Option<String>> {
        let at = (a.kind == CacheKind::File).then(|| format!("{}{}", cx.base(), a.path));
        Box::pin(async move { at })
    }
}

/// A query's value as npm's search decodes it (`+` a space).
fn decoded(s: &str) -> String {
    String::from_utf8_lossy(&percent_decode(&s.replace('+', " "))).into_owned()
}

/// Part `p` of a search's query as the hosted search reads it, as
/// params ([`pkgpod_proto::query::params`]): its key, percent-decoded,
/// and its value (not decoded), a part without `=` a key of `true`. The
/// caller's page and the parts not asked of the members are read by this
/// one rule, so that a part is the caller's paging to both or to
/// neither.
fn search_part(p: &str) -> Option<(String, &str)> {
    if p.is_empty() {
        return None;
    }
    let (k, v) = p.split_once('=').unwrap_or((p, "true"));
    Some((decoded(k), v))
}

/// The page of a search the caller asks for, as (first hit, hits), read
/// as the hosted search reads it (see `search_part`): from (0) and size
/// (20, 1 to [`SEARCH_MAX`]). Of a repeated key, the last.
pub fn search_page(query: &str) -> (usize, usize) {
    let (mut from, mut size) = (0usize, 20usize);
    for (k, v) in query.split('&').filter_map(search_part) {
        let v = decoded(v);
        match k.as_str() {
            "from" => from = v.parse().unwrap_or(0),
            "size" => size = v.parse().unwrap_or(20).clamp(1, SEARCH_MAX),
            _ => {}
        }
    }
    (from, size)
}

impl GroupRules for Rules {
    fn ask(&self, rel: &[String], _dir_url: bool) -> GroupAsk {
        match rel {
            [] => GroupAsk::Note,
            [d, v1, s] if d == "-" && v1 == "v1" && s == "search" => GroupAsk::Search,
            [d, l, ..] if d == "-" && l == "label" => GroupAsk::Nothing,
            // A package's dist-tags are the member's that has it, as its
            // packument is (`-/package/<name>` or `<@scope>/<name>`).
            [d, p, rest @ ..] if d == "-" && p == "package" => match rest {
                [scope, name, ..] if scope.starts_with('@') => {
                    GroupAsk::Name(format!("{scope}/{name}"))
                }
                [name, ..] if !name.starts_with('@') => GroupAsk::Name(name.clone()),
                _ => GroupAsk::Nothing,
            },
            [d, ..] if d == "-" => GroupAsk::First,
            [scope, name, ..] if scope.starts_with('@') => {
                GroupAsk::Name(format!("{scope}/{name}"))
            }
            // A lone scope (`@first`) names no package, as the hosted
            // registry says: no member, nor a proxy's upstream, is
            // asked for it.
            [name, ..] if !name.starts_with('@') => GroupAsk::Name(name.clone()),
            _ => GroupAsk::Nothing,
        }
    }

    fn note(&self, _group: &str, base: &str) -> Option<String> {
        Some(format!("  npm install --registry {base} <package>\n"))
    }

    fn publish(&self, _group: &str, base: &str) -> Option<String> {
        Some(format!("  npm publish --registry {base}\n"))
    }

    fn own_write(&self, rel: &[String]) -> Option<Response> {
        own_write(rel)
    }

    fn not_found(&self) -> Option<Response> {
        Some(crate::protocol::not_found())
    }

    /// As its 404, in the registry's JSON error, which npm prints.
    fn refused(&self, words: &str) -> Response {
        crate::protocol::err(http::StatusCode::NOT_FOUND, words)
    }

    /// The caller's query without its paging (the parts
    /// `search_part` reads as it), from the first hit, as many as the
    /// member answers at once. Ours come last, as a repeated key's last
    /// value is the one read.
    fn member_query(&self, query: &str) -> String {
        let paging = ["from", "size"];
        let ours = format!("from=0&size={SEARCH_MAX}");
        let mut kept: Vec<&str> = query
            .split('&')
            .filter(|p| {
                !p.is_empty() && !search_part(p).is_some_and(|(k, _)| paging.contains(&k.as_str()))
            })
            .collect();
        kept.push(&ours);
        kept.join("&")
    }

    fn hits<'v>(&self, answer: &'v Value) -> &'v [Value] {
        answer["objects"].as_array().map_or(&[], Vec::as_slice)
    }

    fn hit_name<'v>(&self, hit: &'v Value) -> &'v Value {
        &hit["package"]["name"]
    }

    /// The hits of the page asked for, how many there are, and when it
    /// was made, in whole seconds as a hosted search says.
    fn search_answer(&self, hits: Vec<Value>, query: &str) -> Value {
        let total = hits.len();
        let (from, size) = search_page(query);
        let page: Vec<Value> = hits.into_iter().skip(from).take(size).collect();
        let time = crate::iso_time(pkgpod_base::now());
        json!({"objects": page, "total": total, "time": time})
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use http::{HeaderMap, StatusCode};

    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    async fn text(r: Response) -> String {
        let b = body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    }

    /// What each request is, as a proxy asks its upstream for it: its
    /// kind, package, cache path, version and whether it counts; the
    /// names encoded in the path (a scope's slash too), a tarball's
    /// version where its file is named after the package, and an empty
    /// segment a name as any other. The proxy's own (`-`), a lone scope
    /// and what is under a package but its tarballs are nothing to ask.
    #[test]
    fn what_a_proxy_asks() {
        let file = CacheKind::File;
        let meta = CacheKind::Meta;
        // Kind, package, cache path, version, counted.
        type Is = (CacheKind, &'static str, &'static str, &'static str, bool);
        let rows: &[(&[&str], Option<Is>)] = &[
            (&["hello"], Some((meta, "hello", "hello", "", false))),
            (
                &["@team", "lib"],
                Some((meta, "@team/lib", "@team%2Flib", "", false)),
            ),
            (&["a b"], Some((meta, "a b", "a%20b", "", false))),
            (&["h%llo"], Some((meta, "h%llo", "h%25llo", "", false))),
            (&[""], Some((meta, "", "", "", false))),
            (&["@", ""], Some((meta, "@/", "@%2F", "", false))),
            (
                &["hello", "-", "hello-1.0.0.tgz"],
                Some((file, "hello", "hello/-/hello-1.0.0.tgz", "1.0.0", true)),
            ),
            (
                &["@team", "lib", "-", "lib-1.0.0.tgz"],
                Some((
                    file,
                    "@team/lib",
                    "@team%2Flib/-/lib-1.0.0.tgz",
                    "1.0.0",
                    true,
                )),
            ),
            (
                &["hello", "-", "other-1.0.0.tgz"],
                Some((file, "hello", "hello/-/other-1.0.0.tgz", "", true)),
            ),
            (
                &["hello", "-", "hello 1.tgz"],
                Some((file, "hello", "hello/-/hello%201.tgz", "", true)),
            ),
            (
                &["hello", "-", ".tgz"],
                Some((file, "hello", "hello/-/.tgz", "", true)),
            ),
            (&["hello", "-", "hello-1.0.0.tar"], None),
            (&["hello", "-", "hello-1.0.0.tgz", "x"], None),
            (&["hello", "1.0.0"], None),
            (&["hello", "-"], None),
            (&["@team", "lib", "1.0.0"], None),
            (&[], None),
            (&["-"], None),
            (&["-", "ping"], None),
            (&["-", "v1", "search"], None),
            (&["-", "package", "hello", "dist-tags"], None),
            (&["@"], None),
            (&["@first"], None),
            (&["-hello"], None),
        ];
        for (rel, want) in rows {
            let got = Rules.classify(&v(rel)).map(|a| {
                assert_eq!((&a.url, &a.expect), (&None, &None), "{rel:?}");
                (a.kind, a.name, a.path, a.version, a.count)
            });
            let want = want.map(|(k, n, p, ver, c)| (k, n.into(), p.into(), ver.into(), c));
            assert_eq!(got, want, "{rel:?}");
        }
        for (name, doc) in [
            ("hello", "hello"),
            ("@team/lib", "@team%2Flib"),
            ("a b", "a%20b"),
            ("", ""),
        ] {
            assert_eq!(Rules.name_doc(name).as_deref(), Some(doc), "{name}");
        }
        let a = Rules.classify(&v(&["hello"])).unwrap();
        assert_eq!(Rules.accept(&a), None);
        assert!(Rules.makes(&a));
        let t = Rules
            .classify(&v(&["hello", "-", "hello-1.0.0.tgz"]))
            .unwrap();
        assert!(!Rules.makes(&t));
    }

    /// A package's dist-tags are read from its packument (a scoped
    /// name's either way it is written: `@team%2flib` comes split as
    /// `@team/lib`); no other path under `-/package` is a package's
    /// tags, nor are a lone scope's or npm's own `-`.
    #[test]
    fn dist_tags_are_a_packuments() {
        let packument = |rel: &[&str]| {
            let rel = v(rel);
            Rules
                .view(&rel)
                .and_then(|n| Rules.classify(n))
                .map(|a| (a.kind, a.name, a.path))
        };
        assert_eq!(
            packument(&["-", "package", "hello", "dist-tags"]),
            Some((CacheKind::Meta, "hello".into(), "hello".into()))
        );
        assert_eq!(
            packument(&["-", "package", "@team", "lib", "dist-tags"]),
            Some((CacheKind::Meta, "@team/lib".into(), "@team%2Flib".into()))
        );
        for rel in [
            &["-", "package", "hello"][..],
            &["-", "package", "dist-tags"],
            &["-", "package", "hello", "dist-tags", "latest"],
            &["-", "package", "hello", "x", "dist-tags"],
            &["-", "package", "@team", "dist-tags"],
            &["-", "package", "-", "dist-tags"],
            &["-", "package", "@", "dist-tags"],
            &["hello", "dist-tags"],
            &["hello"],
        ] {
            assert_eq!(packument(rel), None, "{rel:?}");
        }
        // The view is the name's segments as they came.
        let rel = v(&["-", "package", "-hello", "dist-tags"]);
        assert_eq!(Rules.view(&rel), Some(&rel[2..3]));
    }

    /// What each request through a group asks: a package's packument
    /// and tarballs, and its dist-tags, of the first member that has the
    /// package (a scoped one's by `@scope/name`); npm's own endpoints of
    /// the first that answers, but its search, the union's, and a
    /// label's, no member's; the address the group's note. A lone scope
    /// names no package. Whether the URL ends in `/` says nothing.
    #[test]
    fn what_a_group_asks() {
        let name = |n: &str| GroupAsk::Name(n.into());
        let rows: &[(&[&str], GroupAsk)] = &[
            (&[], GroupAsk::Note),
            (&["hello"], name("hello")),
            (&["hello", "-", "hello-1.0.0.tgz"], name("hello")),
            (&["hello", "1.0.0"], name("hello")),
            (&["@team", "lib"], name("@team/lib")),
            (&["@team", "lib", "-", "lib-1.0.0.tgz"], name("@team/lib")),
            (&["a b"], name("a b")),
            (&[""], name("")),
            (&["@", ""], name("@/")),
            (&["@"], GroupAsk::Nothing),
            (&["@first"], GroupAsk::Nothing),
            (&["@first", "hello"], name("@first/hello")),
            (&["-", "v1", "search"], GroupAsk::Search),
            (&["-", "v1", "search", "x"], GroupAsk::First),
            (&["-", "v1"], GroupAsk::First),
            (&["-"], GroupAsk::First),
            (&["-", "ping"], GroupAsk::First),
            (&["-", "whoami"], GroupAsk::First),
            (
                &["-", "npm", "v1", "security", "audits", "quick"],
                GroupAsk::First,
            ),
            (&["-", "label"], GroupAsk::Nothing),
            (&["-", "label", "first"], GroupAsk::Nothing),
            (&["-", "label", "first", "hello"], GroupAsk::Nothing),
            (&["-", "package"], GroupAsk::Nothing),
            (&["-", "package", "hello"], name("hello")),
            (&["-", "package", "hello", "dist-tags"], name("hello")),
            (
                &["-", "package", "hello", "dist-tags", "latest"],
                name("hello"),
            ),
            (
                &["-", "package", "@team", "lib", "dist-tags"],
                name("@team/lib"),
            ),
            (&["-", "package", "@team"], GroupAsk::Nothing),
            (&["-", "package", "-"], name("-")),
            (&["-hello"], name("-hello")),
        ];
        for (rel, want) in rows {
            for dir_url in [false, true] {
                assert_eq!(&Rules.ask(&v(rel), dir_url), want, "{rel:?} {dir_url}");
            }
        }
        assert_eq!(
            Rules.note("ng", "http://h/ng/").as_deref(),
            Some("  npm install --registry http://h/ng/ <package>\n")
        );
    }

    /// A write to npm's own endpoints at a group or a proxy is the
    /// hosted registry's 404; any other is theirs to refuse.
    #[tokio::test]
    async fn own_writes_are_the_hosted_registry_s_404() {
        for rel in [&["-"][..], &["-", "package", "hello", "dist-tags", "beta"]] {
            for r in [
                ProxyRules::own_write(&Rules, &v(rel)),
                GroupRules::own_write(&Rules, &v(rel)),
            ] {
                let r = r.expect("npm's own");
                assert_eq!(r.status(), StatusCode::NOT_FOUND);
                assert_eq!(text(r).await, r#"{"error":"Not found"}"#);
            }
        }
        for rel in [&[][..], &["hello"], &["@team", "lib"], &["-hello"]] {
            assert!(ProxyRules::own_write(&Rules, &v(rel)).is_none(), "{rel:?}");
            assert!(GroupRules::own_write(&Rules, &v(rel)).is_none(), "{rel:?}");
        }
    }

    /// The packument as a proxy answers it, its tarballs through the
    /// proxy; its dist-tags; not JSON, the proxy's 502.
    #[tokio::test]
    async fn a_proxy_s_documents() {
        let doc = json!({
            "name": "@team/lib",
            "dist-tags": {"latest": "1.0.0"},
            "versions": {"1.0.0": {"dist": {
                "tarball": "https://up.example/@team/lib/-/lib-1.0.0.tgz"}}},
        })
        .to_string();
        let a = Rules.classify(&v(&["@team", "lib"])).unwrap();
        let h = HeaderMap::new();
        let made = |bytes: &[u8], view: bool, head: bool| {
            Rules.make(
                &a,
                Doc {
                    bytes,
                    view,
                    base: "http://h/np/",
                    headers: &h,
                    head,
                    hidden: &pkgpod_proto::rules::NO_VERSIONS,
                },
            )
        };
        let Made::Reply(r) = made(doc.as_bytes(), false, false) else {
            panic!("a packument");
        };
        assert_eq!(r.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
        assert!(r.headers().contains_key(header::ETAG));
        let v: Value = serde_json::from_str(&text(r).await).unwrap();
        assert_eq!(
            v["versions"]["1.0.0"]["dist"]["tarball"],
            "http://h/np/@team%2Flib/-/lib-1.0.0.tgz"
        );
        let Made::Reply(r) = made(doc.as_bytes(), true, false) else {
            panic!("its tags");
        };
        let h2: Vec<_> = r.headers().keys().map(|k| k.as_str()).collect();
        assert_eq!(h2, ["content-type", "cache-control"]);
        assert_eq!(text(r).await, r#"{"latest":"1.0.0"}"#);
        let none = json!({"name": "hello", "dist-tags": []}).to_string();
        assert!(matches!(made(none.as_bytes(), true, false), Made::Lost));
        for bad in [&b"<html>"[..], b""] {
            assert!(matches!(
                made(bad, false, false),
                Made::Unreadable("the upstream's document is not JSON")
            ));
        }
    }

    /// A packument's versions, each published when its `time` says
    /// (none where it says nothing, or not a time); a tarball and what
    /// is not JSON list none.
    #[test]
    fn a_packument_s_versions() {
        let a = Rules.classify(&v(&["hello"])).unwrap();
        let doc = json!({
            "versions": {"1.0.0": {}, "2.0.0": {}, "3.0.0": {}},
            "time": {"created": "2026-01-01T00:00:00.000Z",
                     "1.0.0": "2026-01-01T00:00:00.000Z", "2.0.0": "yesterday"},
        })
        .to_string();
        assert_eq!(
            Rules.versions(&a, doc.as_bytes()).unwrap(),
            [
                ("1.0.0".to_string(), Some(1_767_225_600)),
                ("2.0.0".to_string(), None),
                ("3.0.0".to_string(), None),
            ]
        );
        assert_eq!(Rules.versions(&a, b"<html>"), None);
        let tgz = Rules
            .classify(&v(&["hello", "-", "hello-1.0.0.tgz"]))
            .unwrap();
        assert_eq!(Rules.versions(&tgz, doc.as_bytes()), None);
        assert!(Rules.leaves_out(&a) && !Rules.leaves_out(&tgz));
    }

    /// Versions left out of a packument go from its versions, its times
    /// and its tags: `latest` moves to the highest release left, else
    /// the highest version left, else goes; another tag of one goes.
    /// With none to leave out, the packument is today's, byte for byte.
    #[tokio::test]
    async fn a_proxy_leaves_versions_out() {
        let doc = r#"{"name":"hello","dist-tags":{"latest":"2.0.0","next":"3.0.0-rc.1","old":"1.0.0"},"versions":{"1.0.0":{"dist":{"tarball":"https://up.example/hello/-/hello-1.0.0.tgz"}},"1.1.0":{"dist":{"tarball":"https://up.example/hello/-/hello-1.1.0.tgz"}},"2.0.0":{"dist":{"tarball":"https://up.example/hello/-/hello-2.0.0.tgz"}},"3.0.0-rc.1":{"dist":{"tarball":"https://up.example/hello/-/hello-3.0.0-rc.1.tgz"}}},"time":{"created":"2026-01-01T00:00:00.000Z","modified":"2026-03-01T00:00:00.000Z","1.0.0":"2026-01-01T00:00:00.000Z","1.1.0":"2026-01-15T00:00:00.000Z","2.0.0":"2026-02-01T00:00:00.000Z","3.0.0-rc.1":"2026-03-01T00:00:00.000Z"}}"#;
        let a = Rules.classify(&v(&["hello"])).unwrap();
        let h = HeaderMap::new();
        let made = |hidden: &[&str], view: bool| {
            let hidden: BTreeSet<String> = hidden.iter().map(|x| x.to_string()).collect();
            let r = Rules.make(
                &a,
                Doc {
                    bytes: doc.as_bytes(),
                    view,
                    base: "http://h/np/",
                    headers: &h,
                    head: false,
                    hidden: &hidden,
                },
            );
            let Made::Reply(r) = r else {
                panic!("a packument");
            };
            r
        };
        // Today's: the tarballs through the proxy, nothing else touched.
        assert_eq!(
            text(made(&[], false)).await,
            doc.replace("https://up.example/hello/", "http://h/np/hello/")
        );
        assert_eq!(
            text(made(&[], true)).await,
            r#"{"latest":"2.0.0","next":"3.0.0-rc.1","old":"1.0.0"}"#
        );
        let body = |r| async { serde_json::from_str::<Value>(&text(r).await).unwrap() };
        let p = body(made(&["2.0.0", "1.0.0"], false)).await;
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        assert_eq!(keys(&p["versions"]), ["1.1.0", "3.0.0-rc.1"]);
        assert_eq!(
            keys(&p["time"]),
            ["created", "modified", "1.1.0", "3.0.0-rc.1"]
        );
        assert_eq!(
            p["dist-tags"],
            json!({"latest": "1.1.0", "next": "3.0.0-rc.1"})
        );
        // Its tags as read from it.
        assert_eq!(
            text(made(&["2.0.0", "1.0.0"], true)).await,
            r#"{"latest":"1.1.0","next":"3.0.0-rc.1"}"#
        );
        // No release left: the highest pre-release.
        let p = body(made(&["1.0.0", "1.1.0", "2.0.0"], false)).await;
        assert_eq!(
            p["dist-tags"],
            json!({"latest": "3.0.0-rc.1", "next": "3.0.0-rc.1"})
        );
        // None left: no tags.
        let p = body(made(&["1.0.0", "1.1.0", "2.0.0", "3.0.0-rc.1"], false)).await;
        assert_eq!(
            (p["dist-tags"].clone(), p["versions"].clone()),
            (json!({}), json!({}))
        );
        // A version no tag names: the tags as they were.
        let p = body(made(&["1.1.0"], false)).await;
        assert_eq!(
            p["dist-tags"],
            json!({"latest": "2.0.0", "next": "3.0.0-rc.1", "old": "1.0.0"})
        );
    }

    /// The proxy a test's rules prepare for: one packument, and what
    /// they asked for.
    struct Fake {
        doc: Option<Vec<u8>>,
        asked: Mutex<Vec<String>>,
    }

    impl ProxyCx for Fake {
        fn base(&self) -> &str {
            "https://up.example/"
        }

        fn doc<'a>(&'a self, a: &'a Asked) -> BoxFuture<'a, Result<Option<Vec<u8>>, String>> {
            self.asked.lock().unwrap().push(a.path.clone());
            let doc = self.doc.clone();
            Box::pin(async move { Ok(doc) })
        }
    }

    /// A tarball is fetched from where its packument (asked as a
    /// request for it is) says, checked against its sha512 integrity,
    /// else its shasum; one no version names, or of a packument there
    /// is not, is not upstream. A document needs nothing asked first.
    #[tokio::test]
    async fn a_tarball_is_where_its_packument_says() {
        let sha512 = vec![7u8; 64];
        let integrity = {
            use base64::Engine;
            format!(
                "sha512-{}",
                base64::engine::general_purpose::STANDARD.encode(&sha512)
            )
        };
        let doc = json!({"versions": {
            "1.0.0": {"dist": {"tarball": "https://cdn.example/hello/-/hello-1.0.0.tgz",
                               "integrity": integrity, "shasum": "AB"}},
            "2.0.0": {"dist": {"tarball": "https://cdn.example/x/hello-2.0.0.tgz",
                               "shasum": "AB"}},
            "3.0.0": {"dist": {"tarball": "ftp://cdn.example/hello-3.0.0.tgz"}},
        }})
        .to_string();
        let fake = |doc: Option<&str>| Fake {
            doc: doc.map(|d| d.as_bytes().to_vec()),
            asked: Mutex::new(Vec::new()),
        };
        let prepared = |cx: Fake, rel: &[&str]| {
            let mut a = Rules.classify(&v(rel)).unwrap();
            async move {
                let ok = Rules.prepare(&cx, &mut a).await.unwrap();
                (ok, a, cx.asked.into_inner().unwrap())
            }
        };
        let (ok, a, asked) = prepared(fake(Some(&doc)), &["hello", "-", "hello-1.0.0.tgz"]).await;
        assert!(ok);
        assert_eq!(asked, ["hello"]);
        assert_eq!(
            a.url.as_deref(),
            Some("https://cdn.example/hello/-/hello-1.0.0.tgz")
        );
        assert_eq!(
            (a.version.as_str(), a.expect),
            ("1.0.0", Some(Expect::Sha512(sha512)))
        );
        let (ok, a, _) = prepared(fake(Some(&doc)), &["hello", "-", "hello-2.0.0.tgz"]).await;
        assert!(ok);
        assert_eq!(a.expect, Some(Expect::Sha1("ab".into())));
        for rel in [
            &["hello", "-", "hello-3.0.0.tgz"][..],
            &["hello", "-", "hello-4.0.0.tgz"],
        ] {
            assert!(!prepared(fake(Some(&doc)), rel).await.0, "{rel:?}");
        }
        assert!(
            !prepared(fake(None), &["hello", "-", "hello-1.0.0.tgz"])
                .await
                .0
        );
        assert!(
            !prepared(fake(Some("<html>")), &["hello", "-", "hello-1.0.0.tgz"])
                .await
                .0
        );
        let (ok, a, asked) =
            prepared(fake(Some(&doc)), &["@team", "lib", "-", "lib-1.0.0.tgz"]).await;
        assert_eq!((ok, asked), (false, vec!["@team%2Flib".to_string()]));
        assert_eq!(a.url, None);
        let (ok, a, asked) = prepared(fake(None), &["hello"]).await;
        assert!(ok && asked.is_empty() && a.url.is_none());
    }

    /// A search through a group: each member is asked from its first
    /// hit, as many as it answers at once; the caller's page, read as the
    /// hosted search reads it (keys percent-decoded, a part without `=`
    /// one too), is cut from the merge.
    #[test]
    fn a_group_s_search_pages() {
        for (q, want) in [
            ("", "from=0&size=250"),
            ("text=a+b&size=2&from=1", "text=a+b&from=0&size=250"),
            ("si%7Ae=2&text=x&&from", "text=x&from=0&size=250"),
            ("fro%6D=5&text=x&size", "text=x&from=0&size=250"),
        ] {
            assert_eq!(Rules.member_query(q), want, "{q}");
        }
        for (q, want) in [
            ("", (0, 20)),
            ("size=0&from=3", (3, 1)),
            ("size=999&from=-1", (0, 250)),
            ("fro%6D=5&si%7Ae=3", (5, 3)),
            ("from=4&size=3&size", (4, 20)),
            ("size=%32", (0, 2)),
        ] {
            assert_eq!(search_page(q), want, "{q}");
        }
        let hits: Vec<Value> = ["a", "b", "c", "d"]
            .iter()
            .map(|n| json!({"package": {"name": n}}))
            .collect();
        let answer = json!({"objects": hits});
        assert_eq!(Rules.hits(&answer), hits.as_slice());
        assert_eq!(Rules.hits(&json!({"crates": hits})), &[] as &[Value]);
        assert_eq!(Rules.hit_name(&hits[1]), "b");
        assert_eq!(Rules.hit_name(&json!({"name": "b"})), &Value::Null);
        let v = Rules.search_answer(hits, "text=x&size=2&from=1");
        let t = v["time"].as_str().unwrap();
        assert!(t.len() == 24 && t.ends_with(".000Z"), "whole seconds: {t}");
        assert_eq!(
            (&v["objects"], &v["total"]),
            (
                &json!([{"package": {"name": "b"}}, {"package": {"name": "c"}}]),
                &json!(4)
            )
        );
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

    /// A tarball whose integrity the packument gave is at its path under
    /// a fallback (scoped too), as at every npm registry, its packument
    /// not read there; a packument comes from no fallback. Fallbacks are
    /// taken.
    #[test]
    fn fallback_a_tarball_is_at_its_path_there() {
        let at = fb("http://127.0.0.1:9/npm/", None);
        for (rel, there) in [
            (
                &["hello", "-", "hello-1.0.0.tgz"][..],
                "hello/-/hello-1.0.0.tgz",
            ),
            (
                &["@team", "lib", "-", "lib-1.0.0.tgz"],
                "@team%2Flib/-/lib-1.0.0.tgz",
            ),
        ] {
            let mut a = classify(&v(rel)).unwrap();
            a.expect = Some(Expect::Sha512(vec![0; 64]));
            let want = format!("http://127.0.0.1:9/npm/{there}");
            assert_eq!(located(&at, &a).as_deref(), Some(want.as_str()));
        }
        assert_eq!(located(&at, &classify(&v(&["hello"])).unwrap()), None);
        assert!(at.asked.lock().unwrap().is_empty());
        let up = pkgpod_base::addr::Address::parse(
            "http://127.0.0.1:9/npm/",
            pkgpod_base::addr::Use::ProxyUpstream { format: "npm" },
        )
        .unwrap();
        assert_eq!(Rules.check_settings(Some(&up), &[&up]), Ok(()));
    }
}
