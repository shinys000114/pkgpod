// SPDX-License-Identifier: AGPL-3.0-only

//! cargo's rules for proxies and groups, which the server's proxy and
//! group serving ask: a crate's index file (a document, at the upstream
//! sparse index's path of it) and its .crate (a file, fetched from where
//! the upstream's config.json says and checked against the index's
//! cksum); a proxy's and a group's own config.json; what a group asks
//! its members for, and how it merges and pages their searches.

use std::collections::BTreeSet;

use http::HeaderMap;
use pkgpod_base::percent::{percent_decode, percent_encode};
use pkgpod_engine::cache::CacheKind;
use pkgpod_proto::body::Response;
use pkgpod_proto::rules::{
    Asked, BoxFuture, Doc, Expect, FallbackCx, GroupAsk, GroupRules, Made, Own, ProxyCx,
    ProxyRules, limit_of,
};
use serde_json::{Value, json};

/// cargo's rules, for its proxies and its groups.
pub struct Rules;

/// Where a proxy keeps its upstream's config.json, which says where its
/// crates are (no index file is there: each is under `index/`).
const UPSTREAM_CONFIG: &str = "upstream/config.json";

/// Largest upstream config.json a proxy fetches: a few lines of JSON.
pub const MAX_CONFIG: u64 = 64 << 10;

/// The most hits a group asks each member of its search for: the
/// largest page the hosted search answers (cargo's per_page), so one
/// request a member, and at most this many of its hits in the merge.
pub const SEARCH_MAX: usize = 100;

/// `rel`'s segments each encoded, joined by `/`.
fn joined(rel: &[String]) -> String {
    rel.iter()
        .map(|s| percent_encode(s))
        .collect::<Vec<_>>()
        .join("/")
}

/// `path` (an index file's, as [`crate::index_file`] puts it together)
/// with each segment encoded as [`joined`] encodes a request's.
fn encoded(path: &str) -> String {
    path.split('/')
        .map(percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

/// cargo's sparse index: a crate's index file (metadata, at the
/// upstream index's path) and its .crate (a file, from where the
/// upstream's config.json says, checked against the index's cksum).
/// A name that is not a crate name is neither: no index has it, and its
/// index file is not made (nor asked for).
fn classify(rel: &[String]) -> Option<Asked> {
    let a = |path: String, kind, name: String, version: String, count| Asked {
        path,
        kind,
        name,
        version,
        count,
        url: None,
        expect: None,
    };
    match rel {
        [i, path @ ..] if i == "index" && !path.is_empty() => {
            let name = path.last()?.to_ascii_lowercase();
            if crate::index_file(&name).as_deref() != Some(path.join("/").as_str()) {
                return None;
            }
            Some(a(
                format!("index/{}", joined(path)),
                CacheKind::Meta,
                name,
                String::new(),
                false,
            ))
        }
        [x, v1, c, name, ver, d]
            if x == "api" && v1 == "v1" && c == "crates" && d == "download" =>
        {
            crate::check_name(name).ok()?;
            let name = name.to_ascii_lowercase();
            Some(a(
                format!(
                    "api/v1/crates/{}/{}/download",
                    percent_encode(&name),
                    percent_encode(ver)
                ),
                CacheKind::File,
                name,
                ver.clone(),
                true,
            ))
        }
        _ => None,
    }
}

/// Where a crate's version is downloaded, as the upstream's config.json
/// says (`dl`): its markers filled, or `<dl>/<name>/<version>/download`.
/// `file` is the crate's index file, whose directory is its prefix.
/// What is filled in is encoded as every other path's segments are: a
/// '#' or '?' in a version does not cut the URL short.
fn dl_url(dl: &str, file: &str, name: &str, version: &str, cksum: &str) -> String {
    let markers = [
        "{crate}",
        "{version}",
        "{prefix}",
        "{lowerprefix}",
        "{sha256-checksum}",
    ];
    let (name, version) = (percent_encode(name), percent_encode(version));
    if markers.iter().any(|m| dl.contains(m)) {
        let prefix = encoded(file.rsplit_once('/').map_or("", |x| x.0));
        dl.replace("{crate}", &name)
            .replace("{version}", &version)
            .replace("{lowerprefix}", &prefix.to_ascii_lowercase())
            .replace("{prefix}", &prefix)
            .replace("{sha256-checksum}", &percent_encode(cksum))
    } else {
        format!("{}/{name}/{version}/download", dl.trim_end_matches('/'))
    }
}

/// cargo's index/config.json of a group or a proxy at its address
/// `base`, for the request's headers `h`: crates are downloaded through
/// it, and its api is its own address, as a hosted registry's is its
/// own: cargo login needs one (cargo refuses it at a registry without
/// once it reads the config), as does cargo search, which a group
/// answers (a proxy has none). A publish there goes to a group's deploy
/// member, through the group and guarded as such (so its api is that
/// member's); without one, and at a proxy, it is refused in their own
/// words. `auth` (required) unless it is public, and a group every
/// member it lists too: else an anonymous caller is refused, and cargo
/// is to send its token.
pub fn config(base: &str, auth: bool, h: &HeaderMap, head: bool) -> Response {
    let doc = json!({
        "dl": format!("{base}api/v1/crates"),
        "api": base.trim_end_matches('/'),
        "auth-required": auth,
    });
    pkgpod_proto::reply::document(h, head, "application/json", doc.to_string())
}

/// Whether `a` is a crate's index file (not the upstream's
/// config.json, kept beside them).
fn is_index(a: &Asked) -> bool {
    a.kind == CacheKind::Meta && a.path.starts_with("index/")
}

/// The version an index file's line is of (its `vers`); none where the
/// line is not one cargo reads.
fn line_version(line: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(line).ok()?;
    v["vers"].as_str().map(String::from)
}

/// Index file `bytes` with the lines of the versions `hidden` left out,
/// every other line as it is: `bytes` as they are where `hidden` is
/// empty.
pub fn leave_out(bytes: &[u8], hidden: &BTreeSet<String>) -> Vec<u8> {
    if hidden.is_empty() {
        return bytes.to_vec();
    }
    bytes
        .split_inclusive(|b| *b == b'\n')
        .filter(|l| !line_version(l).is_some_and(|v| hidden.contains(&v)))
        .flatten()
        .copied()
        .collect()
}

/// Whether `rel` is cargo's index/config.json.
fn is_config(rel: &[String]) -> bool {
    matches!(rel, [i, c] if i == "index" && c == "config.json")
}

impl ProxyRules for Rules {
    fn classify(&self, rel: &[String]) -> Option<Asked> {
        classify(rel)
    }

    /// The proxy's index/config.json is its own, as a group's: crates
    /// through it, and the api there (cargo logs in there; a publish
    /// there is refused).
    fn is_own(&self, rel: &[String]) -> bool {
        is_config(rel)
    }

    fn own(&self, rel: &[String], o: Own<'_>) -> Option<Response> {
        is_config(rel).then(|| config(o.base, o.auth, o.headers, o.head))
    }

    /// The upstream is a sparse index: an index file is the file under
    /// it. A .crate not kept yet is where the upstream's config.json
    /// says (its dl), and must hash to the cksum its index file gives
    /// the version.
    fn prepare<'a>(
        &'a self,
        cx: &'a dyn ProxyCx,
        a: &'a mut Asked,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            if a.kind == CacheKind::Meta {
                a.url = Some(format!(
                    "{}{}",
                    cx.base(),
                    a.path.trim_start_matches("index/")
                ));
                return Ok(true);
            }
            if a.kind != CacheKind::File {
                return Ok(true);
            }
            let meta = |path: String, url: String| Asked {
                path,
                kind: CacheKind::Meta,
                name: a.name.clone(),
                version: String::new(),
                count: false,
                url: Some(url),
                expect: None,
            };
            // Where the upstream's crates are.
            let cfg = meta(UPSTREAM_CONFIG.into(), format!("{}config.json", cx.base()));
            let Some(b) = cx.doc(&cfg).await? else {
                return Err("the upstream index has no config.json".into());
            };
            let dl = serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|v| v["dl"].as_str().map(String::from))
                .ok_or_else(|| "the upstream's config.json has no dl".to_string())?;
            let Some(file) = crate::index_file(&a.name) else {
                return Ok(false);
            };
            let at = encoded(&file);
            let idx = meta(format!("index/{at}"), format!("{}{at}", cx.base()));
            let Some(b) = cx.doc(&idx).await? else {
                return Ok(false);
            };
            let text = String::from_utf8(b).unwrap_or_default();
            let line = text
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .find(|l| l["vers"].as_str() == Some(a.version.as_str()));
            let Some(line) = line else {
                return Ok(false);
            };
            a.expect = line["cksum"]
                .as_str()
                .map(|h| Expect::Sha256(h.to_ascii_lowercase()));
            let cksum = line["cksum"].as_str().unwrap_or("");
            let url = dl_url(&dl, &file, &a.name, &a.version, cksum);
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err(format!("the upstream's dl is not http(s): {dl}"));
            }
            a.url = Some(url);
            Ok(true)
        })
    }

    /// An index file's versions, a line each; cargo's index says no
    /// time.
    fn versions(&self, a: &Asked, bytes: &[u8]) -> Option<Vec<(String, Option<i64>)>> {
        is_index(a).then(|| {
            bytes
                .split(|b| *b == b'\n')
                .filter_map(line_version)
                .map(|v| (v, None))
                .collect()
        })
    }

    /// An index file, served as kept unless versions are left out of it.
    fn leaves_out(&self, a: &Asked) -> bool {
        is_index(a)
    }

    /// An index file with the lines of the versions left out left out,
    /// as the hosted registry answers its own.
    fn make(&self, a: &Asked, doc: Doc<'_>) -> Made {
        if !is_index(a) {
            return Made::Lost;
        }
        Made::Reply(pkgpod_proto::reply::document(
            doc.headers,
            doc.head,
            "text/plain; charset=utf-8",
            leave_out(doc.bytes, doc.hidden),
        ))
    }

    /// The upstream's config.json is at most [`MAX_CONFIG`]; an index
    /// file and a .crate as their kinds are.
    fn limit(&self, a: &Asked) -> u64 {
        match a.path == UPSTREAM_CONFIG {
            true => MAX_CONFIG,
            false => limit_of(a.kind),
        }
    }

    /// A name that is not a crate name has no index file to ask for.
    fn name_doc(&self, name: &str) -> Option<String> {
        crate::index_file(name).map(|f| format!("index/{}", encoded(&f)))
    }

    /// Fallbacks taken: a .crate's cksum is known before it is fetched.
    fn check_settings(
        &self,
        _upstream: Option<&pkgpod_base::addr::Address>,
        _fallbacks: &[&pkgpod_base::addr::Address],
    ) -> Result<(), String> {
        Ok(())
    }

    /// A fallback is a sparse index as the upstream is: a .crate is
    /// where its config.json says (its dl), filled as the upstream's is
    /// with the cksum the upstream's index gave.
    fn locate<'a>(&'a self, cx: &'a dyn FallbackCx, a: &'a Asked) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            let Some(Expect::Sha256(cksum)) = &a.expect else {
                return None;
            };
            if a.kind != CacheKind::File {
                return None;
            }
            let cfg = cx
                .get(&format!("{}config.json", cx.base()), None, MAX_CONFIG)
                .await?;
            let v: Value = serde_json::from_slice(&cfg).ok()?;
            let dl = v["dl"].as_str()?;
            let file = crate::index_file(&a.name)?;
            let url = dl_url(dl, &file, &a.name, &a.version, cksum);
            (url.starts_with("https://") || url.starts_with("http://")).then_some(url)
        })
    }
}

/// A query's value as cargo's search decodes it (`+` a space).
fn decoded(s: &str) -> String {
    String::from_utf8_lossy(&percent_decode(&s.replace('+', " "))).into_owned()
}

/// Part `p` of a search's query as cargo's hosted search reads it: its
/// key and its value (not decoded), if it reads one: it matches a key as
/// given, of a part with `=` alone. The caller's page and the parts not
/// asked of the members are read by this one rule, so that a part is
/// the caller's paging to both or to neither.
fn search_part(p: &str) -> Option<(&str, &str)> {
    if p.is_empty() {
        return None;
    }
    p.split_once('=')
}

/// The page of a cargo search the caller asks for, as (first hit,
/// hits), read as the hosted search reads it (see `search_part`),
/// with its defaults and limits: per_page (10, 1 to 100) and page (from
/// 1, as crates.io counts). Of a repeated key, the last.
pub fn search_page(query: &str) -> (usize, usize) {
    let mut page = 1usize;
    let mut size: usize = 10;
    for (k, v) in query.split('&').filter_map(search_part) {
        let v = decoded(v);
        match k {
            "page" => page = v.parse().unwrap_or(1).max(1),
            "per_page" => size = v.parse().unwrap_or(10).clamp(1, SEARCH_MAX),
            _ => {}
        }
    }
    ((page - 1).saturating_mul(size), size)
}

impl GroupRules for Rules {
    fn ask(&self, rel: &[String], _dir_url: bool) -> GroupAsk {
        let label = rel.first().is_some_and(|f| f.starts_with('@'));
        // A name that is not a crate name is no member's (and a proxy
        // member's upstream is not asked for it).
        let named = |name: &String| match crate::check_name(name) {
            Ok(()) => GroupAsk::Name(name.to_ascii_lowercase()),
            Err(_) => GroupAsk::Nothing,
        };
        match rel {
            [] => GroupAsk::Note,
            // The group's own, asked of no member (a hosted member
            // answers a HEAD with no body to read): its api is the
            // group's address, where cargo searches and logs in, and
            // publishes to its deploy member (refused without one).
            r if is_config(r) => GroupAsk::Own,
            [i, .., name] if i == "index" => named(name),
            // With no query too: the hosted search then lists every
            // crate, and the group's every member's.
            [a, v1, c] if a == "api" && v1 == "v1" && c == "crates" => GroupAsk::Search,
            [a, v1, c, name, ..] if a == "api" && v1 == "v1" && c == "crates" => named(name),
            _ if label => GroupAsk::Nothing,
            _ => GroupAsk::First,
        }
    }

    /// A crate's directory is its lower-case name: `-` as `_` besides,
    /// as cargo looks a crate up ([`crate::name_key`]).
    fn canon(&self, exact: &str) -> String {
        crate::name_key(exact)
    }

    fn note(&self, group: &str, base: &str) -> Option<String> {
        Some(format!(
            "  # .cargo/config.toml\n  [registries.{}]\n  index = \"sparse+{base}index/\"\n",
            group.replace('.', "-")
        ))
    }

    /// cargo publishes at the config's api, the group's address.
    fn publish(&self, group: &str, _base: &str) -> Option<String> {
        Some(format!(
            "  cargo publish --registry {}\n",
            group.replace('.', "-")
        ))
    }

    fn own(&self, rel: &[String], o: Own<'_>) -> Option<Response> {
        is_config(rel).then(|| config(o.base, o.auth, o.headers, o.head))
    }

    /// The caller's query without its paging (the parts
    /// `search_part` reads as it), from the first hit, as many as the
    /// member answers at once. Ours come last, as a repeated key's last
    /// value is the one read.
    fn member_query(&self, query: &str) -> String {
        let paging = ["page", "per_page"];
        let ours = format!("per_page={SEARCH_MAX}");
        let mut kept: Vec<&str> = query
            .split('&')
            .filter(|p| !p.is_empty() && !search_part(p).is_some_and(|(k, _)| paging.contains(&k)))
            .collect();
        kept.push(&ours);
        kept.join("&")
    }

    fn hits<'v>(&self, answer: &'v Value) -> &'v [Value] {
        answer["crates"].as_array().map_or(&[], Vec::as_slice)
    }

    fn hit_name<'v>(&self, hit: &'v Value) -> &'v Value {
        &hit["name"]
    }

    /// The hits of the page asked for, and how many there are.
    fn search_answer(&self, hits: Vec<Value>, query: &str) -> Value {
        let total = hits.len();
        let (from, size) = search_page(query);
        let page: Vec<Value> = hits.into_iter().skip(from).take(size).collect();
        json!({"crates": page, "meta": {"total": total}})
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use http::{HeaderValue, StatusCode, header};
    use pkgpod_proto::body;

    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    /// An index file's versions, a line each (a line cargo does not
    /// read is none); left out, their lines go and every other byte is
    /// kept, the last line's lack of a newline too; none left out, the
    /// file as kept, byte for byte. The config.json beside the index
    /// files and a .crate are neither.
    #[tokio::test]
    async fn a_proxy_leaves_versions_out() {
        let file = "{\"name\":\"hello\",\"vers\":\"1.0.0\",\"cksum\":\"aa\"}\n\
                    not json\n\
                    {\"name\":\"hello\",\"vers\":\"1.1.0\",\"cksum\":\"bb\"}\n\
                    {\"name\":\"hello\",\"vers\":\"2.0.0\",\"cksum\":\"cc\"}";
        let a = Rules.classify(&v(&["index", "he", "ll", "hello"])).unwrap();
        assert_eq!(
            Rules.versions(&a, file.as_bytes()).unwrap(),
            [
                ("1.0.0".to_string(), None),
                ("1.1.0".to_string(), None),
                ("2.0.0".to_string(), None)
            ]
        );
        let h = http::HeaderMap::new();
        let made = |hidden: &[&str]| {
            let hidden: BTreeSet<String> = hidden.iter().map(|x| x.to_string()).collect();
            let doc = Doc {
                bytes: file.as_bytes(),
                view: false,
                base: "http://h/cp/",
                headers: &h,
                head: false,
                hidden: &hidden,
            };
            let Made::Reply(r) = Rules.make(&a, doc) else {
                panic!("an index file");
            };
            assert_eq!(
                r.headers()[header::CONTENT_TYPE],
                "text/plain; charset=utf-8"
            );
            async move { body::to_bytes(r.into_body(), 1 << 16).await.unwrap() }
        };
        assert_eq!(made(&[]).await, file.as_bytes());
        assert_eq!(made(&["9.9.9"]).await, file.as_bytes());
        let lines = file.split_inclusive('\n').collect::<Vec<_>>();
        assert_eq!(
            made(&["1.1.0"]).await,
            [lines[0], lines[1], lines[3]].concat().as_bytes()
        );
        assert_eq!(made(&["2.0.0"]).await, lines[..3].concat().as_bytes());
        assert_eq!(
            made(&["1.0.0", "1.1.0", "2.0.0"]).await,
            lines[1].as_bytes()
        );
        let cfg = Asked {
            path: UPSTREAM_CONFIG.into(),
            ..a.clone()
        };
        let krate = Rules
            .classify(&v(&["api", "v1", "crates", "hello", "1.0.0", "download"]))
            .unwrap();
        for not in [&cfg, &krate] {
            assert!(!Rules.leaves_out(not), "{}", not.path);
            assert_eq!(Rules.versions(not, file.as_bytes()), None, "{}", not.path);
        }
        assert!(Rules.leaves_out(&a) && !Rules.makes(&a));
    }

    /// The upstream's config.json is fetched up to [`MAX_CONFIG`], an
    /// index file as a document and a .crate as a file.
    #[test]
    fn caps_the_upstream_config_is_64_kib() {
        use pkgpod_proto::rules::{MAX_FILE, MAX_META};
        let cfg = Asked {
            path: UPSTREAM_CONFIG.into(),
            kind: CacheKind::Meta,
            name: "hello".into(),
            version: String::new(),
            count: false,
            url: None,
            expect: None,
        };
        assert_eq!(Rules.limit(&cfg), 64 << 10);
        let idx = Rules.classify(&v(&["index", "he", "ll", "hello"])).unwrap();
        assert_eq!(Rules.limit(&idx), MAX_META);
        let dl = ["api", "v1", "crates", "hello", "1.0.0", "download"];
        let file = Rules.classify(&v(&dl)).unwrap();
        assert_eq!(Rules.limit(&file), MAX_FILE);
    }

    /// What each request is, as a proxy asks its upstream for it: its
    /// kind, crate (lowercase), cache path, version and whether it
    /// counts; a version encoded in the path. An index path that is not
    /// the crate's index file as the index names it (another prefix, a
    /// name not lowercase, a name that is not a crate name), the
    /// config.json (the proxy's own), the search, a crate's other api,
    /// a label's path and any other are nothing to ask. A group looks a
    /// crate up by its index file.
    #[test]
    fn what_a_proxy_asks() {
        let file = CacheKind::File;
        let meta = CacheKind::Meta;
        // Kind, crate, cache path, version, counted.
        type Is = (CacheKind, &'static str, &'static str, &'static str, bool);
        let rows: &[(&[&str], Option<Is>)] = &[
            (
                &["index", "he", "ll", "hello_pod"],
                Some((meta, "hello_pod", "index/he/ll/hello_pod", "", false)),
            ),
            (&["index", "he", "ll", "Hello_pod"], None),
            (&["index", "he", "ll", "HELLO_POD"], None),
            (
                &["index", "up", "-p", "up-pkg"],
                Some((meta, "up-pkg", "index/up/-p/up-pkg", "", false)),
            ),
            (
                &["index", "se", "c_", "sec_only"],
                Some((meta, "sec_only", "index/se/c_/sec_only", "", false)),
            ),
            (
                &["index", "no", "pe", "nope-pkg"],
                Some((meta, "nope-pkg", "index/no/pe/nope-pkg", "", false)),
            ),
            (
                &["index", "1", "a"],
                Some((meta, "a", "index/1/a", "", false)),
            ),
            (
                &["index", "2", "ab"],
                Some((meta, "ab", "index/2/ab", "", false)),
            ),
            (
                &["index", "3", "a", "abc"],
                Some((meta, "abc", "index/3/a/abc", "", false)),
            ),
            (&["index", "HE", "LL", "hello_pod"], None),
            (&["index", "he", "lo", "hello"], None),
            (&["index", "3", "A", "Abc"], None),
            (&["index", "he", "ll", "hello_pod", ""], None),
            (&["index", "", "he", "ll", "hello_pod"], None),
            (&["index", "config.json"], None),
            (&["index", "3", "n", "nul"], None),
            (&["index", "3", "a", "a%62"], None),
            (&["index", ""], None),
            (&["index"], None),
            (&[], None),
            (
                &["api", "v1", "crates", "hello_pod", "1.0.0", "download"],
                Some((
                    file,
                    "hello_pod",
                    "api/v1/crates/hello_pod/1.0.0/download",
                    "1.0.0",
                    true,
                )),
            ),
            (
                &["api", "v1", "crates", "Hello_Pod", "1.0.0", "download"],
                Some((
                    file,
                    "hello_pod",
                    "api/v1/crates/hello_pod/1.0.0/download",
                    "1.0.0",
                    true,
                )),
            ),
            (
                &["api", "v1", "crates", "up-pkg", "1.0.0+b#x?y", "download"],
                Some((
                    file,
                    "up-pkg",
                    "api/v1/crates/up-pkg/1.0.0+b%23x%3Fy/download",
                    "1.0.0+b#x?y",
                    true,
                )),
            ),
            (
                &["api", "v1", "crates", "hello_pod", "", "download"],
                Some((
                    file,
                    "hello_pod",
                    "api/v1/crates/hello_pod//download",
                    "",
                    true,
                )),
            ),
            (&["api", "v1", "crates", "", "1.0.0", "download"], None),
            (&["api", "v1", "crates", "a?b", "1.0.0", "download"], None),
            (&["api", "v1", "crates", "1abc", "1.0.0", "download"], None),
            (
                &["api", "v1", "crates", "hello_pod", "1.0.0", "readme"],
                None,
            ),
            (&["api", "v1", "crates", "hello_pod", "owners"], None),
            (&["api", "v1", "crates"], None),
            (&["api", "v1", "nope"], None),
            (&["@first", "index", "he", "ll", "hello_pod"], None),
            (&["@x", "index", "config.json"], None),
        ];
        for (rel, want) in rows {
            let got = Rules.classify(&v(rel)).map(|a| {
                assert_eq!((&a.url, &a.expect), (&None, &None), "{rel:?}");
                (a.kind, a.name, a.path, a.version, a.count)
            });
            let want = want.map(|(k, n, p, ver, c)| (k, n.into(), p.into(), ver.into(), c));
            assert_eq!(got, want, "{rel:?}");
            assert_eq!(
                Rules.is_own(&v(rel)),
                *rel == ["index", "config.json"],
                "{rel:?}"
            );
        }
        for (name, doc) in [
            ("hello_pod", Some("index/he/ll/hello_pod")),
            ("Hello_Pod", Some("index/he/ll/hello_pod")),
            ("up-pkg", Some("index/up/-p/up-pkg")),
            ("a", Some("index/1/a")),
            ("abc", Some("index/3/a/abc")),
            ("éa", None),
            ("a?b", None),
            ("he\nllo", None),
            ("1abc", None),
            ("nul", None),
            ("", None),
        ] {
            assert_eq!(Rules.name_doc(name).as_deref(), doc, "{name:?}");
        }
    }

    /// What each request through a group asks: a crate's index file and
    /// its api of the first member that has the crate (by its name
    /// lowercase), a name that is not a crate name of none; the
    /// config.json the group's own, the search every member's, with
    /// its slash or without; the address the group's note; a label's
    /// path no member's, another the first that answers.
    #[test]
    fn what_a_group_asks() {
        let name = |n: &str| GroupAsk::Name(n.into());
        let rows: &[(&[&str], GroupAsk)] = &[
            (&[], GroupAsk::Note),
            (&["index", "config.json"], GroupAsk::Own),
            (&["index", "he", "ll", "hello_pod"], name("hello_pod")),
            (&["index", "he", "ll", "Hello_pod"], name("hello_pod")),
            (&["index", "he", "ll", "HELLO_POD"], name("hello_pod")),
            (&["index", "hi", "dd", "hidden-crate"], name("hidden-crate")),
            (&["index", "up", "-p", "up-pkg"], name("up-pkg")),
            (&["index", "se", "c_", "sec_only"], name("sec_only")),
            (&["index", "3", "x", "nope"], name("nope")),
            (&["index", "CONFIG.JSON"], GroupAsk::Nothing),
            (&["index", ""], GroupAsk::Nothing),
            (&["index"], GroupAsk::First),
            (&["index", "3", "x", "a?b"], GroupAsk::Nothing),
            (&["index", "3", "x", "éa"], GroupAsk::Nothing),
            (&["index", "3", "x", "nul"], GroupAsk::Nothing),
            (&["api", "v1", "crates"], GroupAsk::Search),
            (
                &["api", "v1", "crates", "hello_pod", "1.0.0", "download"],
                name("hello_pod"),
            ),
            (
                &["api", "v1", "crates", "Hello_Pod", "1.0.0", "download"],
                name("hello_pod"),
            ),
            (
                &["api", "v1", "crates", "hello_pod", "owners"],
                name("hello_pod"),
            ),
            (&["api", "v1", "crates", "-p", "owners"], GroupAsk::Nothing),
            (&["api", "v1", "crates", "", "owners"], GroupAsk::Nothing),
            (&["api", "v1", "nope"], GroupAsk::First),
            (&["api", "v1"], GroupAsk::First),
            (&["@first"], GroupAsk::Nothing),
            (&["@first", ""], GroupAsk::Nothing),
            (&["@first", "index", "config.json"], GroupAsk::Nothing),
            (&["@x", "index", "config.json"], GroupAsk::Nothing),
            (
                &["@first", "index", "he", "ll", "hello_pod"],
                GroupAsk::Nothing,
            ),
            (
                &[
                    "@first",
                    "api",
                    "v1",
                    "crates",
                    "hello_pod",
                    "1.0.0",
                    "download",
                ],
                GroupAsk::Nothing,
            ),
            (&[""], GroupAsk::First),
            (&["me"], GroupAsk::First),
        ];
        for (rel, want) in rows {
            for dir_url in [false, true] {
                assert_eq!(Rules.ask(&v(rel), dir_url), *want, "{rel:?} {dir_url}");
            }
        }
        assert_eq!(
            Rules.note("team.crates", "http://h/cg/").as_deref(),
            Some(
                "  # .cargo/config.toml\n  [registries.team-crates]\n  index = \"sparse+http://h/cg/index/\"\n"
            )
        );
    }

    /// cargo's config.json at a proxy or a group: downloads and the api
    /// at its address, as a hosted registry's are at its own (cargo
    /// searches and logs in there; a publish there each refuses). Its
    /// ETag is of the body, answered 304 to an If-None-Match it matches
    /// (or any); a HEAD has the GET's headers and no body. Only the
    /// config.json is a proxy's or a group's own.
    #[tokio::test]
    async fn the_own_config() {
        let doc =
            "{\"dl\":\"http://h/cg/api/v1/crates\",\"api\":\"http://h/cg\",\"auth-required\":true}";
        let etag = format!("\"{}\"", pkgpod_base::Digest::of(doc.as_bytes()).hex());
        let asked = |inm: Option<&str>| {
            let mut m = HeaderMap::new();
            if let Some(t) = inm {
                m.insert(header::IF_NONE_MATCH, HeaderValue::from_str(t).unwrap());
            }
            m
        };
        let h = |r: &Response, k: header::HeaderName| {
            r.headers()
                .get(k)
                .map(|v| v.to_str().unwrap().to_string())
                .unwrap_or_default()
        };
        let cfg = v(&["index", "config.json"]);
        for head in [false, true] {
            let none = asked(None);
            let o = || Own {
                base: "http://h/cg/",
                auth: true,
                headers: &none,
                head,
            };
            let made = [
                ProxyRules::own(&Rules, &cfg, o()).unwrap(),
                GroupRules::own(&Rules, &cfg, o()).unwrap(),
                config("http://h/cg/", true, &none, head),
            ];
            for r in made {
                let got = (
                    r.status(),
                    h(&r, header::CONTENT_TYPE),
                    h(&r, header::CACHE_CONTROL),
                    h(&r, header::CONTENT_LENGTH),
                    h(&r, header::ETAG),
                );
                let b = body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
                assert_eq!(
                    (got, String::from_utf8(b.to_vec()).unwrap()),
                    (
                        (
                            StatusCode::OK,
                            "application/json".into(),
                            "no-cache".into(),
                            doc.len().to_string(),
                            etag.clone()
                        ),
                        if head { "" } else { doc }.to_string()
                    ),
                    "head {head}"
                );
            }
            // Its own ETag, or any: not modified; another's: the
            // document.
            for (inm, st) in [
                (etag.as_str(), StatusCode::NOT_MODIFIED),
                ("*", StatusCode::NOT_MODIFIED),
                ("\"other\"", StatusCode::OK),
            ] {
                let r = config("http://h/cg/", true, &asked(Some(inm)), head);
                let got = (
                    r.status(),
                    h(&r, header::ETAG),
                    h(&r, header::CACHE_CONTROL),
                );
                let b = body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
                let len = if st == StatusCode::OK && !head {
                    doc.len()
                } else {
                    0
                };
                assert_eq!(
                    (got, b.len()),
                    ((st, etag.clone(), "no-cache".into()), len),
                    "If-None-Match {inm} head {head}"
                );
            }
        }
        let none = HeaderMap::new();
        let o = || Own {
            base: "http://h/cg/",
            auth: false,
            headers: &none,
            head: false,
        };
        let r = ProxyRules::own(&Rules, &cfg, o()).unwrap();
        let b = body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        let v2: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v2["auth-required"], false);
        for rel in [&["index", "CONFIG.JSON"][..], &["config.json"], &[]] {
            assert!(ProxyRules::own(&Rules, &v(rel), o()).is_none(), "{rel:?}");
            assert!(GroupRules::own(&Rules, &v(rel), o()).is_none(), "{rel:?}");
        }
    }

    /// A download is asked for at the dl the upstream's config.json
    /// names, with the name and version encoded: a '#' or '?' in a
    /// version does not cut the URL short. Without a marker the dl is
    /// a prefix of `<name>/<version>/download`.
    #[test]
    fn downloads_are_asked_for_encoded() {
        let at = |dl: &str| dl_url(dl, "he/ll/hello_pod", "hello_pod", "1.0.0+b#x?y", "c0ffee");
        for (dl, want) in [
            (
                "https://up/dl",
                "https://up/dl/hello_pod/1.0.0+b%23x%3Fy/download",
            ),
            (
                "https://up/dl/",
                "https://up/dl/hello_pod/1.0.0+b%23x%3Fy/download",
            ),
            (
                "https://up/{prefix}/{lowerprefix}/{crate}/{crate}-{version}.crate?s={sha256-checksum}",
                "https://up/he/ll/he/ll/hello_pod/hello_pod-1.0.0+b%23x%3Fy.crate?s=c0ffee",
            ),
        ] {
            assert_eq!(at(dl), want, "{dl}");
        }
        assert_eq!(
            dl_url("https://up/{prefix}/{crate}", "1/a", "a", "1.0.0", ""),
            "https://up/1/a"
        );
    }

    /// The proxy a test's rules prepare for: its documents by path, and
    /// what they asked for (its path and where).
    struct Fake {
        docs: HashMap<&'static str, Vec<u8>>,
        asked: Mutex<Vec<(String, String)>>,
    }

    impl ProxyCx for Fake {
        fn base(&self) -> &str {
            "https://up.example/index/"
        }

        fn doc<'a>(&'a self, a: &'a Asked) -> BoxFuture<'a, Result<Option<Vec<u8>>, String>> {
            self.asked
                .lock()
                .unwrap()
                .push((a.path.clone(), a.url.clone().unwrap_or_default()));
            assert_eq!(
                (a.kind, a.version.as_str(), a.count, &a.expect),
                (CacheKind::Meta, "", false, &None)
            );
            let doc = self.docs.get(a.path.as_str()).cloned();
            Box::pin(async move { Ok(doc) })
        }
    }

    /// An index file is the file under the upstream sparse index,
    /// asked of nothing first. A .crate is where the upstream's
    /// config.json says (asked first), and must hash to the cksum its
    /// index file (asked next) gives the version; a version the index
    /// file has not, or of an index file there is not, is not upstream;
    /// a config.json there is not, or without a dl, or a dl that is not
    /// http(s), is the upstream's failure.
    #[tokio::test]
    async fn a_crate_is_where_the_upstream_s_config_says() {
        let sum = "AB".repeat(32);
        let index = [
            json!({"name": "hello_pod", "vers": "1.0.0", "cksum": sum}).to_string(),
            "not json".into(),
            json!({"name": "hello_pod", "vers": "1.0.0+b#x"}).to_string(),
        ]
        .join("\n");
        let fake = |cfg: Option<&str>, idx: Option<&str>| {
            let mut docs = HashMap::new();
            if let Some(c) = cfg {
                docs.insert("upstream/config.json", c.as_bytes().to_vec());
            }
            if let Some(i) = idx {
                docs.insert("index/he/ll/hello_pod", i.as_bytes().to_vec());
            }
            Fake {
                docs,
                asked: Mutex::new(Vec::new()),
            }
        };
        let prepared = |cx: Fake, rel: Vec<String>| {
            let mut a = Rules.classify(&rel).unwrap();
            async move {
                let got = Rules.prepare(&cx, &mut a).await;
                (got, a, cx.asked.into_inner().unwrap())
            }
        };
        let dl = |ver: &str| v(&["api", "v1", "crates", "Hello_Pod", ver, "download"]);
        let asked_both = vec![
            (
                "upstream/config.json".to_string(),
                "https://up.example/index/config.json".to_string(),
            ),
            (
                "index/he/ll/hello_pod".to_string(),
                "https://up.example/index/he/ll/hello_pod".to_string(),
            ),
        ];
        let cfg = json!({"dl": "https://dl.example/crates"}).to_string();

        let one = dl("1.0.0");
        let (got, a, asked) = prepared(fake(Some(&cfg), Some(&index)), one.clone()).await;
        assert_eq!(got, Ok(true));
        assert_eq!(asked, asked_both);
        assert_eq!(
            a.url.as_deref(),
            Some("https://dl.example/crates/hello_pod/1.0.0/download")
        );
        assert_eq!(a.expect, Some(Expect::Sha256(sum.to_ascii_lowercase())));

        // No cksum: none to check; the version encoded.
        let marked = json!({"dl": "http://dl.example/{crate}/{version}/{sha256-checksum}"});
        let (got, a, _) = prepared(
            fake(Some(&marked.to_string()), Some(&index)),
            dl("1.0.0+b#x"),
        )
        .await;
        assert_eq!(got, Ok(true));
        assert_eq!(
            (a.url.as_deref(), a.expect),
            (Some("http://dl.example/hello_pod/1.0.0+b%23x/"), None)
        );

        // Not upstream: a version the index has not, an index there is
        // not, or one not read.
        let two = dl("2.0.0");
        for (idx, r) in [
            (Some(index.as_str()), &two),
            (None, &one),
            (Some(""), &one),
            (Some("\u{0}\u{ff}"), &one),
        ] {
            let (got, a, asked) = prepared(fake(Some(&cfg), idx), r.clone()).await;
            assert_eq!((got, a.url, asked), (Ok(false), None, asked_both.clone()));
        }

        // The upstream's failures, asked nothing more.
        let first = vec![asked_both[0].clone()];
        for (c, words) in [
            (None, "the upstream index has no config.json"),
            (Some(""), "the upstream's config.json has no dl"),
            (Some("<html>"), "the upstream's config.json has no dl"),
            (
                Some("{\"api\":\"x\"}"),
                "the upstream's config.json has no dl",
            ),
            (Some("{\"dl\":3}"), "the upstream's config.json has no dl"),
        ] {
            let (got, _, asked) = prepared(fake(c, Some(&index)), one.clone()).await;
            assert_eq!(
                (got, asked),
                (Err(words.to_string()), first.clone()),
                "{c:?}"
            );
        }
        let ftp = json!({"dl": "ftp://dl.example/{crate}"}).to_string();
        let (got, a, asked) = prepared(fake(Some(&ftp), Some(&index)), one.clone()).await;
        assert_eq!(
            (got, a.url, asked),
            (
                Err("the upstream's dl is not http(s): ftp://dl.example/{crate}".into()),
                None,
                asked_both.clone()
            )
        );

        // An index file: under the upstream index, nothing asked first.
        let (got, a, asked) =
            prepared(fake(None, None), v(&["index", "he", "ll", "hello_pod"])).await;
        assert_eq!(got, Ok(true));
        assert!(asked.is_empty());
        assert_eq!(
            a.url.as_deref(),
            Some("https://up.example/index/he/ll/hello_pod")
        );
    }

    /// A search through a group: each member is asked from its first
    /// hit, as many as it answers at once; the caller's page, read as
    /// the hosted search reads it (keys as given, of a part with `=`
    /// alone: `pa%67e=2` or a bare `per_page` is no paging and is asked
    /// on), is cut from the merge.
    #[test]
    fn a_group_s_search_pages() {
        for (q, want) in [
            ("", "per_page=100"),
            ("q=x&per_page=2&page=3", "q=x&per_page=100"),
            ("per_page=0", "per_page=100"),
            ("q=a+b&&page", "q=a+b&page&per_page=100"),
            ("pa%67e=2&q=x", "pa%67e=2&q=x&per_page=100"),
            ("q=x&page=2&per_page", "q=x&per_page&per_page=100"),
        ] {
            assert_eq!(Rules.member_query(q), want, "{q}");
        }
        for (q, want) in [
            ("", (0, 10)),
            ("q=x", (0, 10)),
            ("per_page=0", (0, 1)),
            ("per_page=2&page=3", (4, 2)),
            ("page=0&per_page=x", (0, 10)),
            ("per_page=500&page=2", (100, 100)),
            ("per_page=%33", (0, 3)),
            ("per_page=5&per_page=2", (0, 2)),
            ("pa%67e=2&per_pag%65=5", (0, 10)),
            ("page&per_page=3", (0, 3)),
        ] {
            assert_eq!(search_page(q), want, "{q}");
        }
        let hits: Vec<Value> = ["a", "b", "c", "d"]
            .iter()
            .map(|n| json!({"name": n}))
            .collect();
        let answer = json!({"crates": hits, "meta": {"total": 4}});
        assert_eq!(Rules.hits(&answer), hits.as_slice());
        assert_eq!(Rules.hits(&json!({"objects": hits})), &[] as &[Value]);
        assert_eq!(Rules.hit_name(&hits[1]), "b");
        assert_eq!(
            Rules.hit_name(&json!({"package": {"name": "b"}})),
            &Value::Null
        );
        assert_eq!(
            Rules.search_answer(hits.clone(), "q=x&per_page=3&page=2"),
            json!({"crates": [{"name": "d"}], "meta": {"total": 4}})
        );
        assert_eq!(
            Rules.search_answer(hits, "page=9"),
            json!({"crates": [], "meta": {"total": 4}})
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

    /// A fallback is a sparse index: a .crate is where its config.json
    /// says (its dl, filled as the upstream's is, with the cksum the
    /// upstream's index gave); none without that config.json or a dl, or
    /// for a file whose cksum is not known. Fallbacks are taken.
    #[test]
    fn fallback_a_crate_is_where_its_config_json_says() {
        let dl = ["api", "v1", "crates", "hello", "1.0.0", "download"];
        let mut a = Rules.classify(&v(&dl)).unwrap();
        let sum = "ab".repeat(32);
        a.expect = Some(Expect::Sha256(sum.clone()));
        let marked = br#"{"dl":"http://127.0.0.1:9/c/{prefix}/{crate}-{version}.crate?s={sha256-checksum}"}"#;
        let at = fb("http://127.0.0.1:9/index/", Some(marked));
        let want = format!("http://127.0.0.1:9/c/he/ll/hello-1.0.0.crate?s={sum}");
        assert_eq!(located(&at, &a), Some(want));
        assert_eq!(
            *at.asked.lock().unwrap(),
            [("http://127.0.0.1:9/index/config.json".to_string(), None)]
        );
        let plain = fb(
            "http://127.0.0.1:9/index/",
            Some(br#"{"dl":"http://127.0.0.1:9/api/v1/crates"}"#),
        );
        assert_eq!(
            located(&plain, &a).as_deref(),
            Some("http://127.0.0.1:9/api/v1/crates/hello/1.0.0/download")
        );
        for doc in [None, Some(&b"{}"[..]), Some(&b"not json"[..])] {
            assert_eq!(located(&fb("http://127.0.0.1:9/", doc), &a), None);
        }
        a.expect = None;
        assert_eq!(located(&at, &a), None);
        let up = pkgpod_base::addr::Address::parse(
            "http://127.0.0.1:9/index/",
            pkgpod_base::addr::Use::ProxyUpstream { format: "cargo" },
        )
        .unwrap();
        assert_eq!(Rules.check_settings(Some(&up), &[&up]), Ok(()));
    }
}
