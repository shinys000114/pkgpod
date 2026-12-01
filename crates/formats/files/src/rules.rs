// SPDX-License-Identifier: AGPL-3.0-only

//! The files format's rules for proxies and groups, which the server's
//! proxy and group serving ask: a files proxy reads a file server, whose
//! every path is a file that may be replaced under the same name and
//! whose directories are listings; a files group's directories are its
//! members' listings, and any other path the first member's that has
//! it. The serving of a file server's files (streamed as they arrive,
//! followed by a second client, kept) and of its listings is the
//! server's, as for any format whose rules say it reads a file server.

use pkgpod_base::percent::percent_encode;
use pkgpod_engine::cache::CacheKind;
use pkgpod_proto::rules::{Asked, GroupAsk, GroupRules, ProxyRules};
use serde_json::Value;

/// The files format's rules, for its proxies and its groups.
pub struct Rules;

/// A file server's file: its path under the upstream, each segment
/// encoded, also its name (a file names no package but itself); a
/// download of no version. The proxy's address is no file.
fn classify(rel: &[String]) -> Option<Asked> {
    if rel.is_empty() {
        return None;
    }
    let path = rel
        .iter()
        .map(|s| percent_encode(s))
        .collect::<Vec<_>>()
        .join("/");
    Some(Asked {
        name: path.clone(),
        path,
        kind: CacheKind::File,
        version: String::new(),
        count: true,
        url: None,
        expect: None,
    })
}

impl ProxyRules for Rules {
    fn classify(&self, rel: &[String]) -> Option<Asked> {
        classify(rel)
    }

    /// A file server has no document that names a package: a group
    /// asks its files of the first member that answers them.
    fn name_doc(&self, _name: &str) -> Option<String> {
        None
    }

    /// No public default: the file server is the user's choice.
    fn check_settings(&self, settings: &Value) -> Result<(), String> {
        match settings.get("upstream").and_then(Value::as_str) {
            Some(u) if u.trim().is_empty() => {
                Err("a files proxy needs upstream: the file server's base URL (https://…/)".into())
            }
            _ => Ok(()),
        }
    }

    /// The upstream is a file server: a file there may be replaced
    /// under the same name (`latest/`), and a directory is its listing.
    fn file_server(&self) -> bool {
        true
    }
}

impl GroupRules for Rules {
    /// A member's label is nothing through a group; a directory is the
    /// members' listing (the address without its slash, the redirect to
    /// it); any other path the first member's that answers it.
    fn ask(&self, rel: &[String], dir_url: bool) -> GroupAsk {
        let label = rel.first().is_some_and(|f| f.starts_with('@'));
        if label {
            GroupAsk::Nothing
        } else if dir_url {
            GroupAsk::Listing
        } else if rel.is_empty() {
            GroupAsk::Slash
        } else {
            GroupAsk::First
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    /// A files proxy's request is the file server's path as asked, each
    /// segment encoded (a '#', a '%', a space; a label's '@' is as it
    /// is), empty segments kept: a file, the same as its package,
    /// counted, of no version, asked at its path under the base with
    /// nothing to hash to. Its address is no file; no document names a
    /// package, and nothing is asked in a type of its own.
    #[test]
    fn what_a_proxy_asks() {
        let rows: &[(&[&str], Option<&str>)] = &[
            (&["a"], Some("a")),
            (&["up.txt"], Some("up.txt")),
            (&["dir", "b.img"], Some("dir/b.img")),
            (&["a", ""], Some("a/")),
            (&["", "a"], Some("/a")),
            (&[""], Some("")),
            (&["@stable", "a.txt"], Some("@stable/a.txt")),
            (&["a b"], Some("a%20b")),
            (&["a#b"], Some("a%23b")),
            (&["a?b"], Some("a%3Fb")),
            (&["%"], Some("%25")),
            (&["h%41"], Some("h%2541")),
            (&["v2", "x.txt"], Some("v2/x.txt")),
            (&[], None),
        ];
        for (rel, want) in rows {
            let got = Rules.classify(&v(rel)).map(|a| {
                assert_eq!((&a.url, &a.expect), (&None, &None), "{rel:?}");
                assert_eq!(
                    (a.kind, &a.name, a.version.as_str(), a.count),
                    (CacheKind::File, &a.path, "", true),
                    "{rel:?}"
                );
                a.path
            });
            assert_eq!(got.as_deref(), *want, "{rel:?}");
        }
        for name in ["hello", "dir/a.txt", "@stable", ""] {
            assert_eq!(Rules.name_doc(name), None, "{name}");
            assert_eq!(Rules.proxy_name(name).as_deref(), Some(name), "{name}");
        }
        let rel = v(&["a"]);
        let a = Rules.classify(&rel).unwrap();
        assert_eq!(Rules.accept(&a), None);
        assert!(!Rules.makes(&a));
        assert!(Rules.view(&rel).is_none() && !Rules.is_own(&rel));
        assert!(Rules.redirect(&rel, "/fp/a").is_none());
        assert!(ProxyRules::own_write(&Rules, &rel).is_none());
        assert!(Rules.file_server());
    }

    /// A files proxy needs its upstream, as it is set: one of only
    /// blanks is refused, in these words; none set, or one not text, is
    /// not the format's to refuse.
    #[test]
    fn a_proxy_needs_its_upstream() {
        let words = "a files proxy needs upstream: the file server's base URL (https://…/)";
        for u in ["", " ", "\t\n"] {
            let got = Rules.check_settings(&json!({"upstream": u}));
            assert_eq!(got, Err(words.to_string()), "{u:?}");
        }
        for s in [
            json!({}),
            json!({"upstream": 1}),
            json!({"upstream": null}),
            json!({"upstream": "http://127.0.0.1:9/"}),
            json!({"upstream": "x"}),
        ] {
            assert_eq!(Rules.check_settings(&s), Ok(()), "{s}");
        }
    }

    /// What a files group asks: a label (a first segment starting with
    /// '@', only the first) is nothing, a directory (its URL ending in
    /// '/') the members' listing, the address without its slash the
    /// redirect to it, any other path the first member's that has it:
    /// empty segments and encoded names as any. A group has no note,
    /// no own document and no list of packages.
    #[test]
    fn what_a_group_asks() {
        use GroupAsk::*;
        let rows: &[(&[&str], bool, GroupAsk)] = &[
            (&[], true, Listing),
            (&[], false, Slash),
            (&["a"], false, First),
            (&["a"], true, Listing),
            (&["dir", "b.img"], false, First),
            (&["a", "b"], true, Listing),
            (&["a", ""], false, First),
            (&["a", ""], true, Listing),
            (&["", "a"], false, First),
            (&[""], false, First),
            (&[""], true, Listing),
            (&["a b"], false, First),
            (&["a#b"], false, First),
            (&["%"], false, First),
            (&["a@b"], false, First),
            (&["dir", "@x"], false, First),
            (&["dir", "@x"], true, Listing),
            (&["@stable", "a.txt"], false, Nothing),
            (&["@stable"], true, Nothing),
            (&["@stable"], false, Nothing),
            (&["@"], false, Nothing),
            (&["-", "v1", "search"], false, First),
            (&["simple"], true, Listing),
        ];
        for (rel, dir_url, want) in rows {
            assert_eq!(Rules.ask(&v(rel), *dir_url), *want, "{rel:?} {dir_url}");
        }
        assert!(Rules.note("fgroup", "http://127.0.0.1/fgroup/").is_none());
        assert!(Rules.name_file("dir").is_none());
        assert!(GroupRules::own_write(&Rules, &v(&["a"])).is_none());
    }
}
