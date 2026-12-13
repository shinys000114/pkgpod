// SPDX-License-Identifier: AGPL-3.0-only

//! How the gate's refusals are answered: in the words of the route's
//! format ([`Refuse`], one per format), which are the server's of today
//! ([`Server`]) but where the format says otherwise; each with its
//! refusal's status, and a 401 with the format's challenge, whatever
//! the words say ([`refuse`]; [`refuse_at`] where the challenge names
//! the address the request reached). A caller hidden a repository
//! ([`Refusal::Hidden`]) is told the server's 404 in every format, the
//! one a path no repository holds answers: else the format's words
//! would tell it that a repository is there.

use http::{HeaderValue, StatusCode, header};
use pkgpod_engine::{Kind, RepoInfo};

use crate::body::Response;
use crate::gate::Refusal;
use crate::reply::text;

/// The server's challenge: clients send their credentials after it.
pub const BASIC: &str = "Basic realm=\"pkgpod\"";

/// A request the gate refused.
pub struct Refused<'a> {
    pub why: Refusal,
    /// The repository it asked.
    pub repo: &'a RepoInfo,
    /// The name it asked by, as given: OCI's image; else the
    /// repository's.
    pub name: &'a str,
}

/// A format's words for the gate's refusals: the server's, but what the
/// format says otherwise.
pub trait Refuse: Send + Sync {
    /// The challenge of a 401 at `repo` (its `WWW-Authenticate`), if it
    /// has one: Conan's has none (conan logs in when told so).
    fn challenge(&self, _repo: &RepoInfo) -> Option<&'static str> {
        Some(BASIC)
    }
    /// The challenge of a 401 at `repo`, whose client reached it at
    /// `address` (its URL, ending in `/`), where the format's names the
    /// address (pub's tells which URL to give `dart pub token add`);
    /// none: the 401 has [`Refuse::challenge`]'s.
    fn challenge_at(&self, _repo: &RepoInfo, _address: &str) -> Option<HeaderValue> {
        None
    }
    /// The answer to `r`: its body and headers, but its status, which is
    /// its refusal's, and its challenge, which is
    /// [`Refuse::challenge`]'s. Never asked of a [`Refusal::Hidden`],
    /// which [`refuse`] answers in the server's words.
    fn refusal(&self, r: &Refused<'_>) -> Response {
        server(r)
    }
    /// Lane c (P10e): the answer to a write to `repo`, whose client
    /// reached it at `address` (its URL, ending in `/`), refused for its
    /// quota in words `said`, where the format's client would not show
    /// the server's (a 507 in plain text) or would ask again for it:
    /// what it shows and does not ask again for. None: the server's.
    fn quota(&self, _repo: &RepoInfo, _said: &str, _address: &str) -> Option<Response> {
        None
    }
}

/// The server's words: of a format that has none of its own, and of
/// the routes declared in them ([`crate::route::Words::Server`]).
pub struct Server;

impl Refuse for Server {}

/// The server's answer to `r`, as it is today: the status's reason in
/// plain text; a write to a proxy or a group, its 405 in their own
/// words, which say what they allow.
pub fn server(r: &Refused<'_>) -> Response {
    let st = status(r.why);
    match read_through(r) {
        Some(words) => {
            let mut res = text(st, format!("{words}\n"));
            allow_reads(&mut res);
            res
        }
        None => text(st, st.canonical_reason().unwrap_or("")),
    }
}

/// What a proxy or a group says of a write it refuses as read through
/// (its 405), in the server's words, which a format may give in its
/// own shape (npm's JSON) with [`allow_reads`]; none for another
/// refusal.
pub fn read_through(r: &Refused<'_>) -> Option<String> {
    let what = match r.repo.kind {
        Kind::Proxy => "proxy",
        Kind::Group => "group",
        Kind::Hosted | Kind::Mirror => return None,
    };
    (r.why == Refusal::ReadThrough).then(|| format!("{} is a {what}: it is read only", r.repo.name))
}

/// Says on `res` what a repository read through allows (its Allow).
pub fn allow_reads(res: &mut Response) {
    res.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
}

/// [`refuse`], of a request that reached `r`'s repository at `address`
/// (its URL, ending in `/`): a 401's challenge names it where the
/// format's does ([`Refuse::challenge_at`]).
pub fn refuse_at(words: &dyn Refuse, r: &Refused<'_>, address: &str) -> Response {
    let mut res = refuse(words, r);
    if r.why == Refusal::Unauthenticated
        && let Some(c) = words.challenge_at(r.repo, address)
    {
        res.headers_mut().insert(header::WWW_AUTHENTICATE, c);
    }
    res
}

/// The answer to `r` in `words`: their body and headers, with `r`'s
/// status, and on a 401 their challenge (no other refusal has one); a
/// [`Refusal::Hidden`] in the server's words, whatever the format's,
/// alike to a path no repository holds (the gate's rule 2).
pub fn refuse(words: &dyn Refuse, r: &Refused<'_>) -> Response {
    let mut res = match r.why {
        Refusal::Hidden => server(r),
        _ => words.refusal(r),
    };
    *res.status_mut() = status(r.why);
    let h = res.headers_mut();
    h.remove(header::WWW_AUTHENTICATE);
    if r.why == Refusal::Unauthenticated
        && let Some(c) = words.challenge(r.repo)
    {
        h.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(c));
    }
    res
}

/// A refusal's status, which a format's words may say in their body
/// (the gate sets it on the answer whatever they say).
pub fn status(why: Refusal) -> StatusCode {
    StatusCode::from_u16(why.status()).expect("a refusal's status is a status")
}

/// The answer to a key of a format's own
/// ([`crate::route::Credential::ApiKey`]) that is no one's token,
/// before the rule looks at anything: 403, in NuGet's words (the one
/// format whose clients send one), which name no caller.
pub fn bad_key() -> Response {
    text(StatusCode::FORBIDDEN, "the API key is not valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::to_bytes;
    use serde_json::json;

    fn repo(name: &str, kind: Kind) -> RepoInfo {
        RepoInfo {
            id: 1,
            name: name.into(),
            format: "files".into(),
            kind,
            storage: String::new(),
            storage_path: Default::default(),
            settings: json!({}),
            current: None,
            created: 0,
        }
    }

    /// An answer's status, its headers but the date (sorted) and its
    /// body.
    fn seen(r: Response) -> (u16, Vec<(String, String)>, String) {
        let st = r.status().as_u16();
        let mut h: Vec<(String, String)> = r
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        let b = futures_util::FutureExt::now_or_never(to_bytes(r.into_body(), 1 << 16))
            .expect("ready")
            .unwrap();
        let b = String::from_utf8(b.to_vec()).unwrap();
        h.push(("content-length".into(), b.len().to_string()));
        h.sort();
        (st, h, b)
    }

    fn hdrs(h: &[(&str, &str)]) -> Vec<(String, String)> {
        h.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// The server's words are its answers of today, byte for byte (the
    /// server adds the date, and Vary to who may not share the answer).
    #[test]
    fn rights_the_servers_refusals_are_todays() {
        let plain = "text/plain; charset=utf-8";
        // (request, refusal, repository, kind, status, headers, body)
        type Row<'a> = (
            &'a str,
            Refusal,
            &'a str,
            Kind,
            u16,
            &'a [(&'a str, &'a str)],
            &'a str,
        );
        let rows: &[Row] = &[
            (
                "files fpriv/a.txt anon",
                Refusal::Unauthenticated,
                "fpriv",
                Kind::Hosted,
                401,
                &[
                    ("content-length", "12"),
                    ("content-type", plain),
                    ("www-authenticate", "Basic realm=\"pkgpod\""),
                ],
                "Unauthorized",
            ),
            (
                "files group fgroup writes anon",
                Refusal::Unauthenticated,
                "fgroup",
                Kind::Group,
                401,
                &[
                    ("content-length", "12"),
                    ("content-type", plain),
                    ("www-authenticate", "Basic realm=\"pkgpod\""),
                ],
                "Unauthorized",
            ),
            (
                "put files fpriv noone",
                Refusal::Hidden,
                "fpriv",
                Kind::Hosted,
                404,
                &[("content-length", "9"), ("content-type", plain)],
                "Not Found",
            ),
            (
                "put files fpub noone",
                Refusal::Forbidden,
                "fpub",
                Kind::Hosted,
                403,
                &[("content-length", "9"), ("content-type", plain)],
                "Forbidden",
            ),
            (
                "put files proxy noone",
                Refusal::ReadThrough,
                "fproxy",
                Kind::Proxy,
                405,
                &[
                    ("allow", "GET, HEAD"),
                    ("content-length", "35"),
                    ("content-type", plain),
                ],
                "fproxy is a proxy: it is read only\n",
            ),
            (
                "files group fgall writes noone",
                Refusal::ReadThrough,
                "fgall",
                Kind::Group,
                405,
                &[
                    ("allow", "GET, HEAD"),
                    ("content-length", "34"),
                    ("content-type", plain),
                ],
                "fgall is a group: it is read only\n",
            ),
            // A writer's upload under a labelled version of a tree
            // (PUT /f/@first/x): the status's reason, as the server's
            // other 405s.
            (
                "composer OPTIONS anon",
                Refusal::LabelReadOnly,
                "comp",
                Kind::Hosted,
                405,
                &[("content-length", "18"), ("content-type", plain)],
                "Method Not Allowed",
            ),
        ];
        for &(case, why, name, kind, status, headers, body) in rows {
            let at = repo(name, kind);
            let r = Refused {
                why,
                repo: &at,
                name,
            };
            assert_eq!(
                seen(refuse(&Server, &r)),
                (status, hdrs(headers), body.to_string()),
                "{case}"
            );
        }
        // A key that is no one's, as NuGet's handler answered it.
        assert_eq!(
            seen(bad_key()),
            (
                403,
                hdrs(&[("content-length", "24"), ("content-type", plain)]),
                "the API key is not valid".to_string()
            ),
            "nuget key bad /nupub/index.json anon"
        );
    }

    /// Words of a format's own: a 401 in JSON with its challenge, a 404
    /// with one it should not have, a 403 said to be a 200.
    struct Words;

    impl Refuse for Words {
        fn challenge(&self, repo: &RepoInfo) -> Option<&'static str> {
            (repo.kind == Kind::Hosted).then_some("Bearer realm=\"pkgpod\"")
        }
        fn refusal(&self, r: &Refused<'_>) -> Response {
            let mut res =
                crate::reply::json(StatusCode::OK, &json!({"error": format!("{:?}", r.why)}));
            res.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"x\""),
            );
            res
        }
    }

    /// Whatever its words say, a refusal's status is its own, and only a
    /// 401 has a challenge, the format's; a caller hidden the repository
    /// is told the server's 404, not the format's words.
    #[test]
    fn rights_a_format_words_its_refusals_but_not_their_status() {
        let hosted = repo("npub", Kind::Hosted);
        let group = repo("ngroup", Kind::Group);
        let at = |why, repo| Refused {
            why,
            repo,
            name: "npub",
        };
        let r = refuse(&Words, &at(Refusal::Unauthenticated, &hosted));
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            r.headers()[header::WWW_AUTHENTICATE],
            "Bearer realm=\"pkgpod\""
        );
        assert_eq!(r.headers()[header::CONTENT_TYPE], "application/json");
        // At a group, this format gives none.
        let r = refuse(&Words, &at(Refusal::Unauthenticated, &group));
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert!(!r.headers().contains_key(header::WWW_AUTHENTICATE));
        for why in [
            Refusal::Forbidden,
            Refusal::ReadThrough,
            Refusal::LabelReadOnly,
        ] {
            let r = refuse(&Words, &at(why, &hosted));
            assert_eq!(r.status().as_u16(), why.status(), "{why:?}");
            assert!(
                !r.headers().contains_key(header::WWW_AUTHENTICATE),
                "{why:?}"
            );
            let (_, _, body) = seen(r);
            assert_eq!(body, format!("{{\"error\":\"{why:?}\"}}"));
        }
        let plain = hdrs(&[
            ("content-length", "9"),
            ("content-type", "text/plain; charset=utf-8"),
        ]);
        for repo in [&hosted, &group] {
            let r = refuse(&Words, &at(Refusal::Hidden, repo));
            assert_eq!(seen(r), (404, plain.clone(), "Not Found".into()));
        }
        // The server's challenge is Basic, at every kind.
        for kind in [Kind::Hosted, Kind::Mirror, Kind::Proxy, Kind::Group] {
            assert_eq!(Server.challenge(&repo("r", kind)), Some(BASIC));
        }
    }

    /// A format whose challenge names the address the request reached
    /// (as pub's does).
    struct Named;

    impl Refuse for Named {
        fn challenge(&self, _repo: &RepoInfo) -> Option<&'static str> {
            Some("Bearer realm=\"x\"")
        }
        fn challenge_at(&self, _repo: &RepoInfo, address: &str) -> Option<HeaderValue> {
            HeaderValue::from_str(&format!("Bearer realm=\"x\", message=\"{address}\"")).ok()
        }
    }

    /// A 401 has the challenge that names the address the request
    /// reached, where the format's does, and only a 401; without the
    /// address, and in the words of a format whose challenge names none,
    /// its plain one.
    #[test]
    fn rights_a_challenge_names_the_address_where_the_format_s_does() {
        let at = repo("dartpriv", Kind::Hosted);
        let r = |why| Refused {
            why,
            repo: &at,
            name: "dartpriv",
        };
        let address = "http://127.0.0.1/dartpriv/";
        let challenge = |res: Response| {
            res.headers()
                .get(header::WWW_AUTHENTICATE)
                .map(|v| v.to_str().unwrap().to_string())
        };
        let res = refuse_at(&Named, &r(Refusal::Unauthenticated), address);
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            challenge(res).as_deref(),
            Some("Bearer realm=\"x\", message=\"http://127.0.0.1/dartpriv/\"")
        );
        assert_eq!(
            challenge(refuse(&Named, &r(Refusal::Unauthenticated))).as_deref(),
            Some("Bearer realm=\"x\"")
        );
        assert_eq!(
            challenge(refuse_at(&Server, &r(Refusal::Unauthenticated), address)).as_deref(),
            Some(BASIC)
        );
        for why in [
            Refusal::Hidden,
            Refusal::Forbidden,
            Refusal::ReadThrough,
            Refusal::LabelReadOnly,
        ] {
            let res = refuse_at(&Named, &r(why), address);
            assert_eq!(res.status().as_u16(), why.status(), "{why:?}");
            assert_eq!(challenge(res), None, "{why:?}");
        }
    }
}
