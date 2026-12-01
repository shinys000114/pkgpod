// SPDX-License-Identifier: AGPL-3.0-only

//! What a format's route declares, which the server's one gate reads
//! before the route's handler runs: what it needs ([`Need`]), where its
//! version's label is ([`Label`]), a credential of the format's own
//! ([`Credential`]) and whose words its refusals are in ([`Words`]).
//!
//! Some declarations keep an answer of today that the rule would give
//! otherwise: a handler that refuses by itself ([`Need::OWN`]), the
//! server's words where the format has its own ([`Words::Server`]), a
//! format's words that are the server's for one refusal
//! ([`crate::refuse::Refuse`]). Each is a named row of the rights tests
//! below (R1 to R10), which a later change flips to the rule on
//! purpose.

use crate::gate::{Gate, Need, Role};
use crate::refuse::{Refuse, Server};
use pkgpod_engine::Kind;

/// Where a route's version is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    /// Labels are not the route's: a leading `@x` is a segment as
    /// another (a tree's upload, OCI, helm's and gems' API).
    None,
    /// A leading `@<label>` segment names the version, for a caller with
    /// a role; for others it stays, and they are refused as for any
    /// request of theirs, so whether a label is there is not told to
    /// them. A label that is not there: the route is not there (404).
    Leading,
    /// Legacy: the handler reads the label itself. No format's route
    /// does any more: Terraform's, Composer's, Go's and RPM's labels
    /// are [`Label::Leading`]'s where they took one (R10), NuGet's too,
    /// with the role from before its key (R8).
    Own,
}

/// The path a request names past a leading `@<label>` segment, as
/// [`Label::Leading`] answers it to a caller with a role: a format
/// matches its routes on it, as its handler matches what it is handed.
/// To a caller without one the label stays, but any route refuses them
/// alike (or its handler does, at a legacy one).
pub fn unlabelled(rel: &[String]) -> &[String] {
    match rel.first() {
        Some(f) if f.starts_with('@') => &rel[1..],
        _ => rel,
    }
}

impl Label {
    /// The label `rel` names under this rule, to a caller of role
    /// `role` (none: the first segment stays in `rel`).
    pub fn of(self, rel: &[String], role: Option<Role>) -> Option<&str> {
        match self {
            Label::Leading => role.and(rel.first()?.strip_prefix('@')),
            Label::None | Label::Own => None,
        }
    }
}

/// A credential a format's clients send of their own, besides the
/// server's Authorization. The dispatch checks a signed URL; the
/// others are still read by the format (a key by its handler, at its
/// legacy routes only: who asks changes after the dispatch looked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    /// A token in this header, whose caller is the request's from then
    /// on (NuGet's `X-NuGet-ApiKey`), read by the handler (R8).
    ApiKey(&'static str),
    /// A signed URL (`?sig=`), which lets a caller without a role read
    /// what it names (Terraform's module archives): checked by the
    /// dispatch, over the path with its label, before the label is
    /// taken; a good one is read for the label and the rule, and for
    /// nothing else.
    Signed,
    /// A token given as the Basic password, which logging in gives back
    /// (Conan), read by the server's glue.
    PresentedToken,
}

/// Whose words a route's refusals are in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Words {
    /// The format's ([`Refuse`]).
    Format,
    /// The server's, whatever the format's are ([`Server`]): the tree's
    /// and a repository's address, which a client of the format does
    /// not read.
    Server,
}

impl Words {
    /// The words a refusal is in, of a format whose own are `format`.
    pub fn of(self, format: &dyn Refuse) -> &dyn Refuse {
        match self {
            Words::Format => format,
            Words::Server => &Server,
        }
    }
}

/// A route's declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub need: Need,
    pub label: Label,
    pub credential: Option<Credential>,
    pub words: Words,
}

impl Route {
    /// A route that needs `need`, with no label nor credential, refused
    /// in its format's words.
    pub const fn new(need: Need) -> Route {
        Route {
            need,
            label: Label::None,
            credential: None,
            words: Words::Format,
        }
    }

    pub const fn label(self, label: Label) -> Route {
        Route { label, ..self }
    }

    pub const fn credential(self, credential: Credential) -> Route {
        Route {
            credential: Some(credential),
            ..self
        }
    }

    pub const fn words(self, words: Words) -> Route {
        Route { words, ..self }
    }

    /// What the rule looks at for a request of this route, by a caller
    /// of role `role` (anonymous or not) to a repository of kind `kind`,
    /// its version a label's or not.
    pub const fn gate(
        self,
        role: Option<Role>,
        anonymous: bool,
        kind: Kind,
        labelled: bool,
    ) -> Gate {
        Gate {
            role,
            anonymous,
            need: self.need,
            kind,
            labelled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::{Response, to_bytes};
    use crate::gate::{Refusal, decide};
    use crate::refuse::{Refused, drains, refuse};
    use http::{StatusCode, header};
    use serde_json::json;

    fn rel(p: &str) -> Vec<String> {
        p.split('/').map(String::from).collect()
    }

    fn repo(name: &str, kind: Kind) -> pkgpod_engine::RepoInfo {
        pkgpod_engine::RepoInfo {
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

    /// A refusal's status, challenge and body.
    fn seen(r: Response) -> (u16, Option<String>, String) {
        let st = r.status().as_u16();
        let ch = r
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .map(|v| v.to_str().unwrap().to_string());
        let b = futures_util::FutureExt::now_or_never(to_bytes(r.into_body(), 1 << 16))
            .expect("ready")
            .unwrap();
        (st, ch, String::from_utf8(b.to_vec()).unwrap())
    }

    const BEARER: &str = "Bearer realm=\"pkgpod\"";

    /// A format's own words: one body for every refusal, but a 404 in
    /// the server's where `server_404` says so; its challenge by the
    /// repository's kind.
    struct Own {
        challenge: fn(Kind) -> Option<&'static str>,
        server_404: bool,
    }

    impl Refuse for Own {
        fn challenge(&self, repo: &pkgpod_engine::RepoInfo) -> Option<&'static str> {
            (self.challenge)(repo.kind)
        }
        fn refusal(&self, r: &Refused<'_>) -> Response {
            if self.server_404 && r.why == Refusal::Hidden {
                return crate::refuse::server(r);
            }
            crate::reply::json(StatusCode::OK, &json!({"error": "not allowed"}))
        }
    }

    /// `why`'s refusal at `repo` in `words`, as seen.
    fn refused(
        words: &dyn Refuse,
        why: Refusal,
        repo: &pkgpod_engine::RepoInfo,
    ) -> (u16, Option<String>, String) {
        seen(refuse(
            words,
            &Refused {
                why,
                repo,
                name: &repo.name,
            },
        ))
    }

    /// The requests of the corpus (tools/replay) answered today
    /// otherwise than the rule would, each declared as it is answered
    /// today, one row per quirk: what the gate does with today's
    /// declaration gives today's answer, and the rule's declaration,
    /// which a later change flips the row to, another, on purpose.
    #[test]
    fn rights_quirks_are_answered_as_today() {
        use Kind::*;
        let (r, w) = (Some(Role::Read), Some(Role::Write));
        let own = Route::new(Need::OWN);
        let write = Route::new(Need::WRITE);
        let read = Route::new(Need::READ);
        // (row, request of the corpus, today's declaration, role,
        // anonymous, kind, today's status, the rule's declaration, the
        // rule's refusal)
        type Row = (
            &'static str,
            &'static str,
            Route,
            Option<Role>,
            bool,
            Kind,
            u16,
            Route,
            Refusal,
        );
        let gated: &[Row] = &[
            // R1: an anonymous reader's write is refused 403, without a
            // challenge, by the handler.
            (
                "R1",
                "pub dartpub/api/packages/versions/new anon",
                own.label(Label::Leading),
                r,
                true,
                Hosted,
                403,
                write.label(Label::Leading),
                Refusal::Unauthenticated,
            ),
            (
                "R1",
                "swift publish swpub anon",
                own.label(Label::Leading),
                r,
                true,
                Hosted,
                403,
                write.label(Label::Leading),
                Refusal::Unauthenticated,
            ),
            (
                "R1",
                "galaxy publish galpub anon",
                own.label(Label::Leading),
                r,
                true,
                Hosted,
                403,
                write.label(Label::Leading),
                Refusal::Unauthenticated,
            ),
            (
                "R1",
                "conan remove kpub anon",
                own.label(Label::Leading)
                    .credential(Credential::PresentedToken),
                r,
                true,
                Hosted,
                403,
                write
                    .label(Label::Leading)
                    .credential(Credential::PresentedToken),
                Refusal::Unauthenticated,
            ),
            (
                "R1",
                "nuget push nupub anon",
                own.label(Label::Leading)
                    .credential(Credential::ApiKey("x-nuget-apikey")),
                r,
                true,
                Hosted,
                403,
                write
                    .label(Label::Leading)
                    .credential(Credential::ApiKey("x-nuget-apikey")),
                Refusal::Unauthenticated,
            ),
            // R3: npm's stale revision is told before the rights (409).
            (
                "R3",
                "npm unpublish anon",
                own,
                r,
                true,
                Hosted,
                409,
                write,
                Refusal::Unauthenticated,
            ),
            (
                "R3",
                "npm unpublish reader",
                own,
                r,
                false,
                Hosted,
                409,
                write,
                Refusal::Forbidden,
            ),
            // R6: an OCI proxy's or group's write is refused as a hosted
            // repository's (401, 403) before it is read through (405).
            (
                "R6",
                "oci push oproxy anon",
                own,
                r,
                true,
                Proxy,
                401,
                write,
                Refusal::ReadThrough,
            ),
            (
                "R6",
                "oci push oproxy noone",
                own,
                r,
                false,
                Proxy,
                403,
                write,
                Refusal::ReadThrough,
            ),
            (
                "R6",
                "oci push ogroup reader",
                own,
                r,
                false,
                Group,
                403,
                write,
                Refusal::ReadThrough,
            ),
            // R7: a name that is not an image's is refused before the
            // rights (400), which tells an outsider the repository is
            // there.
            (
                "R7",
                "oci /v2/opriv/App/manifests/1 anon",
                own,
                None,
                true,
                Hosted,
                400,
                read,
                Refusal::Unauthenticated,
            ),
            (
                "R7",
                "oci /v2/opriv/App/manifests/1 noone",
                own,
                None,
                false,
                Hosted,
                400,
                read,
                Refusal::Hidden,
            ),
        ];
        for &(row, case, today, role, anonymous, kind, status, rule, refusal) in gated {
            // Today: the gate lets it go on, and the handler answers.
            assert!(today.need.own(), "{row} {case}");
            assert_eq!(
                decide(&today.gate(role, anonymous, kind, false)),
                Ok(()),
                "{row} {case}: the gate refuses what the handler answers {status} today"
            );
            // Flipped: the rule answers, and otherwise than today.
            assert!(!rule.need.own(), "{row} {case}");
            assert_eq!(
                decide(&rule.gate(role, anonymous, kind, false)),
                Err(refusal),
                "{row} {case}"
            );
            assert_ne!(
                refusal.status(),
                status,
                "{row} {case}: the flip changes nothing"
            );
        }

        // R4 (done): npm's dist-tag writes are the rule's, as other
        // writes are: an anonymous reader is asked to log in.
        assert!(!write.need.own(), "R4");
        assert_eq!(
            decide(&write.gate(r, true, Hosted, false)),
            Err(Refusal::Unauthenticated),
            "R4"
        );

        // R2: at Swift and Galaxy, a logged-in caller without a role is
        // answered in the server's words (a plain 404), on the routes
        // where an anonymous one is answered in the format's (its 401
        // and challenge): the format's words but for that refusal.
        // Flipped, its 404 is the format's too, the status the same.
        let at = repo("swpriv", Hosted);
        let today = Own {
            challenge: |_| Some(BEARER),
            server_404: true,
        };
        let format = r#"{"error":"not allowed"}"#.to_string();
        assert_eq!(
            refused(Words::Format.of(&today), Refusal::Hidden, &at),
            (404, None, "Not Found".into()),
            "R2 swift swpriv/@first/ noone"
        );
        assert_eq!(
            refused(Words::Format.of(&today), Refusal::Unauthenticated, &at),
            (401, Some(BEARER.into()), format.clone()),
            "R2 swift swpriv/@first/ anon"
        );
        let flipped = Own {
            server_404: false,
            ..today
        };
        assert_eq!(
            refused(&flipped, Refusal::Hidden, &at),
            (404, None, format.clone()),
            "R2 flipped"
        );

        // R5: a format's 401 has no challenge where it gives none
        // (helm's API), and npm's at a group or a proxy is the
        // server's, at a hosted repository its own; flipped, every 401
        // has the format's.
        let helm = Own {
            challenge: |_| None,
            server_404: false,
        };
        assert_eq!(
            refused(&helm, Refusal::Unauthenticated, &repo("hpriv", Hosted)),
            (401, None, format.clone()),
            "R5 helm hpriv/api/charts anon"
        );
        let npm = Own {
            challenge: |k| {
                Some(if k == Hosted {
                    BEARER
                } else {
                    crate::refuse::BASIC
                })
            },
            server_404: false,
        };
        assert_eq!(
            refused(&npm, Refusal::Unauthenticated, &repo("ngroup", Group)),
            (401, Some(crate::refuse::BASIC.into()), format.clone()),
            "R5 npm group ngroup writes anon"
        );
        assert_eq!(
            refused(&npm, Refusal::Unauthenticated, &repo("npriv", Hosted)),
            (401, Some(BEARER.into()), format),
            "R5 npm npriv/-/package/hello/dist-tags anon"
        );

        // R8: NuGet's routes are legacy (its handler reads its key),
        // and the dispatch takes their label with the role from before
        // the key: whose role is the key's alone does not reach the
        // label (404 today); flipped, the key first, then the label.
        let p = rel("@first/index.json");
        let nuget = own
            .label(Label::Leading)
            .credential(Credential::ApiKey("x-nuget-apikey"));
        assert!(nuget.need.own(), "R8");
        assert_eq!(
            nuget.label.of(&p, None),
            None,
            "R8 nuget key rtoken /nupriv/@first/index.json noone"
        );
        assert_eq!(nuget.label.of(&p, r), Some("first"), "R8 flipped");

        // R9: a refused request's body is read first at a proxy and a
        // group only.
        assert!(!drains(Hosted) && !drains(Mirror), "R9");
        assert!(drains(Proxy) && drains(Group), "R9");

        // R10 (done): Terraform, Composer, Go and RPM read their label
        // themselves, after the rights; now the dispatch does
        // (Leading), with the same answers: the label of a caller with
        // a role, others refused first as before.
        for f in ["terraform", "composer"] {
            let p = rel("@first/x");
            assert_eq!(Label::Leading.of(&p, w), Some("first"), "R10 {f}");
            assert_eq!(Label::Leading.of(&p, None), None, "R10 {f}");
        }
        // Go's took a leading `@x` only with more after it and but its
        // protocol's `@v` and `@latest`; RPM's only before the group's
        // `<group>.repo`. Leading, as it is, takes these too: their
        // routes there take none (Label::None), the others Leading's.
        for (f, p) in [
            ("go", "@v/list"),
            ("go", "@latest"),
            ("go", "@first"),
            ("rpm", "@el9.repo"),
        ] {
            assert!(
                Label::Leading.of(&rel(p), w).is_some(),
                "R10 {f} {p}: Leading takes what {f} leaves"
            );
            assert_eq!(Label::None.of(&rel(p), w), None, "R10 {f} {p}");
        }
        for (f, p) in [("go", "@first/m/@v/list"), ("rpm", "@first/el9.repo")] {
            assert_eq!(Label::Leading.of(&rel(p), w), Some("first"), "R10 {f} {p}");
        }
    }

    #[test]
    fn rights_a_label_is_read_as_take_label_reads_it() {
        let r = Some(Role::Read);
        assert_eq!(Label::Leading.of(&rel("@stable/a"), r), Some("stable"));
        assert_eq!(Label::Leading.of(&rel("@"), r), Some(""));
        // Without a role the segment stays (the request is refused).
        assert_eq!(Label::Leading.of(&rel("@stable/a"), None), None);
        assert_eq!(Label::Leading.of(&rel("a/@stable"), r), None);
        assert_eq!(Label::Leading.of(&[], r), None);
        assert_eq!(Label::None.of(&rel("@stable/a"), r), None);
        // What a route is matched on: the rest, past the label.
        assert_eq!(unlabelled(&rel("@stable/a/b")), rel("a/b"));
        assert_eq!(unlabelled(&rel("a/@b")), rel("a/@b"));
        assert_eq!(unlabelled(&rel("@")), Vec::<String>::new());
        assert_eq!(unlabelled(&[]), Vec::<String>::new());
    }

    #[test]
    fn rights_a_route_declares_what_it_is_given() {
        let d = Route::new(Need::WRITE);
        assert_eq!(
            (d.label, d.credential, d.words),
            (Label::None, None, Words::Format)
        );
        let d = d
            .label(Label::Leading)
            .credential(Credential::Signed)
            .words(Words::Server);
        assert_eq!(d.need, Need::WRITE);
        assert_eq!(
            (d.label, d.credential, d.words),
            (Label::Leading, Some(Credential::Signed), Words::Server)
        );
        let g = d.gate(Some(Role::Read), false, Kind::Proxy, true);
        assert_eq!(
            (g.role, g.anonymous, g.need, g.kind, g.labelled),
            (Some(Role::Read), false, Need::WRITE, Kind::Proxy, true)
        );
    }
}
