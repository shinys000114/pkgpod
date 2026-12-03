// SPDX-License-Identifier: AGPL-3.0-only

//! What a format's route declares, which the server's one gate reads
//! before the route's handler runs: what it needs ([`Need`]), where its
//! version's label is ([`Label`]), a credential of the format's own
//! ([`Credential`]), whose words its refusals are in ([`Words`]) and
//! whether a write brings new bytes ([`Route::adds_bytes`]).
//!
//! Some declarations keep an answer of today that the rule would give
//! otherwise: the server's words where the format has its own
//! ([`Words::Server`]), a format's words that are the server's for one
//! refusal ([`crate::refuse::Refuse`]). Each quirk is a named row of
//! the rights tests below (R1 to R10): those done are the rule's now,
//! the others answered as today until a change flips them on purpose.

use crate::gate::{Gate, Need, Role};
use crate::refuse::{Refuse, Server};
use pkgpod_engine::Kind;

/// Where a route's version is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    /// Labels are not the route's: a leading `@x` is a segment as
    /// another (a mirror's tree, OCI, helm's and gems' API).
    None,
    /// A leading `@<label>` segment names the version, for a caller with
    /// a role; for others it stays, and they are refused as for any
    /// request of theirs, so whether a label is there is not told to
    /// them. A label that is not there: the route is not there (404).
    /// Terraform's, Composer's, Go's and RPM's labels are taken so too
    /// where they took one (R10), and NuGet's with its key's role (R8).
    Leading,
}

/// The path a request names past a leading `@<label>` segment, as
/// [`Label::Leading`] answers it to a caller with a role: a format
/// matches its routes on it, as its handler matches what it is handed.
/// To a caller without one the label stays, but any route refuses them
/// alike.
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
            Label::None => None,
        }
    }
}

/// A credential a format's clients send of their own, besides the
/// server's Authorization. The dispatch reads a key and checks a
/// signed URL, before it takes the label and the rule looks; a token
/// given as a password is read by the server's glue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    /// A token in this header, whose caller is the request's from then
    /// on (NuGet's `X-NuGet-ApiKey`): read by the dispatch first, so
    /// that the label is taken and the rule looks with its role (R8,
    /// done); one that is no one's is refused
    /// ([`crate::refuse::bad_key`]), one that is no header text is not
    /// read. A format that takes one declares it at every route (the
    /// note at a NuGet feed's address too).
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
    /// Whether a write of the route that sends a body may bring new
    /// bytes to the repository's storage (an upload, a publish): the
    /// server refuses it while that disk is too full. One whose body
    /// only names what goes (an unpublish, a yank) adds none, and goes
    /// on ([`Route::adds_no_bytes`]).
    pub adds_bytes: bool,
}

impl Route {
    /// A route that needs `need`, with no label nor credential, refused
    /// in its format's words; a write that may add bytes.
    pub const fn new(need: Need) -> Route {
        Route {
            need,
            label: Label::None,
            credential: None,
            words: Words::Format,
            adds_bytes: true,
        }
    }

    /// This route, a write whose body adds no bytes: it names what
    /// goes, and the disk guard lets it on.
    pub const fn adds_no_bytes(self) -> Route {
        Route {
            adds_bytes: false,
            ..self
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
    use crate::refuse::{Refused, refuse};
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

    /// A format's own words: one body for every refusal; its challenge
    /// by the repository's kind.
    struct Own {
        challenge: fn(Kind) -> Option<&'static str>,
    }

    impl Refuse for Own {
        fn challenge(&self, repo: &pkgpod_engine::RepoInfo) -> Option<&'static str> {
            (self.challenge)(repo.kind)
        }
        fn refusal(&self, _r: &Refused<'_>) -> Response {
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

    /// The requests that were answered otherwise than the rule would,
    /// one row per quirk: a row done is answered by the rule now,
    /// through its route as declared today; one still open (R5) as it
    /// is answered today, which a later change flips on purpose.
    #[test]
    fn rights_quirks_are_answered_as_today() {
        use Kind::*;
        let (r, w) = (Some(Role::Read), Some(Role::Write));
        let write = Route::new(Need::WRITE);
        let read = Route::new(Need::READ);

        // R3 (done): npm's unpublish or deprecation at a revision (a PUT
        // or a DELETE of <pkg>/-rev/<rev>) writes, as its other changes
        // do: the gate refuses an anonymous reader (401) and a reader
        // who logged in (403) before the handler reads the package, and
        // only a caller who may write is told the revision is stale
        // (the handler's 409). Pinned by npm's declared routes and the
        // e2e test npm_stale_rev_is_told_only_to_a_writer.
        for (case, role, anonymous, want) in [
            ("npm unpublish anon", r, true, Err(Refusal::Unauthenticated)),
            ("npm unpublish reader", r, false, Err(Refusal::Forbidden)),
            ("npm unpublish writer", w, false, Ok(())),
        ] {
            assert_eq!(
                decide(&write.gate(role, anonymous, Hosted, false)),
                want,
                "R3 {case}"
            );
        }

        // R7 (done): OCI's registry declares no routes; pkgpod-oci's own
        // gate (its protocol's `handle`) asks the rule, a GET or a HEAD
        // a read and any other method a write, before it looks at the
        // image's name: one without a role is refused as at any name
        // (401 anonymous, 404 logged in), and only a caller the gate
        // lets through is told a name is not an image's (the handler's
        // 400). Pinned by the e2e test
        // oci_name_invalid_only_after_the_rights.
        for (case, role, anonymous, want) in [
            (
                "oci /v2/opriv/App/manifests/1 anon",
                None,
                true,
                Err(Refusal::Unauthenticated),
            ),
            (
                "oci /v2/opriv/App/manifests/1 noone",
                None,
                false,
                Err(Refusal::Hidden),
            ),
            ("oci /v2/opriv/App/manifests/1 reader", r, false, Ok(())),
        ] {
            assert_eq!(
                decide(&read.gate(role, anonymous, Hosted, false)),
                want,
                "R7 {case}"
            );
        }

        // R1 (done): pub's, Swift's, Galaxy's, Conan's and NuGet's
        // writes are the rule's (their routes declare write): an
        // anonymous reader is asked to log in, with the format's
        // challenge, where one who logged in is refused 403. Pinned by
        // the server's declared routes and the e2e test
        // anon_reader_write_is_asked_to_log_in_in_the_format_s_words.
        let key = Credential::ApiKey("x-nuget-apikey");
        for (case, route) in [
            (
                "pub dartpub/api/packages/versions/new anon",
                write.label(Label::Leading),
            ),
            ("swift publish swpub anon", write.label(Label::Leading)),
            ("galaxy publish galpub anon", write.label(Label::Leading)),
            (
                "conan remove kpub anon",
                write
                    .label(Label::Leading)
                    .credential(Credential::PresentedToken),
            ),
            (
                "nuget push nupub anon",
                write.label(Label::Leading).credential(key),
            ),
        ] {
            assert_eq!(
                decide(&route.gate(r, true, Hosted, false)),
                Err(Refusal::Unauthenticated),
                "R1 {case}"
            );
            assert_eq!(
                decide(&route.gate(r, false, Hosted, false)),
                Err(Refusal::Forbidden),
                "R1 {case}, logged in"
            );
        }

        // R6 (done): pkgpod-oci's own gate asks the rule with its
        // proxy's or group's kind, no longer a hosted repository's: an
        // anonymous caller is asked to log in, any other told it is read
        // through (pinned by pkgpod-oci's tests of that gate and by the
        // e2e test oci_anon_write_to_a_proxy_or_group_and_a_reader_s).

        // R4 (done): npm's dist-tag writes are the rule's, as other
        // writes are: an anonymous reader is asked to log in.
        assert_eq!(
            decide(&write.gate(r, true, Hosted, false)),
            Err(Refusal::Unauthenticated),
            "R4"
        );

        // R2 (done): a logged-in caller without a role is answered the
        // server's plain 404 in every format, Swift's and Galaxy's too,
        // as a path no repository holds is (the gate's rule 2): the
        // format's words would tell it a repository is there. An
        // anonymous one is answered in the format's words (its 401 and
        // challenge).
        let at = repo("swpriv", Hosted);
        let swift = Own {
            challenge: |_| Some(BEARER),
        };
        let format = r#"{"error":"not allowed"}"#.to_string();
        assert_eq!(
            refused(Words::Format.of(&swift), Refusal::Hidden, &at),
            (404, None, "Not Found".to_string()),
            "R2 swift swpriv/@first/ noone"
        );
        assert_eq!(
            refused(Words::Format.of(&swift), Refusal::Unauthenticated, &at),
            (401, Some(BEARER.into()), format.clone()),
            "R2 swift swpriv/@first/ anon"
        );

        // R5: a format's 401 has no challenge where it gives none
        // (Conan's, which logs in when told so; helm's API has the
        // server's, done, and pub's names the repository's address,
        // done: crate::refuse::refuse_at), and npm's at a group or a
        // proxy is the server's, at a hosted repository its own.
        let conan = Own {
            challenge: |_| None,
        };
        assert_eq!(
            refused(&conan, Refusal::Unauthenticated, &repo("kpriv", Hosted)),
            (401, None, format.clone()),
            "R5 conan kpriv/@first anon"
        );
        let npm = Own {
            challenge: |k| {
                Some(if k == Hosted {
                    BEARER
                } else {
                    crate::refuse::BASIC
                })
            },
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

        // R8 (done): the dispatch reads NuGet's key (its every route
        // declares it, the note at its address too) before it takes the
        // label, which is then taken with the key's role: whose role is
        // the key's alone reads the label (it was 404, the label left on
        // for the role from before the key), and a key of no role there
        // leaves it on, as for any caller without one. Its routes are
        // the rule's (a read needs read, any other method writes),
        // refused in its words. Pinned by the server's declared routes
        // and the e2e test nuget_key_label_is_taken_with_the_key_s_role.
        let p = rel("@first/index.json");
        let nuget = read.label(Label::Leading).credential(key);
        assert_eq!(
            nuget.label.of(&p, r),
            Some("first"),
            "R8 nuget key rtoken /nupriv/@first/index.json noone"
        );
        assert_eq!(nuget.label.of(&p, None), None, "R8 a key of no role");

        // R9 (done): a refused request's body is read off before the
        // refusal at every kind of repository, no longer at a proxy and
        // a group only, so a client still uploading gets the refusal on
        // a connection it may keep. The server does it for every
        // refusal its dispatch answers (its serving::drained), pinned by
        // the e2e test drain_refused_bodies_and_keep_the_connection; the
        // OCI registry's own refusals and the API listener's do not yet.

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
