// SPDX-License-Identifier: AGPL-3.0-only

//! The rights rule: whether a request may go on, and if not, why and
//! with which status. One rule for every format, in a fixed order, so
//! that what a caller is told (401, 404, 405 or 403) never depends on
//! which format answers:
//!
//! 1. no role, anonymous: authentication required (401);
//! 2. no role, logged in: as if the repository were not there (404);
//! 3. the route needs a login and the caller is anonymous: 401;
//! 4. a role below the route's, anonymous: 401 (clients send their
//!    credentials only after one), before a write is told what is
//!    read only;
//! 5. a write to a proxy or a group: they are read through (405);
//! 6. a write to a labelled version: labels are read only (405);
//! 7. a role below the route's, logged in: 403.
//!
//! Anonymous is no credentials at all. A trust rule's token without a
//! user (`trust:<rule>`) logged in: it has its rule's rights and no
//! other, and is refused as any caller who logged in (404 where it may
//! not read, 405 or 403 where it may not write).
//!
//! A route whose handler still refuses by itself, in its own order,
//! declares [`Need::OWN`]: the rule lets its requests go on, and the
//! handler answers them as it does today (see [`crate::route`]).

use pkgpod_engine::Kind;

/// A caller's role on a repository (or a route's need), lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Read,
    Write,
    Admin,
}

/// What a route needs: a right on the repository, and whether a
/// logged-in caller. A route that needs write or more changes the
/// repository ([`Need::writes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Need {
    pub right: Role,
    /// A logged-in caller, whatever the repository lets anyone do (who
    /// am I, a client's token).
    pub login: bool,
    /// Legacy: the route's handler refuses by itself ([`Need::OWN`]).
    own: bool,
}

impl Need {
    pub const READ: Need = Need {
        right: Role::Read,
        login: false,
        own: false,
    };
    pub const WRITE: Need = Need {
        right: Role::Write,
        login: false,
        own: false,
    };
    /// Legacy: the route's handler refuses by itself, in its own order
    /// and words, as it does today; the rule lets its requests go on.
    /// Each route declared so is a named row of the rights tests (an
    /// anonymous reader's write refused 403, npm's stale revision
    /// before the rights, NuGet's key), which a later change declares
    /// by the rule. OCI's registry declares no routes: pkgpod-oci asks
    /// the rule itself, its own gate (its names first, R7).
    pub const OWN: Need = Need {
        right: Role::Read,
        login: false,
        own: true,
    };

    /// This need, of a logged-in caller.
    pub const fn logged_in(self) -> Need {
        Need {
            login: true,
            ..self
        }
    }

    /// Whether the route changes the repository: it needs write or
    /// more.
    pub fn writes(self) -> bool {
        self.right >= Role::Write
    }

    /// Whether the route's handler refuses by itself ([`Need::OWN`]).
    pub const fn own(self) -> bool {
        self.own
    }
}

/// What the rule looks at.
#[derive(Debug, Clone, Copy)]
pub struct Gate {
    /// The caller's role on the repository (`None`: none, not even read).
    pub role: Option<Role>,
    pub anonymous: bool,
    pub need: Need,
    pub kind: Kind,
    /// The request is for a labelled version.
    pub labelled: bool,
}

/// Why a request does not go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// 401, with the format's challenge.
    Unauthenticated,
    /// 404: a caller with no role is not told the repository is there.
    Hidden,
    /// 405: proxies and groups are read through.
    ReadThrough,
    /// 405: a labelled version is not written to.
    LabelReadOnly,
    /// 403.
    Forbidden,
}

impl Refusal {
    pub fn status(self) -> u16 {
        match self {
            Refusal::Unauthenticated => 401,
            Refusal::Hidden => 404,
            Refusal::ReadThrough | Refusal::LabelReadOnly => 405,
            Refusal::Forbidden => 403,
        }
    }
}

/// The rule, in its order: whether the request goes on to its
/// route's handler (under [`Need::OWN`], always: the handler decides).
pub fn decide(g: &Gate) -> Result<(), Refusal> {
    if g.need.own {
        return Ok(());
    }
    let Some(role) = g.role else {
        return Err(if g.anonymous {
            Refusal::Unauthenticated
        } else {
            Refusal::Hidden
        });
    };
    if g.need.login && g.anonymous {
        return Err(Refusal::Unauthenticated);
    }
    let below = role < g.need.right;
    if below && g.anonymous {
        return Err(Refusal::Unauthenticated);
    }
    if g.need.writes() && matches!(g.kind, Kind::Proxy | Kind::Group) {
        return Err(Refusal::ReadThrough);
    }
    if g.need.writes() && g.labelled {
        return Err(Refusal::LabelReadOnly);
    }
    if below {
        return Err(Refusal::Forbidden);
    }
    Ok(())
}

/// The rule's refusal of a write to a labelled version of a hosted
/// repository by a caller of role `role`: for the legacy handlers that
/// refuse those writes themselves (R1), in the rule's order. An
/// anonymous caller who may not write is asked to log in; any other is
/// told the label is read only.
pub fn labelled_write(role: Option<Role>, anonymous: bool) -> Refusal {
    let g = Gate {
        role,
        anonymous,
        need: Need::WRITE,
        kind: Kind::Hosted,
        labelled: true,
    };
    decide(&g).err().unwrap_or(Refusal::LabelReadOnly)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (case, role, anonymous, need, kind, labelled, today's status, what
    /// the rule gives, the row that changes it)
    type Case = (
        &'static str,
        Option<Role>,
        bool,
        Need,
        Kind,
        bool,
        u16,
        Result<(), Refusal>,
        Option<&'static str>,
    );

    /// The answers the request corpus records today (files, Debian, OCI,
    /// npm and cargo repositories, tools/replay), held to the rule: its
    /// status equal but for the rows the rule changes on purpose, each
    /// named; and which refusal it is, as a format words a proxy's 405
    /// and a label's apart.
    #[test]
    fn the_rule_gives_what_is_answered_today_but_for_the_named_rows() {
        use Kind::*;
        let r = Some(Role::Read);
        let w = Some(Role::Write);
        let a = Some(Role::Admin);
        let login = Need {
            login: true,
            ..Need::READ
        };
        let cases: &[Case] = &[
            (
                "private read, anonymous",
                None,
                true,
                Need::READ,
                Hosted,
                false,
                401,
                Err(Refusal::Unauthenticated),
                None,
            ),
            (
                "private read, no grant",
                None,
                false,
                Need::READ,
                Hosted,
                false,
                404,
                Err(Refusal::Hidden),
                None,
            ),
            (
                "private read, reader",
                r,
                false,
                Need::READ,
                Hosted,
                false,
                200,
                Ok(()),
                None,
            ),
            (
                "public read, anonymous",
                r,
                true,
                Need::READ,
                Hosted,
                false,
                200,
                Ok(()),
                None,
            ),
            (
                "public write, anonymous",
                r,
                true,
                Need::WRITE,
                Hosted,
                false,
                401,
                Err(Refusal::Unauthenticated),
                None,
            ),
            (
                "public write, no grant",
                r,
                false,
                Need::WRITE,
                Hosted,
                false,
                403,
                Err(Refusal::Forbidden),
                None,
            ),
            (
                "private write, reader",
                r,
                false,
                Need::WRITE,
                Hosted,
                false,
                403,
                Err(Refusal::Forbidden),
                None,
            ),
            (
                "private write, writer",
                w,
                false,
                Need::WRITE,
                Hosted,
                false,
                201,
                Ok(()),
                None,
            ),
            // An anonymous caller is asked to log in before it is told
            // a proxy or a group is read through, which is told to one
            // who logged in.
            (
                "files proxy write, anonymous",
                r,
                true,
                Need::WRITE,
                Proxy,
                false,
                401,
                Err(Refusal::Unauthenticated),
                None,
            ),
            (
                "files group fgall write, anonymous",
                r,
                true,
                Need::WRITE,
                Group,
                false,
                401,
                Err(Refusal::Unauthenticated),
                None,
            ),
            (
                "files proxy write, writer",
                r,
                false,
                Need::WRITE,
                Proxy,
                false,
                405,
                Err(Refusal::ReadThrough),
                None,
            ),
            (
                "private group read, no grant",
                None,
                false,
                Need::READ,
                Group,
                false,
                404,
                Err(Refusal::Hidden),
                None,
            ),
            (
                "private group read, reader",
                r,
                false,
                Need::READ,
                Group,
                false,
                200,
                Ok(()),
                None,
            ),
            // OCI's registry declares no routes: pkgpod-oci's own gate
            // asks the rule with its repository's kind (R6, done), so its
            // proxies and groups answer a write as the others do.
            (
                "oci proxy push, anonymous",
                r,
                true,
                Need::WRITE,
                Proxy,
                false,
                401,
                Err(Refusal::Unauthenticated),
                None,
            ),
            (
                "oci proxy push, writer",
                r,
                false,
                Need::WRITE,
                Proxy,
                false,
                405,
                Err(Refusal::ReadThrough),
                None,
            ),
            (
                "oci proxy push, admin",
                a,
                false,
                Need::WRITE,
                Proxy,
                false,
                405,
                Err(Refusal::ReadThrough),
                None,
            ),
            (
                "oci group push, reader",
                r,
                false,
                Need::WRITE,
                Group,
                false,
                405,
                Err(Refusal::ReadThrough),
                None,
            ),
            (
                "oci group push, admin",
                a,
                false,
                Need::WRITE,
                Group,
                false,
                405,
                Err(Refusal::ReadThrough),
                None,
            ),
            (
                "oci private group push, no grant",
                None,
                false,
                Need::WRITE,
                Group,
                false,
                404,
                Err(Refusal::Hidden),
                None,
            ),
            (
                "npm whoami, anonymous",
                r,
                true,
                login,
                Hosted,
                false,
                401,
                Err(Refusal::Unauthenticated),
                None,
            ),
            (
                "npm whoami, no grant",
                r,
                false,
                login,
                Hosted,
                false,
                200,
                Ok(()),
                None,
            ),
            // A trust rule's token without a user logged in: refused as
            // any caller who did where its rule gives it no right.
            (
                "npm npub/-/whoami ptoken",
                w,
                false,
                login,
                Hosted,
                false,
                200,
                Ok(()),
                None,
            ),
            (
                "files fpriv/ ptoken",
                None,
                false,
                Need::READ,
                Hosted,
                false,
                404,
                Err(Refusal::Hidden),
                None,
            ),
            (
                "put files fpub ptoken",
                r,
                false,
                Need::WRITE,
                Hosted,
                false,
                403,
                Err(Refusal::Forbidden),
                None,
            ),
            (
                "files group fgall writes ptoken",
                r,
                false,
                Need::WRITE,
                Group,
                false,
                405,
                Err(Refusal::ReadThrough),
                None,
            ),
            (
                "npm public publish, no grant",
                r,
                false,
                Need::WRITE,
                Hosted,
                false,
                403,
                Err(Refusal::Forbidden),
                None,
            ),
            (
                "npm private publish, reader",
                r,
                false,
                Need::WRITE,
                Hosted,
                false,
                403,
                Err(Refusal::Forbidden),
                None,
            ),
            // A write to a label: an anonymous caller who may not write
            // is asked to log in first; any other, a trust rule's token
            // that may write too, is told the label is read only before
            // its role is looked at.
            (
                "cargo labelled publish, anonymous",
                r,
                true,
                Need::WRITE,
                Hosted,
                true,
                401,
                Err(Refusal::Unauthenticated),
                None,
            ),
            (
                "cargo labelled publish, trust token",
                w,
                false,
                Need::WRITE,
                Hosted,
                true,
                405,
                Err(Refusal::LabelReadOnly),
                None,
            ),
            (
                "cargo labelled publish, no grant",
                r,
                false,
                Need::WRITE,
                Hosted,
                true,
                405,
                Err(Refusal::LabelReadOnly),
                None,
            ),
            (
                "cargo labelled publish, writer",
                w,
                false,
                Need::WRITE,
                Hosted,
                true,
                405,
                Err(Refusal::LabelReadOnly),
                None,
            ),
            // A labelled version is read as the current one is.
            (
                "cargo labelled read, anonymous",
                r,
                true,
                Need::READ,
                Hosted,
                true,
                200,
                Ok(()),
                None,
            ),
            (
                "cargo private labelled read, reader",
                r,
                false,
                Need::READ,
                Hosted,
                true,
                200,
                Ok(()),
                None,
            ),
            (
                "cargo private labelled read, writer",
                w,
                false,
                Need::READ,
                Hosted,
                true,
                200,
                Ok(()),
                None,
            ),
            (
                "cargo private publish, no grant",
                None,
                false,
                Need::WRITE,
                Hosted,
                false,
                404,
                Err(Refusal::Hidden),
                None,
            ),
        ];
        for &(case, role, anonymous, need, kind, labelled, today, rule, row) in cases {
            let got = decide(&Gate {
                role,
                anonymous,
                need,
                kind,
                labelled,
            });
            assert_eq!(got, rule, "{case}");
            let refused = got.err().map(Refusal::status);
            let today_refused = (today >= 400).then_some(today);
            match row {
                None => assert_eq!(refused, today_refused, "{case}"),
                Some(row) => assert_ne!(refused, today_refused, "{case}: {row} changes nothing"),
            }
        }
    }

    #[test]
    fn a_label_is_read_only_before_a_role_is_looked_at() {
        let g = Gate {
            role: Some(Role::Read),
            anonymous: false,
            need: Need::WRITE,
            kind: Kind::Hosted,
            labelled: true,
        };
        assert_eq!(decide(&g), Err(Refusal::LabelReadOnly));
        let login = Need {
            login: true,
            ..Need::READ
        };
        let g = Gate {
            role: Some(Role::Read),
            anonymous: true,
            need: login,
            kind: Kind::Hosted,
            labelled: false,
        };
        assert_eq!(decide(&g), Err(Refusal::Unauthenticated));
    }

    /// A write to a proxy, a group or a label: an anonymous caller who
    /// may not write is asked to log in before it is told what is read
    /// only, which is told to one who logged in (a trust rule's token
    /// too), whatever its role, and to any that may write; the legacy
    /// handlers' label refusal is the same.
    #[test]
    fn rights_an_anonymous_writer_is_asked_to_log_in_first() {
        use Kind::*;
        let (r, w) = (Some(Role::Read), Some(Role::Write));
        for (kind, labelled, read_only) in [
            (Proxy, false, Refusal::ReadThrough),
            (Group, false, Refusal::ReadThrough),
            (Hosted, true, Refusal::LabelReadOnly),
        ] {
            for (role, anonymous, want) in [
                (r, true, Refusal::Unauthenticated),
                (w, true, read_only),
                (r, false, read_only),
                (w, false, read_only),
                (Some(Role::Admin), false, read_only),
            ] {
                let g = Gate {
                    role,
                    anonymous,
                    need: Need::WRITE,
                    kind,
                    labelled,
                };
                assert_eq!(decide(&g), Err(want), "{g:?}");
                if kind == Hosted {
                    assert_eq!(labelled_write(role, anonymous), want, "{g:?}");
                }
            }
        }
        assert_eq!(labelled_write(None, true), Refusal::Unauthenticated);
        assert_eq!(labelled_write(None, false), Refusal::Hidden);
    }

    /// Rule `n` alone: its refusal of `g`, if it refuses it.
    fn rule(n: u8, g: &Gate) -> Option<Refusal> {
        let anon = |yes, no| if g.anonymous { yes } else { no };
        let writes = g.need.writes();
        let below = g.role.is_some_and(|r| r < g.need.right);
        match n {
            1 | 2 => g
                .role
                .is_none()
                .then(|| anon(Refusal::Unauthenticated, Refusal::Hidden)),
            3 => (g.need.login && g.anonymous).then_some(Refusal::Unauthenticated),
            4 => (below && g.anonymous).then_some(Refusal::Unauthenticated),
            5 => (writes && matches!(g.kind, Kind::Proxy | Kind::Group))
                .then_some(Refusal::ReadThrough),
            6 => (writes && g.labelled).then_some(Refusal::LabelReadOnly),
            7 => (below && !g.anonymous).then_some(Refusal::Forbidden),
            _ => None,
        }
    }

    /// One request of the corpus (tools/replay) per rule, answered today
    /// as the rule answers it, by that rule: where a later rule would
    /// refuse it too, the rule's place in the order decides, and a
    /// change of the order changes the row.
    #[test]
    fn rights_each_rule_in_its_place() {
        use Kind::*;
        let r = Some(Role::Read);
        let login = Need::READ.logged_in();
        // (rule, request, role, anonymous, need, kind, labelled, today's
        // status, the later rule that would refuse it too)
        type Row = (
            u8,
            &'static str,
            Option<Role>,
            bool,
            Need,
            Kind,
            bool,
            u16,
            Option<u8>,
        );
        let rows: &[Row] = &[
            (
                1,
                "files group fgroup writes anon",
                None,
                true,
                Need::WRITE,
                Group,
                false,
                401,
                Some(5),
            ),
            (
                2,
                "files group fgroup writes noone",
                None,
                false,
                Need::WRITE,
                Group,
                false,
                404,
                Some(5),
            ),
            (
                3,
                "npm npub/-/whoami anon",
                r,
                true,
                login,
                Hosted,
                false,
                401,
                None,
            ),
            (
                4,
                "put files proxy anon",
                r,
                true,
                Need::WRITE,
                Proxy,
                false,
                401,
                Some(5),
            ),
            (
                5,
                "put files proxy noone",
                r,
                false,
                Need::WRITE,
                Proxy,
                false,
                405,
                Some(7),
            ),
            (
                6,
                "cargo publishes refused noone (step 11, at a label)",
                r,
                false,
                Need::WRITE,
                Hosted,
                true,
                405,
                Some(7),
            ),
            (
                7,
                "put files fpub noone",
                r,
                false,
                Need::WRITE,
                Hosted,
                false,
                403,
                None,
            ),
        ];
        for (i, &(n, case, role, anonymous, need, kind, labelled, today, later)) in
            rows.iter().enumerate()
        {
            assert_eq!(usize::from(n), i + 1, "one row per rule, in order");
            let g = Gate {
                role,
                anonymous,
                need,
                kind,
                labelled,
            };
            // Rules 1 and 2 are one condition, told apart by who asks.
            let first = (1..=7).find(|&k| rule(k, &g).is_some());
            let first = first.map(|k| if k == 1 && !anonymous { 2 } else { k });
            assert_eq!(first, Some(n), "rule {n}: {case}");
            let got = decide(&g);
            assert_eq!(got, Err(rule(n, &g).unwrap()), "rule {n}: {case}");
            assert_eq!(
                got.err().map(Refusal::status),
                Some(today),
                "rule {n}: {case}"
            );
            let next = (n + 1..=7)
                .filter(|&k| (n, k) != (1, 2))
                .find(|&k| rule(k, &g).is_some());
            assert_eq!(next, later, "rule {n}: {case}");
            if let Some(k) = later {
                assert_ne!(rule(k, &g), rule(n, &g), "rule {n}: {case}");
            }
        }
    }

    /// A route whose handler refuses by itself goes on, whoever asks.
    #[test]
    fn rights_own_leaves_the_refusal_to_the_handler() {
        for role in [None, Some(Role::Read), Some(Role::Write)] {
            for anonymous in [true, false] {
                for kind in [Kind::Hosted, Kind::Proxy, Kind::Group] {
                    for labelled in [true, false] {
                        let g = Gate {
                            role,
                            anonymous,
                            need: Need::OWN,
                            kind,
                            labelled,
                        };
                        assert_eq!(decide(&g), Ok(()), "{g:?}");
                    }
                }
            }
        }
        assert!(Need::OWN.own() && !Need::READ.own() && !Need::WRITE.own());
        assert!(!Need::OWN.writes() && !Need::READ.writes() && Need::WRITE.writes());
        assert_eq!(
            Need::READ.logged_in(),
            Need {
                login: true,
                ..Need::READ
            }
        );
    }
}
