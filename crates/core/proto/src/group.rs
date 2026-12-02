// SPDX-License-Identifier: AGPL-3.0-only

//! Which member of a group answers a package's name: one rule, the
//! same for every format and every caller (who asks is no input), so
//! one address never gives two callers two packages of one name.
//!
//! 1. A blocked name (the group's `block`) answers nothing: no member
//!    is asked.
//! 2. Its hosted and mirror members are asked in the list's order; the
//!    first that has the name answers alone.
//! 3. If none has it, a name the group holds (one a hosted member it
//!    lists has held, or one a member that left it held) or reserves
//!    (its `reserve`) is answered by none: it never comes from a proxy,
//!    unless the group releases it (its `release`, exact names).
//! 4. Else its proxies are asked in the list's order, each only for the
//!    names its `include` takes (all when it has none) and its
//!    `exclude` does not: the first whose upstream has the name
//!    answers; one whose upstream cannot say ends the search, as a
//!    later member's package of the same name is not the one meant
//!    (but where what is asked is named by its content, an OCI digest,
//!    which is the same wherever it is found).
//! 5. Else no member has it.
//!
//! So the order of what is said of a name is fixed, never a list's:
//! block, then release, then held or reserved, then the members' class
//! order. [`choose`] is a step: it says which member to ask next, or
//! the verdict, from what the members asked so far answered; the caller
//! asks (a hosted member's tree, a proxy's upstream), and asks again.
//!
//! Names and patterns are compared in the format's canonical key of a
//! package (`pkgpod_engine::Format::name_key`: a pypi project's PEP 503
//! name, a crate's lower-case name with `-` as `_`), so a spelling a
//! client takes for the same package is the same here
//! ([`canon_pattern`]); a format that has no such key (files) compares
//! paths as they are. A pattern is a name, or a prefix ending in `*`.

use pkgpod_engine::{Kind, RepoInfo};

/// Whether `name` matches one of `patterns` (in the same form): one
/// that is `name`, or ends in `*` after a prefix of it.
pub fn matches(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|p| match p.strip_suffix('*') {
        Some(pre) => name.starts_with(pre),
        None => name == p,
    })
}

/// Pattern `p` (a name, or a prefix ending in `*`) in the form `key`
/// gives a package's name (none: as it is). A prefix is keyed with a
/// letter after it, which is then taken off: a format that folds
/// separators drops one at the end of a name (pypi's `acme-` is
/// `acme`), never at the end of a prefix (`acme-*` takes `acme-x`, not
/// `acmex`).
pub fn canon_pattern(p: &str, key: &dyn Fn(&str) -> Option<String>) -> String {
    match p.strip_suffix('*') {
        Some(pre) => {
            let k = key(&format!("{pre}x"))
                .and_then(|k| k.strip_suffix('x').map(str::to_string))
                .unwrap_or_else(|| pre.to_string());
            format!("{k}*")
        }
        None => key(p).unwrap_or_else(|| p.to_string()),
    }
}

/// Setting `name` of `r` (a list), each pattern in the form `key`
/// gives names ([`canon_pattern`]).
fn patterns(r: &RepoInfo, name: &str, key: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    r.setting_list(name)
        .iter()
        .map(|p| canon_pattern(p, key))
        .collect()
}

/// Which names a proxy asks its upstream for: as it is asked itself,
/// and as a member of a group.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Names {
    /// Its `include`: where it has any, only the names they match.
    pub include: Vec<String>,
    /// Its `exclude`: never the names they match.
    pub exclude: Vec<String>,
}

impl Names {
    /// Proxy `r`'s, in the form `key` gives names.
    pub fn of(r: &RepoInfo, key: &dyn Fn(&str) -> Option<String>) -> Names {
        Names {
            include: patterns(r, "include", key),
            exclude: patterns(r, "exclude", key),
        }
    }

    /// Whether `name` (in the same form) is asked of the upstream.
    pub fn asks(&self, name: &str) -> bool {
        (self.include.is_empty() || matches(&self.include, name)) && !matches(&self.exclude, name)
    }
}

/// What a group says of names, whatever its members have: its `block`,
/// `reserve` and `release` settings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Policy {
    /// Names no member is asked for.
    pub block: Vec<String>,
    /// Names no proxy is asked for, held or not.
    pub reserve: Vec<String>,
    /// Exact names its proxies are asked for though it holds or
    /// reserves them.
    pub release: Vec<String>,
}

impl Policy {
    /// Group `g`'s, in the form `key` gives names.
    pub fn of(g: &RepoInfo, key: &dyn Fn(&str) -> Option<String>) -> Policy {
        Policy {
            block: patterns(g, "block", key),
            reserve: patterns(g, "reserve", key),
            // Exact names: a `*` in one is a letter of it (and refused
            // where it is set).
            release: g
                .setting_list("release")
                .iter()
                .map(|n| key(n).unwrap_or_else(|| n.clone()))
                .collect(),
        }
    }

    /// Whether `name` is blocked: answered by none.
    pub fn blocked(&self, name: &str) -> bool {
        matches(&self.block, name)
    }

    /// Whether `name` is released: its proxies are asked for it though
    /// it is held or reserved.
    pub fn released(&self, name: &str) -> bool {
        self.release.iter().any(|r| r == name)
    }
}

/// A member, as [`choose`] asks it.
#[derive(Debug, Clone, PartialEq)]
pub enum Member {
    /// A hosted or a mirror repository: asked first.
    Own,
    /// A proxy, asked after them for the names it asks its upstream for.
    Proxy(Names),
}

impl Member {
    /// Repository `r`, in the form `key` gives names.
    pub fn of(r: &RepoInfo, key: &dyn Fn(&str) -> Option<String>) -> Member {
        match r.kind {
            Kind::Proxy => Member::Proxy(Names::of(r, key)),
            _ => Member::Own,
        }
    }
}

/// What a group is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sought<'a> {
    /// The package's name, in its canonical key: `None` where the
    /// request names none, which only the members' order decides.
    pub key: Option<&'a str>,
    /// Whether the group holds the name: one of the hosted members it
    /// lists has held it, or a member that left it did.
    pub held: bool,
    /// Whether what is asked is named by its content (an OCI digest):
    /// the same wherever it is found, so a member that fails does not
    /// end the search.
    pub pinned: bool,
}

/// What a member asked said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// It has it.
    Has,
    /// It has not.
    Not,
    /// It could not say (a proxy's upstream that fails).
    Failed,
}

/// Why a name is kept from a group's proxies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The group holds it.
    Held,
    /// The group reserves it.
    Reserved,
}

/// The verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// This member answers.
    Member(usize),
    /// No member has it.
    NotFound,
    /// The group blocks it.
    Blocked,
    /// No hosted or mirror member has it, and it never comes from a
    /// proxy here.
    Kept(Why),
    /// This member could not say, and the search ends there: the
    /// group's 502.
    Failed(usize),
}

/// What [`choose`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Ask this member, and choose again with its answer.
    Ask(usize),
    /// The verdict.
    Done(Choice),
}

/// The next step of a group of `members` (by their index, in the
/// group's list or in the order it reads them; each class is asked in
/// that order) with `policy`, for `s`, its members asked so far having
/// answered `probed` (by index; `None`: not asked). See the module.
pub fn choose(policy: &Policy, members: &[Member], s: &Sought, probed: &[Option<Probe>]) -> Step {
    if s.key.is_some_and(|k| policy.blocked(k)) {
        return Step::Done(Choice::Blocked);
    }
    let said = |i: usize| probed.get(i).copied().flatten();
    // Where what is asked is named by its content: the first member
    // that failed, while the others are asked.
    let mut failed = None;
    let own = members
        .iter()
        .enumerate()
        .filter(|(_, m)| matches!(m, Member::Own));
    for (i, _) in own {
        match said(i) {
            None => return Step::Ask(i),
            Some(Probe::Has) => return Step::Done(Choice::Member(i)),
            Some(Probe::Not) => {}
            Some(Probe::Failed) if s.pinned => {
                failed.get_or_insert(i);
            }
            Some(Probe::Failed) => return Step::Done(Choice::Failed(i)),
        }
    }
    if let Some(k) = s.key
        && !policy.released(k)
    {
        if s.held {
            return Step::Done(Choice::Kept(Why::Held));
        }
        if matches(&policy.reserve, k) {
            return Step::Done(Choice::Kept(Why::Reserved));
        }
    }
    for (i, m) in members.iter().enumerate() {
        let Member::Proxy(names) = m else {
            continue;
        };
        if s.key.is_some_and(|k| !names.asks(k)) {
            continue;
        }
        match said(i) {
            None => return Step::Ask(i),
            Some(Probe::Has) => return Step::Done(Choice::Member(i)),
            Some(Probe::Not) => {}
            Some(Probe::Failed) if s.pinned => {
                failed.get_or_insert(i);
            }
            Some(Probe::Failed) => return Step::Done(Choice::Failed(i)),
        }
    }
    Step::Done(failed.map_or(Choice::NotFound, Choice::Failed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    /// A proxy that asks for every name but those of `exclude`, and
    /// only those of `include` where it has any.
    fn proxy(include: &[&str], exclude: &[&str]) -> Member {
        Member::Proxy(Names {
            include: v(include),
            exclude: v(exclude),
        })
    }

    /// The verdict for `s`, each member asked answering as `answers`
    /// says (by index), and the members asked, in order: as a caller
    /// asks, one step at a time.
    fn run(
        policy: &Policy,
        members: &[Member],
        s: Sought,
        answers: &[Probe],
    ) -> (Choice, Vec<usize>) {
        let mut probed = vec![None; members.len()];
        let mut asked = Vec::new();
        loop {
            match choose(policy, members, &s, &probed) {
                Step::Ask(i) => {
                    assert!(probed[i].is_none(), "{i} asked twice");
                    asked.push(i);
                    probed[i] = Some(answers[i]);
                }
                Step::Done(c) => return (c, asked),
            }
        }
    }

    /// The resolution rules, a row each: the members (`h` hosted or
    /// mirror, `p` a proxy, `pi` one with an include list, `px` one
    /// with an exclude), what each would answer, the group's policy and
    /// what is sought; the verdict and the members asked, in order.
    #[test]
    fn choose_resolution_table() {
        use Choice as C;
        use Probe::{Failed, Has, Not};
        let none = Policy::default();
        let policy = |block: &[&str], reserve: &[&str], release: &[&str]| Policy {
            block: v(block),
            reserve: v(reserve),
            release: v(release),
        };
        let name = |key: &'static str, held: bool| Sought {
            key: Some(key),
            held,
            pinned: false,
        };
        let digest = |key: &'static str, held: bool| Sought {
            key: Some(key),
            held,
            pinned: true,
        };
        let h = || Member::Own;
        let p = || proxy(&[], &[]);
        type Row = (
            &'static str,
            Vec<Member>,
            Vec<Probe>,
            Policy,
            Sought<'static>,
            Choice,
            Vec<usize>,
        );
        let rows: Vec<Row> = vec![
            (
                "the first hosted member that has it answers",
                vec![h(), h(), p()],
                vec![Not, Has, Has],
                none.clone(),
                name("hello", false),
                C::Member(1),
                vec![0, 1],
            ),
            (
                "hosted and mirror members first, whatever the list's order",
                vec![p(), h(), h()],
                vec![Has, Not, Has],
                none.clone(),
                name("hello", false),
                C::Member(2),
                vec![1, 2],
            ),
            (
                "a proxy has what no hosted member has",
                vec![h(), p(), p()],
                vec![Not, Not, Has],
                none.clone(),
                name("hello", false),
                C::Member(2),
                vec![0, 1, 2],
            ),
            (
                "no member has it",
                vec![h(), p()],
                vec![Not, Not],
                none.clone(),
                name("hello", false),
                C::NotFound,
                vec![0, 1],
            ),
            (
                "blocked: no member is asked, a hosted one that has it neither",
                vec![h(), p()],
                vec![Has, Has],
                policy(&["evil*"], &[], &[]),
                name("evil-pkg", false),
                C::Blocked,
                vec![],
            ),
            (
                "block beats release",
                vec![h(), p()],
                vec![Not, Has],
                policy(&["evil"], &[], &["evil"]),
                name("evil", true),
                C::Blocked,
                vec![],
            ),
            (
                "held, with a proxy listed first: no proxy is asked",
                vec![p(), h()],
                vec![Has, Not],
                none.clone(),
                name("hello", true),
                C::Kept(Why::Held),
                vec![1],
            ),
            (
                "held: the hosted member that has it answers",
                vec![h(), p()],
                vec![Has, Has],
                none.clone(),
                name("hello", true),
                C::Member(0),
                vec![0],
            ),
            (
                "reserved, never published: no proxy is asked",
                vec![h(), p()],
                vec![Not, Has],
                policy(&[], &["@acme/*"], &[]),
                name("@acme/hello", false),
                C::Kept(Why::Reserved),
                vec![0],
            ),
            (
                "a reserve does not reach past its prefix",
                vec![h(), p()],
                vec![Not, Has],
                policy(&[], &["@acme/*"], &[]),
                name("@acmex/hello", false),
                C::Member(1),
                vec![0, 1],
            ),
            (
                "release lets a held name through to the proxies",
                vec![h(), p()],
                vec![Not, Has],
                policy(&[], &[], &["hello"]),
                name("hello", true),
                C::Member(1),
                vec![0, 1],
            ),
            (
                "release beats reserve, for its exact name alone",
                vec![h(), p()],
                vec![Not, Has],
                policy(&[], &["@acme/*"], &["@acme/hello"]),
                name("@acme/hello", false),
                C::Member(1),
                vec![0, 1],
            ),
            (
                "a release is one exact name, no pattern",
                vec![h(), p()],
                vec![Not, Has],
                policy(&[], &["@acme/*"], &["@acme/*"]),
                name("@acme/hello", false),
                C::Kept(Why::Reserved),
                vec![0],
            ),
            (
                "a released name is still the hosted member's first",
                vec![h(), p()],
                vec![Has, Has],
                policy(&[], &[], &["hello"]),
                name("hello", true),
                C::Member(0),
                vec![0],
            ),
            (
                "a proxy that fails ends the search: a later proxy is not asked",
                vec![h(), p(), p()],
                vec![Not, Failed, Has],
                none.clone(),
                name("hello", false),
                C::Failed(1),
                vec![0, 1],
            ),
            (
                "a proxy that fails after hosted members that have it not",
                vec![p(), h(), h()],
                vec![Failed, Not, Not],
                none.clone(),
                name("hello", false),
                C::Failed(0),
                vec![1, 2, 0],
            ),
            (
                "an include-only proxy is asked only for its names",
                vec![h(), proxy(&["@vendor/*"], &[]), p()],
                vec![Not, Has, Has],
                none.clone(),
                name("hello", false),
                C::Member(2),
                vec![0, 2],
            ),
            (
                "an include-only proxy answers its names",
                vec![h(), proxy(&["@vendor/*"], &[]), p()],
                vec![Not, Has, Has],
                none.clone(),
                name("@vendor/kit", false),
                C::Member(1),
                vec![0, 1],
            ),
            (
                "an excluded name is not asked of that proxy",
                vec![h(), proxy(&[], &["hello"]), p()],
                vec![Not, Has, Not],
                none.clone(),
                name("hello", false),
                C::NotFound,
                vec![0, 2],
            ),
            (
                "exclude beats include",
                vec![proxy(&["hello*"], &["hello-internal"])],
                vec![Has],
                none.clone(),
                name("hello-internal", false),
                C::NotFound,
                vec![],
            ),
            (
                "OCI by tag: the proxy fails, the search ends",
                vec![h(), p(), p()],
                vec![Not, Failed, Has],
                none.clone(),
                name("library/hello", false),
                C::Failed(1),
                vec![0, 1],
            ),
            (
                "OCI by digest: the proxy fails, the next one is asked",
                vec![h(), p(), p()],
                vec![Not, Failed, Has],
                none.clone(),
                digest("library/hello", false),
                C::Member(2),
                vec![0, 1, 2],
            ),
            (
                "OCI by digest: none has it, one failed: its failure",
                vec![h(), p(), p()],
                vec![Not, Failed, Not],
                none.clone(),
                digest("library/hello", false),
                C::Failed(1),
                vec![0, 1, 2],
            ),
            (
                "a held OCI image by digest: no proxy is asked",
                vec![h(), p()],
                vec![Not, Has],
                none.clone(),
                digest("acme/app", true),
                C::Kept(Why::Held),
                vec![0],
            ),
            (
                "no name (a request that names none): the members' order alone",
                vec![p(), h()],
                vec![Has, Not],
                policy(&["*"], &["*"], &[]),
                Sought {
                    key: None,
                    held: true,
                    pinned: false,
                },
                C::Member(0),
                vec![1, 0],
            ),
            (
                "a group of no member",
                vec![],
                vec![],
                none.clone(),
                name("hello", false),
                C::NotFound,
                vec![],
            ),
        ];
        for (what, members, answers, policy, s, want, asked) in rows {
            let got = run(&policy, &members, s, &answers);
            assert_eq!(got, (want, asked), "{what}");
        }
    }

    /// A pattern is a name or a prefix ending in `*`; nothing else in it
    /// is special.
    #[test]
    fn choose_patterns_match_a_name_or_a_prefix() {
        let ps = v(&["@acme/*", "hello", "a*b"]);
        for (name, want) in [
            ("@acme/x", true),
            ("@acme/", true),
            ("@acme", false),
            ("hello", true),
            ("hello2", false),
            ("a*b", true),
            ("axb", false),
        ] {
            assert_eq!(matches(&ps, name), want, "{name}");
        }
        assert!(matches(&v(&["*"]), "anything"));
        assert!(!matches(&[], "anything"));
    }

    /// A pattern takes the key the format gives names; a prefix keeps a
    /// separator at its end that the key of a whole name would drop.
    #[test]
    fn choose_patterns_are_keyed_as_names_are() {
        // pypi's PEP 503 name: lower case, a run of `-`, `_`, `.` one
        // `-`, none at the ends.
        let pep503 = |s: &str| {
            let mut out = String::new();
            let mut sep = false;
            for c in s.chars() {
                if matches!(c, '-' | '_' | '.') {
                    sep = true;
                } else {
                    if sep && !out.is_empty() {
                        out.push('-');
                    }
                    sep = false;
                    out.extend(c.to_lowercase());
                }
            }
            Some(out)
        };
        let none = |_: &str| None;
        for (p, want) in [
            ("Hello_World", "hello-world"),
            ("Acme_*", "acme-*"),
            ("Acme*", "acme*"),
            ("*", "*"),
        ] {
            assert_eq!(canon_pattern(p, &pep503), want, "{p}");
        }
        assert_eq!(canon_pattern("Docs/*", &none), "Docs/*");
        let keyed = [canon_pattern("Acme_*", &pep503)];
        assert!(matches(&keyed, "acme-x"));
        assert!(!matches(&keyed, "acmex"));
    }
}
