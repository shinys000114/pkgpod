// SPDX-License-Identifier: AGPL-3.0-only

//! The publish gate: what checks a client's upload to a hosted
//! repository before it is published ([`Gate`], which the server sets
//! with [`crate::Engine::set_gate`]).
//!
//! It is asked only of a change whose origin is an upload (or a hotfix
//! of uploaded files) that puts at least one file, in a repository with
//! checks before publishing ([`checks_before`]): one or more of its
//! `hooks_before`, or `scan_secrets` on. Its format may say it reads
//! other files of the change, or none ([`Format::gate_input`]: an OCI
//! push by tag is the image the tag names; one by digest alone, the
//! manifest it puts). A change of any other
//! repository runs as it always did, holding the repository's lock
//! once. A gated one is previewed under the locks, checked with no lock
//! held (a hook may take minutes: the repository's other writes and
//! garbage collection go on meanwhile), then committed as its
//! [`Verdict`] says:
//!
//! - pass, or warn: the change is put again on the tree as it is then
//!   ([`crate::held::reapply`]; a tag or a link moved meanwhile is
//!   moved again by it, as by an upload made then) and committed, a
//!   warning's lines kept with the version's checks (under `gate`) and
//!   told with it;
//! - quarantine: held back ([`crate::Engine::hold`]) until a repository
//!   admin releases or rejects it, or it expires after the
//!   repository's `held_days`;
//! - reject: refused ([`crate::Error::Conflict`]) with the gate's
//!   message, after "rejected by the checks: " ([`rejected`]).

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::tree::{Change, Entry};
use pkgpod_base::Digest;

use crate::{Actor, Engine, Error, Format, Origin, RepoInfo, Result};

/// What the gate says of a change, from the lightest: of several
/// checks, the heaviest holds.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Published.
    #[default]
    Pass,
    /// Published, its lines kept with the version.
    Warn,
    /// Held for review, not published.
    Quarantine,
    /// Refused.
    Reject,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::Warn => "warn",
            Verdict::Quarantine => "quarantine",
            Verdict::Reject => "reject",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the gate found of a change.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Judged {
    /// The heaviest of its checks' verdicts.
    pub verdict: Verdict,
    /// Why, in a line: of a quarantine or a rejection, what the client
    /// is told.
    pub message: String,
    /// What each check said, as JSON: kept with a held change (its
    /// verdicts) and with a warned version's checks.
    pub results: Value,
    /// A warning's lines, one for each check that warned: kept with the
    /// version's checks and told with the change.
    pub warnings: Vec<String>,
}

impl Judged {
    /// Nothing found.
    pub fn pass() -> Judged {
        Judged {
            verdict: Verdict::Pass,
            message: String::new(),
            results: Value::Array(Vec::new()),
            warnings: Vec::new(),
        }
    }

    /// What a held change keeps of it as its verdicts: the verdict, the
    /// message and what each check said.
    pub fn verdicts(&self) -> Value {
        serde_json::json!({
            "verdict": self.verdict,
            "message": self.message,
            "results": self.results,
        })
    }
}

/// What checks a client's upload before it is published.
pub trait Gate: Send + Sync {
    /// What the checks of repository `repo` say of a change by `actor`
    /// that brings the package versions `items` (name, version) and
    /// makes `changes` (its files: their new entries). Called with no
    /// lock of the engine held; it may block a while. An error refuses
    /// the change.
    fn check(
        &self,
        repo: &RepoInfo,
        items: &[(String, String)],
        changes: &[Change],
        actor: Actor<'_>,
    ) -> Result<Judged>;

    /// Told once a change it quarantined is held, as held change `id`
    /// of repository `repo`, made by `actor`: to record it.
    fn held(&self, repo: &RepoInfo, id: i64, actor: &str, judged: &Judged) {
        let _ = (repo, id, actor, judged);
    }

    /// Lane s (P11a): [`Gate::check`] of a change that is not to be
    /// made ([`crate::Engine::dry_run`]): the checks that change
    /// nothing and call nothing outside alone, and nothing recorded.
    /// None by default.
    fn dry_check(
        &self,
        repo: &RepoInfo,
        items: &[(String, String)],
        changes: &[Change],
        actor: Actor<'_>,
    ) -> Result<Judged> {
        let _ = (repo, items, changes, actor);
        Ok(Judged::pass())
    }
}

/// Whether hosted repository `r` checks what is uploaded to it before
/// it is published: it runs hooks (`hooks_before`), or the secret
/// scanner (`scan_secrets`, on where it is not set).
pub fn checks_before(r: &RepoInfo) -> bool {
    r.kind.versioned()
        && (!r.setting_list("hooks_before").is_empty()
            || r.settings
                .get("scan_secrets")
                .and_then(Value::as_bool)
                .unwrap_or(true))
}

/// Whether a change from `origin` is a client's upload the gate checks:
/// an upload, or a hotfix of uploaded files (one of another
/// repository's files, or a mirror's, was checked where it came in).
pub fn gated_origin(origin: &Origin) -> bool {
    matches!(
        origin,
        Origin::Upload
            | Origin::Hotfix {
                repo: None,
                from: None,
                ..
            }
    )
}

/// Whether `changes` put a file: what a gate has to look at.
pub fn puts_files(changes: &[Change]) -> bool {
    changes
        .iter()
        .any(|c| matches!(c.new, Some(Entry::Blob { .. })))
}

/// What the gate reads of an upload, and what is held of it besides
/// its own changes where it is quarantined, where its format says other
/// than its changes ([`Format::gate_input`]).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GateInput {
    /// The files the gate reads, as changes that put them: some read
    /// alone, at no path of the tree (an OCI image's configs).
    pub files: Vec<Change>,
    /// Held with the upload's own changes: what of the tree it needs
    /// that may go before it is released (put again then, where it
    /// went), as changes that put it.
    pub keep: Vec<Change>,
}

impl GateInput {
    /// The files the gate reads of an upload that makes `changes`, as
    /// its format's `input` says: `changes` themselves where it says
    /// nothing.
    pub fn files<'a>(input: Option<&'a GateInput>, changes: &'a [Change]) -> &'a [Change] {
        input.map_or(changes, |i| &i.files)
    }

    /// What is held of an upload that makes `changes`, as its format's
    /// `input` says: `changes`, and what it keeps besides.
    pub fn held(input: Option<&GateInput>, changes: &[Change]) -> Vec<Change> {
        let mut out = changes.to_vec();
        out.extend(input.into_iter().flat_map(|i| i.keep.iter().cloned()));
        out
    }
}

/// The package versions `changes` bring, as format `f`'s catalog names
/// them: (name, version), each once, in order.
pub fn items_of(f: &dyn Format, changes: &[Change]) -> Vec<(String, String)> {
    let mut seen = BTreeSet::new();
    changes
        .iter()
        .filter_map(|c| f.catalog(&c.path, c.new.as_ref()?))
        .map(|it| (it.name, it.version))
        .filter(|x| seen.insert(x.clone()))
        .collect()
}

/// An object of a storage: its name, the object's digest.
pub(crate) type Stored = (String, Digest);

/// A change the gate checks now, kept from garbage collection
/// ([`Engine::name_checked`]): its repository's storage, the tree it
/// makes, and the blobs it puts with what those reference.
pub(crate) struct Checked {
    pub(crate) storage: String,
    pub(crate) root: Digest,
    pub(crate) blobs: Vec<Digest>,
}

/// The changes the gate checks now, by a number of their own.
#[derive(Default)]
pub(crate) struct CheckedNow {
    next: u64,
    pub(crate) all: HashMap<u64, Checked>,
}

/// A change named as checked while it lives ([`Engine::name_checked`]).
pub(crate) struct Checking<'a> {
    e: &'a Engine,
    id: u64,
}

impl Drop for Checking<'_> {
    fn drop(&mut self) {
        let mut m = self.e.checking.lock().unwrap_or_else(|e| e.into_inner());
        m.all.remove(&self.id);
    }
}

impl Engine {
    /// Names change `changes` of repository `r`, which makes tree
    /// `root`, as checked while what is returned lives: garbage
    /// collection keeps that tree's objects, the blobs the change puts
    /// and what format `f` says those reference, whatever its grace
    /// period. Its caller holds the collection's lock shared, so a
    /// round of removals that begins after this keeps them.
    pub(crate) fn name_checked(
        &self,
        r: &RepoInfo,
        f: &dyn Format,
        changes: &[Change],
        root: Digest,
    ) -> Checking<'_> {
        let store = r.store();
        let mut blobs = Vec::new();
        for e in changes.iter().filter_map(|c| c.new.as_ref()) {
            if let Entry::Blob { sha256, .. } = e {
                blobs.push(*sha256);
                blobs.extend(f.references(e, &store));
            }
        }
        let mut m = self.checking.lock().unwrap_or_else(|e| e.into_inner());
        m.next += 1;
        let id = m.next;
        let c = Checked {
            storage: r.storage.clone(),
            root,
            blobs,
        };
        m.all.insert(id, c);
        Checking { e: self, id }
    }

    /// The blobs of the changes the gate checks now, by storage, and the
    /// trees they make.
    pub(crate) fn checked_now(&self) -> (Vec<Stored>, Vec<Stored>) {
        let m = self.checking.lock().unwrap_or_else(|e| e.into_inner());
        let mut blobs = Vec::new();
        let mut roots = Vec::new();
        for c in m.all.values() {
            blobs.extend(c.blobs.iter().map(|d| (c.storage.clone(), *d)));
            roots.push((c.storage.clone(), c.root));
        }
        (blobs, roots)
    }
}

/// What the refusal of a change the gate rejects starts with: then the
/// gate's message.
const REJECTED: &str = "rejected by the checks: ";

/// The refusal of a change the gate rejected, saying why.
pub(crate) fn refusal(message: &str) -> Error {
    Error::Conflict(format!("{REJECTED}{message}"))
}

/// Whether `e` is the refusal of a change the gate rejected (`refusal()`):
/// a protocol may answer it apart from other conflicts.
pub fn rejected(e: &Error) -> bool {
    matches!(e, Error::Conflict(m) if m.starts_with(REJECTED))
}

/// Days a held change of repository `r` is kept before it expires
/// (`held_days`, 14 where it is not set).
pub fn held_days(r: &RepoInfo) -> i64 {
    r.settings
        .get("held_days")
        .and_then(Value::as_i64)
        .filter(|d| *d > 0)
        .unwrap_or(14)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use pkgpod_base::db::Db;
    use serde_json::json;

    use super::*;
    use crate::format::NoSigner;
    use crate::{Engine, Error, Item, Kind, NewRepo, Outcome};

    /// Files named `<name>_<version>`, names in lower case.
    struct Toy;

    impl Format for Toy {
        fn id(&self) -> &'static str {
            "toy"
        }
        fn title(&self) -> &'static str {
            "Toy"
        }
        fn kinds(&self) -> &'static [Kind] {
            &[Kind::Hosted]
        }
        fn catalog(&self, path: &str, _: &Entry) -> Option<Item> {
            let (name, version) = path.rsplit('/').next()?.split_once('_')?;
            Some(Item {
                name: name.into(),
                version: version.into(),
                extra: String::new(),
            })
        }
        fn name_key(&self, name: &str) -> Option<String> {
            Some(name.to_ascii_lowercase())
        }
    }

    type During = Box<dyn FnOnce() + Send>;
    /// What a gate was asked: items, paths, actor.
    type Asked = (Vec<(String, String)>, Vec<String>, String);

    /// A gate that says what it is told to, and runs `during` (once)
    /// as it checks.
    #[derive(Default)]
    struct Fake {
        verdict: Mutex<Verdict>,
        during: Mutex<Option<During>>,
        /// What it was asked: items, paths, actor.
        asked: Mutex<Vec<Asked>>,
        /// Whether each actor it was asked of administers the
        /// repository.
        admins: Mutex<Vec<bool>>,
        held: Mutex<Vec<(i64, String)>>,
    }

    impl Gate for Fake {
        fn check(
            &self,
            _: &RepoInfo,
            items: &[(String, String)],
            changes: &[Change],
            actor: Actor<'_>,
        ) -> Result<Judged> {
            let during = self.during.lock().unwrap().take();
            if let Some(f) = during {
                f();
            }
            let paths = changes.iter().map(|c| c.path.clone()).collect();
            let asked = (items.to_vec(), paths, actor.name.to_string());
            self.asked.lock().unwrap().push(asked);
            self.admins.lock().unwrap().push(actor.admin);
            let verdict = *self.verdict.lock().unwrap();
            Ok(Judged {
                verdict,
                message: format!("the toy says {verdict}"),
                results: json!([{"hook": "toy", "verdict": verdict}]),
                warnings: match verdict {
                    Verdict::Warn => vec!["toy: look again".into()],
                    _ => Vec::new(),
                },
            })
        }

        fn held(&self, _: &RepoInfo, id: i64, actor: &str, _: &Judged) {
            self.held.lock().unwrap().push((id, actor.into()));
        }
    }

    struct Setup {
        _dir: tempfile::TempDir,
        e: Arc<Engine>,
        gate: Arc<Fake>,
        r: RepoInfo,
    }

    impl Setup {
        fn new(settings: Value) -> Setup {
            let dir = tempfile::tempdir().unwrap();
            let db = Arc::new(Db::open(&dir.path().join("pkgpod.db")).unwrap());
            let e = Engine::open(
                db,
                &dir.path().join("main"),
                vec![Arc::new(Toy)],
                Arc::new(NoSigner),
            )
            .unwrap();
            let n = NewRepo {
                name: "hello".into(),
                format: "toy".into(),
                kind: Kind::Hosted,
                storage: None,
                settings,
            };
            let r = e.create_repo(n, "test").unwrap();
            let gate = Arc::new(Fake::default());
            e.set_gate(gate.clone());
            Setup {
                _dir: dir,
                e: Arc::new(e),
                gate,
                r,
            }
        }

        fn says(&self, v: Verdict) {
            *self.gate.verdict.lock().unwrap() = v;
        }

        fn blob(&self, body: &str) -> Entry {
            let (sha, size) = self.r.store().put_bytes(body.as_bytes()).unwrap();
            Entry::blob(sha, size, Value::Null)
        }

        /// `path` put as `entry` by alice, from `origin`.
        fn put(&self, origin: Origin, puts: Vec<(&str, Entry)>) -> Result<Outcome> {
            self.e.change(&self.r, "alice", |_, ed| {
                ed.set_origin(origin);
                for (p, x) in puts {
                    ed.put(p, x)?;
                }
                Ok("put".into())
            })
        }

        fn upload(&self, path: &str, body: &str) -> Result<Outcome> {
            self.put(Origin::Upload, vec![(path, self.blob(body))])
        }

        fn at(&self, path: &str) -> Option<Entry> {
            let r = self.e.repo("hello").unwrap();
            let v = self.e.current(&r).unwrap().unwrap();
            self.e.objects().resolve(&v.root, path).unwrap()
        }

        fn asked(&self) -> usize {
            self.gate.asked.lock().unwrap().len()
        }
    }

    /// A pass commits as before, asked with the package versions the
    /// upload brings and who made it; a warning is kept with the
    /// version's checks and told; a rejection refuses it with the
    /// gate's message, and nothing is held.
    #[test]
    fn gate_passes_warns_and_rejects() {
        let s = Setup::new(json!({}));
        let out = s.upload("hello_1", "one").unwrap();
        assert_eq!((out.held, out.held_why()), (None, None));
        let v = out.version.expect("a version");
        let asked = s.gate.asked.lock().unwrap()[0].clone();
        let one = ("hello".to_string(), "1".to_string());
        assert_eq!(asked, (vec![one], vec!["hello_1".into()], "alice".into()));
        assert_eq!(s.e.checks("hello", Some(v.seq)).unwrap().get(&v.seq), None);

        s.says(Verdict::Warn);
        let out = s.upload("hello_2", "two").unwrap();
        let v = out.version.expect("a version");
        assert_eq!(out.warnings, ["toy: look again"]);
        let checks = s.e.checks("hello", Some(v.seq)).unwrap();
        let gate = &checks[&v.seq]["gate"];
        assert_eq!(gate["verdict"], "warn", "{checks:?}");
        assert_eq!(gate["warnings"], json!(["toy: look again"]));
        assert_eq!(gate["results"][0]["hook"], "toy");

        s.says(Verdict::Reject);
        let err = s.upload("hello_3", "three").unwrap_err();
        assert!(
            matches!(&err, Error::Conflict(m) if m == "rejected by the checks: the toy says reject"),
            "{err}"
        );
        assert!(rejected(&err));
        assert!(!rejected(&Error::Conflict("the toy says reject".into())));
        assert_eq!(s.at("hello_3"), None);
        assert!(s.e.held_changes(s.r.id).unwrap().is_empty());
        assert!(s.gate.held.lock().unwrap().is_empty());
    }

    /// A quarantine holds the change back: no version, its id and why
    /// in the outcome, kept with its items, maker, origin and verdicts
    /// until the repository's held_days are over; the gate is told.
    /// Released, it is the maker's version.
    #[test]
    fn gate_quarantine_holds_the_change_back() {
        let s = Setup::new(json!({"held_days": 3}));
        s.says(Verdict::Quarantine);
        let out = s.upload("hello_1", "one").unwrap();
        assert!(out.version.is_none());
        let id = out.held.expect("held");
        assert_eq!(out.held_why(), Some("the toy says quarantine"));
        assert_eq!(out.warnings[0], "held for review: the toy says quarantine");
        assert_eq!(s.at("hello_1"), None);
        let h = s.e.held_one(id).unwrap();
        assert_eq!(h.items, [("hello".to_string(), "1".to_string())]);
        assert_eq!((h.actor.as_str(), &h.origin), ("alice", &Origin::Upload));
        assert_eq!(h.verdicts["verdict"], "quarantine");
        assert_eq!(h.verdicts["message"], "the toy says quarantine");
        assert_eq!(h.verdicts["results"][0]["hook"], "toy");
        assert_eq!(h.expires, Some(h.created + 3 * 86_400));
        assert_eq!(*s.gate.held.lock().unwrap(), [(id, "alice".to_string())]);
        let out =
            s.e.release(
                id,
                "admin",
                crate::held::pointers(&Toy, &h.changes),
                None,
                &crate::held::unrecorded,
            )
            .unwrap();
        let v = out.version.expect("released");
        assert_eq!(v.actor, "alice");
        assert!(s.at("hello_1").is_some());
    }

    /// Lane s (P10c): a change held for review counts against its
    /// repository's quota as it is held, refused past one that refuses
    /// as a commit is; pushed again while it waits, or released, it
    /// adds nothing more.
    #[test]
    fn a_held_change_counts_against_the_quota_as_it_is_held() {
        let s = Setup::new(json!({"quota_mib": 1, "quota_refuse": true}));
        s.e.measure(&s.r).unwrap();
        assert_eq!(s.e.quota_used(&s.r).unwrap(), Some(0));
        s.says(Verdict::Quarantine);
        let big = "x".repeat(600 * 1024);
        let id = s.upload("hello_1", &big).unwrap().held.expect("held");
        assert_eq!(s.e.quota_used(&s.r).unwrap(), Some(600 * 1024));
        let again = s.upload("hello_1", &big).unwrap();
        assert_eq!(again.held, Some(id));
        assert_eq!(s.e.quota_used(&s.r).unwrap(), Some(600 * 1024));
        let err = s.upload("hello_2", &"y".repeat(600 * 1024)).unwrap_err();
        assert!(matches!(err, Error::Quota(_)), "{err}");
        assert_eq!(s.e.held_changes(s.r.id).unwrap().len(), 1);
        let h = s.e.held_one(id).unwrap();
        s.e.release(
            id,
            "admin",
            crate::held::pointers(&Toy, &h.changes),
            None,
            &crate::held::unrecorded,
        )
        .unwrap();
        assert_eq!(s.e.quota_used(&s.r).unwrap(), Some(600 * 1024));
        s.e.measure(&s.r).unwrap();
        assert_eq!(s.e.quota_used(&s.r).unwrap(), Some(600 * 1024));
    }

    /// An upload its repository's settings refuse is refused as it
    /// would be unheld, though the gate would hold it: a writer's new
    /// name that publish_rules give to admins is never held. An admin's
    /// is held as theirs, and released as theirs by another admin.
    #[test]
    fn gate_holds_no_upload_its_settings_refuse() {
        let rules = json!({"publish_rules": [{"pattern": "acme*", "role": "admin"}]});
        let s = Setup::new(rules);
        s.says(Verdict::Quarantine);
        let err = s.upload("acme_1", "one").unwrap_err();
        assert!(
            matches!(&err, Error::Conflict(m) if m.contains("publish_rules give it to its admins")),
            "{err}"
        );
        assert!(s.e.held_changes(s.r.id).unwrap().is_empty());
        assert!(s.gate.held.lock().unwrap().is_empty());
        let admin = Actor {
            name: "alice",
            reads: None,
            admin: true,
        };
        let out =
            s.e.change(&s.r, admin, |_, ed| {
                ed.set_origin(Origin::Upload);
                ed.put("acme_1", s.blob("one"))?;
                Ok("put".into())
            })
            .unwrap();
        let id = out.held.expect("held");
        let h = s.e.held_one(id).unwrap();
        assert!(h.admin);
        let pointer = crate::held::pointers(&Toy, &h.changes);
        let out =
            s.e.release(id, "bob", pointer, None, &crate::held::unrecorded)
                .unwrap();
        assert_eq!(out.version.expect("released").actor, "alice");
    }

    /// A collection while an upload is checked, of no grace period,
    /// keeps what the upload puts: it is published whole.
    #[test]
    fn gc_keeps_a_change_being_checked() {
        let s = Setup::new(json!({}));
        let (e, took) = (s.e.clone(), Arc::new(Mutex::new(None)));
        let t = took.clone();
        *s.gate.during.lock().unwrap() = Some(Box::new(move || {
            let rep = e.gc(std::time::Duration::ZERO, false).unwrap();
            *t.lock().unwrap() = Some(rep.blobs);
        }));
        let out = s.upload("hello_1", "one").unwrap();
        assert!(out.version.is_some());
        assert_eq!(*took.lock().unwrap(), Some(0));
        let Some(Entry::Blob { sha256, .. }) = s.at("hello_1") else {
            panic!("not published");
        };
        assert!(s.r.store().has(&sha256));
        assert!(s.e.checked_now().1.is_empty());
    }

    /// Only an upload that puts a file, to a repository with checks
    /// before publishing, is asked of: not a change of another origin,
    /// not one that only removes, not one of a repository that neither
    /// scans nor runs hooks.
    #[test]
    fn gate_is_asked_of_uploads_alone() {
        let s = Setup::new(json!({}));
        s.says(Verdict::Reject);
        let x = s.blob("x");
        s.put(Origin::Change, vec![("other_1", x)]).unwrap();
        assert_eq!(s.asked(), 0);
        let removed = s.e.change(&s.r, "alice", |_, ed| {
            ed.set_origin(Origin::Upload);
            ed.remove("other_1")?;
            Ok("remove".into())
        });
        assert!(removed.unwrap().version.is_some());
        assert_eq!(s.asked(), 0);
        assert!(s.upload("hello_1", "one").is_err());
        assert_eq!(s.asked(), 1);

        let off = Setup::new(json!({"scan_secrets": false}));
        off.says(Verdict::Reject);
        assert!(off.upload("hello_1", "one").unwrap().version.is_some());
        assert_eq!(off.asked(), 0);
        let hooks = Setup::new(json!({"scan_secrets": false, "hooks_before": ["check"]}));
        hooks.says(Verdict::Reject);
        assert!(hooks.upload("hello_1", "one").is_err());
        assert_eq!(hooks.asked(), 1);
    }

    /// The gate is asked with no lock held: a change of the same
    /// repository meanwhile is committed, and the upload is put on what
    /// it made. A path it changed meanwhile refuses the upload; a link
    /// it moved meanwhile is moved again by it, as an upload made then
    /// moves it.
    #[test]
    fn gate_checks_with_no_lock_held_and_puts_the_upload_again() {
        let s = Setup::new(json!({}));
        let (e, r, other) = (s.e.clone(), s.r.clone(), s.blob("other"));
        *s.gate.during.lock().unwrap() = Some(Box::new(move || {
            e.change(&r, "bob", |_, ed| {
                ed.put("other_1", other)?;
                Ok("other".into())
            })
            .unwrap();
        }));
        let v = s.upload("hello_1", "one").unwrap().version.unwrap();
        assert!(s.at("other_1").is_some() && s.at("hello_1").is_some());
        assert_eq!((v.seq, v.parent.is_some()), (3, true));

        let (e, r, three) = (s.e.clone(), s.r.clone(), s.blob("three"));
        *s.gate.during.lock().unwrap() = Some(Box::new(move || {
            e.change(&r, "bob", |_, ed| {
                ed.put("hello_2", three)?;
                Ok("three".into())
            })
            .unwrap();
        }));
        let err = s.upload("hello_2", "two").unwrap_err();
        assert_eq!(
            err.to_string(),
            "hello: changed while the upload was checked: hello_2; upload it again"
        );

        let link = |t: &str| Entry::Ref { target: t.into() };
        let (e, r) = (s.e.clone(), s.r.clone());
        *s.gate.during.lock().unwrap() = Some(Box::new(move || {
            e.change(&r, "bob", |_, ed| {
                ed.put(
                    "latest",
                    Entry::Ref {
                        target: "other_1".into(),
                    },
                )?;
                Ok("link".into())
            })
            .unwrap();
        }));
        let four = s.blob("four");
        let out = s
            .put(
                Origin::Upload,
                vec![("hello_4", four), ("latest", link("hello_4"))],
            )
            .unwrap();
        assert!(out.version.is_some());
        assert_eq!(s.at("latest"), Some(link("hello_4")));
        assert!(s.at("hello_4").is_some());
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    }

    /// A link an upload puts only where none is (npm's first `latest`),
    /// which another change put while the upload was checked, is left
    /// as that one put it; the rest of the upload goes in, a link it
    /// asks for moved as ever. Where none was put meanwhile, it is put.
    #[test]
    fn gate_leaves_a_link_put_where_none_was_to_one_put_meanwhile() {
        let s = Setup::new(json!({}));
        let link = |t: &str| Entry::Ref { target: t.into() };
        let (e, r, one) = (s.e.clone(), s.r.clone(), s.blob("one"));
        *s.gate.during.lock().unwrap() = Some(Box::new(move || {
            e.change(&r, "bob", |_, ed| {
                ed.put("hello_1", one)?;
                ed.put("latest", link("hello_1"))?;
                Ok("one".into())
            })
            .unwrap();
        }));
        let publish = |file: &str, body: &str, tag: &str, latest: &str| {
            let x = s.blob(body);
            s.e.change(&s.r, "alice", |_, ed| {
                ed.set_origin(Origin::Upload);
                ed.put(file, x)?;
                ed.put(tag, link(file))?;
                assert!(ed.put_if_none(latest, link(file))?);
                Ok("publish".into())
            })
            .unwrap()
        };
        let out = publish("hello_2", "two", "beta", "latest");
        assert!(out.version.is_some() && out.warnings.is_empty(), "{out:?}");
        assert_eq!(s.at("latest"), Some(link("hello_1")));
        assert_eq!(s.at("beta"), Some(link("hello_2")));
        assert!(s.at("hello_2").is_some());

        publish("acme_1", "acme", "acme-beta", "acme-latest");
        assert_eq!(s.at("acme-latest"), Some(link("acme_1")));
        assert_eq!(s.asked(), 2);
    }

    /// A hotfix of uploaded files is asked of too, as who applies it (an
    /// admin of the repository or not): a pass applies it; a quarantine
    /// refuses it, a hotfix being made with its label at once.
    #[test]
    fn a_hotfix_of_uploaded_files_is_refused_where_held() {
        let s = Setup::new(json!({}));
        s.upload("hello_1", "one").unwrap();
        s.e.label("hello", "prod", None, "", false, "test").unwrap();
        let plan = |label: &str| {
            let two = s.blob(label);
            s.e.plan_hotfix("hello", "prod", label, "", "alice", |_, ed| {
                ed.put("hello_2", two)?;
                Ok("fix".into())
            })
            .unwrap()
        };
        s.says(Verdict::Quarantine);
        let err = s.e.apply(&plan("fix1"), "alice").unwrap_err();
        assert!(
            err.to_string()
                .starts_with("a hotfix is not held for review, so it is refused: "),
            "{err}"
        );
        assert!(s.e.held_changes(s.r.id).unwrap().is_empty());
        s.says(Verdict::Pass);
        let admin = Actor {
            name: "alice",
            reads: None,
            admin: true,
        };
        assert!(s.e.apply(&plan("fix2"), admin).unwrap().version.is_some());
        assert_eq!(s.asked(), 3);
        assert_eq!(*s.gate.admins.lock().unwrap(), [false, false, true]);
    }
}
