// SPDX-License-Identifier: AGPL-3.0-only

//! What each proxy's upstream did lately, kept in memory alone (lost
//! as the server restarts): when it last answered, since when it fails
//! and why, in plain words that name no address, and its last requests.
//! The console shows them (a proxy's notice and its Requests tab, the
//! home page's row and attention), `/metrics` its failures.
//!
//! Every answer the fetch coordinator gives a proxy goes through
//! [`crate::serving::proxy::ask`], which tells it here ([`event`]): an
//! answer from what is kept, fresh, asked no upstream and is no request
//! of it; one the upstream answered is a success, which ends a failing
//! run; one it did not answer, or answered with an error, a failure,
//! as is what is kept served for want of its answer.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use pkgpod_engine::cache::{CacheKind, CacheRow};
use pkgpod_proto::fetch::{Answer, Fault, Want};
use pkgpod_proto::rules::Failure;

/// How many of a proxy's requests to its upstream are kept.
pub(crate) const KEPT: usize = 100;

/// The longest path a request is kept with, in characters.
const PATH_MAX: usize = 300;

/// Why the upstream failed, in words that name no address: what any
/// reader of the proxy may be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    /// No answer in time.
    TimedOut,
    /// The connection was refused.
    Refused,
    /// Not reached otherwise, or cut off: its name not found, the
    /// connection closed.
    Closed,
    /// An error of this status.
    Status(u16),
    /// What it sent could not be used: not its digest, too large, not
    /// the document the format reads.
    Unusable,
    /// The server may not ask it (its upstream rules).
    NotAllowed,
}

impl Cause {
    /// The cause of a failure of kind `kind`, `why` its words (which
    /// are read, never kept: they may name the address); none where it
    /// is no failure of the upstream (the server's own, its stopping, an
    /// upstream changed meanwhile).
    pub(crate) fn of(kind: Failure, why: &str) -> Option<Cause> {
        let w = why.to_ascii_lowercase();
        if w.contains("the server is stopping")
            || w.contains("the fetch was stopped")
            || w.contains("the upstream changed")
        {
            return None;
        }
        Some(match kind {
            Failure::Answered(st) => Cause::Status(st),
            Failure::Unanswered | Failure::Asking => {
                if w.contains("no answer in") || w.contains("timed out") || w.contains("timeout") {
                    Cause::TimedOut
                } else if w.contains("refused") {
                    Cause::Refused
                } else {
                    Cause::Closed
                }
            }
            Failure::Digest | Failure::Unusable => Cause::Unusable,
            Failure::Nowhere => Cause::NotAllowed,
            Failure::Here => return None,
        })
    }

    /// In words, as "since 12:41 (timed out, …)" reads.
    pub(crate) fn words(&self) -> String {
        match self {
            Cause::TimedOut => "timed out".into(),
            Cause::Refused => "connection refused".into(),
            Cause::Closed => "connection closed".into(),
            Cause::Status(st) => format!("HTTP status {st}"),
            Cause::Unusable => "sent what cannot be used".into(),
            Cause::NotAllowed => "not allowed to be asked".into(),
        }
    }

    /// As the first words of a sentence.
    pub(crate) fn sentence(&self) -> String {
        let w = self.words();
        let mut c = w.chars();
        c.next()
            .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
            .unwrap_or_default()
    }
}

/// What came of one request to the upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Fetched (and kept), of this size where known.
    Fetched(Option<u64>),
    /// The upstream has nothing there.
    NotThere,
    /// The upstream moved it elsewhere.
    Moved,
    /// It failed, and what was kept (as of `kept_at`) was served.
    Kept { cause: Cause, kept_at: i64 },
    /// It failed, and the client was answered with this status.
    Failed { cause: Cause, status: u16 },
    /// Not asked: the proxy is offline, and nothing was kept; the
    /// client was answered with this status.
    Offline { status: u16 },
}

/// One request to the upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) at: i64,
    /// The path asked, in the proxy's cache.
    pub(crate) path: String,
    pub(crate) outcome: Outcome,
}

/// What an answer says of the upstream ([`event`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Event {
    /// Nothing: answered from what was kept, no upstream asked.
    Nothing,
    /// Answered from what was kept, kept after the failing run began
    /// (the upstream answered a fetch that outlasted its request): it
    /// answers again.
    Answers,
    /// A request it answered.
    Ok(Outcome),
    /// A request it failed.
    Failed(Cause, Outcome),
    /// A request not asked, the proxy offline.
    Offline(Outcome),
}

/// One proxy's upstream, as far as this server knows since it started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct State {
    /// When it last answered.
    pub(crate) last_ok: Option<i64>,
    /// When the failures it has had since it last answered began.
    pub(crate) failing_since: Option<i64>,
    /// How many requests failed since it last answered.
    pub(crate) failures: u64,
    /// Why the last failed.
    pub(crate) cause: Option<Cause>,
    /// How many requests failed since the server started (`/metrics`).
    pub(crate) total: u64,
}

#[derive(Default)]
struct One {
    /// The upstream's generation, which its change raises: a new one
    /// starts with nothing known of it.
    generation: i64,
    state: State,
    ring: VecDeque<Entry>,
}

/// Every proxy's upstream health, by proxy id (a proxy made again
/// under its name is another).
#[derive(Default)]
pub(crate) struct Health {
    m: Mutex<HashMap<i64, One>>,
    /// OCI proxies' names, and whether each is offline, as last read
    /// ([`Health::set_offline`]).
    offline: Mutex<HashMap<i64, (String, bool)>>,
}

/// Whether what `want` has kept answers it without the upstream, as the
/// coordinator reads it at `now` (`crate::fetch`'s `fresh`): a file
/// that is not renewed, or fresh; a fresh document or miss.
pub(crate) fn kept_answers(want: &Want, now: i64) -> bool {
    let Some(row) = want.have.as_ref() else {
        return false;
    };
    let fresh = now - row.fetched < want.ttl;
    match row.kind {
        CacheKind::File => fresh || !want.renewable,
        CacheKind::Meta | CacheKind::Miss => fresh,
    }
}

/// What answer `a` to a request at `t0` says of the upstream: `asks`,
/// whether what was kept did not answer it alone ([`kept_answers`]);
/// `failing_since`, since when it fails; `hint`, why it failed last,
/// for what is kept served for want of its answer.
pub(crate) fn event(
    a: &Answer,
    asks: bool,
    t0: i64,
    failing_since: Option<i64>,
    hint: Option<Cause>,
) -> Event {
    // A row kept after the failing run began: the upstream answered.
    let answered = |row: &CacheRow| failing_since.is_some_and(|f| row.fetched > f);
    if !asks {
        return match a {
            Answer::Fresh(row) if answered(row) => Event::Answers,
            _ => Event::Nothing,
        };
    }
    match a {
        Answer::Fresh(row) if row.fetched >= t0 => Event::Ok(Outcome::Fetched(Some(row.size))),
        // Kept by another's fetch just before: no request of its own.
        Answer::Fresh(row) if answered(row) => Event::Answers,
        Answer::Fresh(_) => Event::Nothing,
        Answer::Stream(f) => Event::Ok(Outcome::Fetched(f.len)),
        Answer::Missing => Event::Ok(Outcome::NotThere),
        Answer::Moved(_) => Event::Ok(Outcome::Moved),
        Answer::Stale(row) => {
            let cause = hint.unwrap_or(Cause::TimedOut);
            Event::Failed(
                cause,
                Outcome::Kept {
                    cause,
                    kept_at: row.fetched,
                },
            )
        }
        Answer::Failed(Fault::Upstream(kind, why)) => match Cause::of(*kind, why) {
            Some(cause) => Event::Failed(cause, Outcome::Failed { cause, status: 502 }),
            None => Event::Nothing,
        },
        Answer::Failed(Fault::Here(_)) => Event::Nothing,
    }
}

impl State {
    /// After `e`, at `now`.
    fn after(&mut self, e: &Event, now: i64) {
        match e {
            Event::Nothing | Event::Offline(_) => {}
            Event::Answers | Event::Ok(_) => {
                self.last_ok = Some(now);
                self.failing_since = None;
                self.failures = 0;
            }
            Event::Failed(cause, _) => {
                self.failing_since.get_or_insert(now);
                self.failures += 1;
                self.total += 1;
                self.cause = Some(*cause);
            }
        }
    }
}

impl Health {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<i64, One>> {
        self.m.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Notes event `e` of proxy `repo`'s upstream of generation
    /// `generation`, for a request of `path` at `now`.
    pub(crate) fn note(&self, repo: i64, generation: i64, path: &str, e: Event, now: i64) {
        if e == Event::Nothing {
            return;
        }
        let mut m = self.map();
        let one = m.entry(repo).or_default();
        if one.generation != generation {
            if generation < one.generation {
                // A request of the upstream it had before.
                return;
            }
            // Its upstream changed: what is known is of the old one.
            let total = one.state.total;
            *one = One {
                generation,
                state: State {
                    total,
                    ..State::default()
                },
                ring: VecDeque::new(),
            };
        }
        one.state.after(&e, now);
        let outcome = match e {
            Event::Ok(o) | Event::Failed(_, o) | Event::Offline(o) => o,
            Event::Nothing | Event::Answers => return,
        };
        if one.ring.len() >= KEPT {
            one.ring.pop_back();
        }
        let path = match path.char_indices().nth(PATH_MAX) {
            Some((i, _)) => format!("{}…", &path[..i]),
            None => path.to_string(),
        };
        one.ring.push_front(Entry {
            at: now,
            path,
            outcome,
        });
    }

    /// What is known of proxy `repo`'s upstream (nothing: not asked
    /// since the server started).
    pub(crate) fn state(&self, repo: i64) -> State {
        self.map()
            .get(&repo)
            .map(|o| o.state.clone())
            .unwrap_or_default()
    }

    /// The proxies whose upstream fails, and since when: cheap, for
    /// every page's attention.
    pub(crate) fn failing(&self) -> Vec<(i64, i64)> {
        self.map()
            .iter()
            .filter_map(|(id, o)| Some((*id, o.state.failing_since?)))
            .collect()
    }

    /// Proxy `repo`'s last requests to its upstream, the newest first.
    pub(crate) fn requests(&self, repo: i64) -> Vec<Entry> {
        self.map()
            .get(&repo)
            .map(|o| o.ring.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Notes proxy `repo`'s name, and whether it is `offline`, as its
    /// settings were read just now: for a lookup that is told neither
    /// (an OCI proxy's).
    pub(crate) fn set_offline(&self, repo: i64, name: String, offline: bool) {
        let mut m = self.offline.lock().unwrap_or_else(|e| e.into_inner());
        m.insert(repo, (name, offline));
    }

    /// Proxy `repo`'s name, and whether it is offline, as last noted
    /// ([`Health::set_offline`]).
    pub(crate) fn offline(&self, repo: i64) -> (Option<String>, bool) {
        let m = self.offline.lock().unwrap_or_else(|e| e.into_inner());
        match m.get(&repo) {
            Some((name, offline)) => (Some(name.clone()), *offline),
            None => (None, false),
        }
    }

    /// Forgets what is known of proxy `repo`'s upstream, as it changed
    /// (its failures counted stay, as `/metrics` counts them).
    pub(crate) fn forget(&self, repo: i64) {
        if let Some(one) = self.map().get_mut(&repo) {
            let total = one.state.total;
            one.state = State {
                total,
                ..State::default()
            };
            one.ring.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use pkgpod_proto::fetch::Key;

    use super::*;

    fn row(fetched: i64, kind: CacheKind) -> CacheRow {
        CacheRow {
            path: "simple/hello/".into(),
            kind,
            sha256: None,
            size: 7,
            content_type: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            fetched,
            used: fetched,
            pinned: false,
            name: "hello".into(),
            version: String::new(),
        }
    }

    fn addr() -> pkgpod_base::addr::HttpAddr {
        use pkgpod_base::addr::{Address, Use};
        match Address::parse("http://127.0.0.1:9/", Use::Named) {
            Ok(Address::Http(a)) => a,
            _ => unreachable!(),
        }
    }

    fn failed(kind: Failure, why: &str) -> Answer {
        Answer::Failed(Fault::Upstream(kind, why.into()))
    }

    #[test]
    fn causes_in_plain_words() {
        let of = |k, w: &str| Cause::of(k, w);
        assert_eq!(
            of(
                Failure::Unanswered,
                "http://127.0.0.1:9/x: no answer in 30 s"
            ),
            Some(Cause::TimedOut)
        );
        assert_eq!(
            of(
                Failure::Unanswered,
                "http://127.0.0.1:9/x: error sending request: client error (Connect): tcp connect error: Connection refused (os error 111)"
            ),
            Some(Cause::Refused)
        );
        assert_eq!(
            of(
                Failure::Unanswered,
                "x: connection closed before message completed"
            ),
            Some(Cause::Closed)
        );
        assert_eq!(
            of(Failure::Answered(503), "x: 503"),
            Some(Cause::Status(503))
        );
        assert_eq!(of(Failure::Digest, "x"), Some(Cause::Unusable));
        assert_eq!(of(Failure::Nowhere, "not allowed"), Some(Cause::NotAllowed));
        assert_eq!(of(Failure::Here, "disk full"), None);
        assert_eq!(of(Failure::Unanswered, "the server is stopping"), None);
        assert_eq!(
            of(Failure::Nowhere, "the upstream changed; ask again"),
            None
        );
        assert_eq!(Cause::Status(502).words(), "HTTP status 502");
        assert_eq!(Cause::TimedOut.sentence(), "Timed out");
    }

    /// What is kept answers alone a file, a fresh document or miss; an
    /// old document or miss, or a file server's old file, is asked for.
    #[test]
    fn what_kept_answers_alone() {
        let mut w = Want::new(
            Key::get(1, 1, "simple/hello/"),
            CacheKind::Meta,
            pkgpod_proto::fetch::From::Url(addr()),
            1 << 20,
        );
        w.ttl = 60;
        assert!(!kept_answers(&w, 1000), "nothing kept");
        w.have = Some(row(990, CacheKind::Meta));
        assert!(kept_answers(&w, 1000));
        assert!(!kept_answers(&w, 1100), "old");
        w.have = Some(row(990, CacheKind::Miss));
        assert!(!kept_answers(&w, 1100));
        w.have = Some(row(0, CacheKind::File));
        assert!(kept_answers(&w, 1100), "a file stays");
        w.renewable = true;
        assert!(!kept_answers(&w, 1100), "a file server's is renewed");
    }

    #[test]
    fn answers_as_events() {
        let t0 = 1000;
        let fresh = Answer::Fresh(row(1000, CacheKind::Meta));
        assert_eq!(
            event(&fresh, true, t0, None, None),
            Event::Ok(Outcome::Fetched(Some(7)))
        );
        // From what was kept: nothing, unless kept since it failed.
        let kept = Answer::Fresh(row(900, CacheKind::Meta));
        assert_eq!(event(&kept, false, t0, None, None), Event::Nothing);
        assert_eq!(event(&kept, false, t0, Some(950), None), Event::Nothing);
        assert_eq!(event(&kept, false, t0, Some(800), None), Event::Answers);
        assert_eq!(event(&kept, true, t0, Some(800), None), Event::Answers);
        assert_eq!(
            event(&Answer::Missing, true, t0, None, None),
            Event::Ok(Outcome::NotThere)
        );
        assert_eq!(
            event(&Answer::Missing, false, t0, None, None),
            Event::Nothing
        );
        let stale = Answer::Stale(row(900, CacheKind::Meta));
        assert_eq!(
            event(&stale, true, t0, None, Some(Cause::Refused)),
            Event::Failed(
                Cause::Refused,
                Outcome::Kept {
                    cause: Cause::Refused,
                    kept_at: 900
                }
            )
        );
        assert_eq!(
            event(&stale, true, t0, None, None),
            Event::Failed(
                Cause::TimedOut,
                Outcome::Kept {
                    cause: Cause::TimedOut,
                    kept_at: 900
                }
            )
        );
        assert_eq!(
            event(&failed(Failure::Answered(500), "x"), true, t0, None, None),
            Event::Failed(
                Cause::Status(500),
                Outcome::Failed {
                    cause: Cause::Status(500),
                    status: 502
                }
            )
        );
        assert_eq!(
            event(&failed(Failure::Here, "x"), true, t0, None, None),
            Event::Nothing
        );
    }

    /// Failures start a run that a success ends; the total stays.
    #[test]
    fn a_success_ends_a_failing_run() {
        let h = Health::default();
        assert_eq!(h.state(1), State::default());
        let bad = |c| {
            Event::Failed(
                c,
                Outcome::Failed {
                    cause: c,
                    status: 502,
                },
            )
        };
        h.note(1, 1, "a", bad(Cause::TimedOut), 100);
        h.note(1, 1, "b", bad(Cause::Refused), 160);
        let s = h.state(1);
        assert_eq!(s.failing_since, Some(100));
        assert_eq!(s.failures, 2);
        assert_eq!(s.total, 2);
        assert_eq!(s.cause, Some(Cause::Refused));
        assert_eq!(s.last_ok, None);
        h.note(1, 1, "c", Event::Ok(Outcome::Fetched(Some(3))), 200);
        let s = h.state(1);
        assert_eq!(s.failing_since, None);
        assert_eq!(s.failures, 0);
        assert_eq!(s.total, 2);
        assert_eq!(s.last_ok, Some(200));
        h.note(1, 1, "d", bad(Cause::TimedOut), 300);
        assert_eq!(h.state(1).failing_since, Some(300), "a new run");
        // A late answer ends it, with no request of its own.
        h.note(1, 1, "e", Event::Answers, 310);
        assert_eq!(h.state(1).failing_since, None);
        assert_eq!(h.requests(1).len(), 4);
        // Another proxy is another.
        assert_eq!(h.state(2), State::default());
        // A new upstream starts afresh; an old one's request is not told.
        h.note(1, 2, "f", bad(Cause::TimedOut), 400);
        assert_eq!(h.requests(1).len(), 1);
        assert_eq!(h.state(1).total, 4);
        h.note(1, 1, "g", Event::Ok(Outcome::NotThere), 410);
        assert_eq!(h.requests(1).len(), 1);
        assert_eq!(h.state(1).failing_since, Some(400));
        assert_eq!(h.failing(), [(1, 400)]);
        h.forget(1);
        assert!(h.failing().is_empty());
        assert_eq!(h.state(1).failing_since, None);
        assert_eq!(h.state(1).total, 4);
        assert!(h.requests(1).is_empty());
    }

    /// The last [`KEPT`] requests are kept, the newest first; an offline
    /// one is kept, and changes nothing else.
    #[test]
    fn the_last_requests_are_kept() {
        let h = Health::default();
        for i in 0..(KEPT as i64 + 5) {
            h.note(1, 1, &format!("p{i}"), Event::Ok(Outcome::NotThere), i);
        }
        let r = h.requests(1);
        assert_eq!(r.len(), KEPT);
        assert_eq!(r[0].path, format!("p{}", KEPT + 4));
        assert_eq!(r[KEPT - 1].path, "p5");
        h.note(
            1,
            1,
            "q",
            Event::Offline(Outcome::Offline { status: 502 }),
            500,
        );
        assert_eq!(h.requests(1)[0].outcome, Outcome::Offline { status: 502 });
        assert_eq!(h.state(1).failures, 0);
        let long = "x".repeat(PATH_MAX + 10);
        h.note(1, 1, &long, Event::Ok(Outcome::Moved), 600);
        assert_eq!(h.requests(1)[0].path.chars().count(), PATH_MAX + 1);
    }
}
