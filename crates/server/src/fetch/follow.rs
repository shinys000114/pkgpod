// SPDX-License-Identifier: AGPL-3.0-only

//! A flight's followers: its spool read as it is written, up to what
//! is held back, the rest once the flight ended with it whole (kept, or
//! not for a newer row or another upstream), or, for a follower that
//! sends it on ([`Ends::Checked`]), once it is checked whole, as it is
//! stored; an error where it ended otherwise, or where the source it
//! followed failed and the flight asks a fallback ([`Broken`], which
//! says why), never a clean end. A range ends once its bytes are read:
//! one that ends before what is held back, before the file is checked
//! whole.

use std::os::unix::fs::FileExt;
use std::sync::Arc;

use axum::body::Bytes;
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use pkgpod_proto::fetch::{Fault, Follow};
use pkgpod_proto::rules::Failure;
use tokio::sync::watch;

use super::flight::{End, Progress};
use super::{Broken, Ends, Sub};

/// Bytes read at once.
const READ: u64 = 256 << 10;

/// A request's following of a file's flight, and its spool: that of
/// the flight's attempt `attempt` (see [`super::flight::Progress`]),
/// to the end `ends` says.
pub(super) struct Reader {
    sub: Sub,
    spool: Arc<std::fs::File>,
    attempt: u32,
    ends: Ends,
}

impl Reader {
    pub(super) fn new(sub: Sub, spool: Arc<std::fs::File>, attempt: u32, ends: Ends) -> Reader {
        Reader {
            sub,
            spool,
            attempt,
            ends,
        }
    }
}

impl Follow for Reader {
    fn read(
        self: Box<Self>,
        start: u64,
        end: Option<u64>,
    ) -> BoxStream<'static, std::io::Result<Bytes>> {
        let rx = self.sub.flight.subscribe();
        let at = At {
            reader: *self,
            rx,
            pos: start,
            stop: end.map(|e| e.saturating_add(1)),
            done: false,
        };
        futures_util::stream::unfold(at, next).boxed()
    }
}

/// Where a follower is.
struct At {
    reader: Reader,
    rx: watch::Receiver<Progress>,
    pos: u64,
    /// Where it stops (exclusive).
    stop: Option<u64>,
    done: bool,
}

/// What a follower may read now.
enum May {
    /// Up to here, more to come.
    Some(u64),
    /// Up to here, the end.
    All(u64),
    /// Nothing more: the flight ended without it whole, as it says.
    Broken(Option<Fault>),
}

/// The error a follower ends with where its flight failed: [`Broken`],
/// which says why.
fn broken(why: Fault) -> std::io::Error {
    std::io::Error::other(Broken(why))
}

async fn next(mut at: At) -> Option<(std::io::Result<Bytes>, At)> {
    loop {
        if at.done || at.stop.is_some_and(|s| at.pos >= s) {
            return None;
        }
        let may = {
            let p = at.rx.borrow_and_update();
            match &p.end {
                // Its source failed, and another is asked.
                _ if p.attempt != at.reader.attempt => May::Broken(p.lost.clone()),
                // Whole and right, being stored: its end, whatever the
                // store does after.
                _ if p.checked && at.reader.ends == Ends::Checked => May::All(p.written),
                None => May::Some(p.verified),
                Some(End::Kept(_) | End::Newer | End::Changed) => May::All(p.written),
                Some(End::Failed(f)) => May::Broken(Some(f.clone())),
                Some(_) => May::Broken(None),
            }
        };
        let upto = match may {
            May::Broken(why) => {
                at.done = true;
                let why = why.unwrap_or_else(|| {
                    Fault::Upstream(Failure::Unanswered, "not fetched whole".into())
                });
                return Some((Err(broken(why)), at));
            }
            May::Some(n) | May::All(n) => at.stop.map_or(n, |s| s.min(n)),
        };
        if at.pos < upto {
            let n = (upto - at.pos).min(READ) as usize;
            let (spool, pos) = (at.reader.spool.clone(), at.pos);
            let read = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; n];
                spool.read_exact_at(&mut buf, pos).map(|()| buf)
            })
            .await;
            return match read {
                Ok(Ok(buf)) => {
                    at.pos += n as u64;
                    Some((Ok(Bytes::from(buf)), at))
                }
                Ok(Err(e)) => {
                    at.done = true;
                    Some((Err(e), at))
                }
                Err(e) => {
                    at.done = true;
                    Some((Err(std::io::Error::other(e)), at))
                }
            };
        }
        if matches!(may, May::All(_)) {
            return None;
        }
        if at.rx.changed().await.is_err() {
            at.done = true;
            return Some((Err(broken(super::stopping())), at));
        }
    }
}

/// The body of a HEAD's answer: none.
pub(super) struct Nothing;

impl Follow for Nothing {
    fn read(self: Box<Self>, _: u64, _: Option<u64>) -> BoxStream<'static, std::io::Result<Bytes>> {
        futures_util::stream::empty().boxed()
    }
}
