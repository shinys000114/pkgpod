// SPDX-License-Identifier: AGPL-3.0-only

//! The places of a costly kind of request (a search of packages' files,
//! an export), shared by every caller: so many run at once, and one
//! client holds half of them at most, so that one client asking again
//! and again keeps no other at 503. A client is a caller who logged in,
//! by its name; every caller who did not is one client together (their
//! addresses are not known behind a proxy). One more is answered 503
//! with `Retry-After` at once ([`busy`]).

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;

use crate::auth::Caller;

/// The places of one kind of request, and who holds them.
pub(crate) struct Places {
    held: Mutex<BTreeMap<String, usize>>,
}

/// A place held, given back as it is dropped (as the request's work
/// ends, past a client that left).
pub(crate) struct Place<'a> {
    of: &'a Places,
    client: String,
}

/// The client a caller is for [`Places`]: its name once logged in;
/// every caller who did not is the same one.
fn client(c: &Caller) -> String {
    if c.is_anonymous() {
        String::new()
    } else {
        format!("u:{}", c.name())
    }
}

impl Places {
    pub(crate) const fn new() -> Places {
        Places {
            held: Mutex::new(BTreeMap::new()),
        }
    }

    fn map(&self) -> MutexGuard<'_, BTreeMap<String, usize>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A place for caller `c` among `max`, where one is free and its
    /// client holds fewer than half of them (one at least).
    pub(crate) fn take(&self, c: &Caller, max: usize) -> Option<Place<'_>> {
        let client = client(c);
        let mut m = self.map();
        let all: usize = m.values().sum();
        let mine = m.get(&client).copied().unwrap_or(0);
        if all >= max || mine >= (max / 2).max(1) {
            return None;
        }
        m.insert(client.clone(), mine + 1);
        Some(Place { of: self, client })
    }

    /// The places held now.
    #[cfg(test)]
    fn held(&self) -> usize {
        self.map().values().sum()
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut m = self.of.map();
        if let Some(n) = m.get_mut(&self.client) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.client);
            }
        }
    }
}

/// The answer to one past the places: 503, `words` why, asked to come
/// back after `retry` seconds; never kept by a cache.
pub(crate) fn busy(words: &str, retry: &'static str) -> Response {
    let st = StatusCode::SERVICE_UNAVAILABLE;
    let mut r = crate::envelope::shed(st, crate::envelope::code_of(st), words);
    let h = r.headers_mut();
    h.insert(header::RETRY_AFTER, HeaderValue::from_static(retry));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::User;

    fn user(name: &str) -> Caller {
        Caller {
            user: Some(User {
                id: 1,
                name: name.into(),
                admin: false,
                disabled: false,
                created: 0,
            }),
            scope: None,
        }
    }

    /// One client holds half the places at most: every caller who did
    /// not log in is one, a user another; one given back is taken again.
    #[test]
    fn contents_and_export_places_one_client_holds_half_at_most() {
        static P: Places = Places::new();
        let (anon, alice, bob) = (Caller::anonymous(), user("alice"), user("bob"));
        let a1 = P.take(&anon, 4).expect("a place");
        let a2 = P.take(&anon, 4).expect("a second");
        assert!(P.take(&anon, 4).is_none(), "half of four");
        let b1 = P.take(&alice, 4).expect("left for alice");
        let _b2 = P.take(&alice, 4).expect("a second");
        assert!(P.take(&bob, 4).is_none(), "all four held");
        drop(a1);
        let _c = P.take(&bob, 4).expect("one given back");
        assert!(P.take(&anon, 4).is_none());
        drop((a2, b1));
        assert_eq!(P.held(), 2);
        // Of two, one each; of one, the one.
        static Q: Places = Places::new();
        let q = Q.take(&anon, 2).unwrap();
        assert!(Q.take(&anon, 2).is_none());
        let _r = Q.take(&alice, 2).unwrap();
        assert!(Q.take(&bob, 2).is_none());
        drop(q);
        static R: Places = Places::new();
        let _one = R.take(&alice, 1).unwrap();
        assert!(R.take(&bob, 1).is_none());
    }
}
