// SPDX-License-Identifier: AGPL-3.0-only

//! The client address of the request being answered, as the server
//! took it (its `trusted_proxies` rule), carried from the request's
//! task into the blocking calls made for it ([`spawn_blocking`]): what
//! the server's audit rows keep. A job's or a scheduled run's work is
//! no request's, and has none: a task spawned on its own, or a thread,
//! carries nothing.

use std::cell::RefCell;
use std::future::Future;
use std::sync::Arc;

tokio::task_local! {
    static ADDR: Option<Arc<str>>;
}

thread_local! {
    static HERE: RefCell<Option<Arc<str>>> = const { RefCell::new(None) };
}

/// The address of the request whose work this is, if any: its task's,
/// or the one a blocking call made for it carries.
pub fn current() -> Option<Arc<str>> {
    ADDR.try_with(Clone::clone)
        .ok()
        .flatten()
        .or_else(|| HERE.with(|h| h.borrow().clone()))
}

/// Runs `f`, a request's answer, with its client address `addr`.
pub async fn scope<F: Future>(addr: Option<Arc<str>>, f: F) -> F::Output {
    ADDR.scope(addr, f).await
}

/// The address this thread carries until it is dropped
/// ([`carrying`]): then what it carried before.
pub struct Carrying(Option<Arc<str>>);

impl Drop for Carrying {
    fn drop(&mut self) {
        let was = self.0.take();
        HERE.with(|h| *h.borrow_mut() = was);
    }
}

/// This thread carries `addr` while what is returned lives: a blocking
/// call made for a request that kept its address apart.
pub fn carrying(addr: Option<Arc<str>>) -> Carrying {
    Carrying(HERE.with(|h| h.replace(addr)))
}

/// `f` carrying the address of the request it is made for, wherever it
/// runs.
pub fn carried<T>(f: impl FnOnce() -> T) -> impl FnOnce() -> T {
    let addr = current();
    move || {
        let _c = carrying(addr);
        f()
    }
}

/// [`tokio::task::spawn_blocking`], `f` carrying the request's address.
pub fn spawn_blocking<F, R>(f: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    tokio::task::spawn_blocking(carried(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blocking call made in a request's task carries its address; a
    /// task spawned from it, or a thread, does not; the pool's thread
    /// is left as it was.
    #[tokio::test]
    async fn client_address_goes_with_blocking_calls_alone() {
        let a: Arc<str> = Arc::from("192.0.2.7");
        let (inside, spawned, thread) = scope(Some(a), async {
            let inside = spawn_blocking(current).await.unwrap();
            let spawned = tokio::spawn(async { current() }).await.unwrap();
            let thread = spawn_blocking(|| std::thread::spawn(current).join().unwrap())
                .await
                .unwrap();
            (inside, spawned, thread)
        })
        .await;
        assert_eq!(inside.as_deref(), Some("192.0.2.7"));
        assert_eq!((spawned, thread), (None, None));
        assert_eq!(spawn_blocking(current).await.unwrap(), None);
        assert_eq!(current(), None);
    }
}
