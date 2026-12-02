// SPDX-License-Identifier: AGPL-3.0-only

//! The fetch coordinator: what proxies ask their upstreams
//! ([`pkgpod_proto::fetch`]: what they want and are answered), each
//! fetch a task of its own, no request's, which requests only follow.
//! It holds those tasks, and stops them as the server stops: none is
//! started after, and those running are aborted, so that what they
//! fetched is not kept half done.

use std::future::Future;
use std::sync::{Mutex, MutexGuard};

use tokio::task::JoinSet;

/// The server's one fetch coordinator ([`crate::App::fetch`]).
#[derive(Default)]
pub struct Coordinator {
    tasks: Mutex<Tasks>,
}

/// The coordinator's tasks.
#[derive(Default)]
struct Tasks {
    /// The server is stopping: no task starts.
    stopping: bool,
    /// The tasks running, and those ended since the last start.
    set: JoinSet<()>,
}

impl Tasks {
    /// Lets go of the tasks that ended.
    fn reap(&mut self) {
        while let Some(r) = self.set.try_join_next() {
            if let Err(e) = r
                && e.is_panic()
            {
                tracing::error!("a fetch panicked: {e}");
            }
        }
    }
}

impl Coordinator {
    /// A coordinator with no task. It starts none: a server's commands
    /// that do not serve (`pkgpod admin`) open one without a runtime.
    pub fn new() -> Coordinator {
        Coordinator::default()
    }

    fn tasks(&self) -> MutexGuard<'_, Tasks> {
        self.tasks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `task` as one of the coordinator's own, on the runtime it
    /// is called in: a request that started it and leaves does not end
    /// it; only it, or the server stopping, does. False, and not run,
    /// once the server is stopping.
    pub fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) -> bool {
        let mut t = self.tasks();
        if t.stopping {
            return false;
        }
        t.reap();
        t.set.spawn(task);
        true
    }

    /// Stops as the server stops: no task starts any more, and those
    /// running are aborted, what they hold dropped (a file being
    /// fetched is removed, nothing is kept); returns once they ended.
    /// Again, nothing more to do.
    pub async fn shutdown(&self) {
        let mut set = {
            let mut t = self.tasks();
            t.stopping = true;
            std::mem::take(&mut t.set)
        };
        set.shutdown().await;
    }

    /// How many tasks run.
    #[cfg(test)]
    fn running(&self) -> usize {
        let mut t = self.tasks();
        t.reap();
        t.set.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    /// Sets its flag as it is dropped.
    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Waits, up to a second, for `c` to run no task.
    async fn idle(c: &Coordinator) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while c.running() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a task that ended is still running");
    }

    /// A task outlives what started it, and once it ends it is not held.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetch_a_task_runs_on_its_own_and_ends() {
        let c = Coordinator::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        // Started by a request that is gone by the time it runs on.
        let asked = async {
            assert!(c.spawn(async move {
                tokio::task::yield_now().await;
                let _ = tx.send(7);
            }));
        };
        asked.await;
        assert_eq!(rx.await.unwrap(), 7);
        idle(&c).await;
        // Many, at once: each ends and is let go.
        let n = Arc::new(AtomicUsize::new(0));
        for _ in 0..100 {
            let n = n.clone();
            assert!(c.spawn(async move {
                n.fetch_add(1, Ordering::SeqCst);
            }));
        }
        idle(&c).await;
        assert_eq!(n.load(Ordering::SeqCst), 100);
        // One that panics is let go too.
        assert!(c.spawn(async { panic!("hello") }));
        idle(&c).await;
    }

    /// Stopping aborts the tasks running, dropping what they hold, and
    /// returns once they ended; no task starts after.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetch_shutdown_aborts_the_tasks_and_starts_none() {
        let c = Coordinator::new();
        let held: Vec<_> = (0..3).map(|_| Arc::new(AtomicBool::new(false))).collect();
        let (tx, mut rx) = tokio::sync::mpsc::channel(3);
        for h in &held {
            let (h, tx) = (Dropped(h.clone()), tx.clone());
            assert!(c.spawn(async move {
                let _h = h;
                tx.send(()).await.unwrap();
                std::future::pending::<()>().await
            }));
        }
        for _ in 0..3 {
            rx.recv().await.unwrap();
        }
        assert_eq!(c.running(), 3);
        c.shutdown().await;
        assert!(held.iter().all(|h| h.load(Ordering::SeqCst)));
        assert_eq!(c.running(), 0);
        let ran = Arc::new(AtomicBool::new(false));
        let r = ran.clone();
        assert!(!c.spawn(async move { r.store(true, Ordering::SeqCst) }));
        tokio::task::yield_now().await;
        assert!(!ran.load(Ordering::SeqCst));
        assert_eq!(c.running(), 0);
        // Again: nothing more to do.
        c.shutdown().await;
        assert_eq!(c.running(), 0);
    }

    /// The server opens its coordinator without a runtime (`pkgpod
    /// admin` does), and stops it with none running.
    #[test]
    fn fetch_coordinator_opens_without_a_runtime() {
        let d = tempfile::tempdir().unwrap();
        let app = crate::App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(app.fetch.running(), 0);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(app.fetch.shutdown());
        assert!(!rt.block_on(async { app.fetch.spawn(async {}) }));
    }
}
