// SPDX-License-Identifier: AGPL-3.0-only
//! Admission control at refresh boundaries. An active commit is never
//! interrupted by a new observation.
use serde::Serialize;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering::Relaxed},
};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(super) struct Sample {
    header_ms: u64,
    requests: u64,
    transfers: u64,
    bytes_per_second: u64,
    storage_ms: u64,
    writer_wait_ms: u64,
    runnable: u64,
    oldest_seconds: u64,
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Status {
    #[serde(flatten)]
    sample: Sample,
    busy_samples: u32,
    pub limit: u32,
    pub constrained: bool,
    pub mirror_bps: u64,
    pub proxy_bps: u64,
}

impl Default for Status {
    fn default() -> Self {
        Self {
            sample: Sample::default(),
            busy_samples: 0,
            limit: 32,
            constrained: false,
            mirror_bps: 0,
            proxy_bps: 0,
        }
    }
}

impl Status {
    // A single sample should slow a refresh before it reaches the point
    // where the scheduler defers low-priority work.
    fn adjust(&mut self, recent: bool, peak: bool, adaptive: bool) {
        let active = recent || self.sample.transfers > 0 || self.sample.requests >= 4;
        if peak || self.sample.requests >= 16 || self.sample.transfers >= 8 {
            self.limit = 1;
            self.constrained = true;
        } else if active || self.busy_samples > 0 {
            self.limit = self.limit.min(4);
        }
        if adaptive {
            let (mirror, proxy) = if self.constrained {
                (8, 32)
            } else if active || self.busy_samples > 0 {
                (16, 64)
            } else {
                (64, 0)
            };
            self.mirror_bps = mirror << 20;
            self.proxy_bps = proxy << 20;
        }
    }

    fn observe(&mut self, s: Sample) {
        self.sample = s;
        let overloaded = s.requests >= 16
            || s.transfers >= 8
            || s.header_ms >= 500
            || s.writer_wait_ms >= 100
            || s.storage_ms >= 100;
        if overloaded {
            self.busy_samples = self.busy_samples.saturating_add(1);
            if self.busy_samples >= 2 {
                self.limit = 1;
                self.constrained = true;
            }
        } else {
            self.busy_samples = 0;
            self.constrained = false;
            self.limit = (self.limit * 2).min(32);
        }
    }
}

#[derive(Default)]
pub(crate) struct Load {
    requests: AtomicU64,
    transfers: AtomicU64,
    bytes: AtomicU64,
    header_ms: AtomicU64,
    state: Mutex<Status>,
    last_transfer: Mutex<Option<Instant>>,
    last_peak: Mutex<Option<Instant>>,
    fixed_bandwidth: bool,
    mirror: Clock,
    proxy: Clock,
}

// Reserve small quanta across concurrent streams without holding a lock
// during sleep. Allow two milliseconds of credit to batch tiny HTTP frames.
#[derive(Default)]
struct Clock(Mutex<Option<Instant>>);

impl Clock {
    fn reserve(&self, now: Instant, size: usize, rate: u64) -> Instant {
        let mut clock = self.0.lock().unwrap();
        let cost = Duration::from_nanos((size as u64 * 1_000_000_000).div_ceil(rate));
        let end = now.max(clock.unwrap_or(now)) + cost;
        *clock = Some(end);
        end.checked_sub(Duration::from_millis(2))
            .unwrap_or(now)
            .max(now)
    }
}

pub(super) struct Transfer(Arc<Load>);
impl Transfer {
    pub(super) fn count(&self, size: usize) {
        self.0.bytes.fetch_add(size as u64, Relaxed);
    }
}
impl Drop for Transfer {
    fn drop(&mut self) {
        *self.0.last_transfer.lock().unwrap() = Some(Instant::now());
        self.0.transfers.fetch_sub(1, Relaxed);
    }
}

pub(super) struct Request<'a>(&'a Load, Instant);
impl Drop for Request<'_> {
    fn drop(&mut self) {
        self.0.requests.fetch_sub(1, Relaxed);
    }
}
impl Request<'_> {
    pub(super) fn headers(self) {
        self.0
            .header_ms
            .fetch_max(self.1.elapsed().as_millis() as u64, Relaxed);
    }
}

impl Load {
    pub(super) fn with_adaptive(enabled: bool) -> Self {
        Self {
            fixed_bandwidth: !enabled,
            ..Default::default()
        }
    }

    pub(super) fn request(&self) -> Request<'_> {
        if self.requests.fetch_add(1, Relaxed) + 1 >= 16 {
            *self.last_peak.lock().unwrap() = Some(Instant::now());
        }
        Request(self, Instant::now())
    }

    pub(super) fn transfer(self: &Arc<Self>) -> Transfer {
        if self.transfers.fetch_add(1, Relaxed) + 1 >= 8 {
            *self.last_peak.lock().unwrap() = Some(Instant::now());
        }
        Transfer(self.clone())
    }

    pub(super) fn status(&self) -> Status {
        let mut status = *self.state.lock().unwrap();
        status.sample.transfers = self.transfers.load(Relaxed);
        status.sample.requests = self.requests.load(Relaxed);
        let recent = |sample: &Mutex<Option<Instant>>| {
            sample
                .lock()
                .unwrap()
                .is_some_and(|t| t.elapsed() < Duration::from_secs(5))
        };
        status.adjust(
            recent(&self.last_transfer),
            recent(&self.last_peak),
            !self.fixed_bandwidth,
        );
        status
    }

    pub(super) fn deadline(&self, mirror: bool, size: usize, start: Instant) -> Option<Instant> {
        let status = self.status();
        let (clock, rate) = if mirror {
            (&self.mirror, status.mirror_bps)
        } else {
            (&self.proxy, status.proxy_bps)
        };
        (rate > 0).then(|| clock.reserve(start, size, rate))
    }

    pub(super) async fn monitor(
        self: Arc<Self>,
        db: pkgpod_sqlite::Database,
        store: pkgpod_storage::Store,
    ) {
        let mut start = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let catalog = db.clone();
            let Ok(Ok((runnable, oldest_seconds))) =
                tokio::task::spawn_blocking(move || catalog.runnable_syncs()).await
            else {
                continue;
            };
            let elapsed = start.elapsed().as_secs_f64();
            start = Instant::now();
            let sample = Sample {
                requests: self.requests.load(Relaxed),
                transfers: self.transfers.load(Relaxed),
                header_ms: self.header_ms.swap(0, Relaxed),
                bytes_per_second: (self.bytes.swap(0, Relaxed) as f64 / elapsed) as u64,
                storage_ms: store.take_io_ms(),
                writer_wait_ms: db.take_writer_wait_ms(),
                runnable,
                oldest_seconds,
            };
            self.state.lock().unwrap().observe(sample);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sustained_pressure_and_gradual_recovery() {
        let mut state = Status::default();
        let high = Sample {
            header_ms: 550,
            ..Sample::default()
        };
        state.observe(high);
        assert_eq!(state.limit, 32);
        state.observe(Sample::default());
        state.observe(Sample {
            writer_wait_ms: 101,
            ..Sample::default()
        });
        assert_eq!(state.limit, 32);
        state.observe(Sample {
            storage_ms: 151,
            ..Sample::default()
        });
        assert!(state.constrained);
        assert_eq!(state.limit, 1);
        for limit in [2, 4, 8, 16, 32, 32] {
            state.observe(Sample::default());
            assert!(!state.constrained);
            assert_eq!(state.limit, limit);
        }
    }

    #[test]
    fn shared_clocks_keep_proxy_and_sync_separate() {
        let load = Arc::new(Load::default());
        let now = Instant::now();
        assert_eq!(load.deadline(false, 65536, now), None);
        let _active = load.transfer();
        for n in 1..=16 {
            let end = load.deadline(true, 65536, now).unwrap();
            assert_eq!(
                end.duration_since(now),
                Duration::from_nanos(n * 3906250) - Duration::from_millis(2)
            );
        }
        assert_eq!(load.deadline(false, 65536, now), Some(now));
    }

    #[test]
    fn cancelled_bodies_release_accounting() {
        let load = Arc::new(Load::default());
        let pending = load.request();
        let active = (0..8).map(|_| load.transfer()).collect::<Vec<_>>();
        active[0].count(31);
        assert!(load.status().constrained);
        assert_eq!(load.status().mirror_bps, 8 << 20);
        drop(pending);
        drop(active);
        assert_eq!(load.status().sample.transfers, 0);
        assert!(load.status().constrained);
        *load.last_peak.lock().unwrap() = None;
        assert_eq!(load.status().limit, 4);
        assert_eq!(load.status().proxy_bps, 64 << 20);
        *load.last_transfer.lock().unwrap() = None;
        assert_eq!(load.status().limit, 32);
        assert_eq!(load.status().proxy_bps, 0);
        assert_eq!(load.status().sample.requests, 0);
        assert_eq!(load.bytes.load(Relaxed), 31);
    }
}
