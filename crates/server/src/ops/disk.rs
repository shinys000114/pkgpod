// SPDX-License-Identifier: AGPL-3.0-only

//! How full the disks the server writes to are: each filesystem that
//! holds an online storage or the data directory, read as the server
//! starts, every 30 s ([`watch`]), at once when the server answers 507
//! (a write that failed for want of room; at most once a second,
//! [`answered`]) and when the thresholds or the storages change
//! ([`Disks::sample`]). Paths on one filesystem (statvfs's `f_fsid`)
//! share one reading. A storage offline is not read: its directory is
//! not its disk (an empty mount point is on the disk below it).
//!
//! Used is `1 - f_bavail/f_blocks` in whole percent, rounded down: the
//! blocks kept for root count as used. A filesystem is ok, warn (used
//! at or past `disk_warn_percent`) or refuse (at or past
//! `disk_refuse_percent`), 0 turning either off. Each storage's reading
//! is in the engine's storage list (`GET /api/v1/storages`), and the
//! Health section of the console's Server page has one figure per
//! filesystem; whether new bytes may go to a storage is
//! [`Disks::takes`]'s to say. Each change of a filesystem's state is
//! told once: a line in the log, an audit row (`disk`, of the server)
//! and the webhook event `server`
//! ([`crate::ops::webhooks::Alert::Disk`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
pub use pkgpod_engine::DiskState;

use crate::ops::settings;
use crate::{App, Error, Result};

/// How often every filesystem is read.
pub const EVERY: Duration = Duration::from_secs(30);

/// The least time between two readings a 507 asks for.
const GAP: Duration = Duration::from_secs(1);

/// What statvfs says of the filesystem a path is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    /// The filesystem's id (`f_fsid`; the path's `st_dev` where that is
    /// 0): paths of one id share their room.
    pub id: u64,
    /// Its blocks (`f_blocks`), and those free to the server
    /// (`f_bavail`), of `frsize` bytes each.
    pub blocks: u64,
    pub avail: u64,
    pub frsize: u64,
}

/// Reads the filesystem a path is on: [`statvfs`], or a test's own.
pub type Reader = Arc<dyn Fn(&Path) -> std::io::Result<Stat> + Send + Sync>;

/// statvfs(2) of the filesystem `p` is on.
pub fn statvfs(p: &Path) -> std::io::Result<Stat> {
    let st = rustix::fs::statvfs(p)?;
    let id = match st.f_fsid {
        0 => rustix::fs::stat(p)?.st_dev,
        id => id,
    };
    Ok(Stat {
        id,
        blocks: st.f_blocks,
        avail: st.f_bavail,
        frsize: st.f_frsize,
    })
}

/// One filesystem, as last read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fs {
    /// Its id ([`Stat::id`]).
    pub id: u64,
    /// The online storages on it, by name.
    pub storages: Vec<String>,
    /// Whether the data directory is on it.
    pub data_dir: bool,
    /// Its size, and the bytes free to the server.
    pub size: u64,
    pub free: u64,
    /// Percent used, rounded down.
    pub used: u8,
    pub state: DiskState,
}

impl Fs {
    /// Filesystem `st` as thresholds `warn` and `refuse` find it (0:
    /// off), nothing on it yet.
    fn of(st: Stat, warn: u8, refuse: u8) -> Fs {
        let blocks = u128::from(st.blocks);
        let taken = blocks - u128::from(st.avail).min(blocks);
        // blocks > 0: read so only.
        let used = u8::try_from(taken * 100 / blocks).unwrap_or(100);
        let past = |limit: u8| limit > 0 && used >= limit;
        Fs {
            id: st.id,
            storages: Vec::new(),
            data_dir: false,
            size: st.blocks.saturating_mul(st.frsize),
            free: st.avail.saturating_mul(st.frsize),
            used,
            state: if past(refuse) {
                DiskState::Refuse
            } else if past(warn) {
                DiskState::Warn
            } else {
                DiskState::Ok
            },
        }
    }

    /// What is on it, in words: `storage main and the data directory`,
    /// `storages big, slow`, `the data directory`.
    pub fn names(&self) -> String {
        let mut s = match self.storages.as_slice() {
            [] => String::new(),
            [one] => format!("storage {one}"),
            many => format!("storages {}", many.join(", ")),
        };
        if self.data_dir {
            s.push_str(if s.is_empty() { "" } else { " and " });
            s.push_str("the data directory");
        }
        s
    }
}

/// Every filesystem as last read, and the thresholds it was read by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reading {
    /// `disk_warn_percent` and `disk_refuse_percent` (0: off).
    pub warn: u8,
    pub refuse: u8,
    /// Those read, the data directory's first.
    pub fs: Vec<Fs>,
}

/// The disks as last read, and what reads them.
pub struct Disks {
    read: RwLock<Reader>,
    last: RwLock<Reading>,
    /// Held through a reading: one at a time, so that the one stored
    /// last read the thresholds last.
    reading: Mutex<()>,
    /// Asks [`watch`] for a reading at once ([`Disks::kick`]).
    wake: tokio::sync::Notify,
}

impl Default for Disks {
    fn default() -> Disks {
        Disks {
            read: RwLock::new(Arc::new(statvfs)),
            last: RwLock::new(Reading::default()),
            reading: Mutex::new(()),
            wake: tokio::sync::Notify::new(),
        }
    }
}

impl Disks {
    /// Reads every filesystem now: keeps the reading, gives each storage
    /// its filesystem's to the engine, tells of each filesystem whose
    /// state changed (`told`), and returns it. Blocking.
    pub fn sample(&self, app: &App) -> Reading {
        let _one = self.reading.lock().unwrap_or_else(|e| e.into_inner());
        let storages = match app.engine.storages() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("disks: the storages could not be read: {e}");
                return self.reading();
            }
        };
        let count = |s: &settings::Setting| u8::try_from(s.count(&app.db)).unwrap_or(0);
        let (warn, refuse) = (
            count(&settings::DISK_WARN_PERCENT),
            count(&settings::DISK_REFUSE_PERCENT),
        );
        let read = self.read.read().unwrap_or_else(|e| e.into_inner()).clone();
        let online = storages
            .into_iter()
            .filter(|(name, _)| app.engine.offline(name).is_none());
        let now = measure(&*read, &app.cfg.data_dir, online, warn, refuse);
        let mut each = BTreeMap::new();
        for f in &now.fs {
            for s in &f.storages {
                let d = pkgpod_engine::Disk {
                    used: f.used,
                    free: f.free,
                    state: f.state,
                };
                each.insert(s.clone(), d);
            }
        }
        app.engine.set_disks(each);
        let before = std::mem::replace(
            &mut *self.last.write().unwrap_or_else(|e| e.into_inner()),
            now.clone(),
        );
        for (f, said) in changes(&before, &now) {
            told(app, f, &said);
        }
        now
    }

    /// Every filesystem as last read.
    pub fn reading(&self) -> Reading {
        self.last.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Whether new bytes may go to storage `storage`: refused
    /// ([`Error::Full`]) while its filesystem, or the data directory's,
    /// was last read at or past `disk_refuse_percent`.
    pub fn takes(&self, storage: &str) -> Result<()> {
        let r = self.last.read().unwrap_or_else(|e| e.into_inner());
        let full = |f: &Fs, what: String| Error::Full {
            what,
            used: f.used,
            limit: r.refuse,
        };
        let refused = |f: &&Fs| f.state == DiskState::Refuse;
        if let Some(f) =
            r.fs.iter()
                .filter(refused)
                .find(|f| f.storages.iter().any(|s| s == storage))
        {
            return Err(full(f, format!("storage {storage}")));
        }
        match r.fs.iter().filter(refused).find(|f| f.data_dir) {
            Some(f) => Err(full(f, "the data directory".into())),
            None => Ok(()),
        }
    }

    /// Whether a filesystem was last read in refuse: some new bytes are
    /// refused ([`Disks::takes`]).
    pub fn refusing(&self) -> bool {
        let r = self.last.read().unwrap_or_else(|e| e.into_inner());
        r.fs.iter().any(|f| f.state == DiskState::Refuse)
    }

    /// Asks [`watch`] to read every filesystem at once (or a second
    /// after its last reading).
    pub fn kick(&self) {
        self.wake.notify_one();
    }

    /// Reads filesystems with `read` from now on, in place of statvfs.
    #[cfg(test)]
    pub(crate) fn set_reader(&self, read: Reader) {
        *self.read.write().unwrap_or_else(|e| e.into_inner()) = read;
    }
}

/// Reads the filesystems of the data directory `data_dir` and of the
/// `storages` given (name, directory: those online) with `read`, by
/// thresholds `warn` and `refuse` (0: off): paths of one filesystem
/// share one reading, the data directory's first. A path that cannot
/// be read is left out. Only reads: neither kept nor told.
pub fn measure(
    read: &(dyn Fn(&Path) -> std::io::Result<Stat> + Send + Sync),
    data_dir: &Path,
    storages: impl IntoIterator<Item = (String, PathBuf)>,
    warn: u8,
    refuse: u8,
) -> Reading {
    let mut paths: Vec<(Option<String>, PathBuf)> = vec![(None, data_dir.to_path_buf())];
    paths.extend(storages.into_iter().map(|(n, p)| (Some(n), p)));
    let mut fs: Vec<Fs> = Vec::new();
    for (name, path) in paths {
        let st = match read(&path) {
            Ok(st) if st.blocks > 0 => st,
            Ok(_) => continue,
            Err(e) => {
                tracing::debug!("disks: {}: {e}", path.display());
                continue;
            }
        };
        let i = match fs.iter().position(|f| f.id == st.id) {
            Some(i) => i,
            None => {
                fs.push(Fs::of(st, warn, refuse));
                fs.len() - 1
            }
        };
        match name {
            Some(n) => fs[i].storages.push(n),
            None => fs[i].data_dir = true,
        }
    }
    Reading { warn, refuse, fs }
}

/// Each filesystem whose state is not what it was (one not read before
/// was ok), with what is said of it: `disk of storage main and the data
/// directory: 96% used, at or past disk_refuse_percent (95%)`.
fn changes<'a>(before: &Reading, now: &'a Reading) -> Vec<(&'a Fs, String)> {
    let mut out = Vec::new();
    for f in &now.fs {
        let was = before
            .fs
            .iter()
            .find(|b| b.id == f.id)
            .map_or(DiskState::Ok, |b| b.state);
        if was == f.state {
            continue;
        }
        let (names, used) = (f.names(), f.used);
        let said = match f.state {
            DiskState::Ok => format!("disk of {names}: {used}% used, ok again"),
            DiskState::Warn => format!(
                "disk of {names}: {used}% used, at or past disk_warn_percent ({}%)",
                now.warn
            ),
            DiskState::Refuse => format!(
                "disk of {names}: {used}% used, at or past disk_refuse_percent ({}%)",
                now.refuse
            ),
        };
        out.push((f, said));
    }
    out
}

/// Tells that filesystem `f`'s state changed, as `said` says: one line
/// in the log (a warning, an error at refuse), an audit row of the
/// server (`disk`, by `server`) and the webhook event `server` (the
/// same state of a filesystem again once a day at most). Neither
/// failing stops the other.
fn told(app: &App, f: &Fs, said: &str) {
    match f.state {
        DiskState::Ok => tracing::info!("{said}"),
        DiskState::Warn => tracing::warn!("{said}"),
        DiskState::Refuse => tracing::error!("{said}"),
    }
    app.auth.audit("server", "disk", "", said);
    let names = f.names();
    let alert = crate::ops::webhooks::Alert::Disk {
        of: &names,
        state: f.state,
    };
    if let Err(e) = crate::ops::webhooks::server_event(app, alert, said) {
        tracing::warn!("webhooks: event server not queued ({said}): {e}");
    }
}

/// Reads every filesystem every [`EVERY`], and when kicked
/// ([`Disks::kick`]), at most once a second; the first reading is the
/// caller's.
pub fn watch(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last = tokio::time::Instant::now();
        loop {
            let kicked = tokio::select! {
                _ = tokio::time::sleep_until(last + EVERY) => false,
                _ = app.disk.wake.notified() => true,
            };
            if kicked {
                tokio::time::sleep_until(last + GAP).await;
            }
            let a = app.clone();
            let _ = tokio::task::spawn_blocking(move || a.disk.sample(&a)).await;
            last = tokio::time::Instant::now();
        }
    })
}

/// An answer of either listener: a 507 (a write that failed for want of
/// room, or one refused as its disk is full) has the disks read again
/// at once; not one that refused for a quota ([`crate::ops::quota`]),
/// which says nothing of the disks.
pub async fn answered(State(app): State<Arc<App>>, r: Response) -> Response {
    if r.status() == StatusCode::INSUFFICIENT_STORAGE
        && r.extensions().get::<crate::ops::quota::Refused>().is_none()
    {
        app.disk.kick();
    }
    r
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A test's filesystems: the data directory's (`main` on it) of id 1,
    /// any other of id 2; each has 1000 blocks of 4096 bytes, and the
    /// blocks free to the server `avail` says (data's, other's).
    pub(crate) fn fake(app: &App) -> Arc<Mutex<(u64, u64)>> {
        let avail = Arc::new(Mutex::new((500, 500)));
        let data = app.cfg.data_dir.clone();
        let a = avail.clone();
        app.disk.set_reader(Arc::new(move |p: &Path| {
            let (d, o) = *a.lock().unwrap();
            let (id, avail) = if p.starts_with(&data) { (1, d) } else { (2, o) };
            Ok(Stat {
                id,
                blocks: 1000,
                avail,
                frsize: 4096,
            })
        }));
        avail
    }

    fn set(app: &App, name: &str, v: &str) {
        crate::auth::keys::set_setting(&app.db, name, Some(v)).unwrap();
    }

    /// The storages' readings as the engine lists them: (name, used,
    /// state).
    fn listed(app: &App) -> Vec<(String, Option<u8>, Option<DiskState>)> {
        let all = app.engine.storage_list().unwrap();
        all.into_iter().map(|s| (s.name, s.used, s.state)).collect()
    }

    /// Storages on one filesystem share its reading with the data
    /// directory's; used is 1 - f_bavail/f_blocks rounded down; each
    /// threshold holds from its percent on, 0 turning it off; the
    /// engine lists each storage's, an offline one's none.
    #[test]
    fn disk_readings_follow_the_thresholds() {
        let (d, app) = crate::serving::proxy::tests::app();
        let avail = fake(&app);
        app.engine
            .set_storage("big", &d.path().join("big"), false)
            .unwrap();
        app.engine
            .set_storage("gone", &d.path().join("gone"), false)
            .unwrap();
        std::fs::remove_file(d.path().join("gone").join(pkgpod_engine::MARK)).unwrap();
        app.engine.check_storages().unwrap();
        assert_eq!(app.disk.reading(), Reading::default());

        let r = app.disk.sample(&app);
        assert_eq!((r.warn, r.refuse), (85, 95));
        let got: Vec<(u64, String, u8)> = r.fs.iter().map(|f| (f.id, f.names(), f.used)).collect();
        let want = [
            (1, "storage main and the data directory".to_string(), 50),
            (2, "storage big".to_string(), 50),
        ];
        assert_eq!(got, want);
        assert_eq!((r.fs[0].size, r.fs[0].free), (4_096_000, 2_048_000));
        let ok = |n: &str, u| (n.to_string(), Some(u), Some(DiskState::Ok));
        let none = ("gone".to_string(), None, None);
        assert_eq!(listed(&app), [ok("big", 50), none.clone(), ok("main", 50)]);
        let main = app.engine.storage_list().unwrap().remove(2);
        assert_eq!(
            (main.free, main.state),
            (Some(2_048_000), Some(DiskState::Ok))
        );

        // 851 of 1000 blocks taken is 85.1%: 85, warned of; 950 is 95,
        // refused; the blocks free to the server alone count.
        *avail.lock().unwrap() = (149, 50);
        app.disk.sample(&app);
        let state = |n: &str| app.engine.disk(n).map(|d| (d.used, d.state));
        assert_eq!(state("main"), Some((85, DiskState::Warn)));
        assert_eq!(state("big"), Some((95, DiskState::Refuse)));
        assert_eq!(state("gone"), None);
        // Off at 0; at 100, only a full disk is past it.
        set(&app, "disk_refuse_percent", "0");
        app.disk.sample(&app);
        assert_eq!(state("big"), Some((95, DiskState::Warn)));
        set(&app, "disk_warn_percent", "0");
        app.disk.sample(&app);
        assert_eq!(state("big"), Some((95, DiskState::Ok)));
        set(&app, "disk_warn_percent", "96");
        set(&app, "disk_refuse_percent", "100");
        *avail.lock().unwrap() = (0, 1);
        app.disk.sample(&app);
        assert_eq!(state("main"), Some((100, DiskState::Refuse)));
        assert_eq!(state("big"), Some((99, DiskState::Warn)));

        // A filesystem that cannot be read, or says it has no blocks, is
        // not read.
        app.disk.set_reader(Arc::new(|p: &Path| {
            if p.ends_with("big") {
                Err(std::io::Error::other("no"))
            } else {
                Ok(Stat {
                    id: 1,
                    blocks: 0,
                    avail: 0,
                    frsize: 4096,
                })
            }
        }));
        let r = app.disk.sample(&app);
        assert!(r.fs.is_empty(), "{r:?}");
        assert_eq!(
            listed(&app),
            [
                (String::from("big"), None, None),
                none.clone(),
                ("main".into(), None, None)
            ]
        );
    }

    /// No new bytes go to a storage whose filesystem is refused, and
    /// none at all while the data directory's is; the refusal is a 507
    /// in its own words, code disk_full, logged at warn (not as the
    /// server's failure).
    #[test]
    fn disk_full_refuses_with_the_use_and_the_threshold() {
        let (d, app) = crate::serving::proxy::tests::app();
        let avail = fake(&app);
        app.engine
            .set_storage("big", &d.path().join("big"), false)
            .unwrap();
        // Nothing read yet: nothing refused.
        *avail.lock().unwrap() = (0, 0);
        assert!(app.disk.takes("main").is_ok());
        *avail.lock().unwrap() = (500, 40);
        app.disk.sample(&app);
        assert!(app.disk.takes("main").is_ok());
        let e = app.disk.takes("big").unwrap_err();
        assert_eq!(
            e.to_string(),
            "the disk of storage big is 96% full: the server takes no new bytes from 95%"
        );
        assert_eq!(e.status(), StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!((e.code(), e.told()), ("disk_full", e.to_string()));

        *avail.lock().unwrap() = (0, 500);
        app.disk.sample(&app);
        for s in ["main", "big", "elsewhere"] {
            let e = app.disk.takes(s).unwrap_err();
            let words = if s == "main" {
                "the disk of storage main is 100% full: the server takes no new bytes from 95%"
            } else {
                "the disk of the data directory is 100% full: the server takes no new bytes from 95%"
            };
            assert_eq!(e.to_string(), words);
        }

        // Answered as the API's errors are, its line at warn.
        let w = crate::serving::proxy::tests::Warned::default();
        let r = {
            use tracing_subscriber::layer::SubscriberExt;
            let sub = tracing_subscriber::registry().with(w.clone());
            let _log = tracing::subscriber::set_default(sub);
            axum::response::IntoResponse::into_response(app.disk.takes("big").unwrap_err())
        };
        let warned = w.0.lock().unwrap().clone();
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert!(
            warned[0].starts_with("answered 507 disk_full, id ")
                && warned[0].ends_with(": the disk of the data directory is 100% full: the server takes no new bytes from 95%"),
            "{warned:?}"
        );
        assert_eq!(r.status(), StatusCode::INSUFFICIENT_STORAGE);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let body = rt
            .block_on(axum::body::to_bytes(r.into_body(), 1 << 16))
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (&v["code"], &v["class"]),
            (&"disk_full".into(), &"transient".into())
        );
        assert!(v["error"].as_str().unwrap().contains("100% full"), "{v}");
    }

    /// Each change of a filesystem's state is told once: a line in the
    /// log, an audit row of the server (`disk`, by `server`) and the
    /// webhook event `server` (of `disk`, naming what is on it); a
    /// reading that finds it as before tells nothing, nor does one ok
    /// from the first.
    #[test]
    fn disk_guard_state_changes_are_told_once() {
        use tracing_subscriber::layer::SubscriberExt;
        let (d, app) = crate::serving::proxy::tests::app();
        let avail = fake(&app);
        app.engine
            .set_storage("big", &d.path().join("big"), false)
            .unwrap();
        let hook = crate::ops::webhooks::Hook {
            name: "alerts".into(),
            url: "http://127.0.0.1:9/hook".into(),
            kind: "json".into(),
            secret: None,
            has_secret: false,
            events: vec!["server".into()],
            repos: Vec::new(),
            active: true,
            template: String::new(),
            content_type: String::new(),
            created: 0,
            last: None,
        };
        crate::ops::webhooks::put_hook(&app, hook).unwrap();
        let w = crate::serving::proxy::tests::Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let logged = || std::mem::take(&mut *w.0.lock().unwrap());
        // (kind, actor, target, detail) of each disk row, newest first.
        let rows = || -> Vec<(String, String, String, String)> {
            let s = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
            let all = app.auth.audit_log(50).unwrap();
            all.iter()
                .filter(|r| r["action"] == "disk")
                .map(|r| {
                    (
                        s(&r["kind"]),
                        s(&r["actor"]),
                        s(&r["target"]),
                        s(&r["detail"]),
                    )
                })
                .collect()
        };
        // (state, of, summary) of each event sent, newest first.
        let sent = || -> Vec<(String, String, String)> {
            let all = crate::ops::webhooks::deliveries(&app, "alerts", 50).unwrap();
            let s = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
            all.iter()
                .filter(|d| d["event"] == "server")
                .map(|d| d["payload"].clone())
                .inspect(|p| assert_eq!(p["subject"], "disk", "{p}"))
                .map(|p| (s(&p["state"]), s(&p["of"]), s(&p["summary"])))
                .collect()
        };
        app.disk.sample(&app);
        assert!(rows().is_empty() && sent().is_empty());
        assert_eq!(logged(), Vec::<String>::new());

        let main = "storage main and the data directory";
        let warn = format!("disk of {main}: 90% used, at or past disk_warn_percent (85%)");
        *avail.lock().unwrap() = (100, 500);
        app.disk.sample(&app);
        app.disk.sample(&app);
        assert_eq!(logged(), std::slice::from_ref(&warn));
        let refuse = "disk of storage big: 96% used, at or past disk_refuse_percent (95%)";
        let clear = format!("disk of {main}: 50% used, ok again");
        *avail.lock().unwrap() = (500, 40);
        app.disk.sample(&app);
        app.disk.sample(&app);
        assert!(app.disk.refusing());
        let row = |d: &str| {
            (
                "server".into(),
                "server".into(),
                String::new(),
                d.to_string(),
            )
        };
        assert_eq!(rows(), [row(refuse), row(&clear), row(&warn)]);
        let ev = |st: &str, of: &str, d: &str| (st.to_string(), of.to_string(), d.to_string());
        assert_eq!(
            sent(),
            [
                ev("refuse", "storage big", refuse),
                ev("clear", main, &clear),
                ev("warn", main, &warn)
            ]
        );
        *avail.lock().unwrap() = (500, 500);
        app.disk.sample(&app);
        assert!(!app.disk.refusing());
        assert_eq!(rows().len(), 4);
        assert_eq!(sent()[0].0, "clear");
    }

    /// The watch reads every filesystem when a 507 is answered, a
    /// second after its last reading at most; other answers leave it.
    #[tokio::test(flavor = "multi_thread")]
    async fn disk_readings_are_taken_again_on_a_507() {
        use axum::response::IntoResponse;
        let (_d, app) = crate::serving::proxy::tests::app();
        let avail = fake(&app);
        app.disk.sample(&app);
        let w = watch(app.clone());
        *avail.lock().unwrap() = (10, 500);
        let ans = |st: StatusCode| answered(State(app.clone()), (st, "").into_response());
        ans(StatusCode::INTERNAL_SERVER_ERROR).await;
        tokio::time::sleep(GAP * 2).await;
        assert_eq!(app.disk.reading().fs[0].used, 50);
        ans(StatusCode::INSUFFICIENT_STORAGE).await;
        let t = std::time::Instant::now();
        while app.disk.reading().fs[0].used != 99 {
            assert!(t.elapsed() < Duration::from_secs(10), "not read again");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        w.abort();
    }

    /// A storage set or removed through the API has the disks read again
    /// at once, on the blocking pool: not on the thread that runs the
    /// handler (statvfs, the audit row and the webhook of a change).
    #[tokio::test]
    async fn disk_storage_set_and_delete_read_the_disks_off_the_async_thread() {
        let (d, app) = crate::serving::proxy::tests::app();
        let on = Arc::new(Mutex::new(Vec::new()));
        let o = on.clone();
        app.disk.set_reader(Arc::new(move |_: &Path| {
            o.lock().unwrap().push(std::thread::current().id());
            Ok(Stat {
                id: 1,
                blocks: 1000,
                avail: 500,
                frsize: 4096,
            })
        }));
        let admin = || {
            let user = app.auth.users().unwrap().into_iter().find(|u| u.admin);
            crate::api::Who(crate::auth::Caller { user, scope: None })
        };
        let here = std::thread::current().id();
        let read_off = || {
            let read = std::mem::take(&mut *on.lock().unwrap());
            !read.is_empty() && read.iter().all(|t| *t != here)
        };
        let req = crate::api::StorageReq {
            path: d.path().join("hdd").to_string_lossy().into_owned(),
            empty: false,
        };
        let name = || axum::extract::Path("hdd".to_string());
        crate::api::storage_set(State(app.clone()), admin(), name(), axum::Json(req))
            .await
            .unwrap();
        assert!(read_off(), "set");
        crate::api::storage_delete(State(app.clone()), admin(), name())
            .await
            .unwrap();
        assert!(read_off(), "delete");
    }
}
