// SPDX-License-Identifier: AGPL-3.0-only

//! rsync mirrors against a local rsync daemon.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Child, Command};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{Resign, Upstream, read, spoil, tree};
use pkgpod_base::addr::{Address, Use};
use pkgpod_deb::testutil::have;
use pkgpod_deb::verify::Keyring;
use pkgpod_mirror::Error;
use pkgpod_mirror::rsync::{Ctx, Mode, RERUNS, RsyncMirror, RsyncReport, sync};
use pkgpod_mirror::trace::Trace;
use pkgpod_net::{Allow, Egress, Lookup, Names, Reach, Refused};

struct Daemon {
    child: Child,
    url: String,
    _dir: tempfile::TempDir,
}

impl Daemon {
    fn start(root: &Path) -> Option<Self> {
        if !have("rsync") {
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("rsyncd.conf");
        let log = dir.path().join("rsyncd.log");
        std::fs::write(
            &conf,
            format!(
                "use chroot = no\nlog file = {}\n[up]\npath = {}\nread only = yes\n",
                log.display(),
                root.display()
            ),
        )
        .unwrap();
        // A free port can be taken again before rsync binds it (e.g. by
        // another test's client socket): wait for rsync's greeting, and try
        // another port if it died.
        for _ in 0..10 {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let _ = std::fs::remove_file(&log);
            let mut child = Command::new("rsync")
                .args(["--daemon", "--no-detach", "--address=127.0.0.1"])
                .arg(format!("--port={port}"))
                .arg(format!("--config={}", conf.display()))
                // stdin must not be a socket: rsync would serve it inetd-style
                // instead of listening.
                .stdin(std::process::Stdio::null())
                .spawn()
                .unwrap();
            for _ in 0..100 {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if greets(port) {
                    return Some(Self {
                        child,
                        url: format!("rsync://127.0.0.1:{port}/up/"),
                        _dir: dir,
                    });
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("rsync daemon did not start");
    }
}

/// Whether an rsync daemon answers on `port`.
fn greets(port: u16) -> bool {
    use std::io::Read;
    let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 8];
    c.read_exact(&mut buf).is_ok() && &buf == b"@RSYNCD:"
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Ok(l) = std::fs::read_to_string(self._dir.path().join("rsyncd.log")) {
            eprintln!("rsyncd log:\n{l}");
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run(
    m: &RsyncMirror,
    dest: &Path,
    cancel: &AtomicBool,
) -> (Result<RsyncReport, Error>, Vec<String>) {
    run_hooked(m, dest, cancel, &|_| {})
}

/// [`run`], `hook` told each line of the log as it is written; the
/// state directory beside `dest`.
fn run_hooked(
    m: &RsyncMirror,
    dest: &Path,
    cancel: &AtomicBool,
    hook: &(dyn Fn(&str) + Sync),
) -> (Result<RsyncReport, Error>, Vec<String>) {
    let lines = Mutex::new(Vec::new());
    let log = |l: &str| {
        eprintln!("rsync: {l}");
        lines.lock().unwrap().push(l.to_string());
        hook(l);
    };
    let state = dest.with_extension("state");
    let r = sync(
        m,
        &Ctx {
            dest,
            state: Some(&state),
            cancel,
            log: &log,
        },
    );
    (r, lines.into_inner().unwrap())
}

/// The trace a test mirror writes.
fn trace() -> Trace {
    Trace {
        host: "mirror.example".into(),
        upstream: "up.example".into(),
    }
}

fn keyring(up: &Upstream) -> Keyring {
    Keyring::from_bytes(&up.key.public).unwrap()
}

/// A mirror of the daemon at `url`, run as the server runs one: against
/// the target its Egress checked the address for.
fn mirror(url: &str, mode: Mode) -> RsyncMirror {
    let Ok(Address::Rsync(addr)) = Address::parse(url, Use::MirrorSource { format: "files" })
    else {
        panic!("{url}");
    };
    let egress = Egress::new(Allow::default(), None);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let target = rt
        .block_on(egress.rsync_target(&addr, Reach::Internal))
        .unwrap();
    RsyncMirror::to(&target, mode)
}

fn ok(m: &RsyncMirror, dest: &Path) -> (RsyncReport, Vec<String>) {
    let (r, lines) = run(m, dest, &AtomicBool::new(false));
    let r = r.unwrap();
    assert!(r.ok, "{r:#?}");
    (r, lines)
}

fn without(mut t: Vec<String>, prefix: &str) -> Vec<String> {
    t.retain(|p| !p.starts_with(prefix));
    t
}

/// An apt mirror's two passes, checked with the upstream's keyring;
/// the trace in ftpsync's fields (the upstream's archive serial from its
/// master trace) and the hierarchy below the upstream's (its lines of
/// four names); neither pass receives this mirror's own trace files.
#[test]
fn apt_mode_two_passes_trace_and_deletes() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    let b = up.deb("bb", "1.0", "amd64", "b");
    up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a.clone(), b.clone()])],
    );
    std::fs::write(
        up.root.join("Archive-Update-in-Progress-up.example"),
        "busy",
    )
    .unwrap();
    let traces = up.root.join("project/trace");
    std::fs::create_dir_all(&traces).unwrap();
    std::fs::write(
        traces.join("master"),
        "Fri Dec  4 00:00:00 UTC 2026\nArchive serial: 2026120401\n",
    )
    .unwrap();
    let hierarchy = "master master up.example acme\n<html>Not Found</html>\n";
    std::fs::write(traces.join("_hierarchy"), hierarchy).unwrap();
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let mut m = mirror(&d.url, Mode::Apt);
    m.trace = Some(trace());
    m.keyring = Some(keyring(&up));
    let (r, lines) = ok(&m, &dest);
    assert_eq!(r.passes.len(), 2);
    assert_eq!((r.reruns, r.serial.as_deref()), (0, Some("2026120401")));
    let text = std::fs::read_to_string(dest.join("project/trace/mirror.example")).unwrap();
    let fields: Vec<&str> = text
        .lines()
        .skip(1)
        .map(|l| l.split(':').next().unwrap())
        .collect();
    assert_eq!(
        fields,
        [
            "Date",
            "Date-Started",
            "Archive serial",
            "Creator",
            "Running on host",
            "Upstream-mirror"
        ],
        "{text}"
    );
    for line in [
        "Archive serial: 2026120401",
        "Running on host: mirror.example",
        "Upstream-mirror: up.example",
    ] {
        assert!(text.lines().any(|l| l == line), "{line}: {text}");
    }
    assert_eq!(
        std::fs::read_to_string(dest.join("project/trace/_hierarchy")).unwrap(),
        "master master up.example acme\nmirror.example mirror.example mirror.example up.example\n"
    );
    assert_eq!(r.passes[0].stage, "payloads");
    // Pass 1 brings no index file; pass 2 does.
    let split = lines
        .iter()
        .position(|l| l.starts_with("rsync indexes"))
        .unwrap();
    assert!(
        lines[..split]
            .iter()
            .all(|l| !l.contains("Release") && !l.contains("Packages"))
    );
    assert!(lines[split..].iter().any(|l| l.contains("InRelease")));
    // The trace file is replaced, not rewritten: a hard link to it (as in a
    // tree seeded from another mirror) keeps its old content.
    let trace = dest.join("project/trace/mirror.example");
    let old = out.path().join("old-trace");
    std::fs::hard_link(&trace, &old).unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    let (r, _) = ok(&m, &dest);
    assert_ne!(std::fs::read(&trace).unwrap(), std::fs::read(&old).unwrap());
    let own = ["project/trace/mirror.example", "project/trace/_hierarchy"];
    let theirs = |p: &pkgpod_mirror::rsync::Pass| !p.received.iter().any(|f| own.contains(&&**f));
    assert!(r.passes.iter().all(theirs), "{r:#?}");
    let mut expect = without(tree(&up.root), "Archive-Update-in-Progress-");
    expect.push("project/trace/mirror.example".into());
    expect.sort();
    // Not received again: the hierarchy is this mirror's.
    assert!(
        std::fs::read_to_string(dest.join("project/trace/_hierarchy"))
            .unwrap()
            .ends_with("mirror.example up.example\n")
    );
    assert_eq!(tree(&dest), expect);
    for f in tree(&up.root)
        .iter()
        .filter(|f| f.starts_with("pool/") || f.starts_with("dists/"))
    {
        assert_eq!(
            std::fs::read(up.root.join(f)).unwrap(),
            std::fs::read(dest.join(f)).unwrap(),
            "{f}"
        );
    }

    // Upstream drops bb: deleted in pass 2; with the brake at 0, kept.
    up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let pb = up.pool_of("main", &b);
    std::fs::remove_file(up.root.join(&pb)).unwrap();
    m.max_delete = 0;
    let (r, _) = run(&m, &dest, &AtomicBool::new(false));
    let r = r.unwrap();
    assert!(!r.ok && r.brake, "{r:#?}");
    assert!(dest.join(&pb).exists());
    m.max_delete = 10;
    m.delete = false;
    ok(&m, &dest);
    assert!(dest.join(&pb).exists(), "delete off");
    m.delete = true;
    let (r, _) = ok(&m, &dest);
    assert!(!dest.join(&pb).exists());
    assert!(r.passes[1].files_deleted >= 1, "{r:#?}");
}

#[test]
fn tree_mode_and_cancel() {
    if !have("rsync") {
        return;
    }
    let src = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(src.path().join("images/v1")).unwrap();
    std::fs::write(src.path().join("images/v1/disk.img"), vec![7u8; 4 << 20]).unwrap();
    std::fs::write(src.path().join("SHA256SUMS"), "x").unwrap();
    let Some(d) = Daemon::start(src.path()) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("t");
    let mut m = mirror(&d.url, Mode::Tree);
    let (r, _) = ok(&m, &dest);
    assert_eq!(r.passes.len(), 1);
    assert_eq!(tree(&dest), ["SHA256SUMS", "images/v1/disk.img"]);
    std::fs::remove_file(src.path().join("SHA256SUMS")).unwrap();
    ok(&m, &dest);
    assert_eq!(tree(&dest), ["images/v1/disk.img"]);

    // A slow transfer stops when asked.
    std::fs::write(src.path().join("images/v1/big.img"), vec![9u8; 8 << 20]).unwrap();
    m.bwlimit = Some(256);
    let cancel = AtomicBool::new(false);
    let t = Instant::now();
    let res = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(700));
            cancel.store(true, Ordering::Relaxed);
        });
        run(&m, &dest, &cancel).0
    });
    assert!(matches!(res, Err(Error::Interrupted)), "{res:?}");
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    assert!(
        !dest.join("images/v1/big.img").exists(),
        "no half file in place"
    );
}

/// What an interrupted transfer left (rsync's partial-dir) goes once a
/// run completes: rsync never removes it, and of a file dropped upstream
/// meanwhile it would stay for good. The tree is looked through only
/// after a run that may have left one (cut short, failed, or not known
/// to have left none): a run after one that ended well, every pass of
/// it exiting 0, leaves none and looks for none.
#[test]
fn partial_dirs_go_after_a_complete_run() {
    if !have("rsync") {
        return;
    }
    let src = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(src.path().join("images")).unwrap();
    std::fs::write(src.path().join("images/a.img"), "a").unwrap();
    let Some(d) = Daemon::start(src.path()) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("t");
    let m = mirror(&d.url, Mode::Tree);
    let looked = |lines: &[String]| lines.iter().any(|l| l.starts_with("looked for what"));
    // The first run knows nothing of the tree: it looks.
    let (_, lines) = ok(&m, &dest);
    assert!(looked(&lines), "{lines:?}");
    let (_, lines) = ok(&m, &dest);
    assert!(!looked(&lines), "{lines:?}");
    // A run that fails, as one cut short would have left a partial.
    let dir = tempfile::tempdir().unwrap();
    let (text, fake) = (dir.path().join("rsync.sh"), dir.path().join("rsync"));
    std::fs::write(&text, "#!/bin/sh\nexit 23\n").unwrap();
    // Made by another process: see cancel_stops_a_forked_rsync.
    let made = Command::new("install")
        .args(["-m", "755"])
        .arg(&text)
        .arg(&fake)
        .status()
        .unwrap();
    assert!(made.success());
    let mut failing = m.clone();
    failing.rsync = fake;
    let (r, _) = run(&failing, &dest, &AtomicBool::new(false));
    assert!(!r.unwrap().ok);
    let partial = dest.join("images/.rsync-partial");
    std::fs::create_dir_all(&partial).unwrap();
    std::fs::write(partial.join("gone.img"), "half").unwrap();
    let (_, lines) = ok(&m, &dest);
    assert!(!partial.exists() && looked(&lines), "{lines:?}");
    assert!(dest.join("images/a.img").is_file());
    // After one that ended well, none is looked for.
    std::fs::create_dir_all(&partial).unwrap();
    let (_, lines) = ok(&m, &dest);
    assert!(partial.exists() && !looked(&lines), "{lines:?}");
}

/// A cancel stops every process of the rsync run, not only the first:
/// a forked one that ignores SIGTERM and holds the output pipes would
/// otherwise keep the sync from ever returning.
#[test]
fn cancel_stops_a_forked_rsync() {
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("rsync");
    let text = dir.path().join("rsync.sh");
    std::fs::write(
        &text,
        "#!/bin/sh\ntrap '' TERM\necho started\nsh -c \"trap '' TERM; sleep 600\" &\nwait\n",
    )
    .unwrap();
    // Made by another process: a test forking meanwhile would inherit
    // this one's write descriptor, and running the script would fail
    // with "Text file busy".
    assert!(
        std::process::Command::new("install")
            .args(["-m", "755"])
            .arg(&text)
            .arg(&fake)
            .status()
            .unwrap()
            .success()
    );
    let mut m = mirror("rsync://127.0.0.1:1/up/", Mode::Tree);
    m.rsync = fake;
    let dest = dir.path().join("t");
    let cancel = AtomicBool::new(false);
    let t = Instant::now();
    let res = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(500));
            cancel.store(true, Ordering::Relaxed);
        });
        run(&m, &dest, &cancel).0
    });
    assert!(matches!(res, Err(Error::Interrupted)), "{res:?}");
    assert!(t.elapsed() < Duration::from_secs(15), "{:?}", t.elapsed());
}

/// Other index files under dists/ (Translation, Contents) come with the
/// Release that names them, in pass 2; by-hash files may come first.
#[test]
fn apt_mode_brings_every_index_with_its_release() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    up.publish("stable", &["amd64"], &[("main", vec![a])]);
    let d = up.dist_dir("stable");
    for (p, body) in [
        ("main/i18n/Translation-en", "Package: aa\n"),
        ("main/Contents-amd64", "usr/bin/aa main/aa\n"),
        ("main/dep11/Components-amd64.yml", "---\n"),
        ("main/i18n/by-hash/SHA256/0123abcd", "Package: aa\n"),
    ] {
        std::fs::create_dir_all(d.join(p).parent().unwrap()).unwrap();
        std::fs::write(d.join(p), body).unwrap();
    }
    let Some(dm) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let (_, lines) = ok(&mirror(&dm.url, Mode::Apt), &dest);
    let split = lines
        .iter()
        .position(|l| l.starts_with("rsync indexes"))
        .unwrap();
    let (first, second) = lines.split_at(split);
    for f in ["Translation-en", "Contents-amd64", "Components-amd64.yml"] {
        assert!(!first.iter().any(|l| l.contains(f)), "{f}: {first:#?}");
        assert!(second.iter().any(|l| l.contains(f)), "{f}: {second:#?}");
    }
    assert!(first.iter().any(|l| l.contains("by-hash/SHA256/0123abcd")));
    assert_eq!(tree(&dest), tree(&up.root));
}

/// No limit on deletions (as an import asks) is still a number rsync
/// takes.
#[test]
fn no_limit_on_deletions() {
    if !have("rsync") {
        return;
    }
    let src = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("a"), "a").unwrap();
    let Some(d) = Daemon::start(src.path()) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("t");
    let mut m = mirror(&d.url, Mode::Tree);
    m.max_delete = usize::MAX;
    ok(&m, &dest);
    assert_eq!(tree(&dest), ["a"]);
}

/// A failed pass says why in the report, not only in the log.
#[test]
fn a_failed_pass_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("rsync");
    let text = dir.path().join("rsync.sh");
    std::fs::write(
        &text,
        "#!/bin/sh\n\
         echo 'rsync: [sender] send_files failed to open \"/srv/up/pool/x.deb\" (in up): Permission denied (13)' >&2\n\
         echo 'rsync: [sender] send_files failed to open \"/srv/up/pool/y.deb\" (in up): Permission denied (13)' >&2\n\
         echo 'rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1338) [generator=3.2.7]' >&2\n\
         echo 'rsync: one more' >&2\n\
         exit 23\n",
    )
    .unwrap();
    // Made by another process, as in cancel_stops_a_forked_rsync.
    assert!(
        std::process::Command::new("install")
            .args(["-m", "755"])
            .arg(&text)
            .arg(&fake)
            .status()
            .unwrap()
            .success()
    );
    let mut m = mirror("rsync://127.0.0.1:1/up/", Mode::Apt);
    m.rsync = fake;
    let (r, _) = run(&m, &dir.path().join("t"), &AtomicBool::new(false));
    let r = r.unwrap();
    assert!(!r.ok);
    let err = r.error.unwrap();
    assert!(
        err.starts_with("payloads: rsync exited 23")
            && err.contains("send_files failed to open \"/srv/up/pool/x.deb\""),
        "{err}"
    );
    assert_eq!(r.passes[0].errors.len(), 3, "{:#?}", r.passes[0]);
    assert!(r.passes[0].errors[2].starts_with("rsync error:"));
}

/// Made-up names: `mirror.example` is the IPv4 loopback,
/// `mirror6.example` the IPv6 one.
struct Loopback;

impl Names for Loopback {
    fn lookup(&self, name: &str) -> Lookup {
        let ips = match name {
            "mirror.example" => vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            "mirror6.example" => vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            _ => vec![],
        };
        Box::pin(async move { Ok(ips) })
    }
}

/// A target written as an IPv6 address (a host that resolves to one
/// first) is a daemon source as well: a mirror runs against it.
#[test]
fn egress_rsync_target_of_an_ipv6_address_is_a_daemon_source() {
    let text = "rsync://user@mirror6.example:8873/up/os/";
    let Ok(Address::Rsync(addr)) = Address::parse(text, Use::MirrorSource { format: "deb" }) else {
        panic!("{text}");
    };
    let egress = Egress::with_names(Allow::default(), None, std::sync::Arc::new(Loopback));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let target = rt
        .block_on(egress.rsync_target(&addr, Reach::Internal))
        .unwrap();
    assert_eq!(target.url(), "rsync://user@[::1]:8873/up/os/");
    let m = RsyncMirror::to(&target, Mode::Apt);
    assert!(m.validate().is_ok(), "{}", m.source());
}

/// rsync runs against the address the Egress checked: its command line
/// has the address in place of the name, and its environment is PATH
/// alone. At public reach that name is refused: nothing is run.
#[test]
fn egress_rsync_runs_against_the_checked_address() {
    if !have("rsync") {
        return;
    }
    let src = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("hello.txt"), "hello").unwrap();
    let Some(d) = Daemon::start(src.path()) else {
        return;
    };
    let port = d.url.split(':').nth(2).unwrap().split('/').next().unwrap();
    // rsync, by a script that writes down what it was given.
    let bin = tempfile::tempdir().unwrap();
    let (args, env) = (bin.path().join("args"), bin.path().join("env"));
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nenv > '{}'\nexec rsync \"$@\"\n",
        args.display(),
        env.display()
    );
    let prog = bin.path().join("rsync");
    std::fs::write(&prog, script).unwrap();
    std::fs::set_permissions(&prog, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();

    let text = format!("rsync://mirror.example:{port}/up/");
    let Ok(Address::Rsync(addr)) = Address::parse(&text, Use::MirrorSource { format: "files" })
    else {
        panic!("{text}");
    };
    let egress = Egress::with_names(Allow::default(), None, std::sync::Arc::new(Loopback));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let e = rt.block_on(egress.rsync_target(&addr, Reach::Public));
    assert_eq!(e, Err(Refused::Internal("mirror.example".into())));
    let target = rt
        .block_on(egress.rsync_target(&addr, Reach::Internal))
        .unwrap();
    let mut m = RsyncMirror::to(&target, Mode::Tree);
    m.rsync = prog;
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("t");
    ok(&m, &dest);
    assert_eq!(tree(&dest), ["hello.txt"]);
    let args = std::fs::read_to_string(&args).unwrap();
    let at = format!("rsync://127.0.0.1:{port}/up/");
    assert!(args.lines().any(|a| a == at), "{args}");
    assert!(!args.contains("mirror.example"), "{args}");
    let env = std::fs::read_to_string(&env).unwrap();
    let shell = ["PATH", "PWD", "OLDPWD", "SHLVL", "_"];
    let other: Vec<&str> = env
        .lines()
        .filter_map(|l| l.split_once('=').map(|(k, _)| k))
        .filter(|k| !shell.contains(k))
        .collect();
    assert!(other.is_empty(), "{env}");
}

/// Copies the tree `from` over `to` (as an upstream that updates: the
/// files it writes are new, the times now).
fn copy_over(from: &Path, to: &Path) {
    let st = Command::new("cp")
        .arg("-R")
        .arg(format!("{}/.", from.display()))
        .arg(to)
        .status()
        .unwrap();
    assert!(st.success());
}

/// The upstream's InRelease changes after the index pass: read again,
/// it is not the one received, so the index pass runs again and takes
/// the new one, and the mirror's trace is written after that.
#[test]
fn apt_mirror_reruns_the_index_pass_when_inrelease_changes() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    let b = up.deb("bb", "1.0", "amd64", "b");
    // The next state, kept aside; the upstream starts at the first.
    up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a.clone(), b.clone()])],
    );
    let next = up.dir.path().join("next");
    std::fs::create_dir_all(&next).unwrap();
    copy_over(&up.root, &next);
    std::fs::remove_dir_all(&up.root).unwrap();
    std::fs::create_dir_all(&up.root).unwrap();
    up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let mut m = mirror(&d.url, Mode::Apt);
    m.trace = Some(trace());
    m.keyring = Some(keyring(&up));
    let updated = AtomicBool::new(false);
    let (root, next2) = (up.root.clone(), next.clone());
    let hook = move |l: &str| {
        if l.starts_with("rsync again") && !updated.swap(true, Ordering::Relaxed) {
            copy_over(&next2, &root);
        }
    };
    let (r, lines) = run_hooked(&m, &dest, &AtomicBool::new(false), &hook);
    let r = r.unwrap();
    assert!(r.ok, "{r:#?}");
    assert_eq!(r.reruns, 1, "{r:#?}");
    let stages: Vec<&str> = r.passes.iter().map(|p| p.stage.as_str()).collect();
    assert_eq!(stages, ["payloads", "indexes", "indexes"]);
    let said = lines.iter().any(|l| {
        l.starts_with("running the index pass again (1 of 2): dists/stable/InRelease changed")
    });
    assert!(said, "{lines:#?}");
    assert_eq!(
        read(&dest.join("dists/stable/InRelease")),
        read(&next.join("dists/stable/InRelease"))
    );
    assert!(dest.join(up.pool_of("main", &b)).is_file());
    assert!(dest.join("project/trace/mirror.example").is_file());
}

/// What the again pass says of an upstream without a hierarchy.
const NO_HIERARCHY: &str = "the upstream publishes no project/trace/_hierarchy";

/// A Release file gone upstream as its Release files are read again,
/// beside the hierarchy it never had: rsync's lines are said as rsync
/// wrote them (the plain line only once the Release file is gone here
/// too), and the index pass runs again.
#[test]
fn apt_mirror_says_rsync_s_lines_where_a_release_file_is_gone_too() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let mut m = mirror(&d.url, Mode::Apt);
    m.trace = Some(trace());
    m.keyring = Some(keyring(&up));
    let gone = AtomicBool::new(false);
    let gpg = up.root.join("dists/stable/Release.gpg");
    let hook = move |l: &str| {
        if l.starts_with("rsync again") && !gone.swap(true, Ordering::Relaxed) {
            std::fs::remove_file(&gpg).unwrap();
        }
    };
    let (r, lines) = run_hooked(&m, &dest, &AtomicBool::new(false), &hook);
    let r = r.unwrap();
    assert!(r.ok && r.reruns == 1, "{r:#?}");
    let rsync_said = |what: &str| {
        lines
            .iter()
            .position(|l| l.contains("link_stat") && l.contains(what))
    };
    let first = rsync_said("dists/stable/Release.gpg").expect("rsync's line");
    // In that round, the hierarchy's line as rsync wrote it too.
    let hierarchy = rsync_said("project/trace/_hierarchy");
    assert!(hierarchy.is_some_and(|i| i > first), "{lines:#?}");
    assert!(lines.iter().any(|l| l.contains("(code 23)")), "{lines:#?}");
    let plain: Vec<usize> = (0..lines.len())
        .filter(|i| lines[*i] == NO_HIERARCHY)
        .collect();
    assert!(plain.len() == 1 && plain[0] > first, "{lines:#?}");
    assert!(!dest.join("dists/stable/Release.gpg").exists());
}

/// An upstream that publishes again after every index pass: after the
/// last rerun the tree is checked as received and the sync ends well,
/// with its trace and a warning that names the Release files changed
/// since; the tree's InRelease is the one received last.
#[test]
fn apt_mirror_passes_when_the_upstream_keeps_publishing() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    let b = up.deb("bb", "1.0", "amd64", "b");
    // Two states kept aside; the upstream starts at the first.
    let state = |name: &str, debs: Vec<_>| {
        std::fs::remove_dir_all(&up.root).unwrap();
        std::fs::create_dir_all(&up.root).unwrap();
        up.publish("stable", &["amd64"], &[("main", debs)]);
        let dir = up.dir.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        copy_over(&up.root, &dir);
        dir
    };
    let two = state("two", vec![a.clone(), b.clone()]);
    let one = state("one", vec![a.clone()]);
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let mut m = mirror(&d.url, Mode::Apt);
    m.trace = Some(trace());
    m.keyring = Some(keyring(&up));
    let rounds = AtomicUsize::new(0);
    let (root, one2, two2) = (up.root.clone(), one.clone(), two.clone());
    let hook = move |l: &str| {
        if l.starts_with("rsync again") {
            let n = rounds.fetch_add(1, Ordering::Relaxed);
            copy_over(if n.is_multiple_of(2) { &two2 } else { &one2 }, &root);
        }
    };
    let (r, lines) = run_hooked(&m, &dest, &AtomicBool::new(false), &hook);
    let r = r.unwrap();
    assert!(r.ok, "{r:#?}");
    assert_eq!(r.reruns, RERUNS, "{r:#?}");
    assert_eq!(r.passes.len(), 2 + RERUNS as usize, "{r:#?}");
    assert!(r.checks.is_empty(), "{r:#?}");
    let warned = r.warnings.iter().any(|w| {
        w.contains("Release file(s) changed upstream again") && w.contains("dists/stable/InRelease")
    });
    assert!(warned, "{r:#?}");
    let checked = lines
        .iter()
        .any(|l| l == "checked: the tree is what its Release files list");
    assert!(checked, "{lines:#?}");
    // Rerun 2 received the first state; the upstream is at the second.
    assert_eq!(
        read(&dest.join("dists/stable/InRelease")),
        read(&one.join("dists/stable/InRelease"))
    );
    assert_ne!(
        read(&dest.join("dists/stable/InRelease")),
        read(&up.root.join("dists/stable/InRelease"))
    );
    assert!(dest.join("project/trace/mirror.example").is_file());
}

/// A check that keeps failing (an index upstream that is not what its
/// Release lists, a signature by another key, a pool file received
/// that is not what its index lists) ends the sync failed after the
/// index pass ran again twice, and writes no trace.
#[test]
fn apt_mirror_failed_check_ends_failed_without_a_trace() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let mut m = mirror(&d.url, Mode::Apt);
    m.trace = Some(trace());
    m.keyring = Some(keyring(&up));
    let failed = |m: &RsyncMirror, why: &str| {
        let (r, _) = run(m, &dest, &AtomicBool::new(false));
        let r = r.unwrap();
        assert!(!r.ok, "{r:#?}");
        assert_eq!(r.reruns, RERUNS, "{r:#?}");
        assert_eq!(r.passes.len(), 2 + RERUNS as usize, "{r:#?}");
        let err = r.error.clone().unwrap();
        assert!(err.contains(why), "{err}");
        assert!(r.checks.iter().any(|c| c.contains(why)), "{r:#?}");
        assert!(!dest.join("project/trace/mirror.example").exists());
        assert!(!dest.join("project/trace/_hierarchy").exists());
        r
    };
    // An index that is not what the Release lists. Marked stale, it is
    // a second before the upstream's time (not 1970: the read cache and
    // ETags key on length and time), so each rerun receives it again.
    let rel = "dists/stable/main/binary-amd64/Packages.gz";
    let packages = up.root.join(rel);
    let good = read(&packages);
    std::fs::write(&packages, b"not the index").unwrap();
    let then = std::time::UNIX_EPOCH + Duration::from_secs(1_577_836_800);
    let f = std::fs::File::options().write(true).open(&packages);
    f.unwrap().set_modified(then).unwrap();
    let r = failed(&m, &format!("{rel} is not what its Release lists"));
    let reruns = &r.passes[2..];
    assert!(reruns.iter().all(|p| p.received.iter().any(|f| f == rel)));
    let marked = std::fs::metadata(dest.join(rel)).unwrap().modified();
    let marked = marked.unwrap().duration_since(std::time::UNIX_EPOCH);
    assert_eq!(marked.unwrap().as_secs(), 1_577_836_799);
    std::fs::write(&packages, &good).unwrap();
    // Signed by a key the keyring does not hold.
    let Some(other) = pkgpod_deb::testutil::TestKey::new() else {
        return;
    };
    m.keyring = Some(Keyring::from_bytes(&other.public).unwrap());
    failed(&m, "dists/stable: ");
    m.keyring = Some(keyring(&up));
    let (_, lines) = ok(&m, &dest);
    assert!(dest.join("project/trace/mirror.example").is_file());
    // The upstream publishes no hierarchy: said in a line, not in
    // rsync's two.
    assert!(lines.iter().any(|l| l == NO_HIERARCHY), "{lines:#?}");
    let rsyncs = |l: &String| l.contains("link_stat") || l.contains("(code 23)");
    assert!(!lines.iter().any(rsyncs), "{lines:#?}");
    // A pool file received that is not what its index lists.
    for f in ["mirror.example", "_hierarchy"] {
        std::fs::remove_file(dest.join("project/trace").join(f)).unwrap();
    }
    let pa = up.pool_of("main", &a);
    // A new file: the one there is a link of the deb built.
    std::fs::remove_file(up.root.join(&pa)).unwrap();
    std::fs::write(up.root.join(&pa), b"another aa").unwrap();
    failed(&m, &format!("{pa} is not what its index lists"));
    // Without a keyring the signature is not checked, the hashes are.
    m.keyring = None;
    let r = failed(&m, "is not what its index lists");
    assert!(r.passes[2..].iter().all(|p| p.received.contains(&pa)));
}

/// An archive that lists SHA512 alone (Ubuntu's newest: its Release and
/// Packages) passes the check after an rsync sync, each file checked
/// by its SHA512; an index file, or a pool file received, of the size
/// listed but another SHA512 fails it, as any file not as listed.
#[test]
fn apt_mirror_checks_a_sha512_only_archive() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    up.publish("tenacious", &["amd64"], &[("main", vec![a.clone()])]);
    up.sha512_only("tenacious");
    let how = Resign {
        by_hash: true,
        sha512_only: true,
        ..Default::default()
    };
    up.resign("tenacious", &["amd64"], &["main"], &how);
    let rel = String::from_utf8(read(&up.dist_dir("tenacious").join("InRelease"))).unwrap();
    assert!(
        rel.contains("\nSHA512:\n") && !rel.contains("SHA256"),
        "{rel}"
    );
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let mut m = mirror(&d.url, Mode::Apt);
    m.keyring = Some(keyring(&up));
    let (r, _) = ok(&m, &dest);
    assert!(r.checks.is_empty(), "{r:#?}");
    let pa = up.pool_of("main", &a);
    assert_eq!(read(&dest.join(&pa)), read(&up.root.join(&pa)));
    let failed = |why: &str| {
        let (r, _) = run(&m, &dest, &AtomicBool::new(false));
        let r = r.unwrap();
        assert!(!r.ok, "{r:#?}");
        let err = r.error.clone().unwrap();
        assert!(err.contains(why), "{err}");
    };
    // An index of the size listed, another SHA512.
    let rel = "dists/tenacious/main/binary-amd64/Packages.gz";
    let good = read(&up.root.join(rel));
    spoil(&up.root.join(rel));
    failed(&format!("{rel} is not what its Release lists"));
    std::fs::write(up.root.join(rel), &good).unwrap();
    ok(&m, &dest);
    // A pool file received of the size listed, another SHA512.
    spoil(&up.root.join(&pa));
    failed(&format!("{pa} is not what its index lists"));
}

/// One file of the source read for the mirror status's lag watch: its
/// bytes, none where there is no such file, a refused path, one larger
/// than the most read (not received) or a source that does not answer
/// an error.
#[test]
fn mirror_status_reads_one_file_of_the_source() {
    let up = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(up.path().join("project/trace")).unwrap();
    let trace = "Date: Fri, 04 Dec 2026 01:05:07 +0000\nArchive serial: 2026120401\n";
    std::fs::write(up.path().join("project/trace/master"), trace).unwrap();
    let big = std::fs::File::create(up.path().join("project/trace/big")).unwrap();
    big.set_len(pkgpod_mirror::rsync::READ_MAX + 1).unwrap();
    let most = std::fs::File::create(up.path().join("project/trace/most")).unwrap();
    most.set_len(pkgpod_mirror::rsync::READ_MAX).unwrap();
    // Debian links its Release files from dists/<dist>/.
    std::os::unix::fs::symlink("master", up.path().join("project/trace/link")).unwrap();
    let Some(d) = Daemon::start(up.path()) else {
        return;
    };
    let m = mirror(&d.url, Mode::Apt);
    let scratch = tempfile::tempdir().unwrap();
    let read = |rel: &str| pkgpod_mirror::rsync::read_file(&m, rel, scratch.path());
    let got = read("project/trace/master").unwrap();
    assert_eq!(got.as_deref(), Some(trace.as_bytes()));
    assert_eq!(read("project/trace/gone").unwrap(), None);
    assert!(read("../etc/passwd").is_err());
    let e = read("project/trace/big").unwrap_err().to_string();
    assert!(e.contains("not a file of at most 16 MiB"), "{e}");
    let e = read("project/trace").unwrap_err().to_string();
    assert!(e.contains("project/trace is not a file"), "{e}");
    let got = read("project/trace/link").unwrap();
    assert_eq!(got.as_deref(), Some(trace.as_bytes()));
    let most = read("project/trace/most").unwrap().unwrap();
    assert_eq!(most.len() as u64, pkgpod_mirror::rsync::READ_MAX);
    assert_eq!(std::fs::read_dir(scratch.path()).unwrap().count(), 0);
    drop(d);
    let mut gone = m.clone();
    gone.connect_timeout = 2;
    assert!(read_with(&gone, scratch.path()).is_err());
}

fn read_with(m: &RsyncMirror, scratch: &Path) -> Result<Option<Vec<u8>>, Error> {
    pkgpod_mirror::rsync::read_file(m, "project/trace/master", scratch)
}

/// With prune off, a dist the upstream dropped, and the Release and
/// Release.gpg of a dist it now serves by InRelease alone, are kept and
/// not checked (a warning names them): they read as changed upstream,
/// and failed every sync. What the excludes leave out (an index not
/// received) is not checked either. With prune on they are deleted.
#[test]
fn apt_mirror_without_prune_keeps_what_upstream_dropped_unchecked() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    let b = up.deb("bb", "1.0", "amd64", "b");
    let c = up.deb("cc", "1.0", "amd64", "c");
    up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    up.publish("old", &["amd64"], &[("main", vec![a.clone()])]);
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let mut m = mirror(&d.url, Mode::Apt);
    m.trace = Some(trace());
    m.keyring = Some(keyring(&up));
    m.delete = false;
    ok(&m, &dest);
    let inrelease_only = |debs: Vec<std::path::PathBuf>| {
        // A second on: rsync takes a file of the size and second it has
        // as unchanged (and would receive it only on a rerun).
        std::thread::sleep(Duration::from_millis(1100));
        up.publish("stable", &["amd64"], &[("main", debs)]);
        for f in ["Release", "Release.gpg"] {
            std::fs::remove_file(up.dist_dir("stable").join(f)).unwrap();
        }
    };
    std::fs::remove_dir_all(up.dist_dir("old")).unwrap();
    inrelease_only(vec![a.clone(), b.clone()]);
    let (r, _) = ok(&m, &dest);
    assert_eq!(r.reruns, 0, "{r:#?}");
    let kept = "5 Release file(s) the upstream no longer has are kept (prune is off) \
                and not checked: dists/old/InRelease, dists/old/Release, \
                dists/old/Release.gpg, dists/stable/Release, dists/stable/Release.gpg";
    assert_eq!(r.warnings, [kept]);
    assert!(dest.join("dists/old/InRelease").is_file());
    assert!(dest.join("dists/stable/Release").is_file());
    let inrelease = "dists/stable/InRelease";
    assert_eq!(read(&dest.join(inrelease)), read(&up.root.join(inrelease)));
    assert!(dest.join(up.pool_of("main", &b)).is_file());
    assert!(dest.join("project/trace/mirror.example").is_file());

    // The excludes leave the package lists out: not received, and not
    // checked against the Release that lists the upstream's.
    m.excludes = vec!["binary-amd64/".into()];
    inrelease_only(vec![a.clone(), b.clone(), c.clone()]);
    let (r, _) = ok(&m, &dest);
    assert_eq!(r.reruns, 0, "{r:#?}");
    assert_eq!(read(&dest.join(inrelease)), read(&up.root.join(inrelease)));
    let packages = "dists/stable/main/binary-amd64/Packages.gz";
    assert_ne!(read(&dest.join(packages)), read(&up.root.join(packages)));

    // Prune on: deleted.
    m.excludes.clear();
    m.delete = true;
    let (r, _) = ok(&m, &dest);
    assert!(r.warnings.is_empty(), "{r:#?}");
    assert!(!dest.join("dists/old").exists());
    assert!(!dest.join("dists/stable/Release").exists());
    assert_eq!(read(&dest.join(packages)), read(&up.root.join(packages)));
}

/// With prune off, an index the Release lists that the upstream no
/// longer ships, an old copy of it here, costs one more index pass
/// once: the state remembers it as the check marked it, and the syncs
/// after keep it (warned of) without that pass while it is so. Changed
/// here, it is checked and run for again; shipped again, it is
/// received, checked and forgotten.
#[test]
fn apt_mirror_without_prune_remembers_an_index_upstream_no_longer_ships() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let state = dest.with_extension("state").join("unshipped.tsv");
    let mut m = mirror(&d.url, Mode::Apt);
    m.keyring = Some(keyring(&up));
    m.delete = false;
    ok(&m, &dest);
    let plain = "dists/stable/main/binary-amd64/Packages";
    let shipped = read(&up.root.join(plain));
    std::fs::remove_file(up.root.join(plain)).unwrap();
    std::fs::write(dest.join(plain), "an old index").unwrap();
    let warned = format!(
        "1 file(s) not as listed that the upstream no longer has are kept \
         (prune is off) and not checked: {plain}"
    );
    let (r, _) = ok(&m, &dest);
    assert_eq!((r.reruns, r.passes.len()), (1, 3), "{r:#?}");
    assert_eq!(r.warnings, [warned.as_str()]);
    let remembered = std::fs::read_to_string(&state).unwrap();
    assert!(
        remembered.ends_with(&format!("\t{plain}\n")),
        "{remembered}"
    );
    for _ in 0..2 {
        let (r, _) = ok(&m, &dest);
        assert_eq!((r.reruns, r.passes.len()), (0, 2), "{r:#?}");
        assert_eq!(r.warnings, [warned.as_str()]);
    }
    assert_eq!(std::fs::read_to_string(&state).unwrap(), remembered);

    // Changed here since the check marked it: checked again.
    std::fs::write(dest.join(plain), "another old index").unwrap();
    let (r, _) = ok(&m, &dest);
    assert_eq!(r.reruns, 1, "{r:#?}");
    assert_eq!(r.warnings, [warned.as_str()]);
    assert_ne!(std::fs::read_to_string(&state).unwrap(), remembered);

    // Shipped again: received and checked, and no longer remembered.
    std::fs::write(up.root.join(plain), &shipped).unwrap();
    let (r, _) = ok(&m, &dest);
    assert_eq!(r.reruns, 0, "{r:#?}");
    assert!(r.warnings.is_empty(), "{r:#?}");
    assert_eq!(read(&dest.join(plain)), shipped);
    assert!(!state.exists());
}

/// With prune off, an upstream that has none of the tree's Release
/// files (its dists/ gone or emptied, being rebuilt) is no dist
/// dropped: kept and left out of the checks, nothing would be checked
/// and the sync would pass as following it. It fails as a change
/// upstream does, after the reruns, and the trace stays the last good
/// sync's; once the upstream has them again, the sync is good.
#[test]
fn apt_mirror_without_prune_fails_when_the_upstream_has_no_release_files() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    up.publish("old", &["amd64"], &[("main", vec![a.clone()])]);
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let mut m = mirror(&d.url, Mode::Apt);
    m.trace = Some(trace());
    m.keyring = Some(keyring(&up));
    m.delete = false;
    ok(&m, &dest);
    let traced = |f: &str| read(&dest.join("project/trace").join(f));
    let (ours, hierarchy) = (traced("mirror.example"), traced("_hierarchy"));
    let aside = up.dir.path().join("dists-aside");
    std::fs::rename(up.root.join("dists"), &aside).unwrap();
    let (r, _) = run(&m, &dest, &AtomicBool::new(false));
    let r = r.unwrap();
    assert!(!r.ok, "{r:#?}");
    assert_eq!(r.reruns, RERUNS, "{r:#?}");
    let why = "the upstream has none of the 6 Release file(s) of this tree's dists now";
    assert!(r.error.as_deref().unwrap().contains(why), "{r:#?}");
    assert!(r.warnings.iter().all(|w| !w.contains("are kept")), "{r:#?}");
    assert_eq!(traced("mirror.example"), ours);
    assert_eq!(traced("_hierarchy"), hierarchy);
    assert!(dest.join("dists/stable/InRelease").is_file());

    // One dist dropped is kept, as before; the upstream whole again: good.
    std::fs::rename(&aside, up.root.join("dists")).unwrap();
    std::fs::remove_dir_all(up.dist_dir("old")).unwrap();
    let (r, _) = ok(&m, &dest);
    assert_eq!(r.reruns, 0, "{r:#?}");
    let kept = "3 Release file(s) the upstream no longer has are kept (prune is off) \
                and not checked: dists/old/InRelease, dists/old/Release, dists/old/Release.gpg";
    assert_eq!(r.warnings, [kept]);
    assert!(dest.join("project/trace/mirror.example").is_file());
}

fn inode(p: &Path) -> u64 {
    std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(p).unwrap())
}

/// With hard links (the default), a file rsync makes a link of another
/// it sent is received as much as that one: two pool files, links of
/// one file upstream, that change between syncs are both received, so
/// both are checked against their index; and an index that is a link
/// of its by-hash file, found stale here and received again by the
/// rerun either way, is checked again, not kept as one the upstream no
/// longer ships.
#[test]
fn apt_mirror_takes_files_made_hard_links_as_received() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    let comps =
        |deb: &std::path::PathBuf| [("main", vec![deb.clone()]), ("contrib", vec![deb.clone()])];
    up.publish("stable", &["amd64"], &comps(&a));
    let (main, contrib) = (up.pool_of("main", &a), up.pool_of("contrib", &a));
    assert_eq!(inode(&up.root.join(&main)), inode(&up.root.join(&contrib)));
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let mut m = mirror(&d.url, Mode::Apt);
    m.keyring = Some(keyring(&up));
    m.delete = false;
    assert!(m.hard_links);
    let received = |r: &RsyncReport| -> Vec<String> {
        let mut got: Vec<String> = r.passes.iter().flat_map(|p| p.received.clone()).collect();
        got.retain(|f| f.starts_with("pool/"));
        got.sort();
        got
    };
    let (r, _) = ok(&m, &dest);
    assert_eq!(received(&r), [contrib.clone(), main.clone()], "{r:#?}");
    assert_eq!(inode(&dest.join(&main)), inode(&dest.join(&contrib)));

    // Another build under the same name: both links change.
    std::thread::sleep(Duration::from_millis(1100));
    let b = up.deb("aa", "1.0", "amd64", "b");
    up.publish("stable", &["amd64"], &comps(&b));
    let (r, _) = ok(&m, &dest);
    assert_eq!(received(&r), [contrib.clone(), main.clone()], "{r:#?}");
    for p in [&main, &contrib] {
        assert_eq!(read(&dest.join(p)), read(&b));
    }

    // An index and its by-hash file, one file upstream and here.
    let index = "dists/stable/main/binary-amd64/Packages.gz";
    let by_hash = format!(
        "dists/stable/main/binary-amd64/by-hash/SHA256/{}",
        pkgpod_base::Digest::of(&read(&up.root.join(index))).hex()
    );
    std::fs::create_dir_all(up.root.join(&by_hash).parent().unwrap()).unwrap();
    std::fs::hard_link(up.root.join(index), up.root.join(&by_hash)).unwrap();
    let (r, _) = ok(&m, &dest);
    assert_eq!(inode(&dest.join(index)), inode(&dest.join(&by_hash)));
    assert!(r.warnings.is_empty(), "{r:#?}");
    // Not what the Release lists here, its size and time kept: the
    // check marks it, and the rerun receives it, sent or linked.
    let good = read(&dest.join(index));
    let t = std::fs::metadata(dest.join(index))
        .unwrap()
        .modified()
        .unwrap();
    let mut bad = good.clone();
    bad[good.len() - 1] ^= 1;
    std::fs::write(dest.join(index), &bad).unwrap();
    let f = std::fs::File::options().write(true).open(dest.join(index));
    f.unwrap().set_modified(t).unwrap();
    let (r, _) = ok(&m, &dest);
    assert_eq!(r.reruns, 1, "{r:#?}");
    assert!(r.passes[2].received.iter().any(|f| f == index), "{r:#?}");
    assert!(r.warnings.is_empty(), "{r:#?}");
    assert_eq!(read(&dest.join(index)), good);
}

/// Debian's archives keep a dist's Release files in `zzz-dists/` and
/// link them from `dists/<dist>/`, and name dists by links (`stable`):
/// the Release files read again at the end are the files the links
/// name, so the sync is good and writes its trace.
#[test]
fn apt_mirror_reads_release_files_that_are_links_again() {
    let Some(up) = Upstream::new() else { return };
    let a = up.deb("aa", "1.0", "amd64", "a");
    up.publish("trixie", &["amd64"], &[("main", vec![a])]);
    let kept = up.root.join("zzz-dists/trixie");
    std::fs::create_dir_all(&kept).unwrap();
    for name in ["InRelease", "Release", "Release.gpg"] {
        let at = up.root.join("dists/trixie").join(name);
        if !at.exists() {
            continue;
        }
        std::fs::rename(&at, kept.join(name)).unwrap();
        std::os::unix::fs::symlink(format!("../../zzz-dists/trixie/{name}"), &at).unwrap();
    }
    std::os::unix::fs::symlink("trixie", up.root.join("dists/stable")).unwrap();
    let Some(d) = Daemon::start(&up.root) else {
        return;
    };
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("m");
    let mut m = mirror(&d.url, Mode::Apt);
    m.trace = Some(trace());
    m.keyring = Some(keyring(&up));
    let (r, _) = ok(&m, &dest);
    assert_eq!(r.reruns, 0, "{r:#?}");
    assert!(dest.join("project/trace/mirror.example").is_file());
    assert!(dest.join("dists/stable/InRelease").is_file());
}
