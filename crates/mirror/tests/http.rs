// SPDX-License-Identifier: AGPL-3.0-only

//! The HTTP mirror engine against a local server: verbatim output, reruns,
//! deletes and the brake, failures that keep the previous dist, resume,
//! upstream quirks, by-hash, unsafe data, interruption.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{Resign, Server, Upstream, read, spoil, tree};
use pkgpod_base::addr::Address;
use pkgpod_deb::verify::Keyring;
use pkgpod_mirror::Error;
use pkgpod_mirror::fetch::Http;
use pkgpod_mirror::http::{Ctx, HttpMirror, SyncReport, sync};

struct Env {
    up: Upstream,
    srv: Server,
    out: tempfile::TempDir,
    http: Http,
}

impl Env {
    fn new() -> Option<Self> {
        let up = Upstream::new()?;
        let srv = Server::start(&up.root);
        Some(Self {
            up,
            srv,
            out: tempfile::tempdir().unwrap(),
            http: common::http(Duration::from_secs(10)).with_backoff(Duration::from_millis(10)),
        })
    }

    fn dest(&self) -> PathBuf {
        self.out.path().join("mirror")
    }

    fn mirror(&self, dists: &[&str]) -> HttpMirror {
        let src = Address::Http(common::source(&self.srv.url));
        let mut m = HttpMirror::at(&src, dists).unwrap();
        m.keyring = Some(Keyring::from_bytes(&self.up.key.public).unwrap());
        m.retries = 2;
        m.prune = true;
        m
    }

    fn run_with(
        &self,
        m: &HttpMirror,
        cancel: &AtomicBool,
        hook: &(dyn Fn(&str) + Sync),
    ) -> Result<SyncReport, Error> {
        let lines = Mutex::new(Vec::new());
        let log = |l: &str| {
            eprintln!("mirror: {l}");
            lines.lock().unwrap().push(l.to_string());
            hook(l);
        };
        let ctx = Ctx {
            http: &self.http,
            dest: &self.dest(),
            state_dir: &self.out.path().join("state"),
            cancel,
            log: &log,
        };
        sync(m, &ctx)
    }

    fn run(&self, m: &HttpMirror) -> SyncReport {
        self.run_with(m, &AtomicBool::new(false), &|_| {}).unwrap()
    }

    fn same(&self, rel: &str) -> bool {
        read(&self.up.root.join(rel)) == read(&self.dest().join(rel))
    }
}

fn ok(r: &SyncReport) {
    assert!(r.ok(), "{r:#?}");
}

#[test]
fn verbatim_subset_then_nothing_to_do() {
    let Some(e) = Env::new() else { return };
    let hello64 = e.up.deb("hello", "1.0", "amd64", "a");
    let hello_arm = e.up.deb("hello", "1.0", "arm64", "a");
    let tool = e.up.deb("tool", "2.0", "all", "a");
    let xtra = e.up.deb("xtra", "1.0", "amd64", "a");
    for dist in ["noble", "jammy"] {
        e.up.publish(
            dist,
            &["amd64", "arm64"],
            &[
                (
                    "main",
                    vec![hello64.clone(), hello_arm.clone(), tool.clone()],
                ),
                ("extra", vec![xtra.clone()]),
            ],
        );
    }
    let mut m = e.mirror(&["noble", "jammy"]);
    m.components = vec!["main".into()];
    m.architectures = vec!["amd64".into()];
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.pool_files, 2);
    assert_eq!(r.downloaded, 2);
    for dist in ["noble", "jammy"] {
        let d = format!("dists/{dist}");
        for f in ["InRelease", "Release", "Release.gpg"] {
            assert!(e.same(&format!("{d}/{f}")), "{d}/{f}");
        }
        let got = tree(&e.dest().join(&d));
        assert_eq!(
            got,
            [
                "InRelease",
                "Release",
                "Release.gpg",
                "main/binary-amd64/Packages",
                "main/binary-amd64/Packages.gz",
                "main/binary-amd64/Packages.xz",
                "main/binary-amd64/Release",
            ]
        );
        for f in &got {
            assert!(e.same(&format!("{d}/{f}")), "{d}/{f}");
        }
    }
    let pool = tree(&e.dest().join("pool"));
    assert_eq!(pool.len(), 2, "{pool:?}");
    for deb in [&hello64, &tool] {
        assert!(e.same(&e.up.pool_of("main", deb)));
    }
    assert!(!e.dest().join(e.up.pool_of("main", &hello_arm)).exists());
    // The mirror still verifies with the upstream key.
    let ring = Keyring::from_bytes(&e.up.key.public).unwrap();
    pkgpod_deb::verify::verify_inrelease(&ring, &read(&e.dest().join("dists/noble/InRelease")))
        .unwrap();

    // Second run: everything known, no pool request at all, and of the
    // indices only the three Release files per dist are fetched again,
    // and InRelease once more at the end (unchanged).
    let before = e.srv.requests_for("pool/").len();
    let dists_before = e.srv.requests_for("dists/").len();
    let r = e.run(&m);
    ok(&r);
    assert_eq!((r.downloaded, r.deleted, r.would_delete), (0, 0, 0));
    assert_eq!(e.srv.requests_for("pool/").len(), before);
    assert_eq!(e.srv.requests_for("dists/").len() - dists_before, 2 * 4);
    assert!(
        r.dists.iter().all(|d| d.indices_reused == d.indices),
        "{r:#?}"
    );
    for dist in ["noble", "jammy"] {
        for f in tree(&e.dest().join(format!("dists/{dist}"))) {
            assert!(e.same(&format!("dists/{dist}/{f}")), "{dist}/{f}");
        }
    }
    // A changed index upstream is fetched; the unchanged ones are not.
    let extra = e.up.deb("late", "1.0", "amd64", "z");
    e.up.publish(
        "noble",
        &["amd64", "arm64"],
        &[
            (
                "main",
                vec![
                    hello64.clone(),
                    hello_arm.clone(),
                    tool.clone(),
                    extra.clone(),
                ],
            ),
            ("extra", vec![xtra.clone()]),
        ],
    );
    let r = e.run(&m);
    ok(&r);
    // Packages, .gz, .xz changed; the per-component Release did not.
    assert_eq!(
        (r.dists[0].indices, r.dists[0].indices_reused),
        (4, 1),
        "{r:#?}"
    );
    assert_eq!(
        r.dists[1].indices_reused, r.dists[1].indices,
        "jammy unchanged"
    );
    assert!(e.same(&e.up.pool_of("main", &extra)));
}

#[test]
fn removed_upstream_prune_and_brake() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    let b = e.up.deb("bb", "1.0", "amd64", "b");
    e.up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a.clone(), b.clone()])],
    );
    let mut m = e.mirror(&["stable"]);
    ok(&e.run(&m));
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let gone = e.dest().join(e.up.pool_of("main", &b));

    m.prune = false;
    let r = e.run(&m);
    assert_eq!((r.deleted, r.would_delete), (0, 1));
    assert!(gone.exists());

    m.prune = true;
    m.max_delete = 0;
    let r = e.run(&m);
    assert!(r.brake && r.would_delete == 1 && r.deleted == 0, "{r:#?}");
    assert!(gone.exists());

    m.max_delete = 10;
    let r = e.run(&m);
    assert_eq!(r.deleted, 1);
    assert!(!gone.exists());
    assert!(!gone.parent().unwrap().exists(), "empty directories go too");
}

#[test]
fn failures_keep_the_previous_dist() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let mut m = e.mirror(&["stable"]);
    ok(&e.run(&m));
    let old_release = read(&e.dest().join("dists/stable/Release"));

    // A new package whose payload arrives corrupt: the dist stays as it was.
    let c = e.up.deb("cc", "1.0", "amd64", "c");
    e.up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a.clone(), c.clone()])],
    );
    let cpath = e.up.pool_of("main", &c);
    e.srv.faults().corrupt.insert(cpath.clone());
    let r = e.run(&m);
    assert!(!r.ok());
    let err = r.dists[0].error.clone().unwrap();
    assert!(
        err.contains("could not be fetched") && err.contains("sha256"),
        "{err}"
    );
    assert_eq!(read(&e.dest().join("dists/stable/Release")), old_release);
    assert!(e.dest().join(e.up.pool_of("main", &a)).exists());
    assert!(!e.dest().join(&cpath).exists(), "no corrupt file in place");
    assert!(
        tree(&e.dest().join("dists"))
            .iter()
            .all(|p| !p.contains(".pkgpod-"))
    );

    // 404 for it: an error, unless the path is on the ignore list.
    e.srv.faults().corrupt.clear();
    e.srv.faults().missing.insert(cpath.clone());
    let r = e.run(&m);
    assert!(
        r.dists[0].error.as_deref().unwrap().contains("HTTP 404"),
        "{r:#?}"
    );
    assert_eq!(r.missing_upstream, std::slice::from_ref(&cpath));
    m.ignore_missing.insert(cpath.clone());
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.ignored_missing, std::slice::from_ref(&cpath));
    assert!(e.same("dists/stable/Release"));

    // A key upstream did not sign with: nothing changes.
    e.srv.faults().missing.clear();
    let other = pkgpod_deb::testutil::TestKey::new().unwrap();
    m.keyring = Some(Keyring::from_bytes(&other.public).unwrap());
    let before = read(&e.dest().join("dists/stable/Release"));
    let r = e.run(&m);
    assert!(
        r.dists[0].error.as_deref().unwrap().contains("trusted key"),
        "{r:#?}"
    );
    assert_eq!(read(&e.dest().join("dists/stable/Release")), before);
}

#[test]
fn resume_and_servers_ignoring_ranges() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    let b = e.up.deb("bb", "1.0", "amd64", "b");
    e.up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a.clone(), b.clone()])],
    );
    let (pa, pb) = (e.up.pool_of("main", &a), e.up.pool_of("main", &b));
    let m = e.mirror(&["stable"]);

    // The connection drops after 200 bytes: the retry resumes with Range.
    e.srv.faults().cut_once.insert(pa.clone(), 200);
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.resumed, 1, "{r:#?}");
    let ranges: Vec<_> = e
        .srv
        .requests_for(&pa)
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    assert_eq!(ranges, [None, Some("bytes=200-".to_string())]);
    assert!(e.same(&pa));

    // A server that ignores Range sends everything again: still correct.
    std::fs::remove_file(e.dest().join(&pb)).unwrap();
    {
        let mut f = e.srv.faults();
        f.ignore_range = true;
        f.cut_once.insert(pb.clone(), 200);
    }
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.resumed, 0);
    assert!(e.same(&pb));

    // A stale partial with other content: discarded, fetched from zero.
    e.srv.faults().ignore_range = false;
    std::fs::remove_file(e.dest().join(&pa)).unwrap();
    std::fs::write(
        format!("{}.pkgpod-part", e.dest().join(&pa).display()),
        vec![b'x'; 100],
    )
    .unwrap();
    let r = e.run(&m);
    ok(&r);
    assert!(e.same(&pa));
    assert!(!Path::new(&format!("{}.pkgpod-part", e.dest().join(&pa).display())).exists());
}

#[test]
fn upstream_quirks() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "arm64", "a");
    e.up.publish("focal", &["arm64"], &[("main", vec![a.clone()])]);
    // An arch-all package that only binary-all lists.
    let all = e.up.deb("allonly", "1.0", "all", "x");
    let all_path = "pool/main/a/allonly/allonly_1.0_all.deb";
    std::fs::create_dir_all(e.up.root.join(all_path).parent().unwrap()).unwrap();
    std::fs::copy(&all, e.up.root.join(all_path)).unwrap();
    let h = pkgpod_deb::hash::hash_file(&all).unwrap();
    e.up.write_index(
        "focal",
        "main/binary-all/Packages",
        &format!(
            "Package: allonly\nVersion: 1.0\nArchitecture: all\nFilename: {all_path}\nSize: {}\nSHA256: {}\n",
            h.size, h.sha256
        ),
    );
    // No InRelease, no by-hash, an advertised component that is not
    // served, and a listed variant that answers 404.
    std::fs::remove_file(e.up.dist_dir("focal").join("main/binary-arm64/Packages.xz")).unwrap();
    e.up.resign(
        "focal",
        &["arm64"],
        &["main"],
        &Resign {
            no_inrelease: true,
            phantom: vec![
                "main/binary-arm64/Packages.xz".into(),
                "ghost/binary-arm64/Packages.gz".into(),
            ],
            extra_components: vec!["ghost".into()],
            ..Default::default()
        },
    );
    let mut m = e.mirror(&["focal"]);
    m.components = vec!["main".into()];
    let r = e.run(&m);
    ok(&r);
    assert!(!e.dest().join("dists/focal/InRelease").exists());
    assert!(e.same("dists/focal/Release") && e.same("dists/focal/Release.gpg"));
    assert!(e.same("dists/focal/main/binary-all/Packages.gz"));
    assert!(e.same(all_path));
    assert!(e.same(&e.up.pool_of("main", &a)));

    // Asking for the advertised but absent component fails that dist by name.
    m.components = vec!["main".into(), "ghost".into()];
    let r = e.run(&m);
    let err = r.dists[0].error.clone().unwrap();
    assert!(err.contains("ghost/binary-arm64/Packages"), "{err}");
    // An unknown component is a clear error too.
    m.components = vec!["nope".into()];
    let err = e.run(&m).dists[0].error.clone().unwrap();
    assert!(
        err.contains("\"nope\" is not in the dist's Release"),
        "{err}"
    );
}

#[test]
fn by_hash_and_upstream_changing_mid_sync() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    e.up.resign(
        "stable",
        &["amd64"],
        &["main"],
        &Resign {
            by_hash: true,
            ..Default::default()
        },
    );
    let gz =
        e.up.dist_dir("stable")
            .join("main/binary-amd64/Packages.gz");
    let sha = pkgpod_deb::hash::hash_file(&gz).unwrap().sha256;
    let by_hash = format!("dists/stable/main/binary-amd64/by-hash/SHA256/{sha}");
    // The first answer does not match Release, as during an upstream update.
    e.srv.faults().corrupt_once.insert(by_hash.clone());
    let r = e.run(&e.mirror(&["stable"]));
    ok(&r);
    assert_eq!(r.dists[0].restarts, 1, "{r:#?}");
    assert_eq!(e.srv.requests_for(&by_hash).len(), 2);
    assert!(e.same(&by_hash));
    assert!(e.same("dists/stable/main/binary-amd64/Packages.gz"));
}

/// apt asks by hash for the strongest hash Release lists: every one
/// listed that the mirror checks (SHA256, SHA512) has its by-hash file,
/// though upstream serves only some.
#[test]
fn by_hash_for_every_hash_release_lists() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a])]);
    e.up.resign(
        "stable",
        &["amd64"],
        &["main"],
        &Resign {
            by_hash: true,
            ..Default::default()
        },
    );
    ok(&e.run(&e.mirror(&["stable"])));
    let rel = String::from_utf8(read(&e.dest().join("dists/stable/Release"))).unwrap();
    assert!(rel.contains("\nSHA512:"), "{rel}");
    let dir = "main/binary-amd64";
    for index in ["Packages", "Packages.gz", "Packages.xz", "Release"] {
        let data = read(&e.up.dist_dir("stable").join(dir).join(index));
        let h = pkgpod_deb::hash::hash_bytes(&data);
        for (family, hash) in [("SHA256", h.sha256), ("SHA512", h.sha512)] {
            let p = format!("dists/stable/{dir}/by-hash/{family}/{hash}");
            assert_eq!(read(&e.dest().join(p)), data, "{index} by {family}");
        }
    }
}

/// An archive that lists SHA512 alone (Ubuntu's newest: its Release, its
/// Packages and Sources) is mirrored, each file checked by its SHA512
/// and its index files by-hash by it alone; the hash cache keeps each
/// file's sha256, read as it came (what a mirror's versions take it
/// by), and knows it unchanged by its SHA512 the next time. A pool file
/// another dist lists by SHA256 is the same file. An index file, or a
/// pool file, of the size listed but another SHA512 is refused: the
/// dist stays as it was.
#[test]
fn http_mirror_of_a_sha512_only_archive() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    let pa = e.up.pool_of("main", &a);
    let resign = |dist: &str| {
        let how = Resign {
            by_hash: true,
            sha512_only: true,
            ..Default::default()
        };
        e.up.resign(dist, &["amd64"], &["main"], &how);
    };
    // Its older dist lists SHA256 (and SHA512) as ever.
    e.up.publish("resolute", &["amd64"], &[("main", vec![a.clone()])]);
    e.up.publish("tenacious", &["amd64"], &[("main", vec![a.clone()])]);
    let dir = "pool/main/a/aa";
    let mut sums = String::new();
    for (name, body) in [("aa_1.0.dsc", "dsc"), ("aa_1.0.tar.xz", "tarball")] {
        std::fs::write(e.up.root.join(dir).join(name), body).unwrap();
        let h = pkgpod_deb::hash::hash_bytes(body.as_bytes());
        sums.push_str(&format!(" {} {} {name}\n", h.sha512, body.len()));
    }
    let sources = format!("Package: aa\nVersion: 1.0\nDirectory: {dir}\nChecksums-Sha512:\n{sums}");
    e.up.write_index("tenacious", "main/source/Sources", &sources);
    e.up.sha512_only("tenacious");
    resign("tenacious");
    let rel = String::from_utf8(read(&e.up.dist_dir("tenacious").join("Release"))).unwrap();
    assert!(
        rel.contains("\nSHA512:\n") && !rel.contains("SHA256"),
        "{rel}"
    );
    let packages =
        e.up.dist_dir("tenacious")
            .join("main/binary-amd64/Packages");
    let packages = String::from_utf8(read(&packages)).unwrap();
    assert!(packages.contains("\nSHA512: ") && !packages.contains("SHA256"));
    let mut m = e.mirror(&["resolute", "tenacious"]);
    m.sources = true;
    m.sources_if_listed = true;
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.pool_files, 3, "{r:#?}");
    for f in [
        &pa,
        &format!("{dir}/aa_1.0.tar.xz"),
        &"dists/tenacious/InRelease".to_string(),
    ] {
        assert!(e.same(f), "{f}");
    }
    let gz = "main/binary-amd64/Packages.gz";
    let h = pkgpod_deb::hash::hash_file(&e.up.dist_dir("tenacious").join(gz)).unwrap();
    let by_hash = format!(
        "dists/tenacious/main/binary-amd64/by-hash/SHA512/{}",
        h.sha512
    );
    assert!(e.same(&by_hash));
    let sha256 = e
        .dest()
        .join("dists/tenacious/main/binary-amd64/by-hash/SHA256");
    assert!(!sha256.exists());
    let state = e.out.path().join("state");
    let cache = pkgpod_mirror::cache::HashCache::load(&state);
    let tarball = format!("{dir}/aa_1.0.tar.xz");
    let want = pkgpod_mirror::fetch::sha256_hex(b"tarball");
    assert_eq!(
        cache.get(&tarball, &e.dest().join(&tarball)),
        Some(want.as_str())
    );
    // Again: nothing fetched, the cache knows each file by its SHA512.
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.downloaded, 0, "{r:#?}");

    // An index of the size listed, another SHA512 (as upstream serves it
    // by-hash and by name): refused after the dist is started over.
    let b = e.up.deb("bb", "1.0", "amd64", "b");
    let pb = e.up.pool_of("main", &b);
    e.up.publish(
        "tenacious",
        &["amd64"],
        &[("main", vec![a.clone(), b.clone()])],
    );
    e.up.write_index("tenacious", "main/source/Sources", &sources);
    e.up.sha512_only("tenacious");
    resign("tenacious");
    let index = e.up.dist_dir("tenacious").join(gz);
    let good = read(&index);
    let h = pkgpod_deb::hash::hash_bytes(&good);
    let by_hash =
        e.up.dist_dir("tenacious")
            .join("main/binary-amd64/by-hash/SHA512")
            .join(&h.sha512);
    spoil(&index);
    spoil(&by_hash);
    let m = e.mirror(&["tenacious"]);
    let r = e.run(&m);
    assert!(!r.ok(), "{r:#?}");
    let err = r.dists[0].error.clone().unwrap();
    assert!(
        err.contains(&format!("{gz} does not match Release")),
        "{err}"
    );
    assert!(!e.dest().join(&pb).exists());
    assert!(!e.same("dists/tenacious/InRelease"));
    std::fs::write(&index, &good).unwrap();
    std::fs::write(&by_hash, &good).unwrap();
    // A pool file of the size listed, another SHA512: not taken.
    spoil(&e.up.root.join(&pb));
    let r = e.run(&m);
    assert!(!r.ok(), "{r:#?}");
    let err = r.dists[0].error.clone().unwrap();
    assert!(err.contains(&format!("{pb}: sha512 ")), "{err}");
    assert!(!e.dest().join(&pb).exists());
    assert!(!e.same("dists/tenacious/InRelease"));
    std::fs::remove_file(e.up.root.join(&pb)).unwrap();
    std::fs::copy(&b, e.up.root.join(&pb)).unwrap();
    ok(&e.run(&m));
    assert!(e.same(&pb) && e.same("dists/tenacious/InRelease"));
}

/// A validly signed Release older than the one served is not taken
/// (unless allowed): the dist stays, and prune keeps what it names.
#[test]
fn an_older_release_is_not_taken() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    let b = e.up.deb("bb", "1.0", "amd64", "b");
    e.up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a.clone(), b.clone()])],
    );
    let mut m = e.mirror(&["stable"]);
    ok(&e.run(&m));
    let served = read(&e.dest().join("dists/stable/InRelease"));
    // The upstream as it was two years ago, without bb.
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    e.up.resign(
        "stable",
        &["amd64"],
        &["main"],
        &Resign {
            date: Some(time::OffsetDateTime::now_utc() - time::Duration::days(730)),
            ..Default::default()
        },
    );
    let r = e.run(&m);
    assert!(!r.ok(), "{r:#?}");
    let err = r.dists[0].error.clone().unwrap();
    assert!(err.contains("older than the one served"), "{err}");
    assert_eq!(read(&e.dest().join("dists/stable/InRelease")), served);
    assert_eq!(r.deleted, 0, "{r:#?}");
    assert!(e.dest().join(e.up.pool_of("main", &b)).exists());
    m.allow_older = true;
    ok(&e.run(&m));
    assert!(e.same("dists/stable/InRelease"));
}

/// The by-hash files of the Release a switch replaces stay until the
/// next switch, however old they are: a client that read that Release
/// just before still finds the indexes it names.
#[test]
fn by_hash_keeps_the_previous_generation() {
    let Some(e) = Env::new() else { return };
    let m = e.mirror(&["stable"]);
    let mut debs = Vec::new();
    let mut gens = Vec::new();
    for marker in ["a", "b", "c"] {
        debs.push(e.up.deb(&format!("p{marker}"), "1.0", "amd64", marker));
        e.up.publish("stable", &["amd64"], &[("main", debs.clone())]);
        e.up.resign(
            "stable",
            &["amd64"],
            &["main"],
            &Resign {
                by_hash: true,
                ..Default::default()
            },
        );
        let gz = read(
            &e.up
                .dist_dir("stable")
                .join("main/binary-amd64/Packages.gz"),
        );
        let h = pkgpod_deb::hash::hash_bytes(&gz);
        let paths = [("SHA256", h.sha256), ("SHA512", h.sha512)].map(|(family, hash)| {
            format!("dists/stable/main/binary-amd64/by-hash/{family}/{hash}")
        });
        ok(&e.run(&m));
        for path in &paths {
            assert_eq!(read(&e.dest().join(path)), gz);
            // Old: kept for what the served Release names, not for its age.
            std::fs::File::options()
                .write(true)
                .open(e.dest().join(path))
                .unwrap()
                .set_modified(std::time::SystemTime::now() - Duration::from_secs(30 * 86400))
                .unwrap();
        }
        gens.push((paths, gz));
    }
    let has = |g: &([String; 2], Vec<u8>)| {
        g.0.iter()
            .all(|p| e.dest().join(p).exists() && read(&e.dest().join(p)) == g.1)
    };
    let none = |g: &([String; 2], Vec<u8>)| g.0.iter().all(|p| !e.dest().join(p).exists());
    assert!(has(&gens[1]), "kept");
    assert!(none(&gens[0]), "two switches ago");
    // A sync with nothing new upstream is no switch.
    ok(&e.run(&m));
    assert!(has(&gens[1]), "still kept");
    assert!(has(&gens[2]));
    assert!(none(&gens[0]));
}

/// A pool file upstream rebuilt under the same name is put in place only
/// when its dist switches: while the dist fails, the file served is the
/// one its indexes name.
#[test]
fn a_rebuilt_pool_file_waits_for_its_dist() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let m = e.mirror(&["stable"]);
    ok(&e.run(&m));
    let pa = e.up.pool_of("main", &a);
    let before = read(&e.dest().join(&pa));
    let a2 = e.up.deb("aa", "1.0", "amd64", "rebuilt");
    let c = e.up.deb("cc", "1.0", "amd64", "c");
    e.up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a2.clone(), c.clone()])],
    );
    assert_eq!(e.up.pool_of("main", &a2), pa);
    e.srv.faults().missing.insert(e.up.pool_of("main", &c));
    let r = e.run(&m);
    assert!(!r.ok(), "{r:#?}");
    assert_eq!(read(&e.dest().join(&pa)), before, "what the indexes name");
    assert!(
        tree(&e.dest()).iter().all(|p| !p.contains(".pkgpod-")),
        "{:?}",
        tree(&e.dest())
    );
    e.srv.faults().missing.clear();
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.replaced, 1, "{r:#?}");
    assert!(e.same(&pa));
    assert!(e.same("dists/stable/InRelease"));
}

#[test]
fn the_hash_cache_is_written_only_when_it_changed() {
    use std::os::unix::fs::MetadataExt;
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let m = e.mirror(&["stable"]);
    ok(&e.run(&m));
    let file = e.out.path().join("state/hashes.tsv");
    let line = |rel: &str| {
        String::from_utf8(read(&file))
            .unwrap()
            .lines()
            .find(|l| l.ends_with(&format!("\t{rel}")))
            .map(String::from)
    };
    let pa = e.up.pool_of("main", &a);
    let first = line(&pa).expect("the pool file in the cache");

    // Nothing new upstream: nothing learnt, and the file stays as it is
    // (a write renames a new file over it).
    let ino = std::fs::metadata(&file).unwrap().ino();
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.downloaded, 0, "{r:#?}");
    assert_eq!(
        std::fs::metadata(&file).unwrap().ino(),
        ino,
        "an unchanged hash cache was written again"
    );

    // A pool file added, one rebuilt under its name, one removed: each
    // is written.
    let b = e.up.deb("bb", "1.0", "amd64", "b");
    e.up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a.clone(), b.clone()])],
    );
    ok(&e.run(&m));
    assert!(line(&e.up.pool_of("main", &b)).is_some());
    let a2 = e.up.deb("aa", "1.0", "amd64", "rebuilt");
    e.up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a2.clone(), b.clone()])],
    );
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.replaced, 1, "{r:#?}");
    let rebuilt = line(&pa).expect("the rebuilt file in the cache");
    assert_ne!(rebuilt, first);
    e.up.publish("stable", &["amd64"], &[("main", vec![b.clone()])]);
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.deleted, 1, "{r:#?}");
    assert_eq!(line(&pa), None);
}

#[test]
fn unsafe_upstream_paths() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let h = "0".repeat(64);
    for (filename, expect) in [
        ("../../outside.deb", "unsafe path"),
        ("dists/stable/Release", "points into dists/"),
    ] {
        e.up.write_index(
            "stable",
            "main/binary-amd64/Packages",
            &format!("Package: evil\nVersion: 1\nArchitecture: amd64\nFilename: {filename}\nSize: 1\nSHA256: {h}\n"),
        );
        e.up.resign("stable", &["amd64"], &["main"], &Resign::default());
        let r = e.run(&e.mirror(&["stable"]));
        let err = r.dists[0].error.clone().unwrap();
        assert!(err.contains(expect), "{err}");
        assert!(!e.out.path().join("outside.deb").exists());
        assert!(!e.dest().join("dists/stable").exists());
    }
}

#[test]
fn interrupted_before_the_switch() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let m = e.mirror(&["stable"]);
    ok(&e.run(&m));
    let old = read(&e.dest().join("dists/stable/InRelease"));

    let b = e.up.deb("bb", "1.0", "amd64", "b");
    e.up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a.clone(), b.clone()])],
    );
    // Stop as soon as the new indices are staged.
    let cancel = AtomicBool::new(false);
    let res = e.run_with(&m, &cancel, &|l| {
        if l.starts_with("stable: ") && l.contains("index file") {
            cancel.store(true, Ordering::Relaxed);
        }
    });
    assert!(matches!(res, Err(Error::Interrupted)), "{res:?}");
    assert_eq!(read(&e.dest().join("dists/stable/InRelease")), old);
    assert!(
        tree(&e.dest().join("dists"))
            .iter()
            .all(|p| !p.contains(".pkgpod-"))
    );
    assert!(e.out.path().join("state/hashes.tsv").is_file());
    let r = e.run(&m);
    ok(&r);
    assert!(e.same("dists/stable/InRelease"));
    assert!(e.same(&e.up.pool_of("main", &b)));
}

#[test]
fn failed_or_unmanaged_dists_keep_their_pool_files() {
    let Some(e) = Env::new() else { return };
    let j1 = e.up.deb("jj", "1.0", "amd64", "j1");
    let n1 = e.up.deb("nn", "1.0", "amd64", "n1");
    let n2 = e.up.deb("nn2", "1.0", "amd64", "n2");
    e.up.publish("jammy", &["amd64"], &[("main", vec![j1.clone()])]);
    e.up.publish(
        "noble",
        &["amd64"],
        &[("main", vec![n1.clone(), n2.clone()])],
    );
    let m = e.mirror(&["jammy", "noble"]);
    ok(&e.run(&m));

    // jammy gets a new version that cannot be fetched; noble drops nn2.
    let j2 = e.up.deb("jj", "2.0", "amd64", "j2");
    e.up.publish("jammy", &["amd64"], &[("main", vec![j2.clone()])]);
    e.up.publish("noble", &["amd64"], &[("main", vec![n1.clone()])]);
    e.srv.faults().missing.insert(e.up.pool_of("main", &j2));
    let r = e.run(&m);
    assert!(!r.dists[0].ok && r.dists[1].ok, "{r:#?}");
    assert_eq!(r.deleted, 1);
    assert!(
        e.dest().join(e.up.pool_of("main", &j1)).exists(),
        "jammy's old indices still use it"
    );
    assert!(!e.dest().join(e.up.pool_of("main", &n2)).exists());

    // A dist this configuration does not manage keeps its files too.
    e.srv.faults().missing.clear();
    let r = e.run(&e.mirror(&["noble"]));
    ok(&r);
    assert_eq!(r.deleted, 0);
    assert!(e.dest().join(e.up.pool_of("main", &j1)).exists());
}

#[test]
fn insecure_and_inrelease_only() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    {
        let mut f = e.srv.faults();
        f.missing.insert("dists/stable/Release".into());
        f.missing.insert("dists/stable/Release.gpg".into());
    }
    let mut m = e.mirror(&["stable"]);
    ok(&e.run(&m));
    assert_eq!(tree(&e.dest().join("dists/stable"))[0], "InRelease");
    m.keyring = None;
    ok(&e.run(&m));
}

#[test]
fn sources() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let dir = "pool/main/a/aa";
    let mut sums = String::new();
    for (name, body) in [("aa_1.0.dsc", "dsc"), ("aa_1.0.tar.xz", "tarball")] {
        std::fs::write(e.up.root.join(dir).join(name), body).unwrap();
        sums.push_str(&format!(
            " {} {} {name}\n",
            pkgpod_mirror::fetch::sha256_hex(body.as_bytes()),
            body.len()
        ));
    }
    e.up.write_index(
        "stable",
        "main/source/Sources",
        &format!("Package: aa\nVersion: 1.0\nDirectory: {dir}\nChecksums-Sha256:\n{sums}"),
    );
    e.up.resign("stable", &["amd64"], &["main"], &Resign::default());
    let mut m = e.mirror(&["stable"]);
    m.sources = true;
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.pool_files, 3);
    assert!(e.same(&format!("{dir}/aa_1.0.tar.xz")));
    // Turned off: the new indices have no Sources, so the source files
    // are unreferenced and go; the package stays.
    m.sources = false;
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.deleted, 2, "{r:#?}");
    assert!(!e.dest().join(format!("{dir}/aa_1.0.dsc")).exists());
    assert!(e.same(&e.up.pool_of("main", &a)));
}

#[test]
fn files_of_a_dist_that_failed_survive_and_are_not_fetched_again() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    let b = e.up.deb("bb", "1.0", "amd64", "b");
    e.up.publish("fresh", &["amd64"], &[("main", vec![a.clone(), b.clone()])]);
    let (pa, pb) = (e.up.pool_of("main", &a), e.up.pool_of("main", &b));
    e.srv.faults().missing.insert(pb.clone());
    let m = e.mirror(&["fresh"]);
    let r = e.run(&m);
    assert!(!r.dists[0].ok, "{r:#?}");
    assert_eq!(r.deleted, 0);
    assert!(e.same(&pa), "fetched for the failed dist and kept");
    let before = e.srv.requests_for(&pa).len();
    let r = e.run(&m);
    assert!(!r.dists[0].ok);
    assert_eq!(e.srv.requests_for(&pa).len(), before, "not fetched again");
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("no indices for fresh")),
        "{r:#?}"
    );
    e.srv.faults().missing.clear();
    ok(&e.run(&m));
}

#[test]
fn stalled_connection_times_out_and_resumes() {
    let Some(mut e) = Env::new() else { return };
    let timeout = Duration::from_millis(500);
    e.http = common::http(timeout).with_backoff(Duration::from_millis(10));
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let pa = e.up.pool_of("main", &a);
    e.srv.faults().stall_once.insert(pa.clone(), 200);
    let r = e.run(&e.mirror(&["stable"]));
    ok(&r);
    // The client hung up on the stall itself, once its read timeout had
    // passed and long before the server would have ended it. Timed at
    // the stall, not over the whole run, which a loaded machine slows.
    let stalls = e.srv.faults().stalls.clone();
    assert!(
        stalls.len() == 1 && stalls[0] >= timeout && stalls[0] < timeout * 10,
        "{stalls:?}"
    );
    assert_eq!(r.resumed, 1, "{r:#?}");
    let ranges: Vec<_> = e
        .srv
        .requests_for(&pa)
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    assert_eq!(ranges, [None, Some("bytes=200-".to_string())]);
    assert!(e.same(&pa));
}

#[test]
fn file_names_are_url_encoded() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0+git1~beta", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let pa = e.up.pool_of("main", &a);
    assert!(pa.contains('+'), "{pa}");
    let r = e.run(&e.mirror(&["stable"]));
    ok(&r);
    assert!(e.same(&pa));
}

#[test]
fn local_write_errors_stop_the_run() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let m = e.mirror(&["stable"]);
    ok(&e.run(&m));
    let b = e.up.deb("bb", "1.0", "amd64", "b");
    e.up.publish(
        "stable",
        &["amd64"],
        &[("main", vec![a.clone(), b.clone()])],
    );
    let pool_main = e.dest().join("pool/main");
    let mode = |m: u32| {
        std::fs::set_permissions(&pool_main, std::os::unix::fs::PermissionsExt::from_mode(m))
            .unwrap()
    };
    mode(0o555);
    if std::fs::write(pool_main.join("probe"), "x").is_ok() {
        mode(0o755);
        return; // running as root: permissions do not stop us
    }
    let res = e.run_with(&m, &AtomicBool::new(false), &|_| {});
    mode(0o755);
    assert!(matches!(res, Err(Error::Io(_))), "{res:?}");
    ok(&e.run(&m));
}

/// With `indexes` all, a mirror keeps every file the Release lists for
/// the components and architectures chosen (translations, Contents,
/// dep11, cnf, pdiffs with the patches their Index lists, by-hash too),
/// and none of another architecture or component, nor of udebs or
/// sources when those are off; a second run takes them over unread
/// from upstream. With packages, the package lists alone.
#[test]
fn http_mirror_indexes_all_takes_every_listed_index() {
    use pkgpod_mirror::fetch::sha256_hex;
    use pkgpod_mirror::http::Indexes;
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish(
        "noble",
        &["amd64", "arm64"],
        &[("main", vec![a.clone()]), ("extra", vec![])],
    );
    let d = e.up.dist_dir("noble");
    let gz = |t: &str| pkgpod_deb::index::gzip(t.as_bytes()).unwrap();
    let put = |p: &str, b: &[u8]| {
        std::fs::create_dir_all(d.join(p).parent().unwrap()).unwrap();
        std::fs::write(d.join(p), b).unwrap();
    };
    // A pdiff: its Index names a patch to download.
    let patch_name = "T-2026-12-04-0000.00-F-2026-12-03-0000.00.gz";
    let patch = gz("1a\nPackage: aa\n.\n");
    let index = format!(
        "SHA256-Current: {} 10\nSHA256-Download:\n {} {} {patch_name}\n",
        "0".repeat(64),
        sha256_hex(&patch),
        patch.len()
    );
    let wanted = [
        "main/i18n/Translation-en",
        "main/i18n/Translation-en.diff/Index",
        "main/Contents-amd64.gz",
        "main/Contents-all.gz",
        "main/dep11/Components-amd64.yml.gz",
        "main/dep11/icons-64x64.tar.gz",
        "main/cnf/Commands-amd64.xz",
        "main/binary-amd64/Packages.diff/Index",
        "Contents-amd64.gz",
    ];
    let unwanted = [
        "main/Contents-arm64.gz",
        "main/Contents-udeb-amd64.gz",
        "main/Contents-source.gz",
        "main/dep11/Components-arm64.yml.gz",
        "main/cnf/Commands-arm64.xz",
        "main/binary-arm64/Packages.diff/Index",
        "main/debian-installer/binary-amd64/Packages",
        "main/source/Sources",
        "main/installer-amd64/current/images/SHA256SUMS",
        "extra/i18n/Translation-en",
        "Contents-arm64.gz",
    ];
    for p in wanted.iter().chain(&unwanted) {
        if p.ends_with(".diff/Index") {
            put(p, index.as_bytes());
        } else if *p == "main/Contents-amd64.gz" {
            // Large: linked, and known by the hash cache.
            let big: Vec<u8> = (0..3u32 << 19).map(|i| (i * 7 % 251) as u8).collect();
            put(p, &big);
        } else {
            put(p, &gz(&format!("{p}\n")));
        }
    }
    e.up.resign(
        "noble",
        &["amd64", "arm64"],
        &["main", "extra"],
        &Resign {
            by_hash: true,
            ..Default::default()
        },
    );
    // The patches, which only their Index lists (not by hash upstream).
    for p in wanted.iter().chain(&unwanted) {
        if let Some(dir) = p.strip_suffix("/Index") {
            put(&format!("{dir}/{patch_name}"), &patch);
        }
    }
    let mut m = e.mirror(&["noble"]);
    m.components = vec!["main".into()];
    m.architectures = vec!["amd64".into()];
    m.indexes = Indexes::All;
    let r = e.run(&m);
    ok(&r);
    let patches = [
        format!("main/i18n/Translation-en.diff/{patch_name}"),
        format!("main/binary-amd64/Packages.diff/{patch_name}"),
    ];
    for p in wanted.iter().map(|p| p.to_string()).chain(patches.clone()) {
        assert!(e.same(&format!("dists/noble/{p}")), "{p}");
    }
    let bh = format!(
        "main/binary-amd64/Packages.diff/by-hash/SHA256/{}",
        sha256_hex(&patch)
    );
    assert_eq!(read(&e.dest().join("dists/noble").join(bh)), patch);
    for p in unwanted {
        assert!(!e.dest().join("dists/noble").join(p).exists(), "{p}");
    }
    // Again: every index taken over from the tree, none asked upstream.
    let asked = |e: &Env| e.srv.requests_for("dists/noble/main/Contents").len();
    let before = asked(&e);
    let r = e.run(&m);
    ok(&r);
    assert_eq!(r.dists[0].indices_reused, r.dists[0].indices, "{r:#?}");
    assert_eq!(asked(&e), before);
    let cache = String::from_utf8(read(&e.out.path().join("state/hashes.tsv"))).unwrap();
    let known = cache
        .lines()
        .any(|l| l.ends_with("\tdists/noble/main/Contents-amd64.gz"));
    assert!(known, "{cache}");
    // A file not what Release lists is fetched again, whole.
    std::fs::write(e.dest().join("dists/noble/main/Contents-amd64.gz"), "bad").unwrap();
    ok(&e.run(&m));
    assert!(e.same("dists/noble/main/Contents-amd64.gz"));

    // The package lists alone: the rest goes with the next switch.
    m.indexes = Indexes::Packages;
    ok(&e.run(&m));
    let left = tree(&e.dest().join("dists/noble"));
    let ok = left.iter().all(|p| {
        ["InRelease", "Release", "Release.gpg"].contains(&p.as_str())
            || p.starts_with("main/binary-amd64/") && !p.contains(".diff")
    });
    assert!(ok, "{left:#?}");
}

/// Copies the tree `from` over `to` (as an upstream that updates).
fn copy_over(from: &Path, to: &Path) {
    let st = std::process::Command::new("cp")
        .arg("-a")
        .arg(format!("{}/.", from.display()))
        .arg(to)
        .status()
        .unwrap();
    assert!(st.success());
}

/// An http mirror reads each dist's InRelease again after it switched:
/// changed meanwhile, the run goes again and the trace (with the
/// upstream's serial and hierarchy) is written after it; changing on
/// every run, the dist fails after two more runs and no trace is
/// written.
#[test]
fn http_mirror_trace_and_inrelease_read_again() {
    use pkgpod_mirror::trace::Trace;
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    let b = e.up.deb("bb", "1.0", "amd64", "b");
    let states = e.out.path().join("states");
    for (n, debs) in [vec![a.clone(), b.clone()], vec![a.clone()]]
        .into_iter()
        .enumerate()
    {
        e.up.publish("stable", &["amd64"], &[("main", debs)]);
        let at = states.join(n.to_string());
        std::fs::create_dir_all(&at).unwrap();
        copy_over(&e.up.root, &at);
    }
    let traces = e.up.root.join("project/trace");
    std::fs::create_dir_all(&traces).unwrap();
    std::fs::write(traces.join("master"), "Archive serial: 2026120402\n").unwrap();
    std::fs::write(traces.join("_hierarchy"), "master master up.example acme\n").unwrap();
    let mut m = e.mirror(&["stable"]);
    m.trace = Some(Trace {
        host: "mirror.example".into(),
        upstream: "up.example".into(),
    });
    // The states' Dates are a second apart when their publishing spans
    // one: going back to the older is a change here, not a refusal.
    m.allow_older = true;
    // The upstream moves on once, as the first run switches.
    let moved = AtomicBool::new(false);
    let (root, next) = (e.up.root.clone(), states.join("0"));
    let once = |l: &str| {
        if l.ends_with("switched to the new indices") && !moved.swap(true, Ordering::Relaxed) {
            copy_over(&next, &root);
        }
    };
    let r = e.run_with(&m, &AtomicBool::new(false), &once).unwrap();
    ok(&r);
    assert_eq!((r.reruns, r.serial.as_deref()), (1, Some("2026120402")));
    assert!(e.same("dists/stable/InRelease"));
    assert!(e.same(&e.up.pool_of("main", &b)));
    let trace = e.dest().join("project/trace");
    let text = std::fs::read_to_string(trace.join("mirror.example")).unwrap();
    assert!(text.contains("\nArchive serial: 2026120402\n"), "{text}");
    assert!(text.contains("\nUpstream-mirror: up.example\n"), "{text}");
    assert_eq!(
        std::fs::read_to_string(trace.join("_hierarchy")).unwrap(),
        "master master up.example acme\nmirror.example mirror.example mirror.example up.example\n"
    );

    // Moving on at every switch: failed after two more runs, no trace.
    std::fs::remove_dir_all(&trace).unwrap();
    let n = std::sync::atomic::AtomicUsize::new(0);
    let every = |l: &str| {
        if l.ends_with("switched to the new indices") {
            let i = (n.fetch_add(1, Ordering::Relaxed) + 1) % 2;
            copy_over(&states.join(i.to_string()), &root);
        }
    };
    let r = e.run_with(&m, &AtomicBool::new(false), &every).unwrap();
    assert!(!r.ok(), "{r:#?}");
    assert_eq!(r.reruns, 2, "{r:#?}");
    let err = r.dists[0].error.as_deref().unwrap();
    assert!(err.contains("changed upstream again"), "{err}");
    assert!(!trace.exists());
}

/// An http mirror's upstream secret goes with what it asks its source's
/// origin, and with nothing else: not to another origin a redirect
/// leads to (which serves the file all the same).
#[test]
fn http_mirror_secret_goes_to_its_origin_alone() {
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a.clone()])]);
    let pa = e.up.pool_of("main", &a);
    let other = Server::start(&e.up.root);
    e.srv
        .faults()
        .redirect
        .insert(pa.clone(), format!("{}{pa}", other.url));
    let value = "Bearer hello-token-1";
    let origin = common::source(&e.srv.url).origin();
    let http = common::http(Duration::from_secs(10))
        .with_auth(origin, value)
        .unwrap();
    let m = e.mirror(&["stable"]);
    let ctx = Ctx {
        http: &http,
        dest: &e.dest(),
        state_dir: &e.out.path().join("state"),
        cancel: &AtomicBool::new(false),
        log: &|l: &str| eprintln!("mirror: {l}"),
    };
    ok(&sync(&m, &ctx).unwrap());
    assert!(e.same(&pa));
    let asked = e.srv.faults().auths.clone();
    assert!(asked.iter().any(|(p, _)| *p == pa), "{asked:?}");
    let without: Vec<_> = asked
        .iter()
        .filter(|(_, v)| v.as_deref() != Some(value))
        .collect();
    assert!(without.is_empty(), "{without:?}");
    let there = other.faults().auths.clone();
    assert_eq!(there, [(pa.clone(), None)]);
}

/// An upstream that signs its InRelease as it serves it gives other
/// bytes of one Release each time: read again after the switch, that
/// is no change, and the run does not go again.
#[test]
fn http_mirror_takes_an_inrelease_signed_again_as_unchanged() {
    use pkgpod_deb::sign::Signer as _;
    let Some(e) = Env::new() else { return };
    let a = e.up.deb("aa", "1.0", "amd64", "a");
    e.up.publish("stable", &["amd64"], &[("main", vec![a])]);
    let Some(other) = pkgpod_deb::testutil::TestKey::new() else {
        return;
    };
    let dir = e.up.dist_dir("stable");
    let first = read(&dir.join("InRelease"));
    let again = other.signer().clearsign(&read(&dir.join("Release")));
    let again = again.unwrap();
    assert_ne!(again, first);
    let signed = AtomicBool::new(false);
    let hook = |l: &str| {
        if l.ends_with("switched to the new indices") && !signed.swap(true, Ordering::Relaxed) {
            std::fs::write(dir.join("InRelease"), &again).unwrap();
        }
    };
    let m = e.mirror(&["stable"]);
    let r = e.run_with(&m, &AtomicBool::new(false), &hook).unwrap();
    ok(&r);
    assert!(signed.load(Ordering::Relaxed));
    assert_eq!(r.reruns, 0, "{r:#?}");
    assert_eq!(read(&e.dest().join("dists/stable/InRelease")), first);
}
