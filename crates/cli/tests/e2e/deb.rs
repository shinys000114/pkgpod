// SPDX-License-Identifier: AGPL-3.0-only

//! Debian repositories with apt: binary and source packages, signing
//! keys.

use std::path::{Path, PathBuf};
use std::process::Command;

use pkgpod_deb::testutil::{build_deb, have};
use serde_json::Value;

use crate::common::*;
use crate::formats::{main_key, outcome, put_as, repo, succeeded, token, user};

/// A state for apt-get under the server's directory, with `dirs` made.
fn apt_state(s: &Server, dirs: &[&str]) -> PathBuf {
    let a = s.dir.path().join("apt");
    for d in dirs {
        std::fs::create_dir_all(a.join(d)).unwrap();
    }
    std::fs::write(a.join("status"), "").unwrap();
    a
}

/// apt-get `args` with its state in `dir`, which must succeed.
#[track_caller]
fn apt_ok(dir: &Path, args: &[&str]) {
    let (ok, out) = outcome(apt(dir, args));
    assert!(ok, "apt-get {args:?}: {out}");
}

/// A dist `name` of `repo`, its components `main`.
#[track_caller]
fn dist(s: &Server, repo: &str, name: &str) {
    let name = format!("name={name}");
    s.cli(&["op", repo, "dist-set", &name, "components=main", "-y"])
        .unwrap();
}

#[test]
fn deb_repository_with_apt() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    // Reached by its own address (host routing) on the serving listener.
    let addr = s.url("/team/ppa/");
    repo(&s, &format!("ppa -s urls={addr} -s origin=E2E"));
    dist(&s, "ppa", "noble");
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let one = build_deb(&debs, "hello-e2e", "1.0", "all", "xz", "");
    let out = s.cli(&["upload", "ppa", one.to_str().unwrap()]).unwrap();
    assert!(out.contains("version 3"), "{out}");

    // Not public: 401 without credentials, the content with a token.
    assert_eq!(get(&s.url("/team/ppa/dists/noble/InRelease"), None).0, 401);
    let tok = token(&s, "apt", "ppa", false);
    let packages = "/team/ppa/dists/noble/main/binary-all/Packages";
    let (st, body) = get(&s.url(packages), Some(("token", &tok)));
    assert_eq!(st, 200);
    assert!(body.contains("Package: hello-e2e"), "{body}");
    // The default /<name>/ address is gone once it has its own.
    let (st, _) = get(&s.url("/ppa/dists/noble/InRelease"), Some(("token", &tok)));
    assert_eq!(st, 404);

    // A read token cannot upload; a write token can, with PUT.
    let two = build_deb(&debs, "hello-e2e", "2.0", "all", "gzip", "");
    let put = |t: &str| {
        let deb = std::fs::read(&two).unwrap();
        put_as(&s, "/team/ppa/x/hello-e2e_2.0_all.deb?dists=noble", t, deb).0
    };
    assert_eq!(put(&tok), 403);
    s.cli(&["label", "set", "ppa", "before-two"]).unwrap();
    assert_eq!(put(&token(&s, "ci", "ppa", true)), 201);

    // apt sees version 2 now, version 1 in the snapshot.
    if have("apt-get") {
        let a = apt_state(
            &s,
            &[
                "etc/auth.conf.d",
                "etc/keyrings",
                "state/lists/partial",
                "cache/archives/partial",
            ],
        );
        // The key is published next to what it signs.
        let (st, key) = get(&s.url("/team/ppa/key.asc"), Some(("token", &tok)));
        assert_eq!(st, 200);
        assert!(key.contains("BEGIN PGP PUBLIC KEY BLOCK"), "{key}");
        let kr = a.join("etc/keyrings/pkgpod.asc");
        std::fs::write(&kr, key).unwrap();
        let auth = a.join("etc/auth.conf.d/pkgpod.conf");
        let port = s.serve_port;
        let machine = format!("machine http://127.0.0.1:{port}\nlogin token\npassword {tok}\n");
        std::fs::write(&auth, machine).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600)).unwrap();
        let src = |base: &str| {
            let line = format!("deb [signed-by={}] {base} noble main\n", kr.display());
            std::fs::write(a.join("etc/sources.list"), line).unwrap();
        };
        src(&addr);
        // An arm64 client finds the arch:all package too.
        for arch in [&[][..], &["-oAPT::Architecture=arm64"]] {
            let _ = std::fs::remove_file(a.join("hello-e2e_2.0_all.deb"));
            apt_ok(&a, &[arch, &["update"]].concat());
            apt_ok(&a, &[arch, &["download", "hello-e2e"]].concat());
            assert!(a.join("hello-e2e_2.0_all.deb").is_file(), "{arch:?}");
        }
        src(&format!("{addr}@before-two/"));
        apt_ok(&a, &["update"]);
        apt_ok(&a, &["download", "hello-e2e"]);
        assert!(a.join("hello-e2e_1.0_all.deb").is_file());
        // Downloads are counted by package (the pool file found by its
        // hash), not the indexes apt read; a label's too.
        let d = s.json(&["downloads", "ppa"]);
        let n = |v: &str| {
            let rows = d["packages"].as_array().unwrap();
            let row = rows
                .iter()
                .find(|p| p["name"] == "hello-e2e" && p["version"] == v);
            row.map(|p| p["n"].as_i64().unwrap())
        };
        assert_eq!((n("2.0"), n("1.0")), (Some(2), Some(1)), "{d}");
        assert_eq!(d["total"], 3, "{d}");
    }

    // Rollback through a plan.
    let plan = s.cli(&["rollback", "ppa", "before-two", "--plan"]).unwrap();
    let id = plan.split("pkgpod apply ").nth(1).unwrap();
    s.cli(&["apply", id.split_whitespace().next().unwrap()])
        .unwrap();
    let (_, body) = get(&s.url(packages), Some(("token", &tok)));
    let rolled = body.contains("Version: 1.0") && !body.contains("Version: 2.0");
    assert!(rolled, "{body}");
    let v = s.json(&["versions", "ppa"]);
    assert_eq!(v[0]["summary"], "rollback to version 3");

    // Public: anyone reads.
    s.cli(&["repo", "set", "ppa", "visibility=public"]).unwrap();
    assert_eq!(get(&s.url("/team/ppa/dists/noble/InRelease"), None).0, 200);
    // `-s` as create takes it, or nothing at all, which is refused.
    s.cli(&["repo", "set", "ppa", "-s", "description=Team packages"])
        .unwrap();
    let shown = s.json(&["repo", "show", "ppa"]);
    assert_eq!(shown["settings"]["description"], "Team packages");
    let e = s.cli(&["repo", "set", "ppa"]).unwrap_err();
    assert!(e.contains("nothing to change"), "{e}");
    // The host root lists it for anyone, now that it is public.
    let (st, body) = get(&s.url("/team/"), None);
    assert!(st == 200 && body.contains("href=\"ppa/\""), "{st} {body}");
}

#[test]
fn source_packages_with_apt() {
    if !have("gpg") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    repo(&s, "src -s visibility=public");
    dist(&s, "src", "noble");
    let root = s.dir.path().join("work");
    let upload = |dsc: &Path| s.cli(&["upload", "src", dsc.to_str().unwrap()]);
    let orig: &[u8] = b"upstream source, version 1.0\n";
    let one = write_source(
        &root.join("one"),
        "1.0-1",
        &[
            ("hello_1.0.orig.tar.gz", orig),
            ("hello_1.0-1.debian.tar.xz", b"packaging, revision 1\n"),
        ],
    );
    // Signed, as debsign leaves it: kept byte for byte.
    let signer = pkgpod_deb::testutil::TestKey::new().unwrap().signer();
    let text = std::fs::read(&one).unwrap();
    let signed = pkgpod_deb::sign::Signer::clearsign(&signer, &text).unwrap();
    std::fs::write(&one, &signed).unwrap();
    let out = upload(&one).unwrap();
    assert!(out.contains("added source hello 1.0-1"), "{out}");
    let pooled = reqwest::blocking::get(s.url("/src/pool/main/h/hello/hello_1.0-1.dsc"));
    assert_eq!(pooled.unwrap().bytes().unwrap().as_ref(), signed.as_slice());
    let (_, sources) = get(&s.url("/src/dists/noble/main/source/Sources"), None);
    let h = pkgpod_deb::hash::hash_bytes(&signed);
    let listed = format!(" {} {} hello_1.0-1.dsc", h.sha256, signed.len());
    assert!(sources.starts_with("Package: hello\n"), "{sources}");
    assert!(sources.contains(&listed), "{sources}");

    // The next revision shares the orig tarball, which the repository has.
    let two_dir = root.join("two");
    let two = write_source(
        &two_dir,
        "1.0-2",
        &[
            ("hello_1.0.orig.tar.gz", orig),
            ("hello_1.0-2.debian.tar.xz", b"packaging, revision 2\n"),
        ],
    );
    std::fs::remove_file(two_dir.join("hello_1.0.orig.tar.gz")).unwrap();
    upload(&two).unwrap();

    // What is refused: a .dsc without its files, a file no .dsc lists,
    // an orig tarball of the same name with other content.
    let three_dir = root.join("three");
    let debian = [("hello_1.0-3.debian.tar.xz", &b"packaging, revision 3\n"[..])];
    let three = write_source(&three_dir, "1.0-3", &debian);
    std::fs::remove_file(three_dir.join("hello_1.0-3.debian.tar.xz")).unwrap();
    let e = upload(&three).unwrap_err();
    assert!(e.contains("together with its files"), "{e}");
    let stray = root.join("stray.txt");
    std::fs::write(&stray, "not a package").unwrap();
    let (two, stray) = (two.to_str().unwrap(), stray.to_str().unwrap());
    let e = s.cli(&["upload", "src", two, stray]).unwrap_err();
    assert!(e.contains("no .dsc of this upload lists it"), "{e}");
    let four = write_source(
        &root.join("four"),
        "1.0-4",
        &[
            ("hello_1.0.orig.tar.gz", b"another upstream tarball\n"),
            ("hello_1.0-4.debian.tar.xz", b"packaging, revision 4\n"),
        ],
    );
    let e = upload(&four).unwrap_err();
    assert!(e.contains("one per name"), "{e}");
    // Half a source package is not a state the repository takes.
    let half = "dists/noble/main/hello_1.0-2_source/hello_1.0.orig.tar.gz";
    let e = s.cli(&["rm", "src", half, "-y"]).unwrap_err();
    assert!(e.contains("lacks hello_1.0.orig.tar.gz"), "{e}");

    let rm = "packages=hello_1.0-1_source";
    s.cli(&["op", "src", "remove", rm, "-y"]).unwrap();
    let (st, sources) = get(&s.url("/src/dists/noble/main/source/Sources"), None);
    assert_eq!(st, 200);
    assert!(sources.starts_with("Package: hello\n"), "{sources}");
    for (has, want) in [
        ("Version: 1.0-2", true),
        ("Version: 1.0-1", false),
        ("Directory: pool/main/h/hello", true),
        (" hello_1.0-2.dsc\n", true),
    ] {
        assert_eq!(sources.contains(has), want, "{has}: {sources}");
    }
    let (_, release) = get(&s.url("/src/dists/noble/Release"), None);
    assert!(release.contains("main/source/Sources.xz"), "{release}");
    // The shared tarball stays, for 1.0-2.
    for (f, want) in [
        ("hello_1.0.orig.tar.gz", 200),
        ("hello_1.0-1.debian.tar.xz", 404),
    ] {
        let st = get(&s.url(&format!("/src/pool/main/h/hello/{f}")), None).0;
        assert_eq!(st, want, "{f}");
    }
    let found = s.json(&["search", "hello"]);
    assert!(found.to_string().contains("source"), "{found}");

    if have("apt-get") {
        let a = apt_state(
            &s,
            &[
                "etc/keyrings",
                "state/lists/partial",
                "cache/archives/partial",
            ],
        );
        let (_, key) = get(&s.url("/src/key.asc"), None);
        let kr = a.join("etc/keyrings/k.asc");
        std::fs::write(&kr, key).unwrap();
        let line = format!(
            "deb-src [signed-by={}] {} noble main\n",
            kr.display(),
            s.url("/src/")
        );
        std::fs::write(a.join("etc/sources.list"), line).unwrap();
        apt_ok(&a, &["update"]);
        apt_ok(&a, &["source", "--download-only", "hello"]);
        for f in [
            "hello_1.0-2.dsc",
            "hello_1.0.orig.tar.gz",
            "hello_1.0-2.debian.tar.xz",
        ] {
            assert!(a.join(f).is_file(), "{f} not fetched");
        }
        let got = std::fs::read(a.join("hello_1.0.orig.tar.gz")).unwrap();
        assert_eq!(got, orig);
    }
}

#[test]
fn a_key_from_gpg_is_imported_and_signs() {
    if !have("gpg") || !have("gpgv") || !have("dpkg-deb") {
        return;
    }
    // A key as gpg makes it (an encryption subkey too), with a passphrase.
    let s = Server::start();
    let home = tempfile::Builder::new().prefix("gpgh").tempdir_in("/tmp");
    let home = home.unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(home.path(), mode).unwrap();
    let gpg = |args: &[&str]| {
        let o = Command::new("gpg")
            .arg("--homedir")
            .arg(home.path())
            .args([
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "pw-1",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        o.stdout
    };
    gpg(&[
        "--quick-gen-key",
        "gpg made <gpg@example.invalid>",
        "default",
        "default",
        "never",
    ]);
    let secret = s.dir.path().join("secret.asc");
    std::fs::write(&secret, gpg(&["--armor", "--export-secret-keys"])).unwrap();
    let public = gpg(&["--export"]);
    let pass = s.dir.path().join("pass");
    std::fs::write(&pass, "pw-1\n").unwrap();
    // A wrong passphrase is refused; the right one imports, from
    // standard input, as gpg pipes it.
    let wrong = s.dir.path().join("wrong");
    std::fs::write(&wrong, "nope\n").unwrap();
    let import = |from: &str, pass: &Path, stdin: &str| {
        let pass = pass.to_str().unwrap();
        s.cli_in(
            &["key", "import", "gpgkey", from, "--passphrase-file", pass],
            stdin,
        )
    };
    assert!(import(secret.to_str().unwrap(), &wrong, "").is_err());
    let out = import("-", &pass, &std::fs::read_to_string(&secret).unwrap()).unwrap();
    assert!(out.contains("gpg made"), "{out}");
    let _ = Command::new("gpgconf")
        .arg("--homedir")
        .arg(home.path())
        .args(["--kill", "all"])
        .status();
    repo(&s, "ppa -s visibility=public");
    s.cli(&["op", "ppa", "dist-set", "name=stable", "-y"])
        .unwrap();
    let deb = build_deb(s.dir.path(), "hello", "1.0", "amd64", "xz", "");
    s.cli(&["upload", "ppa", deb.to_str().unwrap()]).unwrap();
    // gpgv, with only the key gpg exported, checks what pkgpod signed.
    let ring = s.dir.path().join("ring.gpg");
    std::fs::write(&ring, &public).unwrap();
    let inrelease = s.dir.path().join("InRelease");
    let (_, text) = get(&s.url("/ppa/dists/stable/InRelease"), None);
    std::fs::write(&inrelease, text).unwrap();
    let mut gpgv = Command::new("gpgv");
    gpgv.arg("--keyring").arg(&ring).arg(&inrelease);
    succeeded(outcome(gpgv.output().unwrap()));
}

/// A repository with addresses names where apt finds it as it was at a
/// time (`Snapshots:`, `@SNAPSHOTID@` for apt to fill in), at its first
/// address, signed with the rest; a change of the addresses publishes
/// it again with the new one, and one without any names none.
#[test]
fn deb_release_snapshots_follow_the_urls() {
    if !have("gpg") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    let (one, two) = (s.url("/team/ppa/"), s.url("/other/ppa/"));
    let urls = format!("urls={one},{}", s.url("/third/ppa/"));
    repo(&s, &format!("ppa -s {urls} -s visibility=public"));
    dist(&s, "ppa", "noble");
    let release = |base: &str| {
        let (st, text) = get(&format!("{base}dists/noble/Release"), None);
        assert_eq!(st, 200, "{base}: {text}");
        let (_, signed) = get(&format!("{base}dists/noble/InRelease"), None);
        assert!(signed.contains(&text), "InRelease signs the same: {signed}");
        text.lines()
            .find_map(|l| l.strip_prefix("Snapshots: "))
            .map(String::from)
    };
    assert_eq!(release(&one), Some(format!("{one}@@SNAPSHOTID@/")));
    s.cli(&["repo", "set", "ppa", &format!("urls={two}")])
        .unwrap();
    assert_eq!(release(&two), Some(format!("{two}@@SNAPSHOTID@/")));
    let v = s.json(&["versions", "ppa"]);
    assert_eq!(v[0]["summary"], "republished", "{v}");
    // No address: served at /<name>/ of every listener, none to name.
    s.cli(&["repo", "set", "ppa", "urls="]).unwrap();
    assert_eq!(release(&s.url("/ppa/")), None);
    repo(&s, "plain -s visibility=public");
    dist(&s, "plain", "noble");
    assert_eq!(release(&s.url("/plain/")), None);
}

/// A repository made with `pool_layout=digest`: its packages, binary
/// and source, one directory further, named by their sha256 (a source
/// package's by its .dsc's), where apt finds them. The layout is the
/// one it was made with: a change is refused, and the setting stays.
#[test]
fn deb_pool_layout_by_digest() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    repo(&s, "dig -s pool_layout=digest -s visibility=public");
    dist(&s, "dig", "noble");
    let work = s.dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let deb = build_deb(&work, "hello", "1.0", "all", "xz", "");
    s.cli(&["upload", "dig", deb.to_str().unwrap()]).unwrap();
    let sha = |p: &Path| pkgpod_deb::hash::hash_bytes(&std::fs::read(p).unwrap()).sha256;
    let at = format!("/dig/pool/main/h/hello/{}/hello_1.0_all.deb", sha(&deb));
    let (_, pk) = get(&s.url("/dig/dists/noble/main/binary-all/Packages"), None);
    let listed = format!("Filename: {}\n", &at["/dig/".len()..]);
    assert!(pk.contains(&listed), "{pk}");
    assert_eq!(get(&s.url(&at), None).0, 200);
    let classic = "/dig/pool/main/h/hello/hello_1.0_all.deb";
    assert_eq!(get(&s.url(classic), None).0, 404);
    let dsc = write_source(
        &work.join("src"),
        "1.0-1",
        &[
            ("hello_1.0.orig.tar.gz", b"upstream source\n"),
            ("hello_1.0-1.debian.tar.xz", b"packaging\n"),
        ],
    );
    s.cli(&["upload", "dig", dsc.to_str().unwrap()]).unwrap();
    let dir = format!("pool/main/h/hello/{}", sha(&dsc));
    let (_, sources) = get(&s.url("/dig/dists/noble/main/source/Sources"), None);
    assert!(
        sources.contains(&format!("Directory: {dir}\n")),
        "{sources}"
    );
    let orig = s.url(&format!("/dig/{dir}/hello_1.0.orig.tar.gz"));
    assert_eq!(get(&orig, None).0, 200);

    if have("apt-get") {
        let a = apt_state(
            &s,
            &[
                "etc/keyrings",
                "state/lists/partial",
                "cache/archives/partial",
            ],
        );
        let (_, key) = get(&s.url("/dig/key.asc"), None);
        let kr = a.join("etc/keyrings/k.asc");
        std::fs::write(&kr, key).unwrap();
        let base = s.url("/dig/");
        let line = format!(
            "deb [signed-by={k}] {base} noble main\ndeb-src [signed-by={k}] {base} noble main\n",
            k = kr.display()
        );
        std::fs::write(a.join("etc/sources.list"), line).unwrap();
        apt_ok(&a, &["update"]);
        apt_ok(&a, &["download", "hello"]);
        apt_ok(&a, &["source", "--download-only", "hello"]);
        for f in [
            "hello_1.0_all.deb",
            "hello_1.0-1.dsc",
            "hello_1.0.orig.tar.gz",
        ] {
            assert!(a.join(f).is_file(), "{f} not fetched");
        }
    }

    let e = s
        .cli(&["repo", "set", "dig", "pool_layout=name"])
        .unwrap_err();
    assert!(
        e.contains("pool_layout is chosen when the repository is made"),
        "{e}"
    );
    let shown = s.json(&["repo", "show", "dig"]);
    assert_eq!(shown["settings"]["pool_layout"], "digest", "{shown}");
    assert_eq!(get(&s.url(&at), None).0, 200);
}

/// Waits until `done`, thirty seconds at most (a republish the server
/// starts on its own).
#[track_caller]
fn deb_until(what: &str, done: impl Fn() -> bool) {
    let t = std::time::Instant::now();
    while !done() {
        let late = t.elapsed() > std::time::Duration::from_secs(30);
        assert!(!late, "{what}: not in time");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// A key rotated to another: for its days the Release files are signed
/// by both, so gpgv with either key alone finds that key's good
/// signature and apt takes them with either; key.asc holds both and
/// the Release names both in Signed-By (with Valid-Until, where apt
/// reads it). Neither key is deleted or replaced by another meanwhile.
/// When the days are over (the server started again then) the next key
/// signs alone, as the default in the old one's place.
#[test]
fn deb_key_rotation_signs_with_both_then_the_next() {
    if !have("dpkg-deb") || !have("gpg") || !have("gpgv") {
        return;
    }
    let mut s = Server::start();
    main_key(&s);
    let next = "pkgpod e2e next <next@example.invalid>";
    s.cli(&["key", "generate", "next", next]).unwrap();
    repo(&s, "ppa -s visibility=public -s valid_days=7");
    dist(&s, "ppa", "noble");
    let deb = build_deb(s.dir.path(), "hello", "1.0", "all", "xz", "");
    s.cli(&["upload", "ppa", deb.to_str().unwrap()]).unwrap();
    let keys = s.json(&["key", "list"]);
    let fpr = |n: &str| {
        let k = keys.as_array().unwrap().iter().find(|k| k["name"] == n);
        k.unwrap()["fingerprint"].as_str().unwrap().to_string()
    };
    let (old, new) = (fpr("main"), fpr("next"));
    // Each key alone: armored for apt, binary for gpgv.
    let home = tempfile::Builder::new().prefix("gpgh").tempdir_in("/tmp");
    let home = home.unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(home.path(), mode).unwrap();
    let ring = |n: &str| {
        let asc = s.dir.path().join(format!("{n}.asc"));
        std::fs::write(&asc, s.cli(&["key", "public", n]).unwrap()).unwrap();
        let gpg = s.dir.path().join(format!("{n}.gpg"));
        let o = Command::new("gpg")
            .arg("--homedir")
            .arg(home.path())
            .args(["--batch", "--yes", "--dearmor", "-o"])
            .arg(&gpg)
            .arg(&asc)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        (asc, gpg)
    };
    let rings = [ring("main"), ring("next")];
    // What follows reads the repository across a start of the server.
    let (base, dir) = (s.url("/ppa/"), s.dir.path().to_path_buf());
    let fetched = |name: &str| {
        let (st, body) = get(&format!("{base}dists/noble/{name}"), None);
        assert_eq!(st, 200, "{name}: {body}");
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p
    };
    // The primary keys gpgv finds a good signature of, with `ring`.
    let valid = |ring: &Path| -> Vec<Vec<String>> {
        let ir = fetched("InRelease");
        let (gpg, rel) = (fetched("Release.gpg"), fetched("Release"));
        [vec![ir], vec![gpg, rel]]
            .iter()
            .map(|files| {
                let o = Command::new("gpgv")
                    .arg("--homedir")
                    .arg(home.path())
                    .args(["--status-fd", "1", "--keyring"])
                    .arg(ring)
                    .args(files)
                    .output()
                    .unwrap();
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter_map(|l| l.strip_prefix("[GNUPG:] VALIDSIG "))
                    .filter_map(|l| l.split_whitespace().last().map(String::from))
                    .collect()
            })
            .collect()
    };
    let release = || get(&format!("{base}dists/noble/Release"), None).1;
    let key_asc = || get(&format!("{base}key.asc"), None).1;
    assert_eq!(valid(&rings[0].1), [[old.clone()], [old.clone()]]);
    assert!(!release().contains("Signed-By"));

    let out = s.cli(&["key", "rotate", "main", "--to", "next"]).unwrap();
    assert!(out.contains("key main and next sign until"), "{out}");
    let e = s.cli(&["key", "delete", "next", "--force"]).unwrap_err();
    assert!(e.contains("is in a rotation"), "{e}");
    // Nor replaced by another key.
    let e = s.cli(&["key", "generate", "next", next, "--replace"]);
    assert!(e.unwrap_err().contains("is in a rotation"));
    let listed = s.json(&["key", "list"]);
    let main = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == "main");
    assert_eq!(main.unwrap()["rotation"]["to"], "next", "{listed}");
    deb_until("signed by both", || release().contains("Signed-By:"));
    let rel = release();
    assert!(
        rel.contains(&format!("\nSigned-By: {old},{new}\n")),
        "{rel}"
    );
    assert!(rel.contains("\nValid-Until: "), "{rel}");
    assert_eq!(valid(&rings[0].1), [[old.clone()], [old.clone()]]);
    assert_eq!(valid(&rings[1].1), [[new.clone()], [new.clone()]]);
    let both = key_asc();
    assert_eq!(both.matches("BEGIN PGP PUBLIC KEY BLOCK").count(), 1);
    let (st, api_key) = get(&format!("{}/api/v1/repos/ppa/key", s.api), None);
    assert_eq!((st, api_key), (200, both.clone()));
    let apt_with = |s: &Server, asc: &Path| {
        let a = apt_state(
            s,
            &[
                "etc/keyrings",
                "state/lists/partial",
                "cache/archives/partial",
            ],
        );
        let line = format!(
            "deb [signed-by={}] {} noble main\n",
            asc.display(),
            s.url("/ppa/")
        );
        std::fs::write(a.join("etc/sources.list"), line).unwrap();
        outcome(apt(&a, &["update"]))
    };
    if have("apt-get") {
        for (asc, _) in &rings {
            let (ok, said) = apt_with(&s, asc);
            assert!(ok && !said.contains("W: "), "{}: {said}", asc.display());
        }
    }

    // The days over: the next key alone, in the old one's place.
    let ended = "UPDATE settings SET value = 'main:next:1' WHERE name = 'key_rotations'";
    sql(&s, ended);
    s.restart();
    deb_until("signed by the next key", || {
        !release().contains("Signed-By:")
    });
    assert_eq!(valid(&rings[0].1), [Vec::<String>::new(), Vec::new()]);
    assert_eq!(valid(&rings[1].1), [[new.clone()], [new.clone()]]);
    assert_eq!(
        key_asc().trim(),
        s.cli(&["key", "public", "next"]).unwrap().trim()
    );
    let listed = s.json(&["key", "list"]);
    for k in listed.as_array().unwrap() {
        assert_eq!(k["default"], k["name"] == "next", "{listed}");
        assert_eq!(k["rotation"], serde_json::Value::Null, "{listed}");
    }
    let audited = audited_rows(&s, "main", "key rotation end");
    assert_eq!(audited.len(), 1, "{audited:?}");
    if have("apt-get") {
        let (ok, said) = apt_with(&s, &rings[1].0);
        assert!(ok && !said.contains("W: "), "{said}");
        let (ok, said) = apt_with(&s, &rings[0].0);
        assert!(!ok || said.contains("NO_PUBKEY"), "{said}");
    }
    s.cli(&["key", "delete", "main", "-y"]).unwrap();
}

/// The version numbers of `repo`, newest first.
fn deb_seqs(s: &Server, repo: &str) -> Vec<i64> {
    let v = s.json(&["versions", repo]);
    let rows = v.as_array().unwrap();
    rows.iter().map(|r| r["seq"].as_i64().unwrap()).collect()
}

/// `t` (unix seconds) as a time's address names it, `YYYYMMDDTHHMMSSZ`.
fn deb_snapshot_id(t: i64) -> String {
    let ts = jiff::Timestamp::from_second(t).unwrap();
    ts.strftime("%Y%m%dT%H%M%SZ").to_string()
}

/// Makes `repo`'s versions as if one was made an hour after the other,
/// from a month ago on (version n at the returned time + n hours).
fn deb_snapshot_hours(s: &Server, repo: &str) -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let start = (now - 30 * 86400) / 3600 * 3600;
    sql(
        s,
        &format!(
            "UPDATE versions SET created = {start} + seq * 3600,
                 replaced = CASE WHEN replaced IS NULL THEN NULL
                                 ELSE {start} + (seq + 1) * 3600 END
             WHERE repo = (SELECT id FROM repos WHERE name = '{repo}')"
        ),
    );
    start
}

/// `apt update --snapshot <time>` with nothing set on the client nor an
/// origin given: apt reads the Snapshots line of the Release an update
/// brought (apt 2.8 reads it where the Release has an Origin or a Label,
/// and the repository, made with urls, has its name as origin), asks for
/// `@<time>/` under the address, is sent to the number of the version
/// current then, and takes it (signed now, without an end of
/// validity), its by-hash indexes and its packages; the time a version
/// after, that one.
#[test]
fn deb_snapshot_time_with_apt_and_no_client_setting() {
    if !have("dpkg-deb") || !have("gpg") || !have("apt-get") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    let base = s.url("/team/ppa/");
    // No origin given: made with urls, it gets its name as one.
    let spec = format!("ppa -s urls={base} -s visibility=public -s valid_days=1");
    repo(&s, &spec);
    dist(&s, "ppa", "noble");
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let mut seqs = Vec::new();
    for v in ["1.0", "2.0"] {
        let deb = build_deb(&debs, "hello", v, "all", "xz", "");
        s.cli(&["upload", "ppa", deb.to_str().unwrap()]).unwrap();
        seqs.push(deb_seqs(&s, "ppa")[0]);
    }
    let start = deb_snapshot_hours(&s, "ppa");
    let id = |seq: i64, past: i64| deb_snapshot_id(start + seq * 3600 + past);
    let (one, two) = (id(seqs[0], 1800), id(seqs[1], 0));

    let a = apt_state(
        &s,
        &[
            "etc/keyrings",
            "state/lists/partial",
            "cache/archives/partial",
        ],
    );
    let (_, key) = get(&format!("{base}key.asc"), None);
    let kr = a.join("etc/keyrings/ppa.asc");
    std::fs::write(&kr, key).unwrap();
    let line = format!("deb [signed-by={}] {base} noble main\n", kr.display());
    std::fs::write(a.join("etc/sources.list"), line).unwrap();
    apt_ok(&a, &["update"]);
    for (id, want) in [(&one, "1.0"), (&two, "2.0")] {
        let (ok, said) = outcome(apt(&a, &["update", "--snapshot", id]));
        assert!(ok && !said.contains("W: "), "{id}: {said}");
        apt_ok(&a, &["download", "--snapshot", id, "hello"]);
        let deb = a.join(format!("hello_{want}_all.deb"));
        assert!(deb.is_file(), "{id}: hello {want} not fetched");
        std::fs::remove_file(deb).unwrap();
        // Read at the time's address, its by-hash index too.
        let lists = std::fs::read_dir(a.join("state/lists")).unwrap();
        let names: Vec<String> = lists
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        let at = format!("_team_ppa_%40{id}_dists_noble_InRelease");
        assert!(names.iter().any(|n| n.ends_with(&at)), "{names:?}");
    }
    let r = send_as(
        reqwest::Method::GET,
        &format!("{base}@{one}/dists/noble/InRelease"),
        Who::Anon,
        "",
    );
    let to = format!("/team/ppa/@{}/dists/noble/InRelease", seqs[0]);
    assert_eq!((r.status, r.h("location")), (302, Some(to)));
    // The current address is as published.
    let (_, rel) = get(&format!("{base}dists/noble/Release"), None);
    assert!(rel.contains("\nValid-Until: "), "{rel}");
    assert!(rel.starts_with("Origin: ppa\n"), "{rel}");
    let (_, rel) = get(&format!("{base}@{one}/dists/noble/Release"), None);
    assert!(!rel.contains("Valid-Until"), "{rel}");
}

/// The primary fingerprints whose good signature gpgv finds on `files`
/// (an InRelease; or Release.gpg and Release) with the keys of `ring`
/// alone, in a gpg home of `home`.
fn deb_signers(home: &Path, ring: &Path, files: &[&Path]) -> Vec<String> {
    let o = Command::new("gpgv")
        .arg("--homedir")
        .arg(home)
        .args(["--status-fd", "1", "--keyring"])
        .arg(ring)
        .args(files)
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter_map(|l| l.strip_prefix("[GNUPG:] VALIDSIG "))
        .filter_map(|l| l.split_whitespace().last().map(String::from))
        .collect()
}

/// A label's address (and a version number's) serves the version's
/// Release files without Valid-Until, signed by the repository's key as
/// it is now: before a rotation by the old key, during it by both (with
/// Signed-By naming both), after it by the next key alone, whose key.asc
/// it gives, so apt takes it with the current key. The current address
/// keeps what it published, Valid-Until too.
#[test]
fn deb_snapshot_label_is_signed_by_the_current_key() {
    if !have("dpkg-deb") || !have("gpg") || !have("gpgv") {
        return;
    }
    let mut s = Server::start();
    main_key(&s);
    let next = "pkgpod e2e next <next@example.invalid>";
    s.cli(&["key", "generate", "next", next]).unwrap();
    repo(&s, "ppa -s visibility=public -s valid_days=7");
    dist(&s, "ppa", "noble");
    let deb = build_deb(s.dir.path(), "hello", "1.0", "all", "xz", "");
    s.cli(&["upload", "ppa", deb.to_str().unwrap()]).unwrap();
    s.cli(&["label", "set", "ppa", "rel1"]).unwrap();
    let seq = deb_seqs(&s, "ppa")[0];
    let keys = s.json(&["key", "list"]);
    let fpr = |n: &str| {
        let k = keys.as_array().unwrap().iter().find(|k| k["name"] == n);
        k.unwrap()["fingerprint"].as_str().unwrap().to_string()
    };
    let (old, new) = (fpr("main"), fpr("next"));
    let home = tempfile::Builder::new().prefix("gpgh").tempdir_in("/tmp");
    let home = home.unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(home.path(), mode).unwrap();
    let ring = |n: &str| {
        let asc = s.dir.path().join(format!("{n}.asc"));
        std::fs::write(&asc, s.cli(&["key", "public", n]).unwrap()).unwrap();
        let gpg = s.dir.path().join(format!("{n}.gpg"));
        let o = Command::new("gpg")
            .arg("--homedir")
            .arg(home.path())
            .args(["--batch", "--yes", "--dearmor", "-o"])
            .arg(&gpg)
            .arg(&asc)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        (asc, gpg)
    };
    let rings = [ring("main"), ring("next")];
    // Read across a start of the server: the same port.
    let (base, dir) = (s.url("/ppa/"), s.dir.path().to_path_buf());
    let fetched = |at: &str, name: &str| {
        let (st, body) = get(&format!("{base}{at}dists/noble/{name}"), None);
        assert_eq!(st, 200, "{at}{name}: {body}");
        let p = dir.join(name);
        std::fs::write(&p, &body).unwrap();
        (p, body)
    };
    // Each way of reading it (InRelease; Release.gpg with Release):
    // who signed it, for each key alone; and its Release text.
    let signed = |at: &str| {
        let ((ir, inrelease), (gpg, _), (rel, text)) = (
            fetched(at, "InRelease"),
            fetched(at, "Release.gpg"),
            fetched(at, "Release"),
        );
        assert!(inrelease.contains(&text), "{at}: InRelease signs Release");
        let by: Vec<[Vec<String>; 2]> = rings
            .iter()
            .map(|(_, r)| {
                [
                    deb_signers(home.path(), r, &[&ir]),
                    deb_signers(home.path(), r, &[&gpg, &rel]),
                ]
            })
            .collect();
        (by, text)
    };
    let (none, one, two) = (Vec::new(), vec![old.clone()], vec![new.clone()]);
    let (by, text) = signed("");
    assert_eq!(
        by,
        [[one.clone(), one.clone()], [none.clone(), none.clone()]]
    );
    assert!(text.contains("\nValid-Until: "), "{text}");
    for at in ["@rel1/".to_string(), format!("@{seq}/")] {
        let (by, text) = signed(&at);
        assert_eq!(
            by,
            [[one.clone(), one.clone()], [none.clone(), none.clone()]]
        );
        assert!(
            !text.contains("Valid-Until") && !text.contains("Signed-By"),
            "{text}"
        );
    }

    // During a rotation: both, as a version published now.
    s.cli(&["key", "rotate", "main", "--to", "next"]).unwrap();
    let (by, text) = signed("@rel1/");
    assert_eq!(by, [[one.clone(), one.clone()], [two.clone(), two.clone()]]);
    assert!(
        text.contains(&format!("\nSigned-By: {old},{new}\n")),
        "{text}"
    );
    assert!(!text.contains("Valid-Until"), "{text}");

    // Over: the next key alone, its key.asc at the label's address.
    let ended = "UPDATE settings SET value = 'main:next:1' WHERE name = 'key_rotations'";
    sql(&s, ended);
    s.restart();
    deb_until("published with the next key", || {
        let (_, rel) = get(&format!("{base}dists/noble/Release"), None);
        !rel.contains("Signed-By:")
    });
    let (by, text) = signed("@rel1/");
    assert_eq!(
        by,
        [[none.clone(), none.clone()], [two.clone(), two.clone()]]
    );
    assert!(
        !text.contains("Valid-Until") && !text.contains("Signed-By"),
        "{text}"
    );
    let (st, key) = get(&format!("{base}@rel1/key.asc"), None);
    assert_eq!(st, 200);
    let next_key = s.cli(&["key", "public", "next"]).unwrap();
    assert_eq!(key.trim(), next_key.trim());
    // A component's Release is the version's, as its dist's lists it.
    let comp = "dists/noble/main/binary-all/Release";
    let (_, stored) = get(&format!("{base}{comp}"), None);
    assert_eq!(get(&format!("{base}@rel1/{comp}"), None), (200, stored));
    if have("apt-get") {
        let a = apt_state(
            &s,
            &[
                "etc/keyrings",
                "state/lists/partial",
                "cache/archives/partial",
            ],
        );
        let line = format!(
            "deb [signed-by={}] {base}@rel1/ noble main\n",
            rings[1].0.display()
        );
        std::fs::write(a.join("etc/sources.list"), line).unwrap();
        let (ok, said) = outcome(apt(&a, &["update"]));
        assert!(ok && !said.contains("W: "), "{said}");
        apt_ok(&a, &["download", "hello"]);
        assert!(a.join("hello_1.0_all.deb").is_file());
    }
}

/// A by-hash index of a version kept, asked for at the current address
/// long after a newer one replaced it (apt read the older InRelease,
/// or holds it), is found through the record of the paths each version
/// held, by SHA256 and SHA512; not one of a later version than the one
/// asked, nor a hash no version held, nor once retention took every
/// version that held it.
#[test]
fn deb_snapshot_by_hash_of_an_older_version() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    repo(&s, "ppa -s visibility=public");
    dist(&s, "ppa", "noble");
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    // The by-hash names of the index of binary-all, each algorithm's.
    let by_hash = |at: &str| -> Vec<String> {
        let (_, rel) = get(&s.url(&format!("/ppa/{at}dists/noble/Release")), None);
        let mut out = Vec::new();
        for algo in ["SHA256", "SHA512"] {
            let table = rel.split(&format!("\n{algo}:\n")).nth(1).unwrap();
            let line = table
                .lines()
                .take_while(|l| l.starts_with(' '))
                .find(|l| l.ends_with(" main/binary-all/Packages"))
                .unwrap();
            let hash = line.split_whitespace().next().unwrap();
            out.push(format!(
                "/ppa/{at}dists/noble/main/binary-all/by-hash/{algo}/{hash}"
            ));
        }
        out
    };
    let mut names = Vec::new();
    for v in ["1.0", "2.0"] {
        let deb = build_deb(&debs, "hello", v, "all", "xz", "");
        s.cli(&["upload", "ppa", deb.to_str().unwrap()]).unwrap();
        names.push(by_hash(""));
    }
    s.cli(&[
        "label",
        "set",
        "ppa",
        "first",
        "-v",
        &(deb_seqs(&s, "ppa")[0] - 1).to_string(),
    ])
    .unwrap();
    // Made two days ago, the older replaced then: long past a day.
    sql(
        &s,
        "UPDATE versions SET created = created - 172800,
             replaced = replaced - 172800",
    );
    for p in names[0].iter().chain(&names[1]) {
        let (st, body) = get(&s.url(p), None);
        assert_eq!(st, 200, "{p}");
        let v = if names[0].contains(p) { "1.0" } else { "2.0" };
        assert!(body.contains(&format!("Version: {v}\n")), "{p}: {body}");
    }
    // Not a later version's at the label's address.
    let later = names[1][0].replacen("/ppa/", "/ppa/@first/", 1);
    assert_eq!(get(&s.url(&later), None).0, 404);
    let earlier = names[0][0].replacen("/ppa/", "/ppa/@first/", 1);
    assert_eq!(get(&s.url(&earlier), None).0, 200);
    let none = format!(
        "/ppa/dists/noble/main/binary-all/by-hash/SHA256/{}",
        "0".repeat(64)
    );
    assert_eq!(get(&s.url(&none), None).0, 404);
    // Retention took the older versions: their names are gone.
    s.cli(&["label", "delete", "ppa", "first", "-y"]).unwrap();
    sql(
        &s,
        "DELETE FROM versions WHERE seq < (SELECT max(seq) FROM versions)",
    );
    for p in &names[0] {
        assert_eq!(get(&s.url(p), None).0, 404, "{p}");
    }
    assert_eq!(get(&s.url(&names[1][0]), None).0, 200);
}

/// A file of `body` at `path` under mirror `name`'s tree, its
/// directories made.
fn mirror_file(s: &Server, name: &str, path: &str, body: &str) {
    let p = s
        .dir
        .path()
        .join("data/storages/main/trees")
        .join(name)
        .join(path);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

/// A change that leaves a package's dependency unmet says so (its plan,
/// the upload's answer), keeps what it found with its version, and is
/// refused with deps_check=block; the dists deps_from names (a mirror,
/// a hosted repository) meet what the dist does not.
#[test]
fn deb_deps_plan_warns_blocks_and_reads_deps_from() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    for r in ["acme", "base"] {
        repo(&s, &format!("{r} -s sign=false"));
        s.cli(&[
            "op",
            r,
            "dist-set",
            "name=stable",
            "components=main",
            "architectures=amd64",
            "-y",
        ])
        .unwrap();
    }
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let deb = |name: &str, version: &str, extra: &str| {
        let p = build_deb(&debs, name, version, "amd64", "xz", extra);
        p.to_str().unwrap().to_string()
    };
    let missing = |s: &Server| {
        let v = s.json(&["versions", "acme"]);
        let m = &v[0]["checks"]["deps"]["dists"]["stable"]["missing"];
        m.as_array()
            .unwrap()
            .iter()
            .map(|x| {
                format!(
                    "{} {}",
                    x["package"].as_str().unwrap(),
                    x["needs"].as_str().unwrap()
                )
            })
            .collect::<Vec<_>>()
    };

    // A need nothing meets: told, and kept with the version.
    let hello = deb(
        "hello",
        "1.0.0",
        "Depends: libacme (>= 2), libc6 | libc6.1\n",
    );
    let out = s.cli_said(&["upload", "acme", &hello]).unwrap();
    let said = "warning: hello 1.0.0 (amd64) in stable needs libacme (>= 2), which neither stable nor deps_from has";
    assert!(out.contains(said), "{out}");
    assert!(out.contains("needs libc6 | libc6.1"), "{out}");
    assert_eq!(
        missing(&s),
        ["hello libacme (>= 2)", "hello libc6 | libc6.1"]
    );
    let v = s.json(&["versions", "acme"]);
    assert_eq!(v[0]["checks"]["deps"]["dists"]["stable"]["unmet"], 2, "{v}");
    // What was unmet before is not told again.
    let tool = deb("tool", "1.0.0", "");
    let out = s.cli_said(&["upload", "acme", &tool]).unwrap();
    assert!(!out.contains("warning"), "{out}");
    assert_eq!(missing(&s).len(), 2);

    // A plan says it before it is applied; with deps_check=block it is
    // refused, an upload too, and no version is made.
    let extra = deb("hello-extra", "1.0.0", "Depends: libnone\n");
    s.cli(&["upload", "base", &extra]).unwrap();
    let path = "dists/stable/main/hello-extra_1.0.0_amd64.deb";
    let out = s
        .cli_said(&["promote", "base", "acme", path, "--plan"])
        .unwrap();
    assert!(
        out.contains("warning: hello-extra 1.0.0 (amd64) in stable needs libnone"),
        "{out}"
    );
    assert!(out.contains("pkgpod apply "), "{out}");
    s.cli(&["repo", "set", "acme", "deps_check=block"]).unwrap();
    let before = s.json(&["versions", "acme"]).as_array().unwrap().len();
    let err = s.cli(&["promote", "base", "acme", path, "-y"]).unwrap_err();
    assert!(
        err.contains("needs libnone") && err.contains("deps_check=block"),
        "{err}"
    );
    let err = s.cli(&["upload", "acme", &extra]).unwrap_err();
    assert!(err.contains("deps_check=block"), "{err}");
    assert_eq!(
        s.json(&["versions", "acme"]).as_array().unwrap().len(),
        before
    );

    // deps_from names repositories there, of deb, that its setter reads.
    for (bad, why) in [
        ("deps_from=nothing", "no repository nothing"),
        ("deps_from=a:b", "give a repository"),
    ] {
        let err = s.cli(&["repo", "set", "acme", bad]).unwrap_err();
        assert!(err.contains(why), "{bad}: {err}");
    }
    s.mkrepo("notes --format files");
    let err = s
        .cli(&["repo", "set", "acme", "deps_from=notes"])
        .unwrap_err();
    assert!(err.contains("not a deb hosted one or mirror"), "{err}");

    // A mirror's dist, read by the sums its Release lists.
    repo(
        &s,
        "debian -k mirror -s source=http://127.0.0.1:9/ -s dists=stable",
    );
    let packages = "Package: libacme\nVersion: 2.1\nArchitecture: amd64\nDescription: x\n\nPackage: libc6\nVersion: 2.36\nArchitecture: amd64\nMulti-Arch: same\n";
    let sha: String = {
        use sha2::Digest as _;
        let d = sha2::Sha256::digest(packages.as_bytes());
        d.iter().map(|b| format!("{b:02x}")).collect()
    };
    let release = format!(
        "Suite: stable\nComponents: main\nArchitectures: amd64\nSHA256:\n {sha} {} main/binary-amd64/Packages\n",
        packages.len()
    );
    mirror_file(&s, "debian", "dists/stable/Release", &release);
    mirror_file(
        &s,
        "debian",
        "dists/stable/main/binary-amd64/Packages",
        packages,
    );
    s.cli(&["repo", "set", "acme", "deps_from=debian"]).unwrap();
    let again = deb("hello", "1.0.1", "Depends: libacme (>= 2), libc6\n");
    let out = s.cli_said(&["upload", "acme", &again]).unwrap();
    assert!(!out.contains("warning"), "{out}");
    assert!(missing(&s).is_empty(), "{:?}", missing(&s));
    let v = s.json(&["versions", "acme"]);
    assert_eq!(
        v[0]["checks"]["deps"]["from"],
        serde_json::json!(["debian/stable"]),
        "{v}"
    );

    // A hosted one's current version: what base holds meets libnone.
    let libnone = deb("libnone", "1.0", "");
    s.cli(&["upload", "base", &libnone]).unwrap();
    s.cli(&["repo", "set", "acme", "deps_from=debian,base"])
        .unwrap();
    let out = s
        .cli_said(&["promote", "base", "acme", path, "-y"])
        .unwrap();
    assert!(!out.contains("warning"), "{out}");
    assert!(missing(&s).is_empty(), "{:?}", missing(&s));
    // A deps_from that cannot be read is told; what the change adds is
    // judged against its base checked so too.
    std::fs::remove_dir_all(s.dir.path().join("data/storages/main/trees/debian/dists")).unwrap();
    let three = deb("hello", "1.0.2", "Depends: libnone\n");
    let out = s.cli_said(&["upload", "acme", &three]).unwrap();
    assert!(
        out.contains("warning: deps_from debian: debian has no dist stable"),
        "{out}"
    );
    // Off: nothing checked, nothing kept.
    s.cli(&["repo", "set", "acme", "deps_check=off"]).unwrap();
    let four = deb("hello", "1.0.3", "Depends: libgone\n");
    let out = s.cli_said(&["upload", "acme", &four]).unwrap();
    assert!(!out.contains("warning"), "{out}");
    let v = s.json(&["versions", "acme"]);
    assert!(v[0]["checks"].is_null(), "{v}");
}

/// A deps_from repository is named, and what was checked with it is
/// shown, only to who may read it: its repository's settings, versions
/// and audit to others count it. A writer who may not read it is told
/// as if it were not there: the same whatever it holds; deps_check=block
/// reads it, so the writer is refused for a need nothing meets and not
/// for one only it meets, and the check kept says what it found there
/// to who may read it; and a save of the
/// settings by an admin who may not read it keeps it, while its name
/// sent by that admin is refused as any name not there is.
#[test]
fn deb_deps_from_unread_is_neither_named_nor_read() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    repo(&s, "ppa -s sign=false -s visibility=public");
    repo(&s, "corp -s sign=false");
    for r in ["ppa", "corp"] {
        s.cli(&[
            "op",
            r,
            "dist-set",
            "name=stable",
            "components=main",
            "architectures=amd64",
            "-y",
        ])
        .unwrap();
    }
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let deb = |name: &str, extra: &str| {
        let p = build_deb(&debs, name, "1.0", "amd64", "xz", extra);
        p.to_str().unwrap().to_string()
    };
    s.cli(&["upload", "corp", &deb("libsecret", "")]).unwrap();
    s.cli(&["repo", "set", "ppa", "deps_from=corp"]).unwrap();
    user(&s, "bob");
    s.cli(&["grant", "set", "ppa", "user:bob", "admin"])
        .unwrap();
    let bob = admin_token_of(&s, "bob", "bob-password");
    let as_bob = |args: &[&str]| -> (bool, String) {
        outcome(
            s.cmd()
                .env("PKGPOD_TOKEN", &bob)
                .args(args)
                .output()
                .unwrap(),
        )
    };
    let api = |path: &str, tok: Option<&str>| -> serde_json::Value {
        let (st, body) = get(
            &format!("{}/api/v1{path}", s.api),
            tok.map(|t| ("token", t)),
        );
        assert_eq!(st, 200, "{path}: {body}");
        serde_json::from_str(&body).unwrap()
    };

    // Its name: to bob and to anyone, counted, not named.
    for tok in [Some(bob.as_str()), None] {
        let r = api("/repos/ppa", tok);
        assert_eq!(r["settings"]["deps_from"], serde_json::json!([]), "{r}");
        assert_eq!(r["hidden"]["deps_from"], 1, "{r}");
    }
    let r = s.json(&["repo", "show", "ppa"]);
    assert_eq!(
        r["settings"]["deps_from"],
        serde_json::json!(["corp"]),
        "{r}"
    );

    // What corp holds tells bob nothing: a need it meets and one it
    // does not are told alike, corp unnamed.
    let told = |name: &str, needs: &str| {
        let (ok, out) = as_bob(&["upload", "ppa", &deb(name, &format!("Depends: {needs}\n"))]);
        assert!(ok, "{out}");
        assert!(!out.contains("corp"), "{out}");
        let lines: Vec<String> = out
            .lines()
            .filter(|l| l.contains("warning"))
            .map(|l| l.replace(name, "P").replace(needs, "N"))
            .collect();
        lines
    };
    let met = told("probe-a", "libsecret (>= 1.0)");
    let unmet = told("probe-b", "libnothing (>= 1.0)");
    assert_eq!(met, unmet);
    assert!(
        met.iter()
            .any(|l| l.contains("P 1.0 (amd64) in stable needs N")),
        "{met:?}"
    );
    assert!(
        met.iter().any(|l| l.contains(
            "1 deps_from repository was left out of these warnings: you may not read it"
        )),
        "{met:?}"
    );
    // deps_check=block reads corp: what it meets is taken, what nothing
    // meets is refused, corp named in neither.
    s.cli(&["repo", "set", "ppa", "deps_check=block"]).unwrap();
    let (ok, out) = as_bob(&["upload", "ppa", &deb("probe-c", "Depends: libsecret\n")]);
    assert!(ok, "{out}");
    assert!(
        !out.contains("corp") && !out.contains("not refused"),
        "{out}"
    );
    let (ok, out) = as_bob(&["upload", "ppa", &deb("probe-e", "Depends: libnothing\n")]);
    assert!(!ok, "{out}");
    assert!(
        out.contains("probe-e 1.0 (amd64) in stable needs libnothing"),
        "{out}"
    );
    assert!(!out.contains("corp"), "{out}");

    // What the admin's change found with corp: to the admin, corp and
    // all; to bob and to anyone, neither corp nor what is unmet there.
    let out = s
        .cli_said(&["upload", "ppa", &deb("probe-d", "Depends: libsecret\n")])
        .unwrap();
    assert!(!out.contains("warning"), "{out}");
    let v = s.json(&["versions", "ppa"]);
    assert_eq!(
        v[0]["checks"]["deps"]["from"],
        serde_json::json!(["corp/stable"]),
        "{v}"
    );
    for tok in [Some(bob.as_str()), None] {
        for path in ["/repos/ppa/versions", "/repos/ppa/lineage"] {
            let body = api(path, tok).to_string();
            assert!(!body.contains("corp"), "{path}: {body}");
        }
        let v = api("/repos/ppa/versions", tok);
        let deps = &v[0]["checks"]["deps"];
        assert_eq!(deps["hidden"], 1, "{v}");
        assert_eq!(deps["dists"]["stable"]["withheld"], true, "{v}");
        assert_eq!(
            deps["dists"]["stable"]["missing"],
            serde_json::json!([]),
            "{v}"
        );
        assert!(deps["dists"]["stable"].get("unmet").is_none(), "{v}");
    }
    // The version bob made was checked with corp, as the admin sees.
    let deps = &v[3]["checks"]["deps"];
    assert_eq!(v[3]["actor"], "bob", "{v}");
    assert_eq!(deps["from"], serde_json::json!(["corp/stable"]), "{v}");

    // A save by bob (who sees no deps_from) keeps corp; the console
    // names it to bob nowhere, its audit row of the admin's change
    // counts it.
    let (ok, out) = as_bob(&["repo", "set", "ppa", "deps_from=", "description=hello"]);
    assert!(ok, "{out}");
    let r = s.json(&["repo", "show", "ppa"]);
    assert_eq!(
        r["settings"]["deps_from"],
        serde_json::json!(["corp"]),
        "{r}"
    );
    // corp guessed by bob is refused as a name not there is: what is
    // stored is not told by a guess.
    let refused = |name: &str| {
        let (ok, out) = as_bob(&["repo", "set", "ppa", &format!("deps_from={name}")]);
        assert!(!ok, "{out}");
        assert!(
            out.contains(&format!("deps_from {name}: no repository {name}")),
            "{out}"
        );
        // Each error's own id aside.
        let said = out.split(" (error id").next().unwrap_or_default();
        said.replace(name, "N")
    };
    assert_eq!(refused("corp"), refused("nothing"));
    let r = s.json(&["repo", "show", "ppa"]);
    assert_eq!(
        r["settings"]["deps_from"],
        serde_json::json!(["corp"]),
        "{r}"
    );
    let console = ConsoleUser::login(&s, "bob", "bob-password");
    for part in ["settings", "versions", "activity"] {
        let page = console.page(&format!("/r/ppa/{part}"));
        assert!(!page.contains("corp"), "{part}: {page}");
    }
    let page = console.page("/r/ppa/activity");
    assert!(
        page.contains("; 1 deps_from repository not shown"),
        "{page}"
    );
}

/// A hosted deb repository made with urls gets its name as origin unless
/// one is given, so apt reads its Snapshots line; one made without urls
/// gets none. One with urls whose origin and label are both empty is
/// warned of by `repo show` (and the API's `warnings`) and the doctor;
/// an origin or a label set again ends the warning. A dist whose own
/// label is none, of a repository with a label but no origin, is warned
/// of by its name.
#[test]
fn deb_snapshot_origin_at_create_and_its_warning() {
    let s = Server::start();
    for spec in [
        format!("a -s urls={}", s.url("/a/")),
        format!("b -s urls={} -s origin=acme", s.url("/b/")),
        "c".to_string(),
    ] {
        repo(&s, &spec);
    }
    let shown = |name: &str| s.json(&["repo", "show", name]);
    let origin = |name: &str| shown(name)["settings"]["origin"].clone();
    assert_eq!(origin("a"), "a");
    assert_eq!(origin("b"), "acme");
    assert_eq!(origin("c"), "");
    for name in ["a", "b", "c"] {
        assert_eq!(shown(name)["warnings"], Value::Null, "{name}");
    }
    s.cli(&["repo", "set", "a", "origin="]).unwrap();
    let said = "a has urls but neither origin nor label: apt ignores the Snapshots: field";
    let w = shown("a")["warnings"].to_string();
    assert!(w.contains(said), "{w}");
    let out = s.cli_said(&["repo", "show", "a"]).unwrap();
    assert!(out.contains(&format!("warning: {said}")), "{out}");
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let (st, doctor, _) = call(
        &s,
        reqwest::Method::GET,
        "/api/v1/doctor",
        admin,
        Value::Null,
    );
    assert_eq!(st, 200, "{doctor}");
    let items = doctor["items"].as_array().unwrap();
    let warned: Vec<&Value> = items.iter().filter(|i| i["id"] == "snapshots").collect();
    assert_eq!(warned.len(), 1, "{doctor}");
    assert_eq!(
        (&warned[0]["of"], &warned[0]["level"]),
        (&"a".into(), &"warn".into())
    );
    s.cli(&["repo", "set", "a", "label=Acme", "sign=false"])
        .unwrap();
    assert_eq!(shown("a")["warnings"], Value::Null);
    s.cli(&["op", "a", "dist-set", "name=noble", "label=none", "-y"])
        .unwrap();
    let w = shown("a")["warnings"].to_string();
    let said = "a has urls but the Release files of dist noble have neither Origin nor Label";
    assert!(w.contains(said), "{w}");
    assert!(
        w.contains("(pkgpod op a dist-set name=noble origin=a)"),
        "{w}"
    );
}

/// `gzip -c` (`-dc` with `decompress`) of `data`.
fn deb_gzip(data: &[u8], decompress: bool) -> Vec<u8> {
    use std::io::Write as _;
    let mut c = Command::new("gzip")
        .arg(if decompress { "-dc" } else { "-c" })
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = c.stdin.take().unwrap();
    let data = data.to_vec();
    let w = std::thread::spawn(move || stdin.write_all(&data).unwrap());
    let out = c.wait_with_output().unwrap();
    w.join().unwrap();
    assert!(out.status.success(), "gzip");
    out.stdout
}

/// `pkgpod contents` (as JSON) of `args`: (repo, package, version,
/// path) of each hit, and the answer.
fn deb_contents_of(s: &Server, args: &[&str]) -> (Vec<String>, Value) {
    let v = s.json(&[&["contents"], args].concat());
    let hits = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            let f = |k: &str| h[k].as_str().unwrap().to_string();
            format!(
                "{} {}/{}/{} {} {} {}",
                f("repo"),
                f("dist"),
                f("component"),
                f("arch"),
                f("package"),
                f("version"),
                f("path")
            )
        })
        .collect();
    (hits, v)
}

/// The files of an uploaded package are found by their path, by a glob
/// and by their name, and its dist's Contents-<arch>.gz lists them.
#[test]
fn deb_contents_of_uploaded_packages_by_path_and_glob() {
    if !have("dpkg-deb") || !have("gzip") {
        return;
    }
    let s = Server::start();
    repo(&s, "acme -s sign=false -s visibility=public");
    s.cli(&[
        "op",
        "acme",
        "dist-set",
        "name=stable",
        "components=main",
        "architectures=amd64",
        "-y",
    ])
    .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    for (name, arch) in [("hello", "amd64"), ("hello-doc", "all")] {
        let deb = build_deb(&debs, name, "1.0.0", arch, "xz", "");
        s.cli(&["upload", "acme", deb.to_str().unwrap()]).unwrap();
    }
    let hello = "acme stable/main/amd64 hello 1.0.0 usr/share/hello/marker";
    let doc = "acme stable/main/all hello-doc 1.0.0 usr/share/hello-doc/marker";
    assert_eq!(deb_contents_of(&s, &["/usr/share/hello/marker"]).0, [hello]);
    // In the order of the tree's paths.
    assert_eq!(
        deb_contents_of(&s, &["usr/share/hello*/marker"]).0,
        [doc, hello]
    );
    assert_eq!(
        deb_contents_of(&s, &["marker", "--arch", "amd64"]).0,
        [doc, hello]
    );
    let (none, v) = deb_contents_of(&s, &["usr/share/hello/other"]);
    assert!(none.is_empty() && v["more"] == false, "{v}");
    let out = s.cli(&["contents", "usr/share/hello/marker"]).unwrap();
    assert!(
        out.contains("acme  stable  main       amd64  hello    1.0.0"),
        "{out}"
    );

    // As apt-file reads it: the dist's Contents of amd64 lists both.
    let c = reqwest::blocking::Client::new();
    let gz = c
        .get(s.url("/acme/dists/stable/main/Contents-amd64.gz"))
        .send()
        .unwrap()
        .bytes()
        .unwrap();
    let text = String::from_utf8(deb_gzip(&gz, true)).unwrap();
    let lines: Vec<String> = text
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        lines,
        [
            "usr/share/hello-doc/marker misc/hello-doc",
            "usr/share/hello/marker misc/hello"
        ]
    );
    let (_, rel) = get(&s.url("/acme/dists/stable/Release"), None);
    assert!(rel.contains(" main/Contents-amd64.gz\n"), "{rel}");
}

/// A private repository is not searched for a caller who may not read
/// it, nor named: asked for by name, it is not there.
#[test]
fn deb_contents_of_a_private_repository_only_to_its_readers() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    repo(&s, "ppa -s sign=false -s visibility=public");
    repo(&s, "corp -s sign=false");
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    for (r, name) in [("ppa", "hello"), ("corp", "libsecret")] {
        dist(&s, r, "stable");
        let deb = build_deb(&debs, name, "1.0.0", "amd64", "gzip", "");
        s.cli(&["upload", r, deb.to_str().unwrap()]).unwrap();
    }
    let ppa = "ppa stable/main/amd64 hello 1.0.0 usr/share/hello/marker";
    let corp = "corp stable/main/amd64 libsecret 1.0.0 usr/share/libsecret/marker";
    assert_eq!(deb_contents_of(&s, &["marker"]).0, [corp, ppa]);
    user(&s, "bob");
    let bob = token_of(&s, "bob", "bob-password");
    let as_bob = |args: &[&str]| {
        let mut c = s.cmd();
        outcome(c.env("PKGPOD_TOKEN", &bob).args(args).output().unwrap())
    };
    let (ok, out) = as_bob(&["--json", "contents", "marker"]);
    assert!(ok, "{out}");
    assert!(out.contains("usr/share/hello/marker"), "{out}");
    assert!(!out.contains("corp") && !out.contains("libsecret"), "{out}");
    let (ok, out) = as_bob(&["contents", "marker", "--repo", "corp"]);
    assert!(!ok && out.contains("no repository corp"), "{out}");
    // Nor to anyone, who is asked to log in for it.
    let api = |q: &str| get(&format!("{}/api/v1/contents?{q}", s.api), None);
    let (st, body) = api("path=marker");
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("usr/share/hello/marker"), "{body}");
    assert!(
        !body.contains("corp") && !body.contains("libsecret"),
        "{body}"
    );
    assert_eq!(api("path=marker&repo=corp").0, 401);
    s.cli(&["grant", "set", "corp", "user:bob", "read"])
        .unwrap();
    let (ok, out) = as_bob(&["contents", "marker", "--repo", "corp"]);
    assert!(ok && out.contains("libsecret"), "{out}");
}

/// A mirror's Contents files, as its dists' Release files list them,
/// are searched (per component and for the whole dist), the packages'
/// versions from its Packages indexes; a dist that links to another is
/// not read twice.
#[test]
fn deb_contents_of_a_mirror_are_searched() {
    if !have("gzip") {
        return;
    }
    let s = Server::start();
    repo(
        &s,
        "debian -k mirror -s source=http://127.0.0.1:9/ -s dists=stable",
    );
    let sha = |b: &[u8]| -> String {
        use sha2::Digest as _;
        let d = sha2::Sha256::digest(b);
        d.iter().map(|b| format!("{b:02x}")).collect()
    };
    let packages = "Package: acme-tool\nVersion: 2.1\nArchitecture: amd64\nDescription: x\n\nPackage: acme-tool\nVersion: 2.0\nArchitecture: amd64\nDescription: x\n";
    let contents = deb_gzip(
        b"usr/bin/acme-tool                                           utils/acme-tool\nusr/share/doc/acme/README                                   doc/acme-doc,utils/acme-tool\n",
        false,
    );
    let flat = "usr/lib/arm/libacme.so.1   universe/libs/libacme1\n";
    let release = format!(
        "Suite: stable\nComponents: main universe\nArchitectures: amd64 arm64\nSHA256:\n {} {} main/binary-amd64/Packages\n {} {} main/Contents-amd64.gz\n {} {} Contents-arm64\n",
        sha(packages.as_bytes()),
        packages.len(),
        sha(&contents),
        contents.len(),
        sha(flat.as_bytes()),
        flat.len()
    );
    mirror_file(&s, "debian", "dists/stable/Release", &release);
    mirror_file(
        &s,
        "debian",
        "dists/stable/main/binary-amd64/Packages",
        packages,
    );
    mirror_file(&s, "debian", "dists/stable/Contents-arm64", flat);
    let tree = s.dir.path().join("data/storages/main/trees/debian");
    std::fs::write(tree.join("dists/stable/main/Contents-amd64.gz"), &contents).unwrap();
    std::os::unix::fs::symlink("stable", tree.join("dists/trixie")).unwrap();

    assert_eq!(
        deb_contents_of(&s, &["usr/bin/acme-tool"]).0,
        ["debian stable/main/amd64 acme-tool 2.1 usr/bin/acme-tool"]
    );
    assert_eq!(
        deb_contents_of(&s, &["README", "--repo", "debian"]).0,
        [
            "debian stable/main/amd64 acme-doc  usr/share/doc/acme/README",
            "debian stable/main/amd64 acme-tool 2.1 usr/share/doc/acme/README"
        ]
    );
    assert_eq!(
        deb_contents_of(&s, &["libacme.so*"]).0,
        ["debian stable/universe/arm64 libacme1  usr/lib/arm/libacme.so.1"]
    );
    assert!(
        deb_contents_of(&s, &["usr/*", "--arch", "arm64", "--dist", "stable"])
            .0
            .iter()
            .all(|h| h.contains("/arm64 "))
    );
}
