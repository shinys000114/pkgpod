// SPDX-License-Identifier: AGPL-3.0-only

//! Debian repositories with apt: binary and source packages, signing
//! keys.

use std::path::{Path, PathBuf};
use std::process::Command;

use pkgpod_deb::testutil::{build_deb, have};

use crate::common::*;
use crate::formats::{main_key, outcome, put_as, repo, succeeded, token};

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
    s.cli(&["label", "ppa", "before-two"]).unwrap();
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
    let plan = s.cli(&["rollback", "ppa", "before-two"]).unwrap();
    assert!(plan.contains("not applied"), "{plan}");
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
