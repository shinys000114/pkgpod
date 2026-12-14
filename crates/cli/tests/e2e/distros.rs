// SPDX-License-Identifier: AGPL-3.0-only

//! Alpine, RPM, Arch and OpenWrt (ipk) repositories, with their
//! package managers.

use std::path::Path;
use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;
use crate::formats::{
    answered, console_page, get_as, main_key, outcome, put_as, repo, repo_token, succeeded,
    with_token,
};

/// Runs `script` in `image` on the host's network, with `key` (when
/// given) among apk's trusted keys.
fn in_alpine(image: &str, key: Option<(&Path, &str)>, script: &str) -> (bool, String) {
    let mut c = Command::new("docker");
    c.args(["run", "--rm", "--network", "host", "--entrypoint", "sh"]);
    if let Some((path, name)) = key {
        c.arg("-v")
            .arg(format!("{}:/etc/apk/keys/{name}:ro", path.display()));
    }
    outcome(c.arg(image).arg("-c").arg(script).output().unwrap())
}

#[test]
fn alpine_packages_with_apk() {
    use pkgpod_apk::testutil::make_apk;
    // apk 2 (3.22) and apk 3 (3.23).
    let images = images_here(&["alpine:3.22", "alpine:3.23"]);
    if images.is_empty() {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "alp --format apk");
    let place = "/alp/upload?branch=v3.22&repository=main";
    let upload = |apk: Vec<u8>| put_as(&s, place, &tok, apk);
    let hello = |v: &str| {
        let bin = format!("#!/bin/sh\necho hello {v}\n");
        make_apk(
            "hello-apk",
            v,
            "x86_64",
            ("usr/bin/hello-apk", bin.as_bytes()),
        )
    };
    let motd = make_apk(
        "motd-apk",
        "2-r0",
        "noarch",
        ("usr/share/motd-apk", b"a message\n"),
    );
    for apk in [hello("1.0-r0"), motd] {
        answered(201, upload(apk));
    }
    s.cli(&["label", "set", "alp", "first"]).unwrap();
    answered(201, upload(hello("1.1-r0")));
    // Other content under the same name and version needs replace.
    let other = make_apk("hello-apk", "1.1-r0", "x86_64", ("usr/bin/hello-apk", b"x"));
    let (st, out) = upload(other);
    assert_eq!(st, 409, "{out}");
    // The key, by the name the listing gives it.
    let (_, listing) = get_as(&s, "/alp/", &tok);
    let name = listing
        .split(['"', '>', '<', '/'])
        .find(|w| w.starts_with("pkgpod-") && w.ends_with(".rsa.pub"))
        .unwrap_or_else(|| panic!("no key in {listing}"))
        .to_string();
    let key = s.dir.path().join(&name);
    let (_, pem) = get_as(&s, &format!("/alp/{name}"), &tok);
    std::fs::write(&key, &pem).unwrap();
    let trusted = Some((key.as_path(), name.as_str()));
    let base = with_token(&s.url("/alp/"), &tok);
    for &image in &images {
        let script = |at: &str| {
            format!(
                "echo {base}{at}v3.22/main > /etc/apk/repositories && apk update && \
                 apk add hello-apk motd-apk && hello-apk && cat /usr/share/motd-apk"
            )
        };
        let (ok, out) = in_alpine(image, trusted, &script(""));
        let both = out.contains("hello 1.1-r0") && out.contains("a message");
        assert!(ok && both, "{image}: {out}");
        // A labelled version, as it was.
        let (ok, out) = in_alpine(image, trusted, &script("@first/"));
        assert!(ok && out.contains("hello 1.0-r0"), "{image}: {out}");
        // Without the key the index is not trusted.
        let (ok, out) = in_alpine(image, None, &script(""));
        assert!(!ok && out.contains("UNTRUSTED"), "{image}: {out}");
    }
    // A client that has the index sees the next upload.
    for (n, &image) in images.iter().enumerate() {
        let mount = format!("{}:/etc/apk/keys/{name}:ro", key.display());
        let ctr = Ctr::start(image, &["-v", &mount]);
        let (ok, out) = ctr.sh(&format!(
            "echo {base}v3.22/main > /etc/apk/repositories && apk update -q && apk add -q hello-apk && hello-apk"
        ));
        assert!(ok, "{image}: {out}");
        let next = format!("1.{}-r0", 2 + n);
        answered(201, upload(hello(&next)));
        // apk updates an index younger than a minute only when told to:
        // as a while later.
        let upgrade = "apk --cache-max-age 0 update -q && apk upgrade -q hello-apk && hello-apk";
        let (ok, out) = ctr.sh(upgrade);
        let upgraded = out.contains(&format!("hello {next}"));
        assert!(ok && upgraded, "{image}: {out}");
    }

    // A mirror of it over http: packages checked against the index, the
    // index as signed upstream; apk trusting it with upstream's key only.
    s.cli(&["repo", "set", "alp", "visibility=public"]).unwrap();
    let spec = format!(
        "alpmir --format apk -k mirror -s source={} -s branches=v3.22 -s repos=main -s architectures=x86_64 -s visibility=public",
        s.url("/alp/")
    );
    repo(&s, &spec);
    let out = s.cli(&["sync", "alpmir", "--wait"]).unwrap();
    assert!(out.contains("ok:"), "{out}");
    let pk = console_page(&s, "/r/alpmir/packages");
    let listed = pk.contains("<b>hello-apk</b>") && pk.contains("v3.22/main/x86_64/hello-apk-");
    assert!(listed, "{pk}");
    let mirror = format!(
        "echo {}v3.22/main > /etc/apk/repositories && apk update && apk add hello-apk motd-apk && hello-apk",
        s.url("/alpmir/")
    );
    for &image in &images {
        let (ok, out) = in_alpine(image, trusted, &mirror);
        assert!(ok && out.contains("hello 1."), "{image}: {out}");
        let (ok, out) = in_alpine(image, None, &mirror);
        assert!(!ok && out.contains("UNTRUSTED"), "{image}: {out}");
    }
}

#[test]
fn rpm_packages_with_dnf() {
    let images = images_here(&["fedora:43", "rockylinux:9"]);
    if images.is_empty() || !have("gpg") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    let tok = repo_token(&s, "rpms --format rpm");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/rpm/tests/fixtures");
    let upload = |file: &str| {
        let rpm = std::fs::read(fixtures.join(file)).unwrap();
        put_as(&s, "/rpms/upload?group=el", &tok, rpm)
    };
    let (st, out) = upload("hello-rpm-1.0-1.noarch.rpm");
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "set", "rpms", "first"]).unwrap();
    for f in ["hello-rpm-1.1-1.noarch.rpm", "tool-rpm-0.1-1.x86_64.rpm"] {
        answered(201, upload(f));
    }
    let base = s.url("/rpms/");
    // dnf fetches gpgkey without the repository's username and password:
    // they go in its URL.
    let key_url = with_token(&s.url("/rpms/key.asc"), &tok);
    let repo_file = |at: &str| {
        format!(
            "cat > /etc/yum.repos.d/pk.repo <<'EOF'\n[pk]\nname=pk\nbaseurl={base}{at}el/\n\
             enabled=1\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey={key_url}\n\
             username=token\npassword={tok}\nEOF\n"
        )
    };
    let dnf = "dnf -y --disablerepo='*' --enablerepo=pk";
    for &image in &images {
        let script = format!(
            "set -e\n{}{dnf} install tool-rpm\ntool-rpm\nhello-rpm",
            repo_file("")
        );
        let (ok, out) = docker_sh(image, &script);
        let both = out.contains("tool-rpm 0.1") && out.contains("hello-rpm 1.1");
        assert!(ok && both, "{image}: {out}");
        // A labelled version, as it was.
        let at = repo_file("@first/");
        let (ok, out) = docker_sh(
            image,
            &format!("set -e\n{at}{dnf} install hello-rpm\nhello-rpm"),
        );
        assert!(ok && out.contains("hello-rpm 1.0"), "{image}: {out}");
    }
    // The repodata parts live through a collection: repodata made again
    // from them (unsigned now) after one, and a deep check.
    s.cli(&["gc", "--grace-hours", "0"]).unwrap();
    s.cli(&["repo", "set", "rpms", "sign=false"]).unwrap();
    let (st, repomd) = get_as(&s, "/rpms/el/repodata/repomd.xml", &tok);
    assert!(
        st == 200 && repomd.contains("-primary.xml.gz"),
        "{st} {repomd}"
    );
    succeeded(s.admin(&["check", "--deep"]));
    s.cli(&["repo", "set", "rpms", "sign=true"]).unwrap();
    // The repository file the server gives for a group, as dnf takes it.
    let (st, file) = get_as(&s, "/rpms/el.repo", &tok);
    assert_eq!(st, 200);
    let file = file.replace("<token>", &tok);
    assert!(file.contains(&format!("baseurl={base}el/")), "{file}");
    let (ok, out) = docker_sh(
        images[0],
        &format!(
            "set -e\ncat > /etc/yum.repos.d/pk.repo <<'EOF'\n{file}EOF\n\
             dnf -y -q --disablerepo='*' --enablerepo='rpms-el' install hello-rpm\nhello-rpm"
        ),
    );
    assert!(ok && out.contains("hello-rpm 1.1"), "{out}");
    assert_eq!(get_as(&s, "/rpms/nothing.repo", &tok).0, 404);
    // What dnf checked with repo_gpgcheck.
    let (_, sig) = get_as(&s, "/rpms/el/repodata/repomd.xml.asc", &tok);
    assert!(sig.contains("BEGIN PGP SIGNATURE"), "{sig}");

    // A mirror of it over http: its signature checked against the key,
    // dnf installing from it as from upstream.
    s.cli(&["repo", "set", "rpms", "visibility=public"])
        .unwrap();
    let (_, key) = get(&s.url("/rpms/key.asc"), None);
    s.cli(&[
        "repo",
        "create",
        "rpmmir",
        "--format",
        "rpm",
        "-k",
        "mirror",
        "-s",
        &format!("source={base}"),
        "-s",
        "repos=el",
        "-s",
        &format!("keyring={key}"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let out = s.cli(&["sync", "rpmmir", "--wait"]).unwrap();
    assert!(out.contains("ok:"), "{out}");
    let (_, st) = get(&format!("{}/api/v1/repos/rpmmir/status", s.api), None);
    let st: Value = serde_json::from_str(&st).unwrap();
    let counted = "the mirror counts the files its indexes name";
    assert_eq!(st["files"], 3, "{counted}: {st}");
    // Its Packages tab lists them from its index.
    let pk = console_page(&s, "/r/rpmmir/packages?q=tool");
    let listed = pk.contains("<b>tool-rpm</b>") && pk.contains("0.1-1");
    assert!(listed && !pk.contains("<b>hello-rpm</b>"), "{pk}");
    let out = s.cli(&["sync", "rpmmir", "--wait"]).unwrap();
    assert!(out.contains("0 file(s) downloaded"), "{out}");
    let mbase = s.url("/rpmmir/el/");
    let (ok, out) = docker_sh(
        images[0],
        &format!(
            "set -e\ncat > /etc/yum.repos.d/mir.repo <<'EOF'\n[mir]\nname=mir\nbaseurl={mbase}\n\
             enabled=1\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey={}\nEOF\n\
             dnf -y --disablerepo='*' --enablerepo=mir install tool-rpm\ntool-rpm",
            s.url("/rpms/key.asc")
        ),
    );
    assert!(ok && out.contains("tool-rpm 0.1"), "{out}");
    // A keyring that is not upstream's: nothing switched, as it was.
    let broken =
        "keyring=-----BEGIN PGP PUBLIC KEY BLOCK-----\nbroken\n-----END PGP PUBLIC KEY BLOCK-----";
    s.cli(&["repo", "set", "rpmmir", broken]).unwrap();
    assert!(s.cli(&["sync", "rpmmir", "--wait"]).is_err());
    let st = get(&format!("{mbase}repodata/repomd.xml"), None).0;
    assert_eq!(st, 200);
}

const ARCH_IMAGE: &str = "archlinux:latest";

#[test]
fn arch_packages_with_pacman() {
    if images_here(&[ARCH_IMAGE]).is_empty() || !have("gpg") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    let tok = repo_token(&s, "archrepo --format arch");
    // Packages packed as makepkg packs them: .PKGINFO and the files, a
    // tar compressed with zstd.
    let work = s.dir.path().join("archwork");
    let mut script = String::from("set -e\n");
    for (name, ver, arch, dep) in [
        ("hello-pk", "1.0-1", "x86_64", ""),
        ("hello-pk", "1.1-1", "x86_64", ""),
        ("hello-pk", "1.2-1", "x86_64", ""),
        ("tool-pk", "0.1-1", "any", "depend = hello-pk>=1.0\n"),
    ] {
        let d = work.join(format!("{name}-{ver}"));
        std::fs::create_dir_all(d.join("usr/bin")).unwrap();
        let info = format!(
            "pkgname = {name}\npkgbase = {name}\npkgver = {ver}\npkgdesc = test\n\
             builddate = 1700000000\npackager = t\nsize = 30\narch = {arch}\nlicense = MIT\n{dep}"
        );
        std::fs::write(d.join(".PKGINFO"), info).unwrap();
        let bin = d.join("usr/bin").join(name);
        std::fs::write(&bin, format!("#!/bin/sh\necho {name} {ver}\n")).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(&bin, mode).unwrap();
        script.push_str(&format!(
            "cd /work/{name}-{ver} && bsdtar -cf - .PKGINFO usr | zstd -q -o /work/{name}-{ver}-{arch}.pkg.tar.zst\n"
        ));
    }
    succeeded(docker_sh_in(ARCH_IMAGE, Some(&work), &script));
    let upload = |file: &str| {
        let pkg = std::fs::read(work.join(file)).unwrap();
        put_as(&s, "/archrepo/upload?repository=pk", &tok, pkg)
    };
    let (st, out) = upload("hello-pk-1.0-1-x86_64.pkg.tar.zst");
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "set", "archrepo", "first"]).unwrap();
    for f in [
        "hello-pk-1.1-1-x86_64.pkg.tar.zst",
        "tool-pk-0.1-1-any.pkg.tar.zst",
    ] {
        answered(201, upload(f));
    }
    let base = with_token(&s.url("/archrepo/"), &tok);
    // pacman with only this repository, packages and databases signed.
    let setup = |at: &str, trust: bool| {
        // No keyserver: an unknown key is not looked up on the network
        // (which can take minutes), it fails at once.
        let mut s = String::from(
            "set -e\npacman-key --init >/dev/null 2>&1\n\
             sed -i 's|^keyserver .*||' /etc/pacman.d/gnupg/gpg.conf\n\
             echo 'keyserver hkp://127.0.0.1:1' >> /etc/pacman.d/gnupg/gpg.conf\n\
             echo 'keyserver hkp://127.0.0.1:1' >> /etc/pacman.d/gnupg/dirmngr.conf\n",
        );
        if trust {
            s.push_str(&format!("curl -fsS {base}key.asc -o /tmp/k.asc\n"));
            s.push_str("pacman-key --add /tmp/k.asc >/dev/null 2>&1\n");
            s.push_str("fpr=$(gpg --show-keys --with-colons /tmp/k.asc | awk -F: '/^pub/{p=1} /^fpr/ && p {print $10; p=0}')\n");
            s.push_str("pacman-key --lsign-key $fpr >/dev/null 2>&1\n");
        }
        s.push_str(&format!(
            "cat > /tmp/pacman.conf <<'EOF'\n[options]\nArchitecture = auto\n\
             SigLevel = Required DatabaseRequired\n\n[pk]\nServer = {base}{at}$repo/$arch\nEOF\n"
        ));
        s.push_str("P='pacman --config /tmp/pacman.conf --noconfirm'\n");
        s
    };
    let then =
        "$P -Sy tool-pk >/dev/null\nhello-pk; tool-pk\n$P -Fy >/dev/null; $P -F usr/bin/tool-pk";
    let (ok, out) = docker_sh(ARCH_IMAGE, &format!("{}{then}", setup("", true)));
    let all = ["hello-pk 1.1-1", "tool-pk 0.1-1", "pk/tool-pk"];
    assert!(ok && all.iter().all(|w| out.contains(w)), "{out}");
    // A labelled version, as it was.
    let hello = "$P -Sy hello-pk >/dev/null\nhello-pk";
    let (ok, out) = docker_sh(ARCH_IMAGE, &format!("{}{hello}", setup("@first/", true)));
    assert!(ok && out.contains("hello-pk 1.0-1"), "{out}");
    // Without the key, nothing is trusted.
    let (ok, out) = docker_sh(ARCH_IMAGE, &format!("{}$P -Sy hello-pk", setup("", false)));
    assert!(!ok && out.to_lowercase().contains("signature"), "{out}");
    // A client that has the databases sees the next upload.
    let ctr = Ctr::start(ARCH_IMAGE, &[]);
    let (ok, out) = ctr.sh(&format!("{}{hello}", setup("", true)));
    assert!(ok && out.contains("hello-pk 1.1-1"), "{out}");
    answered(201, upload("hello-pk-1.2-1-x86_64.pkg.tar.zst"));
    let upgrade =
        "P='pacman --config /tmp/pacman.conf --noconfirm'; $P -Syu >/dev/null && hello-pk";
    let (ok, out) = ctr.sh(upgrade);
    assert!(ok && out.contains("hello-pk 1.2-1"), "{out}");

    // A mirror of it over http: packages, their signatures and the
    // signed database, pacman installing from it as from upstream.
    s.cli(&["repo", "set", "archrepo", "visibility=public"])
        .unwrap();
    let spec = format!(
        "archmir --format arch -k mirror -s source={} -s repos=pk -s architectures=x86_64 -s layout=$repo/$arch -s visibility=public",
        s.url("/archrepo/")
    );
    repo(&s, &spec);
    let out = s.cli(&["sync", "archmir", "--wait"]).unwrap();
    assert!(out.contains("ok:"), "{out}");
    let pk = console_page(&s, "/r/archmir/packages");
    let shown = [
        "<b>hello-pk</b>",
        "<b>tool-pk</b>",
        ".pkg.tar.zst\" download",
    ];
    assert!(shown.iter().all(|w| pk.contains(w)), "{pk}");
    let mserver = format!("Server = {}$repo/$arch", s.url("/archmir/"));
    let script = setup("", true).replace(&format!("Server = {base}$repo/$arch"), &mserver);
    assert!(script.contains(&mserver));
    let both = "$P -Sy tool-pk >/dev/null\nhello-pk; tool-pk";
    let (ok, out) = docker_sh(ARCH_IMAGE, &format!("{script}{both}"));
    let both = out.contains("hello-pk 1.2-1") && out.contains("tool-pk 0.1-1");
    assert!(ok && both, "{out}");
}

const OPENWRT_IMAGE: &str = "openwrt/rootfs:x86-64-openwrt-24.10";

#[test]
fn ipk_feeds_with_opkg() {
    if images_here(&[OPENWRT_IMAGE]).is_empty() {
        return;
    }
    let mut s = Server::start();
    let tok = repo_token(&s, "ipks --format ipk");
    let make = |ver: &str, msg: &str| {
        let control = format!(
            "Package: hello-ipk\nVersion: {ver}\nDepends: libc\nSource: hello-ipk\nSection: utils\nArchitecture: all\nInstalled-Size: 4\nDescription: A sample package for pkgpod's tests.\n"
        );
        pkgpod_ipk::make_ipk(&control, &[("./usr/share/hello-ipk/msg", msg.as_bytes())])
    };
    let upload = |ipk: Vec<u8>| put_as(&s, "/ipks/upload?feed=main", &tok, ipk);
    answered(201, upload(make("1.0-1", "first")));
    s.cli(&["label", "set", "ipks", "first"]).unwrap();
    // With opkg's own fetcher and usign, signature checks on (OpenWrt's
    // default): the key added, the feed private (a token in its URL).
    let base = with_token(&s.url("/ipks/"), &tok);
    let opkg = |feed: &str, then: &str| {
        docker_sh(
            OPENWRT_IMAGE,
            &format!(
                "set -e; mkdir -p /var/lock; grep -q '^option check_signature' /etc/opkg.conf; : > /etc/opkg/distfeeds.conf; \
                 wget -q -O /tmp/k.pub {base}key.pub && opkg-key add /tmp/k.pub; \
                 echo 'src/gz pk {base}{feed}' > /etc/opkg/customfeeds.conf; \
                 opkg update; {then}"
            ),
        )
    };
    let install = "opkg install hello-ipk && cat /usr/share/hello-ipk/msg";
    let (ok, out) = opkg("main", install);
    assert!(ok && out.ends_with("first"), "{out}");
    answered(201, upload(make("1.1-1", "second")));
    // Installed from the label's feed (1.0), then upgraded from main;
    // usign itself checks the index opkg fetched.
    let (ok, out) = opkg(
        "@first/main",
        &format!(
            "{install} && echo; \
             echo 'src/gz pk {base}main' > /etc/opkg/customfeeds.conf; opkg update; \
             opkg upgrade hello-ipk && cat /usr/share/hello-ipk/msg && echo; \
             zcat /var/opkg-lists/pk | usign -V -m - -P /etc/opkg/keys -x /var/opkg-lists/pk.sig && echo usign-ok"
        ),
    );
    let all = ["first\n", "second\n", "usign-ok"];
    assert!(ok && all.iter().all(|w| out.contains(w)), "{out}");
    // A label's feed: the version it had.
    let (ok, out) = opkg("@first/main", install);
    assert!(ok && out.ends_with("first"), "{out}");
    // Without the key, opkg refuses the feed.
    let (ok, out) = docker_sh(
        OPENWRT_IMAGE,
        &format!(
            "mkdir -p /var/lock; : > /etc/opkg/distfeeds.conf; echo 'src/gz pk {base}main' > /etc/opkg/customfeeds.conf; \
             opkg update 2>&1; opkg install hello-ipk"
        ),
    );
    assert!(!ok && out.contains("ignature"), "{out}");
    // Without the token, nothing.
    assert_eq!(get(&s.url("/ipks/main/Packages"), None).0, 401);
    // A version is uploaded once.
    answered(409, upload(make("1.1-1", "changed")));
    // Removed: gone from the feed. After a restart, served as before.
    s.cli(&["rm", "ipks", "main/hello-ipk_1.1-1_all.ipk", "-y"])
        .unwrap();
    s.restart();
    let (ok, out) = opkg("main", install);
    assert!(ok && out.ends_with("first"), "{out}");
}

/// Only deb mirrors are watched for lag: an rpm, arch, apk or files
/// mirror has no lag_alert_hours, and one made or changed with it is
/// refused as a setting it does not have; a hosted repository is told
/// it is deb mirrors'.
#[test]
fn mirror_lag_alert_hours_is_deb_mirrors_alone() {
    let s = Server::start();
    let refused = |r: Result<String, String>| {
        let e = r.unwrap_err();
        assert!(e.contains("unknown setting \"lag_alert_hours\""), "{e}");
    };
    let source = "source=rsync://127.0.0.1:9/m/";
    for (name, format) in [
        ("rm", "rpm"),
        ("am", "arch"),
        ("km", "apk"),
        ("fm", "files"),
    ] {
        let made = format!("repo create {name} --format {format} -k mirror -s {source}");
        refused(s.try_pkgpod(&format!("{made} -s lag_alert_hours=2")));
        s.pkgpod(&made);
        refused(s.try_pkgpod(&format!("repo set {name} lag_alert_hours=2")));
        let shown = s.json(&["repo", "show", name]);
        assert!(
            shown["settings"].get("lag_alert_hours").is_none(),
            "{shown}"
        );
    }
    s.mkrepo("hd --format deb");
    let e = s.try_pkgpod("repo set hd lag_alert_hours=2").unwrap_err();
    let said = "lag_alert_hours is a setting of deb mirrors, not of a hosted repository";
    assert!(e.contains(said), "{e}");
    s.mkrepo(&format!(
        "dm --format deb -k mirror -s {source} -s lag_alert_hours=2"
    ));
    let shown = s.json(&["repo", "show", "dm"]);
    assert_eq!(shown["settings"]["lag_alert_hours"], 2, "{shown}");
}
