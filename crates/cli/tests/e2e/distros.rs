// SPDX-License-Identifier: AGPL-3.0-only

//! Alpine, RPM, Arch and OpenWrt (ipk) repositories, with their
//! package managers.

use std::path::Path;
use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;

/// Alpine images: apk 2 (3.22) and apk 3 (3.23).
fn alpine_images() -> Vec<&'static str> {
    images_here(&["alpine:3.22", "alpine:3.23"])
}

/// Runs `script` in `image` on the host's network, with `key` (when
/// given) among apk's trusted keys.
fn in_alpine(image: &str, key: Option<(&Path, &str)>, script: &str) -> (bool, String) {
    let mut c = Command::new("docker");
    c.args(["run", "--rm", "--network", "host", "--entrypoint", "sh"]);
    if let Some((path, name)) = key {
        c.arg("-v")
            .arg(format!("{}:/etc/apk/keys/{name}:ro", path.display()));
    }
    let o = c.arg(image).arg("-c").arg(script).output().unwrap();
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

#[test]
fn alpine_packages_with_apk() {
    use pkgpod_apk::testutil::make_apk;
    let images = alpine_images();
    if images.is_empty() {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "alp", "-f", "apk"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "alp", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let upload = |apk: Vec<u8>, q: &str| {
        let r = c
            .put(s.url(&format!("/alp/upload?{q}")))
            .basic_auth("token", Some(&tok))
            .body(apk)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let hello = |v: &str| {
        make_apk(
            "hello-apk",
            v,
            "x86_64",
            (
                "usr/bin/hello-apk",
                format!("#!/bin/sh\necho hello {v}\n").as_bytes(),
            ),
        )
    };
    let place = "branch=v3.22&repository=main";
    for apk in [
        hello("1.0-r0"),
        make_apk(
            "motd-apk",
            "2-r0",
            "noarch",
            ("usr/share/motd-apk", b"a message\n"),
        ),
    ] {
        let (st, out) = upload(apk, place);
        assert_eq!(st, 201, "{out}");
    }
    s.cli(&["label", "alp", "first"]).unwrap();
    let (st, out) = upload(hello("1.1-r0"), place);
    assert_eq!(st, 201, "{out}");
    // Other content under the same name and version needs replace.
    let other = make_apk("hello-apk", "1.1-r0", "x86_64", ("usr/bin/hello-apk", b"x"));
    let (st, out) = upload(other, place);
    assert_eq!(st, 409, "{out}");
    // The key, by the name the listing gives it.
    let r = c
        .get(s.url("/alp/"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap()
        .text()
        .unwrap();
    let name = r
        .split(['"', '>', '<', '/'])
        .find(|w| w.starts_with("pkgpod-") && w.ends_with(".rsa.pub"))
        .unwrap_or_else(|| panic!("no key in {r}"))
        .to_string();
    let key = s.dir.path().join(&name);
    let pem = c
        .get(s.url(&format!("/alp/{name}")))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap()
        .bytes()
        .unwrap();
    std::fs::write(&key, &pem).unwrap();
    let base = s
        .url("/alp/")
        .replacen("http://", &format!("http://token:{tok}@"), 1);
    for &image in &images {
        let script = |at: &str| {
            format!(
                "echo {base}{at}v3.22/main > /etc/apk/repositories && apk update && \
                 apk add hello-apk motd-apk && hello-apk && cat /usr/share/motd-apk"
            )
        };
        let (ok, out) = in_alpine(image, Some((&key, &name)), &script(""));
        assert!(
            ok && out.contains("hello 1.1-r0") && out.contains("a message"),
            "{image}: {out}"
        );
        // A labelled version, as it was.
        let (ok, out) = in_alpine(image, Some((&key, &name)), &script("@first/"));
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
        let (st, out) = upload(hello(&next), place);
        assert_eq!(st, 201, "{out}");
        // apk updates an index younger than a minute only when told to:
        // as a while later.
        let (ok, out) =
            ctr.sh("apk --cache-max-age 0 update -q && apk upgrade -q hello-apk && hello-apk");
        assert!(
            ok && out.contains(&format!("hello {next}")),
            "{image}: {out}"
        );
    }

    // A mirror of it over http: packages checked against the index, the
    // index as signed upstream; apk trusting it with upstream's key only.
    s.cli(&["repo", "set", "alp", "visibility=public"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "alpmir",
        "-f",
        "apk",
        "-k",
        "mirror",
        "-s",
        &format!("source={}", s.url("/alp/")),
        "-s",
        "branches=v3.22",
        "-s",
        "repos=main",
        "-s",
        "architectures=x86_64",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let out = s.cli(&["sync", "alpmir", "--wait"]).unwrap();
    assert!(out.contains("ok:"), "{out}");
    let (vc, vsid, _) = console_session(&s, "viewer", "viewer-password");
    let pk = vc
        .get(format!("{}/r/alpmir/packages", s.api))
        .header("cookie", format!("pkgpod_session={vsid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        pk.contains("<b>hello-apk</b>") && pk.contains("v3.22/main/x86_64/hello-apk-"),
        "{pk}"
    );
    let mirror = format!(
        "echo {}v3.22/main > /etc/apk/repositories && apk update && apk add hello-apk motd-apk && hello-apk",
        s.url("/alpmir/")
    );
    for &image in &images {
        let (ok, out) = in_alpine(image, Some((&key, &name)), &mirror);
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
    s.cli(&[
        "key",
        "generate",
        "main",
        "pkgpod e2e <e2e@example.invalid>",
    ])
    .unwrap();
    s.cli(&["repo", "create", "rpms", "-f", "rpm"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "rpms", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/rpm/tests/fixtures");
    let c = reqwest::blocking::Client::new();
    let upload = |file: &str| {
        let r = c
            .put(s.url("/rpms/upload?group=el"))
            .basic_auth("token", Some(&tok))
            .body(std::fs::read(fixtures.join(file)).unwrap())
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, out) = upload("hello-rpm-1.0-1.noarch.rpm");
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "rpms", "first"]).unwrap();
    for f in ["hello-rpm-1.1-1.noarch.rpm", "tool-rpm-0.1-1.x86_64.rpm"] {
        let (st, out) = upload(f);
        assert_eq!(st, 201, "{out}");
    }
    let base = s.url("/rpms/");
    // dnf fetches gpgkey without the repository's username and password:
    // they go in its URL.
    let key_url = s
        .url("/rpms/key.asc")
        .replacen("http://", &format!("http://token:{tok}@"), 1);
    let repo = |at: &str| {
        format!(
            "cat > /etc/yum.repos.d/pk.repo <<'EOF'\n[pk]\nname=pk\nbaseurl={base}{at}el/\n\
             enabled=1\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey={key_url}\n\
             username=token\npassword={tok}\nEOF\n"
        )
    };
    for &image in &images {
        let dnf = "dnf -y --disablerepo='*' --enablerepo=pk";
        let (ok, out) = docker_sh(
            image,
            &format!(
                "set -e\n{}{dnf} install tool-rpm\ntool-rpm\nhello-rpm",
                repo("")
            ),
        );
        assert!(
            ok && out.contains("tool-rpm 0.1") && out.contains("hello-rpm 1.1"),
            "{image}: {out}"
        );
        // A labelled version, as it was.
        let (ok, out) = docker_sh(
            image,
            &format!(
                "set -e\n{}{dnf} install hello-rpm\nhello-rpm",
                repo("@first/")
            ),
        );
        assert!(ok && out.contains("hello-rpm 1.0"), "{image}: {out}");
    }
    // The repodata parts live through a collection: repodata made again
    // from them (unsigned now) after one, and a deep check.
    s.cli(&["gc", "--grace-hours", "0"]).unwrap();
    s.cli(&["repo", "set", "rpms", "sign=false"]).unwrap();
    let r = c
        .get(s.url("/rpms/el/repodata/repomd.xml"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.text().unwrap().contains("-primary.xml.gz"));
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok, "{out}");
    s.cli(&["repo", "set", "rpms", "sign=true"]).unwrap();
    // The repository file the server gives for a group, as dnf takes it.
    let r = c
        .get(s.url("/rpms/el.repo"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let file = r.text().unwrap().replace("<token>", &tok);
    assert!(file.contains(&format!("baseurl={base}el/")), "{file}");
    let (ok, out) = docker_sh(
        images[0],
        &format!(
            "set -e\ncat > /etc/yum.repos.d/pk.repo <<'EOF'\n{file}EOF\n\
             dnf -y -q --disablerepo='*' --enablerepo='rpms-el' install hello-rpm\nhello-rpm"
        ),
    );
    assert!(ok && out.contains("hello-rpm 1.1"), "{out}");
    let r = c
        .get(s.url("/rpms/nothing.repo"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    // What dnf checked with repo_gpgcheck.
    let r = c
        .get(s.url("/rpms/el/repodata/repomd.xml.asc"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap();
    assert!(r.text().unwrap().contains("BEGIN PGP SIGNATURE"));

    // A mirror of it over http: its signature checked against the key,
    // dnf installing from it as from upstream.
    s.cli(&["repo", "set", "rpms", "visibility=public"])
        .unwrap();
    let key = reqwest::blocking::get(s.url("/rpms/key.asc"))
        .unwrap()
        .text()
        .unwrap();
    s.cli(&[
        "repo",
        "create",
        "rpmmir",
        "-f",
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
    let st: Value = reqwest::blocking::get(format!("{}/api/v1/repos/rpmmir/status", s.api))
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(
        st["packages"], 3,
        "the mirror counts what its indexes name: {st}"
    );
    // Its Packages tab lists them from its index.
    let (vc, vsid, _) = console_session(&s, "viewer", "viewer-password");
    let pk = vc
        .get(format!("{}/r/rpmmir/packages?q=tool", s.api))
        .header("cookie", format!("pkgpod_session={vsid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        pk.contains("<b>tool-rpm</b>") && pk.contains("0.1-1") && !pk.contains("<b>hello-rpm</b>"),
        "{pk}"
    );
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
    s.cli(&[
        "repo",
        "set",
        "rpmmir",
        "keyring=-----BEGIN PGP PUBLIC KEY BLOCK-----\nbroken\n-----END PGP PUBLIC KEY BLOCK-----",
    ])
    .unwrap();
    assert!(s.cli(&["sync", "rpmmir", "--wait"]).is_err());
    assert_eq!(
        reqwest::blocking::get(format!("{mbase}repodata/repomd.xml"))
            .unwrap()
            .status()
            .as_u16(),
        200
    );
}

const ARCH_IMAGE: &str = "archlinux:latest";

#[test]
fn arch_packages_with_pacman() {
    if images_here(&[ARCH_IMAGE]).is_empty() || !have("gpg") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "key",
        "generate",
        "main",
        "pkgpod e2e <e2e@example.invalid>",
    ])
    .unwrap();
    s.cli(&["repo", "create", "archrepo", "-f", "arch"])
        .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "archrepo", "--write"])
        .unwrap()
        .trim()
        .to_string();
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
        std::fs::write(
            d.join(".PKGINFO"),
            format!(
                "pkgname = {name}\npkgbase = {name}\npkgver = {ver}\npkgdesc = test\n\
                 builddate = 1700000000\npackager = t\nsize = 30\narch = {arch}\nlicense = MIT\n{dep}"
            ),
        )
        .unwrap();
        let bin = d.join("usr/bin").join(name);
        std::fs::write(&bin, format!("#!/bin/sh\necho {name} {ver}\n")).unwrap();
        std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        script.push_str(&format!(
            "cd /work/{name}-{ver} && bsdtar -cf - .PKGINFO usr | zstd -q -o /work/{name}-{ver}-{arch}.pkg.tar.zst\n"
        ));
    }
    let (ok, out) = docker_sh_in(ARCH_IMAGE, Some(&work), &script);
    assert!(ok, "{out}");
    let c = reqwest::blocking::Client::new();
    let upload = |file: &str| {
        let r = c
            .put(s.url("/archrepo/upload?repository=pk"))
            .basic_auth("token", Some(&tok))
            .body(std::fs::read(work.join(file)).unwrap())
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, out) = upload("hello-pk-1.0-1-x86_64.pkg.tar.zst");
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "archrepo", "first"]).unwrap();
    for f in [
        "hello-pk-1.1-1-x86_64.pkg.tar.zst",
        "tool-pk-0.1-1-any.pkg.tar.zst",
    ] {
        let (st, out) = upload(f);
        assert_eq!(st, 201, "{out}");
    }
    let base = s
        .url("/archrepo/")
        .replacen("http://", &format!("http://token:{tok}@"), 1);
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
            s.push_str("fpr=$(gpg --show-keys --with-colons /tmp/k.asc | awk -F: '/^fpr/{print $10; exit}')\n");
            s.push_str("pacman-key --lsign-key \"$fpr\" >/dev/null 2>&1\n");
        }
        s.push_str(&format!(
            "cat > /tmp/pacman.conf <<'EOF'\n[options]\nArchitecture = auto\n\
             SigLevel = Required DatabaseRequired\n\n[pk]\nServer = {base}{at}$repo/$arch\nEOF\n"
        ));
        s.push_str("P='pacman --config /tmp/pacman.conf --noconfirm'\n");
        s
    };
    let (ok, out) = docker_sh(
        ARCH_IMAGE,
        &format!(
            "{}$P -Sy tool-pk >/dev/null\nhello-pk; tool-pk\n$P -Fy >/dev/null; $P -F usr/bin/tool-pk",
            setup("", true)
        ),
    );
    assert!(
        ok && out.contains("hello-pk 1.1-1")
            && out.contains("tool-pk 0.1-1")
            && out.contains("pk/tool-pk"),
        "{out}"
    );
    // A labelled version, as it was.
    let (ok, out) = docker_sh(
        ARCH_IMAGE,
        &format!(
            "{}$P -Sy hello-pk >/dev/null\nhello-pk",
            setup("@first/", true)
        ),
    );
    assert!(ok && out.contains("hello-pk 1.0-1"), "{out}");
    // Without the key, nothing is trusted.
    let (ok, out) = docker_sh(ARCH_IMAGE, &format!("{}$P -Sy hello-pk", setup("", false)));
    assert!(!ok && out.to_lowercase().contains("signature"), "{out}");
    // A client that has the databases sees the next upload.
    let ctr = Ctr::start(ARCH_IMAGE, &[]);
    let (ok, out) = ctr.sh(&format!(
        "{}$P -Sy hello-pk >/dev/null\nhello-pk",
        setup("", true)
    ));
    assert!(ok && out.contains("hello-pk 1.1-1"), "{out}");
    let (st, out) = upload("hello-pk-1.2-1-x86_64.pkg.tar.zst");
    assert_eq!(st, 201, "{out}");
    let (ok, out) =
        ctr.sh("P='pacman --config /tmp/pacman.conf --noconfirm'; $P -Syu >/dev/null && hello-pk");
    assert!(ok && out.contains("hello-pk 1.2-1"), "{out}");

    // A mirror of it over http: packages, their signatures and the
    // signed database, pacman installing from it as from upstream.
    s.cli(&["repo", "set", "archrepo", "visibility=public"])
        .unwrap();
    s.cli(&[
        "repo",
        "create",
        "archmir",
        "-f",
        "arch",
        "-k",
        "mirror",
        "-s",
        &format!("source={}", s.url("/archrepo/")),
        "-s",
        "repos=pk",
        "-s",
        "architectures=x86_64",
        "-s",
        "layout=$repo/$arch",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let out = s.cli(&["sync", "archmir", "--wait"]).unwrap();
    assert!(out.contains("ok:"), "{out}");
    let (vc, vsid, _) = console_session(&s, "viewer", "viewer-password");
    let pk = vc
        .get(format!("{}/r/archmir/packages", s.api))
        .header("cookie", format!("pkgpod_session={vsid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        pk.contains("<b>hello-pk</b>")
            && pk.contains("<b>tool-pk</b>")
            && pk.contains(".pkg.tar.zst\" download"),
        "{pk}"
    );
    let mserver = format!("Server = {}$repo/$arch", s.url("/archmir/"));
    let script = setup("", true).replace(&format!("Server = {base}$repo/$arch"), &mserver);
    assert!(script.contains(&mserver));
    let (ok, out) = docker_sh(
        ARCH_IMAGE,
        &format!("{script}$P -Sy tool-pk >/dev/null\nhello-pk; tool-pk"),
    );
    assert!(
        ok && out.contains("hello-pk 1.2-1") && out.contains("tool-pk 0.1-1"),
        "{out}"
    );
}

const OPENWRT_IMAGE: &str = "openwrt/rootfs:x86-64-openwrt-24.10";

#[test]
fn ipk_feeds_with_opkg() {
    if images_here(&[OPENWRT_IMAGE]).is_empty() {
        return;
    }
    let mut s = Server::start();
    s.cli(&["repo", "create", "ipks", "-f", "ipk"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "ipks", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let dir = s.dir.path().join("ipk");
    std::fs::create_dir_all(&dir).unwrap();
    let make = |ver: &str, msg: &str| {
        let control = format!(
            "Package: hello-ipk\nVersion: {ver}\nDepends: libc\nSource: hello-ipk\nSection: utils\nArchitecture: all\nInstalled-Size: 4\nDescription: A sample package for pkgpod's tests.\n"
        );
        let p = dir.join(format!("hello-ipk_{ver}_all.ipk"));
        std::fs::write(
            &p,
            pkgpod_ipk::make_ipk(&control, &[("./usr/share/hello-ipk/msg", msg.as_bytes())]),
        )
        .unwrap();
        p
    };
    let c = reqwest::blocking::Client::new();
    let upload = |p: &Path| {
        let r = c
            .put(s.url("/ipks/upload?feed=main"))
            .basic_auth("token", Some(&tok))
            .body(std::fs::read(p).unwrap())
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, out) = upload(&make("1.0-1", "first"));
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "ipks", "first"]).unwrap();
    // With opkg's own fetcher and usign, signature checks on (OpenWrt's
    // default): the key added, the feed private (a token in its URL).
    let base = s
        .url("/ipks/")
        .replacen("http://", &format!("http://token:{tok}@"), 1);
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
    let (ok, out) = opkg(
        "main",
        "opkg install hello-ipk && cat /usr/share/hello-ipk/msg",
    );
    assert!(ok && out.ends_with("first"), "{out}");
    // A newer version: upgraded to; usign itself checks the index.
    let (st, out) = upload(&make("1.1-1", "second"));
    assert_eq!(st, 201, "{out}");
    // Installed from the label's feed (1.0), then upgraded from main;
    // usign itself checks the index opkg fetched.
    let (ok, out) = opkg(
        "@first/main",
        &format!(
            "opkg install hello-ipk && cat /usr/share/hello-ipk/msg && echo; \
             echo 'src/gz pk {base}main' > /etc/opkg/customfeeds.conf; opkg update; \
             opkg upgrade hello-ipk && cat /usr/share/hello-ipk/msg && echo; \
             zcat /var/opkg-lists/pk | usign -V -m - -P /etc/opkg/keys -x /var/opkg-lists/pk.sig && echo usign-ok"
        ),
    );
    assert!(
        ok && out.contains("first\n") && out.contains("second\n") && out.contains("usign-ok"),
        "{out}"
    );
    // A label's feed: the version it had.
    let (ok, out) = opkg(
        "@first/main",
        "opkg install hello-ipk && cat /usr/share/hello-ipk/msg",
    );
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
    let (st, _) = get(&s.url("/ipks/main/Packages"), None);
    assert_eq!(st, 401);
    // A version is uploaded once.
    let other = make("1.1-1", "changed");
    let (st, out) = upload(&other);
    assert_eq!(st, 409, "{out}");
    // Removed: gone from the feed. After a restart, served as before.
    s.cli(&["rm", "ipks", "main/hello-ipk_1.1-1_all.ipk", "-y"])
        .unwrap();
    s.restart();
    let (ok, out) = opkg(
        "main",
        "opkg install hello-ipk && cat /usr/share/hello-ipk/msg",
    );
    assert!(ok && out.ends_with("first"), "{out}");
}
