// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): a package's scripts and two versions compared.

use std::path::{Path, PathBuf};
use std::process::Command;

use pkgpod_deb::testutil::have;

use crate::common::*;

/// A `.deb` of `name` `version` holding `files` (paths under /usr)
/// with maintainer scripts `scripts` (name, text), built by dpkg-deb.
fn deb_with_scripts(
    dir: &Path,
    name: &str,
    version: &str,
    files: &[&str],
    scripts: &[(&str, &str)],
) -> PathBuf {
    let root = dir.join(format!("root-{name}-{version}"));
    std::fs::create_dir_all(root.join("DEBIAN")).unwrap();
    std::fs::write(
        root.join("DEBIAN/control"),
        format!(
            "Package: {name}\nVersion: {version}\nArchitecture: all\n\
             Maintainer: Test <test@example.invalid>\nDescription: test package {name}\n"
        ),
    )
    .unwrap();
    for (s, text) in scripts {
        let p = root.join("DEBIAN").join(s);
        std::fs::write(&p, text).unwrap();
        let mode = if *s == "triggers" { 0o644 } else { 0o755 };
        let mut perm = std::fs::metadata(&p).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perm, mode);
        std::fs::set_permissions(&p, perm).unwrap();
    }
    for f in files {
        let p = root.join("usr").join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, format!("{name} {version}\n")).unwrap();
    }
    let out = dir.join(format!("{name}_{version}_all.deb"));
    let st = Command::new("dpkg-deb")
        .args(["--root-owner-group", "-Zgzip", "--build"])
        .arg(&root)
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    out
}

/// A deb package's Scripts tab reads its maintainer scripts from the
/// stored package, and Compare sets two versions side by side: files
/// added and removed, the size, each changed script as a unified diff
/// with its signs as text. A quarantined version's scripts are not
/// shown; a guest of a repository that is not public logs in first.
#[test]
fn console_package_scripts_and_compare() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    s.add_repo("web deb sign=false");
    s.pkgpod("op web dist-set name=noble -y");
    let one = deb_with_scripts(
        s.dir.path(),
        "hello",
        "1.0",
        &["share/hello/old", "share/hello/both"],
        &[
            ("preinst", "#!/bin/sh\nset -e\nexit 0\n"),
            ("postinst", "#!/bin/sh\nset -e\necho hello 1.0\nexit 0\n"),
        ],
    );
    let two = deb_with_scripts(
        s.dir.path(),
        "hello",
        "1.1",
        &["share/hello/new", "share/hello/both"],
        &[
            ("preinst", "#!/bin/sh\nset -e\nexit 0\n"),
            ("postinst", "#!/bin/sh\nset -e\necho hello 1.1\nexit 0\n"),
        ],
    );
    for d in [&one, &two] {
        s.pkgpod(&format!("upload web {} -s dists=noble", d.display()));
    }
    let c = Console::admin(&s, "boss");
    let page = c.text("/r/web/p/hello");
    assert!(
        page.contains("hx-get=\"/r/web/scripts?name=hello&amp;v=1.1\""),
        "{page}"
    );
    assert!(page.contains("aria-controls=\"pp-compare\""), "{page}");
    let tab = c.text("/r/web/scripts?name=hello&v=1.1");
    assert!(tab.contains("<b>postinst</b>"), "{tab}");
    assert!(tab.contains("after unpacking · 4 lines"), "{tab}");
    assert!(tab.contains("echo hello 1.1"), "{tab}");
    assert!(
        tab.contains("No prerm, postrm, config or triggers"),
        "{tab}"
    );
    let cmp = c.text("/r/web/compare?name=hello&v=1.1&with=1.0");
    assert!(cmp.contains("+ 1 file added"), "{cmp}");
    assert!(cmp.contains("<code>/usr/share/hello/new</code>"), "{cmp}");
    assert!(cmp.contains("<code>/usr/share/hello/old</code>"), "{cmp}");
    assert!(!cmp.contains("hello/both</code>"), "{cmp}");
    assert!(
        cmp.contains("<span class=\"h\">@@ -1,4 +1,4 @@</span>"),
        "{cmp}"
    );
    assert!(
        cmp.contains("<span class=\"d\"><span class=\"sg\">-</span>echo hello 1.0</span>"),
        "{cmp}"
    );
    assert!(
        cmp.contains("<span class=\"a\"><span class=\"sg\">+</span>echo hello 1.1</span>"),
        "{cmp}"
    );
    assert!(cmp.contains("preinst is the same in both."), "{cmp}");
    let none = c.text("/r/web/compare?name=hello&v=1.1");
    assert!(none.contains("Pick another version"), "{none}");
    // Quarantined: not read for anyone.
    s.pkgpod("state set web hello@1.0 quarantined --reason bad");
    let tab = c.text("/r/web/scripts?name=hello&v=1.0");
    assert!(tab.contains("Not shown:"), "{tab}");
    assert!(!tab.contains("echo hello"), "{tab}");
    let cmp = c.text("/r/web/compare?name=hello&v=1.1&with=1.0");
    assert!(cmp.contains("Scripts not compared:"), "{cmp}");
    assert!(!cmp.contains("echo hello"), "{cmp}");
    // A guest of a repository that is not public: log in first.
    let r = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(format!("{}/r/web/scripts?name=hello&v=1.1", s.api))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 303, "{:?}", r.headers());
}
