// SPDX-License-Identifier: AGPL-3.0-only

//! CRAN repositories, with R.

use pkgpod_deb::testutil::have;

use crate::common::*;
use crate::formats::{put_as, repo_token, tar_gz, with_token, write_files};

const R_IMAGE: &str = "r-base:latest";

/// 1.0, 1-0 and 1.00 are one version to R: the first uploaded is kept,
/// the others are refused, so PACKAGES never picks among them.
#[test]
fn cran_bug_equal_versions_are_one() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "rpkgs -f cran");
    let work = s.dir.path().join("cranbug");
    let upload = |ver: &str| {
        let d = work.join(ver);
        let desc = format!("Package: hellopk\nVersion: {ver}\nTitle: Test\nLicense: MIT\n");
        write_files(&d, &[("hellopk/DESCRIPTION", &desc)]);
        put_as(&s, "/rpkgs/upload", &tok, tar_gz(&d, &["hellopk"]))
    };
    let (st, out) = upload("1.0");
    assert_eq!(st, 201, "{out}");
    for ver in ["1-0", "1.00"] {
        let (st, out) = upload(ver);
        assert_eq!(st, 409, "{ver}: {out}");
        assert!(out.contains("already there as 1.0"), "{ver}: {out}");
    }
    assert_eq!(upload("1.0-1").0, 201);
}

#[test]
fn cran_packages_with_r() {
    if images_here(&[R_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "rpkgs -f cran");
    // Packages built by R CMD build.
    let work = s.dir.path().join("rwork");
    let mut build = String::from("set -e; cd /work\n");
    for (name, ver, imports) in [
        ("hellopk", "1.0", ""),
        ("hellopk", "1.1", ""),
        ("toolpk", "0.1", "Imports: hellopk (>= 1.0)\n"),
    ] {
        let desc = format!(
            "Package: {name}\nVersion: {ver}\nTitle: Test\nDescription: A test package.\n\
             Authors@R: person(\"T\", \"T\", email = \"t@example.invalid\", role = c(\"aut\", \"cre\"))\n\
             License: MIT + file LICENSE\n{imports}"
        );
        let fun = if name == "toolpk" { "tool" } else { "hi" };
        let namespace = format!("export({fun})\n");
        let code = format!("{fun} <- function() paste(\"{name} {ver}\")\n");
        let files = [
            ("DESCRIPTION", desc.as_str()),
            ("LICENSE", "YEAR: 2026\nCOPYRIGHT HOLDER: T\n"),
            ("NAMESPACE", &namespace),
            ("R/f.R", &code),
        ];
        write_files(&work.join(format!("{name}-{ver}/{name}")), &files);
        build.push_str(&format!("(cd {name}-{ver} && R CMD build --no-manual --no-build-vignettes {name} >/dev/null && mv {name}_{ver}.tar.gz ..)\n"));
    }
    let (ok, out) = docker_sh_in(R_IMAGE, Some(&work), &build);
    assert!(ok, "{out}");
    let upload = |file: &str| {
        let pkg = std::fs::read(work.join(file)).unwrap();
        put_as(&s, "/rpkgs/upload", &tok, pkg)
    };
    let (st, out) = upload("hellopk_1.0.tar.gz");
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "rpkgs", "first"]).unwrap();
    for f in ["hellopk_1.1.tar.gz", "toolpk_0.1.tar.gz"] {
        let (st, out) = upload(f);
        assert_eq!(st, 201, "{out}");
    }
    let repo = with_token(&s.url("/rpkgs/"), &tok);
    let r = |script: &str| docker_sh(R_IMAGE, &format!("Rscript -e '{script}'"));
    // The newest, with what it imports; an older one from the archive; a label's.
    let (ok, out) = r(&format!(
        "install.packages(\"toolpk\", repos = \"{repo}\", quiet = TRUE); cat(toolpk::tool(), hellopk::hi(), sep = \"\\n\")"
    ));
    let both = out.contains("toolpk 0.1") && out.contains("hellopk 1.1");
    assert!(ok && both, "{out}");
    let (ok, out) = r(&format!(
        "install.packages(\"{repo}src/contrib/Archive/hellopk/hellopk_1.0.tar.gz\", repos = NULL, type = \"source\", quiet = TRUE); cat(hellopk::hi(), \"\\n\")"
    ));
    assert!(ok && out.contains("hellopk 1.0"), "{out}");
    let (ok, out) = r(&format!(
        "install.packages(\"hellopk\", repos = \"{repo}@first/\", quiet = TRUE); cat(hellopk::hi(), \"\\n\")"
    ));
    assert!(ok && out.contains("hellopk 1.0"), "{out}");
}
