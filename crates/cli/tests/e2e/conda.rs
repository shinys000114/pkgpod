// SPDX-License-Identifier: AGPL-3.0-only

//! Conda channels, with conda and micromamba.

use crate::common::*;
use crate::formats::{put_as, repo_token, with_token, write_files};

const MINIFORGE_IMAGE: &str = "condaforge/miniforge3:latest";

const MICROMAMBA_IMAGE: &str = "mambaorg/micromamba:2.3.3";

#[test]
fn conda_channel_with_conda_and_micromamba() {
    if images_here(&[MINIFORGE_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "chan -f conda");
    // Package directories, packed by cph (conda-package-handling) as
    // conda-build does: .conda and .tar.bz2.
    let work = s.dir.path().join("condawork");
    let mut pack = String::from("set -e; cd /work\n");
    for (name, ver, subdir, deps, ext) in [
        ("hello-pk", "1.0", "noarch", "[]", "conda"),
        ("hello-pk", "1.1", "noarch", "[]", "tar.bz2"),
        (
            "tool-pk",
            "0.1",
            "linux-64",
            "[\"hello-pk >=1.0\"]",
            "conda",
        ),
    ] {
        let d = work.join(format!("{name}-{ver}"));
        let script = format!("#!/bin/sh\necho {name} {ver}\n");
        let noarch = if subdir == "noarch" {
            r#""noarch": "generic","#
        } else {
            r#""arch": "x86_64", "platform": "linux","#
        };
        let index = format!(
            r#"{{"name": "{name}", "version": "{ver}", "build": "0", "build_number": 0, "depends": {deps}, {noarch} "subdir": "{subdir}", "license": "MIT", "timestamp": 1700000000000}}"#
        );
        let paths = format!(
            r#"{{"paths": [{{"_path": "bin/{name}", "path_type": "hardlink", "sha256": "{}", "size_in_bytes": {}}}], "paths_version": 1}}"#,
            pkgpod_base::Digest::of(script.as_bytes()).hex(),
            script.len()
        );
        let bin = format!("bin/{name}");
        let files = format!("bin/{name}\n");
        let all = [
            (bin.as_str(), script.as_str()),
            ("info/index.json", &index),
            ("info/paths.json", &paths),
            ("info/files", &files),
        ];
        write_files(&d, &all);
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(d.join(&bin), mode).unwrap();
        let cph = format!("cph create {name}-{ver} {name}-{ver}-0.{ext} >/dev/null\n");
        pack.push_str(&cph);
    }
    let (ok, out) = docker_sh_in(MINIFORGE_IMAGE, Some(&work), &pack);
    assert!(ok, "{out}");
    let upload = |file: &str| {
        let pkg = std::fs::read(work.join(file)).unwrap();
        put_as(&s, "/chan/upload", &tok, pkg)
    };
    let (st, out) = upload("hello-pk-1.0-0.conda");
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "chan", "first"]).unwrap();
    for f in ["hello-pk-1.1-0.tar.bz2", "tool-pk-0.1-0.conda"] {
        let (st, out) = upload(f);
        assert_eq!(st, 201, "{out}");
    }
    let chan = with_token(&s.url("/chan/"), &tok);
    // conda: the dependency comes along, the newest version.
    let (ok, out) = docker_sh(
        MINIFORGE_IMAGE,
        &format!(
            "set -e; conda create -y -q -p /tmp/env --override-channels -c {chan} tool-pk >/dev/null; \
             /tmp/env/bin/tool-pk; /tmp/env/bin/hello-pk"
        ),
    );
    let both = out.contains("tool-pk 0.1") && out.contains("hello-pk 1.1");
    assert!(ok && both, "{out}");
    // A label's channel, as it was.
    let (ok, out) = docker_sh(
        MINIFORGE_IMAGE,
        &format!(
            "set -e; conda create -y -q -p /tmp/env --override-channels -c {chan}@first/ hello-pk >/dev/null; \
             /tmp/env/bin/hello-pk"
        ),
    );
    assert!(ok && out.contains("hello-pk 1.0"), "{out}");
    if !images_here(&[MICROMAMBA_IMAGE]).is_empty() {
        let (ok, out) = docker_sh(
            MICROMAMBA_IMAGE,
            &format!(
                "set -e; micromamba -r /tmp/mm create -y -q -n t --override-channels -c {chan} tool-pk >/dev/null; \
                 micromamba -r /tmp/mm run -n t tool-pk; micromamba -r /tmp/mm run -n t hello-pk"
            ),
        );
        let both = out.contains("tool-pk 0.1") && out.contains("hello-pk 1.1");
        assert!(ok && both, "{out}");
    }
}
