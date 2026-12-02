// SPDX-License-Identifier: AGPL-3.0-only

//! Ansible Galaxy repositories, with ansible-galaxy.

use std::process::Command;
use std::time::Duration;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;

const ANSIBLE_NEW: &str = "alpine/ansible:2.21.0";

const ANSIBLE_OLD: &str = "alpine/ansible:2.18.6";

#[test]
fn galaxy_collections_with_ansible_galaxy() {
    if images_here(&[ANSIBLE_NEW, ANSIBLE_OLD]).len() < 2 {
        return;
    }
    let mut s = Server::start();
    s.cli(&["repo", "create", "ans", "-f", "galaxy"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "ans", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("ans");
    std::fs::create_dir_all(&work).unwrap();
    let url = s.url("/ans/");
    // A collection with a module, built by ansible-galaxy.
    let build = |ver: &str, extra: &str| {
        let script = format!(
            "set -e; rm -rf src-{ver}; mkdir src-{ver}; cd src-{ver}; ansible-galaxy collection init team.hello >/dev/null; cd team/hello; \
             sed -i 's/^version: .*/version: {ver}/' galaxy.yml; mkdir -p plugins/modules files; \
             head -c 6000000 /dev/urandom > files/blob.bin; \
             printf '#!/usr/bin/python\\nfrom ansible.module_utils.basic import AnsibleModule\\ndef main():\\n    m = AnsibleModule(argument_spec={{}})\\n    m.exit_json(changed=False, msg=\"hello {ver}{extra}\")\\nif __name__ == \"__main__\":\\n    main()\\n' > plugins/modules/greet.py; \
             ansible-galaxy collection build --force --output-path /work >/dev/null"
        );
        let (ok, out) = docker_sh_in(ANSIBLE_NEW, Some(&work), &script);
        assert!(ok, "{out}");
    };
    let publish = |ver: &str| {
        docker_sh_in(
            ANSIBLE_NEW,
            Some(&work),
            &format!(
                "ansible-galaxy collection publish team-hello-{ver}.tar.gz -s {url} --token {tok}"
            ),
        )
    };
    build("1.0.0", "");
    let (ok, out) = publish("1.0.0");
    assert!(ok, "{out}");
    s.cli(&["label", "ans", "first"]).unwrap();
    build("1.1.0", "");
    let (ok, out) = publish("1.1.0");
    assert!(ok, "{out}");
    // Installed by another ansible, the module run.
    let install = |server: &str, token: &str| {
        docker_sh_in(
            ANSIBLE_OLD,
            Some(&work),
            &format!(
                "set -e; rm -rf /tmp/c; ansible-galaxy collection install team.hello -s {server} {token} -p /tmp/c; \
                 ANSIBLE_COLLECTIONS_PATH=/tmp/c ansible localhost -m team.hello.greet 2>/dev/null"
            ),
        )
    };
    let tok_arg = format!("--token {tok}");
    let (ok, out) = install(&url, &tok_arg);
    assert!(ok && out.contains("\"msg\": \"hello 1.1.0\""), "{out}");
    // A label's server: the version it had.
    let (ok, out) = install(&format!("{url}@first/"), &tok_arg);
    assert!(ok && out.contains("\"msg\": \"hello 1.0.0\""), "{out}");
    // Without a token: refused.
    let (ok, out) = install(&url, "");
    assert!(!ok, "{out}");
    // A version is published once.
    build("1.1.0", " again");
    let (ok, out) = publish("1.1.0");
    assert!(!ok && out.contains("already exists"), "{out}");
    // Removed: the older one; after a restart, the same.
    s.cli(&["rm", "ans", "team/hello/team-hello-1.1.0.tar.gz", "-y"])
        .unwrap();
    s.restart();
    let (ok, out) = install(&url, &tok_arg);
    assert!(ok && out.contains("\"msg\": \"hello 1.0.0\""), "{out}");
}

/// A sha256 given in upper case is the file's; a collection was made
/// with its first upload and updated with its last, whatever their
/// versions' order.
#[test]
fn galaxy_bug_sha256_in_any_case_and_times_by_upload() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "ans", "-f", "galaxy"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "ans", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("galaxybug");
    let collection = |ver: &str| {
        let d = work.join(ver);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("MANIFEST.json"),
            format!(
                r#"{{"collection_info": {{"namespace": "acme", "name": "hello", "version": "{ver}"}}}}"#
            ),
        )
        .unwrap();
        let ok = Command::new("tar")
            .args(["czf", "a.tar.gz", "MANIFEST.json"])
            .current_dir(&d)
            .status()
            .unwrap();
        assert!(ok.success());
        std::fs::read(d.join("a.tar.gz")).unwrap()
    };
    use reqwest::blocking::multipart::{Form, Part};
    let c = reqwest::blocking::Client::new();
    let publish = |data: Vec<u8>, sha: String| {
        let form = Form::new()
            .text("sha256", sha)
            .part("file", Part::bytes(data).file_name("a.tar.gz"));
        let r = c
            .post(s.url("/ans/api/v3/artifacts/collections/"))
            .basic_auth("token", Some(&tok))
            .multipart(form)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let read = |path: &str| {
        let r = c
            .get(s.url(path))
            .basic_auth("token", Some(&tok))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{path}");
        r.json::<Value>().unwrap()
    };
    let one = collection("1.0.0");
    let sha = pkgpod_deb::hash::hash_bytes(&one)
        .sha256
        .to_ascii_uppercase();
    let (st, out) = publish(one, sha);
    assert_eq!(st, 202, "{out}");
    // A later second, for a lower version.
    std::thread::sleep(Duration::from_millis(1100));
    let old = collection("0.9.0");
    let sha = pkgpod_deb::hash::hash_bytes(&old).sha256;
    let (st, out) = publish(old, sha);
    assert_eq!(st, 202, "{out}");
    let at = |v: &str| {
        read(&format!("/ans/api/v3/collections/acme/hello/versions/{v}/"))["created_at"].clone()
    };
    let (first, last) = (at("1.0.0"), at("0.9.0"));
    assert_ne!(first, last);
    let coll = read("/ans/api/v3/collections/acme/hello/");
    assert_eq!(coll["highest_version"]["version"], "1.0.0");
    assert_eq!((&coll["created_at"], &coll["updated_at"]), (&first, &last));
}
