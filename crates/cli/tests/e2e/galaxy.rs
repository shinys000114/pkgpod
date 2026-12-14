// SPDX-License-Identifier: AGPL-3.0-only

//! Ansible Galaxy repositories, with ansible-galaxy.

use std::time::Duration;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;
use crate::formats::{answered, get_as, repo_token, succeeded, tar_gz, write_files};

const ANSIBLE_NEW: &str = "alpine/ansible:2.21.0";

const ANSIBLE_OLD: &str = "alpine/ansible:2.18.6";

#[test]
fn galaxy_collections_with_ansible_galaxy() {
    if images_here(&[ANSIBLE_NEW, ANSIBLE_OLD]).len() < 2 {
        return;
    }
    let mut s = Server::start();
    let tok = repo_token(&s, "ans --format galaxy");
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
        succeeded(docker_sh_in(ANSIBLE_NEW, Some(&work), &script));
    };
    let publish = |ver: &str| {
        let script = format!(
            "ansible-galaxy collection publish team-hello-{ver}.tar.gz -s {url} --token {tok}"
        );
        docker_sh_in(ANSIBLE_NEW, Some(&work), &script)
    };
    build("1.0.0", "");
    succeeded(publish("1.0.0"));
    s.cli(&["label", "set", "ans", "first"]).unwrap();
    build("1.1.0", "");
    succeeded(publish("1.1.0"));
    // Installed by another ansible, the module run.
    let install = |server: &str, token: &str| {
        let script = format!(
            "set -e; rm -rf /tmp/c; ansible-galaxy collection install team.hello -s {server} {token} -p /tmp/c; \
             ANSIBLE_COLLECTIONS_PATH=/tmp/c ansible localhost -m team.hello.greet 2>/dev/null"
        );
        docker_sh_in(ANSIBLE_OLD, Some(&work), &script)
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

/// The server's own failure is told in words that name nothing of the
/// server: a publish the database does not record answers 500 "internal
/// error". A collection that is no tar.gz is the client's error, told
/// why.
#[test]
fn galaxy_error_bodies_name_no_path() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "ans --format galaxy");
    let d = s.dir.path().join("galaxyfail");
    let manifest =
        r#"{"collection_info": {"namespace": "acme", "name": "hello", "version": "1.0.0"}}"#;
    write_files(&d, &[("MANIFEST.json", manifest)]);
    let data = tar_gz(&d, &["MANIFEST.json"]);
    use reqwest::blocking::multipart::{Form, Part};
    let publish = |data: Vec<u8>| {
        let form = Form::new().part("file", Part::bytes(data).file_name("a.tar.gz"));
        let r = reqwest::blocking::Client::new().post(s.url("/ans/api/v3/artifacts/collections/"));
        let r = r.basic_auth("token", Some(&tok)).multipart(form);
        let r = r.send().unwrap();
        let st = r.status().as_u16();
        let body: Value = r.json().unwrap();
        (st, body["errors"][0]["title"].as_str().unwrap().to_string())
    };
    let (st, why) = publish(data[..data.len() / 2].to_vec());
    assert!(st == 400 && why.starts_with("the artifact"), "{st} {why}");
    no_versions(&s);
    assert_eq!(publish(data), (500, "internal error".into()));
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
    let tok = repo_token(&s, "ans --format galaxy");
    let work = s.dir.path().join("galaxybug");
    let collection = |ver: &str| {
        let d = work.join(ver);
        let manifest = format!(
            r#"{{"collection_info": {{"namespace": "acme", "name": "hello", "version": "{ver}"}}}}"#
        );
        write_files(&d, &[("MANIFEST.json", &manifest)]);
        tar_gz(&d, &["MANIFEST.json"])
    };
    use reqwest::blocking::multipart::{Form, Part};
    let publish = |data: Vec<u8>, sha: String| {
        let form = Form::new().text("sha256", sha);
        let form = form.part("file", Part::bytes(data).file_name("a.tar.gz"));
        let r = reqwest::blocking::Client::new().post(s.url("/ans/api/v3/artifacts/collections/"));
        let r = r
            .basic_auth("token", Some(&tok))
            .multipart(form)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let read = |path: &str| {
        let (st, body) = get_as(&s, path, &tok);
        assert_eq!(st, 200, "{path}");
        serde_json::from_str::<Value>(&body).unwrap()
    };
    let one = collection("1.0.0");
    let sha = pkgpod_deb::hash::hash_bytes(&one).sha256;
    answered(202, publish(one, sha.to_ascii_uppercase()));
    // A later second, for a lower version.
    std::thread::sleep(Duration::from_millis(1100));
    let old = collection("0.9.0");
    let sha = pkgpod_deb::hash::hash_bytes(&old).sha256;
    answered(202, publish(old, sha));
    let at = |v: &str| {
        let path = format!("/ans/api/v3/collections/acme/hello/versions/{v}/");
        read(&path)["created_at"].clone()
    };
    let (first, last) = (at("1.0.0"), at("0.9.0"));
    assert_ne!(first, last);
    let coll = read("/ans/api/v3/collections/acme/hello/");
    assert_eq!(coll["highest_version"]["version"], "1.0.0");
    assert_eq!((&coll["created_at"], &coll["updated_at"]), (&first, &last));
}

/// An upload held for review ends its import task held, a warning
/// saying why and where it is reviewed (ansible-galaxy shows it and
/// stops waiting); once released, the import is completed.
#[test]
fn galaxy_import_of_a_held_upload_says_held() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "ans --format galaxy");
    crate::held::hold_uploads(&s, "ans");
    let d = s.dir.path().join("galaxyheld");
    let manifest =
        r#"{"collection_info": {"namespace": "acme", "name": "hello", "version": "1.0.0"}}"#;
    write_files(&d, &[("MANIFEST.json", manifest)]);
    let data = tar_gz(&d, &["MANIFEST.json"]);
    use reqwest::blocking::multipart::{Form, Part};
    let form = Form::new().part("file", Part::bytes(data).file_name("a.tar.gz"));
    let r = reqwest::blocking::Client::new()
        .post(s.url("/ans/api/v3/artifacts/collections/"))
        .basic_auth("token", Some(&tok))
        .multipart(form)
        .send()
        .unwrap();
    let (st, body) = (r.status().as_u16(), r.text().unwrap());
    assert_eq!(st, 202, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let task = v["task"].as_str().unwrap().to_string();
    let read = || {
        let r = reqwest::blocking::Client::new()
            .get(&task)
            .basic_auth("token", Some(&tok))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        r.json::<Value>().unwrap()
    };
    let t = read();
    assert_eq!(t["state"], "held", "{t}");
    assert!(t["finished_at"].is_string(), "{t}");
    let id = crate::held::held_id(&s, "ans");
    let said = t["messages"][0]["message"].as_str().unwrap_or("");
    assert_eq!(t["messages"][0]["level"], "WARNING", "{t}");
    assert!(said.starts_with("held for review: q: q looked"), "{t}");
    assert!(said.ends_with(&format!("/r/ans/held/{id}")), "{t}");
    assert_eq!(crate::held::release_all(&s, "ans"), 1);
    assert_eq!(read()["state"], "completed");
    // A task it did not give is not known: 404, in Galaxy's words.
    for made_up in ["0123456789abcdef", "0123456789abcdef-1", "hello"] {
        let path = format!("/ans/api/v3/imports/collections/{made_up}/");
        let (st, body) = get_as(&s, &path, &tok);
        assert_eq!(st, 404, "{made_up}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["errors"][0]["code"], "not_found", "{made_up}: {v}");
    }
}

/// An upload held for review and then rejected ends its import task
/// failed, as ansible-galaxy reads a failure (`error.code`,
/// `error.description`): who rejected it and why to its uploader, that
/// it was rejected alone to another reader; a task id guessed from the
/// held change's number, not its artifact's digits, tells nothing.
#[test]
fn galaxy_import_of_a_rejected_upload_fails() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "ans --format galaxy");
    add_users(&s, &["dev"]);
    cli_ok(&s, "grant set ans user:dev read");
    crate::held::hold_uploads(&s, "ans");
    let upload = |ver: &str| {
        let d = s.dir.path().join(format!("galaxy-{ver}"));
        let manifest = format!(
            r#"{{"collection_info": {{"namespace": "acme", "name": "hello", "version": "{ver}"}}}}"#
        );
        write_files(&d, &[("MANIFEST.json", &manifest)]);
        let data = tar_gz(&d, &["MANIFEST.json"]);
        use reqwest::blocking::multipart::{Form, Part};
        let form = Form::new().part("file", Part::bytes(data).file_name("a.tar.gz"));
        let r = reqwest::blocking::Client::new()
            .post(s.url("/ans/api/v3/artifacts/collections/"))
            .basic_auth("token", Some(&tok))
            .multipart(form)
            .send()
            .unwrap();
        let (st, body) = (r.status().as_u16(), r.text().unwrap());
        assert_eq!(st, 202, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        v["task"].as_str().unwrap().to_string()
    };
    let read = |task: &str, who: Who| {
        let r = send_as(reqwest::Method::GET, task, who, "");
        assert_eq!(r.status, 200, "{}", r.body);
        serde_json::from_str::<Value>(&r.body).unwrap()
    };
    let task = upload("1.0.0");
    let id = crate::held::held_id(&s, "ans");
    assert!(task.ends_with(&format!("-{id}/")), "{task}");
    assert_eq!(read(&task, Who::Bearer(&tok))["state"], "held");
    s.cli(&[
        "held",
        "reject",
        "ans",
        &id,
        "--reason",
        "holds a key",
        "-y",
    ])
    .unwrap();
    let t = read(&task, Who::Bearer(&tok));
    assert_eq!(
        (&t["state"], &t["error"]["code"]),
        (&"failed".into(), &"rejected".into()),
        "{t}"
    );
    assert!(t["finished_at"].is_string(), "{t}");
    assert_eq!(
        t["error"]["description"],
        format!("held change {id} was rejected by admin: holds a key")
    );
    let t = read(&task, Who::User("dev"));
    assert_eq!(
        t["error"]["description"],
        format!("held change {id} was rejected"),
        "{t}"
    );
    // Its id with other digits than its artifact's: nothing told of
    // it, a task not known.
    let digits = task.trim_end_matches('/').rsplit('/').next().unwrap();
    let digits = digits.split_once('-').unwrap().0;
    let guessed = task.replace(digits, "0123456789abcdef");
    let r = send_as(reqwest::Method::GET, &guessed, Who::User("dev"), "");
    assert_eq!(r.status, 404, "{}", r.body);
    assert!(!r.body.contains("reject"), "{}", r.body);
}

/// The task of an import held for review goes with its held change
/// into a dump: taken in by another server, the change rejected there,
/// the task says it was rejected, and why, as it would have before.
#[test]
fn galaxy_task_of_a_held_import_survives_a_dump() {
    if !have("tar") {
        return;
    }
    let mut s = Server::start();
    let tok = repo_token(&s, "ans --format galaxy");
    crate::held::hold_uploads(&s, "ans");
    let d = s.dir.path().join("galaxydump");
    let manifest =
        r#"{"collection_info": {"namespace": "acme", "name": "hello", "version": "1.0.0"}}"#;
    write_files(&d, &[("MANIFEST.json", manifest)]);
    let data = tar_gz(&d, &["MANIFEST.json"]);
    use reqwest::blocking::multipart::{Form, Part};
    let form = Form::new().part("file", Part::bytes(data).file_name("a.tar.gz"));
    let r = reqwest::blocking::Client::new()
        .post(s.url("/ans/api/v3/artifacts/collections/"))
        .basic_auth("token", Some(&tok))
        .multipart(form)
        .send()
        .unwrap();
    let (st, body) = (r.status().as_u16(), r.text().unwrap());
    assert_eq!(st, 202, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let task = v["task"].as_str().unwrap().to_string();
    let id = crate::held::held_id(&s, "ans");

    let _ = s.child.kill();
    let _ = s.child.wait();
    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap(), "--blobs", "copy"]);
    assert!(ok, "{out}");
    let cfg = s.dir.path().join("new.toml");
    let mport = free_port();
    let listen = format!("127.0.0.1:{mport}");
    crate::server::write_config(&cfg, &s.dir.path().join("new"), &listen, "log = \"warn\"\n");
    let (ok, out) = crate::server::admin_of(&cfg, &["import", dump.to_str().unwrap()]);
    assert!(ok && !out.contains("warning"), "{out}");
    s.api = format!("http://127.0.0.1:{mport}");
    s.child = crate::server::serve(&cfg, std::process::Stdio::inherit());
    s.wait_api();
    s.wait_listening(s.serve_port, Some("default"));
    let pw = admin_password(&s);
    s.cli_in(
        &["login", "-u", "admin", "--admin", "--password-stdin"],
        &pw,
    )
    .unwrap();
    // Lane d (P10b): a login that may reject.
    logins_may_destroy(&s.dir.path().join("new"));

    let read = || {
        let r = send_as(reqwest::Method::GET, &task, Who::Pw("admin", &pw), "");
        assert_eq!(r.status, 200, "{}", r.body);
        serde_json::from_str::<Value>(&r.body).unwrap()
    };
    assert_eq!(read()["state"], "held");
    s.cli(&[
        "held",
        "reject",
        "ans",
        &id,
        "--reason",
        "holds a key",
        "-y",
    ])
    .unwrap();
    let t = read();
    assert_eq!(
        (&t["state"], &t["error"]["code"]),
        (&"failed".into(), &"rejected".into()),
        "{t}"
    );
    assert_eq!(
        t["error"]["description"],
        format!("held change {id} was rejected by admin: holds a key")
    );
}
