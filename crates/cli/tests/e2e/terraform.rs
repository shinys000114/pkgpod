// SPDX-License-Identifier: AGPL-3.0-only

//! Terraform registries, with terraform and tofu.

use std::path::Path;
use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;

const TERRAFORM_IMAGE: &str = "hashicorp/terraform:1.13";

const TOFU_IMAGE: &str = "ghcr.io/opentofu/opentofu:1.10";

/// The registry's host name in the clients' containers (module sources
/// want a dot in it).
const TF_HOST: &str = "registry.pkgpod.test";

/// Runs `script` with sh in `image`: /work mounted, as the user running
/// the tests, `TF_HOST` resolving to this machine, the test's CA trusted
/// and `rc` (in /work) as the CLI configuration when given.
fn tf_sh(image: &str, work: &Path, rc: Option<&str>, script: &str) -> (bool, String) {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let mut c = Command::new("docker");
    c.args(["run", "--rm", "--network", "host", "--entrypoint", "sh"])
        .args(["--add-host", &format!("{TF_HOST}:127.0.0.1")])
        .arg("-v")
        .arg(format!("{}:/work", work.display()))
        .args([
            "-w",
            "/work",
            "-u",
            &format!("{uid}:{gid}"),
            "-e",
            "HOME=/tmp",
        ]);
    if let Some(rc) = rc {
        c.args(["-e", "SSL_CERT_FILE=/work/ca.pem"])
            .args(["-e", &format!("TF_CLI_CONFIG_FILE=/work/{rc}")]);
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

/// Terraform's service discovery names a registry its caller may read:
/// on a host, the one with the shortest path, then one without an
/// address. One who may read none is answered as before there was any
/// (status, headers and body alike), anonymous or logged in. The answer
/// is the same to every caller only when the first registry is public.
#[test]
fn terraform_discovery_names_only_a_registry_the_caller_may_read() {
    let s = Server::start();
    for u in ["dev", "rd"] {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
    }
    let c = reqwest::blocking::Client::new();
    let ask = |m: &str, host: &str, who: Option<&str>| {
        let m = reqwest::Method::from_bytes(m.as_bytes()).unwrap();
        let mut r = c
            .request(m, s.url("/.well-known/terraform.json"))
            .header("host", host);
        if let Some(u) = who {
            r = r.basic_auth(u, Some(format!("{u}-password")));
        }
        let r = r.send().unwrap();
        let mut headers: Vec<(String, String)> = r
            .headers()
            .iter()
            .filter(|(k, _)| *k != "date")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        headers.sort();
        (r.status().as_u16(), headers, r.text().unwrap_or_default())
    };
    let callers = [None, Some("dev"), Some("rd")];
    let hosts = ["tf.test", "other.test"];
    let mut before = Vec::new();
    for host in hosts {
        for who in callers {
            for m in ["GET", "HEAD"] {
                before.push(((host, who, m), ask(m, host, who)));
            }
        }
    }
    assert_eq!(before[0].1.0, 404, "{:?}", before[0]);
    let create = |name: &str, vis: &str, url: Option<&str>| {
        let vis = format!("visibility={vis}");
        let mut args = vec!["repo", "create", name, "-f", "terraform", "-s", &vis];
        let url = url.map(|u| format!("urls={u}"));
        if let Some(u) = &url {
            args.extend(["-s", u.as_str()]);
        }
        s.cli(&args).unwrap();
    };
    create("tfhost", "private", Some("http://tf.test/priv/"));
    create("tfa", "private", None);
    s.cli(&["grant", "set", "tfhost", "user:rd", "read"])
        .unwrap();
    // Nothing anyone but rd may read: as before, but to rd at tf.test.
    for ((host, who, m), was) in &before {
        if *host == "tf.test" && *who == Some("rd") {
            continue;
        }
        assert_eq!(&ask(m, host, *who), was, "{m} {host} {who:?}");
    }
    let names = |host: &str, who: Option<&str>| {
        let (st, headers, body) = ask("GET", host, who);
        assert_eq!(st, 200, "{host} {who:?}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let varies = headers
            .iter()
            .any(|(k, v)| k == "vary" && v.contains("Authorization"));
        (v["modules.v1"].as_str().unwrap().to_string(), varies)
    };
    assert_eq!(
        names("tf.test", Some("rd")),
        ("/priv/v1/modules/".into(), true)
    );
    // A public registry after the private ones: named to who may read
    // no other, the answer varying by caller.
    create("tfpub", "public", Some("http://tf.test/z/pub/"));
    create("tfb", "public", None);
    for who in [None, Some("dev")] {
        assert_eq!(
            names("tf.test", who),
            ("/z/pub/v1/modules/".into(), true),
            "{who:?}"
        );
        assert_eq!(
            names("other.test", who),
            ("/tfb/v1/modules/".into(), true),
            "{who:?}"
        );
    }
    assert_eq!(
        names("tf.test", Some("rd")),
        ("/priv/v1/modules/".into(), true)
    );
    // A public registry first is the same to every caller.
    s.cli(&["repo", "set", "tfa", "visibility=public"]).unwrap();
    assert_eq!(
        names("other.test", None),
        ("/tfa/v1/modules/".into(), false)
    );
    assert_eq!(
        names("other.test", Some("dev")),
        ("/tfa/v1/modules/".into(), true)
    );
}

/// terraform: a module's archive cut short is refused, not taken in and
/// served cut; a tree that cannot be read answers 500, not a module or
/// provider not there.
#[test]
fn terraform_bug_cut_module_and_unreadable_tree() {
    if !have("tar") {
        return;
    }
    let mut s = Server::start();
    s.cli(&["repo", "create", "tf", "-f", "terraform"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "tf", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let d = s.dir.path().join("tfbug/greeting");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("main.tf"), "variable \"x\" {}\n").unwrap();
    let text: String = (0..4000).map(|i| format!("line {i}\n")).collect();
    std::fs::write(d.join("README.md"), text).unwrap();
    let ok = Command::new("tar")
        .args(["czf", "../module.tar.gz", "."])
        .current_dir(&d)
        .status()
        .unwrap();
    assert!(ok.success());
    let module = std::fs::read(s.dir.path().join("tfbug/module.tar.gz")).unwrap();
    let c = reqwest::blocking::Client::new();
    let upload = |data: &[u8], version: &str| {
        c.put(s.url(&format!(
            "/tf/upload?namespace=team&name=greeting&system=null&version={version}"
        )))
        .basic_auth("token", Some(&tok))
        .body(data.to_vec())
        .send()
        .unwrap()
        .status()
        .as_u16()
    };
    assert_eq!(upload(&module, "1.0.0"), 201);
    for cut in [&module[..module.len() - 4], &module[..module.len() / 2]] {
        assert_eq!(upload(cut, "1.1.0"), 400);
    }
    let get = |s: &Server, path: &str| {
        c.get(s.url(path))
            .basic_auth("token", Some(&tok))
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    let versions = "/tf/v1/modules/team/greeting/null/versions";
    assert_eq!(get(&s, versions), 200);
    // Past a module's file: not there; a name that cannot be a path is
    // refused before it.
    for (path, want) in [
        ("/tf/modules/team/greeting/null/1.0.0.tar.gz/x", 404),
        (
            "/tf/v1/modules/team/greeting/null%2F1.0.0.tar.gz%2Fx/versions",
            404,
        ),
        ("/tf/v1/providers/team/hello/versions", 404),
        ("/tf/v1/modules/team/greeting/..%2Fx/versions", 400),
    ] {
        assert_eq!(get(&s, path), want, "{path}");
    }
    // Its tree objects gone, and none kept in memory.
    sql(&s, "DELETE FROM objects");
    s.restart();
    for path in [
        versions,
        "/tf/v1/modules/team/greeting/null/1.0.0/download",
        "/tf/v1/providers/team/hello/versions",
    ] {
        assert_eq!(get(&s, path), 500, "{path}");
    }
}

#[test]
fn terraform_registry_with_terraform_and_tofu() {
    let here = images_here(&[TERRAFORM_IMAGE, TOFU_IMAGE]);
    if here.len() < 2 {
        return;
    }
    let mut s = Server::start();
    let work = s.dir.path().join("tf");
    std::fs::create_dir_all(&work).unwrap();
    // https on a name of its own, as the clients want.
    let (cert, key) = (work.join("ca.pem"), work.join("key.pem"));
    let o = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        ])
        .args(["-subj", &format!("/CN={TF_HOST}")])
        .args(["-addext", &format!("subjectAltName=DNS:{TF_HOST}")])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let port = free_port();
    s.cli(&[
        "listener",
        "set",
        "tls",
        &format!("127.0.0.1:{port}"),
        "--cert",
        cert.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ])
    .unwrap();
    s.wait_listening(port, Some("tls"));
    let host = format!("{TF_HOST}:{port}");
    s.cli(&["key", "generate", "main", "Test <t@example.invalid>"])
        .unwrap();
    s.cli(&[
        "repo",
        "create",
        "tf",
        "-f",
        "terraform",
        "-s",
        &format!("urls=https://{host}/tf/"),
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "tf", "--write"])
        .unwrap()
        .trim()
        .to_string();
    // A real provider (null), from the public registry, published here.
    std::fs::write(
        work.join("get.tf"),
        "terraform {\n  required_providers {\n    null = { source = \"hashicorp/null\", version = \"3.2.4\" }\n  }\n}\n",
    )
    .unwrap();
    let (ok, out) = tf_sh(
        TERRAFORM_IMAGE,
        &work,
        None,
        "mkdir -p get && cp get.tf get/ && cd get && terraform providers mirror -platform=linux_amd64 /work/mirror",
    );
    assert!(ok, "{out}");
    let zip = work.join(
        "mirror/registry.terraform.io/hashicorp/null/terraform-provider-null_3.2.4_linux_amd64.zip",
    );
    // Uploads to the repository's address: TF_HOST here too.
    let c = reqwest::blocking::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(TF_HOST, ([127, 0, 0, 1], port).into())
        .build()
        .unwrap();
    let put = |path: &str, body: Vec<u8>| {
        let r = c
            .put(format!("https://{host}/tf/{path}"))
            .basic_auth("token", Some(&tok))
            .body(body)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, out) = put(
        "upload/terraform-provider-null_3.2.4_linux_amd64.zip?namespace=team",
        std::fs::read(&zip).unwrap(),
    );
    assert_eq!(st, 201, "{out}");
    // A module that uses it, in two versions.
    let module = |ver: &str| {
        let d = work.join(format!("mod-{ver}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("main.tf"),
            format!(
                "terraform {{\n  required_providers {{\n    null = {{ source = \"{host}/team/null\" }}\n  }}\n}}\n\
                 variable \"who\" {{\n  default = \"pkgpod\"\n}}\n\
                 resource \"null_resource\" \"x\" {{\n  triggers = {{ who = var.who }}\n}}\n\
                 output \"msg\" {{\n  value = \"hello ${{var.who}} {ver}\"\n}}\n"
            ),
        )
        .unwrap();
        let o = Command::new("tar")
            .arg("czf")
            .arg(work.join(format!("mod-{ver}.tar.gz")))
            .arg("-C")
            .arg(&d)
            .arg("main.tf")
            .output()
            .unwrap();
        assert!(o.status.success());
        std::fs::read(work.join(format!("mod-{ver}.tar.gz"))).unwrap()
    };
    let (st, out) = put(
        "upload?namespace=team&name=greeting&system=null&version=1.0.0",
        module("1.0.0"),
    );
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "tf", "first"]).unwrap();
    let (st, out) = put(
        "upload?namespace=team&name=greeting&system=null&version=1.1.0",
        module("1.1.0"),
    );
    assert_eq!(st, 201, "{out}");
    // The configuration: the provider and the module from here.
    std::fs::write(
        work.join("main.tf"),
        format!(
            "terraform {{\n  required_providers {{\n    null = {{ source = \"{host}/team/null\", version = \"3.2.4\" }}\n  }}\n}}\n\
             module \"g\" {{\n  source  = \"{host}/team/greeting/null\"\n  version = \"~> 1.0\"\n}}\n\
             output \"msg\" {{\n  value = module.g.msg\n}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        work.join("rc.tfrc"),
        format!("credentials \"{host}\" {{\n  token = \"{tok}\"\n}}\n"),
    )
    .unwrap();
    // Each client in a directory of its own; init, apply, the output.
    let run = |image: &str, cli: &str, dir: &str, rc: &str| {
        let script = format!(
            "set -e; rm -rf {dir}; mkdir -p {dir}; cp main.tf {dir}/; cd {dir}; \
             {cli} init -no-color -input=false; {cli} apply -no-color -auto-approve -input=false >/dev/null; \
             echo MSG=$({cli} output -no-color -raw msg)"
        );
        tf_sh(image, &work, Some(rc), &script)
    };
    for (image, cli) in [(TERRAFORM_IMAGE, "terraform"), (TOFU_IMAGE, "tofu")] {
        let (ok, out) = run(image, cli, &format!("run-{cli}"), "rc.tfrc");
        assert!(ok && out.contains("MSG=hello pkgpod 1.1.0"), "{cli}: {out}");
        // The provider's signature checked with the repository's key.
        assert!(out.contains("signed, key ID"), "{cli}: {out}");
    }
    // A label: the registry as it was, through a host block.
    std::fs::write(
        work.join("label.tfrc"),
        format!(
            "credentials \"{host}\" {{\n  token = \"{tok}\"\n}}\n\
             host \"{host}\" {{\n  services = {{\n    \"modules.v1\" = \"https://{host}/tf/@first/v1/modules/\",\n    \"providers.v1\" = \"https://{host}/tf/@first/v1/providers/\"\n  }}\n}}\n"
        ),
    )
    .unwrap();
    let (ok, out) = run(TERRAFORM_IMAGE, "terraform", "run-label", "label.tfrc");
    assert!(ok && out.contains("MSG=hello pkgpod 1.0.0"), "{out}");
    // The signed URLs: good as handed out, not when changed or moved.
    // A fresh client: the old one's pooled connection may have idled
    // past the server's keep-alive while terraform ran.
    let c = reqwest::blocking::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(TF_HOST, ([127, 0, 0, 1], port).into())
        .build()
        .unwrap();
    let dl: serde_json::Value = c
        .get(format!(
            "https://{host}/tf/v1/providers/team/null/3.2.4/download/linux/amd64"
        ))
        .bearer_auth(&tok)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let signed = dl["shasums_url"].as_str().unwrap().to_string();
    let status = |u: &str| c.get(u).send().unwrap().status().as_u16();
    assert_eq!(status(&signed), 200, "{signed}");
    let (path, sig) = signed.split_once("?sig=").unwrap();
    let (until, mac) = sig.split_once('.').unwrap();
    let flipped = if mac.ends_with('0') { "1" } else { "0" };
    assert_eq!(
        status(&format!(
            "{path}?sig={until}.{}{flipped}",
            &mac[..mac.len() - 1]
        )),
        401
    );
    assert_eq!(
        status(&format!(
            "{path}?sig={}.{mac}",
            until.parse::<i64>().unwrap() + 3600
        )),
        401
    );
    assert_eq!(status(&format!("{path}.sig?sig={sig}")), 401);
    assert_eq!(status(path), 401);
    // Without a token: refused.
    std::fs::write(work.join("none.tfrc"), "").unwrap();
    let (ok, out) = run(TERRAFORM_IMAGE, "terraform", "run-none", "none.tfrc");
    assert!(!ok, "{out}");
    // A version is uploaded once; removed, the older one; restarted, the same.
    let (st, out) = put(
        "upload?namespace=team&name=greeting&system=null&version=1.1.0",
        module("1.1.0")
            .into_iter()
            .chain([0u8; 0])
            .collect::<Vec<u8>>(),
    );
    assert!(st == 201 || st == 409, "{out}");
    std::fs::write(work.join("mod-1.1.0/extra.tf"), "# changed\n").unwrap();
    let o = Command::new("tar")
        .arg("czf")
        .arg(work.join("changed.tar.gz"))
        .arg("-C")
        .arg(work.join("mod-1.1.0"))
        .args(["main.tf", "extra.tf"])
        .output()
        .unwrap();
    assert!(o.status.success());
    let (st, out) = put(
        "upload?namespace=team&name=greeting&system=null&version=1.1.0",
        std::fs::read(work.join("changed.tar.gz")).unwrap(),
    );
    assert_eq!(st, 409, "{out}");
    s.cli(&["rm", "tf", "modules/team/greeting/null/1.1.0.tar.gz", "-y"])
        .unwrap();
    s.restart();
    s.wait_listening(port, Some("tls"));
    let (ok, out) = run(TOFU_IMAGE, "tofu", "run-after", "rc.tfrc");
    assert!(ok && out.contains("MSG=hello pkgpod 1.0.0"), "{out}");
}
