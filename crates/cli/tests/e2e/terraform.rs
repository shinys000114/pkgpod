// SPDX-License-Identifier: AGPL-3.0-only

//! Terraform registries, with terraform and tofu.

use std::path::Path;
use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;
use crate::formats::{
    answered, get_as, main_key, outcome, put_as, repo, repo_token, tar_gz, tls_listener, user,
    write_files,
};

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
    outcome(c.arg(image).arg("-c").arg(script).output().unwrap())
}

/// A module's archive in `dir`: main.tf, and README.md of `lines` lines
/// when there are any.
pub(crate) fn tf_module(dir: &Path, lines: usize) -> Vec<u8> {
    let readme: String = (0..lines).map(|i| format!("line {i}\n")).collect();
    write_files(
        dir,
        &[("main.tf", "variable \"x\" {}\n"), ("README.md", &readme)],
    );
    tar_gz(dir, &["."])
}

/// Terraform's service discovery names a registry its caller may read:
/// on a host, the one with the shortest path, then one without an
/// address. One who may read none is answered as before there was any
/// (status, headers and body alike), anonymous or logged in, a 404 that
/// varies on credentials on every host (a shared cache keeps none for a
/// caller who may be told of one), one whose root is a repository's
/// address too. The answer is the same to every caller only when the
/// first registry is public.
#[test]
fn terraform_discovery_names_only_a_registry_the_caller_may_read() {
    let s = Server::start();
    user(&s, "dev");
    user(&s, "rd");
    let c = reqwest::blocking::Client::new();
    let ask = |m: &str, host: &str, who: Option<&str>| {
        let m = reqwest::Method::from_bytes(m.as_bytes()).unwrap();
        let mut r = c.request(m, s.url("/.well-known/terraform.json"));
        r = r.header("host", host);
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
    let mut before = Vec::new();
    for host in ["tf.test", "other.test"] {
        for who in callers {
            for m in ["GET", "HEAD"] {
                before.push(((host, who, m), ask(m, host, who)));
            }
        }
    }
    assert_eq!(before[0].1.0, 404, "{:?}", before[0]);
    let varies = |headers: &[(String, String)]| {
        let vary = |(k, v): &(String, String)| k == "vary" && v.contains("Authorization");
        headers.iter().any(vary)
    };
    for (at, (_, headers, _)) in &before {
        assert!(varies(headers), "{at:?}: {headers:?}");
    }
    repo(
        &s,
        "site --format files -s visibility=public -s urls=http://files.test/",
    );
    let (st, headers, _) = ask("GET", "files.test", None);
    assert_eq!(st, 404);
    assert!(varies(&headers), "{headers:?}");
    let spec = "tfhost --format terraform -s visibility=private -s urls=http://tf.test/priv/";
    repo(&s, spec);
    repo(&s, "tfa --format terraform -s visibility=private");
    s.cli(&["grant", "set", "tfhost", "user:rd", "read"])
        .unwrap();
    // Nothing anyone but rd may read: as before, but to rd at tf.test.
    for ((host, who, m), was) in &before {
        if *host == "tf.test" && *who == Some("rd") {
            continue;
        }
        assert_eq!(&ask(m, host, *who), was, "{m} {host} {who:?}");
    }
    // The registry named, and whether the answer varies by caller.
    let names = |host: &str, who: Option<&str>| {
        let (st, headers, body) = ask("GET", host, who);
        assert_eq!(st, 200, "{host} {who:?}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        (
            v["modules.v1"].as_str().unwrap().to_string(),
            varies(&headers),
        )
    };
    let rd_reads = ("/priv/v1/modules/".to_string(), true);
    assert_eq!(names("tf.test", Some("rd")), rd_reads);
    // A public registry after the private ones: named to who may read
    // no other, the answer varying by caller.
    let spec = "tfpub --format terraform -s visibility=public -s urls=http://tf.test/z/pub/";
    repo(&s, spec);
    repo(&s, "tfb --format terraform -s visibility=public");
    for who in [None, Some("dev")] {
        let named = (names("tf.test", who), names("other.test", who));
        let want = (
            ("/z/pub/v1/modules/".into(), true),
            ("/tfb/v1/modules/".into(), true),
        );
        assert_eq!(named, want, "{who:?}");
    }
    assert_eq!(names("tf.test", Some("rd")), rd_reads);
    // A public registry first is the same to every caller.
    s.cli(&["repo", "set", "tfa", "visibility=public"]).unwrap();
    let tfa = "/tfa/v1/modules/".to_string();
    assert_eq!(names("other.test", None), (tfa.clone(), false));
    assert_eq!(names("other.test", Some("dev")), (tfa, true));
}

/// terraform: a module's archive cut short is refused, not taken in and
/// served cut; past a module's file is nothing, and a name that cannot
/// be a path is refused.
#[test]
fn terraform_bug_cut_module_refused_and_paths() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "tf --format terraform");
    let module = tf_module(&s.dir.path().join("tfbug"), 4000);
    let upload = |data: &[u8], version: &str| {
        let q = format!("namespace=team&name=greeting&system=null&version={version}");
        put_as(&s, &format!("/tf/upload?{q}"), &tok, data.to_vec()).0
    };
    assert_eq!(upload(&module, "1.0.0"), 201);
    for cut in [&module[..module.len() - 4], &module[..module.len() / 2]] {
        assert_eq!(upload(cut, "1.1.0"), 400);
    }
    let get = |path: &str| get_as(&s, path, &tok).0;
    assert_eq!(get("/tf/v1/modules/team/greeting/null/versions"), 200);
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
        assert_eq!(get(path), want, "{path}");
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
    let port = tls_listener(&mut s, &work, TF_HOST);
    let host = format!("{TF_HOST}:{port}");
    main_key(&s);
    let tok = repo_token(
        &s,
        &format!("tf --format terraform -s urls=https://{host}/tf/"),
    );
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
    let client = || {
        reqwest::blocking::Client::builder()
            .danger_accept_invalid_certs(true)
            .resolve(TF_HOST, ([127, 0, 0, 1], port).into())
            .build()
            .unwrap()
    };
    let c = client();
    let put = |path: &str, body: Vec<u8>| {
        let r = c
            .put(format!("https://{host}/tf/{path}"))
            .basic_auth("token", Some(&tok));
        let r = r.body(body).send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let provider = "upload/terraform-provider-null_3.2.4_linux_amd64.zip?namespace=team";
    answered(201, put(provider, std::fs::read(&zip).unwrap()));
    // A module that uses it, in two versions.
    let module = |ver: &str| {
        let main = format!(
            "terraform {{\n  required_providers {{\n    null = {{ source = \"{host}/team/null\" }}\n  }}\n}}\n\
             variable \"who\" {{\n  default = \"pkgpod\"\n}}\n\
             resource \"null_resource\" \"x\" {{\n  triggers = {{ who = var.who }}\n}}\n\
             output \"msg\" {{\n  value = \"hello ${{var.who}} {ver}\"\n}}\n"
        );
        let d = work.join(format!("mod-{ver}"));
        write_files(&d, &[("main.tf", &main)]);
        tar_gz(&d, &["main.tf"])
    };
    let version = |v: &str| format!("upload?namespace=team&name=greeting&system=null&version={v}");
    answered(201, put(&version("1.0.0"), module("1.0.0")));
    s.cli(&["label", "set", "tf", "first"]).unwrap();
    let (st, out) = put(&version("1.1.0"), module("1.1.0"));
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
    let creds = format!("credentials \"{host}\" {{\n  token = \"{tok}\"\n}}\n");
    std::fs::write(work.join("rc.tfrc"), &creds).unwrap();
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
            "{creds}host \"{host}\" {{\n  services = {{\n    \"modules.v1\" = \"https://{host}/tf/@first/v1/modules/\",\n    \"providers.v1\" = \"https://{host}/tf/@first/v1/providers/\"\n  }}\n}}\n"
        ),
    )
    .unwrap();
    let (ok, out) = run(TERRAFORM_IMAGE, "terraform", "run-label", "label.tfrc");
    assert!(ok && out.contains("MSG=hello pkgpod 1.0.0"), "{out}");
    // The signed URLs: good as handed out, not when changed or moved.
    // A fresh client: the old one's pooled connection may have idled
    // past the server's keep-alive while terraform ran.
    let c = client();
    let dl = format!("https://{host}/tf/v1/providers/team/null/3.2.4/download/linux/amd64");
    let dl: Value = c.get(dl).bearer_auth(&tok).send().unwrap().json().unwrap();
    let signed = dl["shasums_url"].as_str().unwrap().to_string();
    let status = |u: &str| c.get(u).send().unwrap().status().as_u16();
    assert_eq!(status(&signed), 200, "{signed}");
    let (path, sig) = signed.split_once("?sig=").unwrap();
    let (until, mac) = sig.split_once('.').unwrap();
    let flipped = if mac.ends_with('0') { "1" } else { "0" };
    let later = until.parse::<i64>().unwrap() + 3600;
    for wrong in [
        format!("{path}?sig={until}.{}{flipped}", &mac[..mac.len() - 1]),
        format!("{path}?sig={later}.{mac}"),
        format!("{path}.sig?sig={sig}"),
        path.to_string(),
    ] {
        assert_eq!(status(&wrong), 401, "{wrong}");
    }
    // Without a token: refused.
    std::fs::write(work.join("none.tfrc"), "").unwrap();
    let (ok, out) = run(TERRAFORM_IMAGE, "terraform", "run-none", "none.tfrc");
    assert!(!ok, "{out}");
    // A version is uploaded once; removed, the older one; restarted, the
    // same.
    let (st, out) = put(&version("1.1.0"), module("1.1.0"));
    assert!(st == 201 || st == 409, "{out}");
    let d = work.join("mod-1.1.0");
    write_files(&d, &[("extra.tf", "# changed\n")]);
    let said = put(&version("1.1.0"), tar_gz(&d, &["main.tf", "extra.tf"]));
    answered(409, said);
    s.cli(&["rm", "tf", "modules/team/greeting/null/1.1.0.tar.gz", "-y"])
        .unwrap();
    s.restart();
    s.wait_listening(port, Some("tls"));
    let (ok, out) = run(TOFU_IMAGE, "tofu", "run-after", "rc.tfrc");
    assert!(ok && out.contains("MSG=hello pkgpod 1.0.0"), "{out}");
}
