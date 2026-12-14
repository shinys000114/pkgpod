// SPDX-License-Identifier: AGPL-3.0-only

//! Helm chart repositories, with helm.

use std::path::Path;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;
use crate::formats::{answered, put_as, repo_token, succeeded, tar_gz, write_files};

const HELM_IMAGES: [&str; 2] = ["alpine/helm:3.19.0", "alpine/helm:4.3.2"];

/// A chart "web" `version` packed in `dir`, its values `a: <values>`.
pub(crate) fn chart(dir: &Path, version: &str, values: &str) -> Vec<u8> {
    let meta = format!("apiVersion: v2\nname: web\nversion: {version}\n");
    let values = format!("a: {values}\n");
    write_files(
        dir,
        &[("web/Chart.yaml", &meta), ("web/values.yaml", &values)],
    );
    tar_gz(dir, &["web"])
}

/// A POST to ChartMuseum's API of helm repository `repo` (`query` after
/// its path), as the token, of type `ct` (none when empty): the status
/// and the text.
pub(crate) fn post_chart(
    s: &Server,
    repo: &str,
    tok: &str,
    query: &str,
    ct: &str,
    body: Vec<u8>,
) -> (u16, String) {
    let url = s.url(&format!("/{repo}/api/charts{query}"));
    let mut r = reqwest::blocking::Client::new()
        .post(url)
        .basic_auth("token", Some(tok));
    if !ct.is_empty() {
        r = r.header("content-type", ct);
    }
    let r = r.body(body).send().unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// The server's own failures are told in words that name nothing of
/// the server: a chart's push and its delete the database does not
/// record answer 500 "internal error".
#[test]
fn helm_error_bodies_name_no_path() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "hc --format helm");
    let work = s.dir.path().join("helmfail");
    let push = |v: &str| {
        let data = chart(&work.join(v), v, "one");
        let (st, out) = post_chart(&s, "hc", &tok, "", "application/gzip", data);
        (st, serde_json::from_str::<Value>(&out).unwrap())
    };
    assert_eq!(push("0.1.0").0, 201);
    no_versions(&s);
    let failed = (500, serde_json::json!({"error": "internal error"}));
    assert_eq!(push("0.2.0"), failed);
    let r = reqwest::blocking::Client::new().delete(s.url("/hc/api/charts/web/0.1.0"));
    let r = r.basic_auth("token", Some(&tok)).send().unwrap();
    assert_eq!((r.status().as_u16(), r.json::<Value>().unwrap()), failed);
}

/// helm (ChartMuseum's API): ?force=false and ?force=0 do not replace a
/// chart, ?force does; a form is a form whatever the case of its type;
/// the same chart again writes no audit row; a chart's versions are
/// listed newest first; past a chart's file is nothing, and a name that
/// cannot be a path is refused.
#[test]
fn helm_bug_force_forms_order_and_audit() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    // An admin of it replaces a version with ?force (replace=admin).
    s.mkrepo("hc --format helm");
    let tok = s.mktoken("ci --repos hc --admin");
    let work = s.dir.path().join("helmbug");
    let chart = |version: &str, values: &str| {
        chart(&work.join(format!("{version}-{values}")), version, values)
    };
    let push = |query: &str, ct: &str, body: Vec<u8>| post_chart(&s, "hc", &tok, query, ct, body);
    let raw = "application/gzip";
    let one = chart("0.2.0", "one");
    assert_eq!(push("", raw, one.clone()).0, 201);
    assert_eq!(push("", raw, one).0, 201);
    assert_eq!(audited_rows(&s, "hc", "upload").len(), 1);
    for q in [
        "?force=false",
        "?force=0",
        "?force=no",
        "?force=False",
        "?force=off",
        "?forced",
        "",
    ] {
        let (st, out) = push(q, raw, chart("0.2.0", "two"));
        assert_eq!(st, 409, "{q}: {out}");
        // In the engine's words.
        assert!(out.contains("web 0.2.0 is already there"), "{q}: {out}");
    }
    for (q, values) in [
        ("?force", "two"),
        ("?force=", "three"),
        ("?force=TRUE", "four"),
        ("?%66orce=1", "five"),
    ] {
        let (st, out) = push(q, raw, chart("0.2.0", values));
        assert_eq!(st, 201, "{q}: {out}");
    }
    let (ct, body) = form_of("chart", &chart("0.10.0", "one"));
    let (st, out) = push(
        "",
        &ct.replace("multipart/form-data", "Multipart/Form-Data"),
        body,
    );
    assert_eq!(st, 201, "{out}");
    let get = |path: &str| get(&s.url(path), Some(("token", &tok)));
    let (st, list) = get("/hc/api/charts/web");
    assert_eq!(st, 200);
    let list: Value = serde_json::from_str(&list).unwrap();
    let list = list.as_array().unwrap();
    let versions: Vec<&str> = list
        .iter()
        .map(|d| d["version"].as_str().unwrap())
        .collect();
    assert_eq!(versions, ["0.10.0", "0.2.0"]);
    // Past a chart's file: not there; a name that cannot be a path is
    // refused before it.
    for (path, want) in [
        ("/hc/api/charts/web%2Fweb-0.2.0.tgz%2Fx", 404),
        ("/hc/api/charts/web/9.9.9", 404),
        ("/hc/api/charts/..%2Fx", 400),
    ] {
        assert_eq!(get(path).0, want, "{path}");
    }
}

#[test]
fn helm_charts_with_helm() {
    let images = images_here(&HELM_IMAGES);
    if images.is_empty() {
        return;
    }
    let s = Server::start();
    // An admin of it replaces a version with ?force (replace=admin).
    s.mkrepo("charts --format helm");
    let tok = s.mktoken("ci --repos charts --admin");
    // Charts made and packaged by helm itself.
    let work = s.dir.path().join("helmwork");
    std::fs::create_dir_all(&work).unwrap();
    let (ok, out) = docker_sh_in(
        images[0],
        Some(&work),
        "set -e; helm create web >/dev/null; for v in 0.1.0 0.2.0; do \
         sed -i \"s/^version: .*/version: $v/\" web/Chart.yaml; helm package web >/dev/null; done; ls",
    );
    assert!(ok && out.contains("web-0.2.0.tgz"), "{out}");
    let upload = |data: Vec<u8>| put_as(&s, "/charts/upload", &tok, data);
    let chart = |f: &str| std::fs::read(work.join(f)).unwrap();
    answered(201, upload(chart("web-0.1.0.tgz")));
    s.cli(&["label", "set", "charts", "first"]).unwrap();
    answered(201, upload(chart("web-0.2.0.tgz")));
    // A version is uploaded once (other content needs replace).
    let mut other = chart("web-0.1.0.tgz");
    other.extend_from_slice(&[0; 8]);
    let (st, out) = upload(other);
    assert_eq!(st, 409, "{out}");
    let base = s.url("/charts/");
    let add = format!("helm repo add pk {base} --username token --password {tok} >/dev/null");
    for &image in &images {
        let script = format!(
            "set -e; export HOME=/tmp; {add}; \
             helm repo add first {base}@first/ --username token --password {tok} >/dev/null; \
             helm search repo pk/web --versions; helm search repo first/web --versions; \
             helm template demo pk/web --version 0.1.0 | grep -c '^kind: Deployment'"
        );
        let (ok, out) = docker_sh(image, &script);
        assert!(ok, "{image}: {out}");
        let versions = |repo: &str| -> Vec<String> {
            out.lines()
                .filter(|l| l.starts_with(&format!("{repo}/web")))
                .filter_map(|l| l.split_whitespace().nth(1).map(String::from))
                .collect()
        };
        assert_eq!(versions("pk"), ["0.2.0", "0.1.0"], "{image}: {out}");
        assert_eq!(versions("first"), ["0.1.0"], "{image}: the label: {out}");
        let last = out.lines().last();
        assert_eq!(last, Some("1"), "{image}: helm template: {out}");
    }
    // ChartMuseum's API, as helm cm-push and CI scripts use it.
    let script = "set -e; sed -i \"s/^version: .*/version: 0.3.0/\" web/Chart.yaml; helm package web >/dev/null";
    succeeded(docker_sh_in(images[0], Some(&work), script));
    let (ct, form) = form_of("chart", &chart("web-0.3.0.tgz"));
    answered(201, post_chart(&s, "charts", &tok, "", &ct, form));
    let mut changed = chart("web-0.3.0.tgz");
    changed.extend_from_slice(&[0; 16]);
    // A body of no type is a chart.
    let (st, _) = post_chart(&s, "charts", &tok, "", "", changed.clone());
    assert_eq!(st, 409);
    let (st, _) = post_chart(&s, "charts", &tok, "?force", "", changed);
    assert_eq!(st, 201);
    let api = s.url("/charts/api/charts");
    let c = reqwest::blocking::Client::new();
    let read = |m: reqwest::Method, url: &str| {
        let r = c
            .request(m, url)
            .basic_auth("token", Some(&tok))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let get = |url: &str| read(reqwest::Method::GET, url);
    let list: Value = serde_json::from_str(&get(&api).1).unwrap();
    assert_eq!(list["web"].as_array().unwrap().len(), 3, "{list}");
    let one: Value = serde_json::from_str(&get(&format!("{api}/web/0.3.0")).1).unwrap();
    assert_eq!(one["urls"][0], "charts/web-0.3.0.tgz");
    let script = format!("set -e; export HOME=/tmp; {add}; helm search repo pk/web");
    let (ok, out) = docker_sh(images[0], &script);
    assert!(ok && out.contains("0.3.0"), "{out}");
    let (st, _) = read(reqwest::Method::DELETE, &format!("{api}/web/0.3.0"));
    assert_eq!(st, 200);
    assert_eq!(get(&format!("{api}/web/0.3.0")).0, 404);
    let r = c.post(&api).body(chart("web-0.3.0.tgz")).send().unwrap();
    assert_eq!(r.status().as_u16(), 401, "anonymous");

    // Cleanup keeping the newest: helm sees it alone, and pulls it.
    s.cli(&["repo", "set", "charts", "cleanup_keep_last=1"])
        .unwrap();
    let p = s.json(&["cleanup", "charts", "-y"]);
    assert_eq!(p["removals"].as_array().unwrap().len(), 1, "{p}");
    assert_eq!(p["removals"][0]["version"], "0.1.0", "{p}");
    let file = |v: &str| get(&s.url(&format!("/charts/charts/web-{v}.tgz"))).0;
    assert_eq!((file("0.1.0"), file("0.2.0")), (404, 200));
    let script = format!(
        "set -e; export HOME=/tmp; cd /tmp; {add}; \
         helm search repo pk/web --versions; helm pull pk/web --version 0.2.0; ls web-0.2.0.tgz"
    );
    let (ok, out) = docker_sh(images[0], &script);
    let alone = out.contains("0.2.0") && !out.contains("0.1.0");
    assert!(ok && alone, "{out}");
}

#[test]
fn helm_app_version_that_looks_like_a_number() {
    let images = images_here(&HELM_IMAGES);
    if images.is_empty() || !have("tar") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "charts --format helm");
    // Packed by hand, as a chart tool other than helm may: appVersion
    // unquoted, which YAML reads as the number 1.1.
    let work = s.dir.path().join("helmnum");
    let meta = "apiVersion: v2\nname: num\nversion: 1.0.0\nappVersion: 1.10\n";
    write_files(&work, &[("num/Chart.yaml", meta)]);
    std::fs::create_dir_all(work.join("num/templates")).unwrap();
    let said = put_as(&s, "/charts/upload", &tok, tar_gz(&work, &["num"]));
    answered(201, said);
    let base = s.url("/charts/");
    let (ok, out) = docker_sh(
        images[0],
        &format!(
            "set -e; export HOME=/tmp; helm repo add pk {base} --username token --password {tok} >/dev/null; \
             helm search repo pk/num"
        ),
    );
    let row = out.lines().find(|l| l.starts_with("pk/num")).unwrap_or("");
    assert!(ok && row.split_whitespace().nth(2) == Some("1.10"), "{out}");
}

#[test]
fn helm_push_to_an_oci_repository() {
    let images = images_here(&HELM_IMAGES);
    if images.is_empty() {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "charts-oci --format oci");
    let host = format!("127.0.0.1:{}", s.serve_port);
    for (n, image) in images.into_iter().enumerate() {
        let v = format!("0.{}.0", n + 1);
        let (ok, out) = docker_sh(
            image,
            &format!(
                "set -e; export HOME=/tmp; cd /tmp; helm create web >/dev/null; \
                 sed -i 's/^version: .*/version: {v}/' web/Chart.yaml; helm package web >/dev/null; \
                 helm registry login {host} --insecure --plain-http -u token -p {tok}; \
                 helm push web-{v}.tgz oci://{host}/charts-oci --plain-http; \
                 mkdir -p /tmp/got; helm pull oci://{host}/charts-oci/web --version {v} --plain-http -d /tmp/got; ls /tmp/got; \
                 helm template x oci://{host}/charts-oci/web --version {v} --plain-http | grep -c '^kind: Deployment'"
            ),
        );
        let pulled = out.contains(&format!("web-{v}.tgz"));
        assert!(ok && pulled, "{image}: {out}");
        let rendered = out.lines().any(|l| l == "1");
        assert!(rendered, "{image}: helm template: {out}");
    }
}

/// helm's push to an OCI repository whose checks hold it for review:
/// its manifest PUT by tag is answered 201 as a push is, so the push
/// ends well, and again while it is held; the chart is not pulled until
/// the held change is released. With each helm here.
#[test]
fn helm_push_held_for_review() {
    for image in images_here(&HELM_IMAGES) {
        let s = Server::start();
        let tok = repo_token(&s, "charts-oci --format oci");
        crate::held::hold_uploads(&s, "charts-oci");
        let host = format!("127.0.0.1:{}", s.serve_port);
        let login = format!("helm registry login {host} --insecure --plain-http -u token -p {tok}");
        let work = s.dir.path().join("helmwork");
        std::fs::create_dir_all(&work).unwrap();
        let make = "set -e; helm create web >/dev/null; \
                    sed -i 's/^version: .*/version: 0.1.0/' web/Chart.yaml; helm package web >/dev/null";
        succeeded(docker_sh_in(image, Some(&work), make));
        let push = || docker_sh_in(image, Some(&work), &push_line(&login, &host));
        let out = succeeded(push());
        eprintln!("{image}: helm push, held: {out}");
        succeeded(push());
        let pull = format!(
            "set -e; export HOME=/tmp; cd /tmp; {login}; \
             helm pull oci://{host}/charts-oci/web --version 0.1.0 --plain-http; ls web-0.1.0.tgz"
        );
        let (ok, out) = docker_sh(image, &pull);
        assert!(!ok, "{image}: pulled before its release: {out}");
        assert!(crate::held::release_all(&s, "charts-oci") > 0);
        succeeded(docker_sh(image, &pull));
    }
}

/// helm's push of web-0.1.0.tgz to `host`'s charts-oci, logged in by
/// `login`.
fn push_line(login: &str, host: &str) -> String {
    format!(
        "set -e; export HOME=/tmp; {login}; helm push web-0.1.0.tgz oci://{host}/charts-oci --plain-http"
    )
}
