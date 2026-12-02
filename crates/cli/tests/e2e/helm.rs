// SPDX-License-Identifier: AGPL-3.0-only

//! Helm chart repositories, with helm.

use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;

/// helm (ChartMuseum's API): ?force=false and ?force=0 do not replace a
/// chart, ?force does; a form is a form whatever the case of its type;
/// the same chart again writes no audit row; a chart's versions are
/// listed newest first; a tree that cannot be read is a 500, not a
/// repository without charts.
#[test]
fn helm_bug_force_forms_order_audit_and_unreadable_tree() {
    if !have("tar") {
        return;
    }
    let mut s = Server::start();
    s.cli(&["repo", "create", "hc", "-f", "helm"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "hc", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("helmbug");
    let chart = |version: &str, values: &str| {
        let d = work.join(format!("{version}-{values}"));
        std::fs::create_dir_all(d.join("web")).unwrap();
        std::fs::write(
            d.join("web/Chart.yaml"),
            format!("apiVersion: v2\nname: web\nversion: {version}\n"),
        )
        .unwrap();
        std::fs::write(d.join("web/values.yaml"), format!("a: {values}\n")).unwrap();
        let ok = Command::new("tar")
            .args(["czf", "web.tgz", "web"])
            .current_dir(&d)
            .status()
            .unwrap();
        assert!(ok.success());
        std::fs::read(d.join("web.tgz")).unwrap()
    };
    let c = reqwest::blocking::Client::new();
    let push = |query: &str, ct: &str, body: Vec<u8>| {
        let r = c
            .post(s.url(&format!("/hc/api/charts{query}")))
            .basic_auth("token", Some(&tok))
            .header("content-type", ct)
            .body(body)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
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
    let get = |s: &Server, path: &str| {
        let r = c
            .get(s.url(path))
            .basic_auth("token", Some(&tok))
            .send()
            .unwrap();
        let st = r.status().as_u16();
        (st, r.json::<Value>().unwrap_or(Value::Null))
    };
    let (st, list) = get(&s, "/hc/api/charts/web");
    assert_eq!(st, 200);
    let versions: Vec<&str> = list
        .as_array()
        .unwrap()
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
        assert_eq!(get(&s, path).0, want, "{path}");
    }
    // Its tree objects gone, and none kept in memory.
    sql(&s, "DELETE FROM objects");
    s.restart();
    for path in ["/hc/api/charts", "/hc/api/charts/web"] {
        assert_eq!(get(&s, path).0, 500, "{path}");
    }
}

/// What ChartMuseum's API reads (the charts, a chart's versions, one
/// version) is made for each request: an ETag of what is sent, a 304 to
/// an If-None-Match that names it, asked for again each time.
#[test]
fn helm_index_etag_revalidates() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "hc",
        "-f",
        "helm",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "hc", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let d = s.dir.path().join("helmetag");
    std::fs::create_dir_all(d.join("web")).unwrap();
    std::fs::write(
        d.join("web/Chart.yaml"),
        "apiVersion: v2\nname: web\nversion: 0.1.0\n",
    )
    .unwrap();
    let ok = Command::new("tar")
        .args(["czf", "web.tgz", "web"])
        .current_dir(&d)
        .status()
        .unwrap();
    assert!(ok.success());
    let c = reqwest::blocking::Client::new();
    let r = c
        .post(s.url("/hc/api/charts"))
        .basic_auth("token", Some(&tok))
        .header("content-type", "application/gzip")
        .body(std::fs::read(d.join("web.tgz")).unwrap())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let mut wrong = Vec::new();
    for path in [
        "/hc/api/charts",
        "/hc/api/charts/web",
        "/hc/api/charts/web/0.1.0",
    ] {
        wrong.extend(index_etag_wrongs(&c, &s.url(path), "application/json"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn helm_charts_with_helm() {
    let images = images_here(&["alpine/helm:3.19.0", "alpine/helm:4.3.2"]);
    if images.is_empty() {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "charts", "-f", "helm"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "charts", "--write"])
        .unwrap()
        .trim()
        .to_string();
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
    let c = reqwest::blocking::Client::new();
    let upload = |data: Vec<u8>| {
        let r = c
            .put(s.url("/charts/upload"))
            .basic_auth("token", Some(&tok))
            .body(data)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let chart = |f: &str| std::fs::read(work.join(f)).unwrap();
    let (st, out) = upload(chart("web-0.1.0.tgz"));
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "charts", "first"]).unwrap();
    let (st, out) = upload(chart("web-0.2.0.tgz"));
    assert_eq!(st, 201, "{out}");
    // A version is uploaded once (other content needs replace).
    let mut other = chart("web-0.1.0.tgz");
    other.extend_from_slice(&[0; 8]);
    let (st, out) = upload(other);
    assert_eq!(st, 409, "{out}");
    let base = s.url("/charts/");
    for &image in &images {
        let script = format!(
            "set -e; export HOME=/tmp; \
             helm repo add pk {base} --username token --password {tok} >/dev/null; \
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
        assert_eq!(
            out.lines().last(),
            Some("1"),
            "{image}: helm template: {out}"
        );
    }
    // ChartMuseum's API, as helm cm-push and CI scripts use it.
    let (ok, out) = docker_sh_in(
        images[0],
        Some(&work),
        "set -e; sed -i \"s/^version: .*/version: 0.3.0/\" web/Chart.yaml; helm package web >/dev/null",
    );
    assert!(ok, "{out}");
    let api = s.url("/charts/api/charts");
    let form = |data: Vec<u8>| {
        reqwest::blocking::multipart::Form::new().part(
            "chart",
            reqwest::blocking::multipart::Part::bytes(data).file_name("c.tgz"),
        )
    };
    let r = c
        .post(&api)
        .basic_auth("token", Some(&tok))
        .multipart(form(chart("web-0.3.0.tgz")))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    let mut changed = chart("web-0.3.0.tgz");
    changed.extend_from_slice(&[0; 16]);
    let r = c
        .post(&api)
        .basic_auth("token", Some(&tok))
        .body(changed.clone())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 409);
    let r = c
        .post(format!("{api}?force"))
        .basic_auth("token", Some(&tok))
        .body(changed)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let list: Value = c
        .get(&api)
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(list["web"].as_array().unwrap().len(), 3, "{list}");
    let one: Value = c
        .get(format!("{api}/web/0.3.0"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(one["urls"][0], "charts/web-0.3.0.tgz");
    let (ok, out) = docker_sh(
        images[0],
        &format!(
            "set -e; export HOME=/tmp; helm repo add pk {base} --username token --password {tok} >/dev/null; \
             helm search repo pk/web"
        ),
    );
    assert!(ok && out.contains("0.3.0"), "{out}");
    let r = c
        .delete(format!("{api}/web/0.3.0"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let r = c
        .get(format!("{api}/web/0.3.0"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    let r = c.post(&api).body(chart("web-0.3.0.tgz")).send().unwrap();
    assert_eq!(r.status().as_u16(), 401, "anonymous");

    // Cleanup keeping the newest: helm sees it alone, and pulls it.
    s.cli(&["repo", "set", "charts", "cleanup_keep_last=1"])
        .unwrap();
    let p = s.json(&["cleanup", "charts", "-y"]);
    assert_eq!(p["removals"].as_array().unwrap().len(), 1, "{p}");
    assert_eq!(p["removals"][0]["version"], "0.1.0", "{p}");
    let file = |v: &str| {
        c.get(s.url(&format!("/charts/charts/web-{v}.tgz")))
            .basic_auth("token", Some(&tok))
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!((file("0.1.0"), file("0.2.0")), (404, 200));
    let (ok, out) = docker_sh(
        images[0],
        &format!(
            "set -e; export HOME=/tmp; cd /tmp; helm repo add pk {base} --username token --password {tok} >/dev/null; \
             helm search repo pk/web --versions; helm pull pk/web --version 0.2.0; ls web-0.2.0.tgz"
        ),
    );
    assert!(
        ok && out.contains("0.2.0") && !out.contains("0.1.0"),
        "{out}"
    );
}

#[test]
fn helm_app_version_that_looks_like_a_number() {
    let images = images_here(&["alpine/helm:3.19.0", "alpine/helm:4.3.2"]);
    if images.is_empty() || !have("tar") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "charts", "-f", "helm"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "charts", "--write"])
        .unwrap()
        .trim()
        .to_string();
    // Packed by hand, as a chart tool other than helm may: appVersion
    // unquoted, which YAML reads as the number 1.1.
    let work = s.dir.path().join("helmnum");
    std::fs::create_dir_all(work.join("num/templates")).unwrap();
    std::fs::write(
        work.join("num/Chart.yaml"),
        "apiVersion: v2\nname: num\nversion: 1.0.0\nappVersion: 1.10\n",
    )
    .unwrap();
    let ok = Command::new("tar")
        .args(["czf", "num-1.0.0.tgz", "num"])
        .current_dir(&work)
        .status()
        .unwrap();
    assert!(ok.success());
    let r = reqwest::blocking::Client::new()
        .put(s.url("/charts/upload"))
        .basic_auth("token", Some(&tok))
        .body(std::fs::read(work.join("num-1.0.0.tgz")).unwrap())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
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
    let images = images_here(&["alpine/helm:3.19.0", "alpine/helm:4.3.2"]);
    if images.is_empty() {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "charts-oci", "-f", "oci"])
        .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "charts-oci", "--write"])
        .unwrap()
        .trim()
        .to_string();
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
        assert!(
            ok && out.contains(&format!("web-{v}.tgz")),
            "{image}: {out}"
        );
        assert!(
            out.lines().any(|l| l == "1"),
            "{image}: helm template: {out}"
        );
    }
}
