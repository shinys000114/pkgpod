// SPDX-License-Identifier: AGPL-3.0-only

//! What a repository does not serve: package versions hidden (left out
//! of the indexes, downloaded still) and quarantined (refused, 403), and
//! blobs redacted (410 at every address), on hosted repositories, proxies
//! and OCI registries.

use pkgpod_deb::testutil::{build_deb, have};
use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;
use crate::formats::{main_key, repo};

/// An OCI index's media type.
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";

/// npm's publish of `name` `version` to `repo` with token `w`.
fn npm_publish(s: &Server, w: &str, repo: &str, name: &str, version: &str) {
    let tgz = format!("{name} {version}").into_bytes();
    let file = format!("{name}-{version}.tgz");
    let doc = json!({
        "name": name,
        "versions": {version: {"name": name, "version": version}},
        "dist-tags": {"latest": version},
        "_attachments": {file: {"data": b64(&tgz), "length": tgz.len()}},
    });
    let r = reqwest::blocking::Client::new()
        .put(s.url(&format!("/{repo}/{name}")))
        .bearer_auth(w)
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{name}: {}", r.text().unwrap());
}

/// An anonymous GET of `path` at the serving listener.
fn anon(s: &Server, path: &str) -> Reply {
    send_as(Method::GET, &s.url(path), Who::Anon, "")
}

/// The versions of npm package `name` that `repo`'s packument lists.
fn npm_versions(s: &Server, repo: &str, name: &str) -> Vec<String> {
    let r = anon(s, &format!("/{repo}/{name}"));
    assert_eq!(r.status, 200, "{}", r.body);
    let v: Value = serde_json::from_str(&r.body).unwrap();
    let mut vs: Vec<String> = v["versions"].as_object().unwrap().keys().cloned().collect();
    vs.sort();
    vs
}

/// The summary of `repo`'s current version.
fn last_summary(s: &Server, repo: &str) -> String {
    let v = s.json(&["versions", repo]);
    let all = v.as_array().unwrap();
    let top = all.iter().max_by_key(|v| v["seq"].as_i64()).unwrap();
    top["summary"].as_str().unwrap_or("").to_string()
}

/// A version hidden in a hosted npm repository leaves its packument and
/// is downloaded still; quarantined, its tarball is refused (403, with
/// why in a JSON body's error, as npm reads it); available again, it is
/// back. Search's latest leaves them out too. Each change is audited and listed
/// by `pkgpod state set` (npm makes its packuments per request: no version
/// is published for it).
#[test]
fn npm_hidden_and_quarantined_versions() {
    let s = Server::start();
    cli_ok(&s, "repo create js --format npm -s visibility=public");
    let w = cli_token(&s, "w --repos js --write");
    npm_publish(&s, &w, "js", "hello", "1.0.0");
    npm_publish(&s, &w, "js", "hello", "2.0.0");
    let tgz = "/js/hello/-/hello-1.0.0.tgz";
    assert_eq!(npm_versions(&s, "js", "hello"), ["1.0.0", "2.0.0"]);

    let out = cli_ok(&s, "state set js hello@1.0.0 hidden --reason yanked");
    assert!(out.contains("hello 1.0.0: hidden"), "{out}");
    assert_eq!(npm_versions(&s, "js", "hello"), ["2.0.0"]);
    assert_eq!(anon(&s, tgz).status, 200);
    // Set again: nothing changes.
    let out = cli_ok(&s, "state set js hello@1.0.0 hidden --reason yanked");
    assert!(out.contains("(already)"), "{out}");

    s.cli(&[
        "state",
        "set",
        "js",
        "hello@1.0.0",
        "quarantined",
        "--reason",
        "a bad build",
    ])
    .unwrap();
    let r = anon(&s, tgz);
    assert_eq!(r.status, 403, "{}", r.body);
    let why = "hello 1.0.0 is quarantined: a bad build";
    assert_eq!(r.h("x-pkgpod-why").as_deref(), Some(why));
    // In the JSON body's error, which npm shows.
    let said: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(said, json!({ "error": why }));
    assert_eq!(r.h("content-type").as_deref(), Some("application/json"));
    assert_eq!(r.h("cache-control").as_deref(), Some("no-store"));
    assert_eq!(npm_versions(&s, "js", "hello"), ["2.0.0"]);
    assert_eq!(anon(&s, "/js/hello/-/hello-2.0.0.tgz").status, 200);
    let listed = s.json(&["state", "list", "js"]);
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(
        (
            &listed[0]["name"],
            &listed[0]["state"],
            &listed[0]["reason"]
        ),
        (
            &json!("hello"),
            &json!("quarantined"),
            &json!("a bad build")
        )
    );

    cli_ok(&s, "state set js hello@1.0.0 available");
    assert_eq!(anon(&s, tgz).status, 200);
    assert_eq!(npm_versions(&s, "js", "hello"), ["1.0.0", "2.0.0"]);
    assert_eq!(s.json(&["state", "list", "js"]), json!([]));
    assert_eq!(
        audited_rows(&s, "js", "state"),
        [
            "hello 1.0.0 available",
            "hello 1.0.0 quarantined: a bad build",
            "hello 1.0.0 hidden: yanked",
        ]
    );
    // npm search's latest leaves them out as the packument does, and a
    // package with none left.
    let search = || {
        let r = anon(&s, "/js/-/v1/search?text=hello");
        let v: Value = serde_json::from_str(&r.body).unwrap();
        let found = v["objects"].as_array().unwrap().iter();
        found
            .map(|o| o["package"]["version"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(search(), ["2.0.0"]);
    cli_ok(&s, "state set js hello@2.0.0 hidden");
    assert_eq!(search(), ["1.0.0"]);
    cli_ok(&s, "state set js hello@1.0.0 quarantined");
    assert!(search().is_empty());
    cli_ok(&s, "state set js hello@1.0.0 available");
    cli_ok(&s, "state set js hello@2.0.0 available");

    // A version the repository never had, and a writer who is no admin.
    let e = cli_fails(&s, "state set js hello@9.9.9 hidden");
    assert!(e.contains("no version 9.9.9"), "{e}");
    let r = reqwest::blocking::Client::new()
        .put(format!("{}/api/v1/repos/js/states", s.api))
        .bearer_auth(&w)
        .json(&json!({"name": "hello", "version": "2.0.0", "state": "hidden"}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403, "{}", r.text().unwrap());
    // A mirror withholds nothing of its own.
    cli_ok(
        &s,
        "repo create mir --format files -k mirror -s source=http://127.0.0.1:9/",
    );
    let e = cli_fails(&s, "state set mir hello@1.0.0 hidden");
    assert!(e.contains("only hosted repositories and proxies"), "{e}");
}

/// A hidden version leaves pip's index page, cargo's index and apt's
/// Packages, and is downloaded still.
#[test]
fn hidden_versions_leave_pypi_cargo_and_apt_indexes() {
    let s = Server::start();
    // PyPI.
    if have("python3") {
        repo(&s, "ph --format pypi -s visibility=public");
        let dir = s.dir.path().join("dists");
        std::fs::create_dir_all(&dir).unwrap();
        for v in ["1.0", "2.0"] {
            let w = make_dist(&dir, "hello", v, "wheel", "", 0);
            s.cli(&["upload", "ph", w.to_str().unwrap()]).unwrap();
        }
        let files = || {
            let r = send_as(Method::GET, &s.url("/ph/simple/hello/"), Who::Anon, "");
            let html = r.body;
            let r = reqwest::blocking::Client::new()
                .get(s.url("/ph/simple/hello/"))
                .header("accept", "application/vnd.pypi.simple.v1+json")
                .send()
                .unwrap();
            let v: Value = r.json().unwrap();
            let names: Vec<String> = v["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f["filename"].as_str().unwrap().to_string())
                .collect();
            (html, names)
        };
        let (_, before) = files();
        let one = before.iter().find(|f| f.contains("-1.0-")).unwrap().clone();
        cli_ok(&s, "state set ph hello@1.0 hidden");
        let (html, after) = files();
        assert!(!after.contains(&one), "{after:?}");
        assert_eq!(after.len(), before.len() - 1, "{after:?}");
        assert!(!html.contains(&one), "{html}");
        assert_eq!(anon(&s, &format!("/ph/files/hello/{one}")).status, 200);
    }
    // Cargo.
    if have("tar") {
        repo(&s, "crates --format cargo -s visibility=public");
        let w = cli_token(&s, "cw --repos crates --write");
        let dir = s.dir.path().join("crates");
        for v in ["1.0.0", "1.1.0"] {
            let body = crate_publish_body(&dir, "hello_pod", v);
            let r = reqwest::blocking::Client::new()
                .put(s.url("/crates/api/v1/crates/new"))
                .header("authorization", &w)
                .body(body)
                .send()
                .unwrap();
            assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap());
        }
        let index = || anon(&s, "/crates/index/he/ll/hello_pod").body;
        assert_eq!(index().lines().count(), 2);
        cli_ok(&s, "state set crates hello_pod@1.0.0 hidden");
        let lines = index();
        assert_eq!(lines.lines().count(), 1, "{lines}");
        assert!(lines.contains("\"1.1.0\""), "{lines}");
        let dl = "/crates/api/v1/crates/hello_pod/1.0.0/download";
        assert_eq!(anon(&s, dl).status, 200);
    }
    // Debian.
    if have("dpkg-deb") && have("gpg") {
        main_key(&s);
        repo(&s, "ppa -s visibility=public");
        s.cli(&[
            "op",
            "ppa",
            "dist-set",
            "name=noble",
            "components=main",
            "-y",
        ])
        .unwrap();
        let debs = s.dir.path().join("debs");
        std::fs::create_dir_all(&debs).unwrap();
        for v in ["1.0", "2.0"] {
            let d = build_deb(&debs, "hello", v, "all", "xz", "");
            s.cli(&["upload", "ppa", d.to_str().unwrap()]).unwrap();
        }
        let packages = || anon(&s, "/ppa/dists/noble/main/binary-all/Packages").body;
        let pk = packages();
        assert!(pk.contains("Version: 1.0\n"), "{pk}");
        let pool = pk
            .split("\n\n")
            .find(|p| p.contains("Version: 1.0\n"))
            .and_then(|p| p.lines().find_map(|l| l.strip_prefix("Filename: ")))
            .unwrap()
            .to_string();
        cli_ok(&s, "state set ppa hello@1.0 hidden --reason superseded");
        assert_eq!(last_summary(&s, "ppa"), "hide hello 1.0");
        let pk = packages();
        assert!(!pk.contains("Version: 1.0\n"), "{pk}");
        assert!(pk.contains("Version: 2.0\n"), "{pk}");
        assert_eq!(anon(&s, &format!("/ppa/{pool}")).status, 200);
        // Quarantined: its file refused too.
        cli_ok(&s, "state set ppa hello@1.0 quarantined");
        assert_eq!(anon(&s, &format!("/ppa/{pool}")).status, 403);
    }
}

/// The sha256 of `data`, as hex.
fn sha_of(data: &[u8]) -> String {
    pkgpod_deb::hash::hash_bytes(data).sha256
}

/// A redacted file of a hosted repository answers 410 at its every
/// address, saying why; its admins list it, with its paths, and fetch
/// it; served again once unredacted. Each change is audited.
#[test]
fn redacted_file_of_a_hosted_repository() {
    let s = Server::start();
    cli_ok(&s, "repo create docs --format files -s visibility=public");
    s.cli_upload_text("a.txt", "hello key\n", "docs -s path=conf/a.txt");
    cli_ok(&s, "label set docs first");
    let sha = sha_of(b"hello key\n");
    assert_eq!(anon(&s, "/docs/conf/a.txt").status, 200);

    let out = s
        .cli(&[
            "redaction",
            "create",
            "docs",
            "conf/a.txt",
            "--reason",
            "holds a key",
        ])
        .unwrap();
    assert!(out.contains(&format!("redacted sha256:{sha}")), "{out}");
    for p in ["/docs/conf/a.txt", "/docs/@first/conf/a.txt"] {
        let r = anon(&s, p);
        assert_eq!(r.status, 410, "{p}: {}", r.body);
        assert_eq!(
            r.h("x-pkgpod-why").as_deref(),
            Some("redacted: holds a key")
        );
        assert_eq!(r.body.trim(), "redacted: holds a key");
    }
    let listed = s.json(&["redaction", "list", "docs"]);
    assert_eq!(listed[0]["sha256"], sha.as_str(), "{listed}");
    assert_eq!(listed[0]["paths"], json!(["conf/a.txt"]), "{listed}");
    assert_eq!(listed[0]["reason"], "holds a key");
    // Its admins fetch it, as an attachment kept by no cache; a reader
    // may not.
    let file = format!("{}/api/v1/repos/docs/redactions/{sha}/file", s.api);
    let tok = s.cli(&["token", "create", "own", "--admin"]).unwrap();
    let r = send_as(Method::GET, &file, Who::Bearer(tok.trim()), "");
    assert_eq!(r.status, 200);
    assert_eq!(r.body, "hello key\n");
    assert_eq!(r.h("cache-control").as_deref(), Some("no-store"));
    assert!(
        r.h("content-disposition")
            .unwrap()
            .starts_with("attachment")
    );
    let reader = cli_token(&s, "rd --repos docs");
    assert_eq!(
        send_as(Method::GET, &file, Who::Bearer(&reader), "").status,
        403
    );
    // A file the repository never held is not redacted in it.
    let other = format!("sha256:{}", sha_of(b"acme"));
    let e = cli_fails(&s, &format!("redaction create docs {other}"));
    assert!(e.contains("holds no file"), "{e}");

    cli_ok(&s, "redaction delete docs conf/a.txt -y");
    assert_eq!(anon(&s, "/docs/conf/a.txt").status, 200);
    assert_eq!(s.json(&["redaction", "list", "docs"]), json!([]));
    assert_eq!(
        audited_rows(&s, "docs", "unredact"),
        [format!("sha256:{sha}")]
    );
    assert_eq!(
        audited_rows(&s, "docs", "redact"),
        [format!("sha256:{sha}: holds a key")]
    );
    assert_eq!(audited_rows(&s, "docs", "redacted file read").len(), 1);
}

/// A redacted wheel takes its core metadata with it (served beside it
/// as `.metadata`, PEP 658, it holds the wheel's METADATA and README):
/// both answer 410, saying why, and are listed; unredacted, both are
/// served again. Each is audited.
#[test]
fn redacted_wheel_takes_its_metadata() {
    if !have("python3") {
        return;
    }
    let s = Server::start();
    repo(&s, "ph --format pypi -s visibility=public");
    let dir = s.dir.path().join("dists");
    std::fs::create_dir_all(&dir).unwrap();
    let w = make_dist(&dir, "hello", "1.0", "wheel", "", 0);
    s.cli(&["upload", "ph", w.to_str().unwrap()]).unwrap();
    let name = w.file_name().unwrap().to_str().unwrap();
    let at = format!("files/hello/{name}");
    let (whl, meta) = (format!("/ph/{at}"), format!("/ph/{at}.metadata"));
    assert_eq!(anon(&s, &meta).status, 200);

    let out = s
        .cli(&["redaction", "create", "ph", &at, "--reason", "holds a key"])
        .unwrap();
    assert!(out.contains(&format!("with it ({at}.metadata)")), "{out}");
    for p in [&whl, &meta] {
        let r = anon(&s, p);
        assert_eq!(r.status, 410, "{p}: {}", r.body);
        assert_eq!(
            r.h("x-pkgpod-why").as_deref(),
            Some("redacted: holds a key")
        );
    }
    let listed = s.json(&["redaction", "list", "ph"]);
    assert_eq!(listed.as_array().unwrap().len(), 2, "{listed}");
    assert_eq!(audited_rows(&s, "ph", "redact").len(), 2);

    cli_ok(&s, &format!("redaction delete ph {at} -y"));
    for p in [&whl, &meta] {
        assert_eq!(anon(&s, p).status, 200, "{p}");
    }
    assert_eq!(s.json(&["redaction", "list", "ph"]), json!([]));
    assert_eq!(audited_rows(&s, "ph", "unredact").len(), 2);
}

/// A file a proxy keeps, redacted, answers 410; and a version of a
/// package quarantined on a proxy (its name in its format's key) is
/// refused before its upstream is asked.
#[test]
fn redacted_and_quarantined_on_a_proxy() {
    let (port, asked) = stub_upstream_log(vec![
        ("/a.txt".into(), b"hello upstream\n".to_vec()),
        (
            "/hello".into(),
            json!({"name": "hello", "versions": {
                "1.0.0": {"name": "hello", "version": "1.0.0",
                          "dist": {"tarball": "http://127.0.0.1/hello/-/hello-1.0.0.tgz"}}},
                "dist-tags": {"latest": "1.0.0"}})
            .to_string()
            .into_bytes(),
        ),
        ("/hello/-/hello-1.0.0.tgz".into(), b"hello 1.0.0".to_vec()),
    ]);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create fp --format files -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
        ),
    );
    assert_eq!(anon(&s, "/fp/a.txt").status, 200);
    cli_ok(&s, "redaction create fp a.txt --reason leaked");
    let r = anon(&s, "/fp/a.txt");
    assert_eq!(r.status, 410, "{}", r.body);
    assert_eq!(r.h("x-pkgpod-why").as_deref(), Some("redacted: leaked"));
    cli_ok(&s, "redaction delete fp a.txt -y");
    assert_eq!(anon(&s, "/fp/a.txt").status, 200);

    cli_ok(
        &s,
        &format!(
            "repo create np --format npm -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
        ),
    );
    cli_ok(&s, "state set np hello@1.0.0 quarantined --reason bad");
    assert_eq!(s.json(&["state", "list", "np"])[0]["name"], "hello");
    let before = asked.lock().unwrap().len();
    let r = anon(&s, "/np/hello/-/hello-1.0.0.tgz");
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(
        r.h("x-pkgpod-why").as_deref(),
        Some("hello 1.0.0 is quarantined: bad")
    );
    let tgz_asked = asked.lock().unwrap()[before..]
        .iter()
        .any(|p| p.ends_with(".tgz"));
    assert!(!tgz_asked, "{:?}", asked.lock().unwrap());
}

/// A redacted blob of an OCI registry, hosted or a proxy, answers 410
/// by its digest; a redacted manifest, by its tag too; a quarantined
/// tag's manifest is refused (403), by its digest too, and in a proxy
/// so are the platforms' manifests its index lists.
#[test]
fn oci_redacted_and_quarantined() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public");
    let w = s.mktoken("w --repos img --write");
    let reg = Reg::of(&s, Some(&w));
    let (_, d1, l1) = reg.push_image("img/app", "1.0.0", b"hello layer");
    // An index of two platforms' manifests, pushed by digest first.
    let cfg = reg.blob("img/app", b"{}");
    let mut platforms = Vec::new();
    for layer in [&b"hello amd64"[..], b"hello arm64"] {
        let l = reg.blob("img/app", layer);
        let m = image_manifest(&cfg, &[(&l, layer.len())], None);
        let d = format!("sha256:{}", sha_of(m.as_bytes()));
        assert_eq!(reg.manifest("img/app", &d, OCI_M, &m).0, 201);
        platforms.push((d, m.len()));
    }
    let listed: Vec<String> = platforms
        .iter()
        .map(|(d, n)| format!(r#"{{"mediaType":"{OCI_M}","digest":"{d}","size":{n}}}"#))
        .collect();
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"{OCI_INDEX}","manifests":[{}]}}"#,
        listed.join(",")
    );
    assert_eq!(reg.manifest("img/app", "multi", OCI_INDEX, &index).0, 201);
    let anon_reg = Reg::of(&s, None);
    let ask = |r: &Reg, p: &str| seen(r.req(Method::GET, p).send().unwrap());
    let blob = format!("/v2/img/app/blobs/{l1}");
    assert_eq!(ask(&anon_reg, &blob).status, 200);
    cli_ok(&s, &format!("redaction create img {l1} --reason leaked"));
    let r = ask(&anon_reg, &blob);
    assert_eq!(r.status, 410, "{}", r.body);
    cli_ok(&s, &format!("redaction delete img {l1} -y"));
    assert_eq!(ask(&anon_reg, &blob).status, 200);

    cli_ok(&s, "state set img app@1.0.0 quarantined --reason bad");
    for p in [
        "/v2/img/app/manifests/1.0.0".to_string(),
        format!("/v2/img/app/manifests/{d1}"),
    ] {
        let r = ask(&anon_reg, &p);
        assert_eq!(r.status, 403, "{p}: {}", r.body);
    }
    cli_ok(&s, "state set img app@1.0.0 available");
    assert_eq!(ask(&anon_reg, "/v2/img/app/manifests/1.0.0").status, 200);
    cli_ok(&s, &format!("redaction create img {d1}"));
    assert_eq!(ask(&anon_reg, "/v2/img/app/manifests/1.0.0").status, 410);
    cli_ok(&s, &format!("redaction delete img {d1} -y"));

    // A proxy of it.
    let p = Server::start();
    let upstream = format!("upstream=http://127.0.0.1:{}/img", s.serve_port);
    p.mkrepo(&format!(
        "op --format oci -k proxy -s {upstream} -s visibility=public"
    ));
    let preg = Reg::of(&p, None);
    let pblob = format!("/v2/op/app/blobs/{l1}");
    assert_eq!(ask(&preg, "/v2/op/app/manifests/1.0.0").status, 200);
    assert_eq!(ask(&preg, &pblob).status, 200);
    // Kept once its client had it whole: redacted by its path then.
    crate::oci::cached_all(&p, "op", &[&format!("app/blobs/{l1}")]);
    cli_ok(
        &p,
        &format!("redaction create op app/blobs/{l1} --reason leaked"),
    );
    let r = ask(&preg, &pblob);
    assert_eq!(r.status, 410, "{}", r.body);
    cli_ok(&p, "redaction create op app/manifests/1.0.0");
    assert_eq!(ask(&preg, "/v2/op/app/manifests/1.0.0").status, 410);
    assert_eq!(
        ask(&preg, &format!("/v2/op/app/manifests/{d1}")).status,
        410
    );
    cli_ok(&p, &format!("redaction delete op {d1} -y"));
    cli_ok(&p, "state set op app@1.0.0 quarantined");
    assert_eq!(ask(&preg, "/v2/op/app/manifests/1.0.0").status, 403);
    // Asked for by its digest: refused as its tag is.
    let r = ask(&preg, &format!("/v2/op/app/manifests/{d1}"));
    assert_eq!(r.status, 403, "{}", r.body);
    // An index's tag quarantined: the platforms' manifests its index
    // (kept by the proxy) lists are refused by their digest too, as the
    // tag is; another tag's are not.
    assert_eq!(ask(&preg, "/v2/op/app/manifests/multi").status, 200);
    let one = format!("/v2/op/app/manifests/{}", platforms[0].0);
    assert_eq!(ask(&preg, &one).status, 200);
    cli_ok(&p, "state set op app@multi quarantined --reason broken");
    for (d, _) in &platforms {
        let r = ask(&preg, &format!("/v2/op/app/manifests/{d}"));
        assert_eq!(r.status, 403, "{d}: {}", r.body);
        assert!(
            r.body.contains("app multi is quarantined: broken"),
            "{}",
            r.body
        );
    }
    cli_ok(&p, "state set op app@1.0.0 available");
    assert_eq!(
        ask(&preg, &format!("/v2/op/app/manifests/{d1}")).status,
        200
    );
}

/// A layer only an older version names (its tag pushed again, the old
/// manifest pruned) is redacted by the command a scan of the repository
/// gives for it, by its sha256, as the scan reads every version kept.
/// A blob no version names is not.
#[test]
fn oci_layer_only_an_older_version_names_is_redacted() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public -s scan_secrets=false");
    let w = s.mktoken("w --repos img --write");
    let reg = Reg::of(&s, Some(&w));
    let dir = s.dir.path().join("leaky");
    std::fs::create_dir_all(dir.join("etc")).unwrap();
    let token = format!("{}{}", ["gl", "pat", "-"].concat(), "x1-_".repeat(5));
    let body = format!("settings\ntoken: {token}\n");
    std::fs::write(dir.join("etc/settings.yml"), body).unwrap();
    let leaky = crate::formats::tar_gz(&dir, &["etc"]);
    let cfg = reg.blob("img/app", b"{}");
    let l = reg.blob("img/app", &leaky);
    let m = image_manifest(&cfg, &[(&l, leaky.len())], None)
        .replace("layer.v1.tar\"", "layer.v1.tar+gzip\"");
    assert_eq!(reg.manifest("img/app", "1.0", OCI_M, &m).0, 201);
    reg.push_image("img/app", "1.0", b"hello clean layer");
    cli_ok(&s, "op img prune -y");
    let out = s.pkgpod("repo scan img --wait");
    let redact = format!("pkgpod redaction create img {l} --reason ");
    let cmd = out.lines().find(|x| x.contains(&redact));
    assert!(cmd.is_some(), "{out}");
    let out = s
        .cli(&["redaction", "create", "img", &l, "--reason", "leaked"])
        .unwrap();
    assert!(out.contains(&format!("redacted {l}")), "{out}");
    let listed = s.json(&["redaction", "list", "img"]);
    assert_eq!(
        listed[0]["sha256"],
        l.trim_start_matches("sha256:"),
        "{listed}"
    );
    let stray = reg.blob("img/app", b"hello stray blob");
    let e = cli_fails(&s, &format!("redaction create img {stray}"));
    assert!(e.contains("img holds no file of sha256"), "{e}");
}

/// A quarantined tag's whole image is refused by its digests, hosted
/// and in a proxy: its index's platform manifests, their layers, and
/// its manifests asked for as blobs, at any image's address; a config
/// or a layer a tag that is not quarantined reaches is served, and a
/// tag naming the quarantined index is refused too. A writer's HEAD of
/// such a layer finds it (a fixed image that shares it is pushed), and
/// none mounts it into another repository. A proxy knows what it kept.
#[test]
fn oci_quarantined_image_by_digest() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public");
    s.mkrepo("dst --format oci");
    let w = s.mktoken("w --repos img --write");
    let other = s.mktoken("o --repos dst --write");
    let reg = Reg::of(&s, Some(&w));
    let anon_reg = Reg::of(&s, None);
    let ask = |r: &Reg, m: Method, p: &str| seen(r.req(m, p).send().unwrap());
    let cfg = reg.blob("img/app", b"{}");
    let shared = b"hello shared layer";
    let ls = reg.blob("img/app", shared);
    let mut platforms = Vec::new();
    let mut layers = Vec::new();
    for layer in [&b"hello amd64"[..], b"hello arm64"] {
        let l = reg.blob("img/app", layer);
        let m = image_manifest(&cfg, &[(&l, layer.len()), (&ls, shared.len())], None);
        let d = format!("sha256:{}", sha_of(m.as_bytes()));
        assert_eq!(reg.manifest("img/app", &d, OCI_M, &m).0, 201);
        platforms.push((d, m.len()));
        layers.push(l);
    }
    let listed: Vec<String> = platforms
        .iter()
        .map(|(d, n)| format!(r#"{{"mediaType":"{OCI_M}","digest":"{d}","size":{n}}}"#))
        .collect();
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"{OCI_INDEX}","manifests":[{}]}}"#,
        listed.join(",")
    );
    let (st, multi) = reg.manifest("img/app", "multi", OCI_INDEX, &index);
    assert_eq!(st, 201);
    assert_eq!(reg.manifest("img/app", "latest", OCI_INDEX, &index).0, 201);
    // Another tag's image shares the config and a layer.
    let fixed = image_manifest(&cfg, &[(&ls, shared.len())], None);
    assert_eq!(reg.manifest("img/app", "1.1", OCI_M, &fixed).0, 201);

    cli_ok(&s, "state set img app@multi quarantined --reason broken");
    let (amd, arm) = (&platforms[0].0, &platforms[1].0);
    let refused = [
        format!("/v2/img/app/manifests/{amd}"),
        format!("/v2/img/app/manifests/{arm}"),
        "/v2/img/app/manifests/latest".to_string(),
        format!("/v2/img/app/blobs/{}", layers[0]),
        format!("/v2/img/app/blobs/{}", layers[1]),
        format!("/v2/img/app/blobs/{multi}"),
        format!("/v2/img/app/blobs/{amd}"),
        // At another image's address of the repository.
        format!("/v2/img/other/blobs/{}", layers[0]),
    ];
    for p in &refused {
        let r = ask(&anon_reg, Method::GET, p);
        assert_eq!(r.status, 403, "{p}: {}", r.body);
        assert!(
            r.body.contains("app multi is quarantined: broken"),
            "{p}: {}",
            r.body
        );
    }
    for p in [
        format!("/v2/img/app/blobs/{cfg}"),
        format!("/v2/img/app/blobs/{ls}"),
        "/v2/img/app/manifests/1.1".to_string(),
    ] {
        assert_eq!(ask(&anon_reg, Method::GET, &p).status, 200, "{p}");
    }
    let layer = format!("/v2/img/app/blobs/{}", layers[0]);
    assert_eq!(ask(&anon_reg, Method::HEAD, &layer).status, 403);
    assert_eq!(ask(&reg, Method::HEAD, &layer).status, 200);
    assert_eq!(ask(&reg, Method::GET, &layer).status, 403);
    let oreg = Reg::of(&s, Some(&other));
    let mount = |d: &str| {
        let p = format!("/v2/dst/app/blobs/uploads/?mount={d}&from=img/app");
        oreg.status(Method::POST, &p)
    };
    assert_eq!(mount(&layers[0]), 202);
    assert_eq!(mount(&ls), 201);
    cli_ok(&s, "state set img app@multi available");
    for p in &refused {
        assert_eq!(ask(&anon_reg, Method::GET, p).status, 200, "{p}");
    }

    // A proxy of it: what it kept of the tag before it was quarantined.
    let p = Server::start();
    let upstream = format!("upstream=http://127.0.0.1:{}/img", s.serve_port);
    p.mkrepo(&format!(
        "op --format oci -k proxy -s {upstream} -s visibility=public"
    ));
    let preg = Reg::of(&p, None);
    for path in [
        "/v2/op/app/manifests/multi".to_string(),
        format!("/v2/op/app/manifests/{amd}"),
        "/v2/op/app/manifests/1.1".to_string(),
    ] {
        assert_eq!(ask(&preg, Method::GET, &path).status, 200, "{path}");
    }
    cli_ok(&p, "state set op app@multi quarantined --reason broken");
    for path in [
        format!("/v2/op/app/manifests/{amd}"),
        // Listed by the index it kept, itself never fetched.
        format!("/v2/op/app/manifests/{arm}"),
        "/v2/op/app/manifests/latest".to_string(),
        format!("/v2/op/app/blobs/{}", layers[0]),
        format!("/v2/op/app/blobs/{multi}"),
        format!("/v2/op/app/blobs/{amd}"),
    ] {
        let r = ask(&preg, Method::GET, &path);
        assert_eq!(r.status, 403, "{path}: {}", r.body);
        assert!(
            r.body.contains("app multi is quarantined: broken"),
            "{path}: {}",
            r.body
        );
    }
    for path in [
        format!("/v2/op/app/blobs/{cfg}"),
        format!("/v2/op/app/blobs/{ls}"),
        "/v2/op/app/manifests/1.1".to_string(),
    ] {
        assert_eq!(ask(&preg, Method::GET, &path).status, 200, "{path}");
    }
    cli_ok(&p, "state set op app@multi available");
    let path = format!("/v2/op/app/blobs/{}", layers[0]);
    assert_eq!(ask(&preg, Method::GET, &path).status, 200);
}

/// An image held for review, pushed again, is the same held change. It
/// keeps its blobs as its manifests are kept:
/// its config and the layers only it has are refused by their digest
/// to who may not write (403 with the held change's id, a HEAD 404) and
/// mounted by none of them into another repository (nor is a redacted
/// blob); a layer an image served shares is served; a writer reads them
/// all. A referrer that
/// held changes alone name is left out of the referrers list for them.
/// Released, its blobs are served.
#[test]
fn oci_held_image_blobs_and_referrers() {
    let s = Server::start();
    s.mkrepo("src --format oci -s visibility=public");
    s.mkrepo("dst --format oci");
    let w = s.mktoken("w --repos src --write");
    let other = s.mktoken("o --repos dst --write");
    let reg = Reg::of(&s, Some(&w));
    let anon_reg = Reg::of(&s, None);
    let ask = |r: &Reg, m: Method, p: &str| seen(r.req(m, p).send().unwrap());
    let shared = b"shared layer";
    reg.push_image("src/app", "base", shared);
    // Pushed by digest before uploads are held (each would be held on
    // its own after): an image whose layer is redacted below, and a
    // referrer of an untagged image.
    let empty = reg.blob("src/app", b"{}");
    let gone = reg.blob("src/app", b"redacted layer");
    let gm = image_manifest(&empty, &[(&gone, 14)], None);
    let gd = format!("sha256:{}", sha_of(gm.as_bytes()));
    assert_eq!(reg.manifest("src/app", &gd, OCI_M, &gm).0, 201);
    let subject_cfg = reg.blob("src/app", b"{}");
    let sm = image_manifest(&subject_cfg, &[], None);
    let subject = format!("sha256:{}", sha_of(sm.as_bytes()));
    assert_eq!(reg.manifest("src/app", &subject, OCI_M, &sm).0, 201);
    let rm = image_manifest(&subject_cfg, &[], Some(&subject));
    let referrer = format!("sha256:{}", sha_of(rm.as_bytes()));
    assert_eq!(reg.manifest("src/app", &referrer, OCI_M, &rm).0, 201);
    crate::held::hold_uploads(&s, "src");

    let cfg = reg.blob("src/app", br#"{"held":1}"#);
    let sl = format!("sha256:{}", sha_of(shared));
    let own = reg.blob("src/app", b"held layer");
    let m = image_manifest(&cfg, &[(&sl, shared.len()), (&own, 10)], None);
    assert_eq!(reg.manifest("src/app", "1.0", OCI_M, &m).0, 201);
    let id = crate::held::held_id(&s, "src");
    // Pushed again while it waits: the same held change.
    assert_eq!(reg.manifest("src/app", "1.0", OCI_M, &m).0, 201);
    assert_eq!(crate::held::held_id(&s, "src"), id);
    for d in [&cfg, &own] {
        let at = format!("/v2/src/app/blobs/{d}");
        let r = ask(&anon_reg, Method::GET, &at);
        assert_eq!(r.status, 403, "{d}: {}", r.body);
        assert!(
            r.body.contains(&format!("is held for review; id {id}")),
            "{}",
            r.body
        );
        assert_eq!(ask(&anon_reg, Method::HEAD, &at).status, 404, "{d}");
        assert_eq!(ask(&reg, Method::GET, &at).status, 200, "{d}");
    }
    let at = format!("/v2/src/app/blobs/{sl}");
    assert_eq!(ask(&anon_reg, Method::GET, &at).status, 200);
    // A writer of another repository mounts none of them from it (a new
    // upload is begun instead); one served is mounted.
    let oreg = Reg::of(&s, Some(&other));
    let mount = |d: &str| {
        let p = format!("/v2/dst/app/blobs/uploads/?mount={d}&from=src/app");
        oreg.status(Method::POST, &p)
    };
    assert_eq!(mount(&own), 202);
    assert_eq!(mount(&cfg), 202);
    assert_eq!(mount(&sl), 201);
    // Nor one redacted there.
    cli_ok(&s, &format!("redaction create src {gone}"));
    assert_eq!(mount(&gone), 202);
    cli_ok(&s, &format!("redaction delete src {gone} -y"));
    assert_eq!(mount(&gone), 201);

    // A referrer pushed by digest, then kept by a held index: listed to
    // a writer alone.
    let listed = |r: &Reg| -> Vec<String> {
        let got = ask(r, Method::GET, &format!("/v2/src/app/referrers/{subject}"));
        assert_eq!(got.status, 200, "{}", got.body);
        let v: Value = serde_json::from_str(&got.body).unwrap();
        v["manifests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["digest"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(listed(&anon_reg), std::slice::from_ref(&referrer));
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"{OCI_INDEX}","manifests":[{{"mediaType":"{OCI_M}","digest":"{referrer}","size":{}}}]}}"#,
        rm.len()
    );
    assert_eq!(reg.manifest("src/app", "multi", OCI_INDEX, &index).0, 201);
    assert!(listed(&anon_reg).is_empty());
    assert_eq!(listed(&reg), std::slice::from_ref(&referrer));

    // Released: its blobs are served.
    assert_eq!(crate::held::release_all(&s, "src"), 2);
    for d in [&cfg, &own] {
        let at = format!("/v2/src/app/blobs/{d}");
        assert_eq!(ask(&anon_reg, Method::GET, &at).status, 200, "{d}");
    }
    assert_eq!(listed(&anon_reg), [referrer]);
}

/// A referrer held for review (a signature pushed by its digest) is
/// listed to who may write, as it is given to them by its digest; not
/// to a reader, logged in or not, who is refused it (403). Released,
/// it is listed to all; rejected, to none.
#[test]
fn oci_held_referrer_is_listed_to_writers() {
    let s = Server::start();
    s.mkrepo("src --format oci -s visibility=public");
    let w = s.mktoken("w --repos src --write");
    let r = s.mktoken("r --repos src");
    let reg = Reg::of(&s, Some(&w));
    let reader = Reg::of(&s, Some(&r));
    let anon = Reg::of(&s, None);
    let (_, subject, _) = reg.push_image("src/app", "1.0", b"hello layer");
    crate::held::hold_uploads(&s, "src");
    let listed = |r: &Reg| -> Vec<String> {
        let got = seen(
            r.req(Method::GET, &format!("/v2/src/app/referrers/{subject}"))
                .send()
                .unwrap(),
        );
        assert_eq!(got.status, 200, "{}", got.body);
        let v: Value = serde_json::from_str(&got.body).unwrap();
        let mut all: Vec<String> = v["manifests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["digest"].as_str().unwrap().to_string())
            .collect();
        all.sort();
        all
    };
    let cfg = reg.blob("src/app", b"{}");
    let mut sigs = Vec::new();
    for by in ["acme", "hello"] {
        let note = reg.blob("src/app", format!("signed by {by}").as_bytes());
        let sig = image_manifest(&cfg, &[(&note, 9 + by.len())], Some(&subject));
        let d = format!("sha256:{}", sha_of(sig.as_bytes()));
        assert_eq!(reg.manifest("src/app", &d, OCI_M, &sig).0, 201);
        sigs.push(d);
    }
    sigs.sort();
    assert_eq!(listed(&reg), sigs);
    for r in [&reader, &anon] {
        assert!(listed(r).is_empty());
    }
    for d in &sigs {
        let at = format!("/v2/src/app/manifests/{d}");
        assert_eq!(reg.status(Method::GET, &at), 200, "{d}");
        assert_eq!(reader.status(Method::GET, &at), 403, "{d}");
        assert_eq!(anon.status(Method::GET, &at), 403, "{d}");
    }

    // One released, the other rejected.
    let held = s.json(&["held", "list", "src"]);
    // A push's summary names its digest's first 12 digits.
    let id_of = |d: &str| {
        let short = format!("@{}", &d[..19]);
        let all = held.as_array().unwrap();
        let h = all
            .iter()
            .find(|h| h["summary"].as_str().unwrap().contains(&short));
        h.unwrap_or_else(|| panic!("{d}: {held}"))["id"].to_string()
    };
    cli_ok(&s, &format!("held release src {}", id_of(&sigs[0])));
    cli_ok(&s, &format!("held reject src {} -y", id_of(&sigs[1])));
    for r in [&reg, &reader, &anon] {
        assert_eq!(listed(r), [sigs[0].clone()]);
    }
}

/// Rejects every change held in `repo`.
fn reject_all(s: &Server, repo: &str) {
    for h in s.json(&["held", "list", repo]).as_array().unwrap() {
        cli_ok(s, &format!("held reject {repo} {} -y", h["id"]));
    }
}

/// A held image rejected: what it alone brought is not here by its
/// digest, to a reader or a writer (404, as a blob never pushed): its
/// config, the layer only it has, the platform manifest pushed by its
/// digest before the index, and the index. A layer an image a tag names
/// shares is served. Pushed again, a layer is served again, to a writer
/// (no manifest names it).
#[test]
fn oci_rejected_image_is_not_here_by_its_digests() {
    let s = Server::start();
    s.mkrepo("src --format oci -s visibility=public");
    let w = s.mktoken("w --repos src --write");
    let reg = Reg::of(&s, Some(&w));
    let anon_reg = Reg::of(&s, None);
    let ask = |r: &Reg, m: Method, p: &str| seen(r.req(m, p).send().unwrap());
    let shared = b"shared layer";
    reg.push_image("src/app", "base", shared);
    let sl = format!("sha256:{}", sha_of(shared));
    crate::held::hold_uploads(&s, "src");

    // As docker pushes an index: its platform manifest by its digest
    // (held on its own), then the index by its tag (held, the platform
    // manifest with it).
    let cfg = reg.blob("src/app", br#"{"held":1}"#);
    let own = reg.blob("src/app", b"held layer");
    let m = image_manifest(&cfg, &[(&sl, shared.len()), (&own, 10)], None);
    let dm = format!("sha256:{}", sha_of(m.as_bytes()));
    assert_eq!(reg.manifest("src/app", &dm, OCI_M, &m).0, 201);
    let index_of = |dm: &str, size: usize| {
        format!(
            r#"{{"schemaVersion":2,"mediaType":"{OCI_INDEX}","manifests":[{{"mediaType":"{OCI_M}","digest":"{dm}","size":{size}}}]}}"#
        )
    };
    let index = index_of(&dm, m.len());
    let di = format!("sha256:{}", sha_of(index.as_bytes()));
    assert_eq!(reg.manifest("src/app", "1.0", OCI_INDEX, &index).0, 201);
    assert_eq!(
        s.json(&["held", "list", "src"]).as_array().unwrap().len(),
        2
    );
    let blob = |d: &str| format!("/v2/src/app/blobs/{d}");
    let manifest = |d: &str| format!("/v2/src/app/manifests/{d}");
    assert_eq!(ask(&anon_reg, Method::GET, &blob(&cfg)).status, 403);
    assert_eq!(ask(&anon_reg, Method::GET, &manifest(&dm)).status, 403);

    reject_all(&s, "src");
    for (path, code) in [
        (blob(&cfg), "BLOB_UNKNOWN"),
        (blob(&own), "BLOB_UNKNOWN"),
        (manifest(&dm), "MANIFEST_UNKNOWN"),
        (manifest(&di), "MANIFEST_UNKNOWN"),
    ] {
        for r in [&anon_reg, &reg] {
            let got = ask(r, Method::GET, &path);
            assert_eq!(got.status, 404, "{path}: {}", got.body);
            assert!(got.body.contains(code), "{path}: {}", got.body);
            assert_eq!(ask(r, Method::HEAD, &path).status, 404, "{path}");
        }
    }
    for path in [blob(&sl), manifest("base")] {
        assert_eq!(ask(&anon_reg, Method::GET, &path).status, 200, "{path}");
    }

    // Pushed again by a writer: served again, to who may write it (no
    // manifest names it); the rest is not.
    assert_eq!(reg.blob("src/app", b"held layer"), own);
    assert_eq!(ask(&reg, Method::GET, &blob(&own)).status, 200);
    assert_eq!(ask(&anon_reg, Method::GET, &blob(&own)).status, 404);
    assert_eq!(ask(&reg, Method::GET, &blob(&cfg)).status, 404);

    // Pushed again in an image of another config, held and rejected
    // again: the layer is not here again, though the first image's
    // platform manifest, rejected, names it still.
    let cfg2 = reg.blob("src/app", br#"{"held":2}"#);
    let m2 = image_manifest(&cfg2, &[(&own, 10)], None);
    let dm2 = format!("sha256:{}", sha_of(m2.as_bytes()));
    assert_eq!(reg.manifest("src/app", &dm2, OCI_M, &m2).0, 201);
    let index2 = index_of(&dm2, m2.len());
    assert_eq!(reg.manifest("src/app", "1.1", OCI_INDEX, &index2).0, 201);
    reject_all(&s, "src");
    for path in [blob(&own), blob(&cfg2), manifest(&dm2), manifest(&dm)] {
        let got = ask(&anon_reg, Method::GET, &path);
        assert_eq!(got.status, 404, "{path}: {}", got.body);
    }
    assert_eq!(ask(&anon_reg, Method::GET, &blob(&sl)).status, 200);
}

/// Rejected pushes list no referrers: not those of the image one put
/// (a signature pushed by its digest after it), nor one it alone kept
/// (pushed by its digest, then named by its index), of an image pushed
/// by its digest; to a reader or a writer, as neither is pulled. A
/// referrer of an image a tag names is listed still.
#[test]
fn oci_rejected_push_lists_no_referrers() {
    let s = Server::start();
    s.mkrepo("src --format oci -s visibility=public");
    let w = s.mktoken("w --repos src --write");
    let reg = Reg::of(&s, Some(&w));
    let anon_reg = Reg::of(&s, None);
    let listed = |r: &Reg, subject: &str| -> Vec<String> {
        let got = seen(
            r.req(Method::GET, &format!("/v2/src/app/referrers/{subject}"))
                .send()
                .unwrap(),
        );
        assert_eq!(got.status, 200, "{}", got.body);
        let v: Value = serde_json::from_str(&got.body).unwrap();
        v["manifests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["digest"].as_str().unwrap().to_string())
            .collect()
    };
    let digest = |m: &str| format!("sha256:{}", sha_of(m.as_bytes()));
    let by_digest = |m: &str| assert_eq!(reg.manifest("src/app", &digest(m), OCI_M, m).0, 201);
    let cfg = reg.blob("src/app", b"{}");
    let image = |n: usize| {
        let layer = reg.blob("src/app", format!("layer {n}").as_bytes());
        image_manifest(&cfg, &[(&layer, 7)], None)
    };
    let signed = |subject: &str, n: usize| {
        let layer = reg.blob("src/app", format!("signature {n}").as_bytes());
        image_manifest(&cfg, &[(&layer, 11)], Some(subject))
    };
    let base = image(0);
    assert_eq!(reg.manifest("src/app", "base", OCI_M, &base).0, 201);
    let mine = signed(&digest(&base), 0);
    by_digest(&mine);
    let untagged = image(1);
    by_digest(&untagged);
    crate::held::hold_uploads(&s, "src");

    // A held image, and a signature of it pushed by its digest, which
    // the checks pass (they hold images alone: turned off for it).
    let held = image(2);
    assert_eq!(reg.manifest("src/app", "1.0", OCI_M, &held).0, 201);
    cli_ok(&s, "repo set src hooks_before=");
    let sig = signed(&digest(&held), 1);
    by_digest(&sig);
    // A signature of the untagged image pushed by its digest, then
    // named by a held index: listed to a writer alone.
    let theirs = signed(&digest(&untagged), 2);
    by_digest(&theirs);
    cli_ok(&s, "repo set src hooks_before=q");
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"{OCI_INDEX}","manifests":[{{"mediaType":"{OCI_M}","digest":"{}","size":{}}}]}}"#,
        digest(&theirs),
        theirs.len()
    );
    assert_eq!(reg.manifest("src/app", "multi", OCI_INDEX, &index).0, 201);
    assert_eq!(listed(&reg, &digest(&untagged)), [digest(&theirs)]);
    assert_eq!(listed(&reg, &digest(&held)), [digest(&sig)]);

    reject_all(&s, "src");
    let at = |d: String| format!("/v2/src/app/manifests/{d}");
    assert_eq!(anon_reg.status(Method::GET, &at(digest(&theirs))), 404);
    assert_eq!(anon_reg.status(Method::GET, &at(digest(&untagged))), 200);
    for r in [&anon_reg, &reg] {
        assert!(listed(r, &digest(&held)).is_empty());
        assert!(listed(r, &digest(&untagged)).is_empty());
        assert_eq!(listed(r, &digest(&base)), [digest(&mine)]);
    }
}

/// A dump carries what a rejected push alone brought: taken in by a
/// new server on new data, its config, its layer and the platform
/// manifest pushed by its digest (held on its own, and rejected too)
/// answer 404 by their digest there too; what the tag names is served.
#[test]
fn oci_rejected_image_stays_refused_across_a_dump() {
    let mut s = Server::start();
    s.mkrepo("src --format oci -s visibility=public");
    let w = s.mktoken("w --repos src --write");
    let reg = Reg::of(&s, Some(&w));
    let shared = b"shared layer";
    reg.push_image("src/app", "base", shared);
    let sl = format!("sha256:{}", sha_of(shared));
    crate::held::hold_uploads(&s, "src");
    let cfg = reg.blob("src/app", br#"{"held":1}"#);
    let own = reg.blob("src/app", b"held layer");
    let m = image_manifest(&cfg, &[(&sl, shared.len()), (&own, 10)], None);
    let dm = format!("sha256:{}", sha_of(m.as_bytes()));
    assert_eq!(reg.manifest("src/app", &dm, OCI_M, &m).0, 201);
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"{OCI_INDEX}","manifests":[{{"mediaType":"{OCI_M}","digest":"{dm}","size":{}}}]}}"#,
        m.len()
    );
    assert_eq!(reg.manifest("src/app", "1.0", OCI_INDEX, &index).0, 201);
    reject_all(&s, "src");
    let refused = [
        format!("/v2/src/app/blobs/{cfg}"),
        format!("/v2/src/app/blobs/{own}"),
        format!("/v2/src/app/manifests/{dm}"),
    ];
    let served = [
        format!("/v2/src/app/blobs/{sl}"),
        "/v2/src/app/manifests/base".to_string(),
    ];
    let seen_as = |s: &Server| {
        let anon = Reg::of(s, None);
        let st = |p: &String| anon.status(Method::GET, p);
        let got: Vec<u16> = refused.iter().chain(&served).map(st).collect();
        assert_eq!(got, [404, 404, 404, 200, 200]);
    };
    seen_as(&s);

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
    seen_as(&s);
}

/// Time `t` as `fmt` writes it, in UTC.
fn utc(t: i64, fmt: &str) -> String {
    jiff::Timestamp::from_second(t)
        .unwrap()
        .strftime(fmt)
        .to_string()
}

/// A proxy's cooldown leaves the versions published upstream fewer than
/// its days ago out of the packument and refuses their tarballs (403,
/// saying when they open), without asking the upstream for them; a
/// name it exempts is not held back, and a version hidden on the proxy
/// leaves the packument, its tarball served still. Without a cooldown
/// every version is there.
#[test]
fn npm_proxy_cooldown() {
    let fresh = pkgpod_base_now() - 86_400;
    let (port, asked) = stub_upstream_at(|port| {
        let mut files = Vec::new();
        for name in ["hello", "acme"] {
            let mut versions = serde_json::Map::new();
            for v in ["1.0.0", "2.0.0"] {
                let tgz = format!("http://127.0.0.1:{port}/{name}/-/{name}-{v}.tgz");
                versions.insert(
                    v.into(),
                    json!({"name": name, "version": v, "dist": {"tarball": tgz}}),
                );
                files.push((
                    format!("/{name}/-/{name}-{v}.tgz"),
                    format!("{name} {v}").into_bytes(),
                ));
            }
            let doc = json!({
                "name": name,
                "versions": versions,
                "time": {
                    "1.0.0": "2020-01-01T00:00:00.000Z",
                    "2.0.0": utc(fresh, "%Y-%m-%dT%H:%M:%S.000Z"),
                },
                "dist-tags": {"latest": "2.0.0"},
            });
            files.push((format!("/{name}"), doc.to_string().into_bytes()));
        }
        files
    });
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create np --format npm -k proxy -s upstream=http://127.0.0.1:{port}/ \
             -s visibility=public -s cooldown_days=7 -s cooldown_exempt=acm*"
        ),
    );
    assert_eq!(npm_versions(&s, "np", "hello"), ["1.0.0"]);
    let r = anon(&s, "/np/hello/-/hello-2.0.0.tgz");
    assert_eq!(r.status, 403, "{}", r.body);
    let opens = utc(fresh + 7 * 86_400, "%Y-%m-%dT%H:%M:%SZ");
    let why = format!("hello 2.0.0 opens at {opens} (cooldown)");
    assert_eq!(r.h("x-pkgpod-why"), Some(why.clone()));
    let said: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(said, json!({ "error": why }));
    let tgz_asked = |p: &str| asked.lock().unwrap().iter().any(|x| x == p);
    assert!(!tgz_asked("/hello/-/hello-2.0.0.tgz"));
    assert_eq!(anon(&s, "/np/hello/-/hello-1.0.0.tgz").status, 200);

    // Exempt.
    assert_eq!(npm_versions(&s, "np", "acme"), ["1.0.0", "2.0.0"]);
    assert_eq!(anon(&s, "/np/acme/-/acme-2.0.0.tgz").status, 200);
    // Hidden on the proxy.
    cli_ok(&s, "state set np acme@1.0.0 hidden");
    assert_eq!(npm_versions(&s, "np", "acme"), ["2.0.0"]);
    assert_eq!(anon(&s, "/np/acme/-/acme-1.0.0.tgz").status, 200);

    // No cooldown.
    cli_ok(&s, "repo set np -s cooldown_days=0");
    assert_eq!(npm_versions(&s, "np", "hello"), ["1.0.0", "2.0.0"]);
    assert_eq!(anon(&s, "/np/hello/-/hello-2.0.0.tgz").status, 200);
}

/// A go proxy's cooldown dates a version by its first sight here once
/// the module's first document is read: an `@latest` naming a new
/// version its author dated years back does not open it (404, its
/// files refused); the first document's versions are as old as their
/// times say. A version with capitals is its list's and its states'
/// (`v1.0.0-RC1`) at its escaped path.
#[test]
fn go_proxy_cooldown_and_versions_with_capitals() {
    let m = "example.com/hello";
    let old = "2020-01-01T00:00:00Z";
    let info = |v: &str| format!(r#"{{"Version":"{v}","Time":"{old}"}}"#).into_bytes();
    let mut files = vec![
        (format!("/{m}/@v/list"), b"v1.0.0\nv1.0.0-RC1\n".to_vec()),
        (format!("/{m}/@latest"), info("v1.1.0")),
    ];
    for (v, at) in [
        ("v1.0.0", "v1.0.0"),
        ("v1.0.0-RC1", "v1.0.0-%21r%21c1"),
        ("v1.1.0", "v1.1.0"),
    ] {
        files.push((format!("/{m}/@v/{at}.info"), info(v)));
        files.push((format!("/{m}/@v/{at}.zip"), format!("zip {v}").into_bytes()));
    }
    let (port, asked) = stub_upstream_log(files);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create gp --format go -k proxy -s upstream=http://127.0.0.1:{port}/ \
             -s visibility=public -s cooldown_days=7"
        ),
    );
    let r = anon(&s, &format!("/gp/{m}/@v/list"));
    assert_eq!((r.status, r.body.as_str()), (200, "v1.0.0\nv1.0.0-RC1\n"));
    assert_eq!(anon(&s, &format!("/gp/{m}/@latest")).status, 404);
    for f in ["info", "zip"] {
        let r = anon(&s, &format!("/gp/{m}/@v/v1.1.0.{f}"));
        assert_eq!(r.status, 403, "{f}: {}", r.body);
        let why = r.h("x-pkgpod-why").unwrap();
        assert!(
            why.starts_with(&format!("{m} v1.1.0 opens at ")) && why.ends_with(" (cooldown)"),
            "{why}"
        );
    }
    assert!(!asked.lock().unwrap().iter().any(|p| p.contains("v1.1.0")));
    assert_eq!(anon(&s, &format!("/gp/{m}/@v/v1.0.0.zip")).status, 200);

    // Quarantined as its list names it: its file is refused, its
    // upstream not asked; available again, it is as old as the list.
    cli_ok(
        &s,
        &format!("state set gp {m}@v1.0.0-RC1 quarantined --reason bad"),
    );
    let rc = format!("/gp/{m}/@v/v1.0.0-!r!c1.zip");
    let r = anon(&s, &rc);
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(
        r.h("x-pkgpod-why").as_deref(),
        Some(format!("{m} v1.0.0-RC1 is quarantined: bad").as_str())
    );
    assert!(
        !asked
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains("%21r%21c1.zip"))
    );
    cli_ok(&s, &format!("state set gp {m}@v1.0.0-RC1 available"));
    let r = anon(&s, &rc);
    assert_eq!((r.status, r.body.as_str()), (200, "zip v1.0.0-RC1"));
}

/// A go module that has only pseudo-versions (its `@v/list` empty) is
/// seen as any: the first pseudo-version asked for by its files, or the
/// one its `@latest` names, is its first sight, as old as its commit
/// (served); another after it counts from when it was seen, whatever
/// its author dated it (refused, 403, saying when it opens). A hosted
/// repository publishes the module only once it claims it, one a proxy
/// with no cooldown saw by its `@latest` too.
#[test]
fn go_proxy_cooldown_sees_modules_of_pseudo_versions_only() {
    let (tip, by_latest) = ("example.com/tip", "example.com/tipl");
    let free = "example.com/tipn";
    let (one, two) = (
        "v0.0.0-20200101000000-abcdef123456",
        "v0.0.0-20200102000000-abcdef654321",
    );
    let info = |v: &str, t: &str| format!(r#"{{"Version":"{v}","Time":"{t}"}}"#).into_bytes();
    let mut files = Vec::new();
    for m in [tip, by_latest, free] {
        files.push((format!("/{m}/@v/list"), Vec::new()));
        for (v, t) in [(one, "2020-01-01T00:00:00Z"), (two, "2020-01-02T00:00:00Z")] {
            files.push((format!("/{m}/@v/{v}.info"), info(v, t)));
            files.push((
                format!("/{m}/@v/{v}.zip"),
                format!("zip {m} {v}").into_bytes(),
            ));
        }
    }
    for m in [by_latest, free] {
        files.push((format!("/{m}/@latest"), info(one, "2020-01-01T00:00:00Z")));
    }
    let (port, asked) = stub_upstream_log(files);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create gp --format go -k proxy -s upstream=http://127.0.0.1:{port}/ \
             -s visibility=public -s cooldown_days=7"
        ),
    );
    let refused = |m: &str, v: &str| {
        for f in ["info", "zip"] {
            let r = anon(&s, &format!("/gp/{m}/@v/{v}.{f}"));
            assert_eq!(r.status, 403, "{m} {v}.{f}: {}", r.body);
            let why = r.h("x-pkgpod-why").unwrap();
            assert!(
                why.starts_with(&format!("{m} {v} opens at ")) && why.ends_with(" (cooldown)"),
                "{why}"
            );
        }
        let sent = asked
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains(v) && p.contains(m));
        assert!(!sent, "{m} {v} asked upstream");
    };

    // By its files.
    for f in ["info", "zip"] {
        let r = anon(&s, &format!("/gp/{tip}/@v/{one}.{f}"));
        assert_eq!(r.status, 200, "{f}: {}", r.body);
    }
    refused(tip, two);
    // By its @latest, its list read first.
    let r = anon(&s, &format!("/gp/{by_latest}/@v/list"));
    assert_eq!((r.status, r.body.as_str()), (200, ""));
    let r = anon(&s, &format!("/gp/{by_latest}/@latest"));
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains(one), "{}", r.body);
    refused(by_latest, two);
    let r = anon(&s, &format!("/gp/{by_latest}/@v/{one}.zip"));
    assert_eq!(r.status, 200, "{}", r.body);

    // Seen upstream first: claimed before it is published here.
    let w = crate::formats::repo_token(&s, "own --format go");
    let src = s.dir.path().join("src");
    let zip = crate::go::go_module_zip(&src, tip, "v1.0.0", "ours");
    let (st, body) = crate::formats::put_as(&s, "/own/upload", &w, zip.clone());
    assert_ne!(st, 201, "{body}");
    assert!(
        body.contains(&format!("pkgpod name claim own {tip}")),
        "{body}"
    );
    cli_ok(&s, &format!("name claim own {tip}"));
    let (st, body) = crate::formats::put_as(&s, "/own/upload", &w, zip);
    assert_eq!(st, 201, "{body}");

    // A proxy with no cooldown sees one by its @latest (`go get` of the
    // module): claimed the same.
    cli_ok(
        &s,
        &format!(
            "repo create gn --format go -k proxy -s upstream=http://127.0.0.1:{port}/ \
             -s visibility=public"
        ),
    );
    let w = crate::formats::repo_token(&s, "mine --format go");
    let zip = crate::go::go_module_zip(&src, free, "v1.0.0", "ours");
    let r = anon(&s, &format!("/gn/{free}/@latest"));
    assert_eq!(r.status, 200, "{}", r.body);
    let (st, body) = crate::formats::put_as(&s, "/mine/upload", &w, zip);
    assert_ne!(st, 201, "{body}");
    assert!(
        body.contains(&format!("pkgpod name claim mine {free}")),
        "{body}"
    );
}

/// A go proxy with no cooldown that serves a module's pinned files
/// alone (`go mod download` of a version go.mod names asks for its
/// `.mod` and `.zip`, not the module's list) sees the module, asking its
/// upstream for nothing more: a hosted repository publishes the module
/// only once it claims it.
#[test]
fn go_proxy_sees_a_module_by_its_pinned_files() {
    let m = "example.com/pinned";
    let files = vec![
        (
            format!("/{m}/@v/v1.0.0.mod"),
            format!("module {m}\n").into_bytes(),
        ),
        (format!("/{m}/@v/v1.0.0.zip"), b"zip".to_vec()),
    ];
    let (port, asked) = stub_upstream_log(files);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create gn --format go -k proxy -s upstream=http://127.0.0.1:{port}/ \
             -s visibility=public"
        ),
    );
    for f in ["mod", "zip"] {
        for _ in 0..2 {
            let r = anon(&s, &format!("/gn/{m}/@v/v1.0.0.{f}"));
            assert_eq!(r.status, 200, "{f}: {}", r.body);
        }
    }
    let sent = asked.lock().unwrap().clone();
    assert!(
        sent.iter()
            .all(|p| p.ends_with(".mod") || p.ends_with(".zip")),
        "{sent:?}"
    );

    let w = crate::formats::repo_token(&s, "own --format go");
    let src = s.dir.path().join("src");
    let zip = crate::go::go_module_zip(&src, m, "v1.0.0", "ours");
    let (st, body) = crate::formats::put_as(&s, "/own/upload", &w, zip.clone());
    assert_ne!(st, 201, "{body}");
    assert!(
        body.contains(&format!("pkgpod name claim own {m}")),
        "{body}"
    );
    cli_ok(&s, &format!("name claim own {m}"));
    let (st, body) = crate::formats::put_as(&s, "/own/upload", &w, zip);
    assert_eq!(st, 201, "{body}");
}

/// A Maven proxy that serves an artifact's jar alone (what a pom's
/// pinned dependency asks for: the artifact's metadata is not read) sees
/// the artifact upstream: a hosted repository in a group with the proxy
/// publishes it only once it claims it.
#[test]
fn maven_proxy_sees_an_artifact_by_its_pinned_jar() {
    let dir = "org/acme/pinned/1.0.0";
    let jar = format!("{dir}/pinned-1.0.0.jar");
    let (port, asked) = stub_upstream_log(vec![(format!("/{jar}"), b"pinned jar".to_vec())]);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create mp --format maven -k proxy -s upstream=http://127.0.0.1:{port}/ \
             -s visibility=public"
        ),
    );
    let w = crate::formats::repo_token(&s, "mh --format maven");
    cli_ok(
        &s,
        "repo create mg --format maven -k group -s members=mh,mp",
    );
    for _ in 0..2 {
        let r = anon(&s, &format!("/mp/{jar}"));
        assert_eq!((r.status, r.body.as_str()), (200, "pinned jar"));
    }
    let sent = asked.lock().unwrap().clone();
    assert!(
        sent.iter().all(|p| p.starts_with(&format!("/{jar}"))),
        "{sent:?}"
    );

    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.acme</groupId>\
               <artifactId>pinned</artifactId><version>1.0.0</version></project>";
    let at = format!("/mh/{dir}/pinned-1.0.0.pom");
    let (st, body) = crate::formats::put_as(&s, &at, &w, pom);
    assert_ne!(st, 201, "{body}");
    assert!(
        body.contains("pkgpod name claim mh org.acme:pinned"),
        "{body}"
    );
    cli_ok(&s, "name claim mh org.acme:pinned");
    let (st, body) = crate::formats::put_as(&s, &at, &w, pom);
    assert_eq!(st, 201, "{body}");
}

/// An OCI proxy that serves an image's manifest by its digest alone (a
/// pull of a pinned digest reads no tag) sees the image upstream: a
/// hosted push of it is refused until the name is claimed.
#[test]
fn oci_proxy_sees_an_image_pulled_by_its_digest() {
    let up = Server::start();
    up.mkrepo("hub --format oci -s visibility=public");
    let uw = up.mktoken("w --repos hub --write");
    let ureg = Reg::of(&up, Some(&uw));
    let cfg = ureg.blob("hub/library/pinned", b"{}");
    let l = ureg.blob("hub/library/pinned", b"pinned upstream");
    let m = image_manifest(&cfg, &[(&l, 15)], None);
    let digest = format!("sha256:{}", sha_of(m.as_bytes()));
    assert_eq!(ureg.manifest("hub/library/pinned", "1.0", OCI_M, &m).0, 201);
    let s = Server::start();
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream=http://127.0.0.1:{}/hub -s visibility=public",
        up.serve_port
    ));
    s.mkrepo("mine --format oci");
    let w = s.mktoken("w --repos mine --write");
    let anon_reg = Reg::of(&s, None);
    let pinned = format!("/v2/op/library/pinned/manifests/{digest}");
    assert_eq!(anon_reg.status(Method::GET, &pinned), 200);
    let reg = Reg::of(&s, Some(&w));
    let cfg = reg.blob("mine/library/pinned", b"{}");
    let l = reg.blob("mine/library/pinned", b"pinned here");
    let m = image_manifest(&cfg, &[(&l, 11)], None);
    let (st, body) = reg.manifest("mine/library/pinned", "x", OCI_M, &m);
    assert_eq!(st, 409, "{body}");
    assert!(
        body.contains("pkgpod name claim mine library/pinned"),
        "{body}"
    );
    cli_ok(&s, "name claim mine library/pinned");
    assert_eq!(reg.manifest("mine/library/pinned", "x", OCI_M, &m).0, 201);
}

/// A PyPI proxy dates each file by its own upload time: a wheel added
/// a day ago to a release made years ago is left out of the project's
/// page and refused (403, saying when it opens), its upstream not
/// asked, while the release's old file is served.
#[test]
fn pypi_proxy_cooldown_holds_a_file_added_to_an_old_release() {
    let fresh = pkgpod_base_now() - 86_400;
    let (sdist, wheel) = ("hello-1.0.tar.gz", "hello-1.0-py3-none-any.whl");
    let page = json!({"meta": {"api-version": "1.1"}, "name": "hello", "files": [
        {"filename": sdist, "url": format!("../../files/{sdist}"),
         "hashes": {"sha256": sha_of(b"sdist")}, "upload-time": "2020-01-01T00:00:00.000000Z"},
        {"filename": wheel, "url": format!("../../files/{wheel}"),
         "hashes": {"sha256": sha_of(b"wheel")},
         "upload-time": utc(fresh, "%Y-%m-%dT%H:%M:%S.000000Z")},
    ]});
    let (port, asked) = stub_upstream_log(vec![
        ("/simple/hello/".into(), page.to_string().into_bytes()),
        (format!("/files/{sdist}"), b"sdist".to_vec()),
        (format!("/files/{wheel}"), b"wheel".to_vec()),
    ]);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create pp --format pypi -k proxy -s upstream=http://127.0.0.1:{port}/simple/ \
             -s visibility=public -s cooldown_days=7"
        ),
    );
    let r = reqwest::blocking::Client::new()
        .get(s.url("/pp/simple/hello/"))
        .header("accept", "application/vnd.pypi.simple.v1+json")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().unwrap();
    let listed: Vec<&str> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["filename"].as_str().unwrap())
        .collect();
    assert_eq!(listed, [sdist]);
    let r = anon(&s, &format!("/pp/files/hello/{wheel}"));
    assert_eq!(r.status, 403, "{}", r.body);
    let opens = utc(fresh + 7 * 86_400, "%Y-%m-%dT%H:%M:%SZ");
    assert_eq!(
        r.h("x-pkgpod-why"),
        Some(format!("{wheel} of hello 1.0 opens at {opens} (cooldown)"))
    );
    assert!(!asked.lock().unwrap().iter().any(|p| p.contains(wheel)));
    let r = anon(&s, &format!("/pp/files/hello/{sdist}"));
    assert_eq!((r.status, r.body.as_str()), (200, "sdist"));
}

/// Where a proxy's first sights cannot be read, or not written as a
/// name's document is kept, what its cooldown might hold back is
/// answered 503, saying so, never served; read and written again, as
/// before.
#[test]
fn proxy_cooldown_that_cannot_be_read_serves_nothing() {
    let fresh = utc(pkgpod_base_now() - 3_600, "%Y-%m-%dT%H:%M:%S.000Z");
    let (port, _) = stub_upstream_at(|port| {
        let mut files = Vec::new();
        for (name, at) in [("hello", "2020-01-01T00:00:00.000Z"), ("acme", &fresh)] {
            let tgz = format!("http://127.0.0.1:{port}/{name}/-/{name}-1.0.0.tgz");
            let doc = json!({"name": name,
                "versions": {"1.0.0": {"name": name, "version": "1.0.0", "dist": {"tarball": tgz}}},
                "time": {"1.0.0": at},
                "dist-tags": {"latest": "1.0.0"}});
            files.push((format!("/{name}"), doc.to_string().into_bytes()));
            let tgz = format!("/{name}/-/{name}-1.0.0.tgz");
            files.push((tgz, format!("{name} 1.0.0").into_bytes()));
        }
        files
    });
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create np --format npm -k proxy -s upstream=http://127.0.0.1:{port}/ \
             -s visibility=public -s cooldown_days=7"
        ),
    );
    assert_eq!(npm_versions(&s, "np", "hello"), ["1.0.0"]);
    let db = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    db.execute("ALTER TABLE first_seen RENAME TO first_seen_gone", [])
        .unwrap();
    for p in ["/np/hello", "/np/hello/-/hello-1.0.0.tgz"] {
        let r = anon(&s, p);
        assert_eq!(r.status, 503, "{p}: {}", r.body);
        assert_eq!(
            r.h("x-pkgpod-why").as_deref(),
            Some("the proxy's cooldown could not be read; try again later"),
            "{p}"
        );
    }
    db.execute("ALTER TABLE first_seen_gone RENAME TO first_seen", [])
        .unwrap();
    assert_eq!(npm_versions(&s, "np", "hello"), ["1.0.0"]);
    assert_eq!(anon(&s, "/np/hello/-/hello-1.0.0.tgz").status, 200);

    // Read, but not written as acme's document is kept: its version, an
    // hour old, is not served as one seen long ago.
    db.execute(
        "CREATE TRIGGER no_sights BEFORE INSERT ON first_seen \
         BEGIN SELECT RAISE(FAIL, 'read only'); END",
        [],
    )
    .unwrap();
    for p in ["/np/acme", "/np/acme/-/acme-1.0.0.tgz"] {
        let r = anon(&s, p);
        assert_eq!(r.status, 503, "{p}: {}", r.body);
    }
    db.execute("DROP TRIGGER no_sights", []).unwrap();
    assert!(npm_versions(&s, "np", "acme").is_empty());
    assert_eq!(anon(&s, "/np/acme/-/acme-1.0.0.tgz").status, 403);
}

/// A name a hosted npm registry publishes is not fetched by a proxy of
/// npm (404, saying where it is published to a caller who may read that
/// registry), unless the proxy's include names it exactly; a name a
/// proxy fetched first is uploaded to a hosted registry once claimed,
/// and one a hosted registry has no version of left (kept ones too) is
/// released.
#[test]
fn names_published_here_and_claimed() {
    let (port, asked) = stub_upstream_at(|port| {
        let mut files = Vec::new();
        for name in ["hello", "acme"] {
            let tgz = format!("http://127.0.0.1:{port}/{name}/-/{name}-9.0.0.tgz");
            let doc = json!({"name": name, "versions": {"9.0.0": {"name": name,
                "version": "9.0.0", "dist": {"tarball": tgz}}},
                "dist-tags": {"latest": "9.0.0"}});
            files.push((format!("/{name}"), doc.to_string().into_bytes()));
        }
        files
    });
    let s = Server::start();
    cli_ok(&s, "repo create js --format npm");
    let w = cli_token(&s, "w --repos js --write");
    npm_publish(&s, &w, "js", "hello", "1.0.0");
    let up = format!("upstream=http://127.0.0.1:{port}/");
    cli_ok(
        &s,
        &format!("repo create np --format npm -k proxy -s {up} -s visibility=public"),
    );
    let r = anon(&s, "/np/hello");
    assert_eq!(r.status, 404, "{}", r.body);
    assert_eq!(r.h("x-pkgpod-why").as_deref(), Some("published here"));
    let admin = admin_password(&s);
    let r = send_as(
        Method::GET,
        &s.url("/np/hello"),
        Who::Pw("admin", &admin),
        "",
    );
    assert_eq!(r.status, 404);
    assert_eq!(
        r.h("x-pkgpod-why").as_deref(),
        Some(
            "published here by js (once no version js keeps has it: pkgpod name release js hello)"
        )
    );
    assert!(!asked.lock().unwrap().iter().any(|p| p == "/hello"));
    // Its include names it: fetched.
    cli_ok(&s, "repo set np -s include=hello,acme");
    assert_eq!(anon(&s, "/np/hello").status, 200);
    cli_ok(&s, "repo set np -s include=");

    // A name the proxy fetched first: refused, then claimed.
    assert_eq!(anon(&s, "/np/acme").status, 200);
    let tgz = b"acme 1.0.0".to_vec();
    let doc = json!({
        "name": "acme",
        "versions": {"1.0.0": {"name": "acme", "version": "1.0.0"}},
        "dist-tags": {"latest": "1.0.0"},
        "_attachments": {"acme-1.0.0.tgz": {"data": b64(&tgz), "length": tgz.len()}},
    });
    let put = || {
        let r = reqwest::blocking::Client::new()
            .put(s.url("/js/acme"))
            .bearer_auth(&w)
            .json(&doc)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    // npm answers a publish it refuses 403.
    let (st, body) = put();
    assert_eq!(st, 403, "{body}");
    assert!(body.contains("pkgpod name claim js acme"), "{body}");
    let out = cli_ok(&s, "name claim js acme");
    assert!(out.contains("acme claimed for js"), "{out}");
    assert_eq!(audited_rows(&s, "js", "name claim"), ["acme"]);
    assert_eq!(put().0, 201);
    // Published here now: the proxy fetches it no more.
    assert_eq!(anon(&s, "/np/acme").status, 404);
    // Released once no version of it is left, kept ones too (until
    // retention lets them go): fetched again.
    let e = cli_fails(&s, "name release js hello");
    assert!(e.contains("js still has hello 1.0.0"), "{e}");
    cli_ok(&s, "rm js hello -y");
    let e = cli_fails(&s, "name release js hello");
    let kept =
        "js still has hello 1.0.0 in version 3: a name is released once no version kept has it";
    assert!(e.contains(kept), "{e}");
    cli_ok(&s, "repo set js -s keep_versions=0 -s keep_days=0 -y");
    cli_ok(&s, "gc");
    let out = cli_ok(&s, "name release js hello");
    assert!(out.contains("hello released by js"), "{out}");
    assert_eq!(audited_rows(&s, "js", "name release"), ["hello"]);
    assert_eq!(anon(&s, "/np/hello").status, 200);
    let e = cli_fails(&s, "name release js hello");
    assert!(e.contains("js holds no name hello"), "{e}");
    // A repository that protects no names leaves them to its proxies.
    cli_ok(&s, "repo set js -s protect_names=false");
    assert_eq!(anon(&s, "/np/hello").status, 200);
}

/// A name an OCI proxy fetched first, as an npm proxy's: a hosted push
/// of a tag of the image is refused until the name is claimed, and the
/// proxy fetches it no more once it is published here.
#[test]
fn oci_names_a_proxy_saw_first() {
    let up = Server::start();
    up.mkrepo("hub --format oci -s visibility=public");
    let uw = up.mktoken("w --repos hub --write");
    Reg::of(&up, Some(&uw)).push_image("hub/library/hello", "1.0", b"hello upstream");
    let s = Server::start();
    s.mkrepo(&format!(
        "op --format oci -k proxy -s upstream=http://127.0.0.1:{}/hub -s visibility=public",
        up.serve_port
    ));
    s.mkrepo("mine --format oci");
    let w = s.mktoken("w --repos mine --write");
    let anon_reg = Reg::of(&s, None);
    let tag = "/v2/op/library/hello/manifests/1.0";
    assert_eq!(anon_reg.status(Method::GET, tag), 200);
    let reg = Reg::of(&s, Some(&w));
    let cfg = reg.blob("mine/library/hello", b"{}");
    let l = reg.blob("mine/library/hello", b"hello here");
    let m = image_manifest(&cfg, &[(&l, 10)], None);
    let (st, body) = reg.manifest("mine/library/hello", "x", OCI_M, &m);
    assert_eq!(st, 409, "{body}");
    assert!(
        body.contains("pkgpod name claim mine library/hello"),
        "{body}"
    );
    cli_ok(&s, "name claim mine library/hello");
    assert_eq!(reg.manifest("mine/library/hello", "x", OCI_M, &m).0, 201);
    assert_eq!(anon_reg.status(Method::GET, tag), 404);
}

/// A files repository replaces a file with other content where the
/// upload asks for it, for whoever may write (its default); one set to
/// never replaces none, and one set to admin none for a writer.
#[test]
fn files_replace_by_default_for_writers() {
    let s = Server::start();
    cli_ok(&s, "repo create docs --format files -s visibility=public");
    let w = cli_token(&s, "w --repos docs --write");
    let put = |path: &str, body: &str| {
        let r = reqwest::blocking::Client::new()
            .put(s.url(&format!("/docs/{path}")))
            .basic_auth("token", Some(&w))
            .body(body.to_string())
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    assert_eq!(put("a.txt", "hello").0, 201);
    let (st, body) = put("a.txt", "acme");
    assert_eq!(st, 409, "{body}");
    assert!(body.contains("upload with replace"), "{body}");
    assert_eq!(put("a.txt?replace=1", "acme").0, 201);
    assert_eq!(anon(&s, "/docs/a.txt").body, "acme");

    cli_ok(&s, "repo set docs -s replace=never");
    let (st, body) = put("a.txt?replace=1", "hello again");
    assert_eq!(st, 409, "{body}");
    assert!(body.contains("replace=never"), "{body}");
    cli_ok(&s, "repo set docs -s replace=admin");
    let (st, body) = put("a.txt?replace=1", "hello again");
    assert_eq!(st, 409, "{body}");
    assert!(body.contains("replace=admin"), "{body}");
    // A new file is no replacement.
    assert_eq!(put("b.txt", "new").0, 201);
}

/// Through a group: a hidden version leaves its packument, a
/// quarantined one's tarball is refused, a redacted file is gone, and a
/// proxy member's cooldown holds its new versions back, as at the
/// members' own addresses.
#[test]
fn withheld_through_a_group() {
    let fresh = pkgpod_base_now() - 3_600;
    let (port, _) = stub_upstream_at(|port| {
        let tgz = format!("http://127.0.0.1:{port}/remote/-/remote-2.0.0.tgz");
        let doc = json!({"name": "remote",
            "versions": {
                "1.0.0": {"name": "remote", "version": "1.0.0"},
                "2.0.0": {"name": "remote", "version": "2.0.0", "dist": {"tarball": tgz}}},
            "time": {"1.0.0": "2020-01-01T00:00:00.000Z",
                     "2.0.0": utc(fresh, "%Y-%m-%dT%H:%M:%S.000Z")},
            "dist-tags": {"latest": "2.0.0"}});
        vec![
            ("/remote".into(), doc.to_string().into_bytes()),
            (
                "/remote/-/remote-2.0.0.tgz".into(),
                b"remote 2.0.0".to_vec(),
            ),
        ]
    });
    let s = Server::start();
    cli_ok(&s, "repo create js --format npm -s visibility=public");
    let w = cli_token(&s, "w --repos js --write");
    npm_publish(&s, &w, "js", "hello", "1.0.0");
    npm_publish(&s, &w, "js", "hello", "2.0.0");
    cli_ok(
        &s,
        &format!(
            "repo create np --format npm -k proxy -s upstream=http://127.0.0.1:{port}/ \
             -s visibility=public -s cooldown_days=2"
        ),
    );
    cli_ok(
        &s,
        "repo create g --format npm -k group -s members=js,np -s visibility=public",
    );
    cli_ok(&s, "state set js hello@1.0.0 hidden");
    assert_eq!(npm_versions(&s, "g", "hello"), ["2.0.0"]);
    cli_ok(&s, "state set js hello@2.0.0 quarantined");
    assert_eq!(anon(&s, "/g/hello/-/hello-2.0.0.tgz").status, 403);
    assert_eq!(anon(&s, "/g/hello/-/hello-1.0.0.tgz").status, 200);
    let sha = sha_of(b"hello 1.0.0");
    cli_ok(&s, &format!("redaction create js sha256:{sha}"));
    assert_eq!(anon(&s, "/g/hello/-/hello-1.0.0.tgz").status, 410);

    assert_eq!(npm_versions(&s, "g", "remote"), ["1.0.0"]);
    assert_eq!(anon(&s, "/g/remote/-/remote-2.0.0.tgz").status, 403);
}

/// A tag an `immutable_tags` pattern matches is not moved by a push of
/// another manifest, nor deleted (409); another tag is moved. A
/// rollback by an admin of the repository moves it, its audit row
/// naming it; a writer's is refused (409), naming it.
#[test]
fn oci_immutable_tags() {
    let s = Server::start();
    s.mkrepo("img --format oci -s visibility=public -s immutable_tags=v*");
    let w = s.mktoken("w --repos img --write");
    let reg = Reg::of(&s, Some(&w));
    let (m1, _, _) = reg.push_image("img/app", "v1", b"hello layer");
    reg.push_image("img/app", "latest", b"hello layer");
    let cfg = reg.blob("img/app", b"{}");
    let l2 = reg.blob("img/app", b"acme layer");
    let m2 = image_manifest(&cfg, &[(&l2, 10)], None);
    let (st, body) = reg.manifest("img/app", "v1", OCI_M, &m2);
    assert_eq!(st, 409, "{body}");
    assert!(body.contains("immutable"), "{body}");
    // The same manifest again moves nothing.
    assert_eq!(reg.manifest("img/app", "v1", OCI_M, &m1).0, 201);
    assert_eq!(reg.manifest("img/app", "latest", OCI_M, &m2).0, 201);
    let st = reg.status(Method::DELETE, "/v2/img/app/manifests/v1");
    assert_eq!(st, 409);
    assert_eq!(
        reg.status(Method::DELETE, "/v2/img/app/manifests/latest"),
        202
    );
    // A writer's rollback that would move it is refused, naming it; an
    // admin's may move it: its audit row names the tags moved.
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/repos/img/rollback?apply=1", s.api))
        .bearer_auth(&w)
        .json(&json!({"version": "1"}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 409);
    let said = r.text().unwrap();
    assert!(
        said.contains("moves immutable tags of img (immutable_tags): app:v1"),
        "{said}"
    );
    assert!(
        said.contains("only an admin of img rolls them back"),
        "{said}"
    );
    cli_ok(&s, "rollback img 1 -y");
    let moved = "rollback to version 1 (moves immutable tags app:v1)";
    let rows = audited_rows(&s, "img", "change");
    assert!(rows.iter().any(|r| r == moved), "{rows:?}");
    assert_eq!(reg.status(Method::GET, "/v2/img/app/manifests/v1"), 404);
}

/// A state set where publishing the repository again fails stays set:
/// the answer says the publish failed, in words that name nothing of
/// the server, and how to finish it; a republish then leaves the
/// version out of apt's Packages.
#[test]
fn state_set_stays_when_its_republish_fails() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    repo(&s, "ppa -s visibility=public");
    let dist = [
        "op",
        "ppa",
        "dist-set",
        "name=noble",
        "components=main",
        "-y",
    ];
    s.cli(&dist).unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    for v in ["1.0", "2.0"] {
        let d = build_deb(&debs, "hello", v, "all", "xz", "");
        s.cli(&["upload", "ppa", d.to_str().unwrap()]).unwrap();
    }
    let packages = || anon(&s, "/ppa/dists/noble/main/binary-all/Packages").body;
    no_versions(&s);
    let v = s.json(&["state", "set", "ppa", "hello@1.0", "hidden"]);
    let said = (&v["changed"], &v["published"]);
    assert_eq!(said, (&json!(true), &Value::Null), "{v}");
    let failed = v["republish_failed"].as_str().unwrap_or("");
    let first = "hello 1.0 is hidden, but ppa was not published again";
    assert!(failed.starts_with(first), "{v}");
    assert!(failed.ends_with("(pkgpod repo republish ppa)"), "{v}");
    assert!(!failed.contains(NO_VERSIONS), "{v}");
    let listed = s.json(&["state", "list", "ppa"]);
    assert_eq!(listed[0]["state"], "hidden", "{listed}");
    assert!(packages().contains("Version: 1.0\n"));
    versions_again(&s);
    cli_ok(&s, "repo republish ppa");
    let pk = packages();
    assert!(
        !pk.contains("Version: 1.0\n") && pk.contains("Version: 2.0\n"),
        "{pk}"
    );
}

/// A proxy's version hidden and held back by its cooldown, made
/// available where opening its cooldown fails: its state is gone as
/// the answer says, with what failed in words that name nothing of the
/// server and how to finish it, and the audit has it; made available
/// again, it is opened early.
#[test]
fn state_available_says_when_opening_its_cooldown_fails() {
    let fresh = pkgpod_base_now() - 86_400;
    let (port, _) = stub_upstream_at(|port| {
        let mut versions = serde_json::Map::new();
        let mut files = Vec::new();
        for v in ["1.0.0", "2.0.0"] {
            let tgz = format!("http://127.0.0.1:{port}/hello/-/hello-{v}.tgz");
            versions.insert(
                v.into(),
                json!({"name": "hello", "version": v, "dist": {"tarball": tgz}}),
            );
            let body = format!("hello {v}").into_bytes();
            files.push((format!("/hello/-/hello-{v}.tgz"), body));
        }
        let doc = json!({
            "name": "hello",
            "versions": versions,
            "time": {
                "1.0.0": "2020-01-01T00:00:00.000Z",
                "2.0.0": utc(fresh, "%Y-%m-%dT%H:%M:%S.000Z"),
            },
            "dist-tags": {"latest": "2.0.0"},
        });
        files.push(("/hello".into(), doc.to_string().into_bytes()));
        files
    });
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create np --format npm -k proxy -s upstream=http://127.0.0.1:{port}/ \
             -s visibility=public -s cooldown_days=30"
        ),
    );
    assert_eq!(npm_versions(&s, "np", "hello"), ["1.0.0"]);
    cli_ok(&s, "state set np hello@2.0.0 hidden");
    sql(
        &s,
        "CREATE TRIGGER no_open BEFORE UPDATE ON first_seen
         BEGIN SELECT RAISE(ABORT, 'the disk at /srv/data is on fire'); END",
    );
    let v = s.json(&["state", "set", "np", "hello@2.0.0", "available"]);
    let said = (&v["state"], &v["changed"], &v["opened_early"]);
    assert_eq!(
        said,
        (&json!("available"), &json!(true), &json!(false)),
        "{v}"
    );
    let failed = v["open_failed"].as_str().unwrap_or("");
    let first = "hello 2.0.0 is available, but its cooldown was not opened (";
    assert!(failed.starts_with(first), "{v}");
    assert!(failed.ends_with("): make it available again"), "{v}");
    assert!(!failed.contains("/srv/data"), "{v}");
    assert_eq!(s.json(&["state", "list", "np"]), json!([]));
    let rows = audited_rows(&s, "np", "state");
    assert!(
        rows.iter().any(|r| r == "hello 2.0.0 available"),
        "{rows:?}"
    );
    assert_eq!(npm_versions(&s, "np", "hello"), ["1.0.0"]);
    sql(&s, "DROP TRIGGER no_open");
    let out = cli_ok(&s, "state set np hello@2.0.0 available");
    assert!(out.contains("(opened before its cooldown ended)"), "{out}");
    assert_eq!(npm_versions(&s, "np", "hello"), ["1.0.0", "2.0.0"]);
}

/// A promotion takes nothing its source does not serve: a .deb
/// redacted there and one of a version quarantined there are refused
/// (409), each named, and nothing is promoted. A hotfix that pulls
/// dependencies from it takes the newest version available there, not
/// a newer one quarantined.
#[test]
fn promote_refuses_what_its_source_does_not_serve() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    for r in ["testing", "stable"] {
        s.mkrepo(&format!("{r} --format deb -s sign=false"));
        let dist = ["op", r, "dist-set", "name=noble", "components=main"];
        s.cli(&[&dist[..], &["architectures=amd64", "-y"]].concat())
            .unwrap();
    }
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let up = |repo: &str, name: &str, version: &str, extra: &str| {
        let p = build_deb(&debs, name, version, "amd64", "xz", extra);
        s.cli(&["upload", repo, p.to_str().unwrap()]).unwrap();
        p
    };
    let hello = up("testing", "hello", "1.0", "");
    up("testing", "tool", "1.0", "");
    up("testing", "app", "1.0", "Depends: libfoo (>= 1)\n");
    up("testing", "libfoo", "1.0", "");
    up("testing", "libfoo", "2.0", "");
    let sha = pkgpod_deb::hash::hash_bytes(&std::fs::read(&hello).unwrap()).sha256;
    let redact = ["redaction", "create", "testing", &format!("sha256:{sha}")];
    s.cli(&[&redact[..], &["--reason", "holds a key"]].concat())
        .unwrap();
    for pv in ["tool@1.0", "libfoo@2.0"] {
        cli_ok(&s, &format!("state set testing {pv} quarantined"));
    }
    let at = |p: &str| format!("dists/noble/main/{p}_amd64.deb");
    let (h, t) = (at("hello_1.0"), at("tool_1.0"));
    let n = |s: &Server| s.json(&["versions", "stable"]).as_array().unwrap().len();
    let before = n(&s);
    let err = s
        .cli(&["promote", "testing", "stable", &h, &t, "-y"])
        .unwrap_err();
    let said = format!(
        "testing does not serve what this copies: {h} (redacted), {t} (tool 1.0 is quarantined)"
    );
    assert!(err.contains(&said), "{err}");
    assert_eq!(n(&s), before);

    // A hotfix with its dependencies: libfoo 1.0, not 2.0.
    up("stable", "base", "1.0", "");
    cli_ok(&s, "label set stable prod");
    let out = cli_ok(
        &s,
        &format!(
            "hotfix stable --on prod --as prod-fix1 --from testing {} --with-deps -y",
            at("app_1.0")
        ),
    );
    assert!(out.contains("1 dependency pulled: libfoo 1.0"), "{out}");
    let listed = cli_ok(&s, "ls stable dists/noble/main -v prod-fix1");
    assert!(
        listed.contains("libfoo_1.0_amd64.deb") && !listed.contains("libfoo_2.0"),
        "{listed}"
    );
}

/// A name a hosted registry has by a promotion (from one that protects
/// no names) is published there once a client uploads a version of it:
/// npm's proxies fetch it no more.
#[test]
fn names_an_upload_publishes_a_promoted_name() {
    let s = Server::start();
    cli_ok(&s, "repo create dev --format npm -s protect_names=false");
    cli_ok(&s, "repo create js --format npm");
    let w = cli_token(&s, "w --repos dev,js --write");
    npm_publish(&s, &w, "dev", "hello", "1.0.0");
    cli_ok(&s, "promote dev js hello -y");
    cli_ok(
        &s,
        "repo create np --format npm -k proxy -s upstream=http://127.0.0.1:9/ -s visibility=public",
    );
    assert_ne!(
        anon(&s, "/np/hello").h("x-pkgpod-why").as_deref(),
        Some("published here")
    );
    npm_publish(&s, &w, "js", "hello", "2.0.0");
    let r = anon(&s, "/np/hello");
    assert_eq!(r.status, 404, "{}", r.body);
    assert_eq!(r.h("x-pkgpod-why").as_deref(), Some("published here"));
}
