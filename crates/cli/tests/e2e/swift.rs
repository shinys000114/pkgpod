// SPDX-License-Identifier: AGPL-3.0-only

//! Swift package registries, with swiftpm.

use std::process::{Command, Stdio};

use pkgpod_deb::testutil::have;

use crate::common::*;
use crate::formats::{outcome, repo_token, tls_listener, write_files, zip_of};

const SWIFT_IMAGE: &str = "pkgpod-e2e/swift:6.1";

/// The Swift image (swift:6.1 with zip, which publishing needs), built
/// when missing. CI builds it beforehand, in its "Helper images" step:
/// the two Dockerfiles must stay alike.
fn swift_image() -> bool {
    if !have("docker") || images_here(&["swift:6.1"]).is_empty() {
        return false;
    }
    if !image_here(SWIFT_IMAGE) {
        let mut c = Command::new("docker")
            .args(["build", "-q", "-t", SWIFT_IMAGE, "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        use std::io::Write;
        c.stdin
            .take()
            .unwrap()
            .write_all(b"FROM swift:6.1\nRUN apt-get update -qq && apt-get install -y -qq zip unzip >/dev/null && rm -rf /var/lib/apt/lists/*\n")
            .unwrap();
        assert!(c.wait().unwrap().success(), "building {SWIFT_IMAGE}");
    }
    true
}

#[test]
fn swift_registry_with_swiftpm() {
    if !swift_image() {
        return;
    }
    let mut s = Server::start();
    let work = s.dir.path().join("swift");
    std::fs::create_dir_all(&work).unwrap();
    // https, as SwiftPM wants: a listener with a certificate for 127.0.0.1.
    let port = tls_listener(&mut s, &work, "127.0.0.1");
    let tok = repo_token(&s, "sw --format swift");
    let url = format!("https://127.0.0.1:{port}/sw/");
    // In the container as root (the CA into its store), /work read-only:
    // the registry set, logged in, unsigned packages allowed.
    let swift = |registry: &str, token: &str, script: &str| {
        let login = if token.is_empty() {
            String::new()
        } else {
            format!(
                "swift package-registry login {registry} --token {token} --no-confirm >/dev/null; "
            )
        };
        let full = format!(
            "set -e; cp /work/ca.pem /usr/local/share/ca-certificates/pkgpod.crt && update-ca-certificates >/dev/null 2>&1; \
             swift package-registry set --global {registry} >/dev/null; \
             {login}\
             sed -i 's/\"version\" : 1/\"security\" : {{ \"default\" : {{ \"signing\" : {{ \"onUnsigned\" : \"silentAllow\" }} }} }},\\n  \"version\" : 1/' ~/.swiftpm/configuration/registries.json; \
             {script}"
        );
        let run = || {
            let mut c = Command::new("docker");
            c.args(["run", "--rm", "--network", "host", "--entrypoint", "sh"])
                .arg("-v")
                .arg(format!("{}:/work:ro", work.display()))
                .args([SWIFT_IMAGE, "-c", &full]);
            let o = c.output().unwrap();
            (o.status.code(), outcome(o))
        };
        // The Swift toolchain itself sometimes crashes on a loaded machine
        // (SIGSEGV in libcrypto as URLSession lets go of its connections;
        // the runtime's report, on stderr or where a step sends it, names
        // the swift binary). Such a step is run once more, saying so; a
        // second crash fails the test, so that a step meant to be refused
        // cannot pass by crashing. A publish that crashed after its upload
        // is refused the second time as already published, which fails
        // the test too.
        let crashed = |(code, (_, out)): &(Option<i32>, (bool, String))| {
            *code == Some(139) && out.contains("*** Signal 11:") && out.contains("/usr/bin/swift")
        };
        let mut o = run();
        if crashed(&o) {
            eprintln!(
                "the Swift toolchain crashed; running the step again:\n{}",
                o.1.1
            );
            o = run();
            assert!(
                !crashed(&o),
                "the Swift toolchain crashed again:\n{}",
                o.1.1
            );
        }
        o.1
    };
    let publish = |ver: &str, text: &str| {
        let script = format!(
            "mkdir -p /tmp/G/Sources/Greeting && cd /tmp/G && \
             printf '// swift-tools-version:5.9\\nimport PackageDescription\\nlet package = Package(name: \"Greeting\", products: [.library(name: \"Greeting\", targets: [\"Greeting\"])], targets: [.target(name: \"Greeting\")])\\n' > Package.swift && \
             printf 'public func greet() -> String {{ \"{text}\" }}\\n' > Sources/Greeting/G.swift && \
             head -c 6000000 /dev/urandom > blob.bin && \
             mkdir -p /tmp/scratch && printf '{{\"description\": \"Greetings\", \"repositoryURLs\": [\"https://git.example.invalid/team/Greeting.git\"]}}' > /tmp/meta.json && \
             swift package-registry publish team.Greeting {ver} --url {url} --metadata-path /tmp/meta.json --scratch-directory /tmp/scratch"
        );
        swift(&url, &tok, &script)
    };
    let (ok, out) = publish("1.0.0", "hello 1.0.0");
    assert!(ok && out.contains("successfully published"), "{out}");
    s.cli(&["label", "set", "sw", "first"]).unwrap();
    let (ok, out) = publish("1.1.0", "hello 1.1.0");
    assert!(ok && out.contains("successfully published"), "{out}");
    // An app that depends on it by id: built and run; or just resolved.
    let app = |registry: &str, token: &str, then: &str| {
        let script = format!(
            "mkdir -p /tmp/A/Sources/App && cd /tmp/A && \
             printf '// swift-tools-version:5.9\\nimport PackageDescription\\nlet package = Package(name: \"App\", dependencies: [.package(id: \"team.Greeting\", from: \"1.0.0\")], targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Greeting\", package: \"team.Greeting\")])])\\n' > Package.swift && \
             printf 'import Greeting\\nprint(greet())\\n' > Sources/App/main.swift && {then}"
        );
        swift(registry, token, &script)
    };
    let (ok, out) = app(&url, &tok, "swift run -q App 2>&1");
    assert!(ok && out.contains("hello 1.1.0"), "{out}");
    // A label's registry: the release it had.
    let resolve =
        "swift package resolve >/dev/null && grep -o '\"version\" : \"[0-9.]*\"' Package.resolved";
    let (ok, out) = app(&format!("{url}@first/"), &tok, resolve);
    assert!(ok && out.contains("\"version\" : \"1.0.0\""), "{out}");
    // Without a token: refused.
    let (ok, out) = app(&url, "", resolve);
    assert!(!ok, "{out}");
    // Identifiers by the repository URL the metadata named.
    let c = reqwest::blocking::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let ids = format!("{url}identifiers?url=https://git.example.invalid/team/Greeting");
    let r = c.get(ids).bearer_auth(&tok);
    let r = r.header("Accept", "application/vnd.swift.registry.v1+json");
    let r = r.send().unwrap();
    assert_eq!(r.headers()["content-version"], "1");
    assert!(r.text().unwrap().contains("team.Greeting"));
    // A release is published once.
    let (ok, out) = publish("1.1.0", "changed");
    assert!(!ok && out.contains("already exists"), "{out}");
    // Removed: the older one; after a restart, the same.
    s.cli(&["rm", "sw", "team/greeting/1.1.0.zip", "-y"])
        .unwrap();
    s.restart();
    s.wait_listening(port, Some("tls"));
    let (ok, out) = app(&url, &tok, resolve);
    assert!(ok && out.contains("\"version\" : \"1.0.0\""), "{out}");
}

/// The server's own failure is told in words that name nothing of the
/// server: a publish the database does not record answers 500 "internal
/// error". A source archive that is no zip is the client's error, told
/// why.
#[test]
fn swift_error_bodies_name_no_path() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "sw --format swift");
    let work = s.dir.path().join("swiftfail");
    let manifest = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeting\")\n";
    write_files(&work, &[("G/Package.swift", manifest)]);
    let zip = zip_of(&work, &["G"]);
    let publish = |data: Vec<u8>| {
        let part = reqwest::blocking::multipart::Part::bytes(data).file_name("g.zip");
        let form = reqwest::blocking::multipart::Form::new().part("source-archive", part);
        let r = reqwest::blocking::Client::new().put(s.url("/sw/team/Greeting/1.0.0"));
        let r = r.bearer_auth(&tok).multipart(form).send().unwrap();
        let st = r.status().as_u16();
        let body: serde_json::Value = r.json().unwrap();
        (st, body["detail"].as_str().unwrap().to_string())
    };
    let (st, why) = publish(b"hello, not a zip".to_vec());
    assert!(st == 422 && why != "internal error", "{st} {why}");
    no_versions(&s);
    assert_eq!(publish(zip), (500, "internal error".into()));
}

/// A release's version keeps its case, scope and name are in any case.
/// Releases of the same bytes each count their own downloads; one
/// suffix is a release's (.zip.zip is none's); identifiers need a URL;
/// a Swift version without its own manifest is sent to Package.swift
/// (303); a publish's Location is the release as kept.
#[test]
fn swift_release_paths_versions_and_downloads() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "sw --format swift");
    let work = s.dir.path().join("swiftbug");
    let manifest = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeting\")\n";
    let files = [
        ("G/Package.swift", manifest),
        ("G/Package@swift-5.8.swift", "// 5.8\n"),
    ];
    write_files(&work, &files);
    let zip = zip_of(&work, &["G"]);
    // One release added by the CLI, the others published as SwiftPM does.
    let file = s.dir.path().join("g.zip");
    std::fs::write(&file, &zip).unwrap();
    let upload = ["upload", "sw", file.to_str().unwrap(), "-s", "scope=team"];
    let set = ["-s", "name=Greeting", "-s", "version=2.0.0-Beta1"];
    s.cli(&[&upload[..], &set].concat()).unwrap();
    let no_redirects = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let publish = |path: &str| {
        let part = reqwest::blocking::multipart::Part::bytes(zip.clone()).file_name("g.zip");
        let form = reqwest::blocking::multipart::Form::new().part("source-archive", part);
        let r = no_redirects.put(s.url(path)).bearer_auth(&tok);
        let r = r.multipart(form).send().unwrap();
        let at = r.headers().get("location");
        (
            r.status().as_u16(),
            at.map(|l| l.to_str().unwrap().to_string()),
        )
    };
    let ask = |c: &reqwest::blocking::Client, p: &str| {
        let r = c.get(s.url(p)).bearer_auth(&tok).send().unwrap();
        let at = r.headers().get("location");
        let at = at.map(|l| l.to_str().unwrap().to_string());
        (r.status().as_u16(), at, r.text().unwrap())
    };
    let follows = reqwest::blocking::Client::new();
    let get = |p: &str| ask(&follows, p);
    assert_eq!(publish("/sw/team/Greeting/1.0.0-RC1").0, 201);
    let (st, _, list) = get("/sw/team/greeting");
    assert_eq!(st, 200);
    let both = list.contains("\"1.0.0-RC1\"") && list.contains("\"2.0.0-Beta1\"");
    assert!(both, "{list}");
    // Scope and name in any case; the version as it is spelt.
    for p in [
        "/sw/team/greeting/2.0.0-Beta1",
        "/sw/TEAM/Greeting/2.0.0-Beta1.zip",
        "/sw/team/greeting/1.0.0-RC1.json",
        "/sw/team/greeting/1.0.0-RC1/Package.swift",
    ] {
        assert_eq!(get(p).0, 200, "{p}");
    }
    assert_eq!(get("/sw/team/greeting/2.0.0-beta1").0, 404);

    assert_eq!(publish("/sw/team/Greeting/1.0.0").0, 201);
    let (st, at) = publish("/sw/team/Greeting/%201.1.0");
    assert_eq!(st, 201);
    assert!(at.unwrap().ends_with("/sw/team/Greeting/1.1.0"));
    let get = |p: &str| ask(&no_redirects, p);
    // The same bytes in both: each release counts its own.
    for p in [
        "/sw/team/greeting/1.1.0.zip",
        "/sw/team/greeting/1.1.0.zip",
        "/sw/team/greeting/1.0.0.zip",
    ] {
        assert_eq!(get(p).0, 200, "{p}");
    }
    let d = s.json(&["downloads", "sw"]);
    let n = |v: &str| {
        let rows = d["packages"].as_array().unwrap();
        let row = rows.iter().find(|p| p["version"] == v);
        row.map(|p| p["n"].as_i64().unwrap())
    };
    assert_eq!((n("1.1.0"), n("1.0.0")), (Some(2), Some(1)), "{d}");
    for (p, want) in [
        ("/sw/team/greeting/1.0.0.zip.zip", 404),
        ("/sw/team/greeting/1.0.0.json.json", 404),
        ("/sw/team/greeting/1.0.0.json", 200),
        ("/sw/identifiers", 400),
        ("/sw/identifiers?url=", 400),
        ("/sw/identifiers?url=.git", 400),
    ] {
        assert_eq!(get(p).0, want, "{p}");
    }
    let (st, _, text) = get("/sw/team/greeting/1.0.0/Package.swift?swift-version=5.8");
    assert_eq!((st, text.as_str()), (200, "// 5.8\n"));
    let (st, at, _) = get("/sw/team/greeting/1.0.0/Package.swift?swift-version=9.9");
    assert_eq!(st, 303);
    let at = at.unwrap_or_default();
    assert!(
        at.ends_with("/sw/team/greeting/1.0.0/Package.swift"),
        "{at}"
    );
}

/// A publish held for review is answered 202 with the held change's
/// path as its Location, as SE-0292 asks of a 202.
#[test]
fn swift_publish_held_for_review_says_where() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "sw --format swift");
    crate::held::hold_uploads(&s, "sw");
    let work = s.dir.path().join("swiftheld");
    let manifest = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeting\")\n";
    write_files(&work, &[("G/Package.swift", manifest)]);
    let zip = zip_of(&work, &["G"]);
    let part = reqwest::blocking::multipart::Part::bytes(zip).file_name("g.zip");
    let form = reqwest::blocking::multipart::Form::new().part("source-archive", part);
    let r = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .put(s.url("/sw/team/Greeting/1.0.0"))
        .bearer_auth(&tok)
        .multipart(form)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 202);
    let at = r
        .headers()
        .get("location")
        .map(|l| l.to_str().unwrap().to_string());
    let id = crate::held::held_id(&s, "sw");
    assert_eq!(at, Some(format!("/r/sw/held/{id}")));
}
