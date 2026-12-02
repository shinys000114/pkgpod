// SPDX-License-Identifier: AGPL-3.0-only

//! Swift package registries, with swiftpm.

use std::process::{Command, Stdio};

use pkgpod_deb::testutil::have;

use crate::common::*;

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
    let (cert, key) = (work.join("ca.pem"), work.join("key.pem"));
    let o = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        ])
        .args([
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ])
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
    s.cli(&["repo", "create", "sw", "-f", "swift"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "sw", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let url = format!("https://127.0.0.1:{port}/sw/");
    // In the container as root (the CA into its store), /work read-only:
    // the registry set, logged in, unsigned packages allowed.
    let swift = |registry: &str, token: &str, script: &str| {
        let full = format!(
            "set -e; cp /work/ca.pem /usr/local/share/ca-certificates/pkgpod.crt && update-ca-certificates >/dev/null 2>&1; \
             swift package-registry set --global {registry} >/dev/null; \
             {login}\
             sed -i 's/\"version\" : 1/\"security\" : {{ \"default\" : {{ \"signing\" : {{ \"onUnsigned\" : \"silentAllow\" }} }} }},\\n  \"version\" : 1/' ~/.swiftpm/configuration/registries.json; \
             {script}",
            login = if token.is_empty() {
                String::new()
            } else {
                format!(
                    "swift package-registry login {registry} --token {token} --no-confirm >/dev/null; "
                )
            }
        );
        let run = || {
            Command::new("docker")
                .args(["run", "--rm", "--network", "host", "--entrypoint", "sh"])
                .arg("-v")
                .arg(format!("{}:/work:ro", work.display()))
                .arg(SWIFT_IMAGE)
                .arg("-c")
                .arg(&full)
                .output()
                .unwrap()
        };
        let text = |o: &std::process::Output| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        };
        // The Swift toolchain itself sometimes crashes on a loaded machine
        // (SIGSEGV in libcrypto as URLSession lets go of its connections;
        // the runtime's report, on stderr or where a step sends it, names
        // the swift binary). Such a step is run once more, saying so; a
        // second crash fails the test, so that a step meant to be refused
        // cannot pass by crashing. A publish that crashed after its upload
        // is refused the second time as already published, which fails
        // the test too.
        let crashed = |o: &std::process::Output| {
            let out = text(o);
            o.status.code() == Some(139)
                && out.contains("*** Signal 11:")
                && out.contains("/usr/bin/swift")
        };
        let mut o = run();
        if crashed(&o) {
            eprintln!(
                "the Swift toolchain crashed; running the step again:\n{}",
                text(&o)
            );
            o = run();
            assert!(
                !crashed(&o),
                "the Swift toolchain crashed again:\n{}",
                text(&o)
            );
        }
        (o.status.success(), text(&o))
    };
    let publish = |ver: &str, text: &str| {
        swift(
            &url,
            &tok,
            &format!(
                "mkdir -p /tmp/G/Sources/Greeting && cd /tmp/G && \
                 printf '// swift-tools-version:5.9\\nimport PackageDescription\\nlet package = Package(name: \"Greeting\", products: [.library(name: \"Greeting\", targets: [\"Greeting\"])], targets: [.target(name: \"Greeting\")])\\n' > Package.swift && \
                 printf 'public func greet() -> String {{ \"{text}\" }}\\n' > Sources/Greeting/G.swift && \
                 head -c 6000000 /dev/urandom > blob.bin && \
                 mkdir -p /tmp/scratch && printf '{{\"description\": \"Greetings\", \"repositoryURLs\": [\"https://git.example.invalid/team/Greeting.git\"]}}' > /tmp/meta.json && \
                 swift package-registry publish team.Greeting {ver} --url {url} --metadata-path /tmp/meta.json --scratch-directory /tmp/scratch"
            ),
        )
    };
    let (ok, out) = publish("1.0.0", "hello 1.0.0");
    assert!(ok && out.contains("successfully published"), "{out}");
    s.cli(&["label", "sw", "first"]).unwrap();
    let (ok, out) = publish("1.1.0", "hello 1.1.0");
    assert!(ok && out.contains("successfully published"), "{out}");
    // An app that depends on it by id: built and run; or just resolved.
    let app = |registry: &str, token: &str, then: &str| {
        swift(
            registry,
            token,
            &format!(
                "mkdir -p /tmp/A/Sources/App && cd /tmp/A && \
                 printf '// swift-tools-version:5.9\\nimport PackageDescription\\nlet package = Package(name: \"App\", dependencies: [.package(id: \"team.Greeting\", from: \"1.0.0\")], targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Greeting\", package: \"team.Greeting\")])])\\n' > Package.swift && \
                 printf 'import Greeting\\nprint(greet())\\n' > Sources/App/main.swift && {then}"
            ),
        )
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
    let r = c
        .get(format!(
            "{url}identifiers?url=https://git.example.invalid/team/Greeting"
        ))
        .bearer_auth(&tok)
        .header("Accept", "application/vnd.swift.registry.v1+json")
        .send()
        .unwrap();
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

#[test]
fn swift_release_versions_keep_their_case() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "sw", "-f", "swift"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "sw", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("swiftcase");
    std::fs::create_dir_all(work.join("G")).unwrap();
    std::fs::write(
        work.join("G/Package.swift"),
        "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeting\")\n",
    )
    .unwrap();
    let zip = work.join("g.zip");
    let ok = Command::new("zip")
        .arg("-qr")
        .arg(&zip)
        .arg("G")
        .current_dir(&work)
        .status()
        .unwrap();
    assert!(ok.success());
    // One release added by the CLI, one published as SwiftPM does.
    s.cli(&[
        "upload",
        "sw",
        zip.to_str().unwrap(),
        "-s",
        "scope=team",
        "-s",
        "name=Greeting",
        "-s",
        "version=2.0.0-Beta1",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    let form = reqwest::blocking::multipart::Form::new().part(
        "source-archive",
        reqwest::blocking::multipart::Part::bytes(std::fs::read(&zip).unwrap()).file_name("g.zip"),
    );
    let r = c
        .put(s.url("/sw/team/Greeting/1.0.0-RC1"))
        .bearer_auth(&tok)
        .multipart(form)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let get = |p: &str| {
        let r = c.get(s.url(p)).bearer_auth(&tok).send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, list) = get("/sw/team/greeting");
    assert_eq!(st, 200);
    assert!(
        list.contains("\"1.0.0-RC1\"") && list.contains("\"2.0.0-Beta1\""),
        "{list}"
    );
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
}

/// Releases of the same bytes each count their own downloads; one
/// suffix is a release's (.zip.zip is none's); identifiers need a URL;
/// a Swift version without its own manifest is sent to Package.swift
/// (303); a publish's Location is the release as kept.
#[test]
fn swift_bug_downloads_suffixes_identifiers_manifests_location() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "sw", "-f", "swift"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "sw", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("swiftbug");
    std::fs::create_dir_all(work.join("G")).unwrap();
    std::fs::write(
        work.join("G/Package.swift"),
        "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeting\")\n",
    )
    .unwrap();
    std::fs::write(work.join("G/Package@swift-5.8.swift"), "// 5.8\n").unwrap();
    let zip = work.join("g.zip");
    let ok = Command::new("zip")
        .arg("-qr")
        .arg(&zip)
        .arg("G")
        .current_dir(&work)
        .status()
        .unwrap();
    assert!(ok.success());
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let publish = |path: &str| {
        let form = reqwest::blocking::multipart::Form::new().part(
            "source-archive",
            reqwest::blocking::multipart::Part::bytes(std::fs::read(&zip).unwrap())
                .file_name("g.zip"),
        );
        let r = c
            .put(s.url(path))
            .bearer_auth(&tok)
            .multipart(form)
            .send()
            .unwrap();
        let at = r
            .headers()
            .get("location")
            .map(|l| l.to_str().unwrap().to_string());
        (r.status().as_u16(), at)
    };
    let get = |p: &str| {
        let r = c.get(s.url(p)).bearer_auth(&tok).send().unwrap();
        let at = r
            .headers()
            .get("location")
            .map(|l| l.to_str().unwrap().to_string());
        (r.status().as_u16(), at, r.text().unwrap())
    };
    assert_eq!(publish("/sw/team/Greeting/1.0.0").0, 201);
    let (st, at) = publish("/sw/team/Greeting/%201.1.0");
    assert_eq!(st, 201);
    assert!(at.unwrap().ends_with("/sw/team/Greeting/1.1.0"));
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
        d["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["version"] == v)
            .map(|p| p["n"].as_i64().unwrap())
    };
    assert_eq!((n("1.1.0"), n("1.0.0")), (Some(2), Some(1)), "{d}");
    for p in [
        "/sw/team/greeting/1.0.0.zip.zip",
        "/sw/team/greeting/1.0.0.json.json",
    ] {
        assert_eq!(get(p).0, 404, "{p}");
    }
    assert_eq!(get("/sw/team/greeting/1.0.0.json").0, 200);
    for p in [
        "/sw/identifiers",
        "/sw/identifiers?url=",
        "/sw/identifiers?url=.git",
    ] {
        assert_eq!(get(p).0, 400, "{p}");
    }
    let (st, _, text) = get("/sw/team/greeting/1.0.0/Package.swift?swift-version=5.8");
    assert_eq!((st, text.as_str()), (200, "// 5.8\n"));
    let (st, at, _) = get("/sw/team/greeting/1.0.0/Package.swift?swift-version=9.9");
    assert_eq!(st, 303);
    assert!(
        at.as_deref()
            .unwrap()
            .ends_with("/sw/team/greeting/1.0.0/Package.swift"),
        "{at:?}"
    );
}
