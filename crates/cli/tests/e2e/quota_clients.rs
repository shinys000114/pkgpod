// SPDX-License-Identifier: AGPL-3.0-only

//! Lane e (P10c): the 507 of a repository past a quota that refuses,
//! as the publishing clients 10b did not try see it (gem, dotnet nuget,
//! mvn, conan, dart pub and ansible-galaxy, each in its image): each
//! fails without asking again for ever, and nothing is published. How
//! many times each asked is printed. Lane c (P10e): conan, dart pub and
//! ansible-galaxy show the server's words, asked once (conan, once for
//! each file). twine is not here (no image holds
//! it, nothing is fetched): quota.rs sends what it sends.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::common::*;
use crate::formats::{repo, token, write_files};

const RUBY: &str = "ruby:3.4-slim";
const DOTNET: &str = "mcr.microsoft.com/dotnet/sdk:10.0";
const MAVEN: &str = "maven:3.9-eclipse-temurin-21";
const CONAN: &str = "pkgpod-e2e/conan:2.34.0";
const DART: &str = "dart:stable";
const ANSIBLE: &str = "alpine/ansible:2.21.0";

/// The longest a client may take to give up.
const GIVE_UP: Duration = Duration::from_secs(300);

/// A server with repository `spec` (its name first) past its 1 MiB
/// quota that refuses (its measure made 2 MiB: what a client does with
/// the refusal is what these tests are about), a token "ci" that writes
/// there, and a server admin's token (for the metrics).
fn full_repo(spec: &str) -> (Server, String, String) {
    let s = Server::start();
    repo(&s, spec);
    let name = spec.split_whitespace().next().unwrap();
    let tok = token(&s, "ci", name, true);
    cli_ok(
        &s,
        &format!("repo set {name} quota_mib=1 quota_refuse=true"),
    );
    cli_ok(&s, &format!("repo usage {name} --measure"));
    sql(
        &s,
        &format!(
            "UPDATE repo_usage SET bytes = 2097152 \
             WHERE repo = (SELECT id FROM repos WHERE name = '{name}')"
        ),
    );
    let usage = s.json(&["repo", "usage", name]);
    assert_eq!(usage["level"], "over", "{usage}");
    let admin = admin_token_of(&s, "admin", &admin_password(&s));
    (s, tok, admin)
}

/// The quota refusals of `repo` the server counted (its metric).
fn refusals(s: &Server, admin: &str, repo: &str) -> u64 {
    let text = reqwest::blocking::Client::new()
        .get(format!("{}/metrics", s.api))
        .bearer_auth(admin)
        .send()
        .unwrap()
        .text()
        .unwrap();
    let line = format!("pkgpod_repo_quota_refusals_total{{repo=\"{repo}\"}} ");
    text.lines()
        .find_map(|l| l.strip_prefix(&line))
        .map_or(0, |n| n.trim().parse().unwrap())
}

/// `script` run by sh in `image` on the host's network, with `work` at
/// /work, as the user running the tests (HOME=/tmp), or as root when
/// `root` (with the volumes `volumes`; what it made in /work given back
/// after), for at most [`GIVE_UP`]: a client still asking then is
/// stopped and fails the test. Whether it succeeded, what it said, how
/// long it took.
fn client(
    image: &str,
    work: &Path,
    root: bool,
    volumes: &[&str],
    script: &str,
) -> (bool, String, Duration) {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let name = format!(
        "pkgpod-e2e-quota-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let (uid, gid) = (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    let mut c = Command::new("docker");
    c.args(["run", "--rm", "--name", &name, "--network", "host"])
        .args(["--entrypoint", "sh", "-w", "/work", "-v"])
        .arg(format!("{}:/work", work.display()));
    for v in volumes {
        c.args(["-v", v]);
    }
    let script = if root {
        format!("{script}; s=$?; chown -R {uid}:{gid} /work; exit $s")
    } else {
        c.args(["-u", &format!("{uid}:{gid}"), "-e", "HOME=/tmp"]);
        script.to_string()
    };
    c.arg(image).arg("-c").arg(script);
    let t = Instant::now();
    match run_within(c, GIVE_UP) {
        Ok((ok, out)) => (ok, out, t.elapsed()),
        Err(e) => {
            let _ = Command::new("docker").args(["rm", "-f", &name]).output();
            panic!("{image}: asking again for ever? {e}");
        }
    }
}

/// How many versions `repo` has made.
fn versions(s: &Server, repo: &str) -> usize {
    let v = s.json(&["versions", repo]);
    v.as_array()
        .unwrap_or_else(|| panic!("versions of {repo}: {v}"))
        .len()
}

/// What `client`, run as `run` by `tok`'s maker to publish to `repo`,
/// did: it failed, having asked between once and 12 times, and nothing
/// was published. What it said.
fn stopped(
    s: &Server,
    admin: &str,
    repo: &str,
    client: &str,
    run: impl FnOnce() -> (bool, String, Duration),
) -> String {
    let before = versions(s, repo);
    let (ok, out, t) = run();
    let n = refusals(s, admin, repo);
    let last = out.lines().rev().find(|l| !l.trim().is_empty());
    eprintln!(
        "{client}: asked {n} times, stopped after {:.1}s: {}",
        t.as_secs_f64(),
        last.unwrap_or_default()
    );
    assert!(!ok, "{client} published: {out}");
    assert!((1..=12).contains(&n), "{client} asked {n} times: {out}");
    assert_eq!(versions(s, repo), before, "{client}: {out}");
    out
}

#[test]
fn quota_refusal_stops_gem_push() {
    if images_here(&[RUBY]).is_empty() {
        return;
    }
    let (s, tok, admin) = full_repo("rb --format gems");
    let work = s.dir.path().join("gemwork");
    let spec = "Gem::Specification.new do |s|\n  s.name = \"hello-pk\"; s.version = \"1.0.0\"\n  \
                s.summary = \"test\"; s.authors = [\"t\"]; s.license = \"MIT\"\n  \
                s.homepage = \"https://example.org\"; s.files = [\"lib/hello-pk.rb\"]\nend\n";
    write_files(
        &work,
        &[
            ("hello-pk.gemspec", spec),
            ("lib/hello-pk.rb", "module Pk; end\n"),
        ],
    );
    let base = s.url("/rb/");
    let out = stopped(&s, &admin, "rb", "gem push", || {
        let script = format!(
            "gem build -q hello-pk.gemspec >/dev/null 2>&1 && \
             GEM_HOST_API_KEY={tok} gem push --host {base} hello-pk-1.0.0.gem"
        );
        client(RUBY, &work, false, &[], &script)
    });
    assert!(out.contains("rb holds "), "{out}");
}

#[test]
fn quota_refusal_stops_dotnet_nuget_push() {
    if images_here(&[DOTNET]).is_empty() {
        return;
    }
    let (s, tok, admin) = full_repo("feed --format nuget");
    let work = s.dir.path().join("nugetwork");
    let config = format!(
        "<configuration>\n  <packageSources>\n    <clear />\n    \
         <add key=\"pk\" value=\"{}index.json\" allowInsecureConnections=\"true\" />\n  \
         </packageSources>\n  <packageSourceCredentials>\n    <pk>\n      \
         <add key=\"Username\" value=\"token\" />\n      \
         <add key=\"ClearTextPassword\" value=\"{tok}\" />\n    \
         </pk>\n  </packageSourceCredentials>\n</configuration>\n",
        s.url("/feed/")
    );
    write_files(
        &work,
        &[
            ("nuget.config", config.as_str()),
            (
                "hello/Hello.Pk.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    \
                 <TargetFramework>net10.0</TargetFramework>\n    <PackageId>Hello.Pk</PackageId>\n    \
                 <Authors>t</Authors>\n    <Description>test</Description>\n  </PropertyGroup>\n</Project>\n",
            ),
            (
                "hello/Greet.cs",
                "namespace Hello.Pk;\npublic static class Greet { public static string Hi() => \"hello\"; }\n",
            ),
        ],
    );
    let out = stopped(&s, &admin, "feed", "dotnet nuget push", || {
        let script = format!(
            "export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1; \
             dotnet pack hello -c Release -p:Version=1.0.0 -o out >/dev/null && \
             dotnet nuget push out/Hello.Pk.1.0.0.nupkg -s pk -k {tok}"
        );
        client(DOTNET, &work, false, &[], &script)
    });
    assert!(out.contains("507"), "{out}");
}

#[test]
fn quota_refusal_stops_mvn_deploy() {
    if images_here(&[MAVEN]).is_empty() {
        return;
    }
    let (s, tok, admin) = full_repo("mvn --format maven");
    let work = s.dir.path().join("mvnwork");
    let settings = format!(
        "<settings><servers><server><id>pk</id><username>token</username>\
         <password>{tok}</password></server></servers></settings>\n"
    );
    let pom = format!(
        "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n<modelVersion>4.0.0</modelVersion>\n\
         <groupId>org.example.quota</groupId><artifactId>greet</artifactId><version>1.0.0</version>\n\
         <properties><maven.compiler.release>17</maven.compiler.release>\
         <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>\n\
         <distributionManagement><repository><id>pk</id><url>{}</url></repository>\
         </distributionManagement>\n</project>\n",
        s.url("/mvn/")
    );
    write_files(
        &work,
        &[
            ("settings.xml", settings.as_str()),
            ("greet/pom.xml", pom.as_str()),
            (
                "greet/src/main/java/demo/Greet.java",
                "package demo; public class Greet { public static String hello() { return \"1.0.0\"; } }\n",
            ),
        ],
    );
    // The local repository the other Maven tests use (what mvn needs of
    // its own is there).
    let out = stopped(&s, &admin, "mvn", "mvn deploy", || {
        let script = "cd greet && mvn -B -q -s /work/settings.xml -Dmaven.repo.local=/m2/deploy \
                      -Dmaven.test.skip=true -Dmaven.install.skip=true \
                      -Daether.enhancedLocalRepository.split=true \
                      -Daether.enhancedLocalRepository.splitRemoteRepository=true deploy";
        client(MAVEN, &work, true, &["pkgpod-e2e-m2:/m2"], script)
    });
    assert!(out.contains("507"), "{out}");
}

#[test]
fn quota_refusal_stops_conan_upload() {
    if images_here(&[CONAN]).is_empty() {
        return;
    }
    let (s, tok, admin) = full_repo("cpp --format conan");
    let work = s.dir.path().join("conanwork");
    write_files(
        &work,
        &[(
            "src/conanfile.py",
            "from conan import ConanFile\nclass H(ConanFile):\n    name = \"hello\"\n    \
             version = \"1.0\"\n    package_type = \"header-library\"\n",
        )],
    );
    let url = s.url("/cpp/");
    let out = stopped(&s, &admin, "cpp", "conan upload", || {
        let script = format!(
            "set -e; export CONAN_HOME=/work/home; mkdir -p $CONAN_HOME/profiles; \
             printf '[settings]\\nos=Linux\\narch=x86_64\\n' > $CONAN_HOME/profiles/default; \
             conan remote remove conancenter >/dev/null 2>&1 || true; \
             conan remote add pk {url} >/dev/null; conan remote login pk token -p {tok} >/dev/null; \
             cd /work/src && conan create . >/dev/null && conan upload 'hello/1.0' -r pk -c"
        );
        client(CONAN, &work, false, &[], &script)
    });
    // Lane c (P10e): the server's words, each file asked once (a 507 it
    // asked for again, then said urllib3's).
    assert!(out.contains("cpp holds "), "{out}");
    let files = out.matches("Error uploading file: ").count() as u64;
    assert_eq!(refusals(&s, &admin, "cpp"), files, "{out}");
}

#[test]
fn quota_refusal_stops_dart_pub_publish() {
    if images_here(&[DART]).is_empty() {
        return;
    }
    let (s, tok, admin) = full_repo("dartpkgs --format pub");
    let work = s.dir.path().join("dartwork");
    let url = s.url("/dartpkgs/");
    let pubspec = format!(
        "name: hello_pk\nversion: 1.0.0\n\
         description: A small test package for pkgpod, to see what dart pub does when it is refused.\n\
         publish_to: {url}\nenvironment:\n  sdk: ^3.0.0\n"
    );
    write_files(
        &work,
        &[
            ("hello_pk/pubspec.yaml", pubspec.as_str()),
            ("hello_pk/LICENSE", "MIT License\n\nCopyright 2026 T\n"),
            ("hello_pk/README.md", "# hello_pk\n"),
            ("hello_pk/CHANGELOG.md", "## 1.0.0\n\n- first\n"),
            ("hello_pk/lib/hello_pk.dart", "String hello() => 'hello';\n"),
        ],
    );
    let out = stopped(&s, &admin, "dartpkgs", "dart pub publish", || {
        let script = format!(
            "export PUB_TOKEN={tok}; dart --disable-analytics >/dev/null 2>&1 || true; \
             dart pub token add {url} --env-var PUB_TOKEN >/dev/null && \
             cd hello_pk && dart pub publish --force"
        );
        client(DART, &work, false, &[], &script)
    });
    // Lane c (P10e): the server's words, asked once (of a 507 it said
    // only that the upload failed, after asking again).
    assert!(out.contains("dartpkgs holds "), "{out}");
    assert_eq!(refusals(&s, &admin, "dartpkgs"), 1, "{out}");
}

#[test]
fn quota_refusal_stops_ansible_galaxy_publish() {
    if images_here(&[ANSIBLE]).is_empty() {
        return;
    }
    let (s, tok, admin) = full_repo("ans --format galaxy");
    let work = s.dir.path().join("answork");
    std::fs::create_dir_all(&work).unwrap();
    let url = s.url("/ans/");
    let out = stopped(
        &s,
        &admin,
        "ans",
        "ansible-galaxy collection publish",
        || {
            let script = format!(
                "set -e; ansible-galaxy collection init team.hello >/dev/null; \
             ansible-galaxy collection build team/hello --output-path /work >/dev/null; \
             ansible-galaxy collection publish team-hello-1.0.0.tar.gz -s {url} --token {tok}"
            );
            client(ANSIBLE, &work, false, &[], &script)
        },
    );
    // Lane c (P10e): the server's words and code (of its plain text, it
    // said only the status's reason).
    assert!(out.contains("HTTP Code: 507"), "{out}");
    assert!(
        out.contains("ans holds ") && out.contains("Code: quota_exceeded"),
        "{out}"
    );
    assert_eq!(refusals(&s, &admin, "ans"), 1, "{out}");
}
