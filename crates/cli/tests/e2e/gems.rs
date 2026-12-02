// SPDX-License-Identifier: AGPL-3.0-only

//! RubyGems repositories, with gem and bundler.

use std::process::Command;

use pkgpod_deb::testutil::have;

use crate::common::*;

/// The compact index's files have the MD5 of their content as ETag:
/// bundler before 2.5 checks a download against it (and asks again with
/// it).
#[test]
fn gems_compact_index_etags_are_md5() {
    if !have("tar") || !have("gzip") || !have("md5sum") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "rb",
        "-f",
        "gems",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "rb", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("gem");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(
        work.join("metadata"),
        "--- !ruby/object:Gem::Specification\nname: hello-pk\nversion: !ruby/object:Gem::Version\n  version: 1.0.0\nplatform: ruby\nauthors:\n- t\nsummary: test\n",
    )
    .unwrap();
    let run = |cmd: &str, args: &[&str]| {
        let o = Command::new(cmd)
            .args(args)
            .current_dir(&work)
            .output()
            .unwrap();
        assert!(o.status.success(), "{cmd}: {o:?}");
        String::from_utf8(o.stdout).unwrap()
    };
    run("gzip", &["-n", "metadata"]);
    run("tar", &["-cf", "hello-pk-1.0.0.gem", "metadata.gz"]);
    let c = reqwest::blocking::Client::new();
    let r = c
        .post(s.url("/rb/api/v1/gems"))
        .basic_auth("token", Some(&tok))
        .body(std::fs::read(work.join("hello-pk-1.0.0.gem")).unwrap())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap());
    let fetch = |path: &str, inm: Option<&str>| {
        let mut r = c.get(s.url(path));
        if let Some(e) = inm {
            r = r.header("if-none-match", e);
        }
        seen(r.send().unwrap())
    };
    let md5 = |body: &str| {
        std::fs::write(work.join("got"), body).unwrap();
        run("md5sum", &["got"])
            .split_whitespace()
            .next()
            .unwrap()
            .to_string()
    };
    let versions = fetch("/rb/versions", None);
    assert_eq!(versions.status, 200);
    assert_eq!(versions.etag, format!("\"{}\"", md5(&versions.body)));
    assert_eq!(fetch("/rb/versions", Some(&versions.etag)).status, 304);
    let names = fetch("/rb/names", None);
    assert_eq!(names.etag, format!("\"{}\"", md5(&names.body)));
    // versions names each info file's MD5: the ETag it is checked against.
    let listed = versions
        .body
        .lines()
        .find_map(|l| l.strip_prefix("hello-pk 1.0.0 "))
        .unwrap()
        .to_string();
    let info = fetch("/rb/info/hello-pk", None);
    assert_eq!(info.etag, format!("\"{listed}\""));
    assert_eq!(info.etag, format!("\"{}\"", md5(&info.body)));
}

/// gems: a push of the same gem again, or a yank of a version yanked
/// before, changes nothing and writes no audit row; another spelling of
/// a version there (1.0 of 1.0.0) is refused; a yank whose body is over
/// its limit is refused, not done by its query, and one naming no file
/// a gem could have is refused.
#[test]
fn gems_bug_repush_reyank_spellings_and_yank_bodies() {
    if !have("tar") || !have("gzip") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "rb", "-f", "gems"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "rb", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("gembug");
    let make = |version: &str, summary: &str| {
        let d = work.join(format!("{version}-{summary}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("metadata"),
            format!(
                "--- !ruby/object:Gem::Specification\nname: hello-pk\nversion: !ruby/object:Gem::Version\n  version: '{version}'\nplatform: ruby\nauthors:\n- t\nsummary: {summary}\n"
            ),
        )
        .unwrap();
        let run = |cmd: &str, args: &[&str]| {
            let ok = Command::new(cmd)
                .args(args)
                .current_dir(&d)
                .status()
                .unwrap();
            assert!(ok.success(), "{cmd}");
        };
        run("gzip", &["-n", "metadata"]);
        run("tar", &["-cf", "a.gem", "metadata.gz"]);
        std::fs::read(d.join("a.gem")).unwrap()
    };
    let c = reqwest::blocking::Client::new();
    let push = |gem: Vec<u8>| {
        let r = c
            .post(s.url("/rb/api/v1/gems"))
            .header("authorization", &tok)
            .body(gem)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let one = make("1.0.0", "one");
    assert_eq!(push(one.clone()).0, 200);
    let (st, out) = push(one);
    assert!(st == 200 && out.contains("already there"), "{out}");
    assert_eq!(audited_rows(&s, "rb", "push").len(), 1);
    let (st, out) = push(make("1.0", "two"));
    assert_eq!(st, 409, "{out}");
    let yank = |query: &str, body: String| {
        let r = c
            .delete(s.url(&format!("/rb/api/v1/gems/yank?{query}")))
            .header("authorization", &tok)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let named = "gem_name=hello-pk&version=1.0.0".to_string();
    // Over its limit: refused, though its query names the version.
    let (st, out) = yank(&named, format!("{named}&pad={}", "x".repeat(64 << 10)));
    assert_eq!(st, 400, "{out}");
    for q in ["gem_name=..&version=1.0.0", "gem_name=a%2Fb&version=1", ""] {
        let (st, out) = yank(q, String::new());
        assert_eq!(st, 400, "{q}: {out}");
    }
    let info = || {
        c.get(s.url("/rb/info/hello-pk"))
            .header("authorization", &tok)
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(info(), 200);
    assert_eq!(yank(&named, String::new()).0, 200);
    assert_eq!(yank(&named, String::new()).0, 200);
    assert_eq!(audited_rows(&s, "rb", "yank").len(), 1);
    assert_eq!(info(), 404);
}

const RUBY_IMAGE: &str = "ruby:3.4-slim";

#[test]
fn gems_with_gem_and_bundler() {
    if images_here(&[RUBY_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "rubygems", "-f", "gems"])
        .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "rubygems", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let base = s.url("/rubygems/");
    let source = base.replacen("http://", &format!("http://token:{tok}@"), 1);
    // Gems made by gem build: hello-pk 1.0.0 and 1.1.0, tool-pk needing it.
    let work = s.dir.path().join("gemwork");
    for (name, version, dep) in [
        ("hello-pk", "1.0.0", ""),
        ("hello-pk", "1.1.0", ""),
        ("hello-pk", "1.2.0", ""),
        (
            "tool-pk",
            "0.1.0",
            "s.add_dependency \"hello-pk\", \">= 1.0\"",
        ),
    ] {
        let d = work.join(format!("{name}-{version}"));
        std::fs::create_dir_all(d.join("lib")).unwrap();
        std::fs::write(
            d.join(format!("{name}.gemspec")),
            format!(
                "Gem::Specification.new do |s|\n  s.name = \"{name}\"; s.version = \"{version}\"\n  \
                 s.summary = \"test\"; s.authors = [\"t\"]; s.license = \"MIT\"\n  \
                 s.homepage = \"https://example.org\"; s.files = [\"lib/{name}.rb\"]\n  {dep}\nend\n"
            ),
        )
        .unwrap();
        std::fs::write(
            d.join(format!("lib/{name}.rb")),
            format!(
                "module Pk; def self.{}; \"{name} {version}\"; end; end\n",
                name.replace('-', "_")
            ),
        )
        .unwrap();
    }
    let (ok, out) = docker_sh_in(
        RUBY_IMAGE,
        Some(&work),
        "set -e; for d in */; do (cd $d && gem build -q *.gemspec >/dev/null 2>&1 && mv *.gem ..); done; ls *.gem",
    );
    assert!(ok && out.contains("tool-pk-0.1.0.gem"), "{out}");
    let push = |gem: &str| {
        docker_sh_in(
            RUBY_IMAGE,
            Some(&work),
            &format!("GEM_HOST_API_KEY={tok} gem push --host {base} {gem}"),
        )
    };
    let (ok, out) = push("hello-pk-1.0.0.gem");
    assert!(
        ok && out.contains("Successfully registered gem: hello-pk (1.0.0)"),
        "{out}"
    );
    s.cli(&["label", "rubygems", "first"]).unwrap();
    for g in ["hello-pk-1.1.0.gem", "tool-pk-0.1.0.gem"] {
        let (ok, out) = push(g);
        assert!(ok, "{out}");
    }
    // A version is pushed once.
    let (ok, out) = push("hello-pk-1.0.0.gem");
    assert!(
        ok && out.contains("already there"),
        "the same gem again: {out}"
    );
    let mut other = std::fs::read(work.join("hello-pk-1.0.0.gem")).unwrap();
    other.extend_from_slice(&[0; 512]);
    std::fs::write(work.join("other.gem"), other).unwrap();
    let (ok, out) = push("other.gem");
    assert!(!ok && out.contains("Repushing"), "{out}");
    // gem install with its dependency, from the marshalled gemspecs.
    let (ok, out) = docker_sh(
        RUBY_IMAGE,
        &format!(
            "set -e; gem install -q tool-pk --clear-sources --source {source}; \
             ruby -e 'require \"tool-pk\"; require \"hello-pk\"; puts Pk.tool_pk, Pk.hello_pk'"
        ),
    );
    assert!(
        ok && out.contains("tool-pk 0.1.0") && out.contains("hello-pk 1.1.0"),
        "{out}"
    );
    // bundler, through the compact index; and a label's source.
    let bundle = |at: &str, gem: &str| {
        docker_sh(
            RUBY_IMAGE,
            &format!(
                "set -e; mkdir /a; cd /a; printf 'source \"{source}{at}\"\\ngem \"{gem}\"\\n' > Gemfile; \
                 bundle install --quiet; bundle exec ruby -e 'require \"hello-pk\"; puts Pk.hello_pk'"
            ),
        )
    };
    let (ok, out) = bundle("", "tool-pk");
    assert!(ok && out.contains("hello-pk 1.1.0"), "{out}");
    let (ok, out) = bundle("@first/", "hello-pk");
    assert!(ok && out.contains("hello-pk 1.0.0"), "{out}");
    let (ok, _) = bundle("@first/", "tool-pk");
    assert!(!ok, "the label has no tool-pk");
    // Yanked: gone from the index.
    let (ok, out) = docker_sh_in(
        RUBY_IMAGE,
        Some(&work),
        &format!("GEM_HOST_API_KEY={tok} gem yank --host {base} hello-pk -v 1.1.0"),
    );
    assert!(ok && out.contains("Successfully yanked"), "{out}");
    let (ok, out) = bundle("", "hello-pk");
    assert!(ok && out.contains("hello-pk 1.0.0"), "{out}");
    // A bundler that has the compact index sees the next push.
    let ctr = Ctr::start(RUBY_IMAGE, &[]);
    let (ok, out) = ctr.sh(&format!(
        "set -e; mkdir /a; cd /a; printf 'source \"{source}\"\\ngem \"hello-pk\"\\n' > Gemfile; \
         bundle install --quiet; bundle exec ruby -e 'require \"hello-pk\"; puts Pk.hello_pk'"
    ));
    assert!(ok && out.contains("hello-pk 1.0.0"), "{out}");
    let (ok, out) = push("hello-pk-1.2.0.gem");
    assert!(ok, "{out}");
    let (ok, out) = ctr.sh(
        "set -e; cd /a; bundle update --quiet hello-pk; bundle exec ruby -e 'require \"hello-pk\"; puts Pk.hello_pk'",
    );
    assert!(ok && out.contains("hello-pk 1.2.0"), "{out}");
    // The full index: gem search and gem list on the server, without
    // the yanked version.
    let (ok, out) = docker_sh(
        RUBY_IMAGE,
        &format!(
            "gem search -r hello --clear-sources --source {source}; \
             gem list -r -a hello-pk --clear-sources --source {source}"
        ),
    );
    assert!(ok && out.contains("hello-pk (1.2.0)"), "{out}");
    assert!(out.contains("hello-pk (1.2.0, 1.0.0)"), "{out}");
}
