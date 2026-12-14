// SPDX-License-Identifier: AGPL-3.0-only

//! RubyGems repositories, with gem and bundler.

use std::path::Path;
use std::process::Command;

use pkgpod_deb::testutil::have;

use crate::common::*;
use crate::formats::{answered, outcome, repo_token, succeeded, with_token, write_files};

const RUBY_IMAGE: &str = "ruby:3.4-slim";

/// A gem of hello-pk `version` packed by hand in `dir` (its metadata,
/// gzipped, in a tar), its summary `summary`.
fn gem(dir: &Path, version: &str, summary: &str) -> Vec<u8> {
    let meta = format!(
        "--- !ruby/object:Gem::Specification\nname: hello-pk\nversion: !ruby/object:Gem::Version\n  version: '{version}'\nplatform: ruby\nauthors:\n- t\nsummary: {summary}\n"
    );
    write_files(dir, &[("metadata", &meta)]);
    for (cmd, args) in [
        ("gzip", &["-n", "metadata"][..]),
        ("tar", &["-cf", "a.gem", "metadata.gz"]),
    ] {
        let (ok, out) = outcome(
            Command::new(cmd)
                .args(args)
                .current_dir(dir)
                .output()
                .unwrap(),
        );
        assert!(ok, "{cmd}: {out}");
    }
    std::fs::read(dir.join("a.gem")).unwrap()
}

/// A gem pushed to `/rb/api/v1/gems` with the token as gem sends it (or
/// as Basic credentials, user "token", when `basic`): the status and the
/// text.
fn push(s: &Server, tok: &str, basic: bool, gem: Vec<u8>) -> (u16, String) {
    let r = reqwest::blocking::Client::new().post(s.url("/rb/api/v1/gems"));
    let r = if basic {
        r.basic_auth("token", Some(tok))
    } else {
        r.header("authorization", tok)
    };
    let r = r.body(gem).send().unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// The compact index's files have the MD5 of their content as ETag:
/// bundler before 2.5 checks a download against it (and asks again with
/// it).
#[test]
fn gems_compact_index_etags_are_md5() {
    if !have("tar") || !have("gzip") || !have("md5sum") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "rb --format gems -s visibility=public");
    let work = s.dir.path().join("gem");
    let (st, out) = push(&s, &tok, true, gem(&work, "1.0.0", "test"));
    assert_eq!(st, 200, "{out}");
    let c = reqwest::blocking::Client::new();
    let fetch = |path: &str, inm: Option<&str>| {
        let mut r = c.get(s.url(path));
        if let Some(e) = inm {
            r = r.header("if-none-match", e);
        }
        seen(r.send().unwrap())
    };
    let md5 = |body: &str| {
        std::fs::write(work.join("got"), body).unwrap();
        let o = Command::new("md5sum")
            .arg("got")
            .current_dir(&work)
            .output();
        let (ok, out) = outcome(o.unwrap());
        assert!(ok, "{out}");
        format!("\"{}\"", out.split_whitespace().next().unwrap())
    };
    let versions = fetch("/rb/versions", None);
    assert_eq!(versions.status, 200);
    assert_eq!(versions.etag, md5(&versions.body));
    assert_eq!(fetch("/rb/versions", Some(&versions.etag)).status, 304);
    let names = fetch("/rb/names", None);
    assert_eq!(names.etag, md5(&names.body));
    // versions names each info file's MD5: the ETag it is checked against.
    let listed = versions
        .body
        .lines()
        .find_map(|l| l.strip_prefix("hello-pk 1.0.0 "));
    let info = fetch("/rb/info/hello-pk", None);
    assert_eq!(info.etag, format!("\"{}\"", listed.unwrap()));
    assert_eq!(info.etag, md5(&info.body));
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
    let tok = repo_token(&s, "rb --format gems");
    let work = s.dir.path().join("gembug");
    let one = gem(&work.join("one"), "1.0.0", "one");
    assert_eq!(push(&s, &tok, false, one.clone()).0, 200);
    let (st, out) = push(&s, &tok, false, one);
    assert!(st == 200 && out.contains("already there"), "{out}");
    assert_eq!(audited_rows(&s, "rb", "push").len(), 1);
    let said = push(&s, &tok, false, gem(&work.join("two"), "1.0", "two"));
    answered(409, said);
    let c = reqwest::blocking::Client::new();
    let yank = |query: &str, body: String| {
        let r = c.delete(s.url(&format!("/rb/api/v1/gems/yank?{query}")));
        let r = r.header("authorization", &tok);
        let r = r.header("content-type", "application/x-www-form-urlencoded");
        let r = r.body(body).send().unwrap();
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
        let r = c
            .get(s.url("/rb/info/hello-pk"))
            .header("authorization", &tok);
        r.send().unwrap().status().as_u16()
    };
    assert_eq!(info(), 200);
    assert_eq!(yank(&named, String::new()).0, 200);
    assert_eq!(yank(&named, String::new()).0, 200);
    assert_eq!(audited_rows(&s, "rb", "yank").len(), 1);
    assert_eq!(info(), 404);
}

/// While the disk refuses new bytes, a push is refused (507) before its
/// body is read, but `gem yank` goes on: a `DELETE` whose form body
/// names the version (none in the query) adds no bytes. The version is
/// gone, and a push is refused still.
#[test]
fn gems_disk_guard_lets_yank_on() {
    if !have("tar") || !have("gzip") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "rb --format gems");
    let work = s.dir.path().join("gemfull");
    let one = gem(&work.join("one"), "1.0.0", "one");
    assert_eq!(push(&s, &tok, false, one).0, 200);
    let two = gem(&work.join("two"), "1.1.0", "two");
    disk_refusing(&s);
    let (st, out) = push(&s, &tok, false, two.clone());
    assert!(st == 507 && disk_full(&out), "{st} {out}");
    let c = reqwest::blocking::Client::new();
    let r = c.delete(s.url("/rb/api/v1/gems/yank"));
    let r = r.header("authorization", &tok);
    let r = r.header("content-type", "application/x-www-form-urlencoded");
    let r = r.body("gem_name=hello-pk&version=1.0.0&platform=ruby");
    let r = r.send().unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap());
    assert_eq!(audited_rows(&s, "rb", "yank").len(), 1);
    let r = c
        .get(s.url("/rb/info/hello-pk"))
        .header("authorization", &tok);
    assert_eq!(r.send().unwrap().status().as_u16(), 404);
    let (st, out) = push(&s, &tok, false, two);
    assert!(st == 507 && disk_full(&out), "{st} {out}");
}

/// The server's own failures are told in words that name nothing of
/// the server: a push the database does not record, a yank and a
/// removal by the API whose new indexes cannot be stored (the store's
/// error names its path) answer 500 "internal error". A gem that is no
/// tar is the client's error, told why.
#[test]
fn gems_error_bodies_name_no_path() {
    if !have("tar") || !have("gzip") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "rb --format gems");
    let work = s.dir.path().join("gemfail");
    for v in ["1.0.0", "1.1.0"] {
        assert_eq!(push(&s, &tok, false, gem(&work.join(v), v, "a")).0, 200);
    }
    let (st, why) = push(&s, &tok, false, b"hello, not a gem".to_vec());
    assert!(st == 422 && why.starts_with("the gem"), "{st} {why}");
    let failed = (500, "internal error".to_string());
    no_versions(&s);
    assert_eq!(
        push(&s, &tok, false, gem(&work.join("2"), "2.0.0", "a")),
        failed
    );
    versions_again(&s);
    store_unwritable(&s);
    let r = reqwest::blocking::Client::new()
        .delete(s.url("/rb/api/v1/gems/yank"))
        .header("authorization", &tok)
        .header("content-type", "application/x-www-form-urlencoded")
        .body("gem_name=hello-pk&version=1.0.0")
        .send()
        .unwrap();
    assert_eq!((r.status().as_u16(), r.text().unwrap()), failed);
    let pw = admin_password(&s);
    let paths = serde_json::json!({"paths": ["hello-pk/hello-pk-1.0.0.gem"]});
    let at = "/api/v1/repos/rb/remove?apply=1";
    let (st, said, _) = call(&s, reqwest::Method::POST, at, As::User("admin", &pw), paths);
    assert_eq!(
        (st, &said["error"], &said["code"]),
        (
            500,
            &serde_json::json!("internal error"),
            &serde_json::json!("internal")
        )
    );
}

#[test]
fn gems_with_gem_and_bundler() {
    if images_here(&[RUBY_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "rubygems --format gems");
    let base = s.url("/rubygems/");
    let source = with_token(&base, &tok);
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
        let spec = format!(
            "Gem::Specification.new do |s|\n  s.name = \"{name}\"; s.version = \"{version}\"\n  \
             s.summary = \"test\"; s.authors = [\"t\"]; s.license = \"MIT\"\n  \
             s.homepage = \"https://example.org\"; s.files = [\"lib/{name}.rb\"]\n  {dep}\nend\n"
        );
        let module = name.replace('-', "_");
        let lib = format!("module Pk; def self.{module}; \"{name} {version}\"; end; end\n");
        let files = [
            (format!("{name}.gemspec"), spec),
            (format!("lib/{name}.rb"), lib),
        ];
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        write_files(&work.join(format!("{name}-{version}")), &files);
    }
    let (ok, out) = docker_sh_in(
        RUBY_IMAGE,
        Some(&work),
        "set -e; for d in */; do (cd $d && gem build -q *.gemspec >/dev/null 2>&1 && mv *.gem ..); done; ls *.gem",
    );
    assert!(ok && out.contains("tool-pk-0.1.0.gem"), "{out}");
    let push = |gem: &str| {
        let script = format!("GEM_HOST_API_KEY={tok} gem push --host {base} {gem}");
        docker_sh_in(RUBY_IMAGE, Some(&work), &script)
    };
    let (ok, out) = push("hello-pk-1.0.0.gem");
    let registered = out.contains("Successfully registered gem: hello-pk (1.0.0)");
    assert!(ok && registered, "{out}");
    s.cli(&["label", "set", "rubygems", "first"]).unwrap();
    for g in ["hello-pk-1.1.0.gem", "tool-pk-0.1.0.gem"] {
        succeeded(push(g));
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
    let both = out.contains("tool-pk 0.1.0") && out.contains("hello-pk 1.1.0");
    assert!(ok && both, "{out}");
    // bundler, through the compact index; and a label's source.
    let bundle = |at: &str, gem: &str| {
        let script = format!(
            "set -e; mkdir /a; cd /a; printf 'source \"{source}{at}\"\\ngem \"{gem}\"\\n' > Gemfile; \
             bundle install --quiet; bundle exec ruby -e 'require \"hello-pk\"; puts Pk.hello_pk'"
        );
        docker_sh(RUBY_IMAGE, &script)
    };
    let (ok, out) = bundle("", "tool-pk");
    assert!(ok && out.contains("hello-pk 1.1.0"), "{out}");
    let (ok, out) = bundle("@first/", "hello-pk");
    assert!(ok && out.contains("hello-pk 1.0.0"), "{out}");
    let (ok, _) = bundle("@first/", "tool-pk");
    assert!(!ok, "the label has no tool-pk");
    // Yanked: gone from the index.
    let yank = format!("GEM_HOST_API_KEY={tok} gem yank --host {base} hello-pk -v 1.1.0");
    let (ok, out) = docker_sh_in(RUBY_IMAGE, Some(&work), &yank);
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
    succeeded(push("hello-pk-1.2.0.gem"));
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
