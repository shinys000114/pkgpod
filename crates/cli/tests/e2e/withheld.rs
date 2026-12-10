// SPDX-License-Identifier: AGPL-3.0-only

//! What a repository withholds, wherever it is still served: a
//! quarantined version's files in every version kept (labels, version
//! numbers, the console, share links) and the files served beside them;
//! a proxy's redacted files fetched again, and its SNAPSHOT files.

use reqwest::Method;

use crate::common::*;

/// An anonymous GET of `path` at the serving listener.
fn anon(s: &Server, path: &str) -> Reply {
    send_as(Method::GET, &s.url(path), Who::Anon, "")
}

/// A files proxy never streams a redacted file again: evicted from its
/// cache, the file fetched anew is taken whole and checked before it is
/// answered (410). A file not redacted is served as before.
#[test]
fn redacted_file_of_a_proxy_stays_refused_once_evicted() {
    let (port, asked) = stub_upstream_log(vec![
        ("/a.txt".into(), b"hello upstream\n".to_vec()),
        ("/b.txt".into(), b"acme upstream\n".to_vec()),
    ]);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create fp -f files -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
        ),
    );
    assert_eq!(anon(&s, "/fp/a.txt").status, 200);
    cli_ok(&s, "redact fp a.txt --reason leaked");
    cli_ok(&s, "cache fp evict a.txt");
    assert!(!s.cli(&["cache", "fp"]).unwrap().contains("a.txt"));
    let before = asked.lock().unwrap().len();
    let r = anon(&s, "/fp/a.txt");
    assert_eq!(r.status, 410, "{}", r.body);
    assert_eq!(r.h("x-pkgpod-why").as_deref(), Some("redacted: leaked"));
    assert_eq!(r.body.trim(), "redacted: leaked");
    // It was asked of the upstream again, and refused once here.
    assert!(
        asked.lock().unwrap()[before..]
            .iter()
            .any(|p| p == "/a.txt")
    );
    let r = anon(&s, "/fp/b.txt");
    assert_eq!((r.status, r.body.as_str()), (200, "acme upstream\n"));
    cli_ok(&s, "unredact fp a.txt");
    let r = anon(&s, "/fp/a.txt");
    assert_eq!((r.status, r.body.as_str()), (200, "hello upstream\n"));
}

/// A Maven SNAPSHOT quarantined on a proxy: its files are refused (403,
/// saying why), its upstream not asked for them, as a release's are.
#[test]
fn maven_snapshot_quarantined_on_a_proxy() {
    let dir = "/org/acme/hello/1.1.0-SNAPSHOT";
    let jar = format!("{dir}/hello-1.1.0-20261124.055710-2.jar");
    let (port, asked) = stub_upstream_log(vec![
        (jar.clone(), b"hello snapshot".to_vec()),
        (format!("{jar}.sha1"), b"0".repeat(40)),
    ]);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create mp -f maven -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
        ),
    );
    cli_ok(
        &s,
        "state mp org.acme:hello@1.1.0-SNAPSHOT quarantined --reason bad",
    );
    for p in [jar.clone(), format!("{jar}.sha1")] {
        let r = anon(&s, &format!("/mp{p}"));
        assert_eq!(r.status, 403, "{p}: {}", r.body);
        assert_eq!(
            r.h("x-pkgpod-why").as_deref(),
            Some("org.acme:hello 1.1.0-SNAPSHOT is quarantined: bad"),
            "{p}"
        );
    }
    assert!(
        !asked.lock().unwrap().iter().any(|p| p.contains("SNAPSHOT")),
        "{:?}",
        asked.lock().unwrap()
    );
    cli_ok(&s, "state mp org.acme:hello@1.1.0-SNAPSHOT available");
    let r = anon(&s, &format!("/mp{jar}"));
    assert_eq!((r.status, r.body.as_str()), (200, "hello snapshot"));
}

