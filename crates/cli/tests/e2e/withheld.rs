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

/// Browse says a link to a withheld file as it says the file: its state
/// in place of Download and Share…, a look for its admins alone; the
/// console's download by the link is refused as the file's is. A link
/// to a file served keeps its Download and Share….
#[test]
fn console_browse_link_rows_say_withheld_files() {
    let s = Server::start();
    s.mkrepo("b -f files -s visibility=public");
    upload_text(&s, "b", "conf/a.txt", "hello key\n");
    upload_text(&s, "b", "conf/b.txt", "acme\n");
    for (path, to) in [
        ("conf/key.txt", "conf/a.txt"),
        ("conf/ok.txt", "conf/b.txt"),
    ] {
        let (path, to) = (format!("path={path}"), format!("to={to}"));
        s.cli(&["op", "b", "link", &path, &to, "-y"]).unwrap();
    }
    cli_ok(&s, "redact b conf/a.txt --reason leaked");
    s.add_user("w", &[("b", "write")]);
    let lead = Console::admin(&s, "lead");
    let writer = Console::login(&s, "w", "w-password");
    // A link's row, by the file it leads to.
    let row = |tree: &str, to: &str| -> String {
        let at = tree
            .find(&format!("title=\"a link to {to}\""))
            .unwrap_or_else(|| panic!("{to}: {tree}"));
        let end = tree[at..].find("</tr>").unwrap();
        tree[at..at + end].to_string()
    };
    let look = format!(
        "/api/v1/repos/b/redactions/{}/file",
        pkgpod_deb::hash::hash_bytes(b"hello key\n").sha256
    );
    let tree = lead.text("/r/b/tree?path=conf");
    let key = row(&tree, "conf/a.txt");
    for want in [
        "<span class=\"state bad\">Redacted</span>",
        "Answers 410: redacted: leaked",
        &format!("href=\"{look}\""),
    ] {
        assert!(key.contains(want), "{want}: {key}");
    }
    assert!(
        !key.contains("Download</a>") && !key.contains("Share…"),
        "{key}"
    );
    let ok = row(&tree, "conf/b.txt");
    assert!(ok.contains("Download</a>") && ok.contains("Share…"), "{ok}");
    assert!(!ok.contains("state bad"), "{ok}");
    let key = row(&writer.text("/r/b/tree?path=conf"), "conf/a.txt");
    assert!(key.contains("Redacted") && !key.contains(&look), "{key}");
    assert!(
        !key.contains("Download</a>") && !key.contains("Share…"),
        "{key}"
    );
    // The download by the link: refused, as the file's own is.
    for p in ["conf/key.txt", "conf/a.txt"] {
        let r = lead.get(&format!("/r/b/file?path={p}")).send().unwrap();
        assert_eq!(r.status().as_u16(), 410, "{p}");
    }
    let r = lead.get("/r/b/file?path=conf/ok.txt").send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().unwrap(), "acme\n");
}
