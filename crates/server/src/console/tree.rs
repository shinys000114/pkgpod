// SPDX-License-Identifier: AGPL-3.0-only

//! Browse: a tree, a file, a package's details.

use super::*;

pub struct TreeRow {
    pub name: String,
    pub path: String,
    /// The path as an address's end: each segment encoded (a#b, 50%).
    pub url: String,
    pub dir: bool,
    /// A value a format keeps in its tree: no file to download.
    pub value: bool,
    pub size: String,
    pub detail: String,
    /// A link: "dir" or "file" (where it leads, in this tree), "broken";
    /// empty for anything else.
    pub link: &'static str,
    /// Where a link leads (links followed).
    pub to: String,
    /// What its Share… fills its modal with (empty: none).
    pub share: String,
    /// A file's content, its sha256 in hex (empty: not a file).
    pub sha: String,
    /// Withheld, as a download of it is refused: its state's words
    /// (Redacted, Quarantined; empty: served), its class and why; where
    /// its repository's admins download a redacted one for a look.
    pub state: &'static str,
    pub class: &'static str,
    pub why: String,
    pub look: String,
}

#[derive(Template)]
#[template(path = "tree.html")]
pub(crate) struct TreePart {
    /// The stored and served trees differ.
    pub(crate) both: bool,
    /// A mirror: files are on disk, not blobs (no console download).
    pub(crate) mirror: bool,
    /// Clients' address of what is shown (served, current or a label).
    pub(crate) base: String,
    pub(crate) repo: String,
    pub(crate) path: String,
    pub(crate) crumbs: Vec<(String, String)>,
    pub(crate) rows: Vec<TreeRow>,
    pub(crate) version: String,
    pub(crate) served: bool,
    pub(crate) can_write: bool,
    /// Why nothing is listed (a version or path that is not there).
    pub(crate) note: String,
    /// On a repository page whose packages are listed too: the toggle
    /// between the list and the folders, in its words.
    pub(crate) toggle: Option<(&'static str, &'static str)>,
    /// Its files may be shared by the viewer (Share…'s modal is here).
    pub(crate) can_share: bool,
}

#[derive(Deserialize, Default)]
pub(crate) struct TreeQ {
    #[serde(default)]
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) version: String,
    #[serde(default)]
    pub(crate) served: Option<String>,
}

pub(crate) async fn tree_part(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
    Query(q): Query<TreeQ>,
    headers: HeaderMap,
) -> Response {
    // What clients get, unless the stored tree is asked for (a files
    // repository's are the same).
    let format = app.engine.repo(&repo).map(|r| r.format).unwrap_or_default();
    let served = match q.served.as_deref() {
        Some(x) => !x.is_empty() && x != "0",
        None => format != "files",
    };
    let res = api::tree(
        State(app.clone()),
        v.who(),
        Path(repo.clone()),
        Query(api::TreeQ {
            path: q.path.clone(),
            version: Some(q.version.clone()).filter(|x| !x.is_empty()),
            served: served.then(|| "1".into()),
        }),
    )
    .await;
    // A version or path that is not there is said in the card, whose
    // form stays to change it; no right to read it, in place of it.
    let (t, note) = match json_of(res) {
        Ok(t) => (t, String::new()),
        Err(e) => match app.repo_for(&v.caller, &repo, Role::Read) {
            Ok(_) => (Value::Null, told(e)),
            Err(_) => return v.part_err(e),
        },
    };
    let path = q.path.trim_matches('/').to_string();
    let mut crumbs = vec![("/".to_string(), String::new())];
    let mut acc = String::new();
    for seg in path.split('/').filter(|x| !x.is_empty()) {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        crumbs.push((seg.to_string(), acc.clone()));
    }
    let mut rows: Vec<TreeRow> = t["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            let name = s(&e["name"]);
            let p = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}/{name}")
            };
            let ty = s(&e["type"]);
            TreeRow {
                link: match (ty.as_str(), e["to"].as_str()) {
                    ("ref", Some("dir")) => "dir",
                    ("ref", Some("file")) => "file",
                    ("ref", _) => "broken",
                    _ => "",
                },
                to: s(&e["resolved"]),
                dir: ty == "dir",
                value: ty == "value",
                // A folder's is no size of what it holds (a mirror's
                // reads as its directory's, 0 B): none.
                size: match ty.as_str() {
                    "dir" => String::new(),
                    _ => e["size"]
                        .as_u64()
                        .map(crate::serving::human)
                        .unwrap_or_default(),
                },
                detail: match ty.as_str() {
                    "file" => e["sha256"]
                        .as_str()
                        .map(|h| h[..16].to_string())
                        .unwrap_or_default(),
                    "value" => e["value"].to_string(),
                    "ref" if e["to"].is_null() => {
                        format!("→ {} (not there)", s(&e["target"]))
                    }
                    "ref" => format!("→ {}", s(&e["target"])),
                    _ => String::new(),
                },
                url: p
                    .split('/')
                    .map(crate::serving::percent_encode)
                    .collect::<Vec<_>>()
                    .join("/"),
                share: String::new(),
                sha: match ty.as_str() {
                    "file" => s(&e["sha256"]),
                    _ => String::new(),
                },
                state: "",
                class: "",
                why: String::new(),
                look: String::new(),
                name,
                path: p,
            }
        })
        .collect();
    let can_write = app.engine.repo(&repo).ok().and_then(|r| {
        r.kind
            .versioned()
            .then(|| crate::serving::role(&app, &v.caller, &r))
            .flatten()
    }) >= Some(Role::Write);
    let info = app.engine.repo(&repo).ok();
    let mirror = info.as_ref().is_some_and(|r| r.kind == Kind::Mirror);
    // Its files withheld: refused as the console's download refuses
    // them (a redacted file 410, a quarantined version's 403), said in
    // place of the download; a link to a file as the file it leads to.
    if let Some(r) = info
        .clone()
        .filter(|_| rows.iter().any(|x| !x.sha.is_empty() || x.link == "file"))
    {
        let (app2, c) = (app.clone(), v.caller.clone());
        let files: Vec<(String, String)> = rows
            .iter()
            .map(|x| match x.link {
                "file" => (x.to.clone(), String::new()),
                _ => (x.path.clone(), x.sha.clone()),
            })
            .collect();
        let (version, read) = (q.version.clone(), served);
        let found = api::blocking(&app, move |_| {
            let files = led_to(&app2, &r, &version, read, files)?;
            Ok(withheld_of(&app2, &c, &r, &files))
        })
        .await;
        for (row, w) in rows.iter_mut().zip(found.unwrap_or_default()) {
            if let Some(w) = w {
                (row.state, row.class, row.why, row.look) = w;
            }
        }
    }
    // What clients fetch the shown files at: the served tree (a files
    // repository's or a mirror's is the stored one), current or labelled.
    let base = match &info {
        Some(r) if served || format == "files" || mirror => {
            let b = base_url(&app, r, &r.setting_list("urls"), &host_of(&headers));
            if q.version.is_empty() {
                b
            } else if q.version.parse::<i64>().is_err() {
                format!("{b}@{}/", q.version)
            } else {
                String::new()
            }
        }
        _ => String::new(),
    };
    // Share…: its writers', of a hosted repository or a mirror, where
    // what is shown is the tree a link reads (as served) of the current
    // version or of one by its number.
    let both = format != "files" && !mirror;
    let at = match q.version.trim() {
        "" => Some(String::new()),
        n => n
            .parse::<i64>()
            .ok()
            .filter(|n| *n > 0)
            .map(|n| format!("@{n}/")),
    };
    let can_share = info.as_ref().is_some_and(|r| {
        matches!(r.kind, Kind::Hosted | Kind::Mirror)
            && crate::serving::role(&app, &v.caller, r) >= Some(Role::Write)
    }) && (served || !both)
        && note.is_empty();
    if let Some(at) = at.filter(|_| can_share) {
        for r in rows.iter_mut() {
            if !r.dir && !r.value && r.link != "dir" && r.link != "broken" && r.state.is_empty() {
                r.share = share_fill(&format!("{at}{}", r.path), &r.name);
            }
        }
    }
    let can_share = rows.iter().any(|r| !r.share.is_empty());
    render(&TreePart {
        // A mirror's served tree is the one it received.
        both,
        mirror,
        base,
        repo,
        path,
        crumbs,
        rows,
        version: q.version,
        served,
        can_write: can_write && !served,
        note,
        toggle: info.as_ref().and_then(|r| {
            let listed = r.kind == Kind::Hosted
                || r.kind == Kind::Mirror
                    && matches!(r.format.as_str(), "deb" | "rpm" | "arch" | "apk");
            listed.then(|| toggle_words(&r.format))
        }),
        can_share,
    })
}

/// A withheld file's state as Browse says it: its words, class, why,
/// and where an admin downloads it for a look.
type Withheld = (&'static str, &'static str, String, String);

/// `files` (a path, its sha256 in hex) of version `version` of
/// repository `r` (its current one where empty), of its served tree or
/// its stored one (`served`), each without a sha256 (a link's target,
/// the path it leads to) given the sha256 of the file at its path
/// there. Blocking.
fn led_to(
    app: &App,
    r: &pkgpod_engine::RepoInfo,
    version: &str,
    served: bool,
    files: Vec<(String, String)>,
) -> Result<Vec<(String, String)>> {
    if files.iter().all(|(_, sha)| !sha.is_empty()) || r.kind == Kind::Mirror {
        return Ok(files);
    }
    let v = match version.trim() {
        "" => app.engine.current(r)?,
        n => Some(app.engine.resolve(&r.name, n)?),
    };
    let Some(v) = v else {
        return Ok(files);
    };
    let root = if served { v.served() } else { v.root };
    let objects = app.engine.objects();
    Ok(files
        .into_iter()
        .map(|(path, sha)| {
            if !sha.is_empty() {
                return (path, sha);
            }
            let sha = match objects.resolve(&root, &path) {
                Ok(Some(Entry::Blob { sha256, .. })) => sha256.hex(),
                _ => String::new(),
            };
            (path, sha)
        })
        .collect())
}

/// Of each of `files` (its path, its sha256 in hex: none for what is
/// no file) of repository `r`, whether it is withheld, as `c` is told.
/// Blocking.
fn withheld_of(
    app: &App,
    c: &Caller,
    r: &pkgpod_engine::RepoInfo,
    files: &[(String, String)],
) -> Vec<Option<Withheld>> {
    let admin = crate::serving::role(app, c, r) >= Some(Role::Admin);
    files
        .iter()
        .map(|(path, sha)| {
            let d = sha.parse::<pkgpod_base::Digest>().ok()?;
            let (st, why) = crate::serving::withheld::check(app, r, path, Some(&d), None, None)?;
            Some(match st {
                StatusCode::GONE => (
                    "Redacted",
                    "bad",
                    format!("Answers 410: {why}"),
                    match admin {
                        true => states::look_href(&r.name, sha),
                        false => String::new(),
                    },
                ),
                StatusCode::FORBIDDEN => (
                    "Quarantined",
                    "bad",
                    format!("Refused (403): {why}"),
                    String::new(),
                ),
                _ => ("Not served", "bad", why, String::new()),
            })
        })
        .collect()
}

#[derive(Deserialize)]
pub(crate) struct FileQ {
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) served: String,
    #[serde(default)]
    pub(crate) version: String,
}

/// A file of a hosted repository's stored (or served) tree, downloaded
/// through the console (its session is not the serving listeners'):
/// always as an attachment, never shown on the console's origin.
pub(crate) async fn file_download(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
    Query(q): Query<FileQ>,
    req: Request,
) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return v.part_err(e),
    };
    let (app2, r2, q2) = (app.clone(), r.clone(), (q.path.clone(), q.version.clone()));
    let found = tokio::task::spawn_blocking(move || -> Result<Option<(String, Entry)>> {
        let ver = if q2.1.is_empty() {
            app2.engine.current(&r2)?
        } else {
            Some(app2.engine.resolve(&r2.name, &q2.1)?)
        };
        let Some(ver) = ver else { return Ok(None) };
        let root = if q.served == "1" {
            ver.served()
        } else {
            ver.root
        };
        // A link is followed, within the tree.
        Ok(
            crate::serving::resolve_links_at(app2.engine.objects(), &root, &q2.0)?
                .filter(|(_, e)| matches!(e, Entry::Blob { .. })),
        )
    })
    .await;
    let Ok(Ok(Some((at, entry @ Entry::Blob { sha256: sha, .. })))) = found else {
        return status_page(StatusCode::NOT_FOUND);
    };
    let file = r.store().path(&sha);
    // Redacted, or of a version quarantined: as its addresses refuse it
    // (a link's, as the file it leads to).
    if let Some(no) =
        crate::serving::withheld::refusal_of(&app, &r, &at, Some(sha), Some(entry)).await
    {
        return no;
    }
    let name = q.path.rsplit('/').next().unwrap_or("file").to_string();
    // Revalidated as the serving listeners revalidate a stored file (by
    // its whole path, so what is named by its content is still kept):
    // the address names the current version's file, or a label's, and
    // either may change; a version number may be a label's name too.
    let class = crate::serving::tree_class(&r.format, &q.path, true);
    let mut resp = crate::serving::serve_stored(&file, &sha, &q.path, class, req).await;
    // Only for the browser that asked: the session is a cookie, which a
    // shared cache in front does not tell apart.
    crate::serving::private(&mut resp);
    // A download's type and name go with its body: not on a 304 (nor
    // on an error), which has none.
    let body = resp.status().is_success();
    let h = resp.headers_mut();
    if body {
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_graphic() && c != '"' && c != '\\' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{safe}\"")) {
            h.insert(header::CONTENT_DISPOSITION, v);
        }
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

pub(crate) fn status_page(st: StatusCode) -> Response {
    let mut r = msg(false, st.canonical_reason().unwrap_or("error").to_string());
    *r.status_mut() = st;
    r
}

/// What a package row removes: the file, or a source package's whole
/// directory (its .dsc alone would leave half a source).
pub(crate) fn package_path(p: &str) -> String {
    match pkgpod_deb::source::split_path(p) {
        Some((d, c, dir, _)) => format!("dists/{d}/{c}/{dir}"),
        None => p.to_string(),
    }
}

/// A name or path in the parts a line may break between: after each
/// `/`, `-` and `_`, before each `.` but one between digits (24.04). A
/// page puts `<wbr>` between them, so a long name wraps there and not
/// inside a word.
pub(crate) fn name_parts(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, c) in s.char_indices() {
        let cut = match c {
            '/' | '-' | '_' => i + 1,
            '.' if !(i > 0 && digit(i - 1) && digit(i + 1)) => i,
            _ => continue,
        };
        if cut > start {
            parts.push(&s[start..cut]);
            start = cut;
        }
    }
    if start < s.len() {
        parts.push(&s[start..]);
    }
    parts
}

#[test]
fn names_break_at_their_separators() {
    assert_eq!(
        name_parts("release-candidate_long_name.d/app.img"),
        [
            "release-",
            "candidate_",
            "long_",
            "name",
            ".d/",
            "app",
            ".img"
        ]
    );
    assert_eq!(
        name_parts("ubuntu-24.04-amd64.img"),
        ["ubuntu-", "24.04-", "amd64", ".img"]
    );
    assert_eq!(name_parts(".hidden"), [".hidden"]);
    assert_eq!(name_parts("hello"), ["hello"]);
    assert!(name_parts("").is_empty());
}

#[test]
fn source_rows_remove_the_directory() {
    assert_eq!(
        package_path("dists/noble/main/hello_1.0-1_source/hello_1.0-1.dsc"),
        "dists/noble/main/hello_1.0-1_source"
    );
    assert_eq!(
        package_path("dists/noble/main/hello_1.0-1_amd64.deb"),
        "dists/noble/main/hello_1.0-1_amd64.deb"
    );
}
