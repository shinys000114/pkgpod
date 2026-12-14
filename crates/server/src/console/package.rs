// SPDX-License-Identifier: AGPL-3.0-only

//! A package's page: one name of a hosted repository's catalog, at
//! `/r/<repo>/p/<name>` (`?v=<version>` picks a version): how to
//! install it, what it says of itself, its versions, what it depends on
//! and what depends on it among the repositories the viewer reads, its
//! details and where it came from.

use super::*;

/// A package page's address (each segment of the name encoded: a Go
/// module's or a scoped npm package's has slashes).
pub(crate) fn pkg_href(repo: &str, name: &str) -> String {
    let segs: Vec<String> = name
        .split('/')
        .map(crate::serving::percent_encode)
        .collect();
    format!(
        "/r/{}/p/{}",
        crate::serving::percent_encode(repo),
        segs.join("/")
    )
}

/// A file of the package, a row of its Versions tab.
pub struct PkgVersionRow {
    pub version: String,
    pub place: String,
    pub size: String,
    /// When it first came into the repository, by which version, who
    /// made that version; empty where not known.
    pub added: String,
    pub seq: Option<i64>,
    pub actor: String,
    pub downloads: i64,
    /// The file in the stored tree, to download.
    pub file: String,
    pub shown: bool,
    /// A deb or RPM file's release and architecture.
    pub release: String,
    pub arch: String,
    /// Its content's SHA-256, and where clients fetch it (a deb file's
    /// pool path; another's path).
    pub sha: String,
    /// Its first and last digits: `9f2c41ab…41ab`.
    pub sha_short: String,
    pub served: String,
    /// When it came, roughly (`2 days ago`).
    pub ago: String,
    /// Its version's state and its file's (none: available), as anyone
    /// who reads the repository sees them.
    pub badges: Vec<states::Badge>,
    /// Its version is quarantined: its file is refused (no download).
    pub refused: bool,
    /// Its file is redacted: where its admins download it for a look
    /// (empty: not an admin, or not redacted).
    pub redacted: bool,
    pub look: String,
    /// What its repository's admins may do to it (empty: not an admin).
    pub menu: Vec<states::MenuItem>,
    /// What its Share… fills its modal with (empty: none; the viewer
    /// may not write, or the file is withheld or not served).
    pub share: String,
}

/// An upload of this package held for review, a row of its Versions
/// tab (its repository's admins').
pub struct HeldVersion {
    pub version: String,
    pub id: i64,
    pub why: String,
    pub by: String,
}

/// The same name in another repository the viewer reads.
pub struct AlsoIn {
    pub repo: String,
    pub kind: &'static str,
    pub version: String,
    pub href: String,
    /// How it got there: `copied from team-ppa by ann, 2 days ago`.
    pub how: String,
}

/// One relation of a deb package (`hello-data (= 1.0)`), with where a
/// package it names is, among the repositories the viewer reads.
pub struct Relation {
    pub field: &'static str,
    pub text: String,
    /// It names a package by its name (else a file, a capability or a
    /// provided name: looked up nowhere).
    pub by_name: bool,
    /// (address, words): the first package of each name found.
    pub found: Vec<(String, String)>,
}

/// A package that names this one in its relations.
pub struct UsedBy {
    pub href: String,
    pub name: String,
    pub version: String,
    pub repo: String,
    pub relation: String,
}

#[derive(Template)]
#[template(path = "package.html")]
pub(crate) struct PackagePage {
    pub(crate) s: Shell,
    pub(crate) repo: String,
    pub(crate) format: String,
    pub(crate) format_title: String,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) latest: bool,
    /// Where the version shown is (a deb package's dists).
    pub(crate) places: String,
    pub(crate) signed: bool,
    pub(crate) summary: String,
    pub(crate) about: String,
    pub(crate) published: String,
    pub(crate) by: String,
    pub(crate) seq: Option<i64>,
    pub(crate) downloads: i64,
    /// (version, what the choice says, chosen), newest first.
    pub(crate) choices: Vec<(String, String, bool)>,
    pub(crate) installs: Vec<Method>,
    pub(crate) rows: Vec<PkgVersionRow>,
    /// Depends on: what it names, where its format's relations are
    /// read (deb, RPM, Arch, Alpine).
    pub(crate) relations_read: bool,
    pub(crate) relations: Vec<Relation>,
    /// Used by: the packages of its format whose relations name it, of
    /// the hosted repositories where they are read (not RPM's), and of
    /// the mirrors' listings.
    pub(crate) used_read: bool,
    pub(crate) used_hosted: bool,
    pub(crate) used_by: Vec<UsedBy>,
    /// Packages looked at for Used by, and whether that was all of them.
    pub(crate) used_looked: usize,
    pub(crate) used_all: bool,
    /// The users in mirrors not shown, past [`USED_FROM_MIRRORS`]:
    /// `and 1,204 more in debian`.
    pub(crate) used_more: String,
    pub(crate) details: Vec<(String, String)>,
    pub(crate) labels: Vec<String>,
    pub(crate) provenance: Vec<(String, String)>,
    pub(crate) origin: String,
    pub(crate) stated: Vec<(String, String)>,
    /// The first file of the version shown, to download.
    pub(crate) file: String,
    /// Every field it was stored with: a deb package's control text, or
    /// the format's metadata (its long values left out).
    pub(crate) fields: String,
    /// A deb package's Files tab: the files of the version shown's
    /// first file (at most [`FILES_SHOWN`]), how many it holds, and why
    /// there is no list where there is none.
    pub(crate) files: Vec<String>,
    pub(crate) files_total: usize,
    pub(crate) files_none: String,
    /// Where that file is (`noble/main amd64`).
    pub(crate) files_place: String,
    /// Its page's address (without `?v=`).
    pub(crate) href: String,
    /// The line that installs this version; empty where the format has
    /// none.
    pub(crate) install: String,
    /// What its head says under its name: size, release, arch; and how
    /// it came (`uploaded by ann 2 h ago`, then its version).
    pub(crate) meta: String,
    pub(crate) came: String,
    /// The same name in the other repositories the viewer reads.
    pub(crate) also: Vec<AlsoIn>,
    /// The viewer may change the repository: copy, remove.
    pub(crate) can_write: bool,
    /// Repositories of its format the viewer may write into.
    pub(crate) others: Vec<String>,
    /// What removing this version removes (its files' paths).
    pub(crate) paths: Vec<String>,
    /// The repository's current version.
    pub(crate) current: i64,
    /// What its rows are called (one, more).
    pub(crate) noun: (&'static str, &'static str),
    /// The viewer administers the repository: who set a state and when,
    /// the menus that change them, its uploads held for review.
    pub(crate) can_admin: bool,
    pub(crate) held: Vec<HeldVersion>,
    /// Why the version shown is not served, as explain says it (no
    /// line: it is served).
    pub(crate) why_head: String,
    pub(crate) why: Vec<states::WhyLine>,
}

#[derive(Deserialize, Default)]
pub(crate) struct PkgQ {
    #[serde(default)]
    pub(crate) v: String,
}

/// At most this many files in the Versions tab.
const PKG_ROWS: usize = 200;

/// At most this many packages read for Used by.
const USED_BY_LOOK: usize = 3000;

/// At most this many users in mirrors shown in Used by.
const USED_FROM_MIRRORS: usize = 50;

/// At most this many paths in the Files tab (a kernel's headers hold
/// tens of thousands).
const FILES_SHOWN: usize = 2000;

/// The deb relations shown, in order.
const RELATIONS: [&str; 4] = ["Pre-Depends", "Depends", "Recommends", "Suggests"];

/// The package names a deb relation field names (`a (>= 1) | b:any`).
fn relation_names(field: &str) -> Vec<String> {
    field
        .split([',', '|'])
        .filter_map(|alt| {
            let n = alt
                .trim()
                .split(|c: char| c.is_whitespace() || c == '(' || c == '[' || c == '<')
                .next()?;
            let n = n.split(':').next()?;
            (!n.is_empty()).then(|| n.to_string())
        })
        .collect()
}

/// A relation of a package: what it is called (Depends, Requires…), as
/// it says it, and the names it names by their name (none: a file, a
/// capability or a provided name).
type Rel = (&'static str, String, Vec<String>);

/// What a hosted package of `format` names in its relations, as its
/// metadata `meta` says: a deb package's relation fields; an Arch or
/// Alpine package's depends. None for another format (an RPM package's
/// requirements are in its repodata parts: [`rpm_requires`]).
fn relations_of(format: &str, meta: &Value) -> Option<Vec<Rel>> {
    let one = |field: &'static str, clause: &str| -> Rel {
        let names = crate::jobs::mirror_index::dep_name(format, clause)
            .map(String::from)
            .into_iter()
            .collect();
        (field, clause.trim().to_string(), names)
    };
    match format {
        "deb" => {
            let c = control_of(meta)?;
            let mut out = Vec::new();
            for field in RELATIONS {
                let text = c.get(field).unwrap_or("");
                for rel in text.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    out.push((field, rel.to_string(), relation_names(rel)));
                }
            }
            Some(out)
        }
        "arch" => {
            let info = meta.get("info")?;
            let depends = info.get("depend").and_then(Value::as_array);
            Some(
                depends
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(|c| one("Depends", c))
                    .collect(),
            )
        }
        "apk" => {
            let stanza = meta.get("stanza")?.as_str()?;
            let depends = stanza.lines().find_map(|l| l.strip_prefix("D:"));
            Some(
                depends
                    .into_iter()
                    .flat_map(str::split_whitespace)
                    .map(|c| one("Depends", c))
                    .collect(),
            )
        }
        _ => None,
    }
}

/// What a hosted RPM package requires, from its repodata parts (as its
/// upload read them: not rpmlib's, nor what it provides itself).
fn rpm_requires(store: &pkgpod_base::store::Store, meta: &Value) -> Option<Vec<Rel>> {
    let d: pkgpod_base::Digest = meta.get("frag")?.as_str()?.parse().ok()?;
    let parts: Value = serde_json::from_slice(&store.read(&d).ok()?).ok()?;
    let primary = parts.get("primary")?.as_str()?;
    let xml =
        format!("<metadata xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">{primary}</metadata>");
    let p = pkgpod_mirror::rpm::parse_primary_with(xml.as_bytes(), true).ok()?;
    let requires = p.into_iter().next()?.requires;
    Some(
        requires
            .into_iter()
            .map(|c| {
                let names = crate::jobs::mirror_index::dep_name("rpm", &c)
                    .map(String::from)
                    .into_iter()
                    .collect();
                ("Requires", c, names)
            })
            .collect(),
    )
}

/// A deb package's control fields, from a stored file's metadata.
fn control_of(meta: &Value) -> Option<pkgpod_deb::control::Paragraph> {
    pkgpod_deb::control::parse_paragraph(meta.get("control")?.as_str()?).ok()
}

/// A deb Description: its first line, and the rest as paragraphs (a
/// line of ` .` between them).
fn description(d: &str) -> (String, String) {
    let mut lines = d.lines();
    let first = lines.next().unwrap_or("").trim().to_string();
    let rest: Vec<String> = lines
        .map(|l| {
            let t = l.trim();
            if t == "." {
                String::new()
            } else {
                t.to_string()
            }
        })
        .collect();
    (first, rest.join("\n").trim().to_string())
}

/// What an install line says, with this package's name for the
/// placeholders of a format's usage.
pub(crate) fn with_name(text: &str, name: &str) -> String {
    let mut t = text.to_string();
    for ph in [
        "<package>",
        "<project>",
        "<crate>",
        "<gem>",
        "<chart>",
        "<module>",
        "<image>",
    ] {
        t = t.replace(ph, name);
    }
    t
}

/// A version's line in the format's own words, where it has one.
fn this_version(format: &str, name: &str, version: &str) -> Option<String> {
    Some(match format {
        "rpm" => format!("sudo dnf install {name}-{version}"),
        "pypi" => format!("pip install {name}=={version}"),
        "npm" => format!("npm install {name}@{version}"),
        "cargo" => format!("cargo add {name}@{version}"),
        "gems" => format!("gem install {name} -v {version}"),
        "apk" => format!("apk add {name}={version}"),
        _ => return None,
    })
}

/// What a package's address shows: its page (a proxy's in `Err`), or,
/// lane p (P12a), a proxy's package nobody has asked for yet.
enum Shown {
    Page(Box<std::result::Result<PackagePage, ProxyPackagePage>>),
    Miss(Box<super::proxy_miss::ProxyMiss>),
}

pub(crate) async fn package_page(
    State(app): St,
    AnonOk(v): AnonOk,
    Path((repo, name)): Path<(String, String)>,
    Query(q): Query<PkgQ>,
    headers: HeaderMap,
) -> Response {
    // Lane r (P12b): a link's preview (Open Graph) only for a package
    // that is shown, not for an address of one that is not there.
    let s = v.shell("repos").await;
    let host = host_of(&headers);
    let (app2, caller, repo2, name2) = (app.clone(), v.caller.clone(), repo.clone(), name.clone());
    let s2 = s.clone();
    let res = pkgpod_proto::client::spawn_blocking(move || {
        let name = name2;
        let r = app2.repo_for(&caller, &repo2, Role::Read)?;
        if r.kind == Kind::Proxy {
            // Lane p (P12a): one nobody has asked for yet, said so.
            return match proxy_package_of(&app2, &caller, &r, &name) {
                Err(Error::NotFound(_)) => Ok(Shown::Miss(Box::new(super::proxy_miss::miss_of(
                    &app2, s2, &caller, &r, &name, &host,
                )))),
                p => p.map(|p| Shown::Page(Box::new(Err(p)))),
            };
        }
        package_of(&app2, &caller, &repo2, &name, &q.v, &host).map(|p| Shown::Page(Box::new(Ok(p))))
    })
    .await
    .map_err(|_| Error::Invalid(panicked()))
    .and_then(|x| x);
    let res = match res {
        Ok(Shown::Miss(m)) => return render(&*m),
        Ok(Shown::Page(p)) => Ok(*p),
        Err(e) => Err(e),
    };
    // Why the version shown (a proxy's: each) is not served: the
    // explain API's answer.
    match res {
        Ok(Ok(mut p)) => {
            p.s = super::brand::og_package(s, &v, &app, &headers, &repo, &name);
            let shown = Some(p.version.as_str());
            (p.why_head, p.why) = states::why_box(app, &v, &repo, &p.name, shown).await;
            render(&p)
        }
        Ok(Err(mut p)) => {
            p.s = super::brand::og_package(s, &v, &app, &headers, &repo, &name);
            (p.why_head, p.why) = states::why_box(app, &v, &repo, &p.name, None).await;
            render(&p)
        }
        Err(e) => page_err(s, e),
    }
}

/// The package page of `name` in `repo` as `caller` may see it, at
/// version `want` (empty: the latest). Blocking.
fn package_of(
    app: &App,
    caller: &Caller,
    repo: &str,
    name: &str,
    want: &str,
    host: &str,
) -> Result<PackagePage> {
    let r = app.repo_for(caller, repo, Role::Read)?;
    let nothing = || Error::NotFound(format!("no package {name} in {repo}"));
    if r.kind != Kind::Hosted {
        return Err(nothing());
    }
    let role = crate::serving::role(app, caller, &r);
    let admin = role >= Some(Role::Admin);
    let (states, state_rows) = states::states_of(app, &r, admin)?;
    let redactions: HashMap<pkgpod_base::Digest, pkgpod_engine::Redaction> = app
        .engine
        .redactions(r.id)?
        .into_iter()
        .map(|x| (x.sha256, x))
        .collect();
    let state_of = |v: &str| states.get(&(name.to_string(), v.to_string()));
    let objects = app.engine.objects();
    let cur = app.engine.current(&r)?.ok_or_else(nothing)?;
    let files = named(app, name, &[r.id])?;
    if files.is_empty() {
        return Err(nothing());
    }
    let mut versions = app.engine.package_versions(&r.name, name)?;
    versions.reverse();
    let latest = versions.first().cloned().unwrap_or_default();
    let version = if versions.iter().any(|v| v == want) {
        want.to_string()
    } else {
        latest.clone()
    };
    let deb = r.format == "deb";
    // A deb file's place is `<dist>/<component> <arch>`.
    let dist_of = |f: &pkgpod_engine::Found| -> String {
        f.extra.split('/').next().unwrap_or("").to_string()
    };
    // A files repository's place is the file's path, said elsewhere.
    let files_repo = r.format == "files";
    let places_of = |v: &str| -> String {
        let mut p: Vec<String> = files
            .iter()
            .filter(|f| f.version == v && !files_repo)
            .map(|f| if deb { dist_of(f) } else { f.extra.clone() })
            .collect();
        p.sort();
        p.dedup();
        p.join(", ")
    };
    let choices = versions
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let mut at: Vec<String> = Some(places_of(v))
                .filter(|x| !x.is_empty())
                .into_iter()
                .collect();
            if i == 0 && versions.len() > 1 {
                at.push("newest".into());
            }
            if let Some((st, _)) = state_of(v) {
                at.push(st.as_str().into());
            }
            let words = if at.is_empty() {
                v.clone()
            } else {
                format!("{v} ({})", at.join(", "))
            };
            (v.clone(), words, *v == version)
        })
        .collect();
    // As written (every few seconds), not flushed for a page.
    let counts = crate::serving::stats::by_package(app, &r.name, 30).unwrap_or_default();
    let downloads = counts
        .iter()
        .filter(|((n, _), _)| n == name)
        .map(|(_, c)| *c)
        .sum();
    // When each file came into the repository: the first version whose
    // served tree held its content.
    let mut kept: std::collections::HashMap<i64, Option<pkgpod_engine::Version>> =
        std::collections::HashMap::new();
    // As the API shows it to the viewer: who made it and from which
    // CI job, to who has logged in ([`api::shown_version`]).
    let mut version_of = |seq: i64| -> Option<pkgpod_engine::Version> {
        kept.entry(seq)
            .or_insert_with(|| {
                let mut v = app.engine.version(&r.name, seq).ok()?;
                api::shown_version(app, caller, &mut v);
                Some(v)
            })
            .clone()
    };
    let blob_of = |f: &pkgpod_engine::Found| match objects.resolve(&cur.root, &f.path) {
        Ok(Some(Entry::Blob { sha256, meta, .. })) => Some((sha256, meta)),
        _ => None,
    };
    let seen_of = |sha: &pkgpod_base::Digest| {
        app.engine
            .seen(sha)
            .ok()?
            .into_iter()
            .find(|x| x.repo == r.name)
    };
    // The version shown's first file, wherever it is among the rows (a
    // package of many files and versions has more than the tab shows):
    // what the page says of it.
    let shown = files
        .iter()
        .filter(|f| f.version == version)
        .find_map(|f| blob_of(f).map(|(sha, meta)| (f.clone(), sha, meta)));
    let first_seen = shown
        .as_ref()
        .and_then(|(_, sha, _)| seen_of(sha))
        .map(|x| (x.version, x.added, x.path));
    let now = pkgpod_base::now();
    let mut rows = Vec::new();
    for f in files.iter().take(PKG_ROWS) {
        let blob = blob_of(f);
        let seen = blob.as_ref().and_then(|(sha, _)| seen_of(sha));
        let made = seen.as_ref().and_then(|x| version_of(x.version));
        let (release, _, arch) = place_parts(&r.format, &f.extra);
        let served = match (&blob, deb && f.version == version) {
            (Some((sha, meta)), true) => {
                pool_path(app, &cur, f, sha, meta).unwrap_or_else(|| f.path.clone())
            }
            _ => f.path.clone(),
        };
        // Its state, its file's; what its admins may do to them.
        let st = state_of(&f.version);
        let mut badges = Vec::new();
        if let Some(st) = st {
            let row = state_rows
                .iter()
                .find(|x| x.name == name && x.version == f.version);
            badges.push(states::state_badge(st, row, admin, now));
        }
        let red = blob.as_ref().and_then(|(sha, _)| redactions.get(sha));
        if let Some(x) = red {
            badges.push(states::redacted_badge(x, admin, now));
        }
        let mut menu = Vec::new();
        let mut look = String::new();
        if admin {
            let what = format!("{name} {}", f.version);
            menu = states::state_items(name, &f.version, &what, st.map(|x| x.0));
            if let Some((sha, _)) = &blob {
                let file = match files_repo {
                    true => f.path.clone(),
                    false => format!("the file of {what}"),
                };
                menu.push(states::file_item(&sha.hex(), &file, red.is_some()));
                if red.is_some() {
                    look = states::look_href(&r.name, &sha.hex());
                }
            }
        }
        // Share…: of the version shown, a file served as it is, at the
        // path clients fetch it (a share link names the served tree's).
        let refused = matches!(st, Some((pkgpod_engine::State::Quarantined, _)));
        let shared = role >= Some(Role::Write)
            && f.version == version
            && !refused
            && red.is_none()
            && matches!(
                objects.resolve(&cur.served(), &served),
                Ok(Some(Entry::Blob { .. }))
            );
        let share = match shared {
            true => share_fill(&served, &format!("{name} {}", f.version)),
            false => String::new(),
        };
        rows.push(PkgVersionRow {
            badges,
            share,
            refused,
            redacted: red.is_some(),
            look,
            menu,
            release,
            arch,
            sha: blob.as_ref().map(|(sha, _)| sha.hex()).unwrap_or_default(),
            sha_short: blob
                .as_ref()
                .map(|(sha, _)| {
                    let h = sha.hex();
                    format!("{}…{}", &h[..8], &h[h.len() - 4..])
                })
                .unwrap_or_default(),
            served,
            ago: seen
                .as_ref()
                .map(|x| since(x.added, now))
                .unwrap_or_default(),
            version: f.version.clone(),
            place: f.extra.clone(),
            size: crate::serving::human(f.size),
            added: seen
                .as_ref()
                .map(|x| when(Some(x.added)))
                .unwrap_or_default(),
            seq: seen.as_ref().map(|x| x.version),
            actor: made.map(|m| m.actor).unwrap_or_default(),
            downloads: counts
                .get(&(name.to_string(), f.version.clone()))
                .copied()
                .unwrap_or(0),
            file: f.path.clone(),
            shown: f.version == version,
        });
    }
    let fmt = app.engine.format(&r.format)?;
    let signable = matches!(r.format.as_str(), "deb" | "rpm" | "arch");
    let signed = signable && r.settings.get("sign").and_then(Value::as_bool) != Some(false);
    let mut page = PackagePage {
        s: Shell::anon(),
        repo: r.name.clone(),
        format: r.format.clone(),
        format_title: fmt.title().to_string(),
        name: name.to_string(),
        version: version.clone(),
        latest: version == latest,
        places: places_of(&version),
        signed,
        summary: String::new(),
        about: String::new(),
        published: String::new(),
        by: String::new(),
        seq: None,
        downloads,
        choices,
        installs: Vec::new(),
        rows,
        relations_read: false,
        relations: Vec::new(),
        used_read: false,
        used_hosted: false,
        used_by: Vec::new(),
        used_looked: 0,
        used_all: true,
        used_more: String::new(),
        details: Vec::new(),
        labels: Vec::new(),
        provenance: Vec::new(),
        origin: String::new(),
        stated: Vec::new(),
        file: String::new(),
        fields: String::new(),
        files: Vec::new(),
        files_total: 0,
        files_none: String::new(),
        files_place: String::new(),
        href: pkg_href(&r.name, name),
        install: String::new(),
        meta: String::new(),
        came: String::new(),
        also: Vec::new(),
        can_write: false,
        others: Vec::new(),
        paths: Vec::new(),
        current: cur.seq,
        noun: removed_noun(&r.format),
        can_admin: admin,
        held: Vec::new(),
        why_head: String::new(),
        why: Vec::new(),
    };
    // Its uploads held for review, to the repository's admins.
    if admin {
        for h in app.engine.held_changes(r.id)? {
            for (n, v) in &h.items {
                if n == name {
                    page.held.push(HeldVersion {
                        version: v.clone(),
                        id: h.id,
                        why: why_held(&h),
                        by: format!("{}, {}", h.actor, since(h.created, now)),
                    });
                }
            }
        }
    }
    // What the viewer may do with it: copy it, remove it.
    page.can_write = role >= Some(Role::Write);
    if page.can_write {
        page.others = app
            .engine
            .repos()
            .unwrap_or_default()
            .into_iter()
            .filter(|o| o.format == r.format && o.name != r.name && o.kind.versioned())
            .filter(|o| crate::serving::role(app, caller, o) >= Some(Role::Write))
            .map(|o| o.name)
            .collect();
        let mut paths: Vec<String> = files
            .iter()
            .filter(|f| f.version == version)
            .map(|f| package_path(&f.path))
            .collect();
        paths.dedup();
        page.paths = paths;
    }
    page.also = also_in(app, caller, &r, name);
    let Some((f, sha, meta)) = shown else {
        page.files_none = "Not known: its file is not in the current version.".into();
        return Ok(page);
    };
    page.file = f.path.clone();
    page.fields = match meta.get("control").and_then(Value::as_str) {
        Some(c) => c.to_string(),
        None => {
            let mut m = meta.clone();
            if let Some(o) = m.as_object_mut() {
                o.retain(|_, v| v.to_string().len() < 4000);
            }
            serde_json::to_string_pretty(&m).unwrap_or_default()
        }
    };
    // Who made the version it came in with, and from where.
    if let Some((seq, added, served)) = &first_seen {
        page.seq = Some(*seq);
        page.published = when(Some(*added));
        if let Some(made) = version_of(*seq) {
            // A dump's import is no one's: said once ("imported from a
            // dump").
            if !dump_import(&made.origin) {
                page.by = made.actor.clone();
            }
            if let Some(p) = made.provenance.as_ref().and_then(Value::as_object) {
                page.provenance = p.iter().map(|(k, v)| (k.clone(), s(v))).collect();
            }
            page.origin = origin_words(app, caller, &made.origin);
        }
        // The labels whose version holds this very file.
        let mut labels: Vec<String> = app
            .engine
            .holding(&r, served, &sha)
            .unwrap_or_default()
            .into_iter()
            .flat_map(|v| v.labels)
            .collect();
        labels.sort();
        labels.dedup();
        page.labels = labels;
    }
    // What it says of itself.
    let urls = r.setting_list("urls");
    let base = base_url(app, &r, &urls, host);
    let mut details = Vec::new();
    if deb {
        if let Some(c) = control_of(&meta) {
            let (first, rest) = description(c.get("Description").unwrap_or(""));
            page.summary = first;
            page.about = rest;
            for k in ["Maintainer", "Homepage"] {
                if let Some(v) = c.get(k).filter(|v| !v.is_empty()) {
                    page.stated.push((k.to_string(), v.to_string()));
                }
            }
            if let Some(a) = c.get("Architecture") {
                details.push(("Arch".to_string(), a.to_string()));
            }
            if let Some(i) = c
                .get("Installed-Size")
                .and_then(|i| i.trim().parse::<u64>().ok())
            {
                details.push(("Installed".to_string(), crate::serving::human(i * 1024)));
            }
            let section: Vec<&str> = ["Section", "Priority"]
                .iter()
                .filter_map(|k| c.get(k))
                .collect();
            if !section.is_empty() {
                details.push(("Section".to_string(), section.join(" · ")));
            }
        }
        page.files_place = f.extra.clone();
        match files_of(&r.store(), &sha, !caller.is_anonymous()) {
            Ok(mut files) => {
                page.files_total = files.len();
                files.truncate(FILES_SHOWN);
                page.files = files;
            }
            Err(why) => page.files_none = why,
        }
    } else {
        for k in ["summary", "description"] {
            if let Some(t) = meta
                .get(k)
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
            {
                if page.summary.is_empty() {
                    page.summary = t.lines().next().unwrap_or("").to_string();
                } else if page.about.is_empty() {
                    page.about = t.to_string();
                }
            }
        }
        for (k, label) in [
            ("license", "License"),
            ("homepage", "Homepage"),
            ("author", "Author"),
            ("maintainer", "Maintainer"),
        ] {
            if let Some(t) = meta
                .get(k)
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
            {
                page.stated.push((label.to_string(), t.to_string()));
            }
        }
    }
    // What it names, and what names it: in the repositories and the
    // mirrors of its format its viewer reads.
    if matches!(r.format.as_str(), "deb" | "rpm" | "arch" | "apk") {
        let mirrors = mirror_listings(app, caller, &r.format);
        let own = match r.format.as_str() {
            // A deb package without its control text depends on nothing
            // said.
            "deb" => Some(relations_of("deb", &meta).unwrap_or_default()),
            "rpm" => rpm_requires(&r.store(), &meta),
            f => relations_of(f, &meta),
        };
        if let Some(own) = own {
            let readable = readable_ids(app, caller, &r.format);
            page.relations_read = true;
            for (field, text, names) in own {
                page.relations.push(Relation {
                    field,
                    by_name: !names.is_empty(),
                    found: found_where(app, &r, &names, &readable, &mirrors),
                    text,
                });
            }
        }
        // A hosted RPM package's requirements are in its repodata
        // parts, one file each: not read for this.
        page.used_hosted = r.format != "rpm";
        let (mut used, looked, all) = if page.used_hosted {
            used_by(app, caller, &r, name)
        } else {
            (Vec::new(), 0, true)
        };
        page.used_read = true;
        page.used_more = used_in_mirrors(&mirrors, &r.format, name, &mut used);
        page.used_by = used;
        page.used_looked = looked;
        page.used_all = all;
    }
    let mut at: Vec<String> = files
        .iter()
        .filter(|x| x.version == version)
        .map(|x| x.extra.clone())
        .collect();
    at.dedup();
    details.insert(0, ("Where".to_string(), at.join(", ")));
    details.push(("Size".to_string(), crate::serving::human(f.size)));
    details.push(("SHA-256".to_string(), sha.hex()));
    page.details = details;
    // How to install it.
    let step = |label: &str, text: String| UseLine {
        label: label.to_string(),
        text,
    };
    let way = |id: &'static str, label: &'static str, steps: Vec<UseLine>| Method {
        id,
        label,
        lead: String::new(),
        steps,
    };
    // Its head's line: size, release, arch; and how it came.
    let shown_rows: Vec<&PkgVersionRow> = page.rows.iter().filter(|x| x.shown).collect();
    let mut rels: Vec<String> = shown_rows
        .iter()
        .map(|x| x.release.clone())
        .filter(|x| !x.is_empty())
        .collect();
    rels.sort();
    rels.dedup();
    let mut archs: Vec<String> = shown_rows
        .iter()
        .map(|x| x.arch.clone())
        .filter(|x| !x.is_empty())
        .collect();
    archs.sort();
    archs.dedup();
    page.meta = [
        crate::serving::human(f.size),
        rels.join(", "),
        archs.join(", "),
    ]
    .into_iter()
    .filter(|x| !x.is_empty())
    .collect::<Vec<_>>()
    .join(", ");
    if let Some((seq, added, _)) = &first_seen {
        let verb = match version_of(*seq).map(|v| v.origin) {
            Some(pkgpod_engine::Origin::Upload) => "uploaded",
            Some(o) if dump_import(&o) => "imported from a dump",
            _ => "added",
        };
        let by = if page.by.is_empty() {
            String::new()
        } else {
            format!(" by {}", page.by)
        };
        page.came = format!("{verb}{by} {}", since(*added, now));
    }
    if deb {
        page.installs.push(way(
            "apt",
            "apt",
            vec![step("Install", format!("sudo apt install {name}"))],
        ));
        page.installs.push(way(
            "pin",
            "This version",
            vec![step(
                "Install this version",
                format!("sudo apt install {name}={version}"),
            )],
        ));
        if let Some(p) = pool_path(app, &cur, &f, &sha, &meta) {
            page.installs.push(way(
                "file",
                ".deb file",
                vec![step("Download", format!("curl -fLO {base}{p}"))],
            ));
        }
    } else {
        let lines: Vec<UseLine> = usage(app, &r, &urls, host, "")
            .into_iter()
            .filter(|l| {
                let w = l.label.to_lowercase();
                w.starts_with("install") || w.starts_with("pull")
            })
            .map(|l| step(&l.label, with_name(&l.text, name)))
            .collect();
        if !lines.is_empty() {
            page.installs.push(way("use", "Install", lines));
        }
        if let Some(t) = this_version(&r.format, name, &version) {
            page.installs.push(way(
                "pin",
                "This version",
                vec![step("Install this version", t)],
            ));
        }
    }
    page.install = page
        .installs
        .iter()
        .find(|w| w.id == "pin")
        .or(page.installs.first())
        .and_then(|w| w.steps.first())
        .map(|s| s.text.clone())
        .unwrap_or_default();
    Ok(page)
}

/// The packages named `name` in the repositories of `r`'s format other
/// than `r` that `caller` reads, a row a version in each (at most 50),
/// with how each got there: the version that first held its file there,
/// in words ([`origin_words`]), by whom, how long ago.
fn also_in(app: &App, caller: &Caller, r: &pkgpod_engine::RepoInfo, name: &str) -> Vec<AlsoIn> {
    let ids: Vec<i64> = readable_ids(app, caller, &r.format)
        .into_iter()
        .filter(|id| *id != r.id)
        .collect();
    let Ok(hits) = named(app, name, &ids) else {
        return Vec::new();
    };
    let now = pkgpod_base::now();
    let mut out: Vec<AlsoIn> = Vec::new();
    for h in hits {
        if out.len() >= 50 {
            break;
        }
        if out
            .iter()
            .any(|a| a.repo == h.repo && a.version == h.version)
        {
            continue;
        }
        let Ok(o) = app.engine.repo(&h.repo) else {
            continue;
        };
        let how = app
            .engine
            .current(&o)
            .ok()
            .flatten()
            .and_then(
                |cur| match app.engine.objects().resolve(&cur.root, &h.path) {
                    Ok(Some(Entry::Blob { sha256, .. })) => Some(sha256),
                    _ => None,
                },
            )
            .and_then(|sha| app.engine.seen(&sha).ok())
            .and_then(|seen| seen.into_iter().find(|x| x.repo == o.name))
            .and_then(|x| {
                let mut v = app.engine.version(&o.name, x.version).ok()?;
                api::shown_version(app, caller, &mut v);
                let mut words = origin_words(app, caller, &v.origin);
                if !v.actor.is_empty() && !dump_import(&v.origin) {
                    words.push_str(&format!(" by {}", v.actor));
                }
                Some(format!(
                    "{words}, {} in v{}",
                    since(x.added, now),
                    x.version
                ))
            })
            .unwrap_or_default();
        out.push(AlsoIn {
            kind: match o.kind {
                Kind::Hosted => "Hosted",
                Kind::Mirror => "Mirror",
                Kind::Proxy => "Proxy",
                Kind::Group => "Group",
            },
            href: format!(
                "{}?v={}",
                pkg_href(&h.repo, &h.name),
                crate::serving::percent_encode(&h.version)
            ),
            repo: h.repo,
            version: h.version,
            how,
        });
    }
    out
}

/// The files of deb package blob `sha`, as its upload listed them
/// ([`pkgpod_deb::contents`]), or why there are none: not read at its
/// upload, or uploaded before pkgpod read them (and, where `how`, what
/// in Settings reads them: not to who has not logged in). A list that
/// cannot be read now is said in fixed words (its error names the
/// store's paths) and logged.
pub(crate) fn files_of(
    store: &pkgpod_base::store::Store,
    sha: &pkgpod_base::Digest,
    how: bool,
) -> Result<Vec<String>, String> {
    use pkgpod_deb::contents;
    match contents::files_of(store, sha) {
        Some(Ok(files)) => Ok(files),
        None if !how => Err("No list: uploaded before lists were kept.".into()),
        None => Err(
            "No list: uploaded before lists were kept. Publishing its dist again \
             (Republish, in Settings) reads it."
                .into(),
        ),
        Some(Err(why)) => {
            let kept = store
                .read_side(sha, contents::SIDE)
                .ok()
                .flatten()
                .is_some_and(|d| d.starts_with(b"no list: "));
            if kept {
                Err(format!("No list: {}.", why.trim_end_matches('.')))
            } else {
                tracing::warn!("the files of {}: {why}", sha.hex());
                Err("No list: it could not be read now (the server's log says why).".into())
            }
        }
    }
}

/// Where a deb file is served: its pool path in the current version's
/// served tree, as the publish put it there.
fn pool_path(
    app: &App,
    cur: &pkgpod_engine::Version,
    f: &pkgpod_engine::Found,
    sha: &pkgpod_base::Digest,
    meta: &Value,
) -> Option<String> {
    use pkgpod_deb::pool::Layout;
    let comp = f.path.strip_prefix("dists/")?.split('/').nth(1)?;
    let get = |k: &str| meta.get(k).and_then(Value::as_str).unwrap_or("");
    let (pkg, ver, arch) = (get("package"), get("version"), get("architecture"));
    let source = Some(get("source")).filter(|s| !s.is_empty()).unwrap_or(pkg);
    let view = cur.served();
    let objects = app.engine.objects();
    let layout = match objects.resolve(&view, "dists/_pool").ok()? {
        Some(Entry::Value { value }) => value.as_str().and_then(Layout::parse),
        _ => None,
    }
    .unwrap_or(Layout::Name);
    let p = format!(
        "{}/{pkg}_{}_{arch}.deb",
        layout.dir(comp, source, &sha.hex()).ok()?,
        pkgpod_deb::version::without_epoch(ver)
    );
    matches!(objects.resolve(&view, &p), Ok(Some(Entry::Blob { sha256, .. })) if sha256 == *sha)
        .then_some(p)
}

/// The catalog rows of the package named `name` (that name, not a part
/// of one) in the repositories of `ids`: by repository, then path.
pub(crate) fn named(app: &App, name: &str, ids: &[i64]) -> Result<Vec<pkgpod_engine::Found>> {
    let ids = json!(ids).to_string();
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT r.name, r.format, c.path, c.name, c.version, c.extra, c.size
             FROM catalog c JOIN repos r ON r.id = c.repo
             WHERE c.name = ?1 AND c.repo IN (SELECT value FROM json_each(?2))
             ORDER BY r.name, c.path",
        )?;
        st.query_map(rusqlite::params![name, ids], |x| {
            Ok(pkgpod_engine::Found {
                repo: x.get(0)?,
                format: x.get(1)?,
                path: x.get(2)?,
                name: x.get(3)?,
                version: x.get(4)?,
                extra: x.get(5)?,
                size: x.get::<_, i64>(6)? as u64,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?)
}

/// The ids of the repositories of `format` that `caller` reads.
fn readable_ids(app: &App, caller: &Caller, format: &str) -> Vec<i64> {
    app.engine
        .repos()
        .unwrap_or_default()
        .into_iter()
        .filter(|o| o.format == format)
        .filter(|o| crate::serving::role(app, caller, o) >= Some(Role::Read))
        .map(|o| o.id)
        .collect()
}

/// The mirrors of `format` `caller` reads that have a listing (read as
/// a sync ended; one that has none yet is made in the background), by
/// name.
fn mirror_listings(
    app: &App,
    caller: &Caller,
    format: &str,
) -> Vec<(String, std::sync::Arc<crate::jobs::mirror_index::Listing>)> {
    let mut out: Vec<_> = app
        .engine
        .repos()
        .unwrap_or_default()
        .into_iter()
        .filter(|o| o.format == format && crate::jobs::mirror_index::listed(o))
        .filter(|o| crate::serving::role(app, caller, o) >= Some(Role::Read))
        .filter_map(|o| Some((o.name.clone(), crate::jobs::mirror_index::listing(app, &o)?)))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// A mirror's Packages tab filtered by `name`, in `dist` (empty: its
/// first), where that name of it is shown.
pub(crate) fn mirror_list_href(mirror: &str, name: &str, dist: &str) -> String {
    let enc = |v: &str| crate::serving::percent_encode(v).replace('+', "%2B");
    let dist = match dist {
        "" => String::new(),
        d => format!("&dist={}", enc(d)),
    };
    format!("/r/{}?tab=packages&q={}{dist}", enc(mirror), enc(name))
}

/// The packages of `names` in the repositories of `readable` (those of
/// `r`'s format its viewer reads), `r` first: (address, `version in
/// repo`), one per name; and in the mirrors of `mirrors` (those its
/// viewer reads): `name in debian: trixie, bookworm and 2 more`.
fn found_where(
    app: &App,
    r: &pkgpod_engine::RepoInfo,
    names: &[String],
    readable: &[i64],
    mirrors: &[(String, std::sync::Arc<crate::jobs::mirror_index::Listing>)],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let f = app.engine.format(&r.format).ok();
    for n in names {
        let Ok(mut hits) = named(app, n, readable) else {
            continue;
        };
        // This repository's first, then the newest version.
        hits.sort_by(|a, b| {
            (a.repo != r.name)
                .cmp(&(b.repo != r.name))
                .then_with(|| match &f {
                    Some(f) => f.version_cmp(&b.version, &a.version),
                    None => std::cmp::Ordering::Equal,
                })
        });
        if let Some(h) = hits.into_iter().next() {
            let words = if h.repo == r.name {
                format!("{} {} here", h.name, h.version)
            } else {
                format!("{} {} in {}", h.name, h.version, h.repo)
            };
            out.push((pkg_href(&h.repo, &h.name), words));
        }
        for (m, x) in mirrors {
            if let Some(i) = x.find(n) {
                let on = x.dists_of(i);
                let words = format!("{n} in {}", in_mirror(m, &on));
                out.push((mirror_list_href(m, n, x.first_place(i)), words));
            }
        }
    }
    out
}

/// Mirror `m` and the dists `on` of it (its own, newest first), short:
/// `debian: trixie, bookworm, bullseye and 4 more`.
fn in_mirror(m: &str, on: &[&str]) -> String {
    match on {
        [] => m.to_string(),
        [a] => format!("{m}: {a}"),
        [a, b] => format!("{m}: {a} and {b}"),
        [a, b, c] => format!("{m}: {a}, {b} and {c}"),
        [a, b, c, rest @ ..] => format!("{m}: {a}, {b}, {c} and {} more", rest.len()),
    }
}

/// The packages of `mirrors` (of `format`) whose relations name
/// `name`, after `used` (the hosted ones'), [`USED_FROM_MIRRORS`] at
/// most; how many more there are, in words (empty: none).
fn used_in_mirrors(
    mirrors: &[(String, std::sync::Arc<crate::jobs::mirror_index::Listing>)],
    format: &str,
    name: &str,
    used: &mut Vec<UsedBy>,
) -> String {
    let mut shown = 0;
    let mut more: Vec<String> = Vec::new();
    for (m, x) in mirrors {
        let Some(i) = x.find(name) else { continue };
        let mut left = 0usize;
        for (j, relation, how) in x.used_by(i) {
            if shown >= USED_FROM_MIRRORS {
                left += 1;
                continue;
            }
            shown += 1;
            let on = x.dists_of(j);
            let relation = crate::jobs::mirror_index::relation_word(format, relation);
            used.push(UsedBy {
                href: mirror_list_href(m, x.name(j), x.first_place(j)),
                name: x.name(j).to_string(),
                version: x
                    .files(j)
                    .next()
                    .map(|f| f.version.to_string())
                    .unwrap_or_default(),
                repo: in_mirror(m, &on),
                relation: format!("{relation}: {how}"),
            });
        }
        if left > 0 {
            more.push(format!(
                "{} more in {m}",
                super::repo_hosted::thousands(left as i64)
            ));
        }
    }
    if more.is_empty() {
        String::new()
    } else {
        format!("And {}.", more.join(", "))
    }
}

/// The packages of `r`'s format (deb, Arch, Alpine) of the hosted
/// repositories `caller` reads whose relations name `name`; how many
/// were looked at, and whether that was all of them ([`USED_BY_LOOK`]).
fn used_by(
    app: &App,
    caller: &Caller,
    r: &pkgpod_engine::RepoInfo,
    name: &str,
) -> (Vec<UsedBy>, usize, bool) {
    let mut out = Vec::new();
    let mut looked = 0;
    let repos = app.engine.repos().unwrap_or_default();
    let mut repos: Vec<_> = repos
        .into_iter()
        .filter(|o| o.format == r.format && o.kind == Kind::Hosted)
        .filter(|o| crate::serving::role(app, caller, o) >= Some(Role::Read))
        .collect();
    repos.sort_by_key(|o| o.name != r.name);
    for o in repos {
        let Some(root) = app.engine.current(&o).ok().flatten().map(|v| v.root) else {
            continue;
        };
        for f in app
            .engine
            .search("", Some(&o.name), USED_BY_LOOK)
            .unwrap_or_default()
        {
            if looked >= USED_BY_LOOK {
                return (out, looked, false);
            }
            looked += 1;
            if f.name == name
                || out
                    .iter()
                    .any(|u: &UsedBy| u.repo == o.name && u.name == f.name)
            {
                continue;
            }
            let Ok(Some(Entry::Blob { meta, .. })) = app.engine.objects().resolve(&root, &f.path)
            else {
                continue;
            };
            let Some(rels) = relations_of(&o.format, &meta) else {
                continue;
            };
            let hit = rels
                .into_iter()
                .find(|(_, _, names)| names.iter().any(|n| n == name))
                .map(|(field, rel, _)| format!("{field}: {rel}"));
            if let Some(relation) = hit {
                out.push(UsedBy {
                    href: pkg_href(&o.name, &f.name),
                    name: f.name.clone(),
                    version: f.version.clone(),
                    repo: o.name.clone(),
                    relation,
                });
            }
        }
    }
    (out, looked, true)
}

/// Whether a version was made by taking in a dump (its rows' actor is
/// "import", no one's).
pub(crate) fn dump_import(o: &pkgpod_engine::Origin) -> bool {
    o.from_dump()
}

/// Where a version came from, in words; a repository it names only to
/// who may read it.
pub(crate) fn origin_words(app: &App, caller: &Caller, o: &pkgpod_engine::Origin) -> String {
    use pkgpod_engine::Origin;
    let reads = |repo: &str| {
        app.engine
            .repo(repo)
            .is_ok_and(|r| crate::serving::role(app, caller, &r) >= Some(Role::Read))
    };
    match o {
        Origin::Create => "made with the repository".into(),
        Origin::Upload => "an upload".into(),
        Origin::Change => "a change of the repository".into(),
        Origin::Cleanup => "a cleanup".into(),
        Origin::Rollback { version } => format!("a rollback to @{version}"),
        Origin::Promote { repo, version } => match (repo, version) {
            (Some(p), Some(v)) if reads(p) => format!("promoted from {p} @{v}"),
            (Some(p), None) if reads(p) => format!("promoted from {p}"),
            _ => "promoted from another repository".into(),
        },
        Origin::Republish => "published again".into(),
        Origin::Import { dump: true, .. } => "imported from a dump".into(),
        Origin::Import { .. } => "an import".into(),
        Origin::Hotfix {
            label,
            version,
            repo,
            ..
        } => match repo {
            Some(p) if reads(p) => format!("a hotfix on {label} (@{version}) from {p}"),
            Some(_) => format!("a hotfix on {label} (@{version}) from another repository"),
            None => format!("a hotfix on {label} (@{version})"),
        },
        Origin::Sync { serial: Some(n) } => {
            format!("a mirror's sync, of the upstream's archive serial {n}")
        }
        Origin::Sync { serial: None } => "a mirror's sync".into(),
    }
}

/// [`package_of`]'s page of `name` in `repo`, as `caller` sees it.
#[cfg(test)]
pub(crate) fn package_of_for_tests(
    app: &App,
    caller: &Caller,
    repo: &str,
    name: &str,
) -> PackagePage {
    package_of(app, caller, repo, name, "", "localhost").unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_package_relations_and_addresses() {
        assert_eq!(
            relation_names("libc6 (>= 2.36) | libc6.1:any [amd64], hello-data (= 1.0)"),
            ["libc6", "libc6.1", "hello-data"]
        );
        assert_eq!(relation_names(" "), Vec::<String>::new());
        let arch = json!({"info": {"depend": ["glibc>=2.38", "libalpm.so=15-64"]}});
        assert_eq!(
            relations_of("arch", &arch).unwrap(),
            [
                (
                    "Depends",
                    "glibc>=2.38".to_string(),
                    vec!["glibc".to_string()]
                ),
                ("Depends", "libalpm.so=15-64".to_string(), vec![])
            ]
        );
        assert_eq!(relations_of("arch", &json!({"info": {}})).unwrap(), []);
        assert!(relations_of("rpm", &json!({"frag": "aa"})).is_none());
        assert_eq!(pkg_href("npm", "@team/lib"), "/r/npm/p/@team/lib");
        assert_eq!(pkg_href("web", "a b"), "/r/web/p/a%20b");
        assert_eq!(
            description("Says hello\n It greets.\n .\n Twice."),
            ("Says hello".to_string(), "It greets.\n\nTwice.".to_string())
        );
    }

    /// A package's files as its upload listed them; where there are
    /// none, why: none kept (uploaded before lists were), the reason
    /// kept, or fixed words for a list unreadable now (its error names
    /// the store's paths).
    #[test]
    fn console_package_files_say_why_none() {
        use pkgpod_deb::contents::{SIDE, keep};
        let d = tempfile::tempdir().unwrap();
        let store = pkgpod_base::store::Store::new(d.path().join("store"));
        let sha = |b: &[u8]| pkgpod_base::Digest::of(b);
        let files = vec![
            "usr/bin/hello".to_string(),
            "usr/share/doc/hello/copyright".into(),
        ];
        keep(&store, &sha(b"hello"), &Ok(files.clone())).unwrap();
        assert_eq!(files_of(&store, &sha(b"hello"), true), Ok(files));
        let none = files_of(&store, &sha(b"old"), true).unwrap_err();
        assert!(none.contains("uploaded before lists were kept"), "{none}");
        assert!(none.contains("(Republish, in Settings)"), "{none}");
        let guest = files_of(&store, &sha(b"old"), false).unwrap_err();
        assert_eq!(guest, "No list: uploaded before lists were kept.");
        keep(
            &store,
            &sha(b"bz2"),
            &Err("data.tar.bz2 is not read".into()),
        )
        .unwrap();
        assert_eq!(
            files_of(&store, &sha(b"bz2"), true),
            Err("No list: data.tar.bz2 is not read.".to_string())
        );
        store
            .put_side(&sha(b"bad"), SIDE, &[0x1f, 0x8b, 0, 0])
            .unwrap();
        let bad = files_of(&store, &sha(b"bad"), true).unwrap_err();
        assert!(bad.contains("could not be read now"), "{bad}");
        assert!(!bad.contains(&d.path().display().to_string()), "{bad}");
    }

    /// The version shown is told of (its file, its details) though its
    /// file is past the rows the Versions tab shows.
    #[test]
    fn console_package_head_of_a_version_past_the_rows_shown() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        let paths: Vec<String> = (0..PKG_ROWS + 50)
            .map(|i| format!("a/hello-{i:03}.txt"))
            .chain(["z/hello-2.0.0.txt".to_string()])
            .collect();
        app.engine
            .change(&r, "test", |cx, e| {
                for p in &paths {
                    let (sha, size) = cx.store.put_bytes(p.as_bytes())?;
                    e.put(p, Entry::blob(sha, size, json!({})))?;
                }
                Ok("hello".into())
            })
            .unwrap();
        // The catalog as a package's: many files of 1.0.0, then 2.0.0.
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE catalog SET name = 'hello',
                         version = CASE WHEN path LIKE 'z/%' THEN '2.0.0' ELSE '1.0.0' END
                     WHERE repo = ?1",
                    [r.id],
                )
            })
            .unwrap();
        let admin = Caller {
            user: app.auth.users().unwrap().into_iter().next(),
            scope: None,
        };
        let p = package_of(&app, &admin, "acme", "hello", "", "pkg.example.org").unwrap();
        assert_eq!(p.version, "2.0.0");
        assert_eq!(p.rows.len(), PKG_ROWS);
        assert!(p.rows.iter().all(|x| x.version == "1.0.0"));
        assert_eq!(p.file, "z/hello-2.0.0.txt");
        assert_eq!(p.seq, Some(2), "{:?}", p.files_none);
        assert!(p.details.iter().any(|(k, _)| k == "SHA-256"));
    }

    /// A relation's package is found by its very name, however many
    /// packages have it in theirs, in the repositories of the format the
    /// viewer reads: this one first, else the newest version; one it
    /// may not read is not named.
    #[test]
    fn console_package_relations_find_the_very_name() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let repo = |name: &str, format: &str, visibility: &str| {
            let mut settings = json!({"visibility": visibility});
            if format == "deb" {
                settings["sign"] = json!(false);
            }
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: format.into(),
                kind: Kind::Hosted,
                storage: None,
                settings,
            };
            app.engine.create_repo(n, "test").unwrap()
        };
        let put = |r: &pkgpod_engine::RepoInfo, name: &str, version: &str| {
            app.db
                .write(|tx| {
                    tx.execute(
                        "INSERT INTO catalog (repo, path, name, version, extra, size)
                         VALUES (?1, ?2, ?3, ?4, 'noble/main all', 1)",
                        rusqlite::params![r.id, format!("{name}_{version}.deb"), name, version],
                    )
                })
                .unwrap();
        };
        let web = repo("web", "deb", "public");
        let lots = repo("lots", "deb", "public");
        let zzz = repo("zzz", "deb", "public");
        let hid = repo("hid", "deb", "private");
        let npm = repo("js", "npm", "public");
        // Before it by name, every one holding it.
        for i in 0..250 {
            put(&lots, &format!("afoo-{i}"), "1.0");
        }
        put(&zzz, "foo", "1.0");
        put(&zzz, "foo", "1.2");
        put(&hid, "foo", "2.0");
        put(&npm, "foo", "9.0");
        let anon = Caller::anonymous();
        let admin = Caller {
            user: app.auth.users().unwrap().into_iter().next(),
            scope: None,
        };
        let found = |c: &Caller| {
            found_where(
                &app,
                &web,
                &["foo".into(), "bar".into()],
                &readable_ids(&app, c, "deb"),
                &mirror_listings(&app, c, "deb"),
            )
        };
        let at = |repo: &str, words: &str| vec![(format!("/r/{repo}/p/foo"), words.to_string())];
        assert_eq!(found(&anon), at("zzz", "foo 1.2 in zzz"));
        assert_eq!(found(&admin), at("hid", "foo 2.0 in hid"));
        put(&web, "foo", "0.1");
        assert_eq!(found(&admin), at("web", "foo 0.1 here"));
        // In the mirrors the viewer reads too, from their listings: a
        // name a hosted one has not ("bar") as well.
        let pkg = |n: &str| format!("Package: {n}\nVersion: 1.0\nArchitecture: all\n\n");
        let both = format!("{}{}", pkg("foo"), pkg("bar"));
        crate::jobs::mirror_index::test_mirror(&app, "debian", "public", &both);
        crate::jobs::mirror_index::test_mirror(&app, "secret", "private", &pkg("bar"));
        // Linked to its Packages tab filtered by the name, in its dist.
        let mirror = |m: &str, n: &str| {
            (
                format!("/r/{m}?tab=packages&q={n}&dist=stable"),
                format!("{n} in {m}: stable"),
            )
        };
        let mut want = at("web", "foo 0.1 here");
        want.extend([mirror("debian", "foo"), mirror("debian", "bar")]);
        assert_eq!(found(&anon), want);
        let all = found(&admin);
        assert!(all.contains(&mirror("secret", "bar")), "{all:?}");
    }

    /// A version a dump's import made is said once, as no one's: not
    /// "an import, by import"; an import job's stays one, by its actor.
    #[test]
    fn console_package_dump_import_said_once() {
        use pkgpod_engine::Origin;
        let (_d, app) = crate::serving::proxy::tests::app();
        let anon = Caller::anonymous();
        let dump = Origin::Import {
            dump: true,
            version: Some(10),
            was: Some(Box::new(Origin::Upload)),
        };
        let job = Origin::Import {
            dump: false,
            version: None,
            was: None,
        };
        assert_eq!(origin_words(&app, &anon, &dump), "imported from a dump");
        assert!(dump_import(&dump) && !dump_import(&job));
        assert_eq!(origin_words(&app, &anon, &job), "an import");
    }

    /// A mirror's dists are said short: three, then how many more.
    #[test]
    fn console_package_says_a_mirror_s_dists_short() {
        assert_eq!(in_mirror("debian", &[]), "debian");
        assert_eq!(in_mirror("debian", &["trixie"]), "debian: trixie");
        assert_eq!(
            in_mirror("debian", &["trixie", "bookworm"]),
            "debian: trixie and bookworm"
        );
        assert_eq!(
            in_mirror("debian", &["trixie", "bookworm", "bullseye"]),
            "debian: trixie, bookworm and bullseye"
        );
        let all = ["trixie", "bookworm", "bullseye", "forky", "sid", "a", "b"];
        assert_eq!(
            in_mirror("debian", &all),
            "debian: trixie, bookworm, bullseye and 4 more"
        );
    }

    /// Used by names the packages of the mirrors the viewer reads whose
    /// relations name it, a number of them, then how many more.
    #[test]
    fn console_package_used_by_in_mirrors() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let mut text = String::from("Package: hello\nVersion: 1.0\nArchitecture: all\n\n");
        for i in 0..USED_FROM_MIRRORS + 3 {
            text.push_str(&format!(
                "Package: user-{i:03}\nVersion: 1.0\nArchitecture: amd64\nDepends: libc6, hello (>= 1.0)\n\n"
            ));
        }
        text.push_str("Package: zz-tool\nVersion: 2.0\nArchitecture: amd64\nSuggests: hello\n\n");
        crate::jobs::mirror_index::test_mirror(&app, "debian", "public", &text);
        crate::jobs::mirror_index::test_mirror(&app, "secret", "private", &text);
        let mut used = Vec::new();
        let more = used_in_mirrors(
            &mirror_listings(&app, &Caller::anonymous(), "deb"),
            "deb",
            "hello",
            &mut used,
        );
        assert_eq!(used.len(), USED_FROM_MIRRORS);
        assert_eq!(more, "And 4 more in debian.");
        let u = &used[0];
        assert_eq!(
            (u.href.as_str(), u.name.as_str(), u.version.as_str()),
            (
                "/r/debian?tab=packages&q=user-000&dist=stable",
                "user-000",
                "1.0"
            )
        );
        // The relation as a hosted row says it.
        assert_eq!(
            (u.repo.as_str(), u.relation.as_str()),
            ("debian: stable", "Depends: hello (>= 1.0)")
        );
        let mut none = Vec::new();
        let more = used_in_mirrors(
            &mirror_listings(&app, &Caller::anonymous(), "deb"),
            "deb",
            "nothing",
            &mut none,
        );
        assert!(none.is_empty() && more.is_empty());
    }

    /// A hosted RPM package's page says what it requires, from its
    /// repodata parts (a file or a capability not looked up), and which
    /// packages of the RPM mirrors require it; hosted ones are not read
    /// for that, and it says so.
    #[test]
    fn console_rpm_package_requires_and_is_required() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let repo = |name: &str, kind: Kind, settings: Value| {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: "rpm".into(),
                kind,
                storage: None,
                settings,
            };
            app.engine.create_repo(n, "test").unwrap()
        };
        let pkg = |n: &str, req: &str| {
            format!(
                r#"<package type="rpm"><name>{n}</name><arch>x86_64</arch><version epoch="0" ver="1.0" rel="1"/><checksum type="sha256" pkgid="YES">bb</checksum><size package="5"/><location href="Packages/{n}-1.0-1.x86_64.rpm"/><format><rpm:requires>{req}</rpm:requires></format></package>"#
            )
        };
        let m = repo(
            "el",
            Kind::Mirror,
            json!({"source": "http://127.0.0.1:9/", "repos": ["el9"]}),
        );
        let repodata = m.tree_dir().join("el9/repodata");
        std::fs::create_dir_all(&repodata).unwrap();
        let repomd = r#"<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary"><checksum type="sha256">aa</checksum><location href="repodata/aa-primary.xml"/></data></repomd>"#;
        std::fs::write(repodata.join("repomd.xml"), repomd).unwrap();
        let primary = format!(
            r#"<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm">{}{}{}</metadata>"#,
            pkg("glibc", ""),
            pkg("hello", ""),
            pkg("acme", r#"<rpm:entry name="hello" flags="GE" ver="1.0"/>"#)
        );
        std::fs::write(repodata.join("aa-primary.xml"), primary).unwrap();
        let never = std::sync::atomic::AtomicBool::new(false);
        crate::jobs::mirror_index::refresh(&m, &never, &|_| {});
        // A hosted package, as an upload of it would be kept.
        let r = repo("web", Kind::Hosted, json!({"sign": false}));
        let req = r#"<rpm:entry name="glibc" flags="GE" ver="2.34"/><rpm:entry name="/bin/sh"/>"#;
        app.engine
            .change(&r, "test", |cx, e| {
                let parts = json!({"primary": pkg("hello", req), "filelists": "", "other": ""});
                let (frag, _) = cx.store.put_bytes(parts.to_string().as_bytes())?;
                let (sha, size) = cx.store.put_bytes(b"hello")?;
                let meta = json!({"name": "hello", "epoch": "0", "version": "1.0", "release": "1",
                    "arch": "x86_64", "summary": "", "frag": frag.hex()});
                e.put(
                    "x86_64/hello-1.0-1.x86_64.rpm",
                    Entry::blob(sha, size, meta),
                )?;
                Ok("hello".into())
            })
            .unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE catalog SET name = 'hello', version = '1.0-1' WHERE repo = ?1",
                    [r.id],
                )
            })
            .unwrap();
        let admin = Caller {
            user: app.auth.users().unwrap().into_iter().next(),
            scope: None,
        };
        let p = package_of_for_tests(&app, &admin, "web", "hello");
        let said: Vec<(&str, &str, bool, usize)> = p
            .relations
            .iter()
            .map(|x| (x.field, x.text.as_str(), x.by_name, x.found.len()))
            .collect();
        assert_eq!(
            said,
            [
                ("Requires", "glibc >= 2.34", true, 1),
                ("Requires", "/bin/sh", false, 0)
            ]
        );
        assert_eq!(p.relations[0].found[0].1, "glibc in el");
        let used: Vec<(&str, &str)> = p
            .used_by
            .iter()
            .map(|u| (u.name.as_str(), u.relation.as_str()))
            .collect();
        assert_eq!(used, [("acme", "Requires: hello >= 1.0")]);
        assert!(p.relations_read && p.used_read && !p.used_hosted);
    }
}
