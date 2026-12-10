// SPDX-License-Identifier: AGPL-3.0-only

//! A proxy's package page, at `/r/<proxy>/p/<name>`: the versions of a
//! name its upstream lists (as first seen) and those it keeps files of,
//! each one's state (available, hidden, quarantined, held back by its
//! cooldown: when it opens), and the files it keeps; its admins change
//! a version's state and redact a file kept. Nothing of its upstream's
//! address is said here.

use pkgpod_engine::{RepoInfo, State as PkgState};

use super::*;

/// A version of a proxy's package, a row of its Versions tab.
pub struct ProxyVersion {
    pub version: String,
    pub badges: Vec<states::Badge>,
    /// When it was first seen upstream, roughly and whole; or why its
    /// cooldown counts it as old.
    pub seen: String,
    pub seen_at: String,
    /// When its cooldown lets it through (empty: it is open).
    pub opens: String,
    pub opens_at: String,
    pub menu: Vec<states::MenuItem>,
}

/// A file a proxy keeps of the package.
pub struct KeptFile {
    pub path: String,
    pub size: String,
    pub sha: String,
    pub sha_short: String,
    pub badges: Vec<states::Badge>,
    /// Where its admins download it, redacted, for a look.
    pub look: String,
    pub menu: Vec<states::MenuItem>,
}

#[derive(Template)]
#[template(path = "package_proxy.html")]
pub(crate) struct ProxyPackagePage {
    pub(crate) s: Shell,
    pub(crate) repo: String,
    pub(crate) format: String,
    pub(crate) format_title: String,
    pub(crate) name: String,
    pub(crate) meta: String,
    pub(crate) rows: Vec<ProxyVersion>,
    pub(crate) files: Vec<KeptFile>,
    /// Its cooldown holds some version back now (Opens is shown).
    pub(crate) cooling: bool,
    /// Its format reads versions upstream (First seen means something).
    pub(crate) seen_upstream: bool,
    pub(crate) can_admin: bool,
    /// Why it or some of its versions are not served, as explain says
    /// it (no line: all are).
    pub(crate) why_head: String,
    pub(crate) why: Vec<states::WhyLine>,
}

/// At most this many files kept are listed.
const KEPT_ROWS: usize = 200;

/// A file kept of a package, as the cache has it.
struct Kept {
    path: String,
    sha: Option<pkgpod_base::Digest>,
    size: u64,
    version: String,
}

/// The files proxy `r` keeps of package `name` (as asked, or in its
/// format's key `key`).
fn kept_of(app: &App, r: &RepoInfo, name: &str, key: &str) -> Result<Vec<Kept>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT path, sha256, size, version FROM cache
             WHERE repo = ?1 AND kind = 'file' AND name IN (?2, ?3)
             ORDER BY fetched DESC, path LIMIT ?4",
        )?;
        st.query_map(rusqlite::params![r.id, name, key, KEPT_ROWS as i64], |x| {
            Ok(Kept {
                path: x.get(0)?,
                sha: x.get(1)?,
                size: x.get::<_, i64>(2)? as u64,
                version: x.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<Kept>>>()
    })?)
}

/// Package `name` of proxy `r` as `caller` sees its page. Blocking.
pub(crate) fn proxy_package_of(
    app: &App,
    caller: &Caller,
    r: &RepoInfo,
    name: &str,
) -> Result<ProxyPackagePage> {
    let key = crate::serving::cooldown::key_of(app, r, name);
    let admin = crate::serving::role(app, caller, r) >= Some(Role::Admin);
    let seen = app.engine.first_seen(r.id, &key)?;
    let kept = kept_of(app, r, name, &key)?;
    let (states, state_rows) = states::states_of(app, r, admin)?;
    let mine: Vec<(&String, &(PkgState, String))> = states
        .iter()
        .filter(|((n, _), _)| *n == key)
        .map(|((_, v), st)| (v, st))
        .collect();
    if seen.is_empty() && kept.is_empty() && mine.is_empty() {
        return Err(Error::NotFound(format!(
            "no package {name} in {}: nobody has asked for it through it yet",
            r.name
        )));
    }
    let path = kept.first().map(|k| k.path.as_str()).unwrap_or_default();
    let opening = crate::serving::cooldown::opening(app, r, name, path);
    let now = pkgpod_base::now();
    // Its versions: first seen upstream, kept, or given a state; the
    // newest sight first.
    let mut versions: Vec<String> = seen.keys().cloned().collect();
    for v in kept
        .iter()
        .map(|k| &k.version)
        .chain(mine.iter().map(|(v, _)| *v))
    {
        if !v.is_empty() && !versions.contains(v) {
            versions.push(v.clone());
        }
    }
    versions.sort_by(|a, b| {
        let t = |v: &String| seen.get(v).map_or(i64::MAX, |f| f.at);
        t(b).cmp(&t(a)).then_with(|| b.cmp(a))
    });
    let state_of = |v: &str| states.get(&(key.clone(), v.to_string()));
    let rows = versions
        .iter()
        .map(|v| {
            let st = state_of(v);
            let opens = opening.get(v).copied();
            let mut badges = Vec::new();
            if let Some(st) = st {
                let row = state_rows.iter().find(|x| x.name == key && x.version == *v);
                badges.push(states::state_badge(st, row, admin, now));
            } else if opens.is_some() {
                badges.push(states::Badge {
                    word: "Cooldown",
                    class: "warn",
                    said: "Left out; its file is refused until it opens.".into(),
                    reason: String::new(),
                    who: String::new(),
                });
            }
            let mut menu = Vec::new();
            if admin {
                let what = format!("{name} {v}");
                menu = states::state_items(name, v, &what, st.map(|x| x.0));
                // Held back by the cooldown: Make available… opens it
                // early (the API's `available`, lane x of P9c), said so;
                // where it is not, there is none to open.
                if let Some(t) = opens {
                    let early = states::early_item(name, v, &what, &when(Some(t)));
                    match menu.iter_mut().find(|m| m.label == early.label) {
                        Some(m) => *m = early,
                        None => menu.push(early),
                    }
                }
            }
            let fs = seen.get(v);
            ProxyVersion {
                version: v.clone(),
                badges,
                seen: fs.map(|f| since(f.at, now)).unwrap_or_default(),
                seen_at: match fs {
                    Some(f) if f.since == 0 => {
                        format!("In the first list {} got: counts as old", r.name)
                    }
                    Some(f) => when(Some(f.at)),
                    None => String::new(),
                },
                opens: opens.map(|t| until(t, now)).unwrap_or_default(),
                opens_at: opens.map(|t| when(Some(t))).unwrap_or_default(),
                menu,
            }
        })
        .collect();
    let redactions = match kept.is_empty() {
        true => Vec::new(),
        false => app.engine.redactions(r.id)?,
    };
    let files = kept
        .iter()
        .map(|k| {
            let sha = k.sha.map(|d| d.hex()).unwrap_or_default();
            let red = k
                .sha
                .and_then(|d| redactions.iter().find(|x| x.sha256 == d));
            let mut badges = Vec::new();
            if let Some(x) = red {
                badges.push(states::redacted_badge(x, admin, now));
            }
            let mut menu = Vec::new();
            let mut look = String::new();
            if admin && !sha.is_empty() {
                menu.push(states::file_item(&sha, &k.path, red.is_some()));
                if red.is_some() {
                    look = states::look_href(&r.name, &sha);
                }
            }
            KeptFile {
                path: k.path.clone(),
                size: crate::serving::human(k.size),
                sha_short: match sha.len() {
                    64 => format!("{}…{}", &sha[..4], &sha[60..]),
                    _ => String::new(),
                },
                sha,
                badges,
                look,
                menu,
            }
        })
        .collect::<Vec<_>>();
    let f = app.engine.format(&r.format)?;
    let n = versions.len();
    let meta = [
        match (seen.is_empty(), n) {
            (true, _) => String::new(),
            (false, 1) => "1 version seen upstream".into(),
            (false, n) => format!("{n} versions seen upstream"),
        },
        match files.len() {
            0 => "no files kept".into(),
            1 => "1 file kept".into(),
            n => format!("{n} files kept"),
        },
    ]
    .into_iter()
    .filter(|x| !x.is_empty())
    .collect::<Vec<_>>()
    .join("; ");
    Ok(ProxyPackagePage {
        s: Shell::anon(),
        repo: r.name.clone(),
        format: r.format.clone(),
        format_title: f.title().to_string(),
        name: name.to_string(),
        meta,
        cooling: !opening.is_empty(),
        seen_upstream: !seen.is_empty(),
        rows,
        files,
        can_admin: admin,
        why_head: String::new(),
        why: Vec::new(),
    })
}
