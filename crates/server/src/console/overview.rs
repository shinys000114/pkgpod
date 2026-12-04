// SPDX-License-Identifier: AGPL-3.0-only

//! The Overview, the console's first page: what happened today and what
//! needs the viewer. What needs the viewer ([`attention`]) is in every
//! page's frame too.

use pkgpod_engine::RepoInfo;

use super::*;

/// Something that needs the viewer: a sync that failed, a disk filling
/// up, a token about to end.
#[derive(Clone, Debug)]
pub struct Notice {
    /// What it is about, as its tag says: mirror, storage, disk, check,
    /// token, webhook.
    pub tag: &'static str,
    /// bad or warn: its colour.
    pub level: &'static str,
    /// What it is about (said in bold), what is wrong, and that in a
    /// few words (the sidebar's line).
    pub subject: String,
    pub text: String,
    pub short: String,
    /// Where it is seen whole or put right, and that link's words.
    pub href: String,
    pub action: &'static str,
}

/// The newest sync of mirror `r`, in state `state` when given.
pub(crate) fn last_sync(app: &App, r: &RepoInfo, state: Option<&str>) -> Option<crate::jobs::Job> {
    let f = crate::jobs::Filter {
        repo_id: Some(r.id),
        kind: Some("sync".into()),
        state: state.map(String::from),
        ..Default::default()
    };
    crate::jobs::find(&app.db, &f, 1).ok()?.into_iter().next()
}

/// How long ago `t` was, in words: `12 min ago`.
pub(crate) fn ago(t: i64, now: i64) -> String {
    if t > now {
        return "just now".into();
    }
    format!("{} ago", took(now - t))
}

/// What needs caller `c`, worst first: the mirrors it reads whose last
/// sync failed (the cause as the job is shown to it), its own tokens
/// that end within a week; for a server admin, too, doctor's quick
/// checks that fail (a disk at its warning threshold as well) and
/// webhooks whose last delivery failed. Nothing of the server, nor of a
/// repository it may not read, to anyone else. What does not read is
/// left out: the frame is drawn on error pages too. Blocking (its
/// database reads): [`Viewer`]'s frame runs it on the blocking threads.
pub(crate) fn attention(app: &App, c: &Caller) -> Vec<Notice> {
    #[cfg(test)]
    ATTENTION_READS.with(|n| n.set(n.get() + 1));
    let now = pkgpod_base::now();
    let mut out = Vec::new();
    for r in app.engine.repos().unwrap_or_default() {
        if r.kind != Kind::Mirror || crate::serving::role(app, c, &r).is_none() {
            continue;
        }
        let Some(j) = last_sync(app, &r, None).filter(|j| j.state == "failed") else {
            continue;
        };
        let at = ago(j.finished.unwrap_or(j.created), now);
        let text = if crate::jobs::whole_to(app, c, &r, &j.kind) && !j.summary.is_empty() {
            format!("sync failed {at}: {}", j.summary)
        } else {
            format!("sync failed {at}")
        };
        out.push(Notice {
            tag: "mirror",
            level: "bad",
            subject: r.name.clone(),
            text,
            short: "sync failed".into(),
            href: format!("/jobs/{}", j.id),
            action: "Open job",
        });
    }
    if c.is_admin() {
        use crate::ops::doctor::Level;
        for i in crate::ops::doctor::quick(app) {
            let level = match (i.id.as_str(), i.level) {
                (_, Level::Fail) => "bad",
                ("disk", Level::Warn) => "warn",
                _ => continue,
            };
            let (tag, subject, short, href) = match i.id.as_str() {
                "disk" => (
                    "disk",
                    i.of.clone(),
                    "is filling up",
                    "/admin/server/storage",
                ),
                "storage" if i.of.is_empty() => (
                    "storage",
                    "Storages".into(),
                    "do not read",
                    "/admin/server/storage",
                ),
                "storage" => (
                    "storage",
                    format!("storage {}", i.of),
                    "is offline",
                    "/admin/server/storage",
                ),
                "gc" => (
                    "check",
                    "garbage collection".into(),
                    "failed",
                    "/admin/server/storage",
                ),
                "scrub" => ("check", "scrub".into(), "failed", "/admin/server/storage"),
                "audit" => ("check", "audit check".into(), "failed", "/admin/server"),
                other => ("check", other.to_string(), "failed", "/admin/server"),
            };
            let text = match &i.remedy {
                Some(r) => format!("{}; {r}", i.said),
                None => i.said.clone(),
            };
            out.push(Notice {
                tag,
                level,
                subject,
                text,
                short: short.into(),
                href: href.into(),
                action: "Open",
            });
        }
        for h in crate::ops::webhooks::hooks(app).unwrap_or_default() {
            let last = h.last.as_ref();
            if !h.active || last.is_none_or(|l| l["state"] != "failed") {
                continue;
            }
            let at = last
                .and_then(|l| l["time"].as_i64())
                .map(|t| format!(" {}", ago(t, now)))
                .unwrap_or_default();
            out.push(Notice {
                tag: "webhook",
                level: "warn",
                subject: h.name.clone(),
                text: format!("its last delivery failed{at}"),
                short: "delivery failed".into(),
                href: "/admin/server/publishing".into(),
                action: "Open",
            });
        }
    }
    let soon = now + 7 * 86400;
    for t in app.auth.tokens(Some(c.name())).unwrap_or_default() {
        let Some(e) = t.expires.filter(|e| *e > now && *e <= soon) else {
            continue;
        };
        if t.kind != "user" {
            continue;
        }
        let days = (e - now + 86399) / 86400;
        out.push(Notice {
            tag: "token",
            level: "warn",
            subject: t.name.clone(),
            text: format!(
                "your token ends in {days} day{} ({})",
                if days == 1 { "" } else { "s" },
                when(Some(e))
            ),
            short: "ends soon".into(),
            href: "/account".into(),
            action: "Tokens",
        });
    }
    out.sort_by_key(|n| n.level != "bad");
    out
}

/// A mirror on the Overview: its last sync and its next.
pub struct MirrorLine {
    pub name: String,
    /// ok, bad, run, or nothing: its dot's colour.
    pub state: String,
    pub words: String,
    pub job: Option<i64>,
    /// When it next syncs, or why not ("paused"); empty: no schedule.
    pub next: String,
}

/// A filesystem on the Overview: what is on it and how full it is.
pub struct DiskLine {
    pub names: String,
    pub figures: String,
    pub used: u8,
    /// ok, warn, bad.
    pub state: &'static str,
}

/// A version made lately, as the Overview lists it.
pub struct NewVersion {
    pub repo: String,
    pub seq: i64,
    pub summary: String,
    pub actor: String,
    pub when: String,
}

/// A link on the Overview, to where a common task starts.
pub struct Quick {
    pub href: &'static str,
    pub title: &'static str,
    pub hint: &'static str,
    /// Its icon, by name (the template draws it).
    pub icon: &'static str,
}

#[derive(Template)]
#[template(path = "overview.html")]
pub(crate) struct OverviewPage {
    pub(crate) s: Shell,
    pub(crate) quick: Vec<Quick>,
    /// Today in one sentence.
    pub(crate) today: String,
    pub(crate) mirrors: Vec<MirrorLine>,
    /// Server admins only.
    pub(crate) disks: Vec<DiskLine>,
    pub(crate) versions: Vec<NewVersion>,
}

/// At most this many new versions on the Overview, of the last week.
const NEW_VERSIONS: usize = 8;
const WEEK: i64 = 7 * 86400;

/// The Overview: a search box, links to common tasks, today in one
/// sentence, what needs the viewer, the mirrors, the disks (server
/// admins) and the newest versions, of the repositories the viewer may
/// read.
pub(crate) async fn overview_page(State(app): St, v: Viewer) -> Response {
    let s = v.shell("overview").await;
    let c = v.caller.clone();
    let read = api::blocking(&app, move |app| overview_of(app, &c)).await;
    page(
        s.clone(),
        read.map(|(today, mirrors, disks, versions)| {
            render(&OverviewPage {
                quick: quick(s.admin),
                s,
                today,
                mirrors,
                disks,
                versions,
            })
        }),
    )
}

fn quick(admin: bool) -> Vec<Quick> {
    let mut q = vec![
        Quick {
            href: "/repos",
            title: "Connect a client",
            hint: "apt, dnf, pip, npm, docker…",
            icon: "term",
        },
        Quick {
            href: "/account",
            title: "Make a token",
            hint: "for CI or a laptop",
            icon: "key",
        },
    ];
    if admin {
        q.push(Quick {
            href: "/new",
            title: "New repository",
            hint: "hosted, mirror, proxy, group",
            icon: "plus",
        });
        q.push(Quick {
            href: "/new#kind-mirror",
            title: "Add a mirror",
            hint: "follow an upstream archive",
            icon: "sync",
        });
    } else {
        q.push(Quick {
            href: "/search",
            title: "Find a package",
            hint: "in every repository you may read",
            icon: "search",
        });
        q.push(Quick {
            href: "/schedules",
            title: "Mirror schedules",
            hint: "when each mirror syncs next",
            icon: "clock",
        });
    }
    q
}

type OverviewData = (String, Vec<MirrorLine>, Vec<DiskLine>, Vec<NewVersion>);

fn overview_of(app: &App, c: &Caller) -> Result<OverviewData> {
    let now = pkgpod_base::now();
    // Today as downloads are counted: the UTC day.
    let day = crate::serving::stats::today() * 86400;
    let repos: Vec<RepoInfo> = app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| crate::serving::role(app, c, r).is_some())
        .collect();
    let mut downloads = 0i64;
    let mut made = 0usize;
    // Syncs that ended today, and those of them that went well.
    let mut syncs = (0usize, 0usize);
    let mut versions = Vec::new();
    for r in &repos {
        downloads += crate::serving::stats::total(app, &r.name, 1, None).unwrap_or(0);
        if r.kind == Kind::Mirror {
            for j in crate::jobs::list(&app.db, Some(r.id), 100)? {
                if j.kind == "sync" && j.finished.is_some_and(|f| f >= day) {
                    syncs.0 += 1;
                    syncs.1 += usize::from(j.state == "ok");
                }
            }
        }
        if !r.kind.versioned() {
            continue;
        }
        for mut v in app.engine.versions_current_since(&r.name, now - WEEK)? {
            if v.created < now - WEEK {
                continue;
            }
            made += usize::from(v.created >= day);
            api::shown_version(app, c, &mut v);
            versions.push((v.created, r.name.clone(), v));
        }
    }
    versions.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let versions = versions
        .into_iter()
        .take(NEW_VERSIONS)
        .map(|(_, repo, v)| NewVersion {
            repo,
            seq: v.seq,
            summary: v.summary,
            actor: v.actor,
            when: ago(v.created, now),
        })
        .collect();
    let o = crate::jobs::schedules::overview(app, c)?;
    // The day in the server's time zone, as times are shown.
    let today = when(Some(now))
        .split_once(' ')
        .map(|(d, _)| d.to_string())
        .unwrap_or_default();
    let mirrors = o
        .mirrors
        .iter()
        .map(|m| {
            let (words, state, job) = match &m.last {
                Some(l) => {
                    let (w, _, st) = sync_words(&l.state, l.created, l.started, l.finished);
                    let at = l.finished.or(l.started).unwrap_or(l.created);
                    let w = w.trim_end_matches(" ·").trim_end_matches(" since");
                    (format!("{w} {}", ago(at, now)), st, Some(l.job))
                }
                None => ("never synced".to_string(), String::new(), None),
            };
            let next = match m.next {
                Some(t) => match clock(t, &today) {
                    (d, h) if d.is_empty() => format!("next {h}"),
                    (d, h) => format!("next {d} {h}"),
                },
                None if o.paused && !m.schedule.is_empty() => "schedules paused".into(),
                None => String::new(),
            };
            MirrorLine {
                name: m.repo.clone(),
                state,
                words,
                job,
                next,
            }
        })
        .collect();
    let mut today = vec![
        plural(usize::try_from(downloads).unwrap_or(0), "download"),
        format!("{made} new version{}", if made == 1 { "" } else { "s" }),
    ];
    if syncs.0 > 0 {
        today.push(format!("{} of {} syncs ok", syncs.1, syncs.0));
    }
    let today = format!("Today (UTC): {}.", today.join(" · "));
    let disks = if c.is_admin() {
        app.disk
            .reading()
            .fs
            .iter()
            .map(|f| DiskLine {
                names: f.names(),
                figures: format!(
                    "{} used of {} · {}%",
                    crate::serving::human(f.size.saturating_sub(f.free)),
                    crate::serving::human(f.size),
                    f.used
                ),
                used: f.used,
                state: match f.state {
                    crate::ops::disk::DiskState::Ok => "ok",
                    crate::ops::disk::DiskState::Warn => "warn",
                    crate::ops::disk::DiskState::Refuse => "bad",
                },
            })
            .collect()
    } else {
        Vec::new()
    };
    Ok((today, mirrors, disks, versions))
}

#[cfg(test)]
thread_local! {
    /// The reads of [`attention`] on this thread: a test's check of
    /// where they run.
    pub(crate) static ATTENTION_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A page's frame reads what needs the viewer on the blocking
    /// threads, never on the thread that runs the page; a second frame
    /// of the page has what the first read.
    #[tokio::test(flavor = "current_thread")]
    async fn console_attention_is_read_off_the_async_threads() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let admin = app.auth.users().unwrap().into_iter().next();
        assert!(admin.as_ref().is_some_and(|u| u.admin));
        let v = Viewer {
            caller: Caller {
                user: admin,
                scope: None,
            },
            s: Shell::anon(),
            app: app.clone(),
            attn: std::sync::OnceLock::new(),
        };
        let before = ATTENTION_READS.with(std::cell::Cell::get);
        let s = v.shell("overview").await;
        assert_eq!(s.section, "overview");
        assert!(v.attn.get().is_some(), "not read");
        let again = v.shell("repos").await;
        assert_eq!(again.attention.len(), s.attention.len());
        assert_eq!(ATTENTION_READS.with(std::cell::Cell::get), before);
    }

    #[test]
    fn times_ago_in_words() {
        assert_eq!(ago(100, 130), "30 s ago");
        assert_eq!(ago(0, 720), "12 min ago");
        assert_eq!(ago(0, 7500), "2 h 5 min ago");
        assert_eq!(ago(10, 5), "just now");
    }

    /// The Overview's links for a server admin lead to its pages; a
    /// plain user's to pages it may open.
    #[test]
    fn quick_links_fit_the_viewer() {
        let admin: Vec<&str> = quick(true).iter().map(|q| q.href).collect();
        assert!(admin.contains(&"/new"), "{admin:?}");
        for q in quick(false) {
            assert!(!q.href.starts_with("/new") && !q.href.starts_with("/admin"));
        }
    }
}
