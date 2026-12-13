// SPDX-License-Identifier: AGPL-3.0-only

//! What needs the viewer ([`attention()`]), read for every page's frame:
//! what is the server's in a band under the top bar, what is a
//! repository's or the viewer's own on the home page.

use pkgpod_engine::RepoInfo;

use super::*;

/// Something that needs the viewer: a sync that failed, a disk filling
/// up, a token about to end.
#[derive(Clone, Debug)]
pub struct Notice {
    /// bad or warn: its colour.
    pub level: &'static str,
    /// What it is about (said in bold), and what is wrong.
    pub subject: String,
    pub text: String,
    /// Where it is seen whole or put right, and that link's words.
    pub href: String,
    pub action: &'static str,
    /// The server's (a disk, a check, a webhook, a signing key): in the
    /// band on every page. Else a repository's or the viewer's own: on
    /// the home page's list, counted by the bell.
    pub wide: bool,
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

/// How long ago `t` was, roughly: `just now`, `12 min ago`, `3 h ago`,
/// `yesterday`, `5 days ago`.
pub(crate) fn since(t: i64, now: i64) -> String {
    match now - t {
        d if d < 60 => "just now".into(),
        d if d < 3600 => format!("{} min ago", d / 60),
        d if d < 86400 => format!("{} h ago", d / 3600),
        d if d < 2 * 86400 => "yesterday".into(),
        d => format!("{} days ago", d / 86400),
    }
}

/// How soon a signing key's end is said in the band.
const KEY_SOON: i64 = 30 * 86400;

/// What needs caller `c`, worst first: the mirrors it reads whose last
/// sync failed (the cause as the job is shown to it), the uploads held
/// for review in the repositories it administers, its own tokens
/// that end within a week; for a server admin, too, doctor's quick
/// checks that fail (a disk at its warning threshold as well), webhooks
/// whose last delivery failed and signing keys that end within 30 days
/// (their ends read at most every five minutes, [`crate::auth::keys::Keys::ending_before`]).
/// Nothing of the server, nor of a
/// repository it may not read, to anyone else. What does not read is
/// left out: the frame is drawn on error pages too. Blocking (its
/// database reads): [`Viewer`]'s frame runs it on the blocking threads.
pub(crate) fn attention(app: &App, c: &Caller) -> Vec<Notice> {
    #[cfg(test)]
    ATTENTION_READS.with(|n| n.set(n.get() + 1));
    let now = pkgpod_base::now();
    let mut out = Vec::new();
    // Uploads held for review: one read, grouped, of every repository's;
    // a line to each one's admins.
    let held = super::held::held_counts(app);
    for r in app.engine.repos().unwrap_or_default() {
        if let Some((n, oldest)) = held.get(&r.id)
            && r.kind == Kind::Hosted
            && crate::serving::role(app, c, &r) == Some(Role::Admin)
        {
            out.push(super::held::held_notice(&r, *n, *oldest, now));
        }
        if r.kind != Kind::Mirror || crate::serving::role(app, c, &r).is_none() {
            continue;
        }
        let Some(j) = last_sync(app, &r, None).filter(|j| j.state == "failed") else {
            continue;
        };
        // Its cause in plain words, to who is shown the sync whole (the
        // summary itself is on its page, with the upstream's address).
        let at = ago(j.finished.unwrap_or(j.created), now);
        let text = match plain_cause(&j.summary) {
            _ if !whole_to(app, c, &r, &j.kind) => format!("sync failed {at}"),
            "see the log" => format!("sync failed {at}"),
            cause => format!("sync failed {at}: {cause}"),
        };
        out.push(Notice {
            level: "bad",
            subject: r.name.clone(),
            text,
            href: format!("/jobs/{}", j.id),
            action: "See why",
            wide: false,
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
            let (subject, href) = match i.id.as_str() {
                "disk" => (format!("Disk {}", i.of), "/admin/server/storage"),
                "storage" if i.of.is_empty() => ("Storages".into(), "/admin/server/storage"),
                "storage" => (format!("Storage {}", i.of), "/admin/server/storage"),
                "gc" => ("Garbage collection".into(), "/admin/server/storage"),
                "scrub" => ("Scrub".into(), "/admin/server/storage"),
                "audit" => ("Audit check".into(), "/admin/server"),
                other => (other.to_string(), "/admin/server"),
            };
            let text = match &i.remedy {
                Some(r) => format!("{}; {r}", i.said),
                None => i.said.clone(),
            };
            out.push(Notice {
                level,
                subject,
                text,
                href: href.into(),
                action: "Open",
                wide: true,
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
                level: "warn",
                subject: format!("Webhook {}", h.name),
                text: format!("its last delivery failed{at}"),
                href: "/admin/server/publishing".into(),
                action: "Open",
                wide: true,
            });
        }
        for (name, t) in app.keys.ending_before(now + KEY_SOON) {
            let (level, text) = if t <= now {
                (
                    "bad",
                    format!("expired on {}: clients refuse what it signs", day(t)),
                )
            } else {
                let days = (t - now + 86399) / 86400;
                let s = if days == 1 { "" } else { "s" };
                ("warn", format!("expires in {days} day{s}, on {}", day(t)))
            };
            out.push(Notice {
                level,
                subject: format!("Signing key {name}"),
                text,
                href: "/admin/server/keys".into(),
                action: "Keys",
                wide: true,
            });
        }
    }
    // Lane c (P10b): every kind of the viewer's tokens (token create's,
    // pkgpod login's, a master's, which stands for its hosts), in one
    // indexed read. Lane b (P10c): a master's host tokens end with it.
    // Lane p (P10e): a host token that ends before its master is told
    // of too: the host gets no new one until its command runs again.
    let soon = now + crate::ops::token_care::SOON_DAYS * 86400;
    for (name, e, hosts, master) in ending(app, c.name(), now, soon) {
        let days = (e - now + 86399) / 86400;
        let (s, at) = (if days == 1 { "" } else { "s" }, when(Some(e)));
        let text = match master {
            Some(m) => format!(
                "the host token of {m} ends in {days} day{s} ({at}): run its command there \
                 again, with {m}, for a new one"
            ),
            None => {
                let with = match hosts {
                    0 => String::new(),
                    1 => ", and its host token with it".into(),
                    n => format!(", and its {n} host tokens with it"),
                };
                format!("your token ends in {days} day{s} ({at}){with}")
            }
        };
        out.push(Notice {
            level: "warn",
            subject: name,
            text,
            href: "/account#tokens".into(),
            action: "Tokens",
            wide: false,
        });
    }
    // Lane b (P10c): to a server admin, the server admins who sign in
    // with a password alone (theirs or a directory's), in one read.
    if c.is_admin() {
        out.extend(no_second_step(app));
    }
    out.extend(proxies_failing(app, c, now));
    // Lane c (P10c): repositories at 90% of their quota and past it, to
    // their admins and server admins.
    out.extend(super::quota::quota_notices(app, c));
    out.sort_by_key(|n| n.level != "bad");
    out
}

/// User `user`'s tokens (made by token create, pkgpod login, master)
/// that end after `now` and by `until`: their names and ends, soonest
/// first, each with how many host tokens end with it (a master's).
/// Lane p (P10e): and its host tokens that end before their master
/// (one that ends with it is told of with it): the host's name, with
/// its master's. One indexed read: [`attention()`] asks on every page.
fn ending(app: &App, user: &str, now: i64, until: i64) -> Vec<(String, i64, i64, Option<String>)> {
    app.db
        .read(|c| {
            let mut st = c.prepare_cached(
                "SELECT coalesce(t.host, t.name), t.expires,
                        (SELECT count(*) FROM tokens h WHERE h.parent = t.id
                           AND (h.expires IS NULL OR h.expires >= t.expires)), m.name
                 FROM tokens t JOIN users u ON u.id = t.user
                   LEFT JOIN tokens m ON m.id = t.parent
                 WHERE u.name = ?1 AND t.expires > ?2 AND t.expires <= ?3
                   AND (t.kind IN ('user', 'login', 'master')
                        OR (t.kind = 'host' AND (m.expires IS NULL OR t.expires < m.expires)))
                 ORDER BY t.expires, 1",
            )?;
            st.query_map(rusqlite::params![user, now, until], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap_or_default()
}

/// The server admins (able to sign in) who sign in with a password
/// alone: one of their own or a directory's (an LDAP integration's),
/// with no authenticator app and no security key. One read; a line
/// for them all, where there are any.
fn no_second_step(app: &App) -> Option<Notice> {
    let names: Vec<String> = app
        .db
        .read(|c| {
            let mut st = c.prepare_cached(
                "SELECT u.name FROM users u
                 WHERE u.admin AND NOT u.disabled
                   AND (u.password IS NOT NULL
                        OR EXISTS (SELECT 1 FROM identities x JOIN idps i ON i.id = x.idp
                                   WHERE x.user = u.id AND i.kind = 'ldap'))
                   AND NOT EXISTS (SELECT 1 FROM user_totp t
                                   WHERE t.user = u.id AND t.confirmed IS NOT NULL)
                   AND NOT EXISTS (SELECT 1 FROM webauthn_keys k WHERE k.user = u.id)
                 ORDER BY u.name",
            )?;
            st.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap_or_default();
    let text = match names.len() {
        0 => return None,
        1 => "is a server admin who signs in with a password alone",
        _ => "are server admins who sign in with a password alone",
    };
    Some(Notice {
        level: "warn",
        subject: super::and_words(&names),
        text: text.into(),
        href: "/people/review".into(),
        action: "Review access",
        wide: false,
    })
}

/// How long a proxy's upstream fails before it needs its readers.
pub(crate) const FAILING_FOR: i64 = 180;

/// The proxies `c` may read whose upstream has failed for
/// [`FAILING_FOR`] and more, at `now` (none offline): read from memory,
/// the repositories only where there is one.
fn proxies_failing(app: &App, c: &Caller, now: i64) -> Vec<Notice> {
    let long: HashMap<i64, i64> = app
        .upstreams
        .failing()
        .into_iter()
        .filter(|(_, since)| now - since >= FAILING_FOR)
        .collect();
    if long.is_empty() {
        return vec![];
    }
    let mut out = Vec::new();
    for r in app.engine.repos().unwrap_or_default() {
        let Some(t) = long.get(&r.id) else {
            continue;
        };
        if r.kind != Kind::Proxy
            || r.setting_bool("offline")
            || crate::serving::role(app, c, &r).is_none()
        {
            continue;
        }
        let sees = sees_upstream(app, c, &r);
        out.push(Notice {
            level: "bad",
            subject: r.name.clone(),
            text: format!(
                "cannot reach its upstream since {}; packages fetched before still install.",
                super::repo_proxy::clock_words(*t, now)
            ),
            href: match sees {
                true => format!("/r/{}?tab=requests", r.name),
                false => format!("/r/{}", r.name),
            },
            action: if sees { "See requests" } else { "Open" },
            wide: false,
        });
    }
    out
}

/// Day `t` as the server's clock has it: `2026-12-09`.
fn day(t: i64) -> String {
    when(Some(t))
        .split(' ')
        .next()
        .unwrap_or_default()
        .to_string()
}

#[cfg(test)]
thread_local! {
    /// The reads of [`attention()`] on this thread: a test's check of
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
        let s = v.shell("repos").await;
        assert_eq!(s.section, "repos");
        assert!(v.attn.get().is_some(), "not read");
        let again = v.shell("repos").await;
        assert_eq!(again.attention.len(), s.attention.len());
        assert_eq!(ATTENTION_READS.with(std::cell::Cell::get), before);
    }

    /// A proxy whose upstream has failed for a few minutes needs those
    /// who read it; one that fails since a minute, or is offline, not.
    #[test]
    fn a_proxy_failing_a_while_needs_its_readers() {
        use crate::serving::health::{Cause, Event, Outcome};
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = crate::serving::proxy::tests::proxy_repo(&app, "px", "pypi", "http://127.0.0.1:9/");
        let admin = app.auth.users().unwrap().into_iter().next();
        let c = Caller {
            user: admin,
            scope: None,
        };
        let now = pkgpod_base::now();
        let bad = Event::Failed(
            Cause::TimedOut,
            Outcome::Failed {
                cause: Cause::TimedOut,
                status: 502,
            },
        );
        let generation = app.engine.upstream_gen(r.id).unwrap();
        app.upstreams
            .note(r.id, generation, "simple/hello/", bad.clone(), now - 60);
        let ours = |app: &App| {
            attention(app, &c)
                .into_iter()
                .filter(|n| n.subject == "px")
                .collect::<Vec<_>>()
        };
        assert!(ours(&app).is_empty(), "a minute");
        app.upstreams.forget(r.id);
        app.upstreams
            .note(r.id, generation, "simple/hello/", bad, now - 600);
        let n = ours(&app);
        assert_eq!(n.len(), 1);
        assert!(
            n[0].text.starts_with("cannot reach its upstream since")
                && n[0]
                    .text
                    .ends_with("; packages fetched before still install."),
            "{}",
            n[0].text
        );
        assert_eq!(n[0].href, "/r/px?tab=requests");
        assert_eq!(n[0].action, "See requests");
        app.engine
            .update_settings("px", &serde_json::json!({"offline": true}))
            .unwrap();
        assert!(ours(&app).is_empty(), "offline");
    }

    /// Lane b (P10c): a master token that ends soon names the host
    /// tokens that end with it; a token of another kind, none. Lane p
    /// (P10e): a host token that ends before its master is told of on
    /// its own.
    #[test]
    fn an_ending_master_names_its_hosts() {
        use crate::auth::TokenKind;
        let (_d, app) = crate::serving::proxy::tests::app();
        app.auth.create_user("ann", "ann-password", false).unwrap();
        let soon = Some(pkgpod_base::now() + 3 * 86400);
        let (master, _) = app
            .auth
            .create_token_with(
                "ann",
                "apt-hosts",
                &[],
                Role::Read,
                soon,
                TokenKind::Master,
                false,
            )
            .unwrap();
        let m = app.auth.master(&master, "127.0.0.1").unwrap();
        for h in ["build-01", "build-02"] {
            app.auth.host_token(&m, h, None).unwrap();
        }
        app.auth.host_token(&m, "build-03", Some(2)).unwrap();
        app.auth
            .create_token_with(
                "ann",
                "laptop",
                &[],
                Role::Read,
                soon,
                TokenKind::User,
                false,
            )
            .unwrap();
        let c = Caller {
            user: Some(app.auth.user("ann").unwrap()),
            scope: None,
        };
        let mine: Vec<(String, String)> = attention(&app, &c)
            .into_iter()
            .map(|n| (n.subject, n.text))
            .collect();
        assert_eq!(mine.len(), 3, "{mine:?}");
        let text = |name: &str| &mine.iter().find(|(s, _)| s == name).unwrap().1;
        assert!(
            text("apt-hosts").starts_with("your token ends in 3 days (")
                && text("apt-hosts").ends_with("), and its 2 host tokens with it"),
            "{mine:?}"
        );
        assert!(text("laptop").ends_with(')'), "{mine:?}");
        assert!(
            text("build-03").starts_with("the host token of apt-hosts ends in 2 days (")
                && text("build-03")
                    .ends_with("): run its command there again, with apt-hosts, for a new one"),
            "{mine:?}"
        );
    }

    /// Lane b (P10c): server admins are told of the server admins who
    /// sign in with a password alone; not of one with an authenticator
    /// app or a key, one locked out, nor anyone not a server admin;
    /// others are told nothing of it.
    #[test]
    fn admins_without_a_second_step_need_server_admins() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let ops = app.auth.create_user("ops", "ops-password", true).unwrap();
        app.auth.create_user("gina", "gina-password", true).unwrap();
        app.auth.create_user("dev", "dev-password", false).unwrap();
        app.auth.create_user("off", "off-password", true).unwrap();
        app.auth.set_flags("off", None, Some(true)).unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO webauthn_keys (user, name, credential, public_key, alg, created)
                     VALUES (?1, 'key', x'01', x'02', -7, 0)",
                    [ops.id],
                )
            })
            .unwrap();
        let line = |who: &str| {
            let c = Caller {
                user: Some(app.auth.user(who).unwrap()),
                scope: None,
            };
            attention(&app, &c)
                .into_iter()
                .find(|n| n.href == "/people/review")
                .map(|n| format!("{} {}", n.subject, n.text))
        };
        let want = "admin and gina are server admins who sign in with a password alone";
        assert_eq!(line("ops").as_deref(), Some(want));
        assert_eq!(line("dev"), None);
    }

    #[test]
    fn times_ago_in_words() {
        assert_eq!(ago(100, 130), "30 s ago");
        assert_eq!(ago(0, 720), "12 min ago");
        assert_eq!(ago(0, 7500), "2 h 5 min ago");
        assert_eq!(ago(10, 5), "just now");
        assert_eq!(since(100, 130), "just now");
        assert_eq!(since(0, 720), "12 min ago");
        assert_eq!(since(0, 7500), "2 h ago");
        assert_eq!(since(0, 86400 + 5), "yesterday");
        assert_eq!(since(0, 5 * 86400 + 5), "5 days ago");
    }
}
