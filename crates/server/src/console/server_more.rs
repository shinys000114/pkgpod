// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): the server settings the Server pages lacked, drawn
//! on their tabs ([`more`]) and each saved by its own form in place:
//! Outbound (upstream_allow, egress_proxy), Storage (disk_warn_percent,
//! disk_refuse_percent, storage_cache, scrub_days, quota_default_mib),
//! Addresses (max_requests), Signing keys (the rotations under way,
//! ended now or stopped, and one started); on Health, the checklist of
//! what setting the server up leaves ([`super::checklist`]).

use super::*;
use crate::ops::settings::{self, Change, Setting, Val};

/// An item of `upstream_allow`, with what it lets through in words.
pub(crate) struct AllowItem {
    pub(crate) text: String,
    pub(crate) kind: String,
}

/// An item of `storage_cache`, with how its cache stands.
pub(crate) struct CacheItem {
    pub(crate) item: String,
    pub(crate) storage: String,
    pub(crate) dir: String,
    pub(crate) said: String,
}

/// A rotation under way.
pub(crate) struct RotationRow {
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) ends: String,
    pub(crate) left: String,
}

#[derive(Template, Default)]
#[template(path = "server_more.html")]
pub(crate) struct MorePart {
    /// The tab drawn: outbound, storage, serving, keys or status.
    pub(crate) tab: &'static str,
    /// Said under the form last sent: refused (`bad`) or done.
    pub(crate) said: String,
    pub(crate) bad: bool,
    /// The form that was sent (`allow`, `proxy`, `disk`, `cache`,
    /// `requests`, `rotate`): where `said` goes.
    pub(crate) at: &'static str,
    pub(crate) allow: Vec<AllowItem>,
    pub(crate) proxy: String,
    pub(crate) disks_now: String,
    pub(crate) warn: i64,
    pub(crate) refuse: i64,
    pub(crate) caches: Vec<CacheItem>,
    /// Storages without a cache yet.
    pub(crate) uncached: Vec<String>,
    pub(crate) scrub: i64,
    pub(crate) quota: i64,
    pub(crate) max_requests: i64,
    pub(crate) rotations: Vec<RotationRow>,
    /// Keys a rotation may start from (in none, with their secret key),
    /// and every key one may go to.
    pub(crate) free_keys: Vec<String>,
    pub(crate) all_keys: Vec<String>,
    /// Health's checklist, drawn ("": nothing left, or hidden there).
    pub(crate) checklist: String,
}

/// `n` with a comma every three digits.
fn grouped(n: u128) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// What an item of `upstream_allow` lets through, in words.
pub(crate) fn allow_kind(item: &str) -> String {
    if let Some((ip, len)) = item.split_once('/') {
        let width = if ip.contains(':') { 128u32 } else { 32 };
        let len: u32 = len.parse().unwrap_or(width);
        return match width - len.min(width) {
            0 => "an address".into(),
            n if n > 64 => "a network".into(),
            n => format!("a network, {} addresses", grouped(1u128 << n)),
        };
    }
    if let Ok(ip) = item.parse::<std::net::IpAddr>() {
        return match pkgpod_base::addr::class(ip) {
            pkgpod_base::addr::NetClass::Metadata => {
                "a cloud metadata address, listed itself".into()
            }
            _ => "an address".into(),
        };
    }
    match item.strip_prefix("*.") {
        Some(rest) => format!("every name under {rest}"),
        None => "a host name".into(),
    }
}

/// A setting's items as the API shows them.
fn items_of(app: &App, s: &Setting) -> Vec<String> {
    s.shown(&app.db)
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Tab `tab`'s part as it stands now. Blocks.
pub(crate) fn part_of(app: &App, c: &Caller, tab: &'static str) -> MorePart {
    let mut p = MorePart {
        tab,
        ..Default::default()
    };
    match tab {
        "outbound" => {
            p.allow = items_of(app, &settings::UPSTREAM_ALLOW)
                .into_iter()
                .map(|t| AllowItem {
                    kind: allow_kind(&t),
                    text: t,
                })
                .collect();
            p.proxy = settings::EGRESS_PROXY.text(&app.db).unwrap_or_default();
        }
        "storage" => {
            let now: Vec<String> = app
                .disk
                .reading()
                .fs
                .iter()
                .map(|f| format!("{} {}% full", f.names(), f.used))
                .collect();
            p.disks_now = match now.is_empty() {
                true => String::new(),
                false => format!("Now: {}.", now.join("; ")),
            };
            p.warn = settings::DISK_WARN_PERCENT.count(&app.db);
            p.refuse = settings::DISK_REFUSE_PERCENT.count(&app.db);
            let report = app.read_cache.report();
            p.caches = items_of(app, &settings::STORAGE_CACHE)
                .into_iter()
                .filter_map(|item| {
                    let w = crate::ops::cache::Want::parse(&item).ok()?;
                    let r = report.iter().find(|r| r.storage == w.storage);
                    let at_most = format!("at most {} GiB", w.gib);
                    let said = match r.map(|r| (&r.state, r.bytes)) {
                        Some((crate::ops::cache::Shown::Serving, b)) => {
                            format!("{at_most}; holds {}", crate::serving::human(b))
                        }
                        Some((crate::ops::cache::Shown::Off { why, .. }, _)) => {
                            format!("{at_most}; off: {why}")
                        }
                        _ => at_most,
                    };
                    Some(CacheItem {
                        dir: w.dir.display().to_string(),
                        storage: w.storage,
                        item,
                        said,
                    })
                })
                .collect();
            p.uncached = app
                .engine
                .storages()
                .unwrap_or_default()
                .into_iter()
                .map(|(n, _)| n)
                .filter(|n| !p.caches.iter().any(|c| c.storage == *n))
                .collect();
            p.scrub = settings::SCRUB_DAYS.count(&app.db);
            p.quota = settings::QUOTA_DEFAULT_MIB.count(&app.db);
        }
        "serving" => p.max_requests = settings::MAX_REQUESTS.count(&app.db),
        "keys" => {
            let now = pkgpod_base::now();
            let rot = app.keys.rotations().unwrap_or_default();
            p.rotations = rot
                .iter()
                .map(|r| {
                    let days = (r.ends - now).max(0) / 86400;
                    RotationRow {
                        from: r.from.clone(),
                        to: r.to.clone(),
                        ends: when(Some(r.ends)),
                        left: match (r.ends - now, days) {
                            (..=0, _) => "over: the next hourly check ends it".into(),
                            (_, 0) => "today".into(),
                            (_, 1) => "in a day".into(),
                            (_, d) => format!("in {d} days"),
                        },
                    }
                })
                .collect();
            let keys = app.keys.list().unwrap_or_default();
            p.all_keys = keys
                .iter()
                .filter(|k| !k.missing)
                .map(|k| k.name.clone())
                .collect();
            p.free_keys = keys
                .iter()
                .filter(|k| !k.missing)
                .filter(|k| !rot.iter().any(|r| r.from == k.name || r.to == k.name))
                .map(|k| k.name.clone())
                .collect();
        }
        "status" => p.checklist = super::checklist::health_html(app, c),
        _ => {}
    }
    p
}

/// Tab `tab`'s part, drawn, for the Server page.
pub(crate) async fn more(app: &Arc<App>, c: &Caller, tab: &'static str) -> String {
    if !matches!(tab, "outbound" | "storage" | "serving" | "keys" | "status") {
        return String::new();
    }
    let c = c.clone();
    api::blocking(app, move |app| {
        part_of(app, &c, tab)
            .render()
            .map_err(|e| Error::Invalid(format!("template: {e}")))
    })
    .await
    .unwrap_or_default()
}

/// Tab `tab`'s part drawn again after form `at` was sent: what it says
/// under it, a toast where it was done.
async fn answer(
    app: &Arc<App>,
    v: &Viewer,
    tab: &'static str,
    at: &'static str,
    res: std::result::Result<String, String>,
) -> Response {
    let c = v.caller.clone();
    let p = api::blocking(app, move |app| Ok(part_of(app, &c, tab))).await;
    let Ok(mut p) = p else {
        return err_part(Error::Invalid("the part could not be drawn".into()));
    };
    p.at = at;
    let toast = res.as_ref().ok().cloned();
    (p.bad, p.said) = match res {
        Ok(_) => (false, String::new()),
        Err(e) => (true, e),
    };
    let mut r = render(&p);
    if let Some(t) = toast {
        super::plans::triggered(&mut r, json!({ "pkgpod-toast": t }));
    }
    r
}

/// The settings `change` saved as a server admin's change through the
/// API, or why not in the server's own words.
async fn save(app: &Arc<App>, v: &Viewer, change: Change) -> std::result::Result<(), String> {
    api::settings_patch(
        State(app.clone()),
        v.who(),
        Query(Default::default()),
        Json(change),
    )
    .await
    .map(|_| ())
    .map_err(told)
}

/// A whole number from field `k`, or why not.
fn count(form: &[(String, String)], k: &str) -> std::result::Result<i64, String> {
    form_get(form, k)
        .trim()
        .parse::<i64>()
        .map_err(|_| format!("{k}: a whole number, please."))
}

/// POST `/c/server/allow` (`op` add or remove, `item`): an item of
/// `upstream_allow` added or taken out, refused in the check's words.
/// Lane s (P12b): the list changed as it is stored at the time
/// ([`api::settings_edit`]), so that two changes at once both stay.
pub(crate) async fn allow_save(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let item = form_get(&form, "item").trim().to_string();
    let remove = form_get(&form, "op") == "remove";
    let res = match item.is_empty() {
        true => Err("Write a host name, *.name, a network or an address.".into()),
        false => {
            let c = v.caller.clone();
            api::blocking(&app, move |app| {
                api::settings_edit(app, &c, &settings::UPSTREAM_ALLOW, |list| {
                    if remove {
                        list.retain(|i| *i != item);
                        return Ok(format!("Took {item} off the list."));
                    }
                    if list.contains(&item) {
                        return Err(Error::Invalid(format!("{item} is listed already.")));
                    }
                    list.push(item.clone());
                    Ok(format!("Allowed {item}."))
                })
            })
            .await
            .map_err(told)
        }
    };
    answer(&app, &v, "outbound", "allow", res).await
}

/// POST `/c/server/proxy` (`egress_proxy`, empty: none).
pub(crate) async fn proxy_save(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let p = form_get(&form, "egress_proxy").trim().to_string();
    let said = match p.is_empty() {
        true => "Saved: fetches go out directly.".to_string(),
        false => format!("Saved: fetches go through {p}."),
    };
    let res = save(
        &app,
        &v,
        Change(vec![(&settings::EGRESS_PROXY, Val::Text(p))]),
    )
    .await
    .map(|_| said);
    answer(&app, &v, "outbound", "proxy", res).await
}

/// POST `/c/server/disk` (`disk_warn_percent`, `disk_refuse_percent`,
/// `scrub_days`, `quota_default_mib`).
pub(crate) async fn disk_save(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let mut change = Vec::new();
    let mut res = Ok("Saved the disk settings.".to_string());
    for s in [
        &settings::DISK_WARN_PERCENT,
        &settings::DISK_REFUSE_PERCENT,
        &settings::SCRUB_DAYS,
        &settings::QUOTA_DEFAULT_MIB,
    ] {
        match count(&form, s.name) {
            Ok(n) => change.push((s, Val::Count(n))),
            Err(e) => res = Err(e),
        }
    }
    if res.is_ok() {
        res = save(&app, &v, Change(change)).await.and(res);
    }
    answer(&app, &v, "storage", "disk", res).await
}

/// POST `/c/server/cache` (`op` add: `storage`, `dir`, `gib`; remove:
/// `item`): a storage's read cache added or taken off, used at once.
/// Lane s (P12b): the list changed as it is stored at the time
/// ([`api::settings_edit`]), so that two changes at once both stay.
pub(crate) async fn cache_save(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let remove = (form_get(&form, "op") == "remove").then(|| form_get(&form, "item").to_string());
    let (st, dir, gib) = (
        form_get(&form, "storage").trim().to_string(),
        form_get(&form, "dir").trim().to_string(),
        form_get(&form, "gib").trim().to_string(),
    );
    let c = v.caller.clone();
    let res = api::blocking(&app, move |app| {
        api::settings_edit(app, &c, &settings::STORAGE_CACHE, |list| match remove {
            Some(item) => {
                list.retain(|i| *i != item);
                Ok("Took the cache off: its directory is left as it is.".to_string())
            }
            None => {
                list.push(format!("{st}={dir}:{gib}"));
                Ok(format!("Storage {st} is read through a cache in {dir}."))
            }
        })
    })
    .await
    .map_err(told);
    answer(&app, &v, "storage", "cache", res).await
}

/// POST `/c/server/requests` (`max_requests`).
pub(crate) async fn requests_save(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let res = match count(&form, "max_requests") {
        Ok(n) => save(
            &app,
            &v,
            Change(vec![(&settings::MAX_REQUESTS, Val::Count(n))]),
        )
        .await
        .map(|_| match n {
            0 => "Saved: requests are not limited.".to_string(),
            n => format!("Saved: {n} requests at once."),
        }),
        Err(e) => Err(e),
    };
    answer(&app, &v, "serving", "requests", res).await
}

/// POST `/c/keys/rotate` (`name`, `to`, `days`): a rotation started, as
/// `pkgpod key rotate` starts it.
pub(crate) async fn rotate_start(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let res = match count(&form, "days") {
        Ok(days) => {
            let name = form_get(&form, "name").to_string();
            let req = api::rotation::RotateReq {
                to: form_get(&form, "to").to_string(),
                days,
            };
            api::rotation::key_rotate(State(app.clone()), v.who(), Path(name), Json(req))
                .await
                .map(|_| String::new())
                .map_err(told)
        }
        Err(e) => Err(e),
    };
    match res {
        Ok(_) => refresh(),
        Err(e) => answer(&app, &v, "keys", "rotate", Err(e)).await,
    }
}

/// POST `/c/keys/{name}/rotate/end`: the rotation of key `name` ended
/// now; the page drawn again.
pub(crate) async fn rotate_end(State(app): St, v: Viewer, Path(name): Path<String>) -> Response {
    match api::rotation::key_rotate_end(State(app), v.who(), Path(name)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What an item of upstream_allow lets through, as the Outbound tab
    /// says it.
    #[test]
    fn console_allow_items_in_words() {
        assert_eq!(allow_kind("mirror.lan"), "a host name");
        assert_eq!(
            allow_kind("*.corp.example"),
            "every name under corp.example"
        );
        assert_eq!(allow_kind("10.20.0.0/16"), "a network, 65,536 addresses");
        assert_eq!(allow_kind("10.20.0.5"), "an address");
        assert_eq!(allow_kind("10.20.0.5/32"), "an address");
        assert_eq!(allow_kind("fd00::/8"), "a network");
        assert_eq!(
            allow_kind("169.254.169.254"),
            "a cloud metadata address, listed itself"
        );
        assert_eq!(grouped(1000), "1,000");
        assert_eq!(grouped(256), "256");
    }

    /// The test server's first admin, as a caller.
    fn admin(app: &App) -> Caller {
        let user = app.auth.users().unwrap().into_iter().next().unwrap();
        assert!(user.admin);
        Caller {
            user: Some(user),
            scope: None,
        }
    }

    /// Lane s (P12b): an item added to upstream_allow while another
    /// change of the list comes: the list is read and written in one
    /// write transaction, so the other may not write between the read
    /// and the write (and lose this one, or be lost); it adds to the
    /// list this one wrote, and both stay.
    #[tokio::test(flavor = "multi_thread")]
    async fn console_allow_items_added_at_once_both_stay() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let c = admin(&app);
        // Between the read and the write: another admin's change of the
        // list, written if it may be.
        let wrote = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (a, w) = (app.clone(), wrote.clone());
        *app.settings_read.lock().unwrap() = Some(Arc::new(move |of: &str| {
            let done = a.db.try_write(|tx| {
                crate::auth::keys::set_setting_in(tx, "upstream_allow", Some("10.0.0.0/8"))
            });
            w.lock().unwrap().push((of.to_string(), done.is_some()));
        }));
        let add = |item: &'static str| {
            let c = c.clone();
            api::blocking(&app, move |app| {
                api::settings_edit(app, &c, &settings::UPSTREAM_ALLOW, |l| {
                    l.push(item.into());
                    Ok(())
                })
            })
        };
        add("mirror.lan").await.unwrap();
        *app.settings_read.lock().unwrap() = None;
        let between = wrote.lock().unwrap().clone();
        assert_eq!(between, [(String::new(), false)], "written in between");
        // The other change, which waited: made from the list as it is.
        add("10.0.0.0/8").await.unwrap();
        assert_eq!(
            items_of(&app, &settings::UPSTREAM_ALLOW),
            ["mirror.lan", "10.0.0.0/8"]
        );
        // The server's fetches allowed as it says, at once.
        let (_, egress) = app.egress_now();
        assert_eq!(egress.allow().items(), ["mirror.lan", "10.0.0.0/8"]);
    }

    /// Lane s (P12b): a storage's read cache set through the API is
    /// used at once, as the console's Storage tab sets it, not at the
    /// server's next look at the setting (which does not run here).
    #[tokio::test(flavor = "multi_thread")]
    async fn storage_cache_set_through_the_api_is_used_at_once() {
        let (d, app) = crate::serving::proxy::tests::app();
        let dir = d.path().join("rcache");
        std::fs::create_dir(&dir).unwrap();
        let patch = |v: serde_json::Value| {
            api::settings_patch(
                State(app.clone()),
                api::Who(admin(&app)),
                Query(Default::default()),
                Json(Change::of(json!({ "storage_cache": v })).unwrap()),
            )
        };
        let caches = || -> Vec<String> {
            app.read_cache
                .report()
                .into_iter()
                .map(|r| format!("{}={}", r.storage, r.dir.display()))
                .collect()
        };
        assert!(caches().is_empty());
        let item = format!("main={}:1", dir.display());
        let Json(v) = patch(json!([item])).await.unwrap();
        assert_eq!(v["storage_cache"], json!([item]));
        assert_eq!(caches(), [format!("main={}", dir.display())]);
        let Json(v) = patch(json!([])).await.unwrap();
        assert_eq!(v["storage_cache"], json!([]));
        assert!(caches().is_empty());
    }
}
