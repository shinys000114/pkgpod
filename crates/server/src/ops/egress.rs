// SPDX-License-Identifier: AGPL-3.0-only

//! What fetches from elsewhere go out by: the server's one [`Egress`]
//! ([`crate::App::egress`]), made from two server settings as the
//! server starts and again each time one of them is set:
//!
//! - `upstream_allow`: host names (`mirror.lan`, `*.corp.example`) and
//!   networks (`10.20.0.0/16`, `10.20.0.5`) every fetch may reach,
//!   whoever set the address;
//! - `egress_proxy`: the http(s) proxy every HTTP fetch goes through,
//!   in place of the environment's, which is never read.

use pkgpod_base::db::Db;
use pkgpod_net::{Allow, Egress, Proxy};

use crate::{Error, Result};

/// The server setting: what every fetch may reach, as [`Allow`] reads
/// it; stored in its normal form, the items separated by `, `.
pub const UPSTREAM_ALLOW: &str = "upstream_allow";
/// The server setting: the proxy every HTTP fetch goes through, as
/// [`Proxy`] reads it; stored in its normal form.
pub const EGRESS_PROXY: &str = "egress_proxy";

/// `items` as `upstream_allow` is stored: their normal form; None for
/// no item (the setting is cleared).
pub fn check_allow<'a>(items: impl IntoIterator<Item = &'a str>) -> Result<Option<String>> {
    let a = Allow::parse(items).map_err(|e| Error::Invalid(e.to_string()))?;
    Ok((!a.is_empty()).then(|| a.to_string()))
}

/// A proxy as `egress_proxy` is stored: its normal form.
pub fn check_proxy(v: &str) -> Result<String> {
    Proxy::parse(v.trim())
        .map(|p| p.to_string())
        .map_err(|e| Error::Invalid(format!("egress_proxy: {e}")))
}

/// A stored `upstream_allow` or `egress_proxy` (`name`) read again by
/// this build, as a dump's is taken in: its normal form, None for none.
pub fn normal(name: &str, v: &str) -> Result<Option<String>> {
    match name {
        UPSTREAM_ALLOW => check_allow(v.split(',')),
        EGRESS_PROXY if v.trim().is_empty() => Ok(None),
        EGRESS_PROXY => check_proxy(v).map(Some),
        _ => Err(Error::Invalid(format!("{name}: not a setting of fetches"))),
    }
}

/// The Egress of the settings stored in `db`. A value this build does
/// not read (stored by another) is logged and left out, which opens
/// nothing: no name or network is allowed, or fetches go out directly,
/// where the addresses a name resolves to are checked.
pub fn load(db: &Db) -> Result<Egress> {
    let get = |name| crate::auth::keys::get_setting(db, name);
    let allow = match get(UPSTREAM_ALLOW)? {
        None => Allow::default(),
        Some(v) => Allow::parse(v.split(',')).unwrap_or_else(|e| {
            tracing::error!("{e}: no name or network is allowed until it is set again");
            Allow::default()
        }),
    };
    let proxy = match get(EGRESS_PROXY)? {
        None => None,
        Some(v) => match Proxy::parse(&v) {
            Ok(p) => Some(p),
            Err(e) => {
                tracing::error!("egress_proxy: {e}: fetches go out directly until it is set again");
                None
            }
        },
    };
    Ok(Egress::new(allow, proxy))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use axum::Json;
    use axum::extract::State;
    use pkgpod_base::addr::Host;
    use pkgpod_net::{Checked, Reach, Refused};
    use serde_json::{Value, json};

    use super::*;
    use crate::App;
    use crate::api::{self, SettingsReq, Who};
    use crate::auth::Caller;
    use crate::auth::keys::{get_setting, set_setting};

    fn open(dir: &std::path::Path) -> Arc<App> {
        App::open(crate::Config {
            data_dir: dir.to_path_buf(),
            ..Default::default()
        })
        .unwrap()
    }

    fn admin(app: &App) -> Caller {
        let user = app.auth.users().unwrap().into_iter().next().unwrap();
        assert!(user.admin);
        Caller {
            user: Some(user),
            scope: None,
        }
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> Host {
        Host::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// Whether `host` (an address: nothing is resolved) is reached by a
    /// fetch anyone may set, through `app`'s Egress now.
    async fn public(app: &App, host: &Host) -> bool {
        match app.egress().check(host, Reach::Public).await {
            Ok(c) => {
                assert_eq!(c, Checked::Reachable);
                true
            }
            Err(e) => {
                assert!(matches!(e, Refused::Internal(_)), "{e}");
                false
            }
        }
    }

    async fn patch(app: &Arc<App>, c: &Caller, req: SettingsReq) -> crate::Result<Json<Value>> {
        api::settings_patch(State(app.clone()), Who(c.clone()), Json(req)).await
    }

    /// New data fetches by no list and no proxy; what is stored is read
    /// as the data is opened.
    #[tokio::test(flavor = "multi_thread")]
    async fn egress_settings_are_read_as_the_data_is_opened() {
        let d = tempfile::tempdir().unwrap();
        let data = d.path().join("data");
        let app = open(&data);
        assert!(app.egress().allow().is_empty() && app.egress().proxy().is_none());
        assert!(!public(&app, &v4(127, 0, 0, 1)).await);
        set_setting(&app.db, UPSTREAM_ALLOW, Some("127.0.0.1, ::1")).unwrap();
        set_setting(
            &app.db,
            EGRESS_PROXY,
            Some("http://proxy.example.org:3128/"),
        )
        .unwrap();
        drop(app);
        let app = open(&data);
        assert_eq!(app.egress().allow().items(), ["127.0.0.1", "::1"]);
        let proxy = app.egress().proxy().map(ToString::to_string);
        assert_eq!(proxy.as_deref(), Some("http://proxy.example.org:3128/"));
        assert!(public(&app, &v4(127, 0, 0, 1)).await);
        assert!(public(&app, &Host::V6(std::net::Ipv6Addr::LOCALHOST)).await);
        assert!(!public(&app, &v4(127, 0, 0, 2)).await);
    }

    /// A value stored that this build does not read is left out: the
    /// data opens, and the list allows nothing, no proxy is used.
    #[tokio::test(flavor = "multi_thread")]
    async fn egress_settings_unread_open_nothing() {
        let d = tempfile::tempdir().unwrap();
        let data = d.path().join("data");
        let app = open(&data);
        set_setting(&app.db, UPSTREAM_ALLOW, Some("127.0.0.1, 10.0.0.1/8")).unwrap();
        set_setting(
            &app.db,
            EGRESS_PROXY,
            Some("socks5://proxy.example.org:1080"),
        )
        .unwrap();
        drop(app);
        let app = open(&data);
        assert!(app.egress().allow().is_empty() && app.egress().proxy().is_none());
        assert!(!public(&app, &v4(127, 0, 0, 1)).await);
    }

    /// Set by a server admin: stored in their normal form and the Egress
    /// made again at once (its generation raised); a call with a value
    /// refused changes nothing; "" and no item clear them; another
    /// setting leaves the Egress as it is; others may not set them.
    #[tokio::test(flavor = "multi_thread")]
    async fn egress_settings_set_make_the_egress_again() {
        let d = tempfile::tempdir().unwrap();
        let app = open(&d.path().join("data"));
        let c = admin(&app);
        let (g0, _) = app.egress_now();
        let req = SettingsReq {
            upstream_allow: Some(vec!["10.20.0.0/16".into(), " Mirror.LAN. ".into()]),
            egress_proxy: Some("HTTP://Proxy.Example.org:3128".into()),
            ..Default::default()
        };
        let Json(v) = patch(&app, &c, req).await.unwrap();
        assert_eq!(v["upstream_allow"], json!(["mirror.lan", "10.20.0.0/16"]));
        assert_eq!(v["egress_proxy"], "http://proxy.example.org:3128/");
        let stored = |name| get_setting(&app.db, name).unwrap();
        assert_eq!(stored(UPSTREAM_ALLOW).unwrap(), "mirror.lan, 10.20.0.0/16");
        assert_eq!(
            stored(EGRESS_PROXY).unwrap(),
            "http://proxy.example.org:3128/"
        );
        let (g1, e1) = app.egress_now();
        assert!(g1 > g0);
        assert!(public(&app, &v4(10, 20, 3, 4)).await);
        assert!(!public(&app, &v4(10, 21, 3, 4)).await);

        // Refused whole: a list with an item it cannot read, a proxy
        // with a path; the other field of the call is not written.
        for req in [
            SettingsReq {
                upstream_allow: Some(vec!["10.30.0.0/16".into(), "10.0.0.1/8".into()]),
                ..Default::default()
            },
            SettingsReq {
                upstream_allow: Some(vec!["10.30.0.0/16".into()]),
                egress_proxy: Some("http://proxy.example.org:3128/x/".into()),
                ..Default::default()
            },
            SettingsReq {
                egress_proxy: Some("http://user:secret@proxy.example.org/".into()),
                ..Default::default()
            },
        ] {
            let e = patch(&app, &c, req).await.unwrap_err();
            assert!(matches!(e, Error::Field { .. }), "{e}");
            assert!(!e.to_string().contains("secret"), "{e}");
        }
        assert_eq!(stored(UPSTREAM_ALLOW).unwrap(), "mirror.lan, 10.20.0.0/16");
        assert!(Arc::ptr_eq(&app.egress_now().1, &e1));

        // Another setting leaves the Egress as it is.
        let req = SettingsReq {
            jobs_days: Some(30),
            ..Default::default()
        };
        let Json(v) = patch(&app, &c, req).await.unwrap();
        assert_eq!(v["jobs_days"], 30);
        assert_eq!(app.egress_now().0, g1);

        // Others may not.
        let ann = app.auth.create_user("ann", "ann-password", false).unwrap();
        let ann = Caller {
            user: Some(ann),
            scope: None,
        };
        let req = SettingsReq {
            upstream_allow: Some(vec!["0.0.0.0/0".into()]),
            ..Default::default()
        };
        let e = patch(&app, &ann, req).await.unwrap_err();
        assert!(matches!(e, Error::Forbidden(_)), "{e}");
        assert_eq!(app.egress_now().0, g1);

        // Cleared.
        let req = SettingsReq {
            upstream_allow: Some(vec![]),
            egress_proxy: Some(" ".into()),
            ..Default::default()
        };
        let Json(v) = patch(&app, &c, req).await.unwrap();
        assert_eq!(
            (&v["upstream_allow"], &v["egress_proxy"]),
            (&json!([]), &Value::Null)
        );
        assert_eq!((stored(UPSTREAM_ALLOW), stored(EGRESS_PROXY)), (None, None));
        assert!(app.egress_now().0 > g1);
        assert!(!public(&app, &v4(10, 20, 3, 4)).await);
    }

    /// A dump's value is read again: the normal form, or refused.
    #[test]
    fn egress_settings_normal_form() {
        let n = |name, v| normal(name, v).map_err(|e| e.to_string());
        assert_eq!(
            n(UPSTREAM_ALLOW, "10.0.0.0/8, *.Corp.Example").unwrap(),
            Some("*.corp.example, 10.0.0.0/8".into())
        );
        assert_eq!(n(UPSTREAM_ALLOW, " , ").unwrap(), None);
        assert!(n(UPSTREAM_ALLOW, "10.0.0.1/8").is_err());
        assert_eq!(
            n(EGRESS_PROXY, "https://Proxy.Example.org").unwrap(),
            Some("https://proxy.example.org/".into())
        );
        assert_eq!(n(EGRESS_PROXY, "").unwrap(), None);
        assert!(n(EGRESS_PROXY, "proxy.example.org:3128").is_err());
        assert!(n("console_url", "https://pkg.example.org").is_err());
    }
}
