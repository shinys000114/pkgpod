// SPDX-License-Identifier: AGPL-3.0-only

//! Who may set where a repository fetches from (a mirror's `source`, a
//! proxy's `upstream`), checked as it is set.
//!
//! An address a server admin sets is trusted: its host may be on an
//! internal network (the loopback, private networks). One anyone else
//! sets is not: it may reach public addresses and what the server's
//! `upstream_allow` lists, and is refused when it is set if its host is,
//! or resolves only to, other addresses. The trust follows who changed
//! the address last ([`pkgpod_engine::Trust`]); a server admin trusts
//! one as it is with `trust_address`.

use std::sync::Arc;

use pkgpod_base::addr::{Address, Host};
use pkgpod_net::{Checked, Egress, Reach};
use serde_json::Value;

use crate::auth::{Caller, Role};
use crate::{App, Error, Result};

/// The host a fetch from `addr` connects to: none for a directory on
/// the server.
pub(crate) fn host_of(addr: &Address) -> Option<Host> {
    match addr {
        Address::Rsync(r) => Some(r.host().clone()),
        Address::Local(_) => None,
        a => a.origin().map(|o| o.host().clone()),
    }
}

/// Refused when `addr`, set as setting `key` by one not a server admin,
/// has a host that is, or resolves only to, addresses out of
/// [`Reach::Public`]: public ones and what `upstream_allow` lists. A
/// name that does not resolve here is taken: its fetches decide. This
/// is the message; fetches enforce the reach as they are made.
pub(crate) async fn check_reach(egress: &Egress, key: &str, addr: &Address) -> Result<()> {
    let Some(host) = host_of(addr) else {
        return Ok(());
    };
    match egress.check(&host, Reach::Public).await {
        Ok(Checked::Reachable) => Ok(()),
        Ok(Checked::Unresolved) => {
            tracing::info!(
                "setting {key}: {host} does not resolve here; its fetches will check it"
            );
            Ok(())
        }
        Err(e) => Err(Error::Forbidden(format!("setting {key}: {e}"))),
    }
}

/// The address fetched from that `c` changes repository `repo`'s to by
/// `patch`, in its normal form, checked by [`check_reach`]; None when
/// `c` is a server admin, or the patch changes none (an address sent
/// back as it is, the console's way, keeps its trust and is not checked
/// again). Called before anything is held, as a name may take long to
/// resolve: the change made after, held, is refused unless its address
/// is this one ([`checked_change`]). A patch this cannot read is left
/// to the change to refuse.
pub(crate) async fn reach_of_patch(
    app: &Arc<App>,
    c: &Caller,
    repo: &str,
    patch: &Value,
) -> Result<Option<String>> {
    if c.is_admin() {
        return Ok(None);
    }
    let (c, repo, patch) = (c.clone(), repo.to_string(), patch.clone());
    let set = super::blocking(app, move |app| Ok(changed_address(app, &c, &repo, &patch))).await?;
    let Some((key, addr)) = set else {
        return Ok(None);
    };
    check_reach(&app.egress(), key, &addr).await?;
    Ok(Some(addr.to_string()))
}

/// The address setting of `repo` that `patch` by `c`, its admin,
/// changes, and the address it changes it to. A look before the change
/// only: nothing is done on the right seen here, which the change
/// checks again with the names held ([`App::repo_for`]).
fn changed_address(
    app: &App,
    c: &Caller,
    repo: &str,
    patch: &Value,
) -> Option<(&'static str, Address)> {
    let r0 = app.engine.repo(repo).ok()?;
    if crate::serving::role(app, c, &r0) < Some(Role::Admin) {
        return None;
    }
    let key = crate::serving::address_setting(r0.kind)?;
    patch.get(key)?;
    let merged = pkgpod_engine::settings::merge(&r0.settings, patch);
    let (s, addrs) = app
        .engine
        .read_settings(&r0.format, r0.kind, &merged)
        .ok()?;
    if s.get(key) == r0.settings.get(key) {
        return None;
    }
    Some((key, addrs.get(key)?.clone()))
}

/// The check, where a change is written, of an address `c` changes
/// setting `key` to (`to`, None for none): a directory on the server
/// is a server admin's; an address with a host, set by anyone else, is
/// the one [`reach_of_patch`] checked (`reached`), or the change is
/// refused (the stored address changed meanwhile, or the caller did
/// not check it).
pub(crate) fn checked_change(
    c: &Caller,
    key: &str,
    to: Option<&Address>,
    reached: Option<&str>,
) -> Result<()> {
    let Some(to) = to.filter(|_| !c.is_admin()) else {
        return Ok(());
    };
    match to {
        Address::Local(_) => Err(Error::Forbidden(
            "a source on the server's own disk is for server admins".into(),
        )),
        a if reached != Some(a.to_string().as_str()) => Err(Error::Conflict(format!(
            "setting {key}: the address changed meanwhile; send the change again"
        ))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io;
    use std::net::IpAddr;

    use pkgpod_base::addr::Use;
    use pkgpod_net::{Allow, Lookup, Names};

    use super::*;

    /// Names resolved as a table says; any other is not found.
    struct Fake(HashMap<&'static str, Vec<IpAddr>>);

    impl Names for Fake {
        fn lookup(&self, name: &str) -> Lookup {
            let got = self.0.get(name).cloned();
            let name = name.to_string();
            Box::pin(
                async move { got.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, name)) },
            )
        }
    }

    fn egress(allow: &[&str]) -> Egress {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let names = Fake(HashMap::from([
            ("pkg.example.org", vec![ip("1.2.3.4")]),
            ("intranet.example.org", vec![ip("10.0.0.5")]),
            ("split.example.org", vec![ip("10.0.0.5"), ip("1.2.3.4")]),
            ("localhost", vec![ip("127.0.0.1"), ip("::1")]),
        ]));
        let allow = Allow::parse(allow.iter().copied()).unwrap();
        Egress::with_names(allow, None, Arc::new(names))
    }

    /// One not a server admin may set what reaches public addresses or
    /// what `upstream_allow` lists, and a name that does not resolve
    /// here; not a host that is, or resolves only to, an internal
    /// address, written in any way (A14, A16, A24).
    #[tokio::test]
    async fn addr_trust_reach_checked_as_it_is_set() {
        let mirror = Use::MirrorSource { format: "files" };
        let oci = Use::ProxyUpstream { format: "oci" };
        let files = Use::ProxyUpstream { format: "files" };
        let none = egress(&[]);
        let listed = egress(&["10.0.0.0/8", "127.0.0.1", "intranet.example.org"]);
        for (text, u, alone, with_list) in [
            ("https://pkg.example.org/x/", files, true, true),
            ("https://split.example.org/x/", files, true, true),
            ("https://nowhere.example.org/x/", files, true, true),
            ("http://1.2.3.4:8080/", files, true, true),
            ("http://127.0.0.1:9/", files, false, true),
            ("http://2130706433/", files, false, true),
            ("http://0x7f.1/", files, false, true),
            ("http://[::ffff:127.0.0.1]/", files, false, true),
            ("http://localhost/", files, false, true),
            ("http://127.0.0.2/", files, false, false),
            ("http://169.254.169.254/", files, false, false),
            ("http://[fd00:ec2::254]/", files, false, false),
            ("http://0.0.0.0/", files, false, false),
            ("https://intranet.example.org/x/", files, false, true),
            ("rsync://10.0.0.7/files/", mirror, false, true),
            ("intranet.example.org::files", mirror, false, true),
            ("pkg.example.org::files", mirror, true, true),
            ("intranet.example.org:5000/team", oci, false, true),
            ("pkg.example.org/team", oci, true, true),
        ] {
            let a = Address::parse(text, u).unwrap();
            for (e, want) in [(&none, alone), (&listed, with_list)] {
                let got = check_reach(e, "upstream", &a).await;
                match got {
                    Ok(()) => assert!(want, "{text}: taken"),
                    Err(Error::Forbidden(m)) => {
                        assert!(!want, "{text}: {m}");
                        assert!(m.starts_with("setting upstream: "), "{m}");
                        assert!(m.contains("server admins"), "{m}");
                    }
                    Err(e) => panic!("{text}: {e}"),
                }
            }
        }
        // A directory has no host to reach (who may set one is checked
        // where the change is written).
        let local = Address::parse("/srv/x", Use::MirrorSource { format: "deb" }).unwrap();
        check_reach(&none, "source", &local).await.unwrap();
    }

    /// Where the change is written: a server admin's is taken; anyone
    /// else's is a directory refused, or the address checked.
    #[test]
    fn addr_trust_change_is_the_one_checked() {
        let user = |name: &str, admin| Caller {
            user: Some(crate::auth::User {
                id: 1,
                name: name.into(),
                admin,
                disabled: false,
                created: 0,
            }),
            scope: None,
        };
        let (admin, dev) = (user("root", true), user("dev", false));
        let deb = Use::MirrorSource { format: "deb" };
        let local = Address::parse("/srv/x", deb).unwrap();
        let http = Address::parse("https://pkg.example.org/x", deb).unwrap();
        let normal = Some("https://pkg.example.org/x/");
        for (c, to, reached, ok) in [
            (&admin, Some(&local), None, true),
            (&admin, Some(&http), None, true),
            (&dev, None, None, true),
            (&dev, Some(&http), normal, true),
            (&dev, Some(&http), None, false),
            (&dev, Some(&http), Some("https://pkg.example.org/y/"), false),
            (&dev, Some(&local), Some("/srv/x/"), false),
        ] {
            let got = checked_change(c, "source", to, reached);
            assert_eq!(got.is_ok(), ok, "{to:?} {reached:?}: {got:?}");
        }
        let e = checked_change(&dev, "source", Some(&local), None).unwrap_err();
        assert!(matches!(e, Error::Forbidden(_)), "{e}");
        let e = checked_change(&dev, "source", Some(&http), None).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
    }
}
