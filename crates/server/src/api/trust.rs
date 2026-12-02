// SPDX-License-Identifier: AGPL-3.0-only

//! Who may set where a repository fetches from (a mirror's `source`, a
//! proxy's `upstream` and `fallbacks`), checked as it is set.
//!
//! An address a server admin sets is trusted: its host may be on an
//! internal network (the loopback, private networks). One anyone else
//! sets is not: it may reach public addresses and what the server's
//! `upstream_allow` lists, and is refused when it is set if its host is,
//! or resolves only to, other addresses. The trust follows who changed
//! the addresses last ([`pkgpod_engine::Trust`]), one for all a
//! repository fetches from: a change of any by anyone else checks every
//! one it then has. A server admin trusts them as they are with
//! `trust_address`.

use std::sync::Arc;

use pkgpod_base::addr::{Address, Host};
use pkgpod_engine::Kind;
use pkgpod_engine::settings::Addresses;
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

/// The addresses a repository of kind `kind` fetches from, as its
/// settings' `addrs` hold them: each with its setting, in order.
pub(crate) fn fetched_from(kind: Kind, addrs: &Addresses) -> Vec<(&'static str, Address)> {
    crate::serving::fetched_settings(kind)
        .iter()
        .flat_map(|k| addrs.all(k).map(move |a| (*k, a.clone())))
        .collect()
}

/// The addresses repository `repo` fetches from once `c` changed them by
/// `patch`, in their normal forms, each checked by [`check_reach`]; none
/// when `c` is a server admin, or the patch changes none (an address
/// sent back as it is, the console's way, keeps its trust and is not
/// checked again). Every one is checked where any changes: the trust,
/// one for all, is then `c`'s. Called before anything is held, as a
/// name may take long to resolve: the change made after, held, is
/// refused unless its addresses are these ([`checked_change`]). A patch
/// this cannot read is left to the change to refuse.
pub(crate) async fn reach_of_patch(
    app: &Arc<App>,
    c: &Caller,
    repo: &str,
    patch: &Value,
) -> Result<Vec<String>> {
    if c.is_admin() {
        return Ok(Vec::new());
    }
    let (c, repo, patch) = (c.clone(), repo.to_string(), patch.clone());
    let set = super::blocking(app, move |app| {
        Ok(changed_addresses(app, &c, &repo, &patch))
    })
    .await?;
    let egress = app.egress();
    let mut reached = Vec::new();
    for (key, addr) in set.unwrap_or_default() {
        check_reach(&egress, key, &addr).await?;
        reached.push(addr.to_string());
    }
    Ok(reached)
}

/// The addresses `repo` fetches from once `patch` by `c`, its admin,
/// changed any of them, with their settings; none where it changes
/// none. A look before the change only: nothing is done on the right
/// seen here, which the change checks again with the names held
/// ([`App::repo_for`]).
fn changed_addresses(
    app: &App,
    c: &Caller,
    repo: &str,
    patch: &Value,
) -> Option<Vec<(&'static str, Address)>> {
    let r0 = app.engine.repo(repo).ok()?;
    if crate::serving::role(app, c, &r0) < Some(Role::Admin) {
        return None;
    }
    let keys = crate::serving::fetched_settings(r0.kind);
    if !keys.iter().any(|k| patch.get(*k).is_some()) {
        return None;
    }
    let merged = pkgpod_engine::settings::merge(&r0.settings, patch);
    let (s, addrs) = app
        .engine
        .read_settings(&r0.format, r0.kind, &merged)
        .ok()?;
    if keys.iter().all(|k| s.get(*k) == r0.settings.get(*k)) {
        return None;
    }
    Some(fetched_from(r0.kind, &addrs))
}

/// The check, where a change is written, of the addresses `c` changes
/// those a repository fetches from to (`to`, each with its setting): a
/// directory on the server is a server admin's; addresses with a host,
/// set by anyone else, are the ones [`reach_of_patch`] checked
/// (`reached`), or the change is refused (the stored addresses changed
/// meanwhile, or the caller did not check them).
pub(crate) fn checked_change(c: &Caller, to: &[(&str, Address)], reached: &[String]) -> Result<()> {
    if c.is_admin() {
        return Ok(());
    }
    if to.iter().any(|(_, a)| matches!(a, Address::Local(_))) {
        return Err(Error::Forbidden(
            "a source on the server's own disk is for server admins".into(),
        ));
    }
    let normal: Vec<String> = to.iter().map(|(_, a)| a.to_string()).collect();
    if normal != reached {
        let keys: Vec<&str> = to.iter().map(|(k, _)| *k).collect();
        let keys = match keys.first() {
            Some(k) if keys.iter().all(|x| x == k) => k.to_string(),
            _ => "the addresses it fetches from".to_string(),
        };
        return Err(Error::Conflict(format!(
            "setting {keys}: the address changed meanwhile; send the change again"
        )));
    }
    Ok(())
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
        let normal = || vec!["https://pkg.example.org/x/".to_string()];
        let to = |a: Option<&Address>| -> Vec<(&str, Address)> {
            a.into_iter().map(|a| ("source", a.clone())).collect()
        };
        for (c, at, reached, ok) in [
            (&admin, Some(&local), vec![], true),
            (&admin, Some(&http), vec![], true),
            (&dev, None, vec![], true),
            (&dev, Some(&http), normal(), true),
            (&dev, Some(&http), vec![], false),
            (
                &dev,
                Some(&http),
                vec!["https://pkg.example.org/y/".into()],
                false,
            ),
            (&dev, Some(&local), vec!["/srv/x/".into()], false),
        ] {
            let got = checked_change(c, &to(at), &reached);
            assert_eq!(got.is_ok(), ok, "{at:?} {reached:?}: {got:?}");
        }
        let e = checked_change(&dev, &to(Some(&local)), &[]).unwrap_err();
        assert!(matches!(e, Error::Forbidden(_)), "{e}");
        let e = checked_change(&dev, &to(Some(&http)), &[]).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
        assert!(e.to_string().contains("setting source: "), "{e}");
    }

    /// A proxy's upstream and fallbacks are checked as one: every one it
    /// fetches from after a change, in order, and the change is the one
    /// checked only where all are the same.
    #[test]
    fn fallback_addresses_are_checked_with_the_upstream() {
        let dev = Caller {
            user: Some(crate::auth::User {
                id: 1,
                name: "dev".into(),
                admin: false,
                disabled: false,
                created: 0,
            }),
            scope: None,
        };
        let npm = Use::ProxyUpstream { format: "npm" };
        let up = Address::parse("https://pkg.example.org/npm/", npm).unwrap();
        let fb = Address::parse("https://acme.example.org/npm/", npm).unwrap();
        let to = vec![("upstream", up.clone()), ("fallbacks", fb.clone())];
        let both = vec![up.to_string(), fb.to_string()];
        checked_change(&dev, &to, &both).unwrap();
        let e = checked_change(&dev, &to, &both[..1]).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
        assert!(
            e.to_string().contains("the addresses it fetches from"),
            "{e}"
        );
    }
}
