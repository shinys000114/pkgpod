// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): whether the address a mirror or a proxy fetches from
//! is trusted, in its Upstream settings: what kind of address it is
//! (read from its form, never resolved), whether a server admin
//! trusted it (`address_trusted`), and the switch that trusts it or
//! takes the trust back, a server admin's; others are told to ask one.

use std::net::IpAddr;

use super::*;
use pkgpod_base::addr::{Address, Host, NetClass, Use};
use pkgpod_engine::RepoInfo;

/// What the address a repository fetches from is, as its form says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddrKind {
    /// An address on the internet: nothing to trust.
    Public,
    /// A name: what it resolves to is checked as it is fetched from.
    Name,
    /// A private or local address, or a name kept for local use.
    Local,
    /// A cloud metadata service's address: never reached by trust.
    Metadata,
    /// What `upstream_allow` lists.
    Listed,
    /// A directory on the server, or an address not read.
    Other,
}

/// Whether `ip` is in the network `net` (`a.b.c.d/len`, or one
/// address).
fn in_net(ip: IpAddr, net: &str) -> bool {
    let (addr, len) = match net.split_once('/') {
        Some((a, l)) => (a, l.parse::<u32>().ok()),
        None => (net, None),
    };
    match (ip, addr.parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(n))) => {
            let len = len.unwrap_or(32).min(32);
            let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), Ok(IpAddr::V6(n))) => {
            let len = len.unwrap_or(128).min(128);
            let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// What host `h` is, `allow` being the items of `upstream_allow`.
pub(crate) fn host_kind(h: &Host, allow: &[String]) -> AddrKind {
    let ip = match h {
        Host::Dns(name) => return name_kind(name, allow),
        Host::V4(a) => IpAddr::V4(*a),
        Host::V6(a) => IpAddr::V6(*a),
    }
    .to_canonical();
    // A metadata service's address only where it is listed itself.
    let listed = match pkgpod_base::addr::class(ip) {
        NetClass::Metadata => allow.iter().any(|a| *a == ip.to_string()),
        _ => allow.iter().any(|a| in_net(ip, a)),
    };
    match pkgpod_base::addr::class(ip) {
        _ if listed => AddrKind::Listed,
        NetClass::Metadata => AddrKind::Metadata,
        NetClass::Global => AddrKind::Public,
        _ => AddrKind::Local,
    }
}

/// What host name `name` is: listed (by itself or a `*.` item), one
/// kept for local use (a single label, or under such a top-level name),
/// or any other name.
fn name_kind(name: &str, allow: &[String]) -> AddrKind {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let listed = allow.iter().any(|a| match a.strip_prefix("*.") {
        Some(suffix) => name.ends_with(&format!(".{suffix}")),
        None => *a == name,
    });
    let local = match name.rsplit_once('.') {
        Some((_, tld)) => ["localhost", "local", "internal", "arpa"].contains(&tld),
        None => true,
    };
    match (listed, local) {
        (true, _) => AddrKind::Listed,
        (_, true) => AddrKind::Local,
        _ => AddrKind::Name,
    }
}

/// What the address `text` a repository of `kind` and `format` fetches
/// from is.
pub(crate) fn addr_kind(text: &str, kind: Kind, format: &str, allow: &[String]) -> AddrKind {
    let u = match kind {
        Kind::Mirror => Use::MirrorSource { format },
        _ => Use::ProxyUpstream { format },
    };
    let host = match Address::parse(text, u) {
        Ok(Address::Rsync(r)) => r.host().clone(),
        Ok(a) => match a.origin() {
            Some(o) => o.host().clone(),
            None => return AddrKind::Other,
        },
        Err(_) => return AddrKind::Other,
    };
    host_kind(&host, allow)
}

/// The trust part of a mirror's or a proxy's Upstream settings.
#[derive(Template)]
#[template(path = "repo_trust.html")]
pub(crate) struct TrustPart {
    pub(crate) repo: String,
    pub(crate) trusted: bool,
    /// The badge: its state class and words, and what it means.
    pub(crate) state: &'static str,
    pub(crate) badge: &'static str,
    pub(crate) said: &'static str,
    /// The switch is the viewer's (a server admin's), and it applies
    /// (an address that is not a directory).
    pub(crate) can_set: bool,
    pub(crate) applies: bool,
}

/// The trust part of repository `r`'s settings as `c` is shown it:
/// none but of a mirror or a proxy whose address `c` may see. Blocks.
pub(crate) fn trust_part(app: &App, c: &Caller, r: &RepoInfo) -> Option<TrustPart> {
    let key = crate::serving::address_setting(r.kind)?;
    if !crate::serving::sees_upstream(app, c, r) {
        return None;
    }
    let trusted = app.engine.addr_trusted(r.id).unwrap_or(false);
    let allow: Vec<String> = crate::ops::settings::UPSTREAM_ALLOW
        .text(&app.db)
        .map(|t| t.split(',').map(|x| x.trim().to_string()).collect())
        .unwrap_or_default();
    let kind = addr_kind(r.setting_str(key), r.kind, &r.format, &allow);
    let (state, badge, said) = match (trusted, kind) {
        (_, AddrKind::Other) => (
            "",
            "Nothing to trust",
            "It is not fetched from a host on a network.",
        ),
        (_, AddrKind::Metadata) => (
            "bad",
            "Never reached: a cloud metadata address",
            "Neither trust nor anything but listing that very address under Server › Outbound reaches it.",
        ),
        (true, _) => (
            "ok",
            "Address trusted by a server admin",
            "It may be on your own network. Another address drops the trust, unless a server admin sets it.",
        ),
        (false, AddrKind::Listed) => (
            "ok",
            "Allowed under Server › Outbound",
            "upstream_allow lists it: every fetch may reach it, whoever set the address.",
        ),
        (false, AddrKind::Public) => (
            "",
            "Public address",
            "Nothing to trust: any public address may be reached.",
        ),
        (false, AddrKind::Name) => (
            "",
            "Not trusted: a host name",
            "Fetched from where it resolves to a public address, or to one Server › Outbound lists. A name on your own network needs a server admin's trust.",
        ),
        (false, AddrKind::Local) => (
            "bad",
            "Not trusted: a private or local address",
            "Fetches from it are refused. A private or local address is reached only when a server admin trusts it here, or lists it under Server › Outbound.",
        ),
    };
    Some(TrustPart {
        repo: r.name.clone(),
        trusted,
        state,
        badge,
        said,
        can_set: c.is_admin(),
        applies: !matches!(kind, AddrKind::Other | AddrKind::Metadata),
    })
}

/// [`trust_part`] drawn (empty where there is none). Blocks.
pub(crate) fn trust_html(app: &App, c: &Caller, r: &RepoInfo) -> String {
    trust_part(app, c, r)
        .and_then(|p| p.render().ok())
        .unwrap_or_default()
}

/// POST `/c/r/{repo}/trust` (`trust=on`, or none): a server admin
/// trusts the address it fetches from as it is, or takes that back.
pub(crate) async fn trust_save(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let on = form_get(&form, "trust") == "on";
    let res = api::repo_patch(
        State(app.clone()),
        v.who(),
        Path(repo.clone()),
        Query(Default::default()),
        Json(api::PatchReq {
            trust_address: Some(on),
            ..Default::default()
        }),
    )
    .await;
    if let Err(e) = res {
        return err_part(e);
    }
    let (app2, c) = (app.clone(), v.caller.clone());
    let part = pkgpod_proto::client::spawn_blocking(move || {
        let r = app2.engine.repo(&repo)?;
        Ok::<_, Error>(trust_html(&app2, &c, &r))
    })
    .await
    .map_err(|_| Error::Invalid(panicked()))
    .and_then(|x| x);
    match part {
        Ok(html) => {
            let mut r = Html(html).into_response();
            let said = match on {
                true => "Trusted the address as it is.",
                false => "Took back the trust in the address.",
            };
            super::plans::triggered(&mut r, json!({ "pkgpod-toast": said }));
            r
        }
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An address by its form: public, a name, local or a metadata
    /// service, or what upstream_allow lists, never resolved.
    #[test]
    fn console_trust_address_kinds() {
        let allow = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let k = |t: &str, a: &[&str]| addr_kind(t, Kind::Proxy, "files", &allow(a));
        assert_eq!(k("https://203.0.114.9/", &[]), AddrKind::Public);
        assert_eq!(k("https://files.example.org/", &[]), AddrKind::Name);
        assert_eq!(k("http://127.0.0.1:9/", &[]), AddrKind::Local);
        assert_eq!(k("http://10.20.0.5/", &[]), AddrKind::Local);
        assert_eq!(k("http://box.internal/", &[]), AddrKind::Local);
        assert_eq!(k("http://169.254.169.254/", &[]), AddrKind::Metadata);
        assert_eq!(k("http://10.20.0.5/", &["10.20.0.0/16"]), AddrKind::Listed);
        assert_eq!(k("http://10.21.0.5/", &["10.20.0.0/16"]), AddrKind::Local);
        assert_eq!(
            k("http://a.corp.example/", &["*.corp.example"]),
            AddrKind::Listed
        );
        assert_eq!(k("http://mirror.lan/", &["mirror.lan"]), AddrKind::Listed);
        assert_eq!(
            k("http://169.254.169.254/", &["169.254.169.254"]),
            AddrKind::Listed
        );
        let m = |t: &str| addr_kind(t, Kind::Mirror, "deb", &[]);
        assert_eq!(m("rsync://127.0.0.1/files/"), AddrKind::Local);
        assert_eq!(m("/srv/debian"), AddrKind::Other);
    }
}
