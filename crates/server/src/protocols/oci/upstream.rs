// SPDX-License-Identifier: AGPL-3.0-only

//! The server's [`Upstream`]: pkgpod-mirror's registry client, one per
//! proxy and upstream.

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pkgpod_mirror::oci::{Asked, Fault, Registry};
use pkgpod_proto::rules::Failure;

use super::{Got, Upstream};

/// Upstream registry clients, by proxy (its id) and upstream: their
/// Bearer tokens kept, which so never go to another upstream, nor to
/// another proxy made later under the name.
#[derive(Default)]
pub(crate) struct Registries {
    clients: Mutex<HashMap<(i64, String), Arc<Registry>>>,
}

impl Registries {
    fn client(&self, proxy: i64, upstream: &str) -> Result<Arc<Registry>, String> {
        let mut m = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let key = (proxy, upstream.to_string());
        if let Some(x) = m.get(&key) {
            return Ok(x.clone());
        }
        // The proxy's client of another upstream goes, with its tokens.
        m.retain(|k, _| k.0 != proxy);
        let x = Arc::new(Registry::new(None).map_err(|e| e.to_string())?);
        m.insert(key, x.clone());
        Ok(x)
    }
}

/// The upstream image a proxy's image is: `upstream` is a registry
/// (`docker.io`, `https://ghcr.io`), with a name prefix as a path
/// (`http://host/team`: `team/<image>`).
fn upstream_ref(upstream: &str, image: &str) -> Option<pkgpod_mirror::oci::ImageRef> {
    let u = upstream.trim().trim_end_matches('/');
    let (source, prefix) = match u.split_once("://") {
        Some((scheme, rest)) => match rest.split_once('/') {
            Some((host, p)) => (format!("{scheme}://{host}"), p.to_string()),
            None => (u.to_string(), String::new()),
        },
        None => match u.split_once('/') {
            Some((host, p)) => (host.to_string(), p.to_string()),
            None => (u.to_string(), String::new()),
        },
    };
    let name = if prefix.is_empty() {
        image.to_string()
    } else {
        format!("{prefix}/{image}")
    };
    pkgpod_mirror::oci::parse_ref(&source, &name).ok()
}

/// What the client's request came to, as the port says it.
fn got<T>(a: Asked<T>) -> Got<T> {
    match a {
        Asked::Found(x) => Got::Found(x),
        Asked::Missing(_) => Got::Missing,
        Asked::Failed(f) => {
            let kind = match &f {
                Fault::Unanswered(_) => Failure::Unanswered,
                Fault::Answered(st, _) => Failure::Answered(*st),
                Fault::Digest(_) => Failure::Digest,
                Fault::Unusable(_) => Failure::Unusable,
            };
            Got::Failed(kind, f.to_string())
        }
    }
}

impl Upstream for Registries {
    fn names(&self, upstream: &str, image: &str) -> bool {
        upstream_ref(upstream, image).is_some()
    }

    fn ready(&self, proxy: i64, upstream: &str) -> Result<(), String> {
        self.client(proxy, upstream).map(|_| ())
    }

    fn manifest(
        &self,
        proxy: i64,
        upstream: &str,
        image: &str,
        reference: &str,
        within: Duration,
    ) -> Got<(Vec<u8>, String, String)> {
        let Some(up) = upstream_ref(upstream, image) else {
            return Got::Failed(Failure::Nowhere, "not a registry".into());
        };
        match self.client(proxy, upstream) {
            Ok(c) => got(c.ask_manifest(&up, reference, Some(within))),
            Err(e) => Got::Failed(Failure::Here, e),
        }
    }

    fn blob(
        &self,
        proxy: i64,
        upstream: &str,
        image: &str,
        digest: &str,
        max: u64,
        mut w: &mut dyn Write,
    ) -> std::io::Result<Got<u64>> {
        let Some(up) = upstream_ref(upstream, image) else {
            return Ok(Got::Failed(Failure::Nowhere, "not a registry".into()));
        };
        Ok(match self.client(proxy, upstream) {
            Ok(c) => got(c.ask_blob(&up, digest, max, &mut w)?),
            Err(e) => Got::Failed(Failure::Here, e),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A proxy reads a manifest as large as a push may be.
    #[test]
    fn caps_a_proxy_reads_a_manifest_as_large_as_a_push() {
        assert_eq!(
            pkgpod_mirror::oci::MAX_MANIFEST,
            pkgpod_oci::MAX_MANIFEST as u64
        );
    }

    /// A client is kept for each proxy and upstream (A20): asked again,
    /// the same one, its tokens with it; for another upstream of the
    /// proxy, or another proxy, a new one, whose tokens are its own. The
    /// proxy's client of an upstream it no longer has is dropped.
    #[test]
    fn oci_upstream_clients_by_proxy_and_upstream() {
        let r = Registries::default();
        let a = r.client(1, "http://a.test/x").unwrap();
        assert!(Arc::ptr_eq(&a, &r.client(1, "http://a.test/x").unwrap()));
        let other = r.client(2, "http://a.test/x").unwrap();
        assert!(!Arc::ptr_eq(&a, &other));
        let b = r.client(1, "http://b.test/x").unwrap();
        assert!(!Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &r.client(1, "http://a.test/x").unwrap()));
        assert_eq!(r.clients.lock().unwrap().len(), 2);
    }
}
