// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's signed state: the version each of its labels names
//! and the current one, each with the digest of the tree it serves,
//! under a serial that grows with each change of them, valid for a day,
//! signed with the repository's key (an OpenPGP cleartext signature, as
//! an InRelease is): `/.well-known/pkgpod/state/<repo>` on every
//! serving listener, `GET /api/v1/repos/<repo>/state` on the API. A
//! client that keeps the serial it saw last finds a state older than
//! that (a mirror or a cache in between serving an earlier one), one
//! that expired (held back), or one not signed by the key it trusts:
//! [`verify`], `pkgpod verify-state`.
//!
//! Who may read the repository reads its state; to others it is not
//! there (404), as a repository that does not exist. A group, a proxy
//! or a mirror that does not keep its syncs as versions keeps none, so
//! has no state (404, as anything else it does not have).
//!
//! It is signed once for each change, and again once an hour old (a
//! client always gets one valid for 23 hours more at least), kept in
//! the server's own `state` rows, which no dump carries: a GET does not
//! sign most of the time. The serial is the time of the change (Unix
//! seconds), or one more than the last where that is not more: it
//! grows after a dump's import too.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::Digest;
use pkgpod_deb::sign::Signer as _;
use pkgpod_engine::{Kind, RepoInfo, Version};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::Who;
use crate::auth::{Caller, Role};
use crate::{App, Error, Result};

/// The path the state is served under, at a host's root.
pub const PREFIX: [&str; 3] = [".well-known", "pkgpod", "state"];

/// What a state document says it is.
pub const TYPE: &str = "pkgpod-state";

/// How long a state is valid once signed.
pub const LIFETIME: i64 = 86_400;

/// How old a state kept is signed anew, the same.
const RESIGN_AFTER: i64 = 3_600;

/// A state as signed last, kept in the server's `state` rows.
#[derive(Serialize, Deserialize)]
struct Kept {
    serial: i64,
    /// The digest of what it says (its repository, versions, labels).
    said: String,
    /// The fingerprints of the keys that signed it.
    keys: String,
    issued: i64,
    signed: String,
}

fn row(repo: &str) -> String {
    format!("state_doc.{repo}")
}

/// What the state of `r` says now, besides its serial and times.
fn said(app: &App, r: &RepoInfo) -> Result<Value> {
    let versions = app.engine.versions(&r.name)?;
    let at = |v: &Version| json!({"version": v.seq, "root": v.served().hex()});
    let current = r
        .current
        .and_then(|id| versions.iter().find(|v| v.id == id))
        .map(at);
    let mut labels = BTreeMap::new();
    for v in &versions {
        for l in &v.labels {
            labels.insert(l.clone(), at(v));
        }
    }
    Ok(json!({"repo": r.name, "format": r.format, "current": current, "labels": labels}))
}

/// States are signed one at a time: the requests that find one an hour
/// old at once sign it once, the others take the one it kept. Signing
/// (a passphrase's unlock, two signatures during a rotation) is done
/// outside the database's writer, which every other change waits for.
static SIGNING: Mutex<()> = Mutex::new(());

/// How many times a state signed is signed again when its row changed
/// meanwhile (by another process on the same database: none here).
const SIGN_TRIES: usize = 3;

/// The signed state of `r` now: the one kept while it says the same,
/// the same keys signed it and it is younger than an hour; else made
/// and signed anew, under a new serial where what it says changed.
/// A repository that makes no versions now (a group, a proxy, a mirror
/// without `versions`, one turned off too) has none (404), nor one no
/// key signs (409). The keys are read once: those that sign it are
/// those its row names.
pub fn document(app: &App, r: &RepoInfo) -> Result<String> {
    let r = &app.engine.repo(&r.name)?;
    if !r.makes_versions() {
        let what = match r.kind {
            Kind::Mirror => "a mirror that does not keep its syncs as versions".to_string(),
            k => format!("a {}: it keeps no versions", k.as_str()),
        };
        return Err(Error::NotFound(format!(
            "{} is {what}, so it has no state",
            r.name
        )));
    }
    let key = Some(r.setting_str("key")).filter(|k| !k.is_empty());
    let signers = app.keys.signers(key).unwrap_or_default();
    if signers.is_empty() {
        return Err(Error::Conflict(format!(
            "no key signs {}, so its state is not signed: make one (pkgpod key generate)",
            r.name
        )));
    }
    let keys = pkgpod_deb::sign::fingerprints(&signers).join(",");
    let now_says = said(app, r)?;
    let digest = Digest::of(now_says.to_string().as_bytes()).hex();
    let now = pkgpod_base::now();
    let fresh = |k: &Kept| {
        k.said == digest && k.keys == keys && k.issued <= now && now - k.issued < RESIGN_AFTER
    };
    let parse = |v: &str| serde_json::from_str::<Kept>(v).ok();
    let name = row(&r.name);
    let kept = crate::auth::keys::get_state(&app.db, &name)?;
    if let Some(k) = kept.as_deref().and_then(parse)
        && fresh(&k)
    {
        return Ok(k.signed);
    }
    #[cfg(test)]
    tests::before_signing(&r.name);
    let _one = SIGNING.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..SIGN_TRIES {
        // Signed meanwhile, by the request before.
        let raw = crate::auth::keys::get_state(&app.db, &name)?;
        let last = raw.as_deref().and_then(parse);
        if let Some(k) = &last
            && fresh(k)
        {
            return Ok(k.signed.clone());
        }
        let serial = match &last {
            Some(k) if k.said == digest => k.serial,
            Some(k) => (k.serial + 1).max(now),
            None => now,
        };
        let doc = json!({
            "type": TYPE,
            "repo": r.name,
            "format": r.format,
            "serial": serial,
            "issued": now,
            "expires": now + LIFETIME,
            "current": now_says["current"],
            "labels": now_says["labels"],
        });
        let mut text = serde_json::to_string_pretty(&doc).expect("json");
        text.push('\n');
        let signed = signers
            .as_slice()
            .clearsign(text.as_bytes())
            .map_err(pkgpod_engine::Error::from)?;
        #[cfg(test)]
        tests::signed(&r.name);
        let k = Kept {
            serial,
            said: digest.clone(),
            keys: keys.clone(),
            issued: now,
            signed: String::from_utf8_lossy(&signed).into_owned(),
        };
        let v = serde_json::to_string(&k).expect("json");
        // Kept only over the row it was made from: a serial is never
        // taken back.
        let written = app.db.write(|tx| -> rusqlite::Result<bool> {
            let now_raw: Option<String> = tx
                .query_row("SELECT value FROM state WHERE name = ?1", [&name], |x| {
                    x.get(0)
                })
                .optional()?;
            if now_raw != raw {
                return Ok(false);
            }
            crate::auth::keys::set_state_in(tx, &name, Some(&v))?;
            Ok(true)
        })?;
        if written {
            return Ok(k.signed);
        }
    }
    Err(Error::Conflict(format!(
        "the state of {} changed while it was signed: ask again",
        r.name
    )))
}

/// A state document `doc` checked: signed by a key of `keyring` (armored
/// public keys), of repository `repo`, not expired at `now`, and of a
/// serial at least `serial` where given. What it says, or why not.
pub fn verify(
    doc: &[u8],
    keyring: &[u8],
    repo: &str,
    now: i64,
    serial: Option<i64>,
) -> std::result::Result<Value, String> {
    let kr = pkgpod_deb::verify::Keyring::from_bytes(keyring)
        .map_err(|e| format!("the key does not read: {e}"))?;
    let text = pkgpod_deb::verify::verify_inrelease(&kr, doc)
        .map_err(|e| format!("its signature does not check against the key: {e}"))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("not a state document: {e}"))?;
    if v["type"] != TYPE {
        return Err("not a state document".into());
    }
    if v["repo"] != repo {
        return Err(format!("it is the state of {}, not of {repo}", v["repo"]));
    }
    let (Some(s), Some(expires)) = (v["serial"].as_i64(), v["expires"].as_i64()) else {
        return Err("it has no serial or no expiry".into());
    };
    if expires <= now {
        return Err(format!(
            "it expired {} seconds ago: a state held back (the server signs one anew each hour)",
            now - expires
        ));
    }
    if let Some(min) = serial
        && s < min
    {
        return Err(format!(
            "its serial {s} is lower than {min}: an older state served again"
        ));
    }
    Ok(v)
}

/// Answers `/.well-known/pkgpod/state/<repo>` (`path`, from a host's
/// root) to a GET or a HEAD; `None` for another path or method.
pub(crate) async fn serve(
    app: &Arc<App>,
    caller: &Caller,
    method: &Method,
    path: &[String],
    h: &HeaderMap,
) -> Option<Response> {
    let ours = path.len() == PREFIX.len() + 1 && path.iter().zip(PREFIX).all(|(a, b)| a == b);
    if !ours || !matches!(*method, Method::GET | Method::HEAD) {
        return None;
    }
    let (app, c, name) = (app.clone(), caller.clone(), path[PREFIX.len()].clone());
    let head = *method == Method::HEAD;
    let inm = h
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let r =
        pkgpod_proto::client::spawn_blocking(move || answer(&app, &c, &name, head, inm.as_deref()));
    Some(
        r.await
            .unwrap_or_else(|_| crate::serving::status(StatusCode::INTERNAL_SERVER_ERROR)),
    )
}

fn answer(app: &App, c: &Caller, name: &str, head: bool, inm: Option<&str>) -> Response {
    // Every 404 alike: no repository, or one the caller may not read.
    let missing = || text(StatusCode::NOT_FOUND, "no such state", false);
    let Ok(r) = app.engine.repo(name) else {
        return missing();
    };
    let public = crate::serving::visibility(app, &r).is_public();
    if crate::serving::role(app, c, &r).is_none() {
        return missing();
    }
    let doc = match document(app, &r) {
        Ok(d) => d,
        Err(e) => {
            if e.status().is_server_error() {
                tracing::error!("{}: state: {e}", r.name);
            }
            return text(e.status(), &e.told(), public);
        }
    };
    let etag = format!("\"{}\"", &Digest::of(doc.as_bytes()).hex()[..32]);
    let mut resp = if head {
        let mut r = Response::new(Body::empty());
        r.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(doc.len()));
        r
    } else {
        Response::new(Body::from(doc))
    };
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    // Asked again each time: a cache in between keeps no state that a
    // change, or the next hour's signature, replaced.
    pkgpod_proto::cache::set(h, pkgpod_proto::cache::Class::Index, StatusCode::OK);
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    if !public {
        crate::serving::private(&mut resp);
    }
    if inm.is_some_and(|v| crate::serving::inm_matches(v, &etag)) {
        return pkgpod_proto::reply::not_modified(resp).map(Body::new);
    }
    resp
}

/// A refusal or a failure, as text: revalidated, and kept out of shared
/// caches unless it is the same to every caller (`shared`).
fn text(st: StatusCode, m: &str, shared: bool) -> Response {
    let mut r = Response::new(Body::from(format!("{m}\n")));
    *r.status_mut() = st;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    pkgpod_proto::cache::set(h, pkgpod_proto::cache::Class::Error, st);
    if !shared {
        crate::serving::private(&mut r);
    }
    r
}

/// `GET /api/v1/repos/{repo}/state`: the signed state, to a reader.
pub(crate) async fn repo_state(
    State(app): State<Arc<App>>,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Response> {
    crate::api::blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let doc = document(app, &r)?;
        Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], doc).into_response())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serving::status::tests::repo;

    /// How many times a state was signed, by repository name (of every
    /// test of the process: a test counts those of a name of its own).
    static SIGNED: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

    pub(super) fn signed(repo: &str) {
        let mut n = SIGNED.lock().unwrap_or_else(|e| e.into_inner());
        *n.entry(repo.to_string()).or_default() += 1;
    }

    fn signings(repo: &str) -> usize {
        let n = SIGNED.lock().unwrap_or_else(|e| e.into_inner());
        n.get(repo).copied().unwrap_or(0)
    }

    /// Where the requests for a repository's state that found the one
    /// kept old wait for each other before one signs, by name.
    static HELD: Mutex<BTreeMap<String, Arc<std::sync::Barrier>>> = Mutex::new(BTreeMap::new());

    pub(super) fn before_signing(repo: &str) {
        let held = HELD.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(b) = held.get(repo).cloned() {
            drop(held);
            b.wait();
        }
    }

    /// The state verifies with the repository's key and says its labels
    /// and current version; asked again unchanged it is the one kept; a
    /// change gives a higher serial, and the earlier state is then
    /// refused to a client that saw the new one. Another repository's,
    /// an expired one, one changed after signing, or one checked with
    /// another key does not verify.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_state_verifies_and_its_serial_grows() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = repo(&app, "acme", Kind::Hosted, json!({}));
        let e = document(&app, &r).unwrap_err();
        assert_eq!(e.status(), StatusCode::CONFLICT, "{e}");
        app.keys
            .generate("main", "pkgpod test <test@example.invalid>", false)
            .unwrap();
        let key = app.keys.public_keys(None).unwrap();
        let one = document(&app, &r).unwrap();
        assert_eq!(document(&app, &r).unwrap(), one, "kept");
        let now = pkgpod_base::now();
        let v = verify(one.as_bytes(), &key, "acme", now, None).unwrap();
        let s1 = v["serial"].as_i64().unwrap();
        assert_eq!(v["current"]["version"], 1, "{v}");
        assert_eq!(v["labels"], json!({}), "{v}");
        assert_eq!(
            v["expires"].as_i64().unwrap() - v["issued"].as_i64().unwrap(),
            LIFETIME
        );

        app.engine
            .label("acme", "stable", None, "", false, "test")
            .unwrap();
        let two = document(&app, &r).unwrap();
        let v = verify(two.as_bytes(), &key, "acme", now, Some(s1)).unwrap();
        let s2 = v["serial"].as_i64().unwrap();
        assert!(s2 > s1, "{s1} {s2}");
        let root = v["current"]["root"].clone();
        assert_eq!(v["labels"]["stable"], json!({"version": 1, "root": root}));
        let e = verify(one.as_bytes(), &key, "acme", now, Some(s2)).unwrap_err();
        assert!(e.contains("older state"), "{e}");

        let e = verify(two.as_bytes(), &key, "other", now, None).unwrap_err();
        assert!(e.contains("not of other"), "{e}");
        let e = verify(two.as_bytes(), &key, "acme", now + LIFETIME, None).unwrap_err();
        assert!(e.contains("expired"), "{e}");
        let changed = two.replacen("\"stable\"", "\"stabl3\"", 1);
        assert!(verify(changed.as_bytes(), &key, "acme", now, None).is_err());
        app.keys
            .generate("other", "pkgpod test <other@example.invalid>", false)
            .unwrap();
        let theirs = app.keys.public_key(Some("other")).unwrap();
        assert!(verify(two.as_bytes(), &theirs, "acme", now, None).is_err());
    }

    /// A state kept an hour asked for by many at once is signed anew
    /// once: each is answered the one kept, under the serial it had
    /// (what it says did not change), issued now. Signatures made in
    /// the same second may be the same bytes, so the signings are
    /// counted.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stale_state_asked_at_once_is_signed_once() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = repo(&app, "signed-once", Kind::Hosted, json!({}));
        app.keys
            .generate("main", "pkgpod test <test@example.invalid>", false)
            .unwrap();
        let key = app.keys.public_keys(None).unwrap();
        let now = pkgpod_base::now();
        let s1 = verify(
            document(&app, &r).unwrap().as_bytes(),
            &key,
            "signed-once",
            now,
            None,
        )
        .unwrap()["serial"]
            .as_i64()
            .unwrap();
        assert_eq!(signings("signed-once"), 1);
        let name = row("signed-once");
        let raw = crate::auth::keys::get_state(&app.db, &name)
            .unwrap()
            .unwrap();
        let mut k: Kept = serde_json::from_str(&raw).unwrap();
        k.issued -= RESIGN_AFTER;
        let aged = serde_json::to_string(&k).unwrap();
        crate::auth::keys::set_state(&app.db, &name, Some(&aged)).unwrap();

        // Each has found the one kept old before any signs.
        let at_once = Arc::new(std::sync::Barrier::new(8));
        let mut held = HELD.lock().unwrap();
        held.insert("signed-once".into(), at_once);
        drop(held);
        let all: Vec<String> = std::thread::scope(|s| {
            let asks: Vec<_> = (0..8)
                .map(|_| s.spawn(|| document(&app, &r).unwrap()))
                .collect();
            asks.into_iter().map(|a| a.join().unwrap()).collect()
        });
        HELD.lock().unwrap().remove("signed-once");
        assert_eq!(signings("signed-once"), 2, "signed once more");
        assert!(all.iter().all(|d| *d == all[0]), "one signing");
        let kept = crate::auth::keys::get_state(&app.db, &name)
            .unwrap()
            .unwrap();
        let kept: Kept = serde_json::from_str(&kept).unwrap();
        assert_eq!(kept.signed, all[0]);
        assert!(kept.issued > k.issued, "issued anew");
        let v = verify(all[0].as_bytes(), &key, "signed-once", now, Some(s1)).unwrap();
        assert_eq!(v["serial"].as_i64().unwrap(), s1, "{v}");
    }

    /// A group keeps no versions, nor does a mirror without `versions`:
    /// neither has a state (404, before any key is asked for); a mirror
    /// that keeps its syncs has one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_group_or_an_unversioned_mirror_has_no_state() {
        let (_d, app) = crate::serving::proxy::tests::app();
        repo(&app, "a", Kind::Hosted, json!({}));
        let g = repo(&app, "g", Kind::Group, json!({"members": ["a"]}));
        let e = document(&app, &g).unwrap_err();
        assert_eq!(e.status(), StatusCode::NOT_FOUND, "{e}");
        let mirror = |name: &str, versions: bool| {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: "files".into(),
                kind: Kind::Mirror,
                storage: None,
                settings: json!({"source": "https://files.example.org/pub/", "versions": versions}),
            };
            app.engine.create_repo(n, "test").unwrap()
        };
        let e = document(&app, &mirror("m", false)).unwrap_err();
        assert_eq!(e.status(), StatusCode::NOT_FOUND, "{e}");
        assert!(e.to_string().contains("does not keep its syncs"), "{e}");
        let e = document(&app, &mirror("v", true)).unwrap_err();
        assert_eq!(e.status(), StatusCode::CONFLICT, "no key yet: {e}");
    }
}
