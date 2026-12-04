// SPDX-License-Identifier: AGPL-3.0-only

//! The registry of a group: the first member that has the image answers.

use pkgpod_proto::group::{Choice, Member, Policy, Probe, Sought, Step, choose};

use super::*;

/// A group of registries, its hosted members asked before its proxies:
/// the first member that has the image answers alone (a proxy has it if
/// its upstream does), as the group's one rule says
/// ([`pkgpod_proto::group`]): an image it blocks answers nothing, and
/// one it holds (a hosted member has held it, or a member that left it
/// did) or reserves is answered by its hosted members alone, by tag and
/// by digest, so no proxy's upstream is asked for it (a digest a hosted
/// member that has the image lacks is its 404). Whoever may read
/// the group reads every member through it. A proxy whose upstream
/// cannot be asked ends the search for what a tag names, which a later
/// member may name otherwise: the group answers its 502. What a digest
/// names is the same wherever it is found, so the next member is asked
/// where a proxy failed or a member does not have it (a hosted one that
/// has the image but not the digest too); if none has it, the group
/// answers 502 where a proxy failed, else the first 404.
#[allow(clippy::too_many_arguments)]
pub(super) async fn group(
    app: Arc<dyn Host>,
    caller: Caller,
    host: &str,
    names: Arc<dyn Names>,
    g: RepoInfo,
    name: String,
    image: String,
    target: Target,
    req: Request,
) -> Response {
    // Hosted members before proxies, as the group asks them; one
    // pinned at a label (an OCI group takes none: one a dump listed) is
    // not read, rather than read as of its current version.
    let look = |m: &str, label: Option<&str>| match label {
        None => app.engine().repo(m).ok(),
        Some(_) => None,
    };
    let members = pkgpod_engine::read_members(&g, look, |r| r);
    let method = req.method().clone();
    let by_digest = match &target {
        Target::Blob(_) => true,
        Target::Manifest(re) => re.starts_with("sha256:"),
        _ => false,
    };
    let format = app.engine().format(&g.format).ok().cloned();
    let key = |n: &str| format.as_ref().and_then(|f| f.name_key(n));
    let policy = Policy::of(&g, &key);
    let chosen: Vec<Member> = members.iter().map(|m| Member::of(m, &key)).collect();
    let canon = key(&image).unwrap_or_else(|| image.clone());
    // What the group holds; where that cannot be read, held: no proxy
    // is asked for what may be the group's own.
    let mut ids = vec![g.id];
    ids.extend(
        members
            .iter()
            .filter(|m| m.kind == Kind::Hosted)
            .map(|m| m.id),
    );
    let (app2, keys) = (app.clone(), vec![canon.clone()]);
    let held = blocking(move || app2.engine().held(&ids, &keys))
        .await
        .and_then(|h| h.ok())
        .unwrap_or(true);
    let sought = Sought {
        key: Some(&canon),
        held,
        pinned: by_digest,
    };
    let mut probed = vec![None; members.len()];
    // A proxy's failure, and a hosted member's 404 for a digest, kept
    // while the others are asked.
    let mut said: Vec<Option<Response>> = members.iter().map(|_| None).collect();
    let mut missing = None;
    loop {
        let i = match choose(&policy, &chosen, &sought, &probed) {
            Step::Ask(i) => i,
            Step::Done(Choice::Failed(i)) => {
                if let Some(r) = said[i].take() {
                    return r;
                }
                break;
            }
            Step::Done(Choice::Blocked) => {
                let words = format!("{}: {image}: blocked in this group", g.name);
                return oci_err(StatusCode::NOT_FOUND, "NAME_UNKNOWN", words);
            }
            // A hosted member that has the image and not the digest: its
            // 404 says so.
            Step::Done(Choice::Kept(_)) if missing.is_some() => break,
            Step::Done(Choice::Kept(_)) => {
                let words = format!(
                    "{}: {image}: kept for this group's own members; not looked up upstream",
                    g.name
                );
                return oci_err(StatusCode::NOT_FOUND, "NAME_UNKNOWN", words);
            }
            Step::Done(Choice::NotFound | Choice::Member(_)) => break,
        };
        let m = members[i].clone();
        if m.kind == Kind::Proxy {
            let (uri, headers) = (req.uri().clone(), req.headers().clone());
            let (answered, r) = proxy(&app, &m, &image, &target, &method, uri, headers).await;
            probed[i] = Some(match answered {
                Said::Answer => return r,
                Said::Missing => Probe::Not,
                Said::Failed => {
                    said[i] = Some(r);
                    Probe::Failed
                }
            });
            continue;
        }
        let (app2, m2, image2) = (app.clone(), m.clone(), image.clone());
        let has = blocking(move || {
            let v = app2.engine().current(&m2).ok()??;
            app2.engine()
                .objects()
                .resolve(&v.root, &image2)
                .ok()
                .flatten()
                .map(|_| ())
        })
        .await
        .flatten()
        .is_some();
        if !has {
            probed[i] = Some(Probe::Not);
            continue;
        }
        let mut again = Request::new(body::empty());
        *again.method_mut() = method.clone();
        *again.uri_mut() = req.uri().clone();
        *again.headers_mut() = req.headers().clone();
        let cx = Ctx {
            app: app.clone(),
            caller: caller.clone(),
            host: host.to_string(),
            names: names.clone(),
            r: m,
            name: name.clone(),
            image: image.clone(),
        };
        let r = answer(cx, target.clone(), again).await;
        if by_digest && r.status() == StatusCode::NOT_FOUND {
            missing.get_or_insert(r);
            probed[i] = Some(Probe::Not);
            continue;
        }
        return r;
    }
    missing.unwrap_or_else(|| {
        oci_err(
            StatusCode::NOT_FOUND,
            "NAME_UNKNOWN",
            format!("no member of {} has {image}", g.name),
        )
    })
}
