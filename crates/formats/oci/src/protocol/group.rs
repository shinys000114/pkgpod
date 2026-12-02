// SPDX-License-Identifier: AGPL-3.0-only

//! The registry of a group: the first member that has the image answers.

use super::*;

/// A group of registries: the first member that has the image answers
/// alone (a proxy has it if its upstream does). Whoever may read the
/// group reads every member through it. A proxy whose upstream cannot
/// be asked ends the search for what a tag names, which a later member
/// may name otherwise: the group answers its 502. What a digest names
/// is the same wherever it is found, so the next member is asked where
/// a proxy failed or a member does not have it (a hosted one that has
/// the image but not the digest too); if none has it, the group answers
/// 502 where a proxy failed, else the first 404.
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
    let members: Vec<RepoInfo> = g
        .setting_list("members")
        .iter()
        .filter_map(|m| app.engine().repo(m).ok())
        .filter(|m| m.format == "oci" && m.kind != Kind::Group)
        .collect();
    let method = req.method().clone();
    let by_digest = match &target {
        Target::Blob(_) => true,
        Target::Manifest(re) => re.starts_with("sha256:"),
        _ => false,
    };
    // The first proxy's failure, and the first hosted member's 404 for
    // a digest, while the others are asked.
    let (mut failed, mut missing) = (None, None);
    for m in members {
        if m.kind == Kind::Proxy {
            let (uri, headers) = (req.uri().clone(), req.headers().clone());
            let (said, r) = proxy(&app, &m, &image, &target, &method, uri, headers).await;
            match said {
                Said::Answer => return r,
                Said::Missing => {}
                Said::Failed if by_digest => {
                    failed.get_or_insert(r);
                }
                Said::Failed => return r,
            }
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
        if has {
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
                continue;
            }
            return r;
        }
    }
    failed.or(missing).unwrap_or_else(|| {
        oci_err(
            StatusCode::NOT_FOUND,
            "NAME_UNKNOWN",
            format!("no member of {} has {image}", g.name),
        )
    })
}
