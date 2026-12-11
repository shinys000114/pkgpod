// SPDX-License-Identifier: AGPL-3.0-only

//! A hosted repository's tags and referrers lists.

use super::*;

/// The images of the current version.
pub(super) fn images(app: &dyn Host, r: &RepoInfo) -> Images {
    let Ok(Some(v)) = app.engine().current(r) else {
        return Images::default();
    };
    Images::of(&app.engine().objects().walk(&v.root, "").unwrap_or_default())
}

pub(super) async fn tags(cx: &Ctx, q: &str) -> Response {
    let q = query(q);
    let (app, r, image) = (cx.app.clone(), cx.r.clone(), cx.image.clone());
    let Some(im) = blocking(move || images(&*app, &r)).await else {
        return oci_err(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "failed");
    };
    if !im.manifests.contains_key(&cx.image) {
        return oci_err(
            StatusCode::NOT_FOUND,
            "NAME_UNKNOWN",
            format!("{} is not here", cx.name),
        );
    }
    let all: Vec<String> = im
        .tags
        .get(&image)
        .map(|t| t.keys().cloned().collect())
        .unwrap_or_default();
    let last = q.get("last").cloned().unwrap_or_default();
    let n = q.get("n").and_then(|n| n.parse::<usize>().ok());
    let after: Vec<String> = all.into_iter().filter(|t| *t > last).collect();
    let page: Vec<String> = match n {
        Some(n) => after.iter().take(n).cloned().collect(),
        None => after.clone(),
    };
    let mut resp =
        pkgpod_proto::reply::json(StatusCode::OK, &json!({"name": cx.name, "tags": page}));
    if let (Some(n), Some(l)) = (n, page.last())
        && after.len() > n
    {
        set(
            &mut resp,
            "Link",
            &format!("</v2/{}/tags/list?n={n}&last={l}>; rel=\"next\"", cx.name),
        );
    }
    resp
}

/// The referrers of a manifest: those of its image whose subject it
/// is. One that held changes alone name ([`held_only`]: a signature
/// pushed by its digest and held for review, or one only a held push
/// keeps) is listed only to who may write, as it is given to them by
/// its digest ([`held_for`]); where the held changes cannot be read,
/// the list is refused. One that a held change ended unreleased
/// brought alone, and every one of a manifest such a change brought
/// alone, is listed to no one, as neither is pulled ([`rejected`]).
pub(super) async fn referrers(cx: &Ctx, d: &str, q: &str) -> Response {
    let Ok(subject) = parse_digest(d) else {
        return oci_err(StatusCode::BAD_REQUEST, "DIGEST_INVALID", d.to_string());
    };
    let filter = query(q).get("artifactType").cloned();
    // Asked of one logged in alone: an anonymous caller writes nothing.
    let writes = !cx.caller.anonymous() && {
        let vis = visibility(&*cx.app, &cx.r);
        role_of(&cx.caller, &cx.r.name, vis).await >= Some(Role::Write)
    };
    let (app, r, image) = (cx.app.clone(), cx.r.clone(), cx.image.clone());
    let store = cx.r.store();
    let list = blocking(move || -> Result<Vec<Value>, Response> {
        let im = images(&*app, &r);
        let mut out = Vec::new();
        let none = BTreeMap::new();
        let ms = im.manifests.get(&image).unwrap_or(&none);
        // The held changes, and what ended ones brought, read once,
        // where there is a referrer, or one who may write is given
        // those held changes alone put.
        let any = ms.values().any(|p| p.subject == Some(subject));
        if !(any || writes) || rejected(&*app, &r, &subject) {
            return Ok(out);
        }
        let all = app
            .engine()
            .held_changes(r.id)
            .map_err(|e| held_unread(&*app, &e))?;
        let held = held_only(&all, &im, &image);
        // What held changes put that the version has not: theirs alone.
        let mut only_held = BTreeMap::new();
        for c in all.iter().flat_map(|h| &h.changes).filter(|_| writes) {
            if let (Some(Entry::Blob { sha256, meta, .. }), Some((i, crate::MANIFESTS, _))) =
                (&c.new, crate::split_path(&c.path))
                && i == image
                && !ms.contains_key(sha256)
            {
                only_held
                    .entry(*sha256)
                    .or_insert_with(|| Parsed::from_meta(meta));
            }
        }
        for (dg, p) in ms.iter().chain(&only_held) {
            if p.subject != Some(subject)
                || (held.contains_key(dg) && !writes)
                || rejected(&*app, &r, dg)
            {
                continue;
            }
            let body = store.read(dg).unwrap_or_default();
            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
            // An image manifest's artifact type is its config's.
            let at = p
                .artifact_type
                .clone()
                .or_else(|| v["config"]["mediaType"].as_str().map(String::from));
            if filter.as_ref().is_some_and(|f| Some(f) != at.as_ref()) {
                continue;
            }
            let mut e = json!({"mediaType": p.media_type, "digest": format!("sha256:{}", dg.hex()), "size": body.len()});
            if let Some(a) = at {
                e["artifactType"] = json!(a);
            }
            // The spec wants a referrer's annotations in its descriptor.
            if v["annotations"].as_object().is_some_and(|a| !a.is_empty()) {
                e["annotations"] = v["annotations"].clone();
            }
            out.push(e);
        }
        Ok(out)
    })
    .await;
    let list = match list {
        Some(Ok(list)) => list,
        Some(Err(no)) => return no,
        None => return oci_err(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "failed"),
    };
    let mut resp = pkgpod_proto::reply::json(
        StatusCode::OK,
        &json!({"schemaVersion": 2, "mediaType": crate::OCI_INDEX, "manifests": list}),
    );
    set(&mut resp, "Content-Type", crate::OCI_INDEX);
    if query(q).contains_key("artifactType") {
        set(&mut resp, "OCI-Filters-Applied", "artifactType");
    }
    resp
}
