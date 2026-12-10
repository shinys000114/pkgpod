// SPDX-License-Identifier: AGPL-3.0-only

//! What a repository's quarantined tags withhold beyond themselves: the
//! whole image each names. The manifest a quarantined tag names is
//! refused by every tag of its image that names it and by its digest;
//! what it reaches (an index's platform manifests, their configs and
//! layers, referrers, each asked for as a manifest or as a blob) is
//! refused where no other tag reaches it, so a layer an image served
//! shares is served. A tag that names a refused manifest reaches
//! nothing of its own.
//!
//! A hosted repository's tags are its current version's; a proxy's,
//! the manifests it keeps for its tags (an image's alone, as its blobs
//! are asked at the image's path upstream): what it never kept, it
//! cannot tell is the image's. Each is read once a state generation
//! (and, hosted, once a version), as [`State`] keeps it; the other
//! tags a proxy keeps only where a digest is the quarantined ones'.

use pkgpod_engine::cache::CacheKind;

use super::*;

/// A repository's quarantined tags, by image.
type Tags = BTreeMap<String, BTreeSet<String>>;

/// The quarantined tag that withholds a digest: its image and the tag.
type By = (String, String);

/// What a hosted repository's quarantined tags withhold.
#[derive(Default)]
pub(super) struct Hosted {
    /// The manifests a quarantined tag names, by image, with that tag.
    named: HashMap<(String, Digest), String>,
    /// The manifests, configs and layers that quarantined tags alone
    /// reach, each with one that does.
    only: HashMap<Digest, By>,
}

/// What a proxy's quarantined tags of one image reach in what it keeps.
#[derive(Default)]
pub(super) struct Kept {
    /// The manifests they name, each with one that does.
    named: HashMap<Digest, String>,
    /// Every manifest and blob they reach, each with one that does.
    reached: HashMap<Digest, String>,
}

/// What a hosted repository's quarantined tags withhold, as of its
/// version's root and its state generation.
type HostedAt = (Digest, i64, Arc<Hosted>);

/// What a proxy's quarantined tags of an image reach, as of its state
/// generation.
type KeptAt = (i64, Arc<Kept>);

/// What the registry has read of each repository's quarantined tags.
#[derive(Default)]
pub(super) struct Cache {
    /// By the repository's id, as of its state generation.
    tags: Mutex<HashMap<i64, (i64, Arc<Tags>)>>,
    /// A hosted repository's, by its id.
    hosted: Mutex<HashMap<i64, HostedAt>>,
    /// A proxy's of an image, by its id and the image.
    proxied: Mutex<HashMap<(i64, String), KeptAt>>,
}

/// Entries kept at most in each of [`Cache`]'s maps: a repository gone
/// leaves its entry, dropped once there are this many.
const KEPT_MOST: usize = 4096;

/// Manifests read at most to follow one tag in a proxy's store.
const READ_MOST: usize = 256;

/// Inserts `v` at `k` of `m`, dropping every entry first once it holds
/// [`KEPT_MOST`].
fn keep<K: std::hash::Hash + Eq, V>(m: &Mutex<HashMap<K, V>>, k: K, v: V) {
    let mut m = m.lock().unwrap_or_else(|e| e.into_inner());
    if m.len() >= KEPT_MOST {
        m.clear();
    }
    m.insert(k, v);
}

/// The answer where what is withheld could not be read: the server's
/// failure (`e`, logged), refused.
fn unread(app: &dyn Host, e: &pkgpod_engine::Error) -> Response {
    let st = app
        .failed(e)
        .map_or(StatusCode::INTERNAL_SERVER_ERROR, |f| f.status());
    oci_err(st, "UNKNOWN", "what is withheld could not be read")
}

/// Repository `r`'s quarantined tags, by image, and its state
/// generation they are of. Blocks.
fn quarantined(app: &dyn Host, r: &RepoInfo) -> Result<(i64, Arc<Tags>), Response> {
    // The generation first: rows read after it are as new as it says.
    let generation = app
        .engine()
        .state_generation(r.id)
        .map_err(|e| unread(app, &e))?;
    let c = &app.state().quarantine.tags;
    if let Some((g, t)) = c.lock().unwrap_or_else(|e| e.into_inner()).get(&r.id)
        && *g == generation
    {
        return Ok((generation, t.clone()));
    }
    let mut tags = Tags::new();
    for ((name, version), (state, _)) in app.engine().states(r.id).map_err(|e| unread(app, &e))? {
        if state == pkgpod_engine::State::Quarantined {
            tags.entry(name).or_default().insert(version);
        }
    }
    let tags = Arc::new(tags);
    keep(c, r.id, (generation, tags.clone()));
    Ok((generation, tags))
}

/// The manifests of `ms` (an image's) that `starts` reach, through an
/// index's children and to the referrers of what is reached (as
/// [`Images::reachable`] follows them), never into one of `stop`.
fn reach(
    ms: &BTreeMap<Digest, Parsed>,
    starts: impl IntoIterator<Item = Digest>,
    stop: &BTreeSet<Digest>,
) -> BTreeSet<Digest> {
    let mut keep = BTreeSet::new();
    let mut todo: Vec<Digest> = starts.into_iter().collect();
    loop {
        while let Some(d) = todo.pop() {
            if !stop.contains(&d)
                && keep.insert(d)
                && let Some(p) = ms.get(&d)
            {
                todo.extend(p.children.iter().copied());
            }
        }
        for (d, p) in ms {
            if !keep.contains(d)
                && !stop.contains(d)
                && p.subject.is_some_and(|s| keep.contains(&s))
            {
                todo.push(*d);
            }
        }
        if todo.is_empty() {
            return keep;
        }
    }
}

/// What the quarantined tags `q` withhold of images `im` (a hosted
/// repository's version).
fn hosted_of(im: &Images, q: &Tags) -> Hosted {
    let none = BTreeMap::new();
    let target = |t: &String| crate::split_path(t).and_then(|(_, _, n)| parse_digest(n).ok());
    let mut named = HashMap::new();
    // What a tag that is not withheld reaches, of every image (a blob is
    // the repository's, asked for at any image's path).
    let mut served = HashSet::new();
    let mut reached: Vec<(Digest, By)> = Vec::new();
    for (image, tags) in &im.tags {
        let ms = im.manifests.get(image).unwrap_or(&none);
        let quarantined = |tag: &String| q.get(image).is_some_and(|q| q.contains(tag));
        let mut direct: BTreeMap<Digest, String> = BTreeMap::new();
        for (tag, t) in tags.iter().filter(|(tag, _)| quarantined(tag)) {
            if let Some(d) = target(t) {
                direct.entry(d).or_insert_with(|| tag.clone());
            }
        }
        let stop: BTreeSet<Digest> = direct.keys().copied().collect();
        let others = tags.iter().filter(|(tag, _)| !quarantined(tag));
        for m in reach(ms, others.filter_map(|(_, t)| target(t)), &stop) {
            served.insert(m);
            if let Some(p) = ms.get(&m) {
                served.extend(p.blobs.iter().copied());
            }
        }
        for (d, tag) in direct {
            let by = (image.clone(), tag.clone());
            for m in reach(ms, [d], &BTreeSet::new()) {
                reached.push((m, by.clone()));
                if let Some(p) = ms.get(&m) {
                    reached.extend(p.blobs.iter().map(|b| (*b, by.clone())));
                }
            }
            named.insert((image.clone(), d), tag);
        }
    }
    let mut only = HashMap::new();
    for (d, by) in reached {
        if !served.contains(&d) {
            only.entry(d).or_insert(by);
        }
    }
    Hosted { named, only }
}

/// What hosted repository `r`'s quarantined tags withhold now: nothing
/// where none is. Blocks.
fn hosted(app: &dyn Host, r: &RepoInfo) -> Result<Arc<Hosted>, Response> {
    let (generation, q) = quarantined(app, r)?;
    if q.is_empty() {
        return Ok(Arc::default());
    }
    let v = match app.engine().current(r) {
        Ok(Some(v)) => v,
        Ok(None) => return Ok(Arc::default()),
        Err(e) => return Err(unread(app, &e)),
    };
    let c = &app.state().quarantine.hosted;
    if let Some((root, g, w)) = c.lock().unwrap_or_else(|e| e.into_inner()).get(&r.id)
        && *root == v.root
        && *g == generation
    {
        return Ok(w.clone());
    }
    let leaves = app
        .engine()
        .objects()
        .walk(&v.root, "")
        .map_err(|e| unread(app, &e))?;
    let w = Arc::new(hosted_of(&Images::of(&leaves), &q));
    keep(c, r.id, (v.root, generation, w.clone()));
    Ok(w)
}

/// The refusal of manifest `d` of `image` in hosted repository `r`,
/// where a quarantined tag names it (it is refused by every tag that
/// names it), or quarantined tags alone reach it ([`Host::withheld`]
/// of such a tag). Blocks.
pub(super) fn hosted_manifest(
    app: &dyn Host,
    r: &RepoInfo,
    image: &str,
    d: &Digest,
) -> Option<Response> {
    let w = match hosted(app, r) {
        Ok(w) => w,
        Err(no) => return Some(no),
    };
    let by = match w.named.get(&(image.to_string(), *d)) {
        Some(tag) => (image, tag.as_str()),
        None => w.only.get(d).map(|(i, t)| (i.as_str(), t.as_str()))?,
    };
    app.withheld(r, None, Some(by))
}

/// The refusal of blob `d` (a config, a layer, a manifest asked for as
/// a blob) of hosted repository `r`, where quarantined tags alone reach
/// it ([`Host::withheld`] of such a tag). Blocks.
pub(super) fn hosted_blob(app: &dyn Host, r: &RepoInfo, d: &Digest) -> Option<Response> {
    let w = match hosted(app, r) {
        Ok(w) => w,
        Err(no) => return Some(no),
    };
    let (image, tag) = w.only.get(d)?;
    app.withheld(r, None, Some((image, tag)))
}

/// The manifests and blobs that manifests `starts` reach in proxy
/// `r`'s store (an index's children, a manifest's config and layers),
/// never into a manifest of `stop`: what it keeps alone is read, at
/// most [`READ_MOST`] manifests.
fn kept_reach(
    r: &RepoInfo,
    starts: impl IntoIterator<Item = Digest>,
    stop: &HashSet<Digest>,
) -> HashSet<Digest> {
    let store = r.store();
    let (mut out, mut read) = (HashSet::new(), HashSet::new());
    let mut todo: Vec<Digest> = starts.into_iter().collect();
    while let Some(m) = todo.pop() {
        if stop.contains(&m) || !read.insert(m) {
            continue;
        }
        out.insert(m);
        if read.len() > READ_MOST {
            continue;
        }
        let Ok(body) = std::fs::read(store.path(&m)) else {
            continue;
        };
        let Ok(p) = crate::parse_manifest(&body, None) else {
            continue;
        };
        out.extend(p.blobs);
        todo.extend(p.children);
    }
    out
}

/// What proxy `r`'s quarantined tags of `image` (`named` in its
/// format's key) reach in what it keeps now, and those tags. Blocks.
fn proxied(
    app: &dyn Host,
    r: &RepoInfo,
    image: &str,
    named: &str,
) -> Result<(Arc<Kept>, BTreeSet<String>), Response> {
    let (generation, q) = quarantined(app, r)?;
    let Some(tags) = q.get(named) else {
        return Ok(Default::default());
    };
    // Its tags' manifests are not fetched again while they are
    // quarantined (refused before the upstream is asked): what it keeps
    // of them stays.
    let c = &app.state().quarantine.proxied;
    let at = (r.id, image.to_string());
    if let Some((g, k)) = c.lock().unwrap_or_else(|e| e.into_inner()).get(&at)
        && *g == generation
    {
        return Ok((k.clone(), tags.clone()));
    }
    let mut k = Kept::default();
    for tag in tags {
        let row = app
            .cached(r.id, &format!("{image}/manifests/{tag}"))
            .map_err(|f| oci_err(f.status(), "UNKNOWN", "what is withheld could not be read"))?;
        let Some(top) = row.and_then(|x| x.sha256) else {
            continue;
        };
        k.named.entry(top).or_insert_with(|| tag.clone());
        for d in kept_reach(r, [top], &HashSet::new()) {
            k.reached.entry(d).or_insert_with(|| tag.clone());
        }
    }
    let k = Arc::new(k);
    keep(c, at, (generation, k.clone()));
    Ok((k, tags.clone()))
}

/// Whether a tag of `image` that proxy `r` keeps, none of `quarantined`
/// and naming none of the manifests `k` names, reaches `d` there.
/// Blocks.
fn kept_by_another(
    app: &dyn Host,
    r: &RepoInfo,
    image: &str,
    k: &Kept,
    quarantined: &BTreeSet<String>,
    d: &Digest,
) -> Result<bool, Response> {
    let prefix = format!("{image}/manifests/");
    let rows = app
        .engine()
        .cache_list(&r.name, &prefix, 100_000)
        .map_err(|e| unread(app, &e))?;
    let stop: HashSet<Digest> = k.named.keys().copied().collect();
    for row in rows {
        // A tag's row (an image's below it has another '/').
        let Some(tag) = row.path.strip_prefix(&prefix) else {
            continue;
        };
        if row.kind != CacheKind::Meta || tag.contains('/') || quarantined.contains(tag) {
            continue;
        }
        if let Some(top) = row.sha256
            && kept_reach(r, [top], &stop).contains(d)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The refusal of `d` of `image` (`named` in its format's key) in proxy
/// `r`: a manifest a quarantined tag names, kept there, by any tag
/// (`by_tag`: `d` is what a tag that is not quarantined names) or by
/// its digest; by its digest, a manifest or a blob such a tag reaches
/// in what the proxy keeps, where no other tag kept does
/// ([`Host::withheld`] of the quarantined tag). Blocks.
pub(super) fn proxied_refusal(
    app: &dyn Host,
    r: &RepoInfo,
    image: &str,
    named: &str,
    d: &Digest,
    by_tag: bool,
) -> Option<Response> {
    let (k, tags) = match proxied(app, r, image, named) {
        Ok(x) => x,
        Err(no) => return Some(no),
    };
    let tag = match (k.named.get(d), by_tag) {
        (Some(tag), _) => tag,
        (None, true) => return None,
        (None, false) => {
            let tag = k.reached.get(d)?;
            match kept_by_another(app, r, image, &k, &tags, d) {
                Ok(true) => return None,
                Ok(false) => tag,
                Err(no) => return Some(no),
            }
        }
    };
    app.withheld(r, None, Some((named, tag)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A digest named by `c`: of `c`.
    fn dg(c: char) -> Digest {
        Digest::of(c.to_string().as_bytes())
    }

    fn manifest(blobs: &[char], subject: Option<char>) -> Parsed {
        Parsed {
            blobs: blobs.iter().map(|c| dg(*c)).collect(),
            subject: subject.map(dg),
            ..Parsed::default()
        }
    }

    fn index(children: &[char]) -> Parsed {
        Parsed {
            media_type: crate::OCI_INDEX.into(),
            children: children.iter().map(|c| dg(*c)).collect(),
            ..Parsed::default()
        }
    }

    /// Images of `manifests` (image, digest, parsed) and `tags` (image,
    /// tag, digest named).
    fn images(manifests: Vec<(&str, char, Parsed)>, tags: &[(&str, &str, char)]) -> Images {
        let mut im = Images::default();
        for (i, d, p) in manifests {
            im.manifests.entry(i.into()).or_default().insert(dg(d), p);
        }
        for (i, t, d) in tags {
            let target = manifest_path(i, &dg(*d));
            im.tags
                .entry(i.to_string())
                .or_default()
                .insert(t.to_string(), target);
        }
        im
    }

    fn q(tags: &[(&str, &str)]) -> Tags {
        let mut q = Tags::new();
        for (i, t) in tags {
            q.entry(i.to_string()).or_default().insert(t.to_string());
        }
        q
    }

    /// A quarantined index withholds its platform manifests, their
    /// configs and layers and its referrers, each with the tag; a layer
    /// or a platform manifest an image served shares stays served,
    /// another image's too; a tag that names the refused index itself
    /// keeps nothing served. Nothing quarantined withholds nothing.
    #[test]
    fn rights_a_quarantined_tag_withholds_its_whole_image() {
        // app:multi -> index i of platforms a (config c, layers 1, 2)
        // and b (config c, layer 3); app:latest names i too; app:1.1 ->
        // a' (config d, layers 2, 4); app's s is a referrer of i;
        // other:1.0 -> o (config e, layer 3).
        let im = images(
            vec![
                ("app", 'i', index(&['a', 'b'])),
                ("app", 'a', manifest(&['c', '1', '2'], None)),
                ("app", 'b', manifest(&['c', '3'], None)),
                ("app", 'f', manifest(&['d', '2', '4'], None)),
                ("app", 's', manifest(&['5'], Some('i'))),
                ("other", 'o', manifest(&['e', '3'], None)),
            ],
            &[
                ("app", "multi", 'i'),
                ("app", "latest", 'i'),
                ("app", "1.1", 'f'),
                ("other", "1.0", 'o'),
            ],
        );
        let w = hosted_of(&im, &q(&[("app", "multi")]));
        let by = ("app".to_string(), "multi".to_string());
        assert_eq!(w.named.len(), 1);
        assert_eq!(w.named[&("app".to_string(), dg('i'))], "multi");
        let mut only: Vec<char> = "iabc15s"
            .chars()
            .filter(|c| w.only.get(&dg(*c)) == Some(&by))
            .collect();
        only.sort();
        assert_eq!(only, "15abcis".chars().collect::<Vec<_>>());
        assert_eq!(w.only.len(), 7, "served: 2 (1.1), 3 (other)");
        for served in ['2', '3', '4', 'd', 'f', 'e', 'o'] {
            assert!(!w.only.contains_key(&dg(served)), "{served}");
        }
        // Not quarantined: nothing withheld.
        let w = hosted_of(&im, &q(&[("other", "2.0")]));
        assert!(w.named.is_empty() && w.only.is_empty());
        // A platform manifest a tag names by itself is served, and
        // what it names.
        let im = images(
            vec![
                ("app", 'i', index(&['a', 'b'])),
                ("app", 'a', manifest(&['c', '1'], None)),
                ("app", 'b', manifest(&['c', '2'], None)),
            ],
            &[("app", "multi", 'i'), ("app", "amd64", 'a')],
        );
        let w = hosted_of(&im, &q(&[("app", "multi")]));
        let mut only: Vec<char> = "iabc12"
            .chars()
            .filter(|c| w.only.contains_key(&dg(*c)))
            .collect();
        only.sort();
        assert_eq!(only, ['2', 'b', 'i']);
    }

    /// A proxy follows what it keeps: an index to its children, a
    /// manifest to its config and layers, never into a manifest it is
    /// told to stop at; one not kept is itself alone.
    #[test]
    fn a_proxy_reaches_what_it_keeps() {
        let dir = std::env::temp_dir().join(format!(
            "pkgpod-oci-kept-reach-{}-{}",
            std::process::id(),
            pkgpod_base::random_hex(8)
        ));
        let r = RepoInfo {
            id: 1,
            name: "op".into(),
            format: "oci".into(),
            kind: Kind::Proxy,
            storage: "main".into(),
            storage_path: dir.clone(),
            settings: json!({}),
            current: None,
            created: 0,
        };
        let put = |v: Value| r.store().put_bytes(v.to_string().as_bytes()).unwrap().0;
        let hex = |c: char| format!("sha256:{}", dg(c).hex());
        let m = |cfg: char, layer: char| {
            json!({"schemaVersion": 2, "mediaType": crate::OCI_MANIFEST,
                   "config": {"digest": hex(cfg)}, "layers": [{"digest": hex(layer)}]})
        };
        let a = put(m('c', '1'));
        let b = put(m('c', '2'));
        let i = put(json!({"schemaVersion": 2, "mediaType": crate::OCI_INDEX,
            "manifests": [{"digest": format!("sha256:{}", a.hex())},
                          {"digest": format!("sha256:{}", b.hex())},
                          {"digest": hex('9')}]}));
        let got = kept_reach(&r, [i], &HashSet::new());
        let want: HashSet<Digest> = [i, a, b, dg('c'), dg('1'), dg('2'), dg('9')].into();
        assert_eq!(got, want);
        let got = kept_reach(&r, [i], &[b].into());
        let want: HashSet<Digest> = [i, a, dg('c'), dg('1'), dg('9')].into();
        assert_eq!(got, want);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
