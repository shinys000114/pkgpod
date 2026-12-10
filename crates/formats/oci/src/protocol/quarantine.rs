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
//! (and, hosted, once a version; a proxy's image, once what it keeps
//! of the image's manifests), as [`State`] keeps it. A proxy reads at
//! most [`READ_MOST`] manifests to follow its tags: where a quarantined
//! tag's are more (or one kept cannot be read), what of its image no
//! other tag is shown to reach is refused, never served unread.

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

/// What the tags of one image of a proxy, some quarantined, reach in
/// what it keeps.
#[derive(Default)]
pub(super) struct Kept {
    /// The manifests quarantined tags name, each with one that does.
    named: HashMap<Digest, String>,
    /// Every manifest and blob they reach, each with one that does.
    reached: HashMap<Digest, String>,
    /// A quarantined tag whose reach could not be read whole: what no
    /// other tag is shown to reach is refused as its.
    cut: Option<String>,
    /// What the tags that are not quarantined reach, never into a
    /// manifest of `named`: served (what could not be read is not).
    served: HashSet<Digest>,
}

/// A row a proxy keeps: its path, kind and blob.
type Row = (String, CacheKind, Option<Digest>);

/// What a hosted repository's quarantined tags withhold, as of its
/// version's root and its state generation.
type HostedAt = (Digest, i64, Arc<Hosted>);

/// What a proxy's tags of an image reach, as of its state generation
/// and the rows it keeps of the image's manifests (its tags' and those
/// kept by their digest).
type KeptAt = (i64, Vec<Row>, Arc<Kept>);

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

/// Manifests read at most to follow a quarantined tag, or the tags
/// that are not, in a proxy's store.
const READ_MOST: usize = 1024;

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
/// never into a manifest of `stop`, reading at most `most` manifests;
/// and whether that is all they reach there: none left unread past
/// `most`, none kept that could not be read (one not kept is itself
/// alone).
fn kept_reach(
    r: &RepoInfo,
    starts: impl IntoIterator<Item = Digest>,
    stop: &HashSet<Digest>,
    most: usize,
) -> (HashSet<Digest>, bool) {
    let store = r.store();
    let (mut out, mut read, mut whole) = (HashSet::new(), HashSet::new(), true);
    let mut todo: Vec<Digest> = starts.into_iter().collect();
    while let Some(m) = todo.pop() {
        if stop.contains(&m) || !read.insert(m) {
            continue;
        }
        out.insert(m);
        if read.len() > most {
            whole = false;
            continue;
        }
        let body = match std::fs::read(store.path(&m)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                whole = false;
                continue;
            }
        };
        let Ok(p) = crate::parse_manifest(&body, None) else {
            whole = false;
            continue;
        };
        out.extend(p.blobs);
        todo.extend(p.children);
    }
    (out, whole)
}

/// What the tags of proxy `r`'s image whose rows under its manifests
/// (`prefix`) are `rows` reach in what it keeps, those of `quarantined`
/// and the others, reading at most `most` manifests to follow each
/// quarantined tag and the others.
fn kept_of(
    r: &RepoInfo,
    prefix: &str,
    rows: &[Row],
    quarantined: &BTreeSet<String>,
    most: usize,
) -> Kept {
    // A tag's row (an image's below it has another '/').
    let tags = rows.iter().filter_map(|(path, kind, sha)| {
        let tag = path.strip_prefix(prefix)?;
        (*kind == CacheKind::Meta && !tag.contains('/')).then_some((tag, (*sha)?))
    });
    let mut k = Kept::default();
    let mut others = Vec::new();
    for (tag, top) in tags {
        if !quarantined.contains(tag) {
            others.push(top);
            continue;
        }
        k.named.entry(top).or_insert_with(|| tag.to_string());
        let (reached, whole) = kept_reach(r, [top], &HashSet::new(), most);
        for d in reached {
            k.reached.entry(d).or_insert_with(|| tag.to_string());
        }
        if !whole && k.cut.is_none() {
            k.cut = Some(tag.to_string());
        }
    }
    let stop: HashSet<Digest> = k.named.keys().copied().collect();
    k.served = kept_reach(r, others, &stop, most).0;
    k
}

/// What proxy `r`'s tags of `image` (`named` in its format's key) reach
/// in what it keeps now, where one is quarantined. Blocks.
fn proxied(app: &dyn Host, r: &RepoInfo, image: &str, named: &str) -> Result<Arc<Kept>, Response> {
    let (generation, q) = quarantined(app, r)?;
    let Some(tags) = q.get(named) else {
        return Ok(Arc::default());
    };
    // Read once the generation is: what it keeps of the image's
    // manifests is what a tag reaches, kept when it moves, is fetched
    // or goes (its quarantined tags' are not fetched again while they
    // are, refused before the upstream is asked).
    let prefix = format!("{image}/manifests/");
    let rows = app
        .engine()
        .cache_held_under(r.id, &prefix)
        .map_err(|e| unread(app, &e))?;
    let c = &app.state().quarantine.proxied;
    let at = (r.id, image.to_string());
    if let Some((g, kept, k)) = c.lock().unwrap_or_else(|e| e.into_inner()).get(&at)
        && *g == generation
        && *kept == rows
    {
        return Ok(k.clone());
    }
    let k = Arc::new(kept_of(r, &prefix, &rows, tags, READ_MOST));
    keep(c, at, (generation, rows, k.clone()));
    Ok(k)
}

/// The quarantined tag that refuses `d` as `k` says: a manifest one
/// names, by any tag (`by_tag`: `d` is what a tag that is not
/// quarantined names) or by its digest; by its digest, what one
/// reaches, or (one's reach not read whole) anything, where no tag that
/// is not quarantined is shown to reach it.
fn refused_by<'a>(k: &'a Kept, d: &Digest, by_tag: bool) -> Option<&'a str> {
    if let Some(tag) = k.named.get(d) {
        return Some(tag);
    }
    if by_tag || k.served.contains(d) {
        return None;
    }
    k.reached.get(d).or(k.cut.as_ref()).map(String::as_str)
}

/// The refusal of `d` of `image` (`named` in its format's key) in proxy
/// `r`, of a quarantined tag's image as what it keeps says
/// ([`refused_by`]; `by_tag`: `d` is what a tag that is not quarantined
/// names): [`Host::withheld`] of the quarantined tag. Blocks.
pub(super) fn proxied_refusal(
    app: &dyn Host,
    r: &RepoInfo,
    image: &str,
    named: &str,
    d: &Digest,
    by_tag: bool,
) -> Option<Response> {
    let k = match proxied(app, r, image, named) {
        Ok(k) => k,
        Err(no) => return Some(no),
    };
    let tag = refused_by(&k, d, by_tag)?;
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

    /// A proxy's repository, its store in a directory of its own.
    fn proxy_repo(what: &str) -> (RepoInfo, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "pkgpod-oci-{what}-{}-{}",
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
        (r, dir)
    }

    /// Puts manifest `v` in `r`'s store: its digest.
    fn put(r: &RepoInfo, v: Value) -> Digest {
        r.store().put_bytes(v.to_string().as_bytes()).unwrap().0
    }

    fn hex(d: &Digest) -> String {
        format!("sha256:{}", d.hex())
    }

    /// A manifest of config `cfg` and layers `layers`.
    fn image(cfg: char, layers: &[char]) -> Value {
        let layers: Vec<Value> = layers
            .iter()
            .map(|l| json!({"digest": hex(&dg(*l))}))
            .collect();
        json!({"schemaVersion": 2, "mediaType": crate::OCI_MANIFEST,
               "config": {"digest": hex(&dg(cfg))}, "layers": layers})
    }

    /// An index of `children`.
    fn listing(children: &[Digest]) -> Value {
        let ms: Vec<Value> = children.iter().map(|d| json!({"digest": hex(d)})).collect();
        json!({"schemaVersion": 2, "mediaType": crate::OCI_INDEX, "manifests": ms})
    }

    /// A proxy follows what it keeps: an index to its children, a
    /// manifest to its config and layers, never into a manifest it is
    /// told to stop at; one not kept is itself alone. Past the manifests
    /// it may read, or at one kept that it cannot read, it says it did
    /// not read all.
    #[test]
    fn a_proxy_reaches_what_it_keeps() {
        let (r, dir) = proxy_repo("kept-reach");
        let a = put(&r, image('c', &['1']));
        let b = put(&r, image('c', &['2']));
        let i = put(&r, listing(&[a, b, dg('9')]));
        let got = kept_reach(&r, [i], &HashSet::new(), READ_MOST);
        let want: HashSet<Digest> = [i, a, b, dg('c'), dg('1'), dg('2'), dg('9')].into();
        assert_eq!(got, (want, true));
        let got = kept_reach(&r, [i], &[b].into(), READ_MOST);
        let want: HashSet<Digest> = [i, a, dg('c'), dg('1'), dg('9')].into();
        assert_eq!(got, (want, true));
        let (got, whole) = kept_reach(&r, [i], &HashSet::new(), 1);
        assert!(!whole);
        assert!(got.contains(&i) && !got.contains(&dg('1')) && !got.contains(&dg('2')));
        // Kept, but not a manifest it can read.
        let junk = r.store().put_bytes(b"not a manifest").unwrap().0;
        let (got, whole) = kept_reach(&r, [junk], &HashSet::new(), READ_MOST);
        assert_eq!((got, whole), ([junk].into(), false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A proxy refuses what a quarantined tag names, by any tag that is
    /// not quarantined too, and by its digest what it reaches where no
    /// other tag kept is shown to: a config another tag's image shares
    /// is served, as is a blob nothing kept names. Where it may read
    /// fewer manifests than the quarantined tag reaches, the platform
    /// manifests' layers it could not read are refused all the same,
    /// with anything else no other tag reaches; what the others reach
    /// stays served.
    #[test]
    fn rights_a_proxy_refuses_what_it_could_not_read_of_a_quarantined_image() {
        let (r, dir) = proxy_repo("kept-of");
        // multi -> index i of a (config c, layer 1) and b (config c,
        // layer 2); 1.1 -> f (config c, layer 3).
        let a = put(&r, image('c', &['1']));
        let b = put(&r, image('c', &['2']));
        let i = put(&r, listing(&[a, b]));
        let f = put(&r, image('c', &['3']));
        let p = "app/manifests/";
        let rows: Vec<Row> = vec![
            (format!("{p}1.1"), CacheKind::Meta, Some(f)),
            (format!("{p}multi"), CacheKind::Meta, Some(i)),
            (format!("{p}{}", hex(&a)), CacheKind::File, Some(a)),
            (format!("{p}{}", hex(&i)), CacheKind::File, Some(i)),
            (format!("{p}gone"), CacheKind::Miss, None),
        ];
        let q: BTreeSet<String> = ["multi".to_string()].into();
        let k = kept_of(&r, p, &rows, &q, READ_MOST);
        for d in [i, a, b, dg('1'), dg('2')] {
            assert_eq!(refused_by(&k, &d, false), Some("multi"), "{d}");
        }
        assert_eq!(refused_by(&k, &i, true), Some("multi"), "by another tag");
        assert_eq!(refused_by(&k, &a, true), None, "a tag of its own");
        for d in [dg('c'), dg('3'), f, dg('9')] {
            assert_eq!(refused_by(&k, &d, false), None, "{d}");
        }
        // One manifest read a tag: the index alone.
        let k = kept_of(&r, p, &rows, &q, 1);
        assert_eq!(k.cut.as_deref(), Some("multi"));
        for d in [i, a, b, dg('1'), dg('2'), dg('9')] {
            assert_eq!(refused_by(&k, &d, false), Some("multi"), "{d}");
        }
        for d in [dg('c'), dg('3'), f] {
            assert_eq!(refused_by(&k, &d, false), None, "{d}");
        }
        // Nothing quarantined there: nothing refused.
        let k = kept_of(&r, p, &rows, &BTreeSet::new(), 1);
        assert!(k.named.is_empty() && k.cut.is_none());
        assert_eq!(refused_by(&k, &dg('2'), false), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
