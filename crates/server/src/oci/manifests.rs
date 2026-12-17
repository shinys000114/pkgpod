// SPDX-License-Identifier: AGPL-3.0-only
//! Keep the exact JSON bytes (and therefore the digest) of every manifest.
//! Tag pointers, media markers and reverse links are references to those
//! same bytes, published as one catalog transaction.

use super::{
    Failure, Image, Result, digest, fail, publish, publish_if_unchanged, snapshot, valid_tag,
};
use crate::Service;
use axum::{
    body::Body,
    extract::{Query, Request},
    http::{HeaderMap, Method, StatusCode, header, response::Builder},
    response::Response,
};
use futures_util::TryStreamExt;
use pkgpod_model::Entry;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use tokio::io::AsyncReadExt;

const LIMIT: usize = 4 << 20;
const MAX_DESCRIPTORS: usize = 4096;
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER: &str = "application/vnd.docker.distribution.manifest.v2+json";
const LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const ARTIFACT: &str = "application/vnd.oci.artifact.manifest.v1+json";
const TYPES: [(&str, &str); 5] = [
    (MANIFEST, "oci"),
    (INDEX, "index"),
    (DOCKER, "docker"),
    (LIST, "list"),
    (ARTIFACT, "artifact"),
];

fn invalid(message: &str) -> Failure {
    fail(StatusCode::BAD_REQUEST, "MANIFEST_INVALID", message)
}
fn missing() -> Failure {
    fail(
        StatusCode::NOT_FOUND,
        "MANIFEST_UNKNOWN",
        "Unknown manifest",
    )
}
fn too_large() -> Failure {
    fail(
        StatusCode::PAYLOAD_TOO_LARGE,
        "MANIFEST_INVALID",
        "Manifest exceeds 4 MiB",
    )
}
fn response(builder: Builder, body: Body) -> Result<Response> {
    builder.body(body).map_err(|_| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "UNKNOWN",
            "Response construction failed",
        )
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
}

type Annotations = BTreeMap<String, String>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    schema_version: Option<u32>,
    media_type: Option<String>,
    artifact_type: Option<String>,
    subject: Option<Descriptor>,
    annotations: Option<Annotations>,
    config: Option<Descriptor>,
    #[serde(default, deserialize_with = "descriptors")]
    layers: Option<Vec<Descriptor>>,
    #[serde(default, deserialize_with = "descriptors")]
    manifests: Option<Vec<Descriptor>>,
    #[serde(default, deserialize_with = "descriptors")]
    blobs: Option<Vec<Descriptor>>,
}

// Stop deserializing oversized arrays as soon as the limit is reached.
fn descriptors<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> std::result::Result<Option<Vec<Descriptor>>, D::Error> {
    struct Bounded;
    impl<'de> serde::de::Visitor<'de> for Bounded {
        type Value = Vec<Descriptor>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a bounded descriptor array")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut values: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut result = Vec::new();
            while let Some(value) = values.next_element()? {
                if result.len() >= MAX_DESCRIPTORS {
                    return Err(serde::de::Error::custom("too many descriptors"));
                }
                result.push(value);
            }
            Ok(result)
        }
    }
    decoder.deserialize_seq(Bounded).map(Some)
}

fn media_type(value: &str) -> bool {
    value.len() <= 512
        && value.split_once('/').is_some_and(|(a, b)| {
            [a, b].iter().all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&c))
            })
        })
}

impl Document {
    fn parse(bytes: &[u8], header: Option<&str>) -> Result<(Self, &'static str)> {
        if bytes.len() > LIMIT {
            return Err(too_large());
        }
        let doc: Self = serde_json::from_slice(bytes)
            .map_err(|_| invalid("Expected a JSON manifest with valid descriptors"))?;
        let header = header
            .map(|h| h.split(';').next().unwrap_or("").trim())
            .filter(|h| !matches!(*h, "application/json" | "application/octet-stream" | ""));
        if let (Some(body), Some(sent)) = (&doc.media_type, header)
            && body != sent
        {
            return Err(invalid("Content-Type and mediaType differ"));
        }
        let media = doc
            .media_type
            .as_deref()
            .or(header)
            .unwrap_or(if doc.manifests.is_some() {
                INDEX
            } else {
                MANIFEST
            });
        let &(media, _) = TYPES
            .iter()
            .find(|t| t.0 == media)
            .ok_or_else(|| invalid("Unsupported manifest media type"))?;
        if doc.schema_version != Some(2) && !(media == ARTIFACT && doc.schema_version.is_none()) {
            return Err(invalid("Expected schemaVersion 2"));
        }
        let structure = (
            doc.config.is_some(),
            doc.layers.is_some(),
            doc.manifests.is_some(),
            doc.blobs.is_some(),
        );
        let valid = match media {
            INDEX | LIST => structure == (false, false, true, false),
            MANIFEST | DOCKER => structure == (true, true, false, false),
            ARTIFACT => structure == (false, false, false, true) && doc.artifact_type.is_some(),
            _ => false,
        };
        if !valid {
            return Err(invalid("Content does not match the manifest type"));
        }
        if doc.artifact_type.as_deref().is_some_and(|a| !media_type(a)) {
            return Err(invalid("Invalid artifact type"));
        }
        if let Some(map) = &doc.annotations
            && (map.len() > 256
                || map.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > 65536)
        {
            return Err(invalid(
                "Manifest annotations exceed their size or count limit",
            ));
        }
        for (i, item) in doc.references().chain(doc.subject.iter()).enumerate() {
            if i >= MAX_DESCRIPTORS {
                return Err(invalid("Too many descriptors"));
            }
            if !media_type(&item.media_type) {
                return Err(invalid("Invalid descriptor media type"));
            }
            digest(&item.digest)?;
        }
        Ok((doc, media))
    }

    fn references(&self) -> impl Iterator<Item = &Descriptor> {
        self.config
            .iter()
            .chain(self.layers.iter().flatten())
            .chain(self.blobs.iter().flatten())
            .chain(self.manifests.iter().flatten())
    }
}

fn reference_path(reference: &str) -> Result<String> {
    if reference.contains(':') {
        Ok(format!("manifests/{}", digest(reference)?))
    } else if valid_tag(reference) {
        Ok(format!("tags/{reference}"))
    } else {
        Err(invalid("Expected a tag or SHA-256 digest"))
    }
}

async fn read_body(body: Body) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream
        .try_next()
        .await
        .map_err(|_| invalid("Manifest upload interrupted"))?
    {
        if chunk.len() > LIMIT - data.len() {
            return Err(too_large());
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

async fn stored(s: &Service, file: &Entry) -> Result<Vec<u8>> {
    if file.size > LIMIT as u64 {
        return Err(too_large());
    }
    let mut source = s
        .store
        .read(&file.sha256, file.size, None)
        .await?
        .reader
        .take(file.size + 1);
    let mut data = Vec::with_capacity(file.size as usize);
    source.read_to_end(&mut data).await?;
    if data.len() as u64 != file.size || hex::encode(Sha256::digest(&data)) != file.sha256 {
        return Err(fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "UNKNOWN",
            "Stored manifest is incomplete",
        ));
    }
    Ok(data)
}

fn accepts(headers: &HeaderMap, media: &str) -> bool {
    !headers.contains_key(header::ACCEPT)
        || headers
            .get_all(header::ACCEPT)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|part| {
                let mut fields = part.split(';').map(str::trim);
                let name = fields.next().unwrap_or("");
                (matches!(name, "*/*" | "application/*") || name.eq_ignore_ascii_case(media))
                    && !fields.any(|field| {
                        field
                            .strip_prefix("q=")
                            .is_some_and(|q| q.parse::<f32>().is_ok_and(|v| v <= 0.0))
                    })
            })
}

type Files<'a> = HashMap<&'a str, &'a Entry>;

fn stored_type(files: &Files<'_>, image: &Image, sha: &str) -> Option<&'static str> {
    TYPES.iter().find_map(|&(media, code)| {
        let path = image.path(&format!("media/{sha}/{code}"));
        files
            .get(path.as_str())
            .filter(|e| e.sha256 == sha)
            .map(|_| media)
    })
}

async fn get(s: &Service, image: &Image, reference: &str, req: Request) -> Result<Response> {
    let path = image.path(&reference_path(reference)?);
    let entries = snapshot(s, image).await?;
    let files: Files = entries.iter().map(|e| (e.path.as_str(), e)).collect();
    let file = files.get(path.as_str()).ok_or_else(missing)?;
    let sha = &file.sha256;
    if reference.contains(':') && digest(reference)? != sha {
        return Err(missing());
    }
    let media = stored_type(&files, image, sha).ok_or_else(missing)?;
    if !accepts(req.headers(), media) {
        return Err(fail(
            StatusCode::NOT_ACCEPTABLE,
            "MANIFEST_UNKNOWN",
            "Requested manifest type is not accepted",
        ));
    }
    let etag = format!("\"sha256:{sha}\"");
    let builder = Response::builder()
        .header(header::CONTENT_TYPE, media)
        .header("Docker-Content-Digest", format!("sha256:{sha}"))
        .header(header::ETAG, &etag);
    if req
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|s| s.split(',').any(|v| v.trim() == etag || v.trim() == "*"))
    {
        return response(builder.status(StatusCode::NOT_MODIFIED), Body::empty());
    }
    let body = if req.method() == Method::HEAD {
        Body::empty()
    } else {
        Body::from(stored(s, file).await?)
    };
    response(builder.header(header::CONTENT_LENGTH, file.size), body)
}

fn prepare(
    image: &Image,
    reference: &str,
    sha: &str,
    size: u64,
    doc: &Document,
    media: &str,
    files: &Files<'_>,
) -> Result<(Vec<Entry>, Vec<Entry>)> {
    let link = |tail: &str| Entry {
        path: image.path(tail),
        sha256: sha.to_owned(),
        size,
    };
    let target = reference_path(reference)?;
    let mut put = vec![link(&format!("manifests/{sha}"))];
    if reference.contains(':') {
        if digest(reference)? != sha {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "Manifest digest mismatch",
            ));
        }
    } else {
        put.push(link(&target));
    }

    let code = TYPES
        .iter()
        .find(|t| t.0 == media)
        .ok_or_else(|| invalid("Unknown media type"))?
        .1;
    if stored_type(files, image, sha).is_some_and(|previous| previous != media) {
        return Err(invalid("Digest already registered with another media type"));
    }
    put.push(link(&format!("media/{sha}/{code}")));

    // The subject is a weak link. It may be pushed after this referrer.
    if let Some(subject) = &doc.subject {
        put.push(link(&format!(
            "referrers/{}/{sha}",
            digest(&subject.digest)?
        )));
    }
    let index = doc.manifests.is_some();
    let kind = if index { "manifests" } else { "blobs" };
    let mut checks = BTreeMap::new();
    for descriptor in doc.references() {
        let hex = digest(&descriptor.digest)?;
        let path = image.path(&format!("{kind}/{hex}"));
        let entry = files
            .get(path.as_str())
            .filter(|e| e.size == descriptor.size && e.sha256 == hex)
            .ok_or_else(|| {
                fail(
                    StatusCode::BAD_REQUEST,
                    "MANIFEST_BLOB_UNKNOWN",
                    format!("Missing or mismatched descriptor {}", descriptor.digest),
                )
            })?;
        if index && stored_type(files, image, hex) != Some(descriptor.media_type.as_str()) {
            return Err(invalid("Child manifest media type mismatch"));
        }
        if checks.insert(hex, (*entry).clone()).is_none() && index {
            put.push(link(&format!("children/{hex}/{sha}")));
        }
    }
    Ok((put, checks.into_values().collect()))
}

async fn put(s: &Service, image: &Image, reference: &str, req: Request) -> Result<Response> {
    let (parts, body) = req.into_parts();
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .map(|h| h.to_str())
        .transpose()
        .map_err(|_| invalid("Expected ASCII Content-Type"))?;
    let data = read_body(body).await?;
    let (doc, media) = Document::parse(&data, content_type)?;
    let sha = hex::encode(Sha256::digest(&data));
    let size = data.len() as u64;
    let entries = snapshot(s, image).await?;
    let files = entries.iter().map(|e| (e.path.as_str(), e)).collect();
    let (put, checks) = prepare(image, reference, &sha, size, &doc, media, &files)?;
    s.store.put_verified(&data[..], size, &sha).await?;
    publish(s, image, put, Vec::new(), checks).await?;
    let mut builder = Response::builder()
        .status(StatusCode::CREATED)
        .header(
            header::LOCATION,
            format!("{}/manifests/sha256:{sha}", image.url()),
        )
        .header("Docker-Content-Digest", format!("sha256:{sha}"));
    if let Some(subject) = doc.subject {
        builder = builder.header("OCI-Subject", subject.digest);
    }
    response(builder, Body::empty())
}

fn deletions(image: &Image, reference: &str, entries: &[Entry]) -> Result<Vec<String>> {
    let target = image.path(&reference_path(reference)?);
    let file = entries
        .iter()
        .find(|e| e.path == target)
        .ok_or_else(missing)?;
    if !reference.contains(':') {
        return Ok(vec![target]);
    }
    let sha = digest(reference)?;
    if file.sha256 != sha {
        return Err(missing());
    }
    let linked = image.path(&format!("children/{sha}/"));
    if entries.iter().any(|e| e.path.starts_with(&linked)) {
        return Err(fail(
            StatusCode::CONFLICT,
            "MANIFEST_INVALID",
            "An index still references this manifest",
        ));
    }
    let tags = image.path("tags/");
    let media = image.path(&format!("media/{sha}/"));
    let children = image.path("children/");
    let referrers = image.path("referrers/");
    let suffix = format!("/{sha}");
    // Remove outgoing links but preserve all referrers of a deleted subject.
    Ok(entries
        .iter()
        .filter(|e| {
            e.sha256 == sha
                && (e.path == target
                    || e.path.starts_with(&tags)
                    || e.path.starts_with(&media)
                    || ((e.path.starts_with(&children) || e.path.starts_with(&referrers))
                        && e.path.ends_with(&suffix)))
        })
        .map(|e| e.path.clone())
        .collect())
}

pub(super) async fn handle(
    s: &Service,
    image: &Image,
    reference: &str,
    req: Request,
) -> Result<Response> {
    match *req.method() {
        Method::GET | Method::HEAD => get(s, image, reference, req).await,
        Method::PUT => put(s, image, reference, req).await,
        Method::DELETE => {
            let entries = snapshot(s, image).await?;
            let delete = deletions(image, reference, &entries)?;
            publish_if_unchanged(s, image, Vec::new(), delete, entries).await?;
            response(
                Response::builder().status(StatusCode::ACCEPTED),
                Body::empty(),
            )
        }
        _ => Err(fail(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "Unsupported manifest operation",
        )),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Referrer {
    media_type: &'static str,
    digest: String,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<Annotations>,
}

impl Referrer {
    fn new(file: &Entry, doc: Document, media: &'static str, subject: &str) -> Result<Self> {
        if doc.subject.as_ref().is_none_or(|d| d.digest != subject) {
            return Err(invalid("Referrer subject does not match the link"));
        }
        Ok(Self {
            media_type: media,
            digest: format!("sha256:{}", file.sha256),
            size: file.size,
            artifact_type: doc
                .artifact_type
                .or_else(|| doc.config.map(|d| d.media_type)),
            annotations: doc.annotations,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Filter {
    artifact_type: Option<String>,
    n: Option<usize>,
    last: Option<String>,
}

impl Filter {
    fn next(&self, image: &Image, subject: &str, last: &str, n: usize) -> String {
        let mut url = reqwest::Url::parse("http://localhost/").expect("static URL");
        url.set_path(&format!("{}/referrers/{subject}", image.url()));
        url.query_pairs_mut()
            .append_pair("n", &n.to_string())
            .append_pair("last", &format!("sha256:{last}"));
        if let Some(t) = &self.artifact_type {
            url.query_pairs_mut().append_pair("artifactType", t);
        }
        format!(
            "<{}?{}>; rel=\"next\"",
            url.path(),
            url.query().unwrap_or_default()
        )
    }
}

pub(super) async fn referrers(
    s: &Service,
    image: &Image,
    subject: &str,
    req: Request,
) -> Result<Response> {
    let prefix = image.path(&format!("referrers/{}/", digest(subject)?));
    let Query(filter) =
        Query::<Filter>::try_from_uri(req.uri()).map_err(|_| invalid("Invalid referrer filter"))?;
    let n = filter.n.unwrap_or(64).min(64);
    if n == 0
        || filter
            .artifact_type
            .as_deref()
            .is_some_and(|t| !media_type(t))
    {
        return Err(invalid(
            "Expected a positive page size and valid artifact type",
        ));
    }
    let after = filter
        .last
        .as_deref()
        .map(digest)
        .transpose()?
        .unwrap_or_default();
    let entries = snapshot(s, image).await?;
    let files = entries.iter().map(|e| (e.path.as_str(), e)).collect();
    let mut links: Vec<_> = entries
        .iter()
        .filter(|e| e.path.strip_prefix(&prefix) == Some(&e.sha256) && e.sha256.as_str() > after)
        .collect();
    links.sort_unstable_by_key(|e| &e.sha256);

    let mut builder = Response::builder().header(header::CONTENT_TYPE, INDEX);
    if filter.artifact_type.is_some() {
        builder = builder.header("OCI-Filters-Applied", "artifactType");
    }
    let mut bytes =
        format!(r#"{{"schemaVersion":2,"mediaType":"{INDEX}","manifests":["#).into_bytes();
    let mut scanned = 0;
    let mut matched = false;
    for (i, file) in links.iter().enumerate() {
        // Bound work even if very few manifests match. The cursor always
        // advances by inspected links, including skipped filter results.
        if i >= n || scanned + file.size.min(LIMIT as u64) > 16 << 20 {
            builder = builder.header(
                header::LINK,
                filter.next(image, subject, &links[i - 1].sha256, n),
            );
            break;
        }
        let stored_media = stored_type(&files, image, &file.sha256).ok_or_else(missing)?;
        let data = stored(s, file).await?;
        let (doc, media) = Document::parse(&data, Some(stored_media))?;
        let item = Referrer::new(file, doc, media, subject)?;
        if filter.artifact_type.is_none() || filter.artifact_type == item.artifact_type {
            let value =
                serde_json::to_vec(&item).map_err(|_| invalid("Referrer serialization failed"))?;
            if bytes.len() + value.len() + 3 > LIMIT {
                if i == 0 {
                    return Err(too_large());
                }
                builder = builder.header(
                    header::LINK,
                    filter.next(image, subject, &links[i - 1].sha256, n),
                );
                break;
            }
            if matched {
                bytes.push(b',')
            }
            bytes.extend_from_slice(&value);
            matched = true;
        }
        scanned += file.size;
    }
    bytes.extend_from_slice(b"]}");
    let length = bytes.len();
    let body = if req.method() == Method::HEAD {
        Body::empty()
    } else {
        Body::from(bytes)
    };
    response(builder.header(header::CONTENT_LENGTH, length), body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn image() -> Image {
        Image {
            repo: "images".into(),
            name: "demo/app".into(),
        }
    }
    fn descriptor(media: &str) -> Value {
        json!({"mediaType":media,"digest":format!("sha256:{}","a".repeat(64)),"size":42})
    }
    fn document(value: Value) -> (Document, &'static str) {
        Document::parse(&serde_json::to_vec(&value).unwrap(), None)
            .ok()
            .unwrap()
    }
    fn file(path: &str, sha: &str) -> Entry {
        Entry {
            path: image().path(path),
            size: 42,
            sha256: sha.into(),
        }
    }

    #[test]
    fn schema_and_media_agree() {
        for media in [MANIFEST, DOCKER] {
            let mut manifest = json!({"schemaVersion":2,"mediaType":media,"config":descriptor("application/json"),"layers":[]});
            assert_eq!(document(manifest.clone()).1, media);
            assert!(Document::parse(&serde_json::to_vec(&manifest).unwrap(), Some(INDEX)).is_err());
            manifest["schemaVersion"] = json!(1);
            assert!(Document::parse(&serde_json::to_vec(&manifest).unwrap(), None).is_err());
        }
        for media in [INDEX, LIST] {
            assert_eq!(
                document(json!({"schemaVersion":2,"mediaType":media,"manifests":[]})).1,
                media
            );
        }
        let raw = br#"{"schemaVersion":2,"manifests":[]}"#;
        assert_eq!(Document::parse(raw, Some(LIST)).ok().unwrap().1, LIST);
        assert!(Document::parse(raw, Some(DOCKER)).is_err());
        assert_eq!(
            document(json!({"mediaType":ARTIFACT,"artifactType":"application/example","blobs":[]}))
                .1,
            ARTIFACT
        );
    }

    #[tokio::test]
    async fn descriptor_and_byte_limits() {
        let items = vec![descriptor(MANIFEST); MAX_DESCRIPTORS + 1];
        let raw = serde_json::to_vec(&json!({"schemaVersion":2,"manifests":items})).unwrap();
        assert!(raw.len() < LIMIT);
        assert!(Document::parse(&raw, None).is_err());
        assert!(read_body(Body::from(vec![0; LIMIT + 1])).await.is_err());
        let raw=br#"{"schemaVersion":2,"manifests":[{"mediaType":"app/test","digest":"sha256:0","size":20}]}"#;
        assert!(Document::parse(raw, None).is_err());
    }

    #[test]
    fn verifies_dependencies_and_tracks_subject_separately() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let subject = format!("sha256:{a}");
        let (doc, media) = document(
            json!({"schemaVersion":2,"config":descriptor("app/config"),"layers":[descriptor("app/layer")],"subject":descriptor(MANIFEST),"annotations":{"hello":"world"}}),
        );
        let image = image();
        let plan = |files: &Files<'_>| prepare(&image, "latest", &b, 42, &doc, media, files);
        assert!(plan(&Files::new()).is_err());
        let mut blob = file(&format!("blobs/{a}"), &a);
        blob.size = 41;
        assert!(plan(&HashMap::from([(blob.path.as_str(), &blob)])).is_err());
        blob.size = 42;
        let (put, checks) = plan(&HashMap::from([(blob.path.as_str(), &blob)]))
            .ok()
            .unwrap();
        assert_eq!(checks, vec![blob]);
        assert!(put.contains(&file(&format!("referrers/{a}/{b}"), &b)));
        assert!(put.contains(&file("tags/latest", &b)));
        assert!(prepare(&image, &subject, &b, 42, &doc, media, &Files::new()).is_err());
        let item = Referrer::new(&put[0], doc, media, &subject).ok().unwrap();
        assert_eq!(item.artifact_type.as_deref(), Some("app/config"));
        assert_eq!(item.annotations.unwrap()["hello"], "world");
    }

    #[test]
    fn index_pins_children_until_deleted() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let mut entries = vec![
            file(&format!("manifests/{a}"), &a),
            file(&format!("media/{a}/oci"), &a),
        ];
        let (doc, media) = document(
            json!({"schemaVersion":2,"manifests":[descriptor(MANIFEST),descriptor(MANIFEST)]}),
        );
        let files = entries.iter().map(|e| (e.path.as_str(), e)).collect();
        let (put, checks) = prepare(&image(), "stable", &b, 42, &doc, media, &files)
            .ok()
            .unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(put.len(), 4);
        entries.extend(put);
        assert!(deletions(&image(), &format!("sha256:{a}"), &entries).is_err());
        assert_eq!(
            deletions(&image(), "stable", &entries).ok().unwrap(),
            [image().path("tags/stable")]
        );
        entries.push(file(&format!("referrers/{b}/{a}"), &a));
        let delete = deletions(&image(), &format!("sha256:{b}"), &entries)
            .ok()
            .unwrap();
        assert!(delete.contains(&image().path(&format!("children/{a}/{b}"))));
        assert_eq!(delete.len(), 4);
    }
}
