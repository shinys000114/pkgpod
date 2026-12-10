// SPDX-License-Identifier: AGPL-3.0-only

//! The RubyGems format: gems for gem and bundler, pushed with
//! `gem push`, read through the compact index.
//!
//! State tree:
//!
//! ```text
//! <name>/<name>-<version>[-<platform>].gem
//!     the gem; metadata: name, version, platform, summary, its compact
//!     index line, "quick" (the blob of its marshalled gemspec, deflated,
//!     as gem install asks for it) and "yanked"
//! ```
//!
//! Served tree (per version):
//!
//! ```text
//! gems/<file>.gem
//! quick/Marshal.4.8/<file>.gemspec.rz
//! versions, names, info/<name>       the compact index (yanked
//!                                    versions left out)
//! specs.4.8.gz, latest_specs.4.8.gz, prerelease_specs.4.8.gz
//!                                    the full index (gem search -r)
//! ```

pub mod marshal;
pub mod protocol;

use std::collections::BTreeMap;
use std::io::Read;

use marshal::{Rb, Writer};
use md5::Digest as _;
use pkgpod_base::Digest;
use pkgpod_engine::format::{OpSpec, PublishCx};
use pkgpod_engine::settings::Field;
use pkgpod_engine::tree::{Edit, Entry};
use pkgpod_engine::{Cx, Error, Format, Item, Kind, Result, Upload};
use serde_json::{Value, json};
use yaml_rust2::Yaml;

pub struct Gems;

/// Largest gem taken in, and largest metadata.gz unpacked.
pub const MAX_GEM: u64 = 512 << 20;
const MAX_META: u64 = 4 << 20;

fn invalid(m: impl Into<String>) -> Error {
    Error::Invalid(m.into())
}

/// A gem name, version or platform as a file name part: letters, digits,
/// `._-`, not starting with a dot or dash.
fn part_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// A requirement: (operator, version) pairs.
pub type Requirement = Vec<(String, String)>;

fn yaml_str(y: &Yaml) -> String {
    match y {
        Yaml::String(s) | Yaml::Real(s) => s.clone(),
        Yaml::Integer(i) => i.to_string(),
        Yaml::Boolean(b) => b.to_string(),
        _ => String::new(),
    }
}

fn requirement(y: &Yaml) -> Requirement {
    y["requirements"]
        .as_vec()
        .map(|rs| {
            rs.iter()
                .filter_map(|r| {
                    let op = yaml_str(&r[0]);
                    let v = yaml_str(&r[1]["version"]);
                    (!op.is_empty() && !v.is_empty()).then_some((op, v))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The part of a gemspec the compact index and the quick gemspec take.
#[derive(Debug, Clone, PartialEq)]
pub struct Spec {
    pub name: String,
    pub version: String,
    pub platform: String,
    pub summary: String,
    pub description: Option<String>,
    pub homepage: Option<String>,
    pub email: Vec<String>,
    pub authors: Vec<String>,
    pub licenses: Vec<String>,
    pub metadata: Vec<(String, String)>,
    pub rubygems_version: String,
    pub specification_version: i64,
    pub date: i64,
    pub required_ruby: Requirement,
    pub required_rubygems: Requirement,
    /// (name, requirement, runtime or development).
    pub deps: Vec<(String, Requirement, String)>,
}

impl Spec {
    /// `<version>[-<platform>]`, as the index and file names have it.
    pub fn full_version(&self) -> String {
        if self.platform == "ruby" {
            self.version.clone()
        } else {
            format!("{}-{}", self.version, self.platform)
        }
    }

    pub fn file_name(&self) -> String {
        format!("{}-{}.gem", self.name, self.full_version())
    }

    /// Its line of `info/<name>`: version, runtime dependencies,
    /// checksum, and the Ruby and RubyGems it needs.
    pub fn info_line(&self, sha256: &Digest) -> String {
        let req = |r: &Requirement| {
            r.iter()
                .map(|(op, v)| format!("{op} {v}"))
                .collect::<Vec<_>>()
                .join("&")
        };
        let deps = self
            .deps
            .iter()
            .filter(|d| d.2 == "runtime")
            .map(|(n, r, _)| format!("{n}:{}", req(r)))
            .collect::<Vec<_>>()
            .join(",");
        let mut line = format!("{} {deps}|checksum:{}", self.full_version(), sha256.hex());
        let any = |r: &Requirement| r.is_empty() || r == &[(">=".to_string(), "0".to_string())];
        if !any(&self.required_ruby) {
            line.push_str(&format!(",ruby:{}", req(&self.required_ruby)));
        }
        if !any(&self.required_rubygems) {
            line.push_str(&format!(",rubygems:{}", req(&self.required_rubygems)));
        }
        line
    }

    /// The marshalled gemspec, deflated: `quick/Marshal.4.8/<file>.gemspec.rz`.
    pub fn quick(&self) -> Vec<u8> {
        let s = |x: &str| Rb::Str(x.to_string());
        let opt = |x: &Option<String>| x.as_deref().map_or(Rb::Nil, s);
        let version =
            |v: &str| Rb::UserMarshal("Gem::Version".into(), Box::new(Rb::Array(vec![s(v)])));
        let req = |r: &Requirement| {
            let pairs = if r.is_empty() {
                vec![Rb::Array(vec![s(">="), version("0")])]
            } else {
                r.iter()
                    .map(|(op, v)| Rb::Array(vec![s(op), version(v)]))
                    .collect()
            };
            Rb::UserMarshal(
                "Gem::Requirement".into(),
                Box::new(Rb::Array(vec![Rb::Array(pairs)])),
            )
        };
        let deps = self
            .deps
            .iter()
            .map(|(n, r, ty)| {
                Rb::Object(
                    "Gem::Dependency".into(),
                    vec![
                        ("name".into(), s(n)),
                        ("requirement".into(), req(r)),
                        ("type".into(), Rb::Sym(ty.clone())),
                        ("prerelease".into(), Rb::Bool(false)),
                        ("version_requirements".into(), req(r)),
                    ],
                )
            })
            .collect();
        let email = match self.email.as_slice() {
            [] => Rb::Nil,
            [one] => s(one),
            many => Rb::Array(many.iter().map(|e| s(e)).collect()),
        };
        // Gem::Specification#_dump's array.
        let fields = Rb::Array(vec![
            s(&self.rubygems_version),
            Rb::Int(self.specification_version),
            s(&self.name),
            version(&self.version),
            Rb::Time(self.date),
            s(&self.summary),
            req(&self.required_ruby),
            req(&self.required_rubygems),
            s(&self.platform),
            Rb::Array(deps),
            s(""),
            email,
            Rb::Array(self.authors.iter().map(|a| s(a)).collect()),
            opt(&self.description),
            opt(&self.homepage),
            Rb::Bool(true),
            s(&self.platform),
            Rb::Array(self.licenses.iter().map(|l| s(l)).collect()),
            Rb::Hash(self.metadata.iter().map(|(k, v)| (s(k), s(v))).collect()),
        ]);
        let spec = Writer::dump(&Rb::UserDef(
            "Gem::Specification".into(),
            Writer::dump(&fields),
        ));
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut z, &spec).expect("in memory");
        z.finish().expect("in memory")
    }
}

/// Whether `v` is a version as Gem::Version writes it: a number, then
/// dot-separated runs of letters and digits. A `-` is not one (gem
/// writes 1.0-beta as 1.0.pre.beta), and would make a version's file
/// name another's with a platform.
fn version_ok(v: &str) -> bool {
    v.starts_with(|c: char| c.is_ascii_digit())
        && v.split('.')
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Reads a gem: a tar whose metadata.gz is the gemspec in YAML. The tar
/// is read to its end, so a gem cut short in a file past its metadata
/// is refused, not taken in and served cut; metadata over its limit is
/// refused, not read cut to it.
pub fn read_gem(data: &[u8]) -> Result<Spec> {
    let mut ar = tar::Archive::new(data);
    let mut meta = None;
    for f in ar.entries().map_err(|e| invalid(format!("the gem: {e}")))? {
        let f = f.map_err(|e| invalid(format!("the gem: {e}")))?;
        if meta.is_none() && f.path().is_ok_and(|p| p.as_os_str() == "metadata.gz") {
            let mut text = String::new();
            flate2::read::GzDecoder::new(f)
                .take(MAX_META + 1)
                .read_to_string(&mut text)
                .map_err(|e| invalid(format!("the gem's metadata: {e}")))?;
            if text.len() as u64 > MAX_META {
                return Err(invalid("the gem's metadata is over 4 MiB unpacked"));
            }
            meta = Some(text);
        }
    }
    let text = meta.ok_or_else(|| invalid("the gem has no metadata.gz"))?;
    // Aliases (Psych writes them for objects named twice) may stand for
    // at most as much as the metadata may hold.
    let docs = pkgpod_base::yaml::load(&text, MAX_META)
        .map_err(|e| invalid(format!("the gem's metadata: {e}")))?;
    let y = docs
        .first()
        .ok_or_else(|| invalid("the gem's metadata is empty"))?;
    let strs = |k: &str| -> Vec<String> {
        match &y[k] {
            Yaml::Array(a) => a.iter().map(yaml_str).filter(|s| !s.is_empty()).collect(),
            Yaml::String(s) => vec![s.clone()],
            _ => Vec::new(),
        }
    };
    let opt = |k: &str| Some(yaml_str(&y[k])).filter(|s| !s.is_empty());
    let name = yaml_str(&y["name"]);
    let version = yaml_str(&y["version"]["version"]);
    let platform = Some(yaml_str(&y["platform"]))
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "ruby".into());
    for (what, v) in [
        ("name", &name),
        ("version", &version),
        ("platform", &platform),
    ] {
        if !part_ok(v) {
            return Err(invalid(format!(
                "the gem's {what} {v:?} cannot be a file name"
            )));
        }
    }
    if !version_ok(&version) {
        return Err(invalid(format!("{version:?} is not a gem version")));
    }
    // The day of `date: 2026-11-24 00:00:00.000000000 Z`.
    let date = {
        let d = yaml_str(&y["date"]);
        let n = |r: std::ops::Range<usize>| d.get(r).and_then(|x| x.parse::<u32>().ok());
        match (n(0..4), n(5..7), n(8..10)) {
            (Some(y), Some(m), Some(day)) if (1..=12).contains(&m) && (1..=31).contains(&day) => {
                marshal::days(i64::from(y), m, day) * 86400
            }
            _ => 0,
        }
    };
    let deps = y["dependencies"]
        .as_vec()
        .map(|ds| {
            ds.iter()
                .map(|d| {
                    (
                        yaml_str(&d["name"]),
                        requirement(&d["requirement"]),
                        yaml_str(&d["type"]).trim_start_matches(':').to_string(),
                    )
                })
                .filter(|d| !d.0.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let metadata = y["metadata"]
        .as_hash()
        .map(|h| h.iter().map(|(k, v)| (yaml_str(k), yaml_str(v))).collect())
        .unwrap_or_default();
    Ok(Spec {
        name,
        version,
        platform,
        summary: yaml_str(&y["summary"]),
        description: opt("description"),
        homepage: opt("homepage"),
        email: strs("email"),
        authors: strs("authors"),
        licenses: strs("licenses"),
        metadata,
        rubygems_version: opt("rubygems_version").unwrap_or_else(|| "3.0.0".into()),
        specification_version: y["specification_version"].as_i64().unwrap_or(4),
        date,
        required_ruby: requirement(&y["required_ruby_version"]),
        required_rubygems: requirement(&y["required_rubygems_version"]),
        deps,
    })
}

/// Whether a gem version is a prerelease (as Gem::Version says: it has
/// a letter).
pub fn prerelease(v: &str) -> bool {
    v.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Gem::Version's order: segments split at dots and where digits meet
/// letters; numbers compare as numbers, a letter segment is older.
pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn segs(v: &str) -> Vec<Result<u64, String>> {
        let mut out = Vec::new();
        for part in v.split(['.', '-']) {
            let mut cur = String::new();
            let mut digits = None;
            for c in part.chars() {
                let d = c.is_ascii_digit();
                if digits.is_some_and(|x| x != d) {
                    out.push(cur.parse::<u64>().map_err(|_| cur.clone()));
                    cur.clear();
                }
                digits = Some(d);
                cur.push(c);
            }
            if !cur.is_empty() {
                out.push(cur.parse::<u64>().map_err(|_| cur.clone()));
            }
        }
        out
    }
    let (x, y) = (segs(a), segs(b));
    for i in 0..x.len().max(y.len()) {
        let o = match (x.get(i), y.get(i)) {
            (Some(Ok(p)), Some(Ok(q))) => p.cmp(q),
            (Some(Err(p)), Some(Err(q))) => p.cmp(q),
            (Some(Ok(_)), Some(Err(_))) => std::cmp::Ordering::Greater,
            (Some(Err(_)), Some(Ok(_))) => std::cmp::Ordering::Less,
            (Some(Ok(0)), None) | (None, Some(Ok(0))) => std::cmp::Ordering::Equal,
            (Some(Ok(_)), None) => std::cmp::Ordering::Greater,
            (None, Some(Ok(_))) => std::cmp::Ordering::Less,
            (Some(Err(_)), None) => std::cmp::Ordering::Less,
            (None, Some(Err(_))) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        };
        if o.is_ne() {
            return o;
        }
    }
    std::cmp::Ordering::Equal
}

/// The full index, as RubyGems' SpecFetcher reads it (gem search -r,
/// gem list -r, older gem install): specs.4.8.gz (released versions),
/// latest_specs.4.8.gz (the newest per name and platform) and
/// prerelease_specs.4.8.gz, each a gzipped Marshal array of [name,
/// Gem::Version, platform]; `gems` as (name, version, platform), yanked
/// ones left out.
pub fn full_index(gems: &[(String, String, String)]) -> Vec<(&'static str, Vec<u8>)> {
    let tuple = |(n, v, p): &(String, String, String)| {
        Rb::Array(vec![
            Rb::Str(n.clone()),
            Rb::UserMarshal(
                "Gem::Version".into(),
                Box::new(Rb::Array(vec![Rb::Str(v.clone())])),
            ),
            Rb::Str(p.clone()),
        ])
    };
    let mut released: Vec<&(String, String, String)> =
        gems.iter().filter(|g| !prerelease(&g.1)).collect();
    released.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(version_cmp(&a.1, &b.1))
            .then(a.2.cmp(&b.2))
    });
    let mut latest: BTreeMap<(&str, &str), &(String, String, String)> = BTreeMap::new();
    for g in &released {
        let e = latest.entry((g.0.as_str(), g.2.as_str())).or_insert(g);
        if version_cmp(&g.1, &e.1).is_gt() {
            *e = g;
        }
    }
    let pre: Vec<&(String, String, String)> = gems.iter().filter(|g| prerelease(&g.1)).collect();
    let gz = |items: Vec<Rb>| {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut e, &Writer::dump(&Rb::Array(items))).expect("in memory");
        e.finish().expect("in memory")
    };
    vec![
        (
            "specs.4.8.gz",
            gz(released.iter().map(|g| tuple(g)).collect()),
        ),
        (
            "latest_specs.4.8.gz",
            gz(latest.values().map(|g| tuple(g)).collect()),
        ),
        (
            "prerelease_specs.4.8.gz",
            gz(pre.iter().map(|g| tuple(g)).collect()),
        ),
    ]
}

fn md5_hex(s: &str) -> String {
    md5::Md5::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The compact index of gems given as (name, compact line, yanked): the
/// `versions` file, `names` and each `info/<name>`.
pub fn compact_index(
    gems: &[(String, String, bool)],
    created: i64,
) -> (String, String, Vec<(String, String)>) {
    let mut by: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, line, yanked) in gems {
        if !yanked {
            by.entry(name).or_default().push(line);
        }
    }
    let time = jiff::Timestamp::from_second(created)
        .map(|t| t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default();
    let mut versions = format!("created_at: {time}\n---\n");
    let mut names = String::from("---\n");
    let mut infos = Vec::new();
    for (name, lines) in by {
        let info = format!("---\n{}\n", lines.join("\n"));
        let vs: Vec<&str> = lines
            .iter()
            .map(|l| l.split(' ').next().unwrap_or(""))
            .collect();
        let md5 = md5_hex(&info);
        versions.push_str(&format!("{name} {} {md5}\n", vs.join(",")));
        names.push_str(name);
        names.push('\n');
        infos.push((name.to_string(), info));
    }
    (versions, names, infos)
}

impl Gems {
    /// Sets a version's yanked flag (`full`: version-platform).
    pub fn yank(e: &mut Edit, name: &str, full: &str, yanked: bool) -> Result<String> {
        let path = format!("{name}/{name}-{full}.gem");
        let Some(Entry::Blob {
            sha256,
            size,
            mut meta,
        }) = e.get(&path)?
        else {
            return Err(Error::NotFound(format!("no {name} {full}")));
        };
        meta["yanked"] = json!(yanked);
        e.put(&path, Entry::blob(sha256, size, meta))?;
        Ok(format!(
            "{} {name} {full}",
            if yanked { "yanked" } else { "unyanked" }
        ))
    }
}

impl Format for Gems {
    fn id(&self) -> &'static str {
        "gems"
    }

    fn title(&self) -> &'static str {
        "RubyGems"
    }

    fn kinds(&self) -> &'static [Kind] {
        &[Kind::Hosted]
    }

    fn ops(&self) -> Vec<OpSpec> {
        let params = || {
            vec![
                Field::text("gem", "", "The gem."),
                Field::text(
                    "version",
                    "",
                    "The version (with -<platform> for a platform gem).",
                ),
            ]
        };
        vec![
            OpSpec {
                name: "yank",
                help: "Yank a version: it leaves the index; Gemfile.locks naming it no longer install.",
                params: params(),
            },
            OpSpec {
                name: "unyank",
                help: "Take a yank back.",
                params: params(),
            },
        ]
    }

    fn op(&self, _cx: &Cx, op: &str, p: &Value, e: &mut Edit) -> Result<String> {
        let s = |k: &str| {
            p.get(k)
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let (name, v) = (s("gem"), s("version"));
        if !part_ok(&name) || !part_ok(&v) {
            return Err(invalid("a gem and a version"));
        }
        match op {
            "yank" | "unyank" => Self::yank(e, &name, &v, op == "yank"),
            _ => Err(invalid(format!(
                "RubyGems repositories have no operation {op}"
            ))),
        }
    }

    fn upload_fields(&self, _objects: &pkgpod_engine::Objects, _root: &Digest) -> Vec<Field> {
        Vec::new()
    }

    fn ingest(&self, cx: &Cx, up: &Upload, _p: &Value, e: &mut Edit) -> Result<String> {
        if up.size > MAX_GEM {
            return Err(invalid("a gem is at most 512 MiB"));
        }
        let data = std::fs::read(cx.store.path(&up.sha256))?;
        let spec = read_gem(&data)?;
        drop(data);
        let path = format!("{}/{}", spec.name, spec.file_name());
        if let Some(Entry::Blob { sha256, .. }) = e.get(&path)? {
            if sha256 == up.sha256 {
                return Ok(format!(
                    "{} {} is already there",
                    spec.name,
                    spec.full_version()
                ));
            }
            return Err(Error::Conflict(format!(
                "Repushing of gem versions is not allowed: {} {} is already here",
                spec.name,
                spec.full_version()
            )));
        }
        // Nor another spelling of a version there (1.0 of 1.0.0): to gem
        // and bundler they are one.
        for (_, e) in e.walk(&spec.name)? {
            if let Entry::Blob { meta, .. } = e
                && meta["platform"] == spec.platform.as_str()
                && let Some(v) = meta["version"].as_str()
                && version_cmp(v, &spec.version).is_eq()
            {
                return Err(Error::Conflict(format!(
                    "Repushing of gem versions is not allowed: {} {} is already here as {v}",
                    spec.name,
                    spec.full_version()
                )));
            }
        }
        let (quick, _) = cx.store.put_bytes(&spec.quick())?;
        e.put(
            &path,
            Entry::blob(
                up.sha256,
                up.size,
                json!({
                    "name": spec.name, "version": spec.version, "platform": spec.platform,
                    "summary": spec.summary, "info": spec.info_line(&up.sha256),
                    "quick": quick.hex(), "yanked": false,
                }),
            ),
        )?;
        Ok(format!(
            "Successfully registered gem: {} ({})",
            spec.name,
            spec.full_version()
        ))
    }

    fn references(&self, entry: &Entry, _store: &pkgpod_base::store::Store) -> Vec<Digest> {
        match entry {
            Entry::Blob { meta, .. } => meta
                .get("quick")
                .and_then(Value::as_str)
                .and_then(|q| q.parse().ok())
                .into_iter()
                .collect(),
            _ => Vec::new(),
        }
    }

    fn version_cmp(&self, a: &str, b: &str) -> std::cmp::Ordering {
        version_cmp(a, b)
    }

    fn catalog(&self, _path: &str, entry: &Entry) -> Option<Item> {
        let Entry::Blob { meta, .. } = entry else {
            return None;
        };
        let s = |k: &str| {
            meta.get(k)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let platform = s("platform");
        Some(Item {
            name: s("name"),
            version: if platform == "ruby" || platform.is_empty() {
                s("version")
            } else {
                format!("{}-{platform}", s("version"))
            },
            extra: if meta.get("yanked").and_then(Value::as_bool) == Some(true) {
                "yanked".into()
            } else {
                s("summary").chars().take(80).collect()
            },
        })
    }

    fn publish(&self, cx: &PublishCx) -> Result<Option<Digest>> {
        let mut view = Edit::new(cx.objects, pkgpod_engine::tree::empty());
        let mut gems = Vec::new();
        let mut tuples = Vec::new();
        for (path, entry) in cx.objects.walk(&cx.root, "")? {
            let Entry::Blob { sha256, size, meta } = &entry else {
                return Err(invalid(format!("{path} is not a gem")));
            };
            let s = |k: &str| {
                meta.get(k)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            let file = path.rsplit('/').next().unwrap_or("").to_string();
            let stem = file.strip_suffix(".gem").unwrap_or(&file);
            view.put(
                &format!("gems/{file}"),
                Entry::blob(*sha256, *size, Value::Null),
            )?;
            let quick: Digest = s("quick")
                .parse()
                .map_err(|_| invalid(format!("{path} has no gemspec")))?;
            let n = std::fs::metadata(cx.store.path(&quick))?.len();
            view.put(
                &format!("quick/Marshal.4.8/{stem}.gemspec.rz"),
                Entry::blob(quick, n, Value::Null),
            )?;
            // A version left out goes as a yanked one does: from the
            // indexes, its .gem and gemspec still served.
            let yanked = meta.get("yanked").and_then(Value::as_bool) == Some(true)
                || cx.hidden.hides_leaf(self, &path, &entry);
            if !yanked {
                tuples.push((s("name"), s("version"), s("platform")));
            }
            gems.push((s("name"), s("info"), yanked));
        }
        let (versions, names, infos) = compact_index(&gems, cx.created);
        for (name, data) in full_index(&tuples) {
            let (d, n) = cx.store.put_bytes(&data)?;
            view.put(name, Entry::blob(d, n, Value::Null))?;
        }
        // Served with the MD5 of their content as ETag: bundler before
        // 2.5 checks what it downloads against it.
        let mut text = |path: &str, t: &str| -> Result<()> {
            let (d, n) = cx.store.put_bytes(t.as_bytes())?;
            view.put(path, Entry::blob(d, n, json!({"etag": md5_hex(t)})))?;
            Ok(())
        };
        text("versions", &versions)?;
        text("names", &names)?;
        for (name, info) in infos {
            text(&format!("info/{name}"), &info)?;
        }
        Ok(Some(view.finish()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const META: &str = "--- !ruby/object:Gem::Specification\nname: hello-pk\nversion: !ruby/object:Gem::Version\n  version: 1.0.0\nplatform: ruby\nauthors:\n- t\ndate: 1980-01-02 00:00:00.000000000 Z\ndependencies:\n- !ruby/object:Gem::Dependency\n  name: rake\n  requirement: !ruby/object:Gem::Requirement\n    requirements:\n    - - \">=\"\n      - !ruby/object:Gem::Version\n        version: '1.0'\n    - - \"<\"\n      - !ruby/object:Gem::Version\n        version: '2'\n  type: :runtime\n  prerelease: false\n- !ruby/object:Gem::Dependency\n  name: rspec\n  requirement: !ruby/object:Gem::Requirement\n    requirements:\n    - - \">=\"\n      - !ruby/object:Gem::Version\n        version: '0'\n  type: :development\nlicenses:\n- MIT\nmetadata: {}\nrequired_ruby_version: !ruby/object:Gem::Requirement\n  requirements:\n  - - \">=\"\n    - !ruby/object:Gem::Version\n      version: '2.7'\nrequired_rubygems_version: !ruby/object:Gem::Requirement\n  requirements:\n  - - \">=\"\n    - !ruby/object:Gem::Version\n      version: '0'\nrubygems_version: 3.6.9\nspecification_version: 4\nsummary: test\n";

    fn gem(meta: &str) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, meta.as_bytes()).unwrap();
        let mgz = gz.finish().unwrap();
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_size(mgz.len() as u64);
        h.set_mode(0o444);
        b.append_data(&mut h, "metadata.gz", &mgz[..]).unwrap();
        b.into_inner().unwrap()
    }

    /// A version left out goes from the compact and the full indexes as
    /// a yanked one does, its .gem and gemspec served still; with none
    /// left out each index is the one the engine publishes.
    #[test]
    fn versions_left_out_of_the_indexes() {
        use pkgpod_engine::format::{Hidden, Scratch};
        let s = Scratch::new(std::sync::Arc::new(Gems), json!({}));
        let quick = s.repo().store().put_bytes(b"spec").unwrap().0.hex();
        let gem = |v: &str, platform: &str| {
            let file = match platform {
                "ruby" => format!("hello-{v}.gem"),
                p => format!("hello-{v}-{p}.gem"),
            };
            let meta = json!({"name": "hello", "version": v, "platform": platform,
                "summary": "", "info": format!("{v} |checksum:00"), "quick": quick,
                "yanked": false});
            (format!("hello/{file}"), meta)
        };
        let files = [
            gem("1.0.0", "ruby"),
            gem("1.1.0", "ruby"),
            gem("1.1.0", "x86_64-linux"),
        ];
        let v = s.put(
            &files
                .iter()
                .map(|(p, m)| (p.as_str(), &b"gem"[..], m.clone()))
                .collect::<Vec<_>>(),
        );
        let all = s.view(&v, None, Hidden::none());
        assert_eq!(Some(all), v.view);
        let listed = |view| {
            let info = s.text(&view, "info/hello");
            let versions = s.text(&view, "versions");
            let line = versions.lines().last().unwrap_or("").to_string();
            (info, line.rsplit_once(' ').map(|x| x.0.to_string()))
        };
        assert_eq!(
            listed(all),
            (
                "---\n1.0.0 |checksum:00\n1.1.0 |checksum:00\n1.1.0 |checksum:00\n".into(),
                Some("hello 1.0.0,1.1.0,1.1.0".into())
            )
        );
        // The x86_64-linux build of 1.1.0, by its catalog row's version.
        let some: Hidden = [("hello", "1.1.0-x86_64-linux")].into_iter().collect();
        let view = s.view(&v, Some(all), &some);
        assert_eq!(
            listed(view),
            (
                "---\n1.0.0 |checksum:00\n1.1.0 |checksum:00\n".into(),
                Some("hello 1.0.0,1.1.0".into())
            )
        );
        assert_ne!(s.read(&view, "specs.4.8.gz"), s.read(&all, "specs.4.8.gz"));
        for f in ["gems/hello-1.1.0-x86_64-linux.gem", "gems/hello-1.1.0.gem"] {
            assert_eq!(s.read(&view, f).as_deref(), Some(&b"gem"[..]), "{f}");
        }
        // Every version: no line, no info.
        let every: Hidden = ["1.0.0", "1.1.0", "1.1.0-x86_64-linux"]
            .into_iter()
            .map(|v| ("hello", v))
            .collect();
        let view = s.view(&v, Some(all), &every);
        assert_eq!(listed(view), (String::new(), None));
        assert_eq!(s.text(&view, "names"), "---\n");
    }

    #[test]
    fn gemspec_and_index() {
        let s = read_gem(&gem(META)).unwrap();
        assert_eq!(
            (s.name.as_str(), s.version.as_str(), s.platform.as_str()),
            ("hello-pk", "1.0.0", "ruby")
        );
        assert_eq!(s.file_name(), "hello-pk-1.0.0.gem");
        assert_eq!(s.deps.len(), 2);
        assert_eq!(s.date, 315_619_200);
        let d = Digest::of(b"g");
        assert_eq!(
            s.info_line(&d),
            format!("1.0.0 rake:>= 1.0&< 2|checksum:{},ruby:>= 2.7", d.hex())
        );
        // The marshalled gemspec: deflated, a Gem::Specification _dump.
        let mut raw = Vec::new();
        flate2::read::ZlibDecoder::new(&s.quick()[..])
            .read_to_end(&mut raw)
            .unwrap();
        assert!(raw.starts_with(b"\x04\x08u:\x17Gem::Specification"));
        let (versions, names, infos) = compact_index(
            &[
                ("b".into(), "1.0 |checksum:x".into(), false),
                ("a".into(), "1.0 |checksum:y".into(), false),
                ("a".into(), "1.1 |checksum:z".into(), true),
            ],
            0,
        );
        assert!(versions.starts_with("created_at: 1970-01-01T00:00:00Z\n---\na 1.0 "));
        assert_eq!(names, "---\na\nb\n");
        assert_eq!(infos[0], ("a".into(), "---\n1.0 |checksum:y\n".into()));
        assert!(read_gem(&gem(&META.replace("name: hello-pk", "name: ../x"))).is_err());
        use std::cmp::Ordering::*;
        for (a, b, o) in [
            ("1.10.0", "1.9.0", Greater),
            ("1.0.0.pre", "1.0.0", Less),
            ("1.0", "1.0.0", Equal),
            ("2.0.0.rc1", "2.0.0.beta2", Greater),
        ] {
            assert_eq!(version_cmp(a, b), o, "{a} {b}");
        }
        assert!(prerelease("1.0.0.pre") && !prerelease("1.0.0"));
        let idx = full_index(&[
            ("a".into(), "1.0.0".into(), "ruby".into()),
            ("a".into(), "1.10.0".into(), "ruby".into()),
            ("a".into(), "2.0.0.pre".into(), "ruby".into()),
        ]);
        let unz = |d: &[u8]| {
            let mut v = Vec::new();
            flate2::read::GzDecoder::new(d).read_to_end(&mut v).unwrap();
            v
        };
        // [["a", Gem::Version "1.10.0", "ruby"]]: one entry, the newest.
        let latest = unz(&idx[1].1);
        assert!(latest.starts_with(b"\x04\x08[\x06[\x08"), "{latest:?}");
        assert!(latest.windows(6).any(|w| w == b"1.10.0"));
        assert!(unz(&idx[2].1).windows(9).any(|w| w == b"2.0.0.pre"));
    }

    /// A gem cut short past its metadata, or with metadata over its
    /// limit, is refused, not taken in (and served) cut; so is a version
    /// gem does not write, which may name another's file.
    #[test]
    fn gems_bug_cut_gems_big_metadata_and_odd_versions_are_refused() {
        let mut whole = gem(META);
        let mut b = tar::Builder::new(Vec::new());
        let data = vec![b'x'; 4096];
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o444);
        b.append_data(&mut h, "data.tar.gz", &data[..]).unwrap();
        let more = b.into_inner().unwrap();
        // Before the first's end-of-archive blocks.
        whole.truncate(whole.len() - 1024);
        whole.extend_from_slice(&more);
        assert!(read_gem(&whole).is_ok());
        let cut = &whole[..whole.len() - 1024 - 2048];
        assert!(read_gem(cut).is_err());
        let big = format!("{META}description: {}\n", "d".repeat(4 << 20));
        let e = read_gem(&gem(&big)).unwrap_err();
        assert_eq!(e.to_string(), "the gem's metadata is over 4 MiB unpacked");
        for bad in ["1.0-", "1-a", "a.1", "1..2", "1.0."] {
            let m = META.replace("version: 1.0.0", &format!("version: '{bad}'"));
            assert!(read_gem(&gem(&m)).is_err(), "{bad}");
        }
        for good in ["1.0.0.pre1", "2.0.0.rc1", "0.1.a"] {
            let m = META.replace("version: 1.0.0", &format!("version: {good}"));
            assert_eq!(read_gem(&gem(&m)).unwrap().version, good);
        }
    }

    #[test]
    fn aliases_bounded() {
        // As Psych writes a requirement named twice: read.
        let named = META
            .replacen(
                "requirement: !ruby/object:Gem::Requirement",
                "requirement: &1 !ruby/object:Gem::Requirement",
                1,
            )
            .replacen(
                "prerelease: false\n",
                "prerelease: false\n  version_requirements: *1\n",
                1,
            );
        assert_eq!(read_gem(&gem(&named)).unwrap().deps.len(), 2);
        // A kilobyte named 4300 times: more than the metadata itself may
        // hold.
        let bomb = format!(
            "{META}x: &x {}\ny: [{}]\n",
            "y".repeat(1000),
            vec!["*x"; 4300].join(",")
        );
        let e = read_gem(&gem(&bomb)).unwrap_err();
        assert!(e.to_string().contains("aliases"), "{e}");
    }
}
