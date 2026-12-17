// SPDX-License-Identifier: AGPL-3.0-only
//! RubyGems compact and legacy indexes generated from metadata.gz.
use crate::{Artifact, Index};
use marshal::{Rb, Writer};
use md5::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use yaml_rust2::Yaml;

const MAX_META: u64 = 1 << 20;
type Result<T, E = String> = std::result::Result<T, E>;
fn invalid(e: impl Into<String>) -> String {
    e.into()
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
type Requirement = Vec<(String, String)>;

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
struct Spec {
    name: String,
    version: String,
    platform: String,
    summary: String,
    description: Option<String>,
    homepage: Option<String>,
    email: Vec<String>,
    authors: Vec<String>,
    licenses: Vec<String>,
    metadata: Vec<(String, String)>,
    rubygems_version: String,
    specification_version: i64,
    date: i64,
    required_ruby: Requirement,
    required_rubygems: Requirement,
    /// (name, requirement, runtime or development).
    deps: Vec<(String, Requirement, String)>,
}

impl Spec {
    /// `<version>[-<platform>]`, as the index and file names have it.
    fn full_version(&self) -> String {
        if self.platform == "ruby" {
            self.version.clone()
        } else {
            format!("{}-{}", self.version, self.platform)
        }
    }

    fn file_name(&self) -> String {
        format!("{}-{}.gem", self.name, self.full_version())
    }

    /// Its line of `info/<name>`: version, runtime dependencies,
    /// checksum, and the Ruby and RubyGems it needs.
    fn info_line(&self, sha256: &str) -> String {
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
        let mut line = format!("{} {deps}|checksum:{}", self.full_version(), sha256);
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
    fn quick(&self) -> Vec<u8> {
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
fn read_gem(data: &[u8], remaining: &mut usize) -> Result<Spec> {
    let mut ar = tar::Archive::new(data);
    let mut meta = None;
    let mut payload = false;
    for (i, f) in ar
        .entries()
        .map_err(|e| invalid(format!("the gem: {e}")))?
        .raw(true)
        .enumerate()
    {
        if i >= 64 {
            return Err("Too many gem members".into());
        }
        let f = f.map_err(|e| invalid(format!("the gem: {e}")))?;
        if !f.header().entry_type().is_file() {
            return Err("Expected regular gem members".into());
        }
        if *f.path_bytes() == b"data.tar.gz"[..] {
            if payload || f.size() == 0 {
                return Err("Invalid gem data.tar.gz".into());
            }
            payload = true;
        }
        if *f.path_bytes() == b"metadata.gz"[..] {
            if meta.is_some() || f.size() > 2 * MAX_META {
                return Err("Duplicate or oversized gem metadata".into());
            }
            let mut text = String::new();
            flate2::read::GzDecoder::new(f)
                .take(MAX_META + 1)
                .read_to_string(&mut text)
                .map_err(|e| invalid(format!("the gem's metadata: {e}")))?;
            if text.len() as u64 > MAX_META {
                return Err(invalid("the gem's metadata is over 1 MiB unpacked"));
            }
            *remaining = remaining
                .checked_sub(text.len())
                .ok_or("Combined gem metadata exceeds 24 MiB")?;
            meta = Some(text);
        }
    }
    if !payload {
        return Err("Missing gem data.tar.gz".into());
    }
    let text = meta.ok_or_else(|| invalid("the gem has no metadata.gz"))?;
    // Aliases (Psych writes them for objects named twice) may stand for
    // at most as much as the metadata may hold.
    let docs =
        yaml::load(&text, MAX_META).map_err(|e| invalid(format!("the gem's metadata: {e}")))?;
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
    let deps: Vec<(String, Requirement, String)> = y["dependencies"]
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
    if deps.len() > 1024
        || deps.iter().any(|(name, req, kind)| {
            !part_ok(name)
                || !matches!(kind.as_str(), "runtime" | "development")
                || req.iter().any(|(op, ver)| {
                    !matches!(op.as_str(), "=" | "!=" | ">" | "<" | ">=" | "<=" | "~>")
                        || !version_ok(ver)
                })
        })
    {
        return Err("Invalid gem dependencies".into());
    }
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
fn prerelease(v: &str) -> bool {
    v.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Gem::Version's order: segments split at dots and where digits meet
/// letters; numbers compare as numbers, a letter segment is older.
fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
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
fn full_index(gems: &[(String, String, String)]) -> Vec<(&'static str, Vec<u8>)> {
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

pub fn build(_base: &str, files: &[Artifact]) -> Result<Index> {
    let mut out = Index::default();
    let mut remaining = 24 << 20;
    let mut seen = BTreeSet::new();
    let mut all = Vec::new();
    let mut compact = BTreeMap::<String, Vec<String>>::new();
    for file in files {
        if !file.entry.path.ends_with(".gem") {
            return Err("Expected a .gem archive".into());
        }
        let spec = read_gem(&file.data, &mut remaining)?;
        let name = spec.file_name();
        if !seen.insert(name.clone()) {
            return Err(format!("Duplicate gem {name}"));
        }
        let public = format!("gems/{name}");
        if file.entry.path != public {
            out.aliases.insert(public, file.entry.path.clone());
        }
        let quick = format!(
            "quick/Marshal.4.8/{}.gemspec.rz",
            name.trim_end_matches(".gem")
        );
        out.assets.insert(quick, spec.quick());
        compact
            .entry(spec.name.clone())
            .or_default()
            .push(spec.info_line(&file.entry.sha256));
        all.push((spec.name, spec.version, spec.platform));
    }
    for (name, data) in full_index(&all) {
        out.assets.insert(name.into(), data);
    }
    let time = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|e| e.to_string())?;
    let mut versions = format!("created_at: {time}\n---\n");
    let mut names = String::from("---\n");
    for (name, mut lines) in compact {
        lines.sort_by(|a, b| {
            version_cmp(
                a.split(' ').next().unwrap_or(""),
                b.split(' ').next().unwrap_or(""),
            )
        });
        let info = format!("---\n{}\n", lines.join("\n"));
        let tags = lines
            .iter()
            .filter_map(|s| s.split_once(' ').map(|v| v.0))
            .collect::<Vec<_>>()
            .join(",");
        let checksum = hex::encode(md5::Md5::digest(info.as_bytes()));
        versions.push_str(&format!("{name} {tags} {checksum}\n"));
        names.push_str(&name);
        names.push('\n');
        out.assets.insert(format!("info/{name}"), info.into_bytes());
    }
    out.assets.insert("names".into(), names.into_bytes());
    out.assets.insert("versions".into(), versions.into_bytes());
    Ok(out)
}

mod marshal {
    //! Ruby's Marshal format (4.8), written: just what a gemspec needs.

    use std::collections::HashMap;

    /// The civil date of a day count from 1970-01-01 (Howard Hinnant's
    /// algorithm): year, month (1-12), day.
    pub fn civil(days: i64) -> (i64, u32, u32) {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        (yoe + era * 400 + i64::from(m <= 2), m, d)
    }

    /// The day count from 1970-01-01 of a civil date.
    pub fn days(y: i64, m: u32, d: u32) -> i64 {
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = i64::from((m + 9) % 12);
        let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// A Ruby value to write.
    #[derive(Debug, Clone, PartialEq)]
    pub enum Rb {
        Nil,
        Bool(bool),
        Int(i64),
        /// A UTF-8 string.
        Str(String),
        Sym(String),
        Array(Vec<Rb>),
        Hash(Vec<(Rb, Rb)>),
        /// A UTC time, to the second.
        Time(i64),
        /// An object whose class dumps itself with marshal_dump.
        UserMarshal(String, Box<Rb>),
        /// A plain object: class and instance variables (`@name`).
        Object(String, Vec<(String, Rb)>),
        /// An object whose class dumps itself with _dump (to bytes).
        UserDef(String, Vec<u8>),
    }

    /// Writes one Marshal stream.
    #[derive(Default)]
    pub struct Writer {
        out: Vec<u8>,
        symbols: HashMap<String, usize>,
    }

    impl Writer {
        pub fn dump(v: &Rb) -> Vec<u8> {
            let mut w = Writer {
                out: vec![4, 8],
                ..Default::default()
            };
            w.value(v);
            w.out
        }

        fn int(&mut self, n: i64) {
            match n {
                0 => self.out.push(0),
                1..=122 => self.out.push((n + 5) as u8),
                -123..=-1 => self.out.push((n - 5) as u8),
                _ => {
                    let bytes = n.to_le_bytes();
                    let len = if n > 0 {
                        (1..=4).find(|&l| n < 1 << (8 * l)).unwrap_or(4)
                    } else {
                        (1..=4).find(|&l| n >= -(1 << (8 * l))).unwrap_or(4)
                    };
                    self.out.push(if n > 0 {
                        len as u8
                    } else {
                        (-(len as i8)) as u8
                    });
                    self.out.extend_from_slice(&bytes[..len]);
                }
            }
        }

        fn bytes(&mut self, b: &[u8]) {
            self.int(b.len() as i64);
            self.out.extend_from_slice(b);
        }

        fn sym(&mut self, s: &str) {
            if let Some(&i) = self.symbols.get(s) {
                self.out.push(b';');
                self.int(i as i64);
            } else {
                let i = self.symbols.len();
                self.symbols.insert(s.to_string(), i);
                self.out.push(b':');
                self.bytes(s.as_bytes());
            }
        }

        fn value(&mut self, v: &Rb) {
            match v {
                Rb::Nil => self.out.push(b'0'),
                Rb::Bool(true) => self.out.push(b'T'),
                Rb::Bool(false) => self.out.push(b'F'),
                Rb::Int(n) => {
                    self.out.push(b'i');
                    self.int(*n);
                }
                Rb::Str(s) => {
                    // A string with its encoding: UTF-8 (E: true).
                    self.out.extend_from_slice(b"I\"");
                    self.bytes(s.as_bytes());
                    self.int(1);
                    self.sym("E");
                    self.out.push(b'T');
                }
                Rb::Sym(s) => self.sym(s),
                Rb::Array(a) => {
                    self.out.push(b'[');
                    self.int(a.len() as i64);
                    for x in a {
                        self.value(x);
                    }
                }
                Rb::Hash(h) => {
                    self.out.push(b'{');
                    self.int(h.len() as i64);
                    for (k, x) in h {
                        self.value(k);
                        self.value(x);
                    }
                }
                Rb::Time(t) => {
                    // Time#_dump: two little-endian words, then the zone.
                    let (y, mo, d) = civil(t.div_euclid(86400));
                    let secs = t.rem_euclid(86400);
                    let p: u32 = 1 << 31
                        | 1 << 30
                        | (((y - 1900) as u32) & 0xffff) << 14
                        | ((mo - 1) & 0xf) << 10
                        | (d & 0x1f) << 5
                        | ((secs / 3600) as u32 & 0x1f);
                    let s: u32 = ((secs % 3600 / 60) as u32) << 26 | ((secs % 60) as u32) << 20;
                    self.out.extend_from_slice(b"Iu");
                    self.sym("Time");
                    let mut b = p.to_le_bytes().to_vec();
                    b.extend_from_slice(&s.to_le_bytes());
                    self.bytes(&b);
                    self.int(1);
                    self.sym("zone");
                    self.value(&Rb::Str("UTC".into()));
                    // The zone string is ASCII: Ruby writes E: false.
                    let n = self.out.len();
                    self.out[n - 1] = b'F';
                }
                Rb::UserMarshal(class, data) => {
                    self.out.push(b'U');
                    self.sym(class);
                    self.value(data);
                }
                Rb::Object(class, ivars) => {
                    self.out.push(b'o');
                    self.sym(class);
                    self.int(ivars.len() as i64);
                    for (k, x) in ivars {
                        self.sym(&format!("@{k}"));
                        self.value(x);
                    }
                }
                Rb::UserDef(class, data) => {
                    self.out.push(b'u');
                    self.sym(class);
                    self.bytes(data);
                }
            }
        }
    }
}
mod yaml {
    //! YAML from packages (Chart.yaml, pubspec.yaml, gem metadata), loaded
    //! with a bound on what its anchors and aliases copy.
    //!
    //! yaml-rust2 keeps a copy of every anchored node and copies it again at
    //! every alias, so a few hundred bytes of nested aliases, or anchors
    //! nested one inside the other, load as gigabytes. [`load`] first walks
    //! the document's events without building it, weighing every node (one,
    //! plus a scalar's length), and refuses a document whose anchored nodes
    //! and aliases together weigh more than the caller allows, or that nests
    //! deeper than any package metadata does (an alias nesting as deep as
    //! the node it names).

    use std::collections::HashMap;

    use yaml_rust2::parser::{Event, Parser};
    use yaml_rust2::{Yaml, YamlLoader};

    /// Deepest nesting taken, aliases expanded (what reads the documents
    /// recurses once per level).
    pub const MAX_DEPTH: usize = 128;

    /// The documents in `text`, when the copies its anchored nodes and
    /// aliases make weigh at most `max` together (nodes plus scalar bytes)
    /// and it nests at most [`MAX_DEPTH`] deep.
    pub fn load(text: &str, max: u64) -> Result<Vec<Yaml>, String> {
        let mut parser = Parser::new_from_str(text);
        // Each anchored node's weight and depth, and for every collection
        // still open its anchor, its weight and its depth so far.
        let mut anchors: HashMap<usize, (u64, usize)> = HashMap::new();
        let mut open: Vec<(usize, u64, usize)> = Vec::new();
        let deep = || Err(format!("it nests deeper than {MAX_DEPTH} levels"));
        let mut nodes = 0;
        let mut copied = 0u64;
        let mut copy = |w: u64| {
            copied = copied.saturating_add(w);
            if copied > max {
                Err("its anchors and aliases expand too far".to_string())
            } else {
                Ok(())
            }
        };
        loop {
            nodes += 1;
            if nodes > 65536 {
                return Err("Too many gem metadata nodes".into());
            }
            let (ev, _) = parser.next_token().map_err(|e| e.to_string())?;
            let (anchor, weight, depth) = match ev {
                Event::StreamEnd => break,
                Event::Scalar(v, _, anchor, _) => (anchor, 32 + v.len() as u64, 0),
                Event::Alias(anchor) => {
                    // An alias inside the node it names is loaded as nothing.
                    let (w, d) = anchors.get(&anchor).copied().unwrap_or((1, 0));
                    if open.len() + d > MAX_DEPTH {
                        return deep();
                    }
                    copy(w)?;
                    (0, w, d)
                }
                Event::SequenceStart(anchor, _) | Event::MappingStart(anchor, _) => {
                    if open.len() >= MAX_DEPTH {
                        return deep();
                    }
                    open.push((anchor, 1, 1));
                    continue;
                }
                Event::SequenceEnd | Event::MappingEnd => open.pop().unwrap_or_default(),
                _ => continue,
            };
            if anchor > 0 {
                anchors.insert(anchor, (weight, depth));
                copy(weight)?;
            }
            if let Some((_, w, d)) = open.last_mut() {
                *w = w.saturating_add(weight);
                *d = (*d).max(depth + 1);
            }
        }
        YamlLoader::load_from_str(text).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions_and_gemspec_anchors() {
        assert!(version_cmp("1.9", "1.10").is_lt());
        assert!(version_cmp("1.0.pre", "1.0").is_lt());
        let docs = yaml::load("a: &1 [a, b]\nb: *1\n", MAX_META).unwrap();
        assert_eq!(docs[0]["a"], docs[0]["b"]);
        assert!(read_gem(b"not an archive", &mut 100).is_err());
    }
}
