// SPDX-License-Identifier: AGPL-3.0-only
//! Evidence from individual pinned files. Do not join across manifests or
//! promote version constraints to resolved versions.
pub(crate) mod attributes;
pub(crate) mod impact;
pub(crate) mod licenses;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::{
    display::{DisplayRows, print, print_json},
    http::{Api, Error, Result, checked},
    offline,
};
use pkgpod_model::{Entry, Pin};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(crate) enum Mode {
    CycloneDx(Option<PathBuf>),
    Dependencies,
}

const SCOPE: &str = "SHA-256 verified files. Explicit Cargo.lock and packages.lock.json references and package.json declarations only. No archive inspection, dependency solving or proof of installed software.";
const MAX_DOCUMENT: u64 = 4 << 20;
const MAX_RECORDS: usize = 25_000;

#[derive(Default)]
struct Inventory {
    components: Vec<Value>,
    edges: BTreeMap<String, BTreeSet<String>>,
    relations: Vec<Value>,
}

struct Source<'a> {
    pin: &'a Pin,
    file: &'a Entry,
    id: String,
    ecosystem: &'static str,
}

struct Package {
    id: String,
    name: String,
    version: Option<String>,
    framework: String,
}

fn constraint(requirement: &str) -> &str {
    // Do not reproduce URLs or embedded repository credentials in reports.
    if requirement.len() <= 256
        && !requirement.contains(['/', ':', '@', '\\'])
        && !requirement.chars().any(char::is_control)
    {
        requirement
    } else {
        "[source omitted]"
    }
}

impl Inventory {
    fn package(
        &mut self,
        source: &Source<'_>,
        name: &str,
        version: Option<&str>,
        framework: &str,
        declared: Option<&str>,
    ) -> Result<Package> {
        if self.components.len() >= MAX_RECORDS
            || name.trim().is_empty()
            || name.len() > 256
            || name.chars().any(char::is_control)
            || framework.len() > 128
            || framework.chars().any(char::is_control)
            || version.is_some_and(|v| v.len() > 128 || v.chars().any(char::is_control))
        {
            return Err(Error::input(
                "invalid package identity or SBOM size limit exceeded",
            ));
        }
        let id = format!("package-{}", self.components.len());
        let mut properties = vec![
            json!({"name":"pkgpod:manifest-ref","value":source.id}),
            json!({"name":"pkgpod:ecosystem","value":source.ecosystem}),
            json!({"name":"pkgpod:context","value":framework}),
        ];
        if let Some(requirement) = declared {
            properties.push(
                json!({"name":"pkgpod:declared-requirement","value":constraint(requirement)}),
            );
        }
        let mut component = json!({
            "type":"library","bom-ref":id,"name":name,"properties":properties
        });
        if let Some(version) = version {
            component["version"] = json!(version);
        }
        self.components.push(component);
        Ok(Package {
            id,
            name: name.into(),
            version: version.map(String::from),
            framework: framework.into(),
        })
    }

    fn relation(
        &mut self,
        source: &Source<'_>,
        from: &Package,
        to: Option<&Package>,
        name: &str,
        requirement: &str,
        kind: &str,
    ) -> Result<()> {
        if self.relations.len() >= MAX_RECORDS
            || name.is_empty()
            || name.len() > 256
            || name.chars().any(char::is_control)
        {
            return Err(Error::input(
                "invalid dependency identity or SBOM size limit exceeded",
            ));
        }
        let requirement = constraint(requirement);
        let state = if source.ecosystem == "npm" {
            "declared"
        } else if to.is_some_and(|pkg| pkg.version.is_some()) {
            "locked"
        } else {
            "unresolved"
        };
        self.relations.push(json!({
            "repo":source.pin.repo,"version":source.pin.version,"path":source.file.path,
            "manifest_sha256":source.file.sha256,"ecosystem":source.ecosystem,"context":from.framework,"kind":kind,"state":state,
            "from":from.name,"from_version":from.version,"dependency":name,"requirement":requirement,
            "resolved_version":to.and_then(|p|p.version.as_deref())
        }));
        if let Some(to) = to {
            self.edges
                .entry(from.id.clone())
                .or_default()
                .insert(to.id.clone());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct CargoLock {
    package: Vec<CargoPackage>,
}

#[derive(Deserialize)]
struct CargoPackage {
    name: String,
    version: String,
    source: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

fn cargo_lock(inv: &mut Inventory, source: &Source<'_>, bytes: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::input("Cargo.lock is not UTF-8"))?;
    let lock: CargoLock = toml::from_str(text).map_err(|_| Error::input("invalid Cargo.lock"))?;
    let mut ids = BTreeMap::new();
    let mut nodes = Vec::new();
    for (i, item) in lock.package.iter().enumerate() {
        let package = inv.package(source, &item.name, Some(&item.version), "", None)?;
        let pair = format!("{} {}", item.name, item.version);
        let mut keys = vec![item.name.clone(), pair.clone()];
        if let Some(location) = &item.source {
            keys.push(format!("{pair} ({location})"));
        }
        for key in keys {
            // Cargo omits parts of package IDs only when unambiguous.
            ids.entry(key)
                .and_modify(|value| *value = None)
                .or_insert(Some(i));
        }
        nodes.push(package);
    }
    for (item, from) in lock.package.iter().zip(&nodes) {
        for dep in &item.dependencies {
            let mut parts = dep.split_whitespace();
            let name = parts.next().unwrap_or_default();
            let version = parts.next().unwrap_or_default();
            let to = ids.get(dep).copied().flatten().map(|i| &nodes[i]);
            inv.relation(source, from, to, name, version, "dependencies")?;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct NugetLock {
    dependencies: BTreeMap<String, BTreeMap<String, NugetPackage>>,
}

#[derive(Deserialize)]
struct NugetPackage {
    resolved: Option<String>,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
}

fn nuget_lock(inv: &mut Inventory, source: &Source<'_>, bytes: &[u8]) -> Result<()> {
    let lock: NugetLock =
        serde_json::from_slice(bytes).map_err(|_| Error::input("invalid packages.lock.json"))?;
    for (framework, items) in lock.dependencies {
        let mut nodes = BTreeMap::new();
        for (name, item) in &items {
            let pkg = inv.package(source, name, item.resolved.as_deref(), &framework, None)?;
            if nodes.insert(name.to_ascii_lowercase(), pkg).is_some() {
                return Err(Error::input("duplicate NuGet package in one framework"));
            }
        }
        for (name, item) in items {
            let from = &nodes[&name.to_ascii_lowercase()];
            for (dep, request) in item.dependencies {
                let to = nodes.get(&dep.to_ascii_lowercase());
                inv.relation(source, from, to, &dep, &request, "dependencies")?;
            }
        }
    }
    Ok(())
}

fn npm(inv: &mut Inventory, source: &Source<'_>, bytes: &[u8]) -> Result<()> {
    let invalid = || Error::input("invalid package.json");
    let package: serde_json::Map<String, Value> =
        serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let from = if let Some(name) = package.get("name") {
        let version = package
            .get("version")
            .map(|v| v.as_str().ok_or_else(invalid))
            .transpose()?;
        inv.package(
            source,
            name.as_str().ok_or_else(invalid)?,
            version,
            "",
            None,
        )?
    } else {
        // No package name was supplied. Use the manifest file as the source.
        Package {
            id: source.id.clone(),
            name: source.file.path.clone(),
            version: None,
            framework: String::new(),
        }
    };
    for kind in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        let Some(declarations) = package.get(kind) else {
            continue;
        };
        for (name, value) in declarations.as_object().ok_or_else(invalid)? {
            let requirement = value.as_str().ok_or_else(invalid)?;
            // A declaration has no proven installed version.
            let to = inv.package(source, name, None, kind, Some(requirement))?;
            inv.relation(source, &from, Some(&to), name, requirement, kind)?;
        }
    }
    Ok(())
}

async fn inspect(api: &Api, pin: &Pin, file: &Entry, parse: bool) -> Result<Vec<u8>> {
    let req = api
        .client
        .get(api.repo(&pin.repo, "download")?)
        .query(&[("path", &file.path)])
        .query(&[("version", pin.version)]);
    let mut response = checked(req).await?;
    let mut hash = Sha256::new();
    let mut remaining = file.size;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        remaining = remaining
            .checked_sub(chunk.len() as u64)
            .ok_or_else(|| Error::protocol("file longer than manifest"))?;
        hash.update(&chunk);
        if parse {
            bytes.extend_from_slice(&chunk);
        }
    }
    if remaining != 0 || hex::encode(hash.finalize()) != file.sha256 {
        return Err(Error::protocol("file does not match bundle digest"));
    }
    Ok(bytes)
}

async fn document(api: &Api, pin: &Pin, file: &Entry) -> Result<Vec<u8>> {
    inspect(api, pin, file, true).await
}

fn details(report: &Value, json: bool) -> Result<()> {
    if json {
        return print_json(report);
    }
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, report).map_err(io::Error::other)?;
    writeln!(out)?;
    Ok(())
}

fn local_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut data = Vec::new();
    if !file.metadata()?.is_file()
        || file.take(MAX_DOCUMENT + 1).read_to_end(&mut data)? as u64 > MAX_DOCUMENT
    {
        return Err(Error::input(
            "expected a regular JSON file of at most 4 MiB",
        ));
    }
    serde_json::from_slice(&data).map_err(|e| Error::input(format!("invalid JSON document: {e}")))
}

async fn inventory(api: &Api, manifest: &offline::Manifest) -> Result<Inventory> {
    let mut inv = Inventory::default();
    let mut checked = HashSet::new();
    let mut budget = 32u64 << 20;
    for member in &manifest.members {
        let pin = &member.pin;
        for file in &member.files {
            if inv.components.len() >= MAX_RECORDS {
                return Err(Error::input("SBOM size limit exceeded"));
            }
            let ecosystem = match file.path.rsplit('/').next() {
                Some("Cargo.lock") => "cargo",
                Some("package.json") => "npm",
                Some("packages.lock.json") => "nuget",
                _ => "",
            };
            let parse = !ecosystem.is_empty();
            if parse {
                if file.size > MAX_DOCUMENT || file.size > budget {
                    return Err(Error::input(
                        "dependency manifests exceed 4 MiB each or 32 MiB total",
                    ));
                }
                budget -= file.size;
            }
            let source = Source {
                pin,
                file,
                id: format!("file-{}", inv.components.len()),
                ecosystem,
            };
            inv.components
                .push(json!({"type":"file","name":file.path,"bom-ref":source.id,
                "hashes":[{"alg":"SHA-256","content":file.sha256}],
                "properties":[
                    {"name":"pkgpod:repository","value":pin.repo},
                    {"name":"pkgpod:version","value":pin.version.to_string()},
                    {"name":"pkgpod:size","value":file.size.to_string()}
                ]}));
            if checked.insert(&file.sha256) || parse {
                let bytes = inspect(api, pin, file, parse).await?;
                match ecosystem {
                    "cargo" => cargo_lock(&mut inv, &source, &bytes)?,
                    "npm" => npm(&mut inv, &source, &bytes)?,
                    "nuget" => nuget_lock(&mut inv, &source, &bytes)?,
                    _ => {}
                }
            }
        }
    }
    Ok(inv)
}

#[derive(Serialize)]
struct Report<'a> {
    bundle: &'a str,
    digest: &'a str,
    scope: &'static str,
    relations: Vec<Value>,
}

impl DisplayRows for Report<'_> {
    fn header(&self) -> String {
        format!(
            "{} {}\n{}\nREPO@VERSION\tMANIFEST\tECOSYSTEM\tCONTEXT\tSTATE\tFROM\tKIND\tDEPENDENCY\tREQUIREMENT\tRESOLVED",
            self.bundle, self.digest, self.scope
        )
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for row in &self.relations {
            let col = |field: &str| row[field].as_str().unwrap_or("-");
            writeln!(
                out,
                "{}@{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                col("repo"),
                row["version"],
                col("path"),
                col("ecosystem"),
                col("context"),
                col("state"),
                col("from"),
                col("kind"),
                col("dependency"),
                col("requirement"),
                col("resolved_version")
            )?;
        }
        Ok(())
    }
}

fn cyclonedx(manifest: &offline::Manifest, inv: Inventory) -> Value {
    let unresolved = inv
        .relations
        .iter()
        .filter(|row| row["state"] == "unresolved")
        .count();
    let edges = inv
        .edges
        .into_iter()
        .map(|(id, targets)| json!({"ref":id,"dependsOn":targets}))
        .collect::<Vec<_>>();
    let mut bom = json!({
        "bomFormat":"CycloneDX","specVersion":"1.6","version":1,
        "metadata":{
            "tools":{"components":[{"type":"application","name":"pkgpod","version":env!("CARGO_PKG_VERSION")}]},
            "properties":[
                {"name":"pkgpod:bundle","value":manifest.name},
                {"name":"pkgpod:bundle-sha256","value":manifest.digest},
                {"name":"pkgpod:evidence-scope","value":SCOPE},
                {"name":"pkgpod:unresolved-lock-references","value":unresolved.to_string()}
            ]
        },
        "compositions":[{"aggregate":"incomplete"}]
    });
    bom["components"] = Value::Array(inv.components);
    bom["dependencies"] = Value::Array(edges);
    bom
}

fn save(path: &Path, bom: &Value) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut file, bom).map_err(io::Error::other)?;
    writeln!(file)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

pub(crate) async fn run(api: &Api, name: &str, mode: Mode, json: bool) -> Result<()> {
    if let Mode::CycloneDx(Some(path)) = &mode
        && (path.try_exists()? || path.is_symlink())
    {
        return Err(Error::input("SBOM output already exists"));
    }
    let (manifest, _) = offline::pinned(api, name).await?;
    let inv = inventory(api, &manifest).await?;
    match mode {
        Mode::Dependencies => print(
            &Report {
                bundle: name,
                digest: &manifest.digest,
                scope: SCOPE,
                relations: inv.relations,
            },
            json,
        ),
        Mode::CycloneDx(target) => {
            let bom = cyclonedx(&manifest, inv);
            if let Some(path) = target {
                save(&path, &bom)?;
                if json {
                    print_json(&json!({"bundle":name,"digest":manifest.digest,"output":path}))?;
                }
                Ok(())
            } else {
                print_json(&bom)
            }
        }
    }
}
