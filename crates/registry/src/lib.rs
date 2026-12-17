// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]
pub mod browse;
pub mod zip;
use std::collections::BTreeMap;
pub struct Artifact {
    pub entry: pkgpod_model::Entry,
    pub data: Vec<u8>,
}
#[derive(Default)]
pub struct Index {
    pub assets: BTreeMap<String, Vec<u8>>,
    pub aliases: BTreeMap<String, String>,
}

#[path = "infrastructure/terraform.rs"]
pub mod terraform;
// Modules
pub mod apk;
pub mod apk_source;
pub mod arch;
pub mod arch_source;
pub mod cargo;
pub mod composer;
pub mod conan;
pub mod conda;
pub mod cran;
pub mod dart;
pub mod galaxy;
pub mod gems;
pub mod go;
pub mod helm;
pub mod ipk;
pub mod maven;
pub mod npm;
pub mod nuget;
mod pkginfo;
pub mod pypi;
pub mod search;
pub mod swift;
mod yanks;
pub const FORMATS: &[&str] = &[
    "apk", "arch", "cargo", "composer", "conan", "conda", "cran", "pub", "galaxy", "gems", "go",
    "helm", "ipk", "maven", "npm", "nuget", "pypi", "swift",
];
pub fn build(format: &str, base: &str, files: &[Artifact]) -> Result<Index, String> {
    match format {
        "apk" => apk::build(base, files),
        "arch" => arch::build(base, files),
        "cargo" => cargo::build(base, files),
        "composer" => composer::build(base, files),
        "conan" => conan::build(base, files),
        "conda" => conda::build(base, files),
        "cran" => cran::build(base, files),
        "pub" => dart::build(base, files),
        "galaxy" => galaxy::build(base, files),
        "gems" => gems::build(base, files),
        "go" => go::build(base, files),
        "helm" => helm::build(base, files),
        "ipk" => ipk::build(base, files),
        "maven" => maven::build(base, files),
        "npm" => npm::build(base, files),
        "nuget" => nuget::build(base, files),
        "pypi" => pypi::build(base, files),
        "swift" => swift::build(base, files),
        _ => Err("Unknown registry format".into()),
    }
}
