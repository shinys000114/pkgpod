// SPDX-License-Identifier: AGPL-3.0-only
//! Consume the prebuilt console offline. Never install dependencies from Cargo.
use std::{
    env,
    fmt::Write,
    fs,
    path::{Path, PathBuf},
};

fn collect(root: &Path, dir: &Path, entries: &mut Vec<String>) {
    for file in fs::read_dir(dir).expect("web asset directory") {
        let file = file.unwrap();
        let path = file.path();
        let kind = file.file_type().unwrap();
        assert!(!kind.is_symlink(), "unexpected symlink in web assets");
        if kind.is_dir() {
            collect(root, &path, entries);
        } else if matches!(
            path.extension().and_then(|v| v.to_str()),
            Some("css" | "js" | "txt")
        ) {
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            assert!(
                name.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_./".contains(&c))
            );
            entries.push(name);
        }
    }
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web/dist");
    println!("cargo:rerun-if-changed=../../web/dist");
    println!("cargo:rerun-if-env-changed=PKGPOD_REQUIRE_WEB");
    println!("cargo:rustc-check-cfg=cfg(bundled_web)");
    if !root.join("index.html").exists() {
        assert!(
            env::var_os("PKGPOD_REQUIRE_WEB").is_none(),
            "run cargo xtask web-build before packaging"
        );
        println!(
            "cargo:warning=Web bundle missing. Using development console. Run cargo xtask web-build for the full UI."
        );
        return;
    }
    let mut entries = Vec::new();
    collect(&root, &root.join("assets"), &mut entries);
    entries.sort();
    assert!(!entries.is_empty(), "empty asset set");
    let mut code = String::from("const WEB_ASSETS: &[Asset] = &[\n");
    for name in entries {
        let data =
            |suffix: &str| format!("include_bytes!({:?})", root.join(format!("{name}{suffix}")));
        writeln!(
            code,
            "Asset {{ url: {:?}, raw: {}, gzip: {}, br: {} }},",
            format!("/{name}"),
            data(""),
            data(".gz"),
            data(".br")
        )
        .unwrap();
    }
    code.push_str("];");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("assets.rs"),
        code,
    )
    .unwrap();
    println!("cargo:rustc-cfg=bundled_web");
}
