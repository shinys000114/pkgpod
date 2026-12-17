// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Package, Result, bad};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;

const DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
const NS: &str = "http://linux.duke.edu/metadata";

/// Resolve duplicate inputs independently of arrival order. Different paths for
/// the same bytes choose the lexically first location. No winner on conflicts.
fn canonicalize(packages: &mut Vec<Package>) -> Result<()> {
    let mut paths = HashMap::new();
    let mut budget = 128usize << 20;
    for pkg in packages.iter() {
        budget = budget
            .checked_sub(pkg.metadata_bytes())
            .ok_or_else(|| bad("metadata exceeds 128 MiB"))?;
        if paths
            .insert(&pkg.path, &pkg.sha256)
            .is_some_and(|prev| prev != &pkg.sha256)
        {
            return Err(bad(format!("conflicting package path {}", pkg.path)));
        }
    }
    packages.sort_unstable_by(|a, b| a.cmp_nevra(b).then_with(|| a.path.cmp(&b.path)));
    for pair in packages.windows(2) {
        let [a, b] = pair else { unreachable!() };
        if a.cmp_nevra(b).is_eq() && a.sha256 != b.sha256 {
            return Err(bad(format!(
                "conflicting package {}-{}.{} at {} and {}",
                a.name,
                a.evr(),
                a.architecture,
                a.path,
                b.path
            )));
        }
    }
    packages.dedup_by(|a, b| a.cmp_nevra(b).is_eq());
    Ok(())
}

pub(super) fn build(mut packages: Vec<Package>, time: i64) -> Result<BTreeMap<String, Vec<u8>>> {
    canonicalize(&mut packages)?;
    let mut output = BTreeMap::new();
    let mut index = Vec::new();
    writeln!(
        index,
        "{DECL}\n<repomd xmlns=\"{NS}/repo\" xmlns:rpm=\"{NS}/rpm\">\n  <revision>{time}</revision>"
    )?;
    for (i, kind, root, namespace) in [
        (0, "primary", "metadata", "common"),
        (1, "filelists", "filelists", "filelists"),
        (2, "other", "otherdata", "other"),
    ] {
        let mut encoder = flate2::GzBuilder::new()
            .mtime(0)
            .write(Vec::new(), flate2::Compression::default());
        let mut digest = Sha256::new();
        let mut bytes = 0;
        let mut emit = |text: &str| -> std::io::Result<()> {
            bytes += text.len();
            digest.update(text.as_bytes());
            encoder.write_all(text.as_bytes())
        };
        let extra = if i == 0 {
            format!(" xmlns:rpm=\"{NS}/rpm\"")
        } else {
            String::new()
        };
        emit(&format!(
            "{DECL}\n<{root} xmlns=\"{NS}/{namespace}\"{extra} packages=\"{}\">\n",
            packages.len()
        ))?;
        for pkg in &packages {
            emit(&pkg.parts[i])?;
        }
        emit(&format!("</{root}>\n"))?;
        let packed = encoder.finish()?;
        let sha = hex::encode(Sha256::digest(&packed));
        let open_sha = hex::encode(digest.finalize());
        let path = format!("repodata/{sha}-{kind}.xml.gz");
        writeln!(index, "  <data type=\"{kind}\">")?;
        writeln!(index, "    <checksum type=\"sha256\">{sha}</checksum>")?;
        writeln!(
            index,
            "    <open-checksum type=\"sha256\">{open_sha}</open-checksum>"
        )?;
        writeln!(index, "    <location href=\"{path}\"/>")?;
        writeln!(index, "    <timestamp>{time}</timestamp>")?;
        writeln!(
            index,
            "    <size>{}</size>\n    <open-size>{bytes}</open-size>\n  </data>",
            packed.len()
        )?;
        output.insert(path, packed);
    }
    writeln!(index, "</repomd>")?;
    output.insert("repodata/repomd.xml".into(), index);
    Ok(output)
}
