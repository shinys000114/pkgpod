// SPDX-License-Identifier: AGPL-3.0-only
//! Declarations, observed evidence and supplied reviewer conclusions remain
//! distinct. Never infer a legal decision or completeness from a filename.
use super::*;

const SCOPE: &str = "Draft for human review. Only standalone package.json, Cargo.toml [package], pyproject.toml [project] and license/notice files in this bundle. No archive inspection, verification of reviewer identity or legal conclusion.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    digest: String,
    usage: String,
    decisions: Vec<Decision>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    repo: String,
    path: String,
    sha256: String,
    reviewer: String,
    conclusion: String,
    basis: String,
}

// Interpret a documented subset without mislabeling unknown names as SPDX
// identifiers. WITH binds to a single license, then AND, then OR.
fn expression(raw: &str) -> Option<Value> {
    fn parse(tokens: &[&str], depth: usize) -> Option<Value> {
        if depth > 16 || tokens.is_empty() {
            return None;
        }
        for op in ["OR", "AND"] {
            let mut level = 0usize;
            let mut start = 0;
            let mut terms = vec![];
            for (i, token) in tokens.iter().enumerate() {
                match *token {
                    "(" => level += 1,
                    ")" => level = level.checked_sub(1)?,
                    t if t == op && level == 0 => {
                        terms.push(parse(&tokens[start..i], depth + 1)?);
                        start = i + 1;
                    }
                    _ => {}
                }
            }
            if level != 0 {
                return None;
            }
            if !terms.is_empty() {
                terms.push(parse(&tokens[start..], depth + 1)?);
                return Some(json!({"operator":op,"terms":terms}));
            }
        }
        if tokens.first() == Some(&"(") && tokens.last() == Some(&")") {
            return parse(&tokens[1..tokens.len() - 1], depth + 1);
        }
        let license = *tokens.first()?;
        if !matches!(
            license,
            "MIT"
                | "Apache-2.0"
                | "Apache-1.1"
                | "BSD-2-Clause"
                | "BSD-3-Clause"
                | "0BSD"
                | "ISC"
                | "Unlicense"
                | "Zlib"
                | "MPL-2.0"
                | "CC0-1.0"
                | "EPL-2.0"
                | "GPL-2.0-only"
                | "GPL-2.0-or-later"
                | "GPL-3.0-only"
                | "GPL-3.0-or-later"
                | "AGPL-3.0-only"
                | "AGPL-3.0-or-later"
                | "LGPL-2.1-only"
                | "LGPL-2.1-or-later"
                | "LGPL-3.0-only"
                | "LGPL-3.0-or-later"
        ) {
            return None;
        }
        match tokens {
            [_] => Some(json!({"license":license})),
            [_, "WITH", exception]
                if matches!(
                    *exception,
                    "Classpath-exception-2.0"
                        | "LLVM-exception"
                        | "GCC-exception-3.1"
                        | "Autoconf-exception-3.0"
                ) =>
            {
                Some(json!({"operator":"WITH","license":license,"exception":exception}))
            }
            _ => None,
        }
    }
    if raw.len() > 1024 {
        return None;
    }
    let padded = raw.replace('(', " ( ").replace(')', " ) ");
    parse(&padded.split_whitespace().collect::<Vec<_>>(), 0)
}

fn package(name: &str, bytes: &[u8]) -> Option<Value> {
    let value: Value = match name {
        "package.json" => serde_json::from_slice(bytes).ok()?,
        "Cargo.toml" | "pyproject.toml" => {
            let value: toml::Table = toml::from_str(std::str::from_utf8(bytes).ok()?).ok()?;
            serde_json::to_value(value.get(if name == "Cargo.toml" {
                "package"
            } else {
                "project"
            })?)
            .ok()?
        }
        _ => return None,
    };
    value.is_object().then_some(value)
}

fn is_document(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().split(['.', '-', '_']).next(),
        Some("LICENSE" | "LICENCE" | "NOTICE" | "COPYING" | "COPYRIGHT" | "AUTHORS")
    )
}

fn draft(path: &Path, report: &Value) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut out = tempfile::NamedTempFile::new_in(parent)?;
    writeln!(
        out,
        "NOTICE DRAFT — {}\nBundle SHA-256: {}\nUse: {}\n{}\n",
        report["bundle"], report["digest"], report["usage"], SCOPE
    )?;
    writeln!(out, "Declarations, review notes and gaps")?;
    for field in ["declarations", "gaps"] {
        for row in report[field].as_array().unwrap() {
            writeln!(out, "{row}")?;
        }
    }
    for row in report["documents"].as_array().unwrap() {
        writeln!(
            out,
            "\n--- {}@{} {} (SHA-256 {}) ---\n{}",
            row["repo"],
            row["version"],
            row["path"],
            row["sha256"],
            row["text"].as_str().unwrap()
        )?;
    }
    out.as_file().sync_all()?;
    out.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

pub(crate) async fn report(
    api: &Api,
    name: &str,
    usage: &str,
    review: Option<&Path>,
    output: Option<&Path>,
    json: bool,
) -> Result<()> {
    if let Some(path) = output
        && (path.try_exists()? || path.is_symlink())
    {
        return Err(Error::input("notice output already exists"));
    }
    let (manifest, _) = offline::pinned(api, name).await?;
    let mut decisions = BTreeMap::new();
    if let Some(path) = review {
        let data: Review = local_json(path)?;
        if data.digest != manifest.digest || data.usage != usage {
            return Err(Error::input(
                "review references a different bundle digest or use",
            ));
        }
        for item in data.decisions {
            if [&item.reviewer, &item.conclusion, &item.basis]
                .iter()
                .any(|v| v.trim().is_empty())
                || decisions
                    .insert(
                        (item.repo.clone(), item.path.clone(), item.sha256.clone()),
                        item,
                    )
                    .is_some()
            {
                return Err(Error::input(
                    "expected one reviewer, conclusion and basis per manifest",
                ));
            }
        }
    }
    let mut documents = vec![];
    let mut declarations = vec![];
    let mut gaps = vec![];
    let mut budget = 32u64 << 20;
    let mut counts = BTreeMap::<String, usize>::new();
    let mut unknown = 0;
    let mut pending = 0;
    let mut other = 0;
    for member in &manifest.members {
        let pin = &member.pin;
        for entry in &member.files {
            let stem = entry.path.rsplit('/').next().unwrap();
            let doc = is_document(stem);
            if !doc && !matches!(stem, "package.json" | "Cargo.toml" | "pyproject.toml") {
                other += 1;
                continue;
            }
            if documents.len() + declarations.len() + gaps.len() >= MAX_RECORDS {
                return Err(Error::input("license evidence record limit exceeded"));
            }
            let mut row = json!({"repo":pin.repo,"version":pin.version,"path":entry.path,"sha256":entry.sha256});
            if entry.size > budget || entry.size > MAX_DOCUMENT {
                row["reason"] = json!("exceeds inspection budget");
                gaps.push(row);
                continue;
            }
            budget -= entry.size;
            let data = document(api, pin, entry).await?;
            if doc {
                let Some(text) = std::str::from_utf8(&data)
                    .ok()
                    .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
                else {
                    row["reason"] = json!("empty or unsupported document encoding");
                    gaps.push(row);
                    continue;
                };
                row["text"] = json!(text);
                documents.push(row);
                continue;
            }
            let Some(pkg) = package(stem, &data) else {
                row["reason"] = json!("unrecognized or missing package table");
                gaps.push(row);
                continue;
            };
            let declaration = &pkg["license"];
            let parsed = declaration.as_str().and_then(expression);
            let decision =
                decisions.remove(&(pin.repo.clone(), entry.path.clone(), entry.sha256.clone()));
            if decision.is_none() {
                pending += 1;
            }
            if parsed.is_none() {
                unknown += 1;
            }
            if let Some(raw) = declaration.as_str() {
                *counts.entry(raw.into()).or_default() += 1;
            }
            row["name"] = pkg["name"].clone();
            row["package_version"] = pkg["version"].clone();
            row["declared"] = declaration.clone();
            row["license_file"] = pkg["license-file"].clone();
            row["expression"] = json!(parsed);
            row["review"] = json!(decision);
            row["reason"] = if declaration.is_null() {
                json!("missing declaration")
            } else if parsed.is_none() {
                json!("unknown or unsupported expression")
            } else if decision.is_none() {
                json!("awaiting review")
            } else {
                Value::Null
            };
            declarations.push(row);
        }
    }
    if !decisions.is_empty() {
        return Err(Error::input(
            "review does not match a verified package manifest",
        ));
    }
    if declarations.is_empty() {
        gaps.push(json!({"reason":"no supported package declarations found"}));
    }
    if documents.is_empty() {
        gaps.push(json!({"reason":"no supported license or notice documents found"}));
    }
    let report = json!({"bundle":name,"digest":manifest.digest,"usage":usage,"scope":SCOPE,
        "license_counts":counts,"unknown":unknown,"awaiting_review":pending,
        "declarations":declarations,"documents":documents,"gaps":gaps,"other_files":other,"output":output});
    if let Some(path) = output {
        draft(path, &report)?;
    }
    if json {
        return print_json(&report);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{name} {}\n{SCOPE}\nDeclarations: {}  Unknown: {unknown}  Awaiting review: {pending}  Documents: {}  Gaps: {}  Other files: {other}",
        manifest.digest,
        declarations.len(),
        documents.len(),
        gaps.len()
    )?;
    for row in declarations.iter().chain(&gaps) {
        writeln!(out, "{row}")?;
    }
    for row in &documents {
        writeln!(
            out,
            "{}@{} {} {}",
            row["repo"], row["version"], row["path"], row["sha256"]
        )?;
    }
    if let Some(path) = output {
        writeln!(out, "Draft: {}", path.display())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn respects_precedence_and_keeps_exceptions_together() {
        let parsed =
            expression("MIT OR BSD-3-Clause AND GPL-2.0-only WITH Classpath-exception-2.0")
                .unwrap();
        assert_eq!(parsed["operator"], "OR");
        assert_eq!(parsed["terms"][1]["operator"], "AND");
        assert_eq!(
            parsed["terms"][1]["terms"][1]["exception"],
            "Classpath-exception-2.0"
        );
        assert_eq!(
            expression("(MIT OR Apache-2.0) AND ISC").unwrap()["operator"],
            "AND"
        );
        for invalid in [
            "unknown",
            "MIT OR",
            "(ISC",
            "(MIT OR ISC) WITH LLVM-exception",
            "MIT AND OR BSD-3-Clause",
        ] {
            assert!(expression(invalid).is_none());
        }
    }
}
