// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): the upstreams a mirror or a proxy may be made of
//! (`pkgpod repo preset list`, `GET /api/v1/presets`); `pkgpod repo
//! create NAME --preset P` makes one ([`create_body`]).

use clap::Subcommand;
use serde_json::{Value, json};

use super::{Ctx, s, table};
use crate::client::CliError;

/// `pkgpod repo preset`.
#[derive(Subcommand)]
pub(crate) enum PresetCmd {
    /// The presets: each one's name, format, kind and what it fetches
    /// from (pkgpod repo create NAME --preset P makes one).
    List,
}

/// What a preset fetches from: a mirror's source, a proxy's upstream.
fn address(p: &Value) -> String {
    let st = &p["settings"];
    s(match p["kind"].as_str() {
        Some("mirror") => &st["source"],
        _ => &st["upstream"],
    })
}

/// `pkgpod repo preset`.
pub(super) fn run(x: &Ctx, cmd: PresetCmd) -> Result<(), CliError> {
    match cmd {
        PresetCmd::List => {
            let v = x.c.get("/api/v1/presets")?;
            x.rows("", |p| s(&p["name"])).print(&v, |v| {
                let mut rows = vec![vec![
                    "NAME".into(),
                    "FORMAT".into(),
                    "KIND".into(),
                    "TITLE".into(),
                    "FROM".into(),
                ]];
                for p in v.as_array().into_iter().flatten() {
                    rows.push(vec![
                        s(&p["name"]),
                        s(&p["format"]),
                        s(&p["kind"]),
                        s(&p["title"]),
                        address(p),
                    ]);
                }
                table(rows);
            });
        }
    }
    Ok(())
}

/// The body that creates repository `name`: of `preset` if given (its
/// format and kind where not given, its settings under `settings`),
/// else of `format` and `kind` (deb and hosted where not given).
pub(super) fn create_body(
    name: &str,
    format: Option<String>,
    kind: Option<String>,
    storage: Option<String>,
    settings: Value,
    preset: Option<String>,
) -> Value {
    let mut body = json!({"name": name, "storage": storage, "settings": settings});
    match preset {
        Some(p) => {
            body["preset"] = json!(p);
            if let Some(f) = format {
                body["format"] = json!(f);
            }
            if let Some(k) = kind {
                body["kind"] = json!(k);
            }
        }
        None => {
            body["format"] = json!(format.unwrap_or_else(|| "deb".into()));
            body["kind"] = json!(kind.unwrap_or_else(|| "hosted".into()));
        }
    }
    body
}
