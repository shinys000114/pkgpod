// SPDX-License-Identifier: AGPL-3.0-only
use crate::http::{Api, Error, Result};
use clap::Args;
use serde_json::{Value, json};

#[derive(Debug, Args)]
pub struct Doctor {
    #[arg(value_parser=["storage","security","distribution","repo","all"],default_value="all")]
    pub area: String,
    #[arg(required_if_eq("area", "repo"))]
    pub repo: Option<String>,
}
#[derive(Debug, Args, serde::Serialize, Default)]
pub struct Filter {
    #[arg(long)]
    pub repo: Option<String>,
    #[arg(long,conflicts_with_all=["team","anonymous"])]
    pub user: Option<String>,
    #[arg(long, conflicts_with = "anonymous")]
    pub team: Option<String>,
    #[arg(long)]
    pub path: Option<String>,
    #[arg(long, requires = "user")]
    pub remove_team: Option<String>,
    #[serde(skip)]
    #[arg(long)]
    pub anonymous: bool,
}

pub async fn report(api: &Api, view: &str, filter: &Filter) -> Result<Value> {
    let url = api.root.join("inspection").unwrap();
    api.read(api.client.get(url).query(&[("view", view)]).query(filter))
        .await
}
pub fn show(data: &Value, json: bool) -> Result<()> {
    if json {
        return crate::display::print_json(data);
    }
    println!("{}", serde_json::to_string_pretty(data).unwrap());
    Ok(())
}
pub async fn explain(api: &Api, filter: Filter, json: bool) -> Result<()> {
    if !(filter.anonymous || filter.user.is_some() || filter.team.is_some()) {
        return Err(Error::input("Choose --user, --team or --anonymous"));
    }
    let data = report(api, "access", &filter).await?;
    if json {
        return show(&data, true);
    }
    for row in data["repositories"].as_array().unwrap_or(&vec![]) {
        println!(
            "{}  public snapshot={}  admin={}",
            row["repo"], row["published"], data["administrator"]
        );
        println!(
            "  Files: read={} publish={} delete={}",
            row["current"]["read"], row["current"]["publish"], row["current"]["delete"]
        );
        println!("  Repository: {}", row["current"]["repository"]);
        for g in row["grants"].as_array().into_iter().flatten() {
            println!(
                "  {} {} → {}  {}",
                g["kind"],
                g["name"],
                g["role"],
                g["prefix"].as_str().unwrap_or("/")
            );
        }
        if filter.remove_team.is_some() {
            println!("  After removal: {}", row["after"]);
        }
    }
    if filter.user.is_some() {
        println!("Review these credentials: {}", data["tokens"]);
    }
    Ok(())
}

pub async fn doctor(api: &Api, cmd: Doctor, external: bool, json: bool) -> Result<()> {
    let mut data = report(
        api,
        if cmd.area == "storage" {
            "usage"
        } else {
            "health"
        },
        &Filter {
            repo: cmd.repo.clone(),
            ..Default::default()
        },
    )
    .await?;
    let mut checks = vec![];
    if cmd.area == "storage" || cmd.area == "all" {
        for (i, v) in data["volumes"].as_array().into_iter().flatten().enumerate() {
            let free = v["usable_bytes"].as_u64().unwrap_or(0);
            let total = v["total_bytes"].as_u64().unwrap_or(0);
            let state = if v["online"] != true || v["reserve_blocked"] == true || free == 0 {
                "error"
            } else if free < total / 5 {
                "warning"
            } else {
                "ok"
            };
            checks.push(
                json!({"status":state,"check":format!("Volume {i} · {free} writable bytes")}),
            );
        }
    }
    if cmd.area == "security" || cmd.area == "all" {
        let s = &data["security"];
        checks.push(json!({"status":if s["authentication"]==1{"ok"}else{"warning"},"check":"Account authentication"}));
        checks.push(json!({"status":if s["expiring_tokens"]==0{"ok"}else{"warning"},"check":format!("Tokens expiring in 7 days · {}",s["expiring_tokens"])}));
    }
    if matches!(cmd.area.as_str(), "distribution" | "all" | "repo") {
        let rows = data["repositories"]
            .as_array()
            .ok_or_else(|| Error::protocol("Missing repositories"))?;
        if cmd.repo.is_some() && rows.is_empty() {
            return Err(Error::input("Unknown repository"));
        }
        for row in rows {
            let name = row["name"].as_str().unwrap_or_default();
            let (state, detail) = if row["sync_error"] == 1 {
                ("error", "Sync failed")
            } else if row["version"].is_null() {
                ("info", "Private or unpublished")
            } else if row["format"] == "deb" && row["inrelease"] == 0 {
                ("warning", "No InRelease in generated files")
            } else if row["version"] != row["head"] {
                ("warning", "Public version differs from HEAD")
            } else {
                ("ok", "Published")
            };
            checks.push(json!({"status":state,"check":format!("{name} · {detail}")}));
            if external && row["version"].is_number() {
                probe(api, name, row, &mut checks).await?;
            }
        }
    }
    data["checks"] = Value::Array(checks);
    if json {
        return show(&data, true);
    }
    for c in data["checks"].as_array().unwrap() {
        println!(
            "{:8} {}",
            c["status"].as_str().unwrap(),
            c["check"].as_str().unwrap()
        );
    }
    if cmd.area == "storage" {
        show(&data, false)?;
    }
    Ok(())
}

// Explicit client-side probe. Never send management credentials or follow redirects.
async fn probe(api: &Api, name: &str, row: &Value, out: &mut Vec<Value>) -> Result<()> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(12))
        .build()?;
    let guide: pkgpod_model::InstallGuide =
        api.read(api.client.get(api.repo(name, "install")?)).await?;
    if guide.distribution.generation != row["generation"] {
        return Err(Error::conflict(
            "Public version changed. Run the check again.",
        ));
    }
    let mut base = reqwest::Url::parse(&format!(
        "https://{}/",
        row["host"].as_str().unwrap_or_default()
    ))
    .map_err(|_| Error::input("Invalid public host"))?;
    let mut segments = base.path_segments_mut().unwrap();
    for segment in row["prefix"]
        .as_str()
        .unwrap_or_default()
        .split('/')
        .filter(|s| !s.is_empty())
    {
        segments.push(segment);
    }
    segments.push("");
    drop(segments);
    let mut targets = Vec::new();
    if row["listing"] == 1 {
        targets.push((base.clone(), true));
    }
    if let Some(path) = row["index_path"].as_str() {
        let mut url = base;
        url.path_segments_mut()
            .unwrap()
            .pop_if_empty()
            .extend(path.split('/'));
        targets.push((url, false));
    }
    for key in guide.key_urls {
        if let Ok(url) = reqwest::Url::parse(&key) {
            targets.push((url, false))
        }
    }
    if targets.is_empty() {
        out.push(json!({"status":"info","check":"No public file or directory listing to probe"}));
    }
    for (url, listing) in targets.into_iter().take(10) {
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(Error::input("Expected a public HTTPS URL"));
        }
        let request = if listing {
            client
                .head(url.clone())
                .header(reqwest::header::ACCEPT, "text/html")
        } else {
            client.head(url.clone())
        };
        let (state, detail) = match request.send().await {
            Ok(r) => (
                if r.status().is_success() {
                    "ok"
                } else {
                    "warning"
                },
                r.status().to_string(),
            ),
            Err(e) => ("error", e.without_url().to_string()),
        };
        out.push(json!({"status":state,"check":format!("HEAD {url} · {detail}")}));
    }
    Ok(())
}
