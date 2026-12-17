// SPDX-License-Identifier: AGPL-3.0-only
//! Public pages render selected release fields, never a project or its spec.
use super::{ApiResult, App, Json, Path, Payload, Service, bad, body, distribution, internal, m};
use axum::{
    extract::State,
    http::{HeaderMap, header, uri::Authority},
    response::Html,
};
use m::{Centers, Error};
use percent_encoding::{AsciiSet, CONTROLS, NON_ALPHANUMERIC, utf8_percent_encode};
use std::fmt::Write;

pub(super) async fn list(s: Service) -> ApiResult<Json<Vec<m::CenterPage>>> {
    s.query(|db| db.centers()).await.map(Json)
}

pub(super) async fn save(
    State(app): State<App>,
    s: Service,
    input: Payload<m::CenterPage>,
) -> ApiResult<Json<m::CenterPage>> {
    let p = body(input)?;
    if p.visibility == "public" {
        let host = p
            .host
            .parse::<Authority>()
            .map_err(|_| bad("Specify the public host and optional port"))?;
        if host.host().is_empty()
            || !p
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"[]:.-".contains(&b))
            || (p.host != host.host() && host.port_u16().is_none())
            || host.port_u16() == Some(0)
        {
            return Err(bad("Invalid download host"));
        }
        if p.mount.is_empty() && app.startup.report.distribution.is_none() {
            return Err(bad(
                "The host root requires a separate distribution listener. Choose downloads instead.",
            ));
        }
    }
    s.query(move |db| db.center_save(&p)).await.map(Json)
}

pub(super) async fn private_page(s: Service, Path(id): Path<String>) -> ApiResult<Html<String>> {
    let listing = s.query(move |db| db.internal_center(&id)).await?;
    Ok(render(listing, s.scheme))
}

pub(super) async fn root(State(app): State<App>, headers: HeaderMap) -> ApiResult<Html<String>> {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| bad("Expected a host"))?;
    public(&app, &host.to_ascii_lowercase(), "")
        .await?
        .ok_or_else(|| Error::NotFound.into())
}

pub(super) async fn public(app: &App, host: &str, mount: &str) -> ApiResult<Option<Html<String>>> {
    let (db, host, mount) = (app.database.clone(), host.to_owned(), mount.to_owned());
    let page = tokio::task::spawn_blocking(move || db.public_center(&host, &mount))
        .await
        .map_err(internal)??;
    Ok(page.map(|p| render(p, app.scheme)))
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const URL_PATH: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'?')
    .add(b'<')
    .add(b'>')
    .add(b'`');

fn render(page: m::CenterListing, scheme: &str) -> Html<String> {
    let title = escape(&page.title);
    let mut cards = String::new();
    if page.items.is_empty() {
        cards.push_str("<p data-en='No public releases.'>현재 공개 중인 배포물이 없습니다.</p>");
    }
    for m::CenterResource {
        item,
        file,
        release,
        recommended,
    } in page.items
    {
        let (stage, english) = match item.stage.as_str() {
            "stable" => ("안정판", "Stable"),
            "preview" => ("사전 릴리스", "Preview"),
            "previous" => ("이전 버전", "Previous"),
            _ => ("철회됨", "Withdrawn"),
        };
        let platform = escape(&item.platform);
        let arch = escape(&item.architecture);
        let label = escape(&item.label);
        let format = escape(
            release
                .as_ref()
                .map_or("files", |r| r.config.format.as_str()),
        );
        write!(cards,r#"<article data-platform="{platform}" data-arch="{arch}" data-stage="{stage}" data-format="{format}"><div class="line"><span data-en="{english}">{stage}</span><b>{platform} · {arch}</b><span>{format}</span></div><h2>{label}</h2>"#).unwrap();
        if recommended {
            cards.push_str("<strong data-en='Recommended'>채널 추천</strong>");
        }
        if !item.notes.is_empty() {
            write!(cards, "<p>{}</p>", escape(&item.notes)).unwrap();
        }
        if item.stage == "withdrawn" {
            cards.push_str("<p data-en='Release withdrawn. Choose another version.'>배포가 철회되었습니다. 다른 버전을 선택하세요.</p></article>");
            continue;
        }
        if let Some(file) = file {
            let path = if let Some(d) = &release {
                format!(
                    "{scheme}://{}/{}",
                    d.config.host,
                    utf8_percent_encode(&file.path, URL_PATH)
                )
            } else {
                format!(
                    "/api/v1/repos/{}/download?version={}&path={}",
                    item.repo,
                    item.version,
                    utf8_percent_encode(&file.path, NON_ALPHANUMERIC)
                )
            };
            let name = file.path.rsplit('/').next().unwrap_or_default();
            write!(cards,r#"<a class="get" data-bytes="{}" href="{}" download="{}">{} 받기 · {} B</a><div class="verify"><b>SHA-256</b><code>{}</code><button type="button" data-en='Copy hash'>해시 복사</button></div>"#,
                file.size,escape(&path),escape(name),escape(name),file.size,escape(&file.sha256)).unwrap();
        }
        if let Some(mut d) = release {
            if !d.fingerprint.is_empty() {
                write!(
                    cards,
                    "<p><span data-en='Signing fingerprint'>서명 지문</span> <code>{}</code></p>",
                    escape(&d.fingerprint)
                )
                .unwrap();
            }
            if d.config.format != "files" {
                // Installation helpers may use a local identifier. Use the
                // public page alias except for the OCI wire namespace.
                if d.config.format != "oci" {
                    d.repo = "downloads".into();
                }
                let guide = distribution::guide::generate(d, scheme);
                let commands = escape(&guide.commands.join("\n"));
                write!(cards,r#"<details><summary data-en='Installation'>설치 안내</summary><pre><code>{commands}</code></pre><button type="button" data-en='Copy installation commands'>설치 명령 복사</button></details>"#).unwrap();
            }
        }
        cards.push_str("</article>");
    }
    let (before, after) = include_str!("../../../console/center.html")
        .split_once("<!-- ITEMS -->")
        .expect("center template");
    Html(format!(
        "{}{}{}",
        before.replace("<!-- TITLE -->", &title),
        cards,
        after.replace(
            "/* LANGUAGE */",
            include_str!("../../../console/language.js")
        )
    ))
}
