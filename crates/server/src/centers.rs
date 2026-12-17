// SPDX-License-Identifier: AGPL-3.0-only
//! Public pages render selected release fields, never a project or its spec.
use super::{ApiResult, App, Json, Path, Payload, Service, bad, body, distribution, internal, m};
use axum::{
    extract::State,
    http::{HeaderMap, header, uri::Authority},
    response::{Html, IntoResponse, Response},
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
    let brand = s.query(|db| db.public_branding()).await?;
    Ok(render(listing, s.scheme, &brand))
}

pub(super) async fn root(
    State(app): State<App>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> ApiResult<Response> {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| bad("Expected a host"))?;
    let host = host.to_ascii_lowercase();
    if let Some(page) = public(&app, &host, "").await? {
        return Ok(page.into_response());
    }
    match directory(&app, &headers, &uri, &host, "").await? {
        Some(page) => Ok(page.into_response()),
        None if wants_html(&headers) => Ok(unavailable(&headers)),
        None => Err(Error::NotFound.into()),
    }
}

pub(super) fn unavailable(headers: &HeaderMap) -> Response {
    let ko = korean(headers);
    let (lang, title, hint) = if ko {
        (
            "ko",
            "배포 주소를 열 수 없습니다",
            "주소를 확인하세요. 디렉터리 탐색이 꺼져 있어도 전체 파일 주소나 설치 명령은 동작할 수 있습니다. 배포 담당자에게 설치 안내를 요청하세요.",
        )
    } else {
        (
            "en",
            "Distribution unavailable",
            "Check the address. Direct file links and install commands may work even when browsing is disabled. Ask the publisher for installation instructions.",
        )
    };
    let style = include_str!("directory.css");
    (axum::http::StatusCode::NOT_FOUND, Html(format!("<!doctype html><html lang='{lang}'><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>404 · {title}</title><style>{style}</style><main><small>404</small><h1>{title}</h1><p>{hint}</p></main></html>"))).into_response()
}

pub(super) async fn public(app: &App, host: &str, mount: &str) -> ApiResult<Option<Html<String>>> {
    let (db, host, mount) = (app.database.clone(), host.to_owned(), mount.to_owned());
    let page = tokio::task::spawn_blocking(move || db.public_center(&host, &mount))
        .await
        .map_err(internal)??;
    let Some(page) = page else { return Ok(None) };
    Ok(Some(render(
        page,
        app.scheme,
        &super::branding::current(app).await?,
    )))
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

fn render(page: m::CenterListing, scheme: &str, brand: &m::Branding) -> Html<String> {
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
        before
            .replace("pkgpod /", &format!("{} /", escape(&brand.name)))
            .replace("<!-- TITLE -->", &title),
        cards,
        after.replace(
            "/* LANGUAGE */",
            include_str!("../../../console/language.js")
        )
    ))
}

// Only HTML navigations opt in. Exact objects and native indexes win first.
fn korean(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("ko"))
}

pub(super) fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',').any(|part| {
                let mut parts = part.split(';');
                parts
                    .next()
                    .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
                    && !parts.any(|p| {
                        p.trim()
                            .strip_prefix("q=")
                            .is_some_and(|n| n.parse::<f32>().unwrap_or(0.) <= 0.)
                    })
            })
        })
}

pub(super) async fn directory(
    app: &App,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
    host: &str,
    path: &str,
) -> ApiResult<Option<Html<String>>> {
    if !wants_html(headers) {
        return Ok(None);
    }
    let after = form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
        .find(|(key, _)| key == "after")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    let db = app.database.clone();
    let (authority, dir) = (host.to_owned(), path.to_owned());
    let listing =
        tokio::task::spawn_blocking(move || db.public_directory(&authority, &dir, &after))
            .await
            .map_err(internal)?;
    let listing = match listing {
        Ok(page) => page,
        Err(Error::NotFound) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let ko = korean(headers);
    let (lang, label, name, size, next) = if ko {
        ("ko", "배포 파일", "이름", "크기", "다음")
    } else {
        ("en", "Published files", "Name", "Size", "Next")
    };
    let dir = path.trim_end_matches('/');
    let url = |value: &str| {
        value
            .split('/')
            .map(|c| utf8_percent_encode(c, NON_ALPHANUMERIC).to_string())
            .collect::<Vec<_>>()
            .join("/")
    };
    let base = if dir.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}/", url(dir))
    };
    let brand = super::branding::current(app).await?;
    let icon = super::branding::icon(&brand);
    let site = escape(&brand.name);
    let style = include_str!("directory.css");
    // Build links relative to the requested alias, stopping at the public mount.
    let (filter, sort, largest, root) = if ko {
        ("이 페이지에서 검색", "정렬", "큰 파일순", "처음")
    } else {
        ("Search this page", "Sort", "Largest first", "Root")
    };
    let mut crumbs = String::new();
    if !listing.directory.is_empty()
        && let Some(start) = dir.strip_suffix(&listing.directory)
    {
        let mut path = start.to_owned();
        let _ = write!(
            crumbs,
            "<nav aria-label='{label}'><a href='/{}'>{root}</a>",
            url(start)
        );
        for component in listing.directory.split('/') {
            path.push_str(component);
            path.push('/');
            let _ = write!(
                crumbs,
                " / <a href='/{}'><bdi>{}</bdi></a>",
                url(&path),
                escape(component)
            );
        }
        crumbs.push_str("</nav>");
    }
    let mut html = format!(
        "<!doctype html><html lang='{lang}'><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>{label} /{0} · {site}</title>{icon}<meta name=referrer content=no-referrer><style>{style}</style><body><main><small>{site} · {label}</small><h1>/{0}</h1>{crumbs}<form hidden><input type=search placeholder='{filter}' aria-label='{filter}'><select aria-label='{sort}'><option value=name>{name}</option><option value=size>{largest}</option></select><output aria-live=polite></output></form><table width='100%'><thead><tr><th align=left>{name}</th><th align=right>{size}</th><th>SHA-256</th></tr></thead><tbody>",
        escape(dir)
    );
    if !listing.directory.is_empty() {
        let parent = dir
            .rsplit_once('/')
            .map_or(String::new(), |(p, _)| format!("{}/", url(p)));
        let _ = write!(html, "<tr><td><a href='/{parent}'>../</a></td></tr>");
    }
    for entry in &listing.items {
        let _ = write!(
            html,
            "<tr data-size='{}'><td><a href='{base}{}'><bdi>{}</bdi></a></td>",
            entry.size,
            url(&entry.path),
            escape(&entry.path)
        );
        if entry.sha256.is_empty() {
            html.push_str("<td></td><td></td>");
        } else {
            let _ = write!(
                html,
                "<td align=right title='{} B'>{}</td><td align=center><code title='{}'>{}</code></td>",
                entry.size,
                display_size(entry.size),
                escape(&entry.sha256),
                escape(entry.sha256.get(..12).unwrap_or(""))
            );
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table>");
    if listing.more
        && let Some(last) = listing.items.last()
    {
        let _ = write!(
            html,
            "<p><a rel=next href='{base}?after={}'>{next} →</a></p>",
            utf8_percent_encode(&last.path, NON_ALPHANUMERIC)
        );
    }
    let _ = write!(
        html,
        "<footer>{}</footer></main><script>{}</script></body></html>",
        escape(&brand.footer),
        include_str!("directory.js")
    );
    Ok(Some(Html(html)))
}

fn display_size(size: u64) -> String {
    if size < 1024 {
        return format!("{size} B");
    }
    let mut value = size as f64;
    for suffix in ["KiB", "MiB", "GiB", "TiB", "PiB"] {
        value /= 1024.;
        if value < 1024. {
            return format!("{value:.1} {suffix}");
        }
    }
    format!("{size} B")
}
