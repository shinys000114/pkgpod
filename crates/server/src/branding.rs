// SPDX-License-Identifier: AGPL-3.0-only
use super::{ApiResult, App, Json, Payload, Service, bad, body, distribution, internal};
use base64::{Engine, engine::general_purpose::STANDARD};
use pkgpod_model::{Appearance, Branding};

// Only inline PNG images. Never fetch a remote logo or accept active SVG markup.
fn png(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.len() > 87384 {
        return false;
    }
    let Ok(b) = STANDARD.decode(s) else {
        return false;
    };
    (45..=65536).contains(&b.len())
        && b.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        && b[16..24]
            .as_chunks::<4>()
            .0
            .iter()
            .all(|n| (1..=512).contains(&u32::from_be_bytes(*n)))
        && b.ends_with(b"\0\0\0\0IEND\xaeB`\x82")
        && !b.windows(4).any(|s| s == b"acTL")
}

fn valid(b: &Branding) -> bool {
    !b.name.trim().is_empty()
        && b.name == b.name.trim()
        && (b.show_name || !b.logo.is_empty())
        && [
            (&b.name, 64),
            (&b.description, 180),
            (&b.environment, 32),
            (&b.login_message, 300),
            (&b.footer, 300),
        ]
        .iter()
        .all(|(text, max)| text.chars().count() <= *max && !text.chars().any(char::is_control))
        && b.color.len() == 7
        && b.color.starts_with('#')
        && b.color[1..].bytes().all(|c| c.is_ascii_hexdigit())
        && matches!(b.mode.as_str(), "auto" | "light" | "dark" | "contrast")
        && matches!(b.density.as_str(), "standard" | "comfortable" | "compact")
        && png(&b.logo)
        && png(&b.dark_logo)
        && png(&b.favicon)
}

pub(super) async fn get(s: Service) -> ApiResult<Json<Branding>> {
    distribution::admin(&s).await?;
    s.query(|db| db.public_branding()).await.map(Json)
}
pub(super) async fn save(s: Service, payload: Payload<Branding>) -> ApiResult<Json<Branding>> {
    distribution::admin(&s).await?;
    let input = body(payload)?;
    if !valid(&input) {
        return Err(bad(
            "Check the instance name, display preferences and PNG limits",
        ));
    }
    s.query(move |db| db.set_branding(input)).await.map(Json)
}

pub(super) async fn current(app: &App) -> ApiResult<Branding> {
    let db = app.database.clone();
    let b = tokio::task::spawn_blocking(move || db.public_branding())
        .await
        .map_err(internal)??;
    Ok(if valid(&b) { b } else { Branding::default() })
}

pub(super) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(super) fn icon(b: &Branding) -> String {
    if b.favicon.is_empty() {
        return String::new();
    }
    format!(
        "<link rel=icon type=image/png href='data:image/png;base64,{}'>",
        b.favicon
    )
}
