// SPDX-License-Identifier: AGPL-3.0-only

//! Lane k (P12a): how the server presents itself (Server › Branding):
//! its name (`brand_name`, in the console's top bar and its tabs'
//! titles), an accent colour (`brand_accent`, one of [`ACCENTS`], each
//! a light and a dark shade that read clearly on buttons and as links)
//! and a small logo (`brand_logo`: an SVG or a PNG of at most
//! [`LOGO_MAX`] bytes, stored in the settings table as
//! `<version>;<kind>;<base64>`, the version the first 12 hex digits of
//! its sha256). The console, public repository pages and host pages
//! show them; the logo is served to anyone at `/ui/logo` of the console
//! and at [`SERVED`] of every serving host, as an image whose scripts
//! never run ([`answer`]).

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use pkgpod_base::db::Db;
use serde_json::{Value, json};

use crate::auth::Caller;
use crate::ops::settings::{Kind, Setting};
use crate::{App, Error, Result};

/// The accent colours, blue (pkgpod's own) first; each but blue is a
/// class on the root element (`acc-<name>`) that the console's and the
/// public pages' stylesheets give its two shades.
pub const ACCENTS: [&str; 8] = [
    "blue", "teal", "green", "purple", "magenta", "orange", "brown", "graphite",
];

/// Each accent's light and dark shade, as the stylesheets have them
/// (a test holds them to the stylesheets and to their contrast).
pub const SHADES: [(&str, &str, &str); 8] = [
    ("blue", "#2457c5", "#5b8ff9"),
    ("teal", "#0b6e7f", "#3bc9db"),
    ("green", "#23753a", "#51cf66"),
    ("purple", "#6741d9", "#9775fa"),
    ("magenta", "#a61e4d", "#f06595"),
    ("orange", "#b5400a", "#ff922b"),
    ("brown", "#7c5420", "#d9a066"),
    ("graphite", "#3d4a5c", "#a5b4c8"),
];

/// The most bytes a logo may have.
pub const LOGO_MAX: usize = 64 * 1024;

/// Where every serving host answers the logo, beside the badges.
pub const SERVED: [&str; 3] = [".well-known", "pkgpod", "logo"];

/// The most characters of a server's name.
const NAME_MAX: usize = 40;

/// The name when none is set.
pub const DEFAULT_NAME: &str = "pkgpod";

pub static BRAND_NAME: Setting = Setting {
    name: "brand_name",
    kind: Kind::Text(check_name),
    api: true,
    dump: true,
    deprecated: None,
    about: "The server's name in the console's top bar and its pages' titles, and on public repository pages and host pages without a title of their own (at most 40 characters; default: pkgpod).",
};

pub static BRAND_ACCENT: Setting = Setting {
    name: "brand_accent",
    kind: Kind::Text(check_accent),
    api: true,
    dump: true,
    deprecated: None,
    about: "The accent colour of the console, public repository pages and host pages: blue (the default), teal, green, purple, magenta, orange, brown or graphite; each has a light and a dark shade.",
};

pub static BRAND_LOGO: Setting = Setting {
    name: "brand_logo",
    kind: Kind::Text(check_stored_logo),
    api: false,
    dump: true,
    deprecated: None,
    about: "The logo beside the server's name (PUT /api/v1/settings/logo): an SVG or a PNG of at most 64 KiB.",
};

/// A value of `brand_name`: trimmed, at most [`NAME_MAX`] characters,
/// none of them a control character.
fn check_name(v: &str) -> Result<String> {
    let v = v.trim();
    if v.chars().count() > NAME_MAX {
        return Err(Error::Invalid(format!(
            "brand_name: at most {NAME_MAX} characters ({} given)",
            v.chars().count()
        )));
    }
    if v.chars().any(char::is_control) {
        return Err(Error::Invalid(
            "brand_name: one line, without control characters".into(),
        ));
    }
    Ok(v.to_string())
}

/// A value of `brand_accent`: one of [`ACCENTS`].
fn check_accent(v: &str) -> Result<String> {
    let v = v.trim().to_ascii_lowercase();
    match ACCENTS.contains(&v.as_str()) {
        true => Ok(v),
        false => Err(Error::Invalid(format!(
            "brand_accent {v:?}: one of {}",
            ACCENTS.join(", ")
        ))),
    }
}

/// What a logo is, by its first bytes: `png` or `svg`; else why not.
pub fn logo_kind(b: &[u8]) -> Result<&'static str> {
    if b.is_empty() {
        return Err(Error::Invalid("the logo is empty".into()));
    }
    if b.len() > LOGO_MAX {
        return Err(Error::Invalid(format!(
            "the logo is {} KiB: at most {} KiB",
            b.len().div_ceil(1024),
            LOGO_MAX / 1024
        )));
    }
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Ok("png");
    }
    let Ok(text) = std::str::from_utf8(b) else {
        return Err(Error::Invalid("the logo is to be an SVG or a PNG".into()));
    };
    let lower = text.to_ascii_lowercase();
    // No document type: no entities to expand.
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err(Error::Invalid(
            "the SVG has a document type: save it without one".into(),
        ));
    }
    match lower.contains("<svg") {
        true => Ok("svg"),
        false => Err(Error::Invalid("the logo is to be an SVG or a PNG".into())),
    }
}

/// The logo `b` as `brand_logo` stores it.
pub fn stored_of(b: &[u8]) -> Result<String> {
    let kind = logo_kind(b)?;
    let v = pkgpod_base::Digest::of(b).hex();
    let data = base64::engine::general_purpose::STANDARD.encode(b);
    Ok(format!("{};{kind};{data}", &v[..12]))
}

/// A stored logo, read again: its version, kind and bytes.
fn parse_stored(v: &str) -> Option<(&str, &'static str, Vec<u8>)> {
    let mut it = v.splitn(3, ';');
    let (ver, _, data) = (it.next()?, it.next()?, it.next()?);
    let b = base64::engine::general_purpose::STANDARD
        .decode(data.trim())
        .ok()?;
    let kind = logo_kind(&b).ok()?;
    (pkgpod_base::Digest::of(&b).hex()[..12] == *ver).then_some((ver, kind, b))
}

/// A value of `brand_logo` as stored (a dump's, read again).
fn check_stored_logo(v: &str) -> Result<String> {
    match parse_stored(v.trim()) {
        Some(_) => Ok(v.trim().to_string()),
        None => Err(Error::Invalid(
            "brand_logo: not a logo as this build stores one".into(),
        )),
    }
}

/// How the server presents itself, as its settings say.
#[derive(Clone, Debug, PartialEq)]
pub struct Brand {
    /// Its name ([`DEFAULT_NAME`] when none is set).
    pub name: String,
    /// Whether a name is set.
    pub named: bool,
    /// Its accent, None for blue.
    pub accent: Option<&'static str>,
    /// Its logo's version, None for none.
    pub logo: Option<String>,
}

impl Default for Brand {
    fn default() -> Brand {
        Brand {
            name: DEFAULT_NAME.into(),
            named: false,
            accent: None,
            logo: None,
        }
    }
}

impl Brand {
    /// The brand as stored, in one read (of the logo, its version
    /// alone). Blocking.
    pub fn read(db: &Db) -> Brand {
        let rows: Vec<(String, String)> = db
            .read(|c| {
                let mut st = c.prepare_cached(
                    "SELECT name, CASE name WHEN 'brand_logo' THEN substr(value, 1, 16) \
                     ELSE value END FROM settings \
                     WHERE name IN ('brand_name', 'brand_accent', 'brand_logo')",
                )?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap_or_default();
        let mut b = Brand::default();
        for (k, v) in rows {
            match k.as_str() {
                "brand_name" if !v.trim().is_empty() => {
                    b.name = v.trim().to_string();
                    b.named = true;
                }
                "brand_accent" => {
                    b.accent = ACCENTS
                        .iter()
                        .copied()
                        .find(|a| *a == v.trim() && *a != "blue");
                }
                "brand_logo" => {
                    b.logo = v
                        .split(';')
                        .next()
                        .filter(|v| v.len() == 12)
                        .map(String::from);
                }
                _ => {}
            }
        }
        b
    }

    /// The root element's class of its accent: `acc-<name>`, "" for
    /// blue.
    pub fn class(&self) -> String {
        self.accent.map(|a| format!("acc-{a}")).unwrap_or_default()
    }
}

/// The logo stored: its kind and bytes. Blocking.
pub fn logo(db: &Db) -> Option<(&'static str, Vec<u8>)> {
    let v = crate::auth::keys::get_setting(db, BRAND_LOGO.name).ok()??;
    parse_stored(&v).map(|(_, kind, b)| (kind, b))
}

/// pkgpod's own mark, where no logo is set: the square of its accent.
const MARK: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 22 22\">\
                    <rect width=\"22\" height=\"22\" rx=\"6\" fill=\"#2457c5\"/></svg>\n";

/// The logo, to anyone (pkgpod's own mark where none is set): an image
/// whose scripts never run, kept a year where `asked` names its
/// version (`?v=`), else read again each time.
pub async fn answer(app: &std::sync::Arc<App>, asked: Option<&str>) -> Response {
    let app2 = app.clone();
    let got = pkgpod_proto::client::spawn_blocking(move || logo(&app2.db))
        .await
        .ok()
        .flatten();
    let (kind, body, version) = match got {
        Some((kind, b)) => {
            let v = pkgpod_base::Digest::of(&b).hex()[..12].to_string();
            (kind, b, Some(v))
        }
        None => ("svg", MARK.as_bytes().to_vec(), None),
    };
    let ty = match kind {
        "png" => "image/png",
        _ => "image/svg+xml",
    };
    let cache = match (version.as_deref(), asked) {
        (Some(v), Some(a)) if v == a => "public, max-age=31536000, immutable",
        _ => "no-cache",
    };
    let mut r = (StatusCode::OK, body).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ty));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; sandbox"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("inline"),
    );
    r
}

/// What `?v=` a query asks for.
pub fn asked_version(query: Option<&str>) -> Option<&str> {
    query?.split('&').find_map(|kv| kv.strip_prefix("v="))
}

/// The logo set to `b` by `c` (a server admin), audited (its version,
/// kind and size, not its bytes): what the API answers. Blocking.
pub fn set_logo(app: &App, c: &Caller, b: &[u8]) -> Result<Value> {
    app.require_admin(c)?;
    let stored = stored_of(b)?;
    let kind = logo_kind(b)?;
    app.db.write(|tx| {
        crate::auth::keys::set_setting_in(tx, BRAND_LOGO.name, Some(&stored))?;
        Ok::<_, rusqlite::Error>(())
    })?;
    let version = &stored[..12];
    app.auth.audit(
        c.name(),
        "settings",
        "",
        &format!("brand_logo={version} ({kind}, {} bytes)", b.len()),
    );
    Ok(json!({"logo": {"version": version, "kind": kind, "bytes": b.len()}}))
}

/// The logo removed by `c` (a server admin), audited. Blocking.
pub fn remove_logo(app: &App, c: &Caller) -> Result<Value> {
    app.require_admin(c)?;
    let had = crate::auth::keys::get_setting(&app.db, BRAND_LOGO.name)?.is_some();
    if had {
        app.db.write(|tx| {
            crate::auth::keys::set_setting_in(tx, BRAND_LOGO.name, None)?;
            Ok::<_, rusqlite::Error>(())
        })?;
        app.auth
            .audit(c.name(), "settings", "", &BRAND_LOGO.detail(None));
    }
    Ok(json!({"logo": null}))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WCAG's relative luminance of `#rrggbb`.
    fn lum(hex: &str) -> f64 {
        let h = hex.trim_start_matches('#');
        let c = |i: usize| {
            let v = u8::from_str_radix(&h[i..i + 2], 16).unwrap() as f64 / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * c(0) + 0.7152 * c(2) + 0.0722 * c(4)
    }

    fn contrast(a: &str, b: &str) -> f64 {
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    /// Each accent reads clearly at 5.1:1 or more: the button's text on
    /// it, and it as a link on the pages' backgrounds, light and dark,
    /// in the console's colours and the public pages'.
    #[test]
    fn brand_accents_read_clearly() {
        // Light: the button's text, the paper and the page; dark the
        // same, as style.css and public.css have them.
        let light = ["#ffffff", "#ffffff", "#f5f6f8"];
        let dark = ["#0d1117", "#151b23", "#0d1117"];
        for (name, l, d) in SHADES {
            for (shade, against) in [(l, light), (d, dark)] {
                for bg in against {
                    let c = contrast(shade, bg);
                    assert!(c >= 5.1, "{name} {shade} on {bg}: {c:.2}");
                }
            }
        }
        assert_eq!(SHADES.map(|s| s.0), ACCENTS);
    }

    /// The stylesheets give each accent but blue its two shades, and
    /// have the colours the contrast is measured against.
    #[test]
    fn brand_stylesheets_have_the_shades() {
        let console = include_str!("../../assets/style.css");
        let public = include_str!("../../assets/public.css");
        for (name, l, d) in &SHADES[1..] {
            for css in [console, public] {
                let rules: Vec<&str> = css
                    .split('}')
                    .filter(|r| r.contains(&format!(".acc-{name}")))
                    .collect();
                assert!(
                    rules.iter().any(|r| r.contains(&format!("--accent: {l};"))),
                    "{name}: its light shade"
                );
                assert!(
                    rules.iter().any(|r| r.contains(&format!("--accent: {d};"))),
                    "{name}: its dark shade"
                );
            }
        }
        for want in [
            "--accent-fg: #ffffff;",
            "--paper: #ffffff;",
            "--bg: #f5f6f8;",
        ] {
            assert!(console.contains(want), "{want}");
        }
        for want in [
            "--accent-fg: #0d1117;",
            "--paper: #151b23;",
            "--bg: #0d1117;",
        ] {
            assert!(console.contains(want), "{want}");
        }
        for want in ["--surface: #fff;", "--bg: #f5f6f8;", "--surface: #151b23;"] {
            assert!(public.contains(want), "{want}");
        }
    }

    #[test]
    fn brand_names_and_accents_are_checked() {
        assert_eq!(check_name("  Team packages ").unwrap(), "Team packages");
        assert!(check_name(&"x".repeat(41)).is_err());
        assert!(check_name("two\nlines").is_err());
        assert_eq!(check_accent(" Teal").unwrap(), "teal");
        assert!(check_accent("red").is_err());
    }

    /// A logo is a PNG or an SVG without a document type, of at most
    /// 64 KiB; stored, it is read back as it was, with its version.
    #[test]
    fn brand_logos_are_checked_and_kept() {
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 4 4\"/>";
        assert_eq!(logo_kind(svg).unwrap(), "svg");
        assert_eq!(logo_kind(b"\x89PNG\r\n\x1a\nrest").unwrap(), "png");
        assert!(logo_kind(b"GIF89a").is_err());
        assert!(logo_kind(b"").is_err());
        assert!(logo_kind(b"<!DOCTYPE svg [<!ENTITY a \"b\">]><svg/>").is_err());
        let mut big = b"<svg>".to_vec();
        big.resize(LOGO_MAX + 1, b' ');
        assert!(logo_kind(&big).is_err());
        let stored = stored_of(svg).unwrap();
        let (ver, kind, b) = parse_stored(&stored).unwrap();
        assert_eq!((ver.len(), kind, b.as_slice()), (12, "svg", &svg[..]));
        assert!(check_stored_logo(&stored).is_ok());
        let wrong = format!("000000000000{}", &stored[12..]);
        assert!(check_stored_logo(&wrong).is_err());
    }
}
