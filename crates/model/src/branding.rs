// SPDX-License-Identifier: AGPL-3.0-only
//! Every property is intended for public display. Never store credentials here.
use super::Result;
use serde::{Deserialize, Serialize};

record!(Branding {
    revision: u64,
    name: String,
    description: String,
    environment: String,
    login_message: String,
    footer: String,
    color: String,
    mode: String,
    density: String,
    logo: String,
    dark_logo: String,
    favicon: String,
    show_name: bool,
});

impl Default for Branding {
    fn default() -> Self {
        Self {
            revision: 0,
            name: "pkgpod".into(),
            description: String::new(),
            environment: String::new(),
            login_message: String::new(),
            footer: String::new(),
            color: "#007466".into(),
            mode: "auto".into(),
            density: "standard".into(),
            logo: String::new(),
            dark_logo: String::new(),
            favicon: String::new(),
            show_name: true,
        }
    }
}

pub trait Appearance {
    fn public_branding(&self) -> Result<Branding>;
    fn set_branding(&self, input: Branding) -> Result<Branding>;
}
