// SPDX-License-Identifier: AGPL-3.0-only

//! Lane s (P11a): the upstreams a new mirror or proxy may start from,
//! in one table: the API lists them (`GET /api/v1/presets`), a
//! repository is made from one (`POST /api/v1/repos` with `preset`,
//! the settings it is sent winning over the preset's), and the
//! console's questions for a new repository offer the same ones by the
//! same names.
//!
//! Formats without a proxy or a mirror of a public upstream have none:
//! RubyGems and NuGet repositories are hosted ones alone.

use serde_json::{Value, json};

/// An upstream a repository may be made of.
pub struct Preset {
    /// Its name, which a repository made from it takes when it is given
    /// none.
    pub name: &'static str,
    /// What people call it.
    pub title: &'static str,
    pub format: &'static str,
    /// `mirror` or `proxy`.
    pub kind: &'static str,
    /// The settings it fills, as JSON (an object).
    settings: &'static str,
}

impl Preset {
    /// The settings it fills.
    pub fn settings(&self) -> Value {
        serde_json::from_str(self.settings).expect("a preset's settings are JSON")
    }

    /// As the API answers it.
    pub fn json(&self) -> Value {
        json!({
            "name": self.name,
            "title": self.title,
            "format": self.format,
            "kind": self.kind,
            "settings": self.settings(),
        })
    }

    /// The address it fetches from: a mirror's source, a proxy's
    /// upstream.
    pub fn address(&self) -> String {
        let s = self.settings();
        let k = if self.kind == "mirror" {
            "source"
        } else {
            "upstream"
        };
        s[k].as_str().unwrap_or_default().to_string()
    }

    /// Its list setting `k`, its items joined by ", " ("" for none).
    pub fn list(&self, k: &str) -> String {
        let s = self.settings();
        let items = s[k].as_array().into_iter().flatten();
        items
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Every preset, in the order they are offered.
pub const PRESETS: &[Preset] = &[
    Preset {
        name: "debian",
        title: "Debian",
        format: "deb",
        kind: "mirror",
        settings: r#"{"source": "http://deb.debian.org/debian/",
            "dists": ["trixie", "trixie-updates"], "components": ["main"],
            "architectures": ["amd64"]}"#,
    },
    Preset {
        name: "debian-security",
        title: "Debian security",
        format: "deb",
        kind: "mirror",
        settings: r#"{"source": "http://security.debian.org/debian-security/",
            "dists": ["trixie-security"], "components": ["main"],
            "architectures": ["amd64"]}"#,
    },
    Preset {
        name: "ubuntu",
        title: "Ubuntu",
        format: "deb",
        kind: "mirror",
        settings: r#"{"source": "http://archive.ubuntu.com/ubuntu/",
            "dists": ["noble", "noble-updates", "noble-security"],
            "components": ["main", "restricted", "universe", "multiverse"],
            "architectures": ["amd64"]}"#,
    },
    Preset {
        name: "ubuntu-ports",
        title: "Ubuntu ports",
        format: "deb",
        kind: "mirror",
        settings: r#"{"source": "http://ports.ubuntu.com/ubuntu-ports/",
            "dists": ["noble", "noble-updates", "noble-security"],
            "components": ["main", "restricted", "universe", "multiverse"],
            "architectures": ["arm64"]}"#,
    },
    Preset {
        name: "alpine",
        title: "Alpine",
        format: "apk",
        kind: "mirror",
        settings: r#"{"source": "https://dl-cdn.alpinelinux.org/alpine/",
            "branches": ["latest-stable"], "repos": ["main", "community"],
            "architectures": ["x86_64"]}"#,
    },
    Preset {
        name: "pypi",
        title: "pypi.org",
        format: "pypi",
        kind: "proxy",
        settings: r#"{"upstream": "https://pypi.org/simple/"}"#,
    },
    Preset {
        name: "npmjs",
        title: "registry.npmjs.org",
        format: "npm",
        kind: "proxy",
        settings: r#"{"upstream": "https://registry.npmjs.org/"}"#,
    },
    Preset {
        name: "crates-io",
        title: "crates.io",
        format: "cargo",
        kind: "proxy",
        settings: r#"{"upstream": "https://index.crates.io/"}"#,
    },
    Preset {
        name: "docker-hub",
        title: "Docker Hub",
        format: "oci",
        kind: "proxy",
        settings: r#"{"upstream": "docker.io"}"#,
    },
    Preset {
        name: "maven-central",
        title: "Maven Central",
        format: "maven",
        kind: "proxy",
        settings: r#"{"upstream": "https://repo1.maven.org/maven2/"}"#,
    },
    Preset {
        name: "golang",
        title: "proxy.golang.org",
        format: "go",
        kind: "proxy",
        settings: r#"{"upstream": "https://proxy.golang.org/"}"#,
    },
];

/// The preset named `name`.
pub fn find(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.name == name)
}

/// The presets of `format` and `kind`, in order.
pub fn of<'a>(format: &'a str, kind: &'a str) -> impl Iterator<Item = &'static Preset> + 'a {
    PRESETS
        .iter()
        .filter(move |p| p.format == format && p.kind == kind)
}

/// The names of every preset, for a refusal of one not there.
pub fn names() -> String {
    PRESETS
        .iter()
        .map(|p| p.name)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_engine::Kind;

    /// Each preset is of a format and kind this build has, its settings
    /// are taken by them as they are, its name is a repository's, and
    /// a proxy's upstream is its format's own default: what a proxy
    /// made without one fetches from.
    #[test]
    fn presets_are_taken_as_they_are() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let mut seen = std::collections::BTreeSet::new();
        for p in PRESETS {
            assert!(seen.insert(p.name), "{}: twice", p.name);
            pkgpod_engine::check_name("repository", p.name).unwrap();
            let f = app.engine.format(p.format).unwrap();
            let kind = Kind::parse(p.kind).unwrap();
            let s = p.settings();
            assert!(s.is_object(), "{}", p.name);
            let (read, _) = app
                .engine
                .read_settings(p.format, kind, &s)
                .unwrap_or_else(|e| panic!("{}: {e}", p.name));
            // As given; a proxy's upstream is kept in its normal form
            // (docker.io's registry's address), and is its format's own
            // default (below).
            for (k, v) in s
                .as_object()
                .unwrap()
                .iter()
                .filter(|(k, _)| *k != "upstream")
            {
                assert_eq!(&read[k], v, "{}: {k}", p.name);
            }
            match kind {
                Kind::Proxy => {
                    assert!(f.proxy(), "{}", p.name);
                    assert_eq!(p.address(), f.proxy_upstream(), "{}", p.name);
                }
                _ => assert!(f.kinds().contains(&kind), "{}", p.name),
            }
        }
        for want in [
            "debian",
            "debian-security",
            "ubuntu",
            "ubuntu-ports",
            "alpine",
            "pypi",
            "npmjs",
            "crates-io",
            "docker-hub",
            "maven-central",
            "golang",
        ] {
            assert!(find(want).is_some(), "{want}");
        }
        // No proxy, nor a mirror of a public upstream, of these.
        for f in ["gems", "nuget"] {
            let f = app.engine.format(f).unwrap();
            assert!(!f.proxy() && !f.kinds().contains(&Kind::Mirror));
        }
    }

    /// The console's words of a preset: its address and its lists.
    #[test]
    fn preset_address_and_lists() {
        let u = find("ubuntu").unwrap();
        assert_eq!(u.address(), "http://archive.ubuntu.com/ubuntu/");
        assert_eq!(u.list("dists"), "noble, noble-updates, noble-security");
        assert_eq!(u.list("upstream"), "");
        assert_eq!(find("pypi").unwrap().address(), "https://pypi.org/simple/");
        assert!(find("rubygems").is_none());
    }
}
