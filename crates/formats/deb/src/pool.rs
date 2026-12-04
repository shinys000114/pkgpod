// SPDX-License-Identifier: AGPL-3.0-only

//! Package pool layout (`pool/<component>/<prefix>/<source>/<file>`).
//!
//! The directory rule follows aptly (`deb/package.go`, `PoolDirectory`):
//! `lib*` sources use the first four characters as prefix, others the first.
//! A hosted repository may put each package one directory further, named
//! by its sha256 ([`Layout::Digest`]).

use crate::Error;
use crate::deb::DebInfo;

/// `pool/<component>/<prefix>/<source>`, relative to the publish root.
pub fn pool_dir(component: &str, source: &str) -> Result<String, Error> {
    if source.len() < 2 {
        return Err(Error::Format(format!(
            "source name {source:?} is too short for the pool layout"
        )));
    }
    if !source
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return Err(Error::Format(format!("invalid source name {source:?}")));
    }
    let prefix = if source.starts_with("lib") && source.len() > 3 {
        &source[..4]
    } else {
        &source[..1]
    };
    Ok(format!("pool/{component}/{prefix}/{source}"))
}

/// Pool path of a package, relative to the publish root.
pub fn pool_path(component: &str, deb: &DebInfo) -> Result<String, Error> {
    Ok(format!(
        "{}/{}",
        pool_dir(component, deb.source())?,
        deb.canonical_filename()
    ))
}

/// Where a hosted repository's pool puts a package, chosen when the
/// repository is made (its `pool_layout`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// `pool/<component>/<prefix>/<source>/<file>`, as Debian and aptly.
    Name,
    /// `pool/<component>/<prefix>/<source>/<sha256>/<file>`: the sha256
    /// of the package (a source package's of its `.dsc`), so one rebuilt
    /// under the same name gets another address, which no cache along
    /// the way holds with the old content.
    Digest,
}

impl Layout {
    /// The setting's values, the default first.
    pub const NAMES: [&'static str; 2] = ["name", "digest"];

    pub fn parse(s: &str) -> Option<Layout> {
        match s {
            "name" => Some(Layout::Name),
            "digest" => Some(Layout::Digest),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Layout::Name => "name",
            Layout::Digest => "digest",
        }
    }

    /// The directory of a package of `source` in `component` whose
    /// content (its `.dsc`'s, for a source package) has `sha256` (hex),
    /// relative to the publish root.
    pub fn dir(self, component: &str, source: &str, sha256: &str) -> Result<String, Error> {
        let dir = pool_dir(component, source)?;
        Ok(match self {
            Layout::Name => dir,
            Layout::Digest => format!("{dir}/{sha256}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deb_pool_layouts() {
        let sha = "ab".repeat(32);
        assert_eq!(
            Layout::Name.dir("main", "libfoo", &sha).unwrap(),
            "pool/main/libf/libfoo"
        );
        assert_eq!(
            Layout::Digest.dir("main", "hello", &sha).unwrap(),
            format!("pool/main/h/hello/{sha}")
        );
        for n in Layout::NAMES {
            assert_eq!(Layout::parse(n).unwrap().as_str(), n);
        }
        assert_eq!(Layout::parse("aptly"), None);
        assert!(Layout::Digest.dir("main", "x", &sha).is_err());
    }
}
