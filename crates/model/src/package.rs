// SPDX-License-Identifier: AGPL-3.0-only
//! Package selectors use the same directory grants as Files. The final
//! marker distinguishes an image or group from its nested descendants.

use crate::{Error, Result, valid_path};

/// One component of a lower-case OCI repository/image name.
pub fn valid_oci_component(value: &str) -> bool {
    let is_word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let mut bytes = value.bytes().peekable();
    if !bytes.next().is_some_and(is_word) {
        return false;
    }
    while let Some(b) = bytes.next() {
        match b {
            b'_' => {
                bytes.next_if_eq(&b'_');
            }
            b'-' => while bytes.next_if_eq(&b'-').is_some() {},
            b'.' => (),
            c if is_word(c) => continue,
            _ => return false,
        }
        if !bytes.next().is_some_and(is_word) {
            return false;
        }
    }
    true
}

fn npm_component(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with(['.', '_'])
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-~".contains(&b))
}

pub fn valid_npm_name(selector: &str) -> bool {
    if selector.len() > 214 {
        return false;
    }
    match selector.strip_prefix('@') {
        Some(scoped) => match scoped.split_once('/') {
            Some((scope, name)) => npm_component(scope) && npm_component(name),
            None => false,
        },
        None => selector != "-" && npm_component(selector),
    }
}

/// Return the directory stored in a PathGrant. Grant an entire npm scope
/// with @scope or a single package with @scope/name or name.
pub fn package_prefix(format: &str, selector: &str) -> Result<String> {
    let prefix = match format {
        "oci" => {
            // Reserve at least one byte for the repository and one for '/'.
            if selector.len() > 253 || !selector.split('/').all(valid_oci_component) {
                return Err(Error::Invalid(
                    "expected a lower-case OCI image name without repository, tag or digest".into(),
                ));
            }
            format!("oci/{selector}/@")
        }
        "npm" => {
            let scope =
                selector.len() <= 214 && selector.strip_prefix('@').is_some_and(npm_component);
            if !scope && !valid_npm_name(selector) {
                return Err(Error::Invalid(
                    "expected a lower-case npm @scope, @scope/package or package of at most 214 bytes".into(),
                ));
            }
            format!("private/npm/{selector}")
        }
        "maven" => {
            if !selector.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            }) {
                return Err(Error::Invalid(
                    "expected a dot-separated Maven groupId".into(),
                ));
            }
            format!("private/maven/{}/@", selector.replace('.', "/"))
        }
        _ => return Err(Error::Invalid("expected oci, npm or maven".into())),
    };
    if prefix.len() > 4094 || !valid_path(&prefix) {
        return Err(Error::Invalid(
            "package directory exceeds the Files path limits".into(),
        ));
    }
    Ok(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_selectors_map_to_storage_directories() {
        for (format, selector, prefix) in [
            ("oci", "tools/base", "oci/tools/base/@"),
            ("oci", "app__v1/foo--bar.c", "oci/app__v1/foo--bar.c/@"),
            ("npm", "@acme", "private/npm/@acme"),
            ("npm", "@acme/widget", "private/npm/@acme/widget"),
            ("npm", "widget", "private/npm/widget"),
            ("npm", "~widget", "private/npm/~widget"),
            ("maven", "com.example", "private/maven/com/example/@"),
            (
                "maven",
                "org.pkg_1.test-lib",
                "private/maven/org/pkg_1/test-lib/@",
            ),
        ] {
            assert_eq!(package_prefix(format, selector).unwrap(), prefix);
        }
    }

    #[test]
    fn selectors_use_native_identifier_syntax() {
        for (format, selector) in [
            ("oci", "Tools/base"),
            ("oci", "tools/base:latest"),
            ("oci", "tools/.base"),
            ("oci", "tools/base/"),
            ("npm", "@"),
            ("npm", "-"),
            ("npm", "@acme/"),
            ("npm", "acme/widget"),
            ("npm", "widget@1.0"),
            ("npm", "@acme/Widget"),
            ("maven", "com/example"),
            ("maven", "com..example"),
            ("maven", "com.example:widget"),
            ("files", "reports"),
        ] {
            assert!(
                package_prefix(format, selector).is_err(),
                "{format} {selector}"
            );
        }
        assert!(package_prefix("npm", &"a".repeat(214)).is_ok());
        assert!(package_prefix("npm", &"a".repeat(215)).is_err());
        assert!(package_prefix("maven", &"a".repeat(256)).is_err());
        assert!(package_prefix("oci", &"a".repeat(254)).is_err());
    }
}
