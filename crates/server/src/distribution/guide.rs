// SPDX-License-Identifier: AGPL-3.0-only
use super::{Distribution, DistributionInput, m};
use crate::error::{ApiResult, bad};
use axum::http::uri::Authority;

pub(crate) fn prefix(c: &DistributionInput) -> String {
    if c.prefix.is_empty() {
        String::new()
    } else {
        format!("{}/", c.prefix)
    }
}
pub(crate) fn key_paths(c: &DistributionInput) -> Vec<String> {
    c.key_paths().into_iter().map(|(path, _)| path).collect()
}

pub(crate) fn check_mount(path: &str) -> ApiResult<()> {
    if matches!(
        path,
        "app.js"
            | "navigation.js"
            | "identity.js"
            | "distribution.js"
            | "groups.js"
            | "oci.js"
            | "releases.js"
            | "merge.js"
            | "downloads.js"
            | "refs.js"
            | "passkeys.js"
            | "standards.js"
            | "trash.js"
            | "upload.js"
            | "sources.js"
            | "style.css"
            | "api/v1"
            | "v2"
            | "dav"
            | "_packages"
            | "mcp"
            | ".well-known/oauth-protected-resource/mcp"
            | ".well-known/oauth-protected-resource"
            | "metrics"
            | ".well-known/terraform.json"
    ) || path.starts_with("api/v1/")
        || path.starts_with("v2/")
        || path.starts_with("dav/")
        || path.starts_with("_packages/")
        || path.starts_with("s/")
    {
        return Err(bad("This path is reserved by a protocol or the console"));
    }
    Ok(())
}
fn label(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+._-".contains(&c))
}
pub(crate) fn validate(c: &DistributionInput) -> ApiResult<()> {
    c.validate_hosted_suites()?;
    validate_publication(c)
}

pub(crate) fn validate_publication(c: &DistributionInput) -> ApiResult<()> {
    c.validate_suites()?;
    if let Some(policy) = c.apt_policy.as_deref()
        && (c.format != "deb" || !matches!(policy, "automatic" | "manual" | "upgrades" | "inherit"))
    {
        return Err(bad(
            "Choose automatic, manual, upgrades or inherit for APT only",
        ));
    }
    c.validate_key_routes()?;
    for path in key_paths(c) {
        check_mount(&path)?;
    }
    for name in [c.host.as_str(), c.central_host()] {
        let host = name
            .parse::<Authority>()
            .map_err(|_| bad("Invalid host or port"))?;
        if host.host().is_empty()
            || name != name.to_ascii_lowercase()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"[]:.-".contains(&b))
            || (name != host.host() && host.port_u16().is_none())
            || host.port_u16() == Some(0)
        {
            return Err(bad("Expected a lowercase host with an optional port"));
        }
    }
    if !c.prefix.is_empty() {
        if !m::valid_path(&c.prefix)
            || !c
                .prefix
                .split('/')
                .all(|s| m::valid_repo(s) || s.starts_with('_') && label(&s[1..]))
        {
            return Err(bad("Invalid distribution prefix"));
        }
        check_mount(&c.prefix)?;
    }
    if c.format != "deb"
        && (!c.suite.is_empty() || !c.components.is_empty() || !c.architectures.is_empty())
    {
        return Err(bad("Only APT uses suite, components and architectures"));
    }
    if c.format == "terraform" {
        if (!c.key.is_empty() && !m::valid_repo(&c.key))
            || (c.key.is_empty() && (c.host_key || c.repo_key || c.central_key))
        {
            return Err(bad("Expected a valid provider signing key"));
        }
        return Ok(());
    }
    match c.format.as_str() {
        f if matches!(f, "files" | "oci") || pkgpod_registry::FORMATS.contains(&f) => {
            if !c.key.is_empty() || c.host_key || c.repo_key || c.central_key {
                return Err(bad("This format has no signing key"));
            }
        }
        "deb" | "rpm" => {
            if !m::valid_repo(&c.key) {
                return Err(bad("A metadata signing key is required"));
            }
            if c.format == "deb"
                && (!label(&c.suite)
                    || c.components.is_empty()
                    || c.architectures.is_empty()
                    || !c
                        .components
                        .iter()
                        .chain(&c.architectures)
                        .all(|v| label(v)))
            {
                return Err(bad("Expected an APT suite, components and architectures"));
            }
        }
        _ => return Err(bad("Unsupported distribution format")),
    }
    Ok(())
}

pub(crate) fn generate(release: Distribution, scheme: &str) -> m::InstallGuide {
    let c = &release.config;
    let base = format!("{scheme}://{}/{}", c.host, prefix(c));
    let key_urls: Vec<_> = c
        .key_paths()
        .into_iter()
        .map(|(path, shared)| format!("{scheme}://{}/{path}", c.key_host(&path, shared)))
        .collect();
    let key_url = key_urls.first().cloned();
    let repo = &release.repo;
    let commands = instructions(c, repo, &base, scheme, key_url.as_deref(), &c.suite, false);
    let mut apt_commands = m::AptCommands::new();
    if !c.additional_suites.is_empty() {
        for suite in c.apt_suites() {
            apt_commands.insert(
                suite.to_owned(),
                instructions(c, repo, &base, scheme, key_url.as_deref(), suite, false),
            );
        }
    }
    let mut apt_deb822 = m::AptCommands::new();
    if c.format == "deb" && key_url.is_some() {
        for suite in c.apt_suites() {
            apt_deb822.insert(
                suite.to_owned(),
                instructions(c, repo, &base, scheme, key_url.as_deref(), suite, true),
            );
        }
    }
    m::InstallGuide {
        distribution: release,
        apt_deb822,
        apt_commands,
        key_url,
        key_urls,
        extra_fingerprint: String::new(),
        commands,
    }
}

fn instructions(
    c: &DistributionInput,
    repo: &str,
    base: &str,
    scheme: &str,
    key_url: Option<&str>,
    suite: &str,
    deb822: bool,
) -> Vec<String> {
    let mut commands = Vec::new();
    if c.format != "deb" && c.format != "rpm" {
        commands.push(match c.format.as_str() {
            "oci" => format!("docker pull {}/{repo}/IMAGE:TAG",c.host),
            "pypi" => format!("python3 -m pip install --index-url '{base}simple/' PACKAGE"),
            "npm" => format!("npm install --registry '{base}' PACKAGE"),
            "cargo" => format!("[registries.pkgpod]\nindex = \"sparse+{base}\""),
            "go" => format!(
                "GOPROXY='{}' go mod download MODULE@VERSION",
                base.trim_end_matches('/')
            ),
            "helm" => format!("helm repo add pkgpod-{repo} '{base}'"),
            "nuget" => format!("dotnet restore --source '{base}index.json'"),
            "gems" => format!("gem install PACKAGE --clear-sources --source '{base}'"),
            "composer" => format!("composer config repositories.pkgpod composer '{base}'"),
            "pub" => format!(
                "PUB_HOSTED_URL='{}' dart pub get",
                base.trim_end_matches('/')
            ),
            "maven" => format!("<repository><id>{repo}</id><url>{base}</url></repository>"),
            "cran" => format!("install.packages('PACKAGE', repos='{base}', type='source')"),
            "conda" => format!("conda install --override-channels -c '{base}' PACKAGE"),
            "galaxy" => {
                format!("ansible-galaxy collection install --server '{base}' NAMESPACE.COLLECTION")
            }
            "swift" => format!("swift package-registry set '{base}'"),
            "conan" => format!("conan remote add pkgpod-{repo} '{base}'"),
            "apk" => format!("# Unsigned APK v2. Isolated test environments only.\napk --repositories-file /dev/null --repository '{base}' --allow-untrusted add PACKAGE"),
            "ipk" => format!("src/gz pkgpod {base}"),
            "arch" => {
                let database = if c.suite.is_empty() {"pkgpod"} else {&c.suite};
                format!("[{database}]\nServer = {base}")
            },
            "terraform" => format!(
                "curl -fsSL '{scheme}://{}/.well-known/terraform.json'",
                c.host
            ),
            _ => base.to_owned(),
        });
        match c.format.as_str() {
            "npm" => commands.push(format!("npm search --registry '{base}' TERM")),
            "cargo" => commands.push("# cargo search --registry pkgpod TERM".into()),
            _ => (),
        }
    } else if let Some(url) = key_url {
        let file = format!("pkgpod-{repo}.asc");
        commands.push(format!("curl -fsSL '{url}' -o '{file}'"));
        commands.push(format!("gpg --show-keys --with-fingerprint '{file}'"));
        if c.format == "deb" {
            let ring = format!("/etc/apt/keyrings/{file}");
            commands.push(format!("sudo install -D -m 0644 '{file}' '{ring}'"));
            let (components, architectures) = c.apt_selection(suite);
            let binary = architectures.iter().any(|a| a != "source");
            let source = architectures.iter().any(|a| a == "source");
            let restricted = c.apt_selections.iter().any(|item| item.suite == suite);
            let arches: Vec<_> = architectures
                .iter()
                .map(String::as_str)
                .filter(|a| restricted && !matches!(*a, "all" | "source"))
                .collect();
            if deb822 {
                let arch_line = if arches.is_empty() {
                    String::new()
                } else {
                    format!("Architectures: {}\n", arches.join(" "))
                };
                let types = match (binary, source) {
                    (true, true) => "deb deb-src",
                    (false, true) => "deb-src",
                    _ => "deb",
                };
                let target = format!("/etc/apt/sources.list.d/pkgpod-{repo}.sources");
                commands.push(format!(
                    "sudo tee {target} <<'EOF'\nTypes: {types}\nURIs: {base}\nSuites: {suite}\nComponents: {}\n{arch_line}Signed-By: {ring}\nEOF",
                    components.join(" ")
                ));
                commands.push("sudo apt-get update".into());
                return commands;
            }
            let arch_option = if arches.is_empty() {
                String::new()
            } else {
                format!(" arch={}", arches.join(","))
            };
            let stanza = format!(
                "[signed-by={ring}{arch_option}] {base} {} {}",
                suite,
                components.join(" ")
            );
            let target = format!("/etc/apt/sources.list.d/pkgpod-{repo}.list");
            if binary {
                commands.push(format!("echo 'deb {stanza}' | sudo tee {target}"));
            }
            if source {
                let append = if binary { " -a" } else { "" };
                commands.push(format!(
                    "echo 'deb-src {stanza}' | sudo tee{append} {target}"
                ));
            }
            commands.push("sudo apt-get update".into());
        } else {
            commands.push(format!(
                "sudo install -D -m 0644 '{file}' '/etc/pki/rpm-gpg/{file}'"
            ));
            commands.push(format!("sudo tee /etc/yum.repos.d/pkgpod-{repo}.repo <<'EOF'\n[pkgpod-{repo}]\nname=pkgpod {repo}\nbaseurl={base}\nenabled=1\nrepo_gpgcheck=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/{file}\nEOF"));
            commands.push(
                "# If packages have a separate signer, register its verified public key as well."
                    .into(),
            );
            commands.push(format!("sudo dnf --repo=pkgpod-{repo} makecache"));
        }
    }
    commands
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_feeds_have_a_distinct_root() {
        assert!(check_mount("_packages").is_err());
        assert!(check_mount("_packages/demo/npm/item").is_err());
        assert!(check_mount("_packages-extra").is_ok());
        assert!(check_mount("documents/_packages/example").is_ok());
    }

    #[test]
    fn all_key_combinations_match_guide_and_distinguish_host_root() {
        for mask in 0..8 {
            let config = DistributionInput {
                version: 1,
                format: "deb".into(),
                apt_selections: Vec::new(),
                additional_suites: Vec::new(),
                suite: "stable".into(),
                components: vec!["main".into()],
                architectures: vec!["amd64".into()],
                key: "example".into(),
                host: "packages.example.test".into(),
                prefix: String::new(),
                host_key: mask & 1 != 0,
                repo_key: mask & 2 != 0,
                apt_policy: None,
                key_routes: None,
                central_key: mask & 4 != 0,
            };
            assert!(validate(&config).is_ok());
            let paths = key_paths(&config);
            let expected: Vec<_> = ["_key.asc", "key.asc", "keys/example/key.asc"]
                .into_iter()
                .enumerate()
                .filter_map(|(bit, url)| (mask & (1 << bit) != 0).then_some(url))
                .collect();
            assert_eq!(paths, expected);
            let guide = generate(
                Distribution {
                    repo: "example".into(),
                    config,
                    created_at: 0,
                    fingerprint: "example".into(),
                    generation: "a".into(),
                },
                "http",
            );
            assert_eq!(
                guide.key_url,
                expected
                    .first()
                    .map(|path| format!("http://packages.example.test/{path}"))
            );
            assert_eq!(guide.apt_deb822.contains_key("stable"), mask != 0);
            if mask != 0 {
                let commands = &guide.apt_deb822["stable"];
                assert_eq!(guide.commands[..3], commands[..3]);
                assert!(commands[3].contains("Types: deb\nURIs: http://packages.example.test/\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/pkgpod-example.asc\n"));
            }
            assert_eq!(
                guide.commands.iter().any(|c| c.contains("curl ")),
                mask != 0
            );
        }
        assert!(check_mount("_notes.txt").is_ok());
    }
}
