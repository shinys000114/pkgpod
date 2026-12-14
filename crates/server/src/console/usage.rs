// SPDX-License-Identifier: AGPL-3.0-only

//! How to install from a repository: its clients' commands, with its
//! address.

use super::*;

/// The address clients use for a repository: its own first one, else
/// where one without an address is reached ([`unaddressed`]), the
/// loopback a listener is bound to as well: a command needs an address.
pub(crate) fn base_url(
    app: &App,
    r: &pkgpod_engine::RepoInfo,
    urls: &[String],
    host: &str,
) -> String {
    if let Some(u) = urls.first() {
        return u.clone();
    }
    let at = unaddressed(app, host, Some(&r.name), true);
    format!("{}/{}/", at.origin, r.name)
}

/// How clients use a repository (the format's lines).
/// Usage with a real name from the repository's catalog where install
/// and depend lines say `<package>` (or `<crate>`, `<gem>`, ...).
pub(crate) fn with_names(
    app: &App,
    r: &pkgpod_engine::RepoInfo,
    mut lines: Vec<UseLine>,
) -> Vec<UseLine> {
    let Some(item) = app
        .engine
        .search("", Some(&r.name), 1)
        .ok()
        .and_then(|v| v.into_iter().next())
    else {
        return lines;
    };
    for l in &mut lines {
        let lab = l.label.to_lowercase();
        if !(lab.starts_with("install")
            || lab.contains("depend")
            || lab.starts_with("gemfile")
            || lab.starts_with("publish and install")
            || lab.starts_with("repository"))
        {
            continue;
        }
        // A reference with its version (conan's name/version) fills
        // <package>/<version> whole.
        if item.name.contains('/') {
            l.text = l.text.replace("<package>/<version>", &item.name);
            continue;
        }
        // A dotted id (Galaxy's namespace.name, Swift's scope.name).
        if item.name.contains('.') {
            l.text = l
                .text
                .replace("<namespace>.<name>", &item.name)
                .replace("<scope>.<name>", &item.name);
        }
        for ph in [
            "<package>",
            "<project>",
            "<crate>",
            "<gem>",
            "<chart>",
            "<module>",
        ] {
            l.text = l.text.replace(ph, &item.name);
        }
    }
    lines
}

/// A deb mirror's listing: read as a sync ended, never here (while it
/// has none, it is made in the background).
fn mirror_listing(
    app: &App,
    r: &pkgpod_engine::RepoInfo,
) -> Option<std::sync::Arc<crate::jobs::mirror_index::Listing>> {
    crate::jobs::mirror_index::listing(app, r)
}

/// A deb mirror's dists clients may name: as its listing has them, its
/// own newest first, then their other names (`stable`); while it has
/// none (or lists none), those it is set to sync.
fn mirror_dists(app: &App, r: &pkgpod_engine::RepoInfo) -> Vec<String> {
    let listed = mirror_listing(app, r)
        .map(|x| x.dist_names())
        .unwrap_or_default();
    if listed.is_empty() {
        r.setting_list("dists")
    } else {
        listed
    }
}

/// The components of deb mirror `r` in `dist` its clients may name: as
/// its listing has them (those it keeps an index of, else those the
/// dist's Release names), else those it is set to sync; `main` for
/// none.
fn mirror_comps(
    listing: Option<&crate::jobs::mirror_index::Listing>,
    r: &pkgpod_engine::RepoInfo,
    dist: &str,
) -> String {
    let comps = listing
        .map(|x| x.comps_of(dist))
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| r.setting_list("components"));
    if comps.is_empty() {
        "main".into()
    } else {
        comps.join(" ")
    }
}

/// The dist people use: one with packages, else the first.
pub(crate) fn deb_default_dist(app: &App, r: &pkgpod_engine::RepoInfo, dists: &[String]) -> String {
    // A mirror's: the first it is set to sync, else stable, else its
    // newest, as its listing says.
    if r.kind == Kind::Mirror {
        return mirror_listing(app, r)
            .and_then(|x| x.default_dist(&r.setting_list("dists")).map(String::from))
            .or_else(|| dists.first().cloned())
            .unwrap_or_default();
    }
    let root = app.engine.current(r).ok().flatten().map(|v| v.root);
    let has_packages = |d: &str| {
        root.and_then(|root| {
            app.engine
                .objects()
                .dir(&root, &format!("dists/{d}"))
                .ok()
                .flatten()
        })
        .is_some_and(|t| t.iter().any(|(k, e)| !k.starts_with('_') && e.is_dir()))
    };
    dists
        .iter()
        .find(|d| has_packages(d))
        .or(dists.first())
        .cloned()
        .unwrap_or_default()
}

/// Where a repository's usage can be shown for: a deb repository's
/// dists, an rpm one's groups, an apk one's branch/repository pairs, an
/// arch one's repositories (what its clients name in their addresses).
pub(crate) fn usage_places(app: &App, r: &pkgpod_engine::RepoInfo) -> Vec<String> {
    if r.format == "deb" && r.kind == Kind::Mirror {
        return mirror_dists(app, r);
    }
    if r.kind == Kind::Mirror {
        // A dnf mirror's repositories, as set; others have none to pick.
        return if r.format == "rpm" {
            r.setting_list("repos")
                .iter()
                .map(|x| x.trim_matches('/').to_string())
                .filter(|x| !x.is_empty())
                .collect()
        } else {
            Vec::new()
        };
    }
    let Some(root) = app.engine.current(r).ok().flatten().map(|v| v.root) else {
        return Vec::new();
    };
    let objects = app.engine.objects();
    let dirs = |path: &str| -> Vec<String> {
        objects
            .dir(&root, path)
            .ok()
            .flatten()
            .map(|t| {
                t.iter()
                    .filter(|(k, e)| e.is_dir() && !k.starts_with('_'))
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default()
    };
    match r.format.as_str() {
        "deb" => dirs("dists"),
        "rpm" | "arch" | "ipk" => dirs(""),
        "apk" => dirs("")
            .into_iter()
            .flat_map(|b| dirs(&b).into_iter().map(move |rp| format!("{b}/{rp}")))
            .collect(),
        _ => Vec::new(),
    }
}

/// The state tree of a repository's current version (empty for none).
fn current_root(app: &App, r: &pkgpod_engine::RepoInfo) -> pkgpod_base::Digest {
    app.engine
        .current(r)
        .ok()
        .flatten()
        .map(|v| v.root)
        .unwrap_or_else(pkgpod_engine::tree::empty)
}

/// A deb repository's dists, the one its usage is shown for (`want`,
/// else the default; `<dist>` for none) and that one's components.
fn deb_dists(app: &App, r: &pkgpod_engine::RepoInfo, want: &str) -> (Vec<String>, String, String) {
    let root = current_root(app, r);
    let dists: Vec<String> = app
        .engine
        .objects()
        .dir(&root, "dists")
        .ok()
        .flatten()
        .map(|t| t.keys().cloned().collect())
        .unwrap_or_default();
    let dist = if dists.iter().any(|d| d == want) {
        want.to_string()
    } else {
        Some(deb_default_dist(app, r, &dists))
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "<dist>".into())
    };
    let mut e = pkgpod_engine::Edit::new(app.engine.objects(), root);
    let comps = pkgpod_deb::format::dists(&mut e)
        .ok()
        .and_then(|d| d.get(&dist).map(|d| d.components.join(" ")))
        .unwrap_or_else(|| "main".into());
    (dists, dist, comps)
}

/// How clients use a repository; `want`: the dist to show it for (deb).
pub(crate) fn usage(
    app: &App,
    r: &pkgpod_engine::RepoInfo,
    urls: &[String],
    host: &str,
    want: &str,
) -> Vec<UseLine> {
    // Whether anyone may read it: a group with a member that is not
    // public is read as a private repository, with a token.
    let public = crate::serving::visibility(app, r).is_public();
    let base = base_url(app, r, urls, host);
    let mut out = Vec::new();
    if r.format == "npm" {
        let nerf = base.split_once("://").map_or(base.as_str(), |x| x.1);
        if !r.kind.versioned() {
            // A proxy or a group is read through: nothing is published
            // here (its note is added with the others').
            out.push(UseLine {
                label: ".npmrc".into(),
                text: if public {
                    format!("registry={base}")
                } else {
                    format!("registry={base}\n//{nerf}:_authToken=<token>")
                },
            });
            // A group is the one registry: no scope is sent elsewhere.
            if r.kind != Kind::Group {
                out.push(UseLine {
                    label: "Or for one scope".into(),
                    text: format!("@team:registry={base}"),
                });
            }
            out.push(UseLine {
                label: "Install".into(),
                text: "npm install <package>".into(),
            });
            return out;
        }
        out.push(UseLine {
            label: ".npmrc".into(),
            text: if public {
                format!("registry={base}\n//{nerf}:_authToken=<token>   # to publish")
            } else {
                format!("registry={base}\n//{nerf}:_authToken=<token>")
            },
        });
        out.push(UseLine {
            label: "Or for one scope".into(),
            text: format!("@team:registry={base}"),
        });
        out.push(UseLine {
            label: "Publish and install".into(),
            text: "npm publish\nnpm install <package>\nnpm dist-tag add <package>@<version> <tag>"
                .into(),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("npm install --registry {base}-/label/<label>/ <package>"),
        });
        out.push(UseLine {
            label: "Note".into(),
            text: "This repository has only what is published here. For npmjs packages too, install from a group of it and an npm proxy cache (New repository), or use a scope here and registry.npmjs.org for the rest. npm login is not offered; set the token in .npmrc. npm deprecate and npm unpublish work, and are operations here too.".into(),
        });
        return out;
    }
    if r.format == "swift" {
        out.push(UseLine {
            label: "Set the registry and log in".into(),
            text: format!(
                "swift package-registry set {base}\nswift package-registry login {base} --token <token>"
            ),
        });
        out.push(UseLine {
            label: "Package.swift: depend".into(),
            text: ".package(id: \"<scope>.<name>\", from: \"1.0.0\")".into(),
        });
        out.push(UseLine {
            label: "Publish".into(),
            text: format!("swift package-registry publish <scope>.<name> 1.0.0 --url {base}"),
        });
        out.push(UseLine {
            label: "Unsigned releases (.swiftpm/configuration/registries.json)".into(),
            text: "\"security\": { \"default\": { \"signing\": { \"onUnsigned\": \"silentAllow\" } } }".into(),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("swift package-registry set {base}@<label>/"),
        });
        out.push(UseLine {
            label: "Note".into(),
            text: "SwiftPM wants the registry over https.".into(),
        });
        return out;
    }
    if r.format == "conan" {
        let remote = r.name.replace('.', "-");
        out.push(UseLine {
            label: "Add the remote and log in".into(),
            text: format!(
                "conan remote add {remote} {base}\nconan remote login {remote} token -p <token>   # the password: a pkgpod token"
            ),
        });
        out.push(UseLine {
            label: "Upload".into(),
            text: format!("conan create .\nconan upload \"<package>/<version>\" -r {remote} -c"),
        });
        out.push(UseLine {
            label: "Install".into(),
            text: format!("conan install --requires <package>/<version> -r {remote}"),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("conan remote add {remote}-<label> {base}@<label>/"),
        });
        return out;
    }
    if r.format == "galaxy" {
        out.push(UseLine {
            label: "ansible.cfg".into(),
            text: format!(
                "[galaxy]\nserver_list = {id}, release_galaxy\n\n[galaxy_server.{id}]\nurl = {base}\ntoken = <token>\n\n[galaxy_server.release_galaxy]\nurl = https://galaxy.ansible.com/",
                id = r.name.replace(['.', '-'], "_")
            ),
        });
        out.push(UseLine {
            label: "Install".into(),
            text: "ansible-galaxy collection install <namespace>.<name>".into(),
        });
        out.push(UseLine {
            label: "Publish".into(),
            text: format!(
                "ansible-galaxy collection build\nansible-galaxy collection publish <namespace>-<name>-1.0.0.tar.gz -s {base} --token <token>"
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("url = {base}@<label>/"),
        });
        return out;
    }
    if r.format == "terraform" {
        // The registry's host, as sources name it (no scheme, no path).
        let host = base
            .split_once("://")
            .map_or(base.as_str(), |x| x.1)
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        out.push(UseLine {
            label: "~/.terraformrc (or TF_CLI_CONFIG_FILE)".into(),
            text: format!("credentials \"{host}\" {{\n  token = \"<token>\"\n}}"),
        });
        out.push(UseLine {
            label: "A provider".into(),
            text: format!(
                "terraform {{\n  required_providers {{\n    <type> = {{ source = \"{host}/<namespace>/<type>\", version = \"~> 1.0\" }}\n  }}\n}}"
            ),
        });
        out.push(UseLine {
            label: "A module".into(),
            text: format!(
                "module \"<name>\" {{\n  source  = \"{host}/<namespace>/<name>/<system>\"\n  version = \"~> 1.0\"\n}}"
            ),
        });
        out.push(UseLine {
            label: "Upload".into(),
            text: format!(
                "curl -u token:<token> -T terraform-provider-<type>_1.0.0_linux_amd64.zip '{base}upload/terraform-provider-<type>_1.0.0_linux_amd64.zip?namespace=<namespace>'\n\
                 curl -u token:<token> -T module.tar.gz '{base}upload?namespace=<namespace>&name=<name>&system=<system>&version=1.0.0'"
            ),
        });
        out.push(UseLine {
            label: "A labelled version (in the CLI configuration)".into(),
            text: format!(
                "host \"{host}\" {{\n  services = {{\n    \"providers.v1\" = \"{base}@<label>/v1/providers/\",\n    \"modules.v1\"   = \"{base}@<label>/v1/modules/\"\n  }}\n}}"
            ),
        });
        out.push(UseLine {
            label: "Note".into(),
            text: "The clients want https and a host name with a dot; they find the registry at /.well-known/terraform.json on the host, so one Terraform repository serves a host. Providers are signed with the repository's key.".into(),
        });
        return out;
    }
    if r.format == "ipk" {
        // Private: opkg's fetcher takes the token in the URL.
        let url = if public {
            base.clone()
        } else {
            let (scheme, rest) = base.split_once("://").unwrap_or(("https", &base));
            format!("{scheme}://token:<token>@{rest}")
        };
        let feed = if want.is_empty() { "<feed>" } else { want };
        let eg = if want.is_empty() { "main" } else { want };
        out.push(UseLine {
            label: "Trust the key".into(),
            text: format!("wget -O /tmp/pkgpod.pub {url}key.pub && opkg-key add /tmp/pkgpod.pub"),
        });
        out.push(UseLine {
            label: "Feed".into(),
            text: format!(
                "echo 'src/gz {} {url}{feed}' >> /etc/opkg/customfeeds.conf",
                r.name.replace(['.', '-'], "_")
            ),
        });
        out.push(UseLine {
            label: "Install".into(),
            text: "opkg update && opkg install <package>".into(),
        });
        out.push(UseLine {
            label: "Upload".into(),
            text: format!(
                "curl -u token:<token> -T hello_1.0-1_all.ipk '{base}upload?feed={eg}'\npkgpod upload {} hello_1.0-1_all.ipk -s feed={eg}",
                r.name
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!(
                "src/gz {}_label {url}@<label>/{feed}",
                r.name.replace(['.', '-'], "_")
            ),
        });
        return out;
    }
    if r.format == "pub" {
        out.push(UseLine {
            label: "Log in".into(),
            text: format!("echo <token> | dart pub token add {base}"),
        });
        out.push(UseLine {
            label: "pubspec.yaml: depend".into(),
            text: format!("dependencies:\n  <package>:\n    hosted: {base}\n    version: ^1.0.0"),
        });
        out.push(UseLine {
            label: "pubspec.yaml: publish".into(),
            text: format!("publish_to: {base}\n# then: dart pub publish"),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!(
                "hosted: {base}@<label>/\n# its own token: echo <token> | dart pub token add {base}@<label>/"
            ),
        });
        return out;
    }
    if r.format == "cran" {
        let repo = if public {
            base.clone()
        } else {
            let (scheme, rest) = base.split_once("://").unwrap_or(("https", &base));
            format!("{scheme}://token:<token>@{rest}")
        };
        out.push(UseLine {
            label: "Install".into(),
            text: format!(
                "install.packages(\"<package>\", repos = c(\"{repo}\", \"https://cloud.r-project.org\"))"
            ),
        });
        out.push(UseLine {
            label: "An older version".into(),
            text: format!(
                "install.packages(\"{repo}src/contrib/Archive/<package>/<package>_<version>.tar.gz\", repos = NULL, type = \"source\")"
            ),
        });
        out.push(UseLine {
            label: "Upload".into(),
            text: format!(
                "R CMD build <package dir>\ncurl -u token:<token> -T <package>_<version>.tar.gz {base}upload\npkgpod upload {} <package>_<version>.tar.gz",
                r.name
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("repos = \"{repo}@<label>/\""),
        });
        return out;
    }
    if r.format == "conda" {
        let channel = if public {
            base.clone()
        } else {
            let (scheme, rest) = base.split_once("://").unwrap_or(("https", &base));
            format!("{scheme}://token:<token>@{rest}")
        };
        out.push(UseLine {
            label: "Install".into(),
            text: format!(
                "conda install --override-channels -c {channel} <package>\nmicromamba install -c {channel} <package>"
            ),
        });
        out.push(UseLine {
            label: "~/.condarc".into(),
            text: format!("channels:\n  - {channel}\n  - conda-forge"),
        });
        out.push(UseLine {
            label: "Upload".into(),
            text: format!(
                "curl -u token:<token> -T <name>-<version>-<build>.conda {base}upload\npkgpod upload {} <name>-<version>-<build>.conda   # or .tar.bz2",
                r.name
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("conda install -c {channel}@<label>/ <package>"),
        });
        return out;
    }
    if r.format == "composer" {
        let host = base
            .split_once("://")
            .map_or(base.as_str(), |x| x.1)
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        out.push(UseLine {
            label: "composer.json".into(),
            text: format!(
                "\"repositories\": [{{\"type\": \"composer\", \"url\": \"{base}\"}}]\n# or: composer config repositories.{} composer {base}",
                r.name
            ),
        });
        if !public {
            out.push(UseLine {
                label: "Login".into(),
                text: format!("composer config http-basic.{host} token <token>"),
            });
        }
        if base.starts_with("http://") {
            out.push(UseLine {
                label: "Over http".into(),
                text: "composer config secure-http false".into(),
            });
        }
        out.push(UseLine {
            label: "Upload a version".into(),
            text: format!(
                "git archive --format=zip -o pkg.zip <tag>\ncurl -u token:<token> -T pkg.zip '{base}upload?version=<version>'\npkgpod upload {} pkg.zip -s version=<version>",
                r.name
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("\"url\": \"{base}@<label>/\""),
        });
        return out;
    }
    if r.format == "nuget" {
        let feed = format!("{base}index.json");
        let id = r.name.replace('.', "-");
        let creds = if public {
            String::new()
        } else {
            format!(
                "\n  <packageSourceCredentials>\n    <{id}>\n      <add key=\"Username\" value=\"token\" />\n      <add key=\"ClearTextPassword\" value=\"&lt;token&gt;\" />\n    </{id}>\n  </packageSourceCredentials>"
            )
        };
        let insecure = if base.starts_with("http://") {
            " allowInsecureConnections=\"true\""
        } else {
            ""
        };
        out.push(UseLine {
            label: "nuget.config".into(),
            text: format!(
                "<configuration>\n  <packageSources>\n    <add key=\"{id}\" value=\"{feed}\"{insecure} />\n  </packageSources>{creds}\n</configuration>"
            ),
        });
        out.push(UseLine {
            label: "Push and unlist".into(),
            text: format!(
                "dotnet nuget push <package>.nupkg -s {feed} -k <token>\ndotnet nuget delete <package> <version> -s {feed} -k <token> --non-interactive   # unlists"
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("{base}@<label>/index.json   (read-only)"),
        });
        return out;
    }
    if r.format == "apk" && r.kind == Kind::Mirror {
        let src = if public {
            base.clone()
        } else {
            let (scheme, rest) = base.split_once("://").unwrap_or(("https", &base));
            format!("{scheme}://token:<token>@{rest}")
        };
        let mut lines = Vec::new();
        for b in r.setting_list("branches") {
            for repo in r.setting_list("repos") {
                lines.push(format!("{src}{b}/{repo}"));
            }
        }
        if lines.is_empty() {
            lines.push(format!("{src}<branch>/<repository>"));
        }
        out.push(UseLine {
            label: "/etc/apk/repositories".into(),
            text: format!(
                "{}\n# the index is upstream's, signed with Alpine's keys (in /etc/apk/keys)",
                lines.join("\n")
            ),
        });
        out.push(UseLine {
            label: "Install".into(),
            text: "apk update && apk add <package>".into(),
        });
        return out;
    }
    if r.format == "arch" && r.kind == Kind::Mirror {
        let server = if public {
            base.clone()
        } else {
            let (scheme, rest) = base.split_once("://").unwrap_or(("https", &base));
            format!("{scheme}://token:<token>@{rest}")
        };
        let layout = match r.setting_str("layout").trim() {
            "" => "$repo/os/$arch".to_string(),
            l => l.trim_matches('/').to_string(),
        };
        out.push(UseLine {
            label: "/etc/pacman.d/mirrorlist (first)".into(),
            text: format!("Server = {server}{layout}"),
        });
        out.push(UseLine {
            label: "Update".into(),
            text: "sudo pacman -Syu   # packages and databases as upstream signed them".into(),
        });
        return out;
    }
    if r.format == "rpm" && r.kind == Kind::Mirror {
        let repos = usage_places(app, r);
        let place = if want.is_empty() {
            repos.first().cloned().unwrap_or_default()
        } else {
            want.to_string()
        };
        let id = format!(
            "{}{}",
            r.name.replace('.', "-"),
            if place.is_empty() {
                String::new()
            } else {
                format!("-{}", place.replace(['/', '.'], "-"))
            }
        );
        let url = if place.is_empty() {
            base.clone()
        } else {
            format!("{base}{place}/")
        };
        let mut repo = format!(
            "[{id}]\nname={}{}\nbaseurl={url}\nenabled=1\ngpgcheck=1\n# gpgkey= as the distribution's own .repo file has it (its key under /etc/pki/rpm-gpg/)",
            r.name,
            if place.is_empty() {
                String::new()
            } else {
                format!(" {place}")
            }
        );
        if !public {
            repo.push_str("\nusername=token\npassword=<token>");
        }
        out.push(UseLine {
            label: format!("/etc/yum.repos.d/{id}.repo"),
            text: repo,
        });
        out.push(UseLine {
            label: "Install".into(),
            text: "dnf install <package>".into(),
        });
        return out;
    }
    if r.format == "arch" {
        let server = if public {
            base.clone()
        } else {
            let (scheme, rest) = base.split_once("://").unwrap_or(("https", &base));
            format!("{scheme}://token:<token>@{rest}")
        };
        let section = if want.is_empty() {
            r.name.to_ascii_lowercase()
        } else {
            want.to_string()
        };
        let signed = r.setting_bool("sign");
        if signed {
            out.push(UseLine {
                label: "Trust the key".into(),
                text: format!(
                    "curl -fsSL {server}key.asc -o /tmp/pkgpod.asc\nsudo pacman-key --add /tmp/pkgpod.asc\nsudo pacman-key --lsign-key $(gpg --show-keys --with-colons /tmp/pkgpod.asc | awk -F: '/^pub/{{p=1}} /^fpr/ && p {{print $10; p=0}}')"
                ),
            });
        }
        out.push(UseLine {
            label: "/etc/pacman.conf".into(),
            text: format!(
                "[{section}]\n{}Server = {server}$repo/$arch",
                if signed {
                    ""
                } else {
                    "SigLevel = Optional TrustAll   # not signed\n"
                }
            ),
        });
        out.push(UseLine {
            label: "Upload".into(),
            text: format!(
                "curl -u token:<token> -T hello-1.0-1-x86_64.pkg.tar.zst '{base}upload{}'\npkgpod upload {} hello-1.0-1-x86_64.pkg.tar.zst{}",
                if section == r.name.to_ascii_lowercase() {
                    String::new()
                } else {
                    format!("?repository={section}")
                },
                r.name,
                if section == r.name.to_ascii_lowercase() {
                    "   # -s repository=<section> for another".to_string()
                } else {
                    format!(" -s repository={section}")
                }
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("Server = {server}@<label>/$repo/$arch"),
        });
        return out;
    }
    if r.format == "gems" {
        let source = if public {
            base.clone()
        } else {
            let (scheme, rest) = base.split_once("://").unwrap_or(("https", &base));
            format!("{scheme}://token:<token>@{rest}")
        };
        out.push(UseLine {
            label: "Gemfile".into(),
            text: format!("source \"{source}\"\ngem \"<gem>\""),
        });
        out.push(UseLine {
            label: "Install".into(),
            text: format!("gem install <gem> --source {source}"),
        });
        out.push(UseLine {
            label: "Push and yank".into(),
            text: format!(
                "GEM_HOST_API_KEY=<token> gem push --host {base} <gem>-<version>.gem\nGEM_HOST_API_KEY=<token> gem yank --host {base} <gem> -v <version>"
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("source \"{source}@<label>/\""),
        });
        return out;
    }
    if r.format == "maven" {
        let id = r.name.replace('.', "-");
        // A group is a mirror of every repository a build names (Central
        // too), so Maven asks for nothing but through it; its token goes
        // with the mirror's id.
        let mirror = if r.kind == Kind::Group {
            format!(
                "  <mirrors>\n    <mirror>\n      <id>{id}</id>\n      <mirrorOf>*</mirrorOf>\n      <url>{base}</url>\n    </mirror>\n  </mirrors>\n"
            )
        } else {
            String::new()
        };
        // The server entry is one line, as Gradle's credentials are:
        // without_token leaves none of it to one who needs no token.
        out.push(UseLine {
            label: "~/.m2/settings.xml".into(),
            text: format!(
                "<settings>\n  <servers>\n    <server><id>{id}</id><username>token</username><password>&lt;token&gt;</password></server>\n  </servers>\n{mirror}</settings>"
            ),
        });
        out.push(UseLine {
            label: "pom.xml: deploy".into(),
            text: format!(
                "<distributionManagement>\n  <repository><id>{id}</id><url>{base}</url></repository>\n  <snapshotRepository><id>{id}</id><url>{base}</url></snapshotRepository>\n</distributionManagement>\n<!-- then: mvn deploy -->"
            ),
        });
        out.push(UseLine {
            label: "pom.xml: depend".into(),
            text: format!(
                "<repositories>\n  <repository>\n    <id>{id}</id>\n    <url>{base}</url>\n    <snapshots><enabled>true</enabled></snapshots>\n  </repository>\n</repositories>"
            ),
        });
        out.push(UseLine {
            label: "Gradle".into(),
            text: format!(
                "repositories {{\n    maven {{\n        url = uri(\"{base}\")\n        credentials {{ username = \"token\"; password = \"<token>\" }}\n    }}\n}}"
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("<url>{base}@<label>/</url>   <!-- read-only -->"),
        });
        return out;
    }
    if r.format == "helm" {
        let login = if public {
            String::new()
        } else {
            " --username token --password <token>".into()
        };
        out.push(UseLine {
            label: "Add the repository".into(),
            text: format!(
                "helm repo add {} {base}{login}\nhelm repo update\nhelm search repo {}/",
                r.name, r.name
            ),
        });
        out.push(UseLine {
            label: "Install".into(),
            text: format!(
                "helm install <release> {}/<chart> --version <version>",
                r.name
            ),
        });
        out.push(UseLine {
            label: "Upload".into(),
            text: format!(
                "helm package <chart dir>\nhelm cm-push <chart>-<version>.tgz {}   # the helm-push plugin, ChartMuseum's API\ncurl -u token:<token> --data-binary @<chart>-<version>.tgz {base}api/charts\npkgpod upload {} <chart>-<version>.tgz",
                r.name,
                r.name
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("helm repo add {}-<label> {base}@<label>/{login}", r.name),
        });
        return out;
    }
    if r.format == "rpm" {
        let group = if want.is_empty() { "<group>" } else { want };
        let eg = if want.is_empty() { "el9" } else { want };
        let id = r.name.replace('.', "-");
        // dnf fetches gpgkey without username and password: a private
        // repository's goes with them in its URL.
        let key_url = if public {
            format!("{base}key.asc")
        } else {
            let (scheme, rest) = base.split_once("://").unwrap_or(("https", &base));
            format!("{scheme}://token:<token>@{rest}key.asc")
        };
        // Unsigned: dnf is told not to look for a signature.
        let check = if r.setting_bool("sign") {
            format!("repo_gpgcheck=1\ngpgkey={key_url}")
        } else {
            "repo_gpgcheck=0".to_string()
        };
        let mut repo = format!(
            "[pkgpod-{id}]\nname={}\nbaseurl={base}{group}/\nenabled=1\ngpgcheck=0\n{check}",
            r.name
        );
        if !public {
            repo.push_str("\nusername=token\npassword=<token>");
        }
        out.push(UseLine {
            label: format!("/etc/yum.repos.d/{id}.repo"),
            text: format!(
                "{repo}\n# or fetch it: curl -o /etc/yum.repos.d/{id}.repo {base}{group}.repo"
            ),
        });
        out.push(UseLine {
            label: "Install".into(),
            text: if want.is_empty() {
                "dnf install <package>   # the group: e.g. el9, fc43 or main".into()
            } else {
                "dnf install <package>".into()
            },
        });
        out.push(UseLine {
            label: "Upload".into(),
            text: format!(
                "curl -u token:<token> -T hello-1.0-1.x86_64.rpm '{base}upload?group={eg}'\npkgpod upload {} hello-1.0-1.x86_64.rpm -s group={eg}",
                r.name
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("baseurl={base}@<label>/{group}/"),
        });
        return out;
    }
    if r.format == "apk" {
        let key = app
            .keys
            .rsa_key()
            .map(|k| k.name.clone())
            .unwrap_or_else(|_| "<key>.rsa.pub".into());
        let repo_url = if public {
            base.clone()
        } else {
            let (scheme, rest) = base.split_once("://").unwrap_or(("https", &base));
            format!("{scheme}://token:<token>@{rest}")
        };
        out.push(UseLine {
            label: "Key".into(),
            text: format!("wget -O /etc/apk/keys/{key} {repo_url}{key}"),
        });
        // The branch/repository chosen, else placeholders.
        let (at, eg, branch, repository) = match want.split_once('/') {
            Some((b, rp)) if !want.is_empty() => (want.to_string(), String::new(), b, rp),
            _ => (
                "<branch>/<repository>".to_string(),
                "   # e.g. v3.22/main".to_string(),
                "v3.22",
                "main",
            ),
        };
        out.push(UseLine {
            label: "Repository".into(),
            text: format!(
                "echo {repo_url}{at} >> /etc/apk/repositories{eg}\napk update && apk add <package>"
            ),
        });
        out.push(UseLine {
            label: "Upload".into(),
            text: format!(
                "curl -u token:<token> -T hello-1.0-r0.apk '{base}upload?branch={branch}&repository={repository}'\npkgpod upload {} hello-1.0-r0.apk -s branch={branch} -s repository={repository}",
                r.name
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("{repo_url}@<label>/{at}"),
        });
        return out;
    }
    if r.format == "go" {
        let hostport = base
            .split_once("://")
            .map_or(base.as_str(), |x| x.1)
            .split('/')
            .next()
            .unwrap_or("");
        // A group is the one proxy: go falls back neither to
        // proxy.golang.org nor to a direct fetch for a module it does
        // not have.
        let fallback = if r.kind == Kind::Group {
            ""
        } else {
            ",https://proxy.golang.org,direct"
        };
        out.push(UseLine {
            label: "Environment".into(),
            text: format!(
                "go env -w GOPROXY={base}{fallback}\ngo env -w GONOSUMDB=<your module prefix>   # e.g. example.com/team/*: not in the public checksum database"
            ),
        });
        if !public {
            out.push(UseLine {
                label: "Login (~/.netrc)".into(),
                text: format!(
                    "machine {hostport} login token password <token>\n# go sends it over https only, matching host:port"
                ),
            });
        }
        out.push(UseLine {
            label: "Upload a version".into(),
            text: format!(
                "git archive --format=zip --prefix=<module>@<version>/ -o module.zip <version>\ncurl -u token:<token> -T module.zip {base}upload\npkgpod upload {} module.zip",
                r.name
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("GOPROXY={base}@<label>/ go list -m -versions <module>"),
        });
        return out;
    }
    if r.format == "cargo" {
        // A registry name cargo takes: letters, digits, - and _.
        let reg = r.name.replace('.', "-");
        out.push(UseLine {
            label: ".cargo/config.toml".into(),
            text: if public {
                format!("[registries.{reg}]\nindex = \"sparse+{base}index/\"")
            } else {
                format!(
                    "[registries.{reg}]\nindex = \"sparse+{base}index/\"\n\n[registry]\nglobal-credential-providers = [\"cargo:token\"]"
                )
            },
        });
        out.push(UseLine {
            label: "Token".into(),
            text: format!(
                "echo <token> | cargo login --registry {reg}\n# or: export CARGO_REGISTRIES_{}_TOKEN=<token>",
                reg.to_ascii_uppercase().replace('-', "_")
            ),
        });
        out.push(UseLine {
            label: "Publish".into(),
            text: format!(
                "# Cargo.toml: publish = [\"{reg}\"]\ncargo publish --registry {reg}\ncargo yank --registry {reg} <crate>@<version>"
            ),
        });
        out.push(UseLine {
            label: "Depend".into(),
            text: format!("[dependencies]\n<crate> = {{ version = \"1\", registry = \"{reg}\" }}"),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!("index = \"sparse+{base}@<label>/index/\"   # read-only"),
        });
        return out;
    }
    if r.format == "pypi" {
        let index = if public {
            format!("{base}simple/")
        } else {
            let (scheme, rest) = base.split_once("://").unwrap_or(("https", &base));
            format!("{scheme}://__token__:<token>@{rest}simple/")
        };
        out.push(UseLine {
            label: "Install".into(),
            text: if r.kind == Kind::Group {
                // The group is the one index: pip adds none.
                format!("pip install --index-url {index} <project>")
            } else {
                format!(
                    "pip install --index-url {index} <project>\n# packages from PyPI as well: install from a group of this repository and a PyPI proxy cache,\n# or add --extra-index-url https://pypi.org/simple/"
                )
            },
        });
        out.push(UseLine {
            label: "pip.conf".into(),
            text: format!("[global]\nindex-url = {index}"),
        });
        out.push(UseLine {
            label: "Upload".into(),
            text: format!(
                "twine upload --repository-url {base} -u __token__ -p <token> dist/*\npkgpod upload {} dist/*",
                r.name
            ),
        });
        out.push(UseLine {
            label: "A labelled version".into(),
            text: format!(
                "pip install --index-url {}@<label>/simple/ <project>",
                index.trim_end_matches("simple/")
            ),
        });
        return out;
    }
    if r.format == "oci" {
        // host[:port] and the path that starts image names.
        let rest = base.split_once("://").map_or(base.as_str(), |x| x.1);
        let reg = rest.trim_end_matches('/');
        let image = format!("{reg}/app:1.0");
        if !public {
            out.push(UseLine {
                label: "Log in (pull and push)".into(),
                text: format!(
                    "echo <token> | docker login {} -u token --password-stdin",
                    reg.split('/').next().unwrap_or(reg)
                ),
            });
        } else {
            out.push(UseLine {
                label: "Log in (to push; pulling needs none)".into(),
                text: format!(
                    "echo <token> | docker login {} -u token --password-stdin",
                    reg.split('/').next().unwrap_or(reg)
                ),
            });
        }
        out.push(UseLine {
            label: "Push".into(),
            text: format!("docker tag app:1.0 {image}\ndocker push {image}"),
        });
        out.push(UseLine {
            label: "Pull".into(),
            text: format!("docker pull {image}"),
        });
        out.push(UseLine {
            label: "Note".into(),
            text: "Registries are reached at /v2/ of a host: give this repository a host of its own (https://registry.example.org/), or a host and a path that starts the image names (https://registry.example.org/team/). Over plain http, docker needs the host in insecure-registries.".into(),
        });
        return out;
    }
    if r.format == "files" {
        let auth = if public { "" } else { " -u token:<token>" };
        out.push(UseLine {
            label: "Download".into(),
            text: format!("curl -fO{auth} {base}<path>"),
        });
        out.push(UseLine {
            label: "Copy the tree".into(),
            text: format!(
                "wget -m -np -nH --cut-dirs={}{} {base}",
                base.split("://")
                    .nth(1)
                    .map_or(0, |h| h.trim_end_matches('/').matches('/').count()),
                if public {
                    ""
                } else {
                    " --user=token --password=<token>"
                }
            ),
        });
        if r.kind.versioned() {
            out.push(UseLine {
                label: "Upload".into(),
                text: format!(
                    "curl -u token:<token> -T tool-1.0.tar.gz {base}tool/1.0/tool-1.0.tar.gz\npkgpod upload {} a.tar.gz b.tar.gz -s path=tool/1.0/   # several files, one version",
                    r.name
                ),
            });
            out.push(UseLine {
                label: "A labelled version".into(),
                text: format!("{base}@<label>/<path>"),
            });
        }
        return out;
    }
    if r.format == "deb" && r.kind == Kind::Mirror {
        let listing = mirror_listing(app, r);
        let dists = mirror_dists(app, r);
        let dist = Some(want.to_string())
            .filter(|d| dists.contains(d))
            .unwrap_or_else(|| deb_default_dist(app, r, &dists));
        let dist = if dist.is_empty() {
            "<dist>".into()
        } else {
            dist
        };
        let comps = mirror_comps(listing.as_deref(), r, &dist);
        let key = if r.setting_bool("resign") {
            let key = format!("/etc/apt/keyrings/{}.asc", r.name);
            out.push(UseLine {
                label: "Key".into(),
                text: format!(
                    "sudo curl -fsSL{} -o {key} {base}key.asc",
                    if public { "" } else { " -u token:<token>" }
                ),
            });
            key
        } else {
            "<the upstream's key>".into()
        };
        out.push(UseLine {
            label: "Source".into(),
            text: format!(
                "echo 'deb [signed-by={key}] {base} {dist} {comps}' | sudo tee /etc/apt/sources.list.d/{}.list",
                r.name
            ),
        });
        // A sync kept as a version, at its label's address.
        if let Some(label) = r
            .versioned_mirror()
            .then(|| app.engine.labels(&r.name).ok())
            .flatten()
            .and_then(|l| l.into_iter().next())
        {
            let t = AptSource::of(app, r, &dist);
            out.push(UseLine {
                label: format!("Pinned to the label {}", label.name),
                text: format!(
                    "deb{} {base}@{}/ {dist} {comps}",
                    t.pinned_opt(),
                    label.name
                ),
            });
        }
        if !dists.is_empty() {
            out.push(UseLine {
                label: "Dists".into(),
                text: dists.join(" "),
            });
        }
        if listing.is_none() {
            out.push(UseLine {
                label: "Note".into(),
                text: "Its listing is being prepared: until then, these lines name the dists and components it is set to sync, which may not be all it has.".into(),
            });
        }
        return out;
    }
    if r.format == "deb" {
        let (dists, dist, comps) = deb_dists(app, r, want);
        let mut e = pkgpod_engine::Edit::new(app.engine.objects(), current_root(app, r));
        let key = format!("/etc/apt/keyrings/{}.asc", r.name);
        if r.setting_bool("sign") {
            out.push(UseLine {
                label: "Key".into(),
                text: format!(
                    "sudo curl -fsSL{} -o {key} {base}key.asc",
                    if public { "" } else { " -u token:<token>" }
                ),
            });
        }
        let has_src = pkgpod_deb::source::dirs(&mut e)
            .map(|v| v.iter().any(|(_, d, _, _)| *d == dist))
            .unwrap_or(false);
        let opt = if r.setting_bool("sign") {
            format!(" [signed-by={key}]")
        } else {
            " [trusted=yes]".into()
        };
        out.push(UseLine {
            label: "Source".into(),
            text: format!(
                "echo 'deb{opt} {base} {dist} {comps}' | sudo tee /etc/apt/sources.list.d/{}.list",
                r.name
            ),
        });
        out.push(UseLine {
            label: "Install".into(),
            text: "sudo apt update && sudo apt install <package>".into(),
        });
        out.push(UseLine {
            label: "Or as deb822 (apt 2.x)".into(),
            text: format!(
                "sudo tee /etc/apt/sources.list.d/{}.sources <<'EOF'\nTypes: deb{}\nURIs: {base}\nSuites: {dist}\nComponents: {comps}\n{}\nEOF",
                r.name,
                if has_src { " deb-src" } else { "" },
                if r.setting_bool("sign") {
                    format!("Signed-By: {key}")
                } else {
                    "Trusted: yes".into()
                }
            ),
        });
        if has_src {
            out.push(UseLine {
                label: "Sources".into(),
                text: format!(
                    "echo 'deb-src{opt} {base} {dist} {comps}' | sudo tee -a /etc/apt/sources.list.d/{}.list; apt-get source <package>",
                    r.name
                ),
            });
        }
        // A labelled version, served as it was at its own address.
        if let Some(label) = app
            .engine
            .versions(&r.name)
            .ok()
            .and_then(|v| v.into_iter().find_map(|v| v.labels.first().cloned()))
        {
            out.push(UseLine {
                label: format!("Pinned to the label {label}"),
                text: format!("deb{opt} {base}@{label}/ {dist} {comps}"),
            });
        }
        if !public {
            let host = base
                .split("://")
                .nth(1)
                .and_then(|h| h.split('/').next())
                .unwrap_or("");
            let scheme = base.split("://").next().unwrap_or("https");
            out.push(UseLine {
                label: "Login".into(),
                text: format!(
                    "printf 'machine {scheme}://{host}\\nlogin token\\npassword <token>\\n' | sudo tee /etc/apt/auth.conf.d/{}.conf; sudo chmod 600 /etc/apt/auth.conf.d/{}.conf",
                    r.name, r.name
                ),
            });
        }
        out.push(UseLine {
            label: "Upload".into(),
            text: format!(
                "curl -u token:<token> -T hello_1.0_amd64.deb '{base}upload/?dists={dist}'\npkgpod upload {} hello_1.0-1.dsc -s dists={dist}   # a source package with its files",
                r.name
            ),
        });
        if !dists.is_empty() {
            out.push(UseLine {
                label: "Dists".into(),
                text: dists.join(" "),
            });
        }
    }
    out
}

/// What How to install's Pin a snapshot pins a hosted deb repository's
/// clients to (or a deb mirror's that keeps its syncs as versions): the
/// version current at a time (`YYYYMMDDTHHMMSSZ`), or a label's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Pin {
    Time(String),
    Label(String),
}

impl Pin {
    /// What the chooser shows of it.
    pub(crate) fn text(&self) -> &str {
        match self {
            Pin::Time(t) | Pin::Label(t) => t,
        }
    }
}

/// Pin `at` of repository `r`: a time address that names a real time
/// (UTC, `YYYYMMDDTHHMMSSZ` or `YYYYMMDD`), else one of its labels; none
/// for anything else.
pub(crate) fn pin_of(app: &App, r: &pkgpod_engine::RepoInfo, at: &str) -> Option<Pin> {
    let at = at.trim();
    if pkgpod_engine::time_address(at).is_some() {
        return Some(Pin::Time(at.to_string()));
    }
    let labels = app.engine.labels(&r.name).ok()?;
    labels
        .iter()
        .any(|l| l.name == at)
        .then(|| Pin::Label(at.to_string()))
}

/// The pin shown first: the time of the current version, which a
/// machine pinned there keeps getting; none without a version.
pub(crate) fn default_pin(app: &App, r: &pkgpod_engine::RepoInfo) -> Option<Pin> {
    let v = app.engine.current(r).ok().flatten()?;
    Some(Pin::Time(time_stamp(v.created)))
}

/// How apt is pointed at a deb repository (a hosted one, or a mirror)
/// in How to install: its dist and components, whether that has source
/// packages, and how apt trusts it; and, for a mirror, what its dist's
/// Release says of it.
pub(crate) struct AptSource {
    pub(crate) dist: String,
    pub(crate) comps: String,
    pub(crate) has_src: bool,
    /// The keyring apt checks it with (a placeholder for a mirror signed
    /// by its upstream's key alone); empty: not signed.
    pub(crate) key: String,
    /// A mirror: its Release's `Origin` and `Label`, and whether its
    /// snapshots keep the upstream's `Valid-Until` (it is not re-signed
    /// and its Release has one), so apt must be told not to check it.
    pub(crate) origin: String,
    pub(crate) label: String,
    pub(crate) keeps_valid_until: bool,
    /// A mirror whose Release of the dist names its own snapshots, as
    /// a hosted repository's does: re-signed, keeping its syncs, with
    /// an address ([`pkgpod_deb::format::mirror_snapshots`]), and the
    /// upstream's Release names an Origin or a Label, without which
    /// apt reads no `Snapshots:`. A hosted repository whose Release of
    /// the dist has an Origin or a Label, the dist's own or the
    /// repository's ([`pkgpod_deb::format::dist_named`]): with an
    /// address, it names its own snapshots.
    pub(crate) own_snapshots: bool,
}

impl AptSource {
    /// Of deb repository `r`, its dist `want` (else the default).
    pub(crate) fn of(app: &App, r: &pkgpod_engine::RepoInfo, want: &str) -> AptSource {
        if r.kind == Kind::Mirror {
            let listing = mirror_listing(app, r);
            let dists = mirror_dists(app, r);
            let dist = Some(want.to_string())
                .filter(|d| dists.contains(d))
                .unwrap_or_else(|| deb_default_dist(app, r, &dists));
            let dist = if dist.is_empty() {
                "<dist>".into()
            } else {
                dist
            };
            let comps = mirror_comps(listing.as_deref(), r, &dist);
            let resign = r.setting_bool("resign");
            // What its Release says of itself, as its listing has it
            // (nothing while it has none).
            let said = listing
                .as_ref()
                .and_then(|x| x.dists.iter().find(|d| d.name == dist).cloned())
                .unwrap_or_default();
            return AptSource {
                comps,
                has_src: r.setting_bool("sources"),
                key: if resign {
                    format!("/etc/apt/keyrings/{}.asc", r.name)
                } else {
                    "<the upstream's key>".into()
                },
                keeps_valid_until: !resign && said.valid_until,
                own_snapshots: pkgpod_deb::format::mirror_snapshots(&r.settings).is_some()
                    && said.named,
                origin: said.origin,
                label: said.label,
                dist,
            };
        }
        let (_, dist, comps) = deb_dists(app, r, want);
        let mut e = pkgpod_engine::Edit::new(app.engine.objects(), current_root(app, r));
        let has_src = pkgpod_deb::source::dirs(&mut e)
            .map(|v| v.iter().any(|(_, d, _, _)| *d == dist))
            .unwrap_or(false);
        // A dist not made yet takes the repository's fields.
        let def = pkgpod_deb::format::dists(&mut e)
            .ok()
            .and_then(|mut d| d.remove(&dist))
            .unwrap_or_default();
        AptSource {
            dist,
            comps,
            has_src,
            key: if r.setting_bool("sign") {
                format!("/etc/apt/keyrings/{}.asc", r.name)
            } else {
                String::new()
            },
            origin: String::new(),
            label: String::new(),
            keeps_valid_until: false,
            own_snapshots: pkgpod_deb::format::dist_named(&r.settings, &def),
        }
    }

    /// The options of a one-line source pinned to a snapshot.
    pub(crate) fn pinned_opt(&self) -> String {
        let check = if self.keeps_valid_until {
            " check-valid-until=no"
        } else {
            ""
        };
        if self.key.is_empty() {
            format!(" [trusted=yes{check}]")
        } else {
            format!(" [signed-by={}{check}]", self.key)
        }
    }

    /// The trust lines of a .sources file pinned to a snapshot.
    pub(crate) fn pinned_trust(&self) -> String {
        let trust = if self.key.is_empty() {
            "Trusted: yes".to_string()
        } else {
            format!("Signed-By: {}", self.key)
        };
        if self.keeps_valid_until {
            format!("{trust}\nCheck-Valid-Until: no")
        } else {
            trust
        }
    }

    /// The setting that sends apt's snapshots of a mirror (its Release
    /// named by its `Label`, else its `Origin`) to `base`, before
    /// where the Release itself names (its upstream's `Snapshots:`);
    /// none where neither names it as apt's settings can (apt 2.8 takes
    /// snapshots only of a Release with one).
    pub(crate) fn snapshots_override(&self, base: &str) -> Option<String> {
        let word = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-._+".contains(c))
        };
        let (by, name) = if word(&self.label) {
            ("Label", &self.label)
        } else if word(&self.origin) {
            ("Origin", &self.origin)
        } else {
            return None;
        };
        Some(format!(
            "Acquire::Snapshots::URI::Override::{by}::{name} \"{base}@@SNAPSHOTID@/\";"
        ))
    }
}

/// How to install's lines that pin deb repository `r`'s clients (at its
/// address from `urls` on `host`, its dist `want`) to `pin`, for a
/// hosted repository or a mirror that keeps its syncs as versions:
/// - a time, with `apt --snapshot` and a deb822 `Snapshot:` where apt
///   finds where its snapshots are: a hosted repository's Release
///   files say so (`Snapshots:`, which it has with an address of its
///   own, and apt 2.8 reads only with an `Origin` or a `Label`), and a
///   re-signed mirror's ([`AptSource::own_snapshots`]); for another
///   mirror, whose Release is its upstream's (naming the upstream's
///   snapshots, if any), a setting of apt's sends them here
///   ([`AptSource::snapshots_override`]). Else at the time's address
///   (`@<time>/`, sent to the version current then);
/// - a label, at its address.
///
/// A mirror signed by its upstream alone serves its snapshots' Release
/// as the upstream signed it, its `Valid-Until` too: apt is told not to
/// check that. Labelled `Pinned to ...`: the Pin a snapshot way's.
pub(crate) fn snapshot_lines(
    app: &App,
    r: &pkgpod_engine::RepoInfo,
    urls: &[String],
    host: &str,
    want: &str,
    pin: &Pin,
) -> Vec<UseLine> {
    if r.format != "deb" || !(r.kind == Kind::Hosted || r.versioned_mirror()) {
        return Vec::new();
    }
    let base = base_url(app, r, urls, host);
    let src = AptSource::of(app, r, want);
    let (dist, comps) = (&src.dist, &src.comps);
    let (opt, trust) = (src.pinned_opt(), src.pinned_trust());
    let sources = |uri: &str, snapshot: &str| {
        format!(
            "sudo tee /etc/apt/sources.list.d/{}.sources <<'EOF'\nTypes: deb{}\nURIs: {uri}\nSuites: {dist}\nComponents: {comps}\n{snapshot}{trust}\nEOF",
            r.name,
            if src.has_src { " deb-src" } else { "" },
        )
    };
    let line = |label: String, text: String| UseLine { label, text };
    let at_address = |t: &str| {
        vec![
            line(
                "Pinned to a time: the version current then, at its time's address".into(),
                format!("deb{opt} {base}@{t}/ {dist} {comps}"),
            ),
            line(
                "Pinned to a time, in the .sources file".into(),
                sources(&format!("{base}@{t}/"), ""),
            ),
        ]
    };
    // Whether its Release files name its own snapshots, which apt reads.
    let own = match r.kind {
        Kind::Mirror => src.own_snapshots,
        _ => !urls.is_empty() && src.own_snapshots,
    };
    match pin {
        Pin::Time(t) if own => vec![
            line(
                "Pinned to a time (apt 2.7 or later): the version current then".into(),
                format!("sudo apt update --snapshot {t}\nsudo apt install --snapshot {t} <package>"),
            ),
            line(
                "Pinned to a time for good, in the .sources file".into(),
                sources(&base, &format!("Snapshot: {t}\n")),
            ),
        ],
        Pin::Time(t) if r.kind == Kind::Mirror => match src.snapshots_override(&base) {
            Some(conf) => vec![
                line(
                    "Pinned to a time: apt asks this mirror for its snapshots (once on each machine)"
                        .into(),
                    format!(
                        "echo '{conf}' | sudo tee /etc/apt/apt.conf.d/50{}-snapshots",
                        r.name
                    ),
                ),
                line(
                    "Pinned to a time (apt 2.7 or later): the version current then".into(),
                    format!(
                        "sudo apt{} update --snapshot {t}\nsudo apt install --snapshot {t} <package>",
                        if src.keeps_valid_until {
                            " -o Acquire::Check-Valid-Until=false"
                        } else {
                            ""
                        }
                    ),
                ),
                line(
                    "Pinned to a time for good, in the .sources file".into(),
                    sources(&base, &format!("Snapshot: {t}\n")),
                ),
            ],
            None => at_address(t),
        },
        Pin::Time(t) => at_address(t),
        Pin::Label(l) => vec![
            line(
                format!("Pinned to the label {l}"),
                format!("deb{opt} {base}@{l}/ {dist} {comps}"),
            ),
            line(
                format!("Pinned to the label {l}, in the .sources file"),
                sources(&format!("{base}@{l}/"), ""),
            ),
        ],
    }
}

/// `lines` with `snapshot` (pinned to a time or a label) put among
/// them: a label's in place of the label line `lines` has, a time's
/// before it.
pub(crate) fn with_snapshot(
    mut lines: Vec<UseLine>,
    snapshot: Vec<UseLine>,
    pin: &Pin,
) -> Vec<UseLine> {
    let labelled = |l: &UseLine| l.label.starts_with("Pinned to the label");
    if matches!(pin, Pin::Label(_)) {
        lines.retain(|l| !labelled(l));
    }
    let at = lines.iter().position(labelled).unwrap_or(lines.len());
    lines.splice(at..at, snapshot);
    lines
}

#[derive(Deserialize, Default)]
pub(crate) struct UseQ {
    #[serde(default)]
    pub(crate) dist: String,
    /// What Pin a snapshot pins to: a time or a label.
    #[serde(default)]
    pub(crate) at: String,
}

/// One way to use a repository, a tab of How to install: its steps.
pub struct Method {
    /// `steps`, `deb822`, `pin`, `publish` or `use` (one way for all).
    pub id: &'static str,
    pub label: &'static str,
    pub lead: String,
    pub steps: Vec<UseLine>,
}

/// How to install lines in ways to follow, and the lines beside them (a
/// deb repository's dists, a note): a deb repository's by step, as one
/// deb822 file, pinned to a label and, to who may write, publishing;
/// another format's in one way.
pub(crate) fn methods(format: &str, lines: Vec<UseLine>) -> (Vec<Method>, Vec<UseLine>) {
    let (aside, lines): (Vec<UseLine>, Vec<UseLine>) = lines
        .into_iter()
        .partition(|l| l.label == "Dists" || l.label == "Note");
    if format != "deb" {
        let one = Method {
            id: "use",
            label: "Use",
            lead: String::new(),
            steps: lines,
        };
        let ways = if one.steps.is_empty() {
            vec![]
        } else {
            vec![one]
        };
        return (ways, aside);
    }
    let has = |l: &UseLine, w: &str| l.label.to_lowercase().starts_with(w);
    let copy = |l: &&UseLine| UseLine {
        label: l.label.clone(),
        text: l.text.clone(),
    };
    // Logging in and the key come first in every way but publishing.
    let first: Vec<&UseLine> = lines
        .iter()
        .filter(|l| has(l, "log in") || l.label == "Login" || l.label == "Key")
        .collect();
    let key = lines.iter().any(|l| l.label == "Key");
    let way = |f: &dyn Fn(&UseLine) -> bool| -> Vec<UseLine> {
        first
            .iter()
            .chain(lines.iter().filter(|l| f(l)).collect::<Vec<_>>().iter())
            .map(copy)
            .collect()
    };
    let mut out = vec![
        Method {
            id: "steps",
            label: "Step by step",
            lead: if key {
                "The key, the source, then install.".into()
            } else {
                "The source, then install.".into()
            },
            steps: way(&|l| matches!(l.label.as_str(), "Source" | "Install" | "Sources")),
        },
        Method {
            id: "deb822",
            label: "deb822",
            lead: "One .sources file, for apt 2.x.".into(),
            steps: way(&|l| has(l, "or as deb822") || l.label == "Install"),
        },
        Method {
            id: "pin",
            label: "Pin a snapshot",
            lead: "Every version kept stays served: pin a machine to the version that was current at a time, or to what a label holds (it moves only when someone moves the label).".into(),
            steps: way(&|l| has(l, "pinned to")),
        },
    ];
    // A way with nothing of its own (only the key and the login) is
    // none.
    out.retain(|m| m.steps.len() > first.len());
    let publish: Vec<UseLine> = lines
        .iter()
        .filter(|l| for_publishing(&l.label))
        .map(|l| copy(&l))
        .collect();
    if !publish.is_empty() {
        out.push(Method {
            id: "publish",
            label: "Publish",
            lead: "Upload packages into a dist, with a token that may write here.".into(),
            steps: publish,
        });
    }
    (out, aside)
}

/// How to install a repository as its readers are told it where they need
/// no account of this server's (its root page, a host page): neither
/// publishing nor the note; for a public repository nothing that asks
/// for a token, nor what is left empty without it.
pub(crate) fn reader_lines(
    app: &App,
    caller: &Caller,
    r: &pkgpod_engine::RepoInfo,
    urls: &[String],
    host: &str,
    place: &str,
) -> Vec<UseLine> {
    let public = crate::serving::visibility(app, r).is_public();
    use_lines(app, caller, r, urls, host, place)
        .into_iter()
        .filter(|l| !for_publishing(&l.label) && !l.label.eq_ignore_ascii_case("note"))
        .filter_map(|l| {
            if !public {
                return Some(l);
            }
            let text = without_token(&l.text);
            (!text.is_empty()).then_some(UseLine {
                label: l.label,
                text,
            })
        })
        .collect()
}

/// Is a How to install line, by its label, for publishing (or for labels)?
/// Readers through a proxy or a group, and of a host page, do not.
pub(crate) fn for_publishing(label: &str) -> bool {
    let w = label.to_lowercase();
    w.starts_with("upload")
        || w.starts_with("a labelled")
        || w.starts_with("publish")
        || w.contains("deploy")
        || w.starts_with("push")
}

/// Where a How to install line wants a token: `<token>`, written escaped in
/// XML (Maven's settings.xml, NuGet's nuget.config) so that the XML is
/// whole as given.
const TOKEN: &str = "<token>";
const TOKEN_IN_XML: &str = "&lt;token&gt;";

/// Does this How to install text ask for a token?
fn asks_for_token(text: &str) -> bool {
    text.contains(TOKEN) || text.contains(TOKEN_IN_XML)
}

/// This How to install text as one who needs no token reads it: without
/// its lines that ask for one, nor a block (an XML element, a `{ }`
/// block) that had nothing else in it. Each line of a token instruction
/// is written to ask for one (a login is given the token, not told to
/// paste it; Maven's server entry is one line), so that this drops them
/// all and Make a token fills them all.
pub(crate) fn without_token(text: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    // The blocks open here: where each starts in `kept`, and whether a
    // line of it was dropped.
    let mut open: Vec<(usize, bool)> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if asks_for_token(t) {
            if let Some(b) = open.last_mut() {
                b.1 = true;
            }
            continue;
        }
        if t.starts_with("</") || t.starts_with('}') {
            if let Some((at, dropped)) = open.pop()
                && dropped
                && kept.len() == at + 1
            {
                kept.truncate(at);
                if let Some(b) = open.last_mut() {
                    b.1 = true;
                }
                continue;
            }
        } else if t.ends_with('{')
            || (t.starts_with('<')
                && t.ends_with('>')
                && !t.ends_with("/>")
                && !t.starts_with("<!")
                && !t.starts_with("<?")
                && t.matches('<').count() == 1)
        {
            open.push((kept.len(), false));
        }
        kept.push(line);
    }
    kept.join("\n")
}

/// This How to install text with `token` where it wants one (in XML escaped
/// as XML is, though a token of ours has nothing to escape).
pub(crate) fn with_token(text: &str, token: &str) -> String {
    text.replace(TOKEN, token)
        .replace(TOKEN_IN_XML, &crate::serving::html(token))
}

/// How to install a repository, as its How to install tab says it to `caller`,
/// from these addresses (the first is shown) and for this place (a deb
/// dist; empty: the default). A group's note names its members as far
/// as the caller may see them ([`crate::serving::group::sees_member`]),
/// a proxy's its upstream only to who sees it
/// ([`crate::serving::sees_upstream`]).
pub(crate) fn use_lines(
    app: &App,
    caller: &Caller,
    r: &pkgpod_engine::RepoInfo,
    urls: &[String],
    host: &str,
    want: &str,
) -> Vec<UseLine> {
    let places = usage_places(app, r);
    // The one asked for; a deb repository's default is one with packages.
    let place = if places.iter().any(|p| p == want) {
        want.to_string()
    } else if r.format == "deb" {
        deb_default_dist(app, r, &places)
    } else {
        places.first().cloned().unwrap_or_default()
    };
    let mut usage = with_names(app, r, usage(app, r, urls, host, &place));
    // Read by every user, each with credentials of their own: the lines
    // below ask for a token as a private repository's do.
    if crate::serving::visibility(app, r) == pkgpod_proto::Visibility::Internal {
        usage.insert(
            0,
            UseLine {
                label: "Log in (internal)".into(),
                text: format!(
                    "Every user of this server reads it, with a token of their own (for {n} or for every repository):\npkgpod token create {n}-read --repos {n}\nA client that sends none is asked to log in (401).",
                    n = r.name
                ),
            },
        );
    }
    if matches!(r.kind, Kind::Proxy | Kind::Group) {
        // Read through: nothing is published here and it has no labels.
        usage.retain(|l| !for_publishing(&l.label));
        // But a group's deploy member, named to every reader, takes what
        // is published here.
        let deploy = (r.kind == Kind::Group)
            .then(|| app.engine.deploy_of(r))
            .flatten();
        if let Some(d) = &deploy {
            usage.extend(deploy_lines(app, r, &d.name, urls, host, &place));
        }
        // The proxy's tab of what it keeps, by its name there.
        let kept = format!(
            "Publish to a hosted repository; this proxy's {} tab lists what is kept, to pin or remove.",
            if r.format == "files" {
                "Files"
            } else {
                "Packages"
            }
        );
        usage.push(UseLine {
            label: "Note".into(),
            text: if r.kind == Kind::Proxy && sees_upstream(app, caller, r) {
                format!(
                    "A proxy of {}: what is not here yet is fetched from it when first asked for, then kept.\n{kept}",
                    r.setting_str("upstream")
                )
            } else if r.kind == Kind::Proxy {
                format!(
                    "A proxy: what is not here yet is fetched from its upstream when first asked for, then kept.\n{kept}"
                )
            } else {
                let (shown, hidden) = crate::serving::group::shown_members(app, caller, r);
                let publish = match &deploy {
                    Some(d) => format!("Publishing here goes to {}, its first member.", d.name),
                    None => "Publish to one of them.".to_string(),
                };
                format!(
                    "A group of {}: for each package the first of them that has it answers.\n{publish}",
                    crate::serving::group::members_words(&shown, hidden)
                )
            },
        });
    }
    usage
}

/// How clients publish through group `g` to its deploy member `d`: the
/// publishing lines of its format's hosted repositories, at the group's
/// address (a group's labels aside, and `pkgpod upload`, which writes
/// through the API, not the group's address), then the token that
/// writes through it.
fn deploy_lines(
    app: &App,
    g: &pkgpod_engine::RepoInfo,
    d: &str,
    urls: &[String],
    host: &str,
    place: &str,
) -> Vec<UseLine> {
    let mut hosted = g.clone();
    hosted.kind = Kind::Hosted;
    let mut out: Vec<UseLine> = usage(app, &hosted, urls, host, place)
        .into_iter()
        .filter(|l| for_publishing(&l.label) && !l.label.to_lowercase().starts_with("a labelled"))
        .map(|mut l| {
            l.text = l
                .text
                .lines()
                .filter(|x| !x.trim_start().starts_with("pkgpod upload"))
                .collect::<Vec<_>>()
                .join("\n");
            l
        })
        .collect();
    // npm sends the token from .npmrc, which a public group's does not
    // name.
    if g.format == "npm" && crate::serving::visibility(app, g).is_public() {
        let base = base_url(app, g, urls, host);
        let nerf = base.split_once("://").map_or(base.as_str(), |x| x.1);
        for l in &mut out {
            l.text = format!("# .npmrc: //{nerf}:_authToken=<token>\n{}", l.text);
        }
    }
    out.push(UseLine {
        label: "Publish: token".into(),
        text: format!(
            "Publishing here goes to {d}: a token that may write {d}, and names both:\n{}",
            crate::serving::group::deploy_token_line(&g.name, d)
        ),
    });
    out
}

/// The How to install part for `place` (empty: the default), pinned to `at`
/// (a time or a label; empty: the current version's time), with
/// `token` in the commands that want one when one was just made.
pub(crate) fn use_render(
    app: &Arc<App>,
    caller: &Caller,
    r: &pkgpod_engine::RepoInfo,
    want: &str,
    at: &str,
    host: &str,
    token: Option<(&str, String)>,
) -> Response {
    let urls: Vec<String> = r.setting_list("urls");
    let places = usage_places(app, r);
    let place = if places.iter().any(|p| p == want) {
        want.to_string()
    } else if r.format == "deb" {
        deb_default_dist(app, r, &places)
    } else {
        places.first().cloned().unwrap_or_default()
    };
    // Who has not logged in is told what its root page tells anyone:
    // no publishing, no token, no note on what it reads from.
    let mut usage = match caller.is_anonymous() {
        true => reader_lines(app, caller, r, &urls, host, &place),
        false => use_lines(app, caller, r, &urls, host, &place),
    };
    // Pin a snapshot: the time or label asked for, else the current
    // version's time.
    let asked = Some(at.trim()).filter(|a| !a.is_empty());
    let chosen = asked.and_then(|a| pin_of(app, r, a));
    let pin_note = match (asked, &chosen) {
        (Some(a), None) => format!(
            "{a} is neither a time (YYYYMMDDTHHMMSSZ or YYYYMMDD, UTC) nor a label of {}",
            r.name
        ),
        _ => String::new(),
    };
    let pin = if r.format == "deb" && (r.kind == Kind::Hosted || r.versioned_mirror()) {
        chosen.or_else(|| default_pin(app, r))
    } else {
        None
    };
    if let Some(p) = &pin {
        let lines = snapshot_lines(app, r, &urls, host, &place, p);
        usage = with_snapshot(usage, lines, p);
    }
    let mut token_note = String::new();
    let made = token.as_ref().map(|(t, _)| *t);
    if let Some((t, note)) = token {
        for u in &mut usage {
            u.text = with_token(&u.text, t);
        }
        token_note = note;
    }
    let (mut ways, aside) = methods(&r.format, usage);
    // Lane k (P12a): One line first where it has a setup.sh (its
    // command takes a token just made; the script, read before it is
    // run, is as it is served), the other lines step by step.
    let mut one_script = String::new();
    if let Some((mut one, script)) =
        super::oneline::one_line(app, r, &base_url(app, r, &urls, host))
    {
        if let Some(t) = made {
            for u in &mut one.steps {
                u.text = with_token(&u.text, t);
            }
        }
        for w in ways.iter_mut().filter(|w| w.id == "use") {
            w.label = "Step by step";
        }
        ways.insert(0, one);
        one_script = script;
    }
    let role = crate::serving::role(app, caller, r);
    // Publishing, a way of its own, to who may write here.
    if role < Some(Role::Write) {
        ways.retain(|w| w.id != "publish");
    }
    // The way shown first: Pin a snapshot when a pin was asked for.
    let way = match ways.iter().find(|w| asked.is_some() && w.id == "pin") {
        Some(w) => w.id,
        None => ways.first().map_or("", |w| w.id),
    };
    let pin_labels = match &pin {
        Some(_) => app
            .engine
            .labels(&r.name)
            .unwrap_or_default()
            .into_iter()
            .map(|l| l.name)
            .collect(),
        None => Vec::new(),
    };
    render(&UsePart {
        repo: r.name.clone(),
        place: place.clone(),
        way,
        pin_at: pin
            .as_ref()
            .map(|p| p.text().to_string())
            .unwrap_or_default(),
        pin_labels,
        pin_note,
        can_write: role >= Some(Role::Write) && r.kind.versioned(),
        token_note,
        noun: match r.format.as_str() {
            "deb" => "dist",
            "rpm" => "group",
            "ipk" => "feed",
            "apk" => "branch/repository",
            _ => "repository",
        },
        dists: places
            .into_iter()
            .map(|d| {
                let on = d == place;
                (d, on)
            })
            .collect(),
        ways,
        aside,
        key: signing_key(app, r),
        guest: caller.is_anonymous(),
        public_url: if !caller.is_anonymous() && crate::serving::visibility(app, r).is_public() {
            base_url(app, r, &urls, host)
        } else {
            String::new()
        },
        key_url: format!("{}key.asc", base_url(app, r, &urls, host)),
        one_lines: one_script.lines().count(),
        one_script,
    })
}

/// What signs a repository's indexes, as How to install names it: the
/// key's name and the fingerprints of the keys that sign now (two
/// during its rotation); none for a repository that is not signed.
pub(crate) fn signing_key(app: &App, r: &pkgpod_engine::RepoInfo) -> Option<(String, Vec<String>)> {
    let signs = match (r.format.as_str(), r.kind) {
        ("deb" | "rpm" | "arch", Kind::Hosted) => {
            r.settings.get("sign").and_then(Value::as_bool) != Some(false)
        }
        ("deb", Kind::Mirror) => r.setting_bool("resign"),
        _ => false,
    };
    if !signs {
        return None;
    }
    let named = Some(r.setting_str("key")).filter(|k| !k.is_empty());
    let name = match named {
        Some(k) => k.to_string(),
        None => app.keys.list().ok()?.into_iter().find(|k| k.default)?.name,
    };
    let fprs = app
        .keys
        .signers(Some(&name))
        .ok()?
        .iter()
        .map(|k| grouped(&k.fingerprint()))
        .collect();
    Some((name, fprs))
}

pub(crate) async fn use_part(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
    Query(q): Query<UseQ>,
    headers: HeaderMap,
) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return v.part_err(e),
    };
    // It reads the repository's versions and files: off the runtime.
    let (caller, host) = (v.caller.clone(), host_of(&headers));
    tokio::task::spawn_blocking(move || use_render(&app, &caller, &r, &q.dist, &q.at, &host, None))
        .await
        .unwrap_or_else(|_| err_part(Error::Invalid(panicked())))
}

/// Makes a token for this repository only (read, or write when asked and
/// allowed) and shows the commands with it, once.
pub(crate) async fn use_token(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let write = form_get(&form, "write") == "on";
    let r = match app.repo_for(
        &v.caller,
        &repo,
        if write { Role::Write } else { Role::Read },
    ) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    let days: i64 = form_get(&form, "days").parse().unwrap_or(90);
    let name = format!(
        "{repo} {} ({})",
        if write { "upload" } else { "read" },
        when(Some(pkgpod_base::now()))
    );
    let req = api::TokenReq {
        name: name.clone(),
        repos: vec![repo.clone()],
        role: if write { Role::Write } else { Role::Read },
        expires_days: Some(days).filter(|d| *d > 0),
        login: false,
    };
    match api::token_create(State(app.clone()), v.who(), Json(req)).await {
        Ok((_, Json(t))) => {
            let token = s(&t["token"]);
            let note = format!(
                "These commands carry the token \"{name}\" ({}, {}); it is shown only now. Delete it under Account & tokens.",
                if write { "may upload" } else { "read only" },
                if days > 0 {
                    format!("expires in {days} days")
                } else {
                    "never expires".into()
                }
            );
            let (caller, host) = (v.caller.clone(), host_of(&headers));
            let place = form_get(&form, "place").to_string();
            let shown = tokio::task::spawn_blocking(move || {
                use_render(&app, &caller, &r, &place, "", &host, Some((&token, note)))
            })
            .await
            .unwrap_or_else(|_| err_part(Error::Invalid(panicked())));
            to_tab(shown)
        }
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serving::proxy::tests::{app, proxy_repo};
    use pkgpod_engine::RepoInfo;

    fn repo(app: &App, name: &str, format: &str, kind: Kind, settings: Value) -> RepoInfo {
        let n = pkgpod_engine::NewRepo {
            name: name.into(),
            format: format.into(),
            kind,
            storage: None,
            settings,
        };
        app.engine.create_repo(n, "test").unwrap()
    }

    /// How to install `r` at its address on pkg.example.org, as a server
    /// admin is told: (label, text).
    fn lines(app: &App, r: &RepoInfo) -> Vec<(String, String)> {
        lines_to(app, &admin(), r)
    }

    /// How to install `r` at its address on pkg.example.org, as `caller` is
    /// told: (label, text).
    fn lines_to(app: &App, caller: &Caller, r: &RepoInfo) -> Vec<(String, String)> {
        let urls = vec![format!("https://pkg.example.org/{}/", r.name)];
        use_lines(app, caller, r, &urls, "pkg.example.org", "")
            .into_iter()
            .map(|l| (l.label, l.text))
            .collect()
    }

    /// A server admin, who may read every repository.
    fn admin() -> Caller {
        Caller {
            user: Some(crate::auth::User {
                id: 0,
                name: "admin".into(),
                admin: true,
                disabled: false,
                created: 0,
            }),
            scope: None,
        }
    }

    /// A deb mirror's How to install is said from its listing (read as
    /// a sync ended): its dists, components and what its Release says,
    /// with no file of its tree read.
    #[test]
    fn console_use_of_a_mirror_reads_its_listing() {
        let (_d, app) = app();
        let pkg = "Package: hello\nVersion: 1.0\nArchitecture: amd64\n\n";
        let r = crate::jobs::mirror_index::test_mirror(&app, "dm", "public", pkg);
        std::fs::remove_dir_all(r.tree_dir()).unwrap();
        assert_eq!(usage_places(&app, &r), ["stable"]);
        let src = AptSource::of(&app, &r, "");
        assert_eq!(
            (src.dist.as_str(), src.comps.as_str(), src.origin.as_str()),
            ("stable", "main", "Acme")
        );
        let said = lines(&app, &r);
        assert!(
            said.iter()
                .any(|(_, t)| t.contains("https://pkg.example.org/dm/ stable main")),
            "{said:?}"
        );
    }

    /// A deb mirror's How to install names the components it keeps an
    /// index of, not all its Release names; a dist's other name
    /// (`stable`) as the dist it is.
    #[test]
    fn console_use_of_a_mirror_names_what_it_keeps() {
        let (_d, app) = app();
        let pkg = "Package: hello\nVersion: 1.0\nArchitecture: amd64\n\n";
        let r = crate::jobs::mirror_index::test_mirror(&app, "dm", "public", pkg);
        let dists = r.tree_dir().join("dists");
        std::fs::rename(dists.join("stable"), dists.join("trixie")).unwrap();
        std::os::unix::fs::symlink("trixie", dists.join("stable")).unwrap();
        let rel = "Origin: Acme\nSuite: stable\nCodename: trixie\nComponents: main contrib non-free\nArchitectures: amd64 arm64\n";
        std::fs::write(dists.join("trixie/Release"), rel).unwrap();
        let never = std::sync::atomic::AtomicBool::new(false);
        crate::jobs::mirror_index::refresh(&r, &never, &|_| {});
        assert_eq!(usage_places(&app, &r), ["trixie", "stable"]);
        // The mirror is set to sync stable: shown first, as named.
        assert_eq!(AptSource::of(&app, &r, "").dist, "stable");
        for want in ["", "trixie", "stable"] {
            assert_eq!(AptSource::of(&app, &r, want).comps, "main", "{want}");
        }
        let said = lines(&app, &r);
        assert!(
            said.iter()
                .any(|(_, t)| t.contains("https://pkg.example.org/dm/ stable main'")),
            "{said:?}"
        );
    }

    /// A deb mirror set to no dists whose listing lists no packages
    /// names its tree's dists, each with the components its Release
    /// says, else those it has directories of; not `main` alone.
    #[test]
    fn console_use_of_a_mirror_with_no_places_names_its_components() {
        let (_d, app) = app();
        let s = json!({"source": "rsync://127.0.0.1:1/debian/", "visibility": "public"});
        let r = repo(&app, "dm", "deb", Kind::Mirror, s);
        let dists = r.tree_dir().join("dists");
        let rel =
            "Suite: stable\nCodename: trixie\nComponents: main contrib\nArchitectures: amd64\n";
        std::fs::create_dir_all(dists.join("trixie")).unwrap();
        std::fs::write(dists.join("trixie/Release"), rel).unwrap();
        for d in ["main/binary-amd64", "non-free/source", "i18n"] {
            std::fs::create_dir_all(dists.join("bookworm").join(d)).unwrap();
        }
        std::fs::write(dists.join("bookworm/Release"), "Codename: bookworm\n").unwrap();
        let never = std::sync::atomic::AtomicBool::new(false);
        crate::jobs::mirror_index::refresh(&r, &never, &|_| {});
        assert_eq!(usage_places(&app, &r), ["bookworm", "trixie"]);
        let comps = |d: &str| AptSource::of(&app, &r, d).comps;
        assert_eq!(comps("trixie"), "main contrib");
        assert_eq!(comps("bookworm"), "main non-free");
    }

    /// How to install says the commands first where reading needs no
    /// token (a public repository), the token after them for uploads or
    /// private repositories; before them where reading needs one; never
    /// on the primary button; under one heading.
    #[tokio::test]
    async fn console_use_puts_the_token_where_it_is_needed() {
        let (_d, app) = app();
        let shown = |r: RepoInfo| {
            let app = app.clone();
            async move {
                let res = use_render(&app, &admin(), &r, "", "", "pkg.example.org", None);
                let body = axum::body::to_bytes(res.into_body(), 1 << 20)
                    .await
                    .unwrap();
                String::from_utf8_lossy(&body).into_owned()
            }
        };
        let public = repo(
            &app,
            "pub",
            "files",
            Kind::Hosted,
            json!({"visibility": "public"}),
        );
        let private = repo(&app, "priv", "files", Kind::Hosted, json!({}));
        let p = shown(public).await;
        let (ways, token) = (
            p.find("class=\"ways").unwrap(),
            p.find("token-fill").unwrap(),
        );
        assert!(ways < token, "{p}");
        assert!(
            p.contains("For uploads or private repositories, put a token in these commands."),
            "{p}"
        );
        let q = shown(private).await;
        let (ways, token) = (
            q.find("class=\"ways").unwrap(),
            q.find("token-fill").unwrap(),
        );
        assert!(
            token < ways && q.contains("Reading it needs a token"),
            "{q}"
        );
        for page in [&p, &q] {
            assert!(
                page.contains("<button class=\"btn small\" type=\"submit\">Make a token for "),
                "{page}"
            );
            assert!(
                page.contains("<h2>How to install</h2>") && !page.contains("How to use"),
                "{page}"
            );
        }
    }

    /// A mirror's snapshots are asked of it by apt's setting keyed by
    /// its Release's Label, else its Origin, as apt's configuration can
    /// name them (no spaces); none without either. Pinned to a snapshot,
    /// a mirror signed by its upstream alone is not checked for the
    /// upstream's Valid-Until.
    #[test]
    fn console_use_mirror_snapshots_override_by_label_else_origin() {
        let src = |origin: &str, label: &str| AptSource {
            dist: "stable".into(),
            comps: "main".into(),
            has_src: false,
            key: String::new(),
            origin: origin.into(),
            label: label.into(),
            keeps_valid_until: false,
            own_snapshots: false,
        };
        let base = "https://pkg.example.org/debian/";
        let at = "\"https://pkg.example.org/debian/@@SNAPSHOTID@/\";";
        assert_eq!(
            src("Debian", "Debian-Security").snapshots_override(base),
            Some(format!(
                "Acquire::Snapshots::URI::Override::Label::Debian-Security {at}"
            ))
        );
        assert_eq!(
            src("Acme", "Acme tools").snapshots_override(base),
            Some(format!(
                "Acquire::Snapshots::URI::Override::Origin::Acme {at}"
            ))
        );
        assert_eq!(src("", "").snapshots_override(base), None);
        assert_eq!(src("Acme Inc", "").snapshots_override(base), None);
        assert_eq!(src("", "").pinned_opt(), " [trusted=yes]");
        let mut up = src("Debian", "Debian");
        up.key = "<the upstream's key>".into();
        up.keeps_valid_until = true;
        assert_eq!(
            up.pinned_opt(),
            " [signed-by=<the upstream's key> check-valid-until=no]"
        );
        assert_eq!(
            up.pinned_trust(),
            "Signed-By: <the upstream's key>\nCheck-Valid-Until: no"
        );
    }

    /// A re-signed deb mirror that keeps its syncs, with an address,
    /// names its own snapshots in its Release where the upstream's
    /// names an Origin or a Label: Pin a snapshot gives `apt
    /// --snapshot` as for a hosted repository, and no setting of apt's
    /// to send them here. Without an address its Release names none of
    /// its own: the setting, as for a mirror signed by its upstream.
    #[test]
    fn console_use_pins_a_resigned_mirror_by_its_own_snapshots() {
        let (_d, app) = app();
        let n = pkgpod_engine::NewRepo {
            name: "mir".into(),
            format: "deb".into(),
            kind: Kind::Mirror,
            storage: None,
            settings: json!({"source": "http://127.0.0.1:9/", "dists": ["stable"]}),
        };
        app.engine.create_repo(n, "test").unwrap();
        // As it would be stored with its keyring and key.
        let set = |urls: Value| {
            let settings = json!({
                "source": "http://127.0.0.1:9/", "dists": ["stable"], "versions": true,
                "resign": true, "urls": urls,
            });
            app.db
                .write(|tx| {
                    tx.execute(
                        "UPDATE repos SET settings = ?1 WHERE name = 'mir'",
                        [settings.to_string()],
                    )
                })
                .unwrap();
            app.engine.repo("mir").unwrap()
        };
        let mir = set(json!(["https://pkg.example.org/mir/"]));
        let dist = mir.tree_dir().join("dists/stable");
        std::fs::create_dir_all(&dist).unwrap();
        let rel = "Origin: Acme\nLabel: AcmeArchive\nSuite: stable\nCodename: stable\nComponents: main\nArchitectures: amd64\n";
        std::fs::write(dist.join("Release"), rel).unwrap();
        std::fs::create_dir_all(dist.join("main/binary-amd64")).unwrap();
        let pkg = "Package: hello\nVersion: 1.0\nArchitecture: amd64\n\n";
        std::fs::write(dist.join("main/binary-amd64/Packages"), pkg).unwrap();
        // Its listing, as its sync would end.
        let never = std::sync::atomic::AtomicBool::new(false);
        crate::jobs::mirror_index::refresh(&mir, &never, &|_| {});
        let t = Pin::Time("20261101T000000Z".into());
        let all = |r: &RepoInfo| -> String {
            let urls = r.setting_list("urls");
            snapshot_lines(&app, r, &urls, "pkg.example.org", "stable", &t)
                .iter()
                .map(|l| format!("{}\n{}\n", l.label, l.text))
                .collect()
        };
        let own = all(&mir);
        for want in [
            "sudo apt update --snapshot 20261101T000000Z\n",
            "URIs: https://pkg.example.org/mir/\n",
            "Snapshot: 20261101T000000Z\nSigned-By: /etc/apt/keyrings/mir.asc\nEOF",
        ] {
            assert!(own.contains(want), "{want}: {own}");
        }
        assert!(
            !own.contains("Override") && !own.contains("Valid-Until"),
            "{own}"
        );
        let bare = all(&set(json!([])));
        let conf = "Acquire::Snapshots::URI::Override::Label::AcmeArchive";
        assert!(bare.contains(conf), "{bare}");
    }

    /// Pin a snapshot (hosted deb): a time or one of its labels is
    /// chosen; a time with `apt --snapshot` and a deb822 `Snapshot:`
    /// where the Release names its snapshots (an address of its own,
    /// with an Origin or a Label), else at the time's address; a label
    /// at its address, in place of the label line How to install has.
    #[test]
    fn console_use_pins_a_snapshot_by_time_or_label() {
        let (_d, app) = app();
        let ppa = repo(
            &app,
            "ppa",
            "deb",
            Kind::Hosted,
            json!({"sign": false, "origin": "Acme", "urls": "https://pkg.example.org/ppa/"}),
        );
        let time = "20261101T000000Z";
        assert_eq!(pin_of(&app, &ppa, time), Some(Pin::Time(time.into())));
        assert_eq!(
            pin_of(&app, &ppa, " 20261101 "),
            Some(Pin::Time("20261101".into()))
        );
        app.engine
            .label("ppa", "prod", None, "", false, "test")
            .unwrap();
        assert_eq!(pin_of(&app, &ppa, "prod"), Some(Pin::Label("prod".into())));
        for not in ["20261131", "20261101T250000Z", "nothing", ""] {
            assert_eq!(pin_of(&app, &ppa, not), None, "{not}");
        }
        let v = app.engine.current(&ppa).unwrap().unwrap();
        assert_eq!(
            default_pin(&app, &ppa),
            Some(Pin::Time(time_stamp(v.created)))
        );
        let urls = ppa.setting_list("urls");
        let host = "pkg.example.org";
        let t = Pin::Time(time.into());
        let lines = snapshot_lines(&app, &ppa, &urls, host, "", &t);
        let all: String = lines
            .iter()
            .map(|l| format!("{}\n{}\n", l.label, l.text))
            .collect();
        for want in [
            "sudo apt update --snapshot 20261101T000000Z\nsudo apt install --snapshot 20261101T000000Z <package>",
            "URIs: https://pkg.example.org/ppa/\n",
            "Snapshot: 20261101T000000Z\nTrusted: yes\nEOF",
        ] {
            assert!(all.contains(want), "{want}: {all}");
        }
        // Among the usage lines: before the label's; a label chosen
        // takes its line's place. Both are Pin a snapshot's.
        let usage = use_lines(&app, &admin(), &ppa, &urls, host, "");
        let with = with_snapshot(use_lines(&app, &admin(), &ppa, &urls, host, ""), lines, &t);
        let labels: Vec<String> = with.iter().map(|l| l.label.clone()).collect();
        let at = |w: &str| labels.iter().position(|l| l.starts_with(w)).unwrap();
        assert!(
            at("Pinned to a time") < at("Pinned to the label prod"),
            "{labels:?}"
        );
        let (ways, _) = methods("deb", with);
        let pin = ways.iter().find(|w| w.id == "pin").unwrap();
        assert_eq!(pin.label, "Pin a snapshot");
        let steps: Vec<&str> = pin.steps.iter().map(|l| l.label.as_str()).collect();
        assert_eq!(steps.len(), 4, "the login first: {steps:?}");
        assert!(steps[0] == "Login" && steps[1..].iter().all(|l| l.starts_with("Pinned")));
        let l = Pin::Label("prod".into());
        let lines = snapshot_lines(&app, &ppa, &urls, host, "", &l);
        let with = with_snapshot(usage, lines, &l);
        let pinned: Vec<&UseLine> = with
            .iter()
            .filter(|x| x.label.starts_with("Pinned"))
            .collect();
        assert_eq!(
            pinned.len(),
            2,
            "{pinned:?}",
            pinned = pinned.iter().map(|x| &x.label).collect::<Vec<_>>()
        );
        assert!(
            pinned[0]
                .text
                .contains("https://pkg.example.org/ppa/@prod/ ")
        );
        assert!(
            pinned[1]
                .text
                .contains("URIs: https://pkg.example.org/ppa/@prod/\n")
        );
        // No address of its own (or no Origin nor Label): the time's
        // address, which sends to the version current then.
        let bsp = repo(&app, "bsp", "deb", Kind::Hosted, json!({"sign": false}));
        let lines = snapshot_lines(&app, &bsp, &[], host, "", &t);
        assert!(
            lines[0].text.starts_with("deb [trusted=yes] http")
                && lines[0]
                    .text
                    .contains("/bsp/@20261101T000000Z/ <dist> main"),
            "{}",
            lines[0].text
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.text.contains("--snapshot") || l.text.contains("Snapshot:"))
        );
        let unnamed = repo(
            &app,
            "plain",
            "deb",
            Kind::Hosted,
            json!({"sign": false, "urls": "https://pkg.example.org/plain/"}),
        );
        let lines = snapshot_lines(&app, &unnamed, &unnamed.setting_list("urls"), host, "", &t);
        assert!(
            lines[0]
                .text
                .contains("https://pkg.example.org/plain/@20261101T000000Z/ ")
        );
        // A dist of ppa whose Release has neither field (its own set to
        // none): the time's address too; another of ppa's dists, named
        // by its own label, reads apt's snapshots.
        for (d, origin, label) in [("noble", "none", "none"), ("jammy", "none", "Acme")] {
            let p = json!({"name": d, "origin": origin, "label": label});
            app.engine.op("ppa", "dist-set", &p, "test", true).unwrap();
        }
        let ppa = app.engine.repo("ppa").unwrap();
        let lines = snapshot_lines(&app, &ppa, &urls, host, "noble", &t);
        assert!(
            lines[0]
                .text
                .contains("https://pkg.example.org/ppa/@20261101T000000Z/ noble main"),
            "{}",
            lines[0].text
        );
        let lines = snapshot_lines(&app, &ppa, &urls, host, "jammy", &t);
        assert!(lines[0].text.contains("--snapshot"), "{}", lines[0].text);
        // Not a hosted deb repository: none.
        let files = repo(&app, "f", "files", Kind::Hosted, json!({}));
        assert!(snapshot_lines(&app, &files, &[], host, "", &t).is_empty());
    }

    /// A group's note names the members the caller may read, and counts
    /// the others: an anonymous reader of a public group with a member
    /// that is not public is not told that member's name.
    #[test]
    fn a_group_s_note_names_only_the_member_names_the_caller_sees() {
        let (_d, app) = app();
        repo(
            &app,
            "hello",
            "files",
            Kind::Hosted,
            json!({"visibility": "public"}),
        );
        repo(&app, "acme", "files", Kind::Hosted, json!({}));
        let g = repo(
            &app,
            "pkgs",
            "files",
            Kind::Group,
            json!({"members": ["hello", "acme"], "visibility": "public"}),
        );
        note_lists(&lines(&app, &g), "hello, acme");
        let anon = lines_to(&app, &Caller::anonymous(), &g);
        note_lists(&anon, "hello and 1 other member");
        assert!(!text(&anon, "Note").contains("acme"), "{anon:#?}");
    }

    fn text<'a>(lines: &'a [(String, String)], label: &str) -> &'a str {
        lines
            .iter()
            .find(|(l, _)| l == label)
            .map(|(_, t)| t.as_str())
            .unwrap_or_else(|| panic!("no {label:?} line in {lines:#?}"))
    }

    /// A group still says what it reads, members by name.
    fn note_lists(lines: &[(String, String)], members: &str) {
        let note = text(lines, "Note");
        assert!(
            note.starts_with(&format!("A group of {members}: ")),
            "{note}"
        );
    }

    /// A go group is the one proxy: go is not told to fall back to
    /// proxy.golang.org or to direct fetches for what it does not have.
    #[test]
    fn a_go_group_s_usage_names_the_group_alone() {
        let (_d, app) = app();
        let hosted = repo(&app, "gomods", "go", Kind::Hosted, json!({}));
        let proxy = proxy_repo(&app, "go-public", "go", "http://127.0.0.1:9/");
        let g = repo(
            &app,
            "go-all",
            "go",
            Kind::Group,
            json!({"members": ["gomods", "go-public"]}),
        );
        let ls = lines(&app, &g);
        assert_eq!(
            text(&ls, "Environment"),
            "go env -w GOPROXY=https://pkg.example.org/go-all/\ngo env -w GONOSUMDB=<your module prefix>   # e.g. example.com/team/*: not in the public checksum database",
        );
        for (l, t) in &ls {
            assert!(
                !t.contains(",direct")
                    && !t.contains("proxy.golang.org")
                    && !t.contains("GOPRIVATE"),
                "{l}: {t}"
            );
        }
        note_lists(&ls, "gomods, go-public");
        // A hosted repository and a proxy are one proxy among others.
        for r in [hosted, proxy] {
            let ls = lines(&app, &r);
            let env = text(&ls, "Environment");
            assert!(
                env.starts_with(&format!(
                    "go env -w GOPROXY=https://pkg.example.org/{}/,https://proxy.golang.org,direct\n",
                    r.name
                )),
                "{}: {env}",
                r.name
            );
        }
    }

    /// A pypi group is the one index: pip is not told to add pypi.org.
    #[test]
    fn a_pypi_group_s_usage_has_no_extra_index() {
        let (_d, app) = app();
        let hosted = repo(&app, "py", "pypi", Kind::Hosted, json!({}));
        proxy_repo(&app, "pypi-public", "pypi", "http://127.0.0.1:9/");
        let g = repo(
            &app,
            "pypi-all",
            "pypi",
            Kind::Group,
            json!({"members": ["py", "pypi-public"]}),
        );
        let ls = lines(&app, &g);
        assert_eq!(
            text(&ls, "Install"),
            "pip install --index-url https://__token__:<token>@pkg.example.org/pypi-all/simple/ <project>",
        );
        for (l, t) in &ls {
            assert!(
                !t.contains("extra-index-url") && !t.contains("pypi.org"),
                "{l}: {t}"
            );
        }
        note_lists(&ls, "py, pypi-public");
        let ls = lines(&app, &hosted);
        assert!(
            text(&ls, "Install").contains("# or add --extra-index-url https://pypi.org/simple/"),
            "{ls:#?}"
        );
    }

    /// An npm group is the one registry: no scope is sent elsewhere. Its
    /// readers send no token while anyone may read it, which a public
    /// group with a private member is not.
    #[test]
    fn an_npm_group_s_usage_has_no_scope_line() {
        let (_d, app) = app();
        let hosted = repo(
            &app,
            "js",
            "npm",
            Kind::Hosted,
            json!({"visibility": "public"}),
        );
        let proxy = proxy_repo(&app, "npm-public", "npm", "http://127.0.0.1:9/");
        repo(&app, "js-sec", "npm", Kind::Hosted, json!({}));
        let mixed = repo(
            &app,
            "npm-mixed",
            "npm",
            Kind::Group,
            json!({"members": ["js-sec", "js"], "visibility": "public"}),
        );
        assert_eq!(
            text(&lines(&app, &mixed), ".npmrc"),
            "registry=https://pkg.example.org/npm-mixed/\n//pkg.example.org/npm-mixed/:_authToken=<token>"
        );
        let g = repo(
            &app,
            "npm-all",
            "npm",
            Kind::Group,
            json!({"members": ["js", "npm-public"], "visibility": "public"}),
        );
        let ls = lines(&app, &g);
        assert_eq!(
            text(&ls, ".npmrc"),
            "registry=https://pkg.example.org/npm-all/"
        );
        for (l, t) in &ls {
            assert!(
                l != "Or for one scope" && !t.contains("@team:registry"),
                "{l}: {t}"
            );
        }
        note_lists(&ls, "js, npm-public");
        // A hosted registry and a proxy still offer one for a scope.
        for r in [hosted, proxy] {
            let ls = lines(&app, &r);
            assert_eq!(
                text(&ls, "Or for one scope"),
                format!("@team:registry=https://pkg.example.org/{}/", r.name)
            );
        }
    }

    /// A maven group is a mirror of every repository a build names, so
    /// Maven asks nothing of Central but through it.
    #[test]
    fn a_maven_group_s_usage_mirrors_everything_to_it() {
        let (_d, app) = app();
        let hosted = repo(&app, "mvn", "maven", Kind::Hosted, json!({}));
        proxy_repo(&app, "central", "maven", "http://127.0.0.1:9/");
        let g = repo(
            &app,
            "maven.all",
            "maven",
            Kind::Group,
            json!({"members": ["mvn", "central"]}),
        );
        let ls = lines(&app, &g);
        let xml = text(&ls, "~/.m2/settings.xml");
        assert!(
            xml.contains(
                "  <mirrors>\n    <mirror>\n      <id>maven-all</id>\n      <mirrorOf>*</mirrorOf>\n      <url>https://pkg.example.org/maven.all/</url>\n    </mirror>\n  </mirrors>\n"
            ),
            "{xml}"
        );
        // Its token goes with the mirror's id.
        assert!(
            xml.contains(
                "  <servers>\n    <server><id>maven-all</id><username>token</username><password>&lt;token&gt;</password></server>\n  </servers>\n"
            ),
            "{xml}"
        );
        assert!(
            xml.starts_with("<settings>\n") && xml.ends_with("</settings>"),
            "{xml}"
        );
        note_lists(&ls, "mvn, central");
        // A hosted repository is one among others: no mirror.
        let ls = lines(&app, &hosted);
        let xml = text(&ls, "~/.m2/settings.xml");
        assert!(!xml.contains("mirror"), "{xml}");
    }

    /// A reader's copy of a How to install text has no line that asks for a
    /// token, nor a block that held only such lines (Maven's servers,
    /// a hosted repository's whole settings.xml, Terraform's
    /// credentials); what else is in a block stays (Gradle's url, a
    /// group's mirror), and a text that asks for none is as it was.
    #[test]
    fn usage_without_token_drops_the_blocks_left_empty() {
        let (_d, app) = app();
        let hosted = repo(&app, "mvn", "maven", Kind::Hosted, json!({}));
        let g = repo(
            &app,
            "mvn-all",
            "maven",
            Kind::Group,
            json!({"members": ["mvn"]}),
        );
        let tf = repo(&app, "tf", "terraform", Kind::Hosted, json!({}));
        let ls = lines(&app, &hosted);
        assert_eq!(without_token(text(&ls, "~/.m2/settings.xml")), "");
        assert_eq!(
            without_token(text(&ls, "Gradle")),
            "repositories {\n    maven {\n        url = uri(\"https://pkg.example.org/mvn/\")\n    }\n}"
        );
        let ls = lines(&app, &g);
        assert_eq!(
            without_token(text(&ls, "~/.m2/settings.xml")),
            "<settings>\n  <mirrors>\n    <mirror>\n      <id>mvn-all</id>\n      <mirrorOf>*</mirrorOf>\n      <url>https://pkg.example.org/mvn-all/</url>\n    </mirror>\n  </mirrors>\n</settings>"
        );
        let ls = lines(&app, &tf);
        assert_eq!(
            without_token(text(&ls, "~/.terraformrc (or TF_CLI_CONFIG_FILE)")),
            ""
        );
        let provider = text(&ls, "A provider");
        assert_eq!(without_token(provider), provider);
        // An empty block of its own stays; a line after a dropped one too.
        assert_eq!(without_token("a {\n}\nb = <token>\nc"), "a {\n}\nc");
    }

    /// How to install an internal repository, and a public group with an
    /// internal member, begins with the line on logging in and keeps
    /// the token lines of a private one; a public or private one has no
    /// such line.
    #[test]
    fn visibility_surface_internal_usage_has_the_login_line() {
        let (_d, app) = app();
        let mut made = Vec::new();
        for (name, vis) in [
            ("hello", "public"),
            ("acme", "internal"),
            ("tools", "private"),
        ] {
            made.push(repo(
                &app,
                name,
                "oci",
                Kind::Hosted,
                json!({"visibility": vis}),
            ));
        }
        // A files group of a public and an internal member.
        for (name, vis) in [("fhello", "public"), ("facme", "internal")] {
            repo(
                &app,
                name,
                "files",
                Kind::Hosted,
                json!({"visibility": vis}),
            );
        }
        let g = json!({"members": ["fhello", "facme"], "visibility": "public"});
        made.push(repo(&app, "pkgs", "files", Kind::Group, g));
        for r in &made {
            let ls = lines(&app, r);
            let internal = r.name == "acme" || r.name == "pkgs";
            let first = &ls[0];
            assert_eq!(
                first.0 == "Log in (internal)",
                internal,
                "{}: {ls:?}",
                r.name
            );
            assert_eq!(
                ls.iter().filter(|(l, _)| l == "Log in (internal)").count(),
                usize::from(internal),
                "{}",
                r.name
            );
            if internal {
                assert!(
                    first.1.contains(&format!(
                        "pkgpod token create {0}-read --repos {0}\n",
                        r.name
                    )),
                    "{}",
                    first.1
                );
            }
        }
        // docker logs in to pull from an internal registry, as from a
        // private one.
        let docker: Vec<String> = made[..3]
            .iter()
            .map(|r| {
                let ls = lines(&app, r);
                ls.into_iter()
                    .map(|(l, _)| l)
                    .find(|l| l.starts_with("Log in (") && l != "Log in (internal)")
                    .unwrap_or_default()
            })
            .collect();
        assert_eq!(
            docker,
            [
                "Log in (to push; pulling needs none)",
                "Log in (pull and push)",
                "Log in (pull and push)",
            ]
        );
        let files = lines(&app, &made[3]);
        let download = files.iter().find(|(l, _)| l == "Download");
        assert!(
            download.is_some_and(|(_, t)| t.contains(" -u token:<token> ")),
            "{files:?}"
        );
    }

    /// Make a token puts it in every line that logs in or gives a
    /// password, of every format and kind: in cargo's and dart pub's
    /// logins too, which once asked for a token to be pasted.
    #[test]
    fn a_made_token_is_in_every_login_line_of_usage() {
        let (_d, app) = app();
        let t = "made-up-for-the-test";
        let mut missed = Vec::new();
        for f in crate::registry::get().formats() {
            let id = f.id();
            let mut rs = Vec::new();
            if f.kinds().contains(&Kind::Hosted) {
                rs.push(repo(
                    &app,
                    &format!("{id}-hosted"),
                    id,
                    Kind::Hosted,
                    json!({}),
                ));
            }
            if f.proxy() {
                rs.push(repo(
                    &app,
                    &format!("{id}-proxy"),
                    id,
                    Kind::Proxy,
                    json!({"upstream": "http://127.0.0.1:9/"}),
                ));
            }
            if f.groups() && !rs.is_empty() {
                let members: Vec<&str> = rs.iter().map(|r| r.name.as_str()).collect();
                let g = repo(
                    &app,
                    &format!("{id}-group"),
                    id,
                    Kind::Group,
                    json!({ "members": members }),
                );
                rs.push(g);
            }
            for r in &rs {
                for (l, text) in lines(&app, r) {
                    if l == "Note" {
                        continue;
                    }
                    for line in with_token(&text, t).lines() {
                        let w = line.to_ascii_lowercase();
                        if ["login", "token add", "password"]
                            .iter()
                            .any(|x| w.contains(x))
                            && !line.contains(t)
                        {
                            missed.push(format!("{}: {l}: {line}", r.name));
                        }
                    }
                }
            }
        }
        assert!(missed.is_empty(), "no token in:\n{}", missed.join("\n"));
    }

    /// `html`'s text: its character references read, in one pass.
    fn unescaped(html: &str) -> String {
        let mut out = String::new();
        let mut rest = html;
        while let Some(i) = rest.find('&') {
            out.push_str(&rest[..i]);
            rest = &rest[i..];
            let Some(end) = rest.find(';') else { break };
            let name = &rest[1..end];
            let c = match name {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => name
                    .strip_prefix("#x")
                    .map(|h| u32::from_str_radix(h, 16))
                    .or_else(|| name.strip_prefix('#').map(|d| d.parse()))
                    .and_then(|n| n.ok())
                    .and_then(char::from_u32),
            };
            match c {
                Some(c) => {
                    out.push(c);
                    rest = &rest[end + 1..];
                }
                None => {
                    out.push('&');
                    rest = &rest[1..];
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// The How to install part of `r` as the console shows it once `token`
    /// was made for it, as text.
    async fn shown_with(app: &Arc<App>, r: &RepoInfo, token: &str) -> String {
        let made = Some((token, "made".to_string()));
        let res = use_render(
            app,
            &Caller::anonymous(),
            r,
            "",
            "",
            "pkg.example.org",
            made,
        );
        let body = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        unescaped(std::str::from_utf8(&body).unwrap())
    }

    /// Make a token puts it in every command that asks for one: in the
    /// XML of Maven's settings.xml and NuGet's nuget.config too, whose
    /// placeholder is written escaped so that the XML is whole as given.
    #[tokio::test]
    async fn a_made_token_fills_every_usage_placeholder() {
        assert_eq!(
            unescaped("&#60;a&#62; &amp;lt;b&#38;gt; &#x27;c&quot; &d"),
            "<a> &lt;b&gt; 'c\" &d"
        );
        let (_d, app) = app();
        let t = "made-up-for-the-test";
        for f in crate::registry::get().formats() {
            if !f.kinds().contains(&Kind::Hosted) {
                continue;
            }
            let f = f.id();
            let r = repo(&app, &format!("{f}-priv"), f, Kind::Hosted, json!({}));
            let page = shown_with(&app, &r, t).await;
            // Lane k (P12a): One line's command takes it; the script
            // folded below it is shown as it is served, whose own words
            // say PKGPOD_TOKEN=<token>: not a command to fill.
            let page = match page.split_once("<details class=\"more one-script\">") {
                Some((before, script)) => {
                    let one = format!("| sudo PKGPOD_TOKEN=\"{t}\" sh</pre>");
                    assert!(before.contains(&one), "{f}: One line without it: {before}");
                    let after = script.split_once("</details>").unwrap().1;
                    format!("{before}{after}")
                }
                None => page,
            };
            assert!(
                !page.contains("<token>") && !page.contains("&lt;token&gt;"),
                "{f}: a placeholder is left in {page}"
            );
        }
        let mvn = app.engine.repo("maven-priv").unwrap();
        let page = shown_with(&app, &mvn, t).await;
        assert!(
            page.contains(&format!(
                "<username>token</username><password>{t}</password></server>\n"
            )),
            "{page}"
        );
        let nu = app.engine.repo("nuget-priv").unwrap();
        let page = shown_with(&app, &nu, t).await;
        assert!(
            page.contains(&format!("<add key=\"ClearTextPassword\" value=\"{t}\" />")),
            "{page}"
        );
        // A group's, with its mirror.
        let g = repo(
            &app,
            "maven-all",
            "maven",
            Kind::Group,
            json!({"members": ["maven-priv"]}),
        );
        let page = shown_with(&app, &g, t).await;
        assert!(
            page.contains(&format!("<password>{t}</password>"))
                && page.contains("<mirrorOf>*</mirrorOf>"),
            "{page}"
        );
    }
}
