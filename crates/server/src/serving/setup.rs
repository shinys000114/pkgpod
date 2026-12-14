// SPDX-License-Identifier: AGPL-3.0-only

//! Lane s (P11a): `<repository address>setup.sh` of a hosted deb, rpm
//! or apk repository (and of a deb mirror whose Release files are
//! signed with our key, `resign`): a POSIX sh script made from the
//! repository as it is now (its address, its dists, groups or branches,
//! its key's file) that sets a machine up to install from it. It reads
//! /etc/os-release and refuses, naming what is offered, where this
//! machine's release is not; installs the key; writes the source; runs
//! the update. A private repository's takes a read token from
//! `PKGPOD_TOKEN` and writes it where only root reads it. A setup.sh
//! the repository's tree holds is served in its place.

use pkgpod_engine::{Kind, RepoInfo, Version};

use crate::App;

/// The script of repository `r`, served at `base` (its address as the
/// request reached it), as of `version` (its current one): none where
/// it has none (not one of the formats, a mirror whose key is not
/// ours, a setup.sh of its own in its tree, an address that is not
/// plain).
pub(crate) fn script(
    app: &App,
    r: &RepoInfo,
    version: Option<&Version>,
    base: &str,
) -> Option<String> {
    let mirror = r.kind == Kind::Mirror && r.format == "deb" && r.setting_bool("resign");
    if r.kind != Kind::Hosted && !mirror {
        return None;
    }
    if let Some(v) = version
        && app
            .engine
            .objects()
            .resolve(&v.root, "setup.sh")
            .ok()
            .flatten()
            .is_some()
    {
        return None;
    }
    let private = !crate::serving::visibility(app, r).is_public();
    let places = || crate::console::usage_places(app, r);
    let (os, signed, key) = match r.format.as_str() {
        "deb" if mirror => {
            let comps = r.setting_list("components");
            let comps = if comps.is_empty() {
                vec!["main".to_string()]
            } else {
                comps
            };
            let dists = places()
                .into_iter()
                .map(|d| Dist {
                    name: d.clone(),
                    codename: d,
                    components: comps.clone(),
                })
                .collect();
            (Os::Deb(dists), true, String::new())
        }
        "deb" => {
            let root = version
                .map(|v| v.root)
                .unwrap_or_else(pkgpod_engine::tree::empty);
            let mut e = pkgpod_engine::Edit::new(app.engine.objects(), root);
            let dists = pkgpod_deb::format::dists(&mut e).ok()?;
            let dists = dists
                .into_iter()
                .map(|(name, d)| Dist {
                    codename: Some(d.codename)
                        .filter(|c| !c.is_empty())
                        .unwrap_or_else(|| name.clone()),
                    name,
                    components: d.components,
                })
                .collect();
            (Os::Deb(dists), r.setting_bool("sign"), String::new())
        }
        "rpm" => (Os::Rpm(places()), r.setting_bool("sign"), String::new()),
        "apk" => {
            let key = app.keys.rsa_key().ok()?.name.clone();
            (Os::Apk(places()), true, key)
        }
        _ => return None,
    };
    let s = Spec {
        name: r.name.clone(),
        base: base.to_string(),
        private,
        signed,
        key,
        os,
    };
    text(&s)
}

/// The answer of `text`; of a HEAD (`head`), its headers alone.
pub(crate) fn answer(text: String, head: bool) -> axum::response::Response {
    use axum::http::{HeaderValue, header};
    use axum::response::IntoResponse;
    let len = text.len();
    let mut r = if head {
        ().into_response()
    } else {
        text.into_response()
    };
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    r
}

/// A deb dist offered: its name (what a source names), the codename a
/// machine's release says that picks it, its components.
#[derive(Debug, Clone)]
struct Dist {
    name: String,
    codename: String,
    components: Vec<String>,
}

/// What a machine picks from: a deb repository's dists, an rpm one's
/// groups, an apk one's branch/repository pairs.
#[derive(Debug, Clone)]
enum Os {
    Deb(Vec<Dist>),
    Rpm(Vec<String>),
    Apk(Vec<String>),
}

/// What a script is made of.
#[derive(Debug, Clone)]
struct Spec {
    name: String,
    base: String,
    private: bool,
    /// Signed: its key installed (deb: else `Trusted: yes`; rpm: else
    /// `repo_gpgcheck=0`).
    signed: bool,
    /// apk: the file name of its key.
    key: String,
    os: Os,
}

/// Whether `s` is plain enough to be written in a script: what names,
/// dists and addresses hold.
fn plain(s: &str, also: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._+~".contains(c) || also.contains(c))
}

/// `s` quoted for sh.
fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The script of `s`; none where its name or address is not plain.
fn text(s: &Spec) -> Option<String> {
    if !plain(&s.name, "")
        || !plain(&s.base, ":/[]%@")
        || !(s.base.starts_with("http://") || s.base.starts_with("https://"))
        || !s.base.ends_with('/')
    {
        return None;
    }
    let (scheme, rest) = s.base.split_once("://")?;
    let origin = format!("{scheme}://{}", rest.split('/').next().unwrap_or(""));
    let (kind, pick_var) = match &s.os {
        Os::Deb(_) => ("deb", "PKGPOD_DIST"),
        Os::Rpm(_) => ("rpm", "PKGPOD_GROUP"),
        Os::Apk(_) => ("apk", "PKGPOD_BRANCH"),
    };
    let mut o = String::new();
    let name = &s.name;
    let base = &s.base;
    o.push_str(&format!(
        r#"#!/bin/sh
# Sets this machine up to install packages from {name}, a {kind}
# repository of pkgpod at {base}
# Made from the repository as it is now. Run it as root:
#
#   curl -fsSL {base}setup.sh | sudo sh
#
# A private repository takes a read token from PKGPOD_TOKEN:
#
#   curl -fsSL -u "token:$TOKEN" {base}setup.sh | sudo PKGPOD_TOKEN="$TOKEN" sh
#
# {pick_var} picks what to use where /etc/os-release does not say it.
# PKGPOD_ROOT sets up another root (an image being made) and runs no
# update.
set -eu

die() {{
    printf 'setup.sh: %s\n' "$*" >&2
    exit 1
}}

root=${{PKGPOD_ROOT:-}}
release="$root/etc/os-release"
if [ ! -r "$release" ]; then
    die "no $release: which release this machine runs is not known"
fi
# shellcheck source=/dev/null
. "$release"

name={qname}
base={qbase}
private={private}
if [ -z "$root" ] && [ "$(id -u)" -ne 0 ]; then
    die "run it as root (sudo sh)"
fi
if [ "$private" = 1 ] && [ -z "${{PKGPOD_TOKEN:-}}" ]; then
    die "$name is private: set PKGPOD_TOKEN to a read token of it (sudo PKGPOD_TOKEN=<token> sh)"
fi

# fetch URL FILE: with the token where the repository is private.
fetch() {{
    if command -v curl >/dev/null 2>&1; then
        if [ "$private" = 1 ]; then
            printf 'user = "token:%s"\n' "$PKGPOD_TOKEN" | curl -fsSL -K - -o "$2" "$1"
        else
            curl -fsSL -o "$2" "$1"
        fi
    elif command -v wget >/dev/null 2>&1; then
        if [ "$private" = 1 ]; then
            wget -q --header "Authorization: Bearer $PKGPOD_TOKEN" -O "$2" "$1"
        else
            wget -q -O "$2" "$1"
        fi
    else
        die "neither curl nor wget is installed: install one"
    fi
}}

"#,
        qname = q(name),
        qbase = q(base),
        private = u8::from(s.private),
    ));
    match &s.os {
        Os::Deb(dists) => deb(&mut o, s, dists, &origin),
        Os::Rpm(groups) => rpm(&mut o, s, groups),
        Os::Apk(pairs) => apk(&mut o, s, pairs, scheme, rest),
    }
    Some(o)
}

fn deb(o: &mut String, s: &Spec, dists: &[Dist], origin: &str) {
    let dists: Vec<&Dist> = dists
        .iter()
        .filter(|d| {
            plain(&d.name, "")
                && plain(&d.codename, "")
                && d.components.iter().all(|c| plain(c, "/"))
        })
        .collect();
    let offered: Vec<&str> = dists.iter().map(|d| d.name.as_str()).collect();
    o.push_str(&format!("offered={}\n", q(&offered.join(" "))));
    o.push_str("pick=${PKGPOD_DIST:-}\nif [ -z \"$pick\" ]; then\n");
    o.push_str("    for want in \"${VERSION_CODENAME:-}\" \"${UBUNTU_CODENAME:-}\"; do\n        case \"$want\" in\n");
    for d in &dists {
        let mut pats = vec![q(&d.codename)];
        if d.codename != d.name {
            pats.push(q(&d.name));
        }
        o.push_str(&format!(
            "            {}) pick={} ;;\n",
            pats.join(" | "),
            q(&d.name)
        ));
    }
    o.push_str("        esac\n        if [ -n \"$pick\" ]; then break; fi\n    done\nfi\n");
    o.push_str("case \"$pick\" in\n");
    for d in &dists {
        let comps = if d.components.is_empty() {
            "main".to_string()
        } else {
            d.components.join(" ")
        };
        o.push_str(&format!("    {}) comps={} ;;\n", q(&d.name), q(&comps)));
    }
    o.push_str(
        r#"    '') die "$name offers no dist for ${PRETTY_NAME:-this release} (${VERSION_CODENAME:-no codename}): it offers ${offered:-none yet} (PKGPOD_DIST=<dist> picks one)" ;;
    *) die "$name has no dist $pick: it offers ${offered:-none yet}" ;;
esac

"#,
    );
    if s.signed {
        o.push_str(
            r#"keyring="/etc/apt/keyrings/$name.asc"
mkdir -p "$root/etc/apt/keyrings"
fetch "${base}key.asc" "$root$keyring"
chmod 0644 "$root$keyring"
trust="Signed-By: $keyring"
"#,
        );
    } else {
        o.push_str("# Not signed (sign=false).\ntrust='Trusted: yes'\n");
    }
    o.push_str(&format!(
        r#"mkdir -p "$root/etc/apt/sources.list.d"
cat >"$root/etc/apt/sources.list.d/$name.sources" <<EOF
Types: deb
URIs: $base
Suites: $pick
Components: $comps
$trust
EOF
if [ "$private" = 1 ]; then
    origin={origin}
    mkdir -p "$root/etc/apt/auth.conf.d"
    conf="$root/etc/apt/auth.conf.d/$name.conf"
    (umask 077 && printf 'machine %s\nlogin token\npassword %s\n' "$origin" "$PKGPOD_TOKEN" >"$conf")
    chmod 0600 "$conf"
fi
if [ -z "$root" ]; then
    apt-get update </dev/null
    echo "$name ($pick) is set up: apt install <package>"
else
    echo "$name ($pick) is set up in $root: run apt-get update there"
fi
"#,
        origin = q(origin),
    ));
}

fn rpm(o: &mut String, s: &Spec, groups: &[String]) {
    let groups: Vec<&str> = groups
        .iter()
        .map(String::as_str)
        .filter(|g| plain(g, ""))
        .collect();
    o.push_str(&format!("offered={}\n", q(&groups.join(" "))));
    o.push_str(
        r#"pick=${PKGPOD_GROUP:-}
if [ -z "$pick" ]; then
    v=${VERSION_ID:-}
    major=${v%%.*}
    case " ${ID:-} " in
        *" fedora "*) mine="fc$major" ;;
        *)
            case " ${ID:-} ${ID_LIKE:-} " in
                *" rhel "* | *" centos "*) mine="el$major" ;;
                *) mine='' ;;
            esac
            ;;
    esac
    for g in $offered; do
        if [ "$g" = "$mine" ]; then pick=$g; fi
    done
    if [ -z "$pick" ]; then
        for g in $offered; do
            if [ "$g" = main ]; then pick=main; fi
        done
    fi
fi
found=''
for g in $offered; do
    if [ "$g" = "$pick" ]; then found=1; fi
done
if [ -z "$found" ]; then
    die "$name offers no group for ${PRETTY_NAME:-this release} (${pick:-none of el<n>, fc<n> or main}): it offers ${offered:-none yet} (PKGPOD_GROUP=<group> picks one)"
fi

repo="$root/etc/yum.repos.d/$name.repo"
mkdir -p "$root/etc/yum.repos.d"
"#,
    );
    if s.signed {
        o.push_str(
            r#"key="/etc/pki/rpm-gpg/RPM-GPG-KEY-pkgpod-$name"
mkdir -p "$root/etc/pki/rpm-gpg"
fetch "${base}key.asc" "$root$key"
chmod 0644 "$root$key"
if [ -z "$root" ]; then
    rpm --import "$key"
fi
check="repo_gpgcheck=1
gpgkey=file://$key"
"#,
        );
    } else {
        o.push_str("# Not signed (sign=false).\ncheck='repo_gpgcheck=0'\n");
    }
    o.push_str(
        r#"(umask 077 && cat >"$repo" <<EOF
[pkgpod-$name]
name=$name ($pick)
baseurl=$base$pick/
enabled=1
gpgcheck=0
$check
EOF
)
if [ "$private" = 1 ]; then
    printf 'username=token\npassword=%s\n' "$PKGPOD_TOKEN" >>"$repo"
    chmod 0600 "$repo"
else
    chmod 0644 "$repo"
fi
if [ -z "$root" ]; then
    if command -v dnf >/dev/null 2>&1; then
        dnf -q -y makecache --repo "pkgpod-$name" </dev/null
    else
        yum -q -y makecache </dev/null
    fi
    echo "$name ($pick) is set up: dnf install <package>"
else
    echo "$name ($pick) is set up in $root"
fi
"#,
    );
}

fn apk(o: &mut String, s: &Spec, pairs: &[String], scheme: &str, rest: &str) {
    let pairs: Vec<&str> = pairs
        .iter()
        .map(String::as_str)
        .filter(|p| plain(p, "/"))
        .collect();
    o.push_str(&format!(
        "offered={}\nkeyname={}\n",
        q(&pairs.join(" ")),
        q(&s.key)
    ));
    o.push_str(&format!(
        r#"pick=${{PKGPOD_BRANCH:-}}
if [ -z "$pick" ]; then
    v=${{VERSION_ID:-}}
    case "$v" in
        '') ;;
        *_alpha* | *_beta* | *_rc*) pick=edge ;;
        *) pick="v$(echo "$v" | cut -d. -f1,2)" ;;
    esac
fi
lines=''
for p in $offered; do
    case "$p" in
        "$pick"/*) lines="$lines $p" ;;
    esac
done
if [ -z "$pick" ] || [ -z "$lines" ]; then
    die "$name offers nothing for ${{PRETTY_NAME:-this release}} (${{pick:-no branch}}): it offers ${{offered:-none yet}} (PKGPOD_BRANCH=<branch> picks one)"
fi

# The token goes in the address, as apk takes it.
from=$base
if [ "$private" = 1 ]; then
    from="{scheme}://token:$PKGPOD_TOKEN@{rest}"
fi
mkdir -p "$root/etc/apk/keys"
fetch "${{base}}$keyname" "$root/etc/apk/keys/$keyname"
chmod 0644 "$root/etc/apk/keys/$keyname"
list="$root/etc/apk/repositories"
touch "$list"
for p in $lines; do
    if ! grep -qxF "$from$p" "$list"; then
        echo "$from$p" >>"$list"
    fi
done
if [ "$private" = 1 ]; then
    chmod 0600 "$list"
fi
if [ -z "$root" ]; then
    apk update </dev/null
    echo "$name ($pick) is set up: apk add <package>"
else
    echo "$name ($pick) is set up in $root"
fi
"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(os: Os, private: bool, signed: bool) -> Spec {
        Spec {
            name: "acme".into(),
            base: "http://127.0.0.1:9/acme/".into(),
            private,
            signed,
            key: "pkgpod-0123abcd.rsa.pub".into(),
            os,
        }
    }

    /// Runs `script` with `env` and /etc/os-release of `release`, its
    /// root a new directory: its status, what it said, and the root.
    fn run(script: &str, release: &str, env: &[(&str, &str)]) -> (bool, String, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        std::fs::write(d.path().join("etc/os-release"), release).unwrap();
        let mut c = std::process::Command::new("sh");
        c.arg("-c")
            .arg(script)
            .env("PKGPOD_ROOT", d.path())
            .env_remove("PKGPOD_TOKEN");
        for (k, v) in env {
            c.env(k, v);
        }
        let out = c.output().unwrap();
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), said, d)
    }

    fn read(d: &tempfile::TempDir, p: &str) -> String {
        std::fs::read_to_string(d.path().join(p)).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    fn mode(d: &tempfile::TempDir, p: &str) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(d.path().join(p))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    /// A deb repository's: its dist picked by the release's codename, or
    /// refused naming those offered; a private one's token written where
    /// root alone reads it, refused without one.
    #[test]
    fn setup_sh_of_a_deb_repository() {
        let dists = vec![
            Dist {
                name: "stable".into(),
                codename: "trixie".into(),
                components: vec!["main".into(), "contrib".into()],
            },
            Dist {
                name: "noble".into(),
                codename: "noble".into(),
                components: vec![],
            },
        ];
        let s = text(&spec(Os::Deb(dists.clone()), false, false)).unwrap();
        let trixie = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nVERSION_CODENAME=trixie\n";
        let (ok, said, d) = run(&s, trixie, &[]);
        assert!(ok, "{said}");
        assert_eq!(
            read(&d, "etc/apt/sources.list.d/acme.sources"),
            "Types: deb\nURIs: http://127.0.0.1:9/acme/\nSuites: stable\nComponents: main contrib\nTrusted: yes\n"
        );
        assert!(said.contains("acme (stable) is set up in"), "{said}");
        let (ok, said, _) = run(
            &s,
            "PRETTY_NAME=\"Debian 12\"\nVERSION_CODENAME=bookworm\n",
            &[],
        );
        assert!(!ok);
        assert!(
            said.contains("acme offers no dist for Debian 12 (bookworm): it offers stable noble"),
            "{said}"
        );
        let (ok, said, d) = run(
            &s,
            "VERSION_CODENAME=bookworm\n",
            &[("PKGPOD_DIST", "noble")],
        );
        assert!(ok, "{said}");
        assert!(
            read(&d, "etc/apt/sources.list.d/acme.sources")
                .contains("Suites: noble\nComponents: main\n")
        );
        let (ok, said, _) = run(&s, trixie, &[("PKGPOD_DIST", "sid")]);
        assert!(
            !ok && said.contains("acme has no dist sid: it offers stable noble"),
            "{said}"
        );

        let s = text(&spec(Os::Deb(dists), true, false)).unwrap();
        let (ok, said, _) = run(&s, trixie, &[]);
        assert!(
            !ok && said.contains("acme is private: set PKGPOD_TOKEN"),
            "{said}"
        );
        let (ok, said, d) = run(&s, trixie, &[("PKGPOD_TOKEN", "hello-token")]);
        assert!(ok, "{said}");
        let conf = "etc/apt/auth.conf.d/acme.conf";
        assert_eq!(
            read(&d, conf),
            "machine http://127.0.0.1:9\nlogin token\npassword hello-token\n"
        );
        assert_eq!(mode(&d, conf), 0o600);
        assert!(!said.contains("hello-token"), "{said}");
    }

    /// An rpm repository's: its group picked by the release (el<n>,
    /// fc<n>, else main), a private one's .repo kept from others.
    #[test]
    fn setup_sh_of_an_rpm_repository() {
        let groups = vec!["el9".to_string(), "fc43".into(), "main".into()];
        let s = text(&spec(Os::Rpm(groups), true, false)).unwrap();
        let rocky = "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.6\"\n";
        let (ok, said, d) = run(&s, rocky, &[("PKGPOD_TOKEN", "hello-token")]);
        assert!(ok, "{said}");
        let repo = read(&d, "etc/yum.repos.d/acme.repo");
        assert_eq!(
            repo,
            "[pkgpod-acme]\nname=acme (el9)\nbaseurl=http://127.0.0.1:9/acme/el9/\nenabled=1\ngpgcheck=0\nrepo_gpgcheck=0\nusername=token\npassword=hello-token\n"
        );
        assert_eq!(mode(&d, "etc/yum.repos.d/acme.repo"), 0o600);
        let (ok, said, d) = run(&s, "ID=fedora\nVERSION_ID=43\n", &[("PKGPOD_TOKEN", "t")]);
        assert!(ok, "{said}");
        assert!(
            read(&d, "etc/yum.repos.d/acme.repo").contains("baseurl=http://127.0.0.1:9/acme/fc43/")
        );
        let (ok, said, d) = run(&s, "ID=opensuse\nVERSION_ID=15\n", &[("PKGPOD_TOKEN", "t")]);
        assert!(ok, "{said}");
        assert!(read(&d, "etc/yum.repos.d/acme.repo").contains("/main/"));
        let s = text(&spec(Os::Rpm(vec!["el9".into()]), false, false)).unwrap();
        let (ok, said, _) = run(
            &s,
            "PRETTY_NAME=\"Fedora 43\"\nID=fedora\nVERSION_ID=43\n",
            &[],
        );
        assert!(!ok, "{said}");
        assert!(
            said.contains(
                "acme offers no group for Fedora 43 (none of el<n>, fc<n> or main): it offers el9"
            ),
            "{said}"
        );
    }

    /// An apk repository's: the release's branch and its repositories,
    /// a line each, once; its key fetched (here from nowhere: refused).
    #[test]
    fn setup_sh_of_an_apk_repository() {
        let pairs = vec![
            "v3.22/main".to_string(),
            "v3.22/extra".into(),
            "edge/main".into(),
        ];
        let s = text(&spec(Os::Apk(pairs), false, true)).unwrap();
        assert!(
            s.contains(
                "offered='v3.22/main v3.22/extra edge/main'\nkeyname='pkgpod-0123abcd.rsa.pub'\n"
            ),
            "{s}"
        );
        let (ok, said, _) = run(&s, "PRETTY_NAME=\"Alpine 3.21\"\nVERSION_ID=3.21.4\n", &[]);
        assert!(
            !ok && said
                .contains("acme offers nothing for Alpine 3.21 (v3.21): it offers v3.22/main"),
            "{said}"
        );
        // Past the choice, the key is fetched: from an address nothing
        // answers, so it stops there with nothing written after.
        let (ok, _, d) = run(&s, "VERSION_ID=3.22.1\n", &[]);
        assert!(!ok);
        assert!(!d.path().join("etc/apk/repositories").exists());
    }

    /// What is not plain is not written in a script.
    #[test]
    fn setup_sh_only_of_plain_names() {
        let mut s = spec(
            Os::Rpm(vec!["el9".into(), "a b".into(), "x'y".into()]),
            false,
            false,
        );
        assert!(text(&s).unwrap().contains("offered='el9'\n"));
        s.base = "http://127.0.0.1:9/a'b/".into();
        assert!(text(&s).is_none());
        s.base = "ftp://127.0.0.1/acme/".into();
        assert!(text(&s).is_none());
    }
}
