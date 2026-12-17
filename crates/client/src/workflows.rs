// SPDX-License-Identifier: AGPL-3.0-only
//! Discovery and guided commands. Keep existing wire contracts and stdout stable.
use crate::{
    args::{Commit, Upload},
    display::{localized as t, print, print_json},
    http::{Api, Error, Result, file_path, read, repo_name},
    transfer,
};
use clap::Subcommand;
use pkgpod_model::{self as m, ProfileInput, RepositoryProfile, StartupReport};
use std::{
    io::{self, IsTerminal, Write},
    path::PathBuf,
};

pub(crate) fn format_id(input: &str) -> Result<String> {
    let lower = input.trim().to_ascii_lowercase();
    let id = match lower.as_str() {
        "apt" | "ubuntu" | "debian" | "ppa" => "deb",
        "dnf" | "yum" | "fedora" => "rpm",
        "docker" | "oras" => "oci",
        "python" | "pip" => "pypi",
        "node" => "npm",
        "rust" => "cargo",
        "alpine" => "apk",
        "pacman" => "arch",
        "golang" => "go",
        "rubygems" => "gems",
        "dart" => "pub",
        "r" => "cran",
        "opkg" => "ipk",
        "ansible" => "galaxy",
        "file" | "raw" => "files",
        v => v,
    };
    if !m::REPOSITORY_FORMATS.contains(&id) {
        return Err(Error::input(t(
            "Unknown format. Run pkgpod guide formats.",
            "알 수 없는 형식입니다. pkgpod guide formats 로 확인하세요.",
        )));
    }
    Ok(id.to_owned())
}
fn example(id: &str) -> &'static str {
    match id {
        "files" => "builds/app.zip",
        "deb" => "pool/main/demo_1.0_amd64.deb",
        "rpm" => "Packages/demo-1.0.x86_64.rpm",
        "oci" => "docker push REGISTRY/demo/app:1.0",
        "helm" => "demo-1.0.0.tgz",
        "apk" => "x86_64/demo-1.0-r0.apk",
        "arch" => "demo-1.0-1-x86_64.pkg.tar.zst",
        "ipk" => "demo_1.0_aarch64.ipk",
        "pypi" => "demo-1.0-py3-none-any.whl",
        "npm" => "demo-1.0.0.tgz",
        "cargo" => "demo-1.0.0.crate",
        "maven" => "org/example/demo/1.0/demo-1.0.jar",
        "go" => "demo.zip (go.mod)",
        "gems" => "demo-1.0.gem",
        "nuget" => "Demo.1.0.0.nupkg",
        "composer" => "demo.zip (composer.json)",
        "pub" => "demo.tar.gz (pubspec.yaml)",
        "cran" => "demo_1.0.tar.gz",
        "conda" => "demo-1.0-0.conda",
        "terraform" => "modules/example/demo/aws/1.0.0.tar.gz",
        "galaxy" => "example-demo-1.0.0.tar.gz",
        "conan" => "demo/1.0/_/_/RREV/conanfile.py",
        "swift" => "scope/demo/1.0.0.zip",
        _ => unreachable!(),
    }
}
fn introduction() -> &'static str {
    t("Choose a task
  Publish packages     pkgpod guide apt  |  pkgpod guide formats
  Browse versions      pkgpod repo list  |  pkgpod file list NAME --limit 50
  Keep a local copy    pkgpod source create --help (mirror)
  Cache on demand      pkgpod source create --help (proxy)
  Combine repos        pkgpod group preview --help
  Copy one version     pkgpod repo fork NAME --version 1 --to demo
  Check permissions    pkgpod repo access NAME
  Server settings      pkgpod settings list
Teams contain users. Groups combine repositories. Uploads create versions. Public distribution pins a version separately.",
 "작업 선택
  패키지 게시          pkgpod guide apt  |  pkgpod guide formats
  저장소와 파일 조회   pkgpod repo list  |  pkgpod file list NAME --limit 50
  외부 저장소 동기화   pkgpod source create --help (mirror)
  요청 시 캐시         pkgpod source create --help (proxy)
  저장소 묶기          pkgpod group preview --help
  한 버전 복사         pkgpod repo fork NAME --version 1 --to demo
  내 권한 확인         pkgpod repo access NAME
  서버 설정 검색       pkgpod settings list
팀은 사용자 묶음이고 그룹은 저장소 묶음입니다. 게시할 때마다 새 버전이 생기며 공개 배포는 선택한 버전에 고정됩니다.")
}

fn formats(json: bool) -> Result<()> {
    let modes = |id: &str| {
        if m::registry_proxy(id) {
            "proxy"
        } else {
            "mirror/proxy"
        }
    };
    if json {
        let rows = m::REPOSITORY_FORMATS.iter().map(|id| serde_json::json!({
            "format": id, "example": example(id), "mirror": !m::registry_proxy(id),
            "proxy": true, "hosted": true, "group": true,
            "proxy_conditional": m::registry_proxy(id) || matches!(*id, "apk" | "helm" | "cran"),
            "fork": if m::registry_proxy(id) { "cached" } else if *id=="cran" {"selected/cached"} else {"selected"}
        })).collect::<Vec<_>>();
        return print_json(&rows);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{}",
        t("FORMAT\tSOURCES\tEXAMPLE", "형식\t업스트림 방식\t예시")
    )?;
    for id in m::REPOSITORY_FORMATS {
        writeln!(out, "{id}\t{}\t{}", modes(id), example(id))?;
    }
    writeln!(
        out,
        "{}",
        t(
            "Hosted and group support is available for all formats. Proxying depends on upstream metadata. Forks copy a selected version or its cached files.",
            "모든 형식에서 직접 게시와 그룹을 지원합니다. 프록시는 원본 메타데이터에 따라 제한되며 포크는 선택한 버전이나 캐시된 파일을 복사합니다."
        )
    )?;
    Ok(())
}

fn recipe(id: &str) -> String {
    let sample = example(id);
    let intro = t(
        "Create a working repository. Example input",
        "저장소를 만들고 예시 경로를 확인하세요.",
    );
    let mut msg = format!("{intro}\n  pkgpod repo create demo --format {id}\n");
    if id == "oci" {
        return format!("{msg}  {sample}\n  pkgpod repo access demo");
    }
    let path = sample.split(' ').next().unwrap();
    let local = path.rsplit('/').next().unwrap();
    msg += &format!(
        "  pkgpod package upload demo ./{local} --path {path} --expected-version 0 --request-id demo-1\n"
    );
    let key = if matches!(id, "deb" | "rpm") {
        msg += "  pkgpod key create archive --uid 'Demo Archive <archive@example.org>'\n";
        " --key archive --repo-key"
    } else {
        ""
    };
    let review = t(
        "Review the host, signing and access first. For public access use distribution publish --help.",
        "주소와 서명, 접근 범위를 확인하세요. 공개 절차는 distribution publish --help 로 확인하세요.",
    );
    format!(
        "{msg}  pkgpod distribution preview demo --version 1 --format {id} --host packages.example.org --prefix demo{key}\n{review}\n  pkgpod distribution install demo\n  pkgpod distribution files demo"
    )
}

pub fn guide(topic: Option<&str>, json: bool) -> Result<()> {
    let message = match topic {
        None => introduction().to_owned(),
        Some("formats") => return formats(json),
        Some(topic) => recipe(&format_id(topic)?),
    };
    if json {
        print_json(&serde_json::json!({"topic":topic,"guide":message}))
    } else {
        writeln!(io::stdout(), "{message}")?;
        Ok(())
    }
}

fn ask(label: &str) -> Result<String> {
    eprint!("{label} ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().to_owned())
}

pub fn creation(
    name: Option<String>,
    format: Option<String>,
    mode: &str,
    interactive: bool,
    yes: bool,
    json: bool,
) -> Result<(String, Option<String>)> {
    if mode != "hosted" {
        let cmd = match mode {
            "group" => "pkgpod group preview --help",
            "fork" => "pkgpod repo fork --help",
            _ => "pkgpod source create --help",
        };
        return Err(Error::input(format!("{mode} → {cmd}")));
    }
    if interactive && (json || !io::stdin().is_terminal() || !io::stderr().is_terminal()) {
        return Err(Error::input(t(
            "Supply NAME and --format, or use --interactive in a terminal.",
            "이름과 --format 을 지정하거나 터미널에서 --interactive 를 사용하세요.",
        )));
    }
    let name = match name {
        Some(name) => name,
        None if interactive => ask(t("Repository name", "저장소 이름"))?,
        None => return Err(Error::input("pkgpod repo create NAME --format files")),
    };
    repo_name(&name)?;
    let id = match format {
        Some(f) => Some(format_id(&f)?),
        None if interactive => {
            eprintln!("{}", m::REPOSITORY_FORMATS.join(", "));
            let f = ask(t("Format [files]", "형식 [files]"))?;
            Some(format_id(if f.is_empty() { "files" } else { &f })?)
        }
        None => None,
    };
    if id.as_deref() == Some("oci") && !m::valid_oci_component(&name) {
        return Err(Error::input(
            "Use a lowercase OCI component, e.g. demo-images",
        ));
    }
    if interactive && !yes {
        eprintln!(
            "{} · {name} · {}",
            t(
                "Hosted, no public distribution",
                "직접 게시, 공개 배포 없음"
            ),
            id.as_deref().unwrap_or("files")
        );
        if !matches!(
            ask(t("Create? [y/N]", "생성할까요? [y/N]"))?.as_str(),
            "y" | "Y" | "yes" | "예"
        ) {
            return Err(Error::input(t("Cancelled", "취소했습니다")));
        }
    }
    Ok((name, id))
}
fn profiles_url(api: &Api) -> reqwest::Url {
    api.root.join("repository-profiles").unwrap()
}
async fn profiles(api: &Api) -> Result<Vec<RepositoryProfile>> {
    read(
        api.client
            .get(profiles_url(api))
            .query(&[("readable", "true")]),
    )
    .await
}
async fn profile(api: &Api, name: &str) -> Result<RepositoryProfile> {
    repo_name(name)?;
    profiles(api)
        .await?
        .into_iter()
        .find(|p| p.name == name)
        .ok_or_else(|| {
            Error::input(t(
                "Unknown repository. Run pkgpod repo list.",
                "저장소를 찾을 수 없습니다. pkgpod repo list 로 확인하세요.",
            ))
        })
}
impl crate::display::Row for RepositoryProfile {
    const HEADER: &'static str = "NAME\tMODE\tFORMAT\tPUBLIC\tBROWSE\tREVISION";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        let public = self
            .published
            .as_deref()
            .map(|f| format!("{f} v{}", self.version.unwrap_or_default()))
            .unwrap_or_else(|| "-".into());
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            self.name, self.mode, self.format, public, self.browse, self.revision
        )
    }
}
pub async fn show(api: &Api, name: Option<String>, json: bool) -> Result<()> {
    match name {
        Some(name) => print(&profile(api, &name).await?, json),
        None => print(&profiles(api).await?, json),
    }
}
pub async fn save(api: &Api, input: ProfileInput, dry: bool, json: bool) -> Result<()> {
    if dry {
        return print_json(&input);
    }
    let result: RepositoryProfile = read(api.client.post(profiles_url(api)).json(&input)).await?;
    print(&result, json)?;
    if !json {
        eprintln!("{} pkgpod guide {}", t("Next", "다음 단계"), result.format);
    }
    Ok(())
}
pub async fn configure(
    api: &Api,
    name: String,
    format: Option<String>,
    browse: Option<bool>,
    expected: u64,
    dry: bool,
    json: bool,
) -> Result<()> {
    if format.is_none() && browse.is_none() {
        return Err(Error::input("Specify --format or --browse true|false"));
    }
    let current = profile(api, &name).await?;
    if current.revision != expected {
        return Err(Error::conflict("Refresh with pkgpod repo show NAME"));
    }
    let format = match format {
        Some(f) => format_id(&f)?,
        None => current.format,
    };
    save(
        api,
        ProfileInput {
            name,
            format,
            browse: browse.unwrap_or(current.browse),
            expected_revision: Some(expected),
        },
        dry,
        json,
    )
    .await
}
pub async fn published(
    api: &Api,
    name: String,
    directory: String,
    after: Option<String>,
    generation: Option<String>,
    json: bool,
) -> Result<()> {
    repo_name(&name)?;
    let q = m::PublishedQuery {
        name,
        directory: directory.trim_end_matches('/').into(),
        after: after.unwrap_or_default(),
        generation,
    };
    let page: m::PublishedPage = read(
        api.client
            .post(api.root.join("published-directory").unwrap())
            .json(&q),
    )
    .await?;
    if json {
        return print_json(&page);
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{}",
        t("PATH\tBYTES\tSHA-256", "경로\t바이트\tSHA-256")
    )?;
    for item in &page.items {
        if item.path.ends_with('/') {
            writeln!(out, "{}", item.path)?;
        } else {
            writeln!(out, "{}\t{}\t{}", item.path, item.size, item.sha256)?;
        }
    }
    if page.more
        && let Some(last) = page.items.last()
    {
        eprintln!("--generation {} --after {:?}", page.generation, last.path);
    }
    Ok(())
}

#[derive(Debug, Subcommand)]
pub enum Settings {
    /// Show public branding or apply a complete edited JSON export with its revision.
    Branding {
        /// JSON saved from --json settings branding. Preview is the default.
        #[arg(long)]
        input: Option<PathBuf>,
        /// Persist the public name, logos and appearance for the whole instance.
        #[arg(long, requires = "input")]
        apply: bool,
    },
    /// Save repository definitions and review metadata without credentials.
    Export {
        #[arg(long)]
        output: PathBuf,
    },
    /// Preview creation of hosted repositories. Apply only with --apply.
    Import {
        input: PathBuf,
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        #[arg(long)]
        apply: bool,
        /// Grant access to matching existing principals on new repositories.
        #[arg(long)]
        include_grants: bool,
    },
    /// Match names or environment variables. Use --changed for pending changes.
    #[command(visible_alias = "search")]
    List {
        query: Option<String>,
        #[arg(long)]
        changed: bool,
    },
    /// Show an exact key, its source and when it applies.
    #[command(visible_alias = "explain", visible_alias = "show")]
    Get { name: String },
    /// Show changes pending restart.
    Diff,
}

pub async fn settings(api: &Api, action: Settings, json: bool) -> Result<()> {
    let (term, exact, changed) = match action {
        Settings::Branding { input, apply } => {
            let url = api.root.join("branding").unwrap();
            let current: m::Branding = read(api.client.get(url.clone())).await?;
            let value = if let Some(path) = input {
                use std::io::Read;
                let mut raw = Vec::new();
                std::fs::File::open(path)?
                    .take((m::MAX_JSON_BYTES + 1) as u64)
                    .read_to_end(&mut raw)?;
                if raw.len() > m::MAX_JSON_BYTES {
                    return Err(Error::input(t(
                        "Branding file too large",
                        "브랜드 설정 파일이 너무 큽니다",
                    )));
                }
                let next: m::Branding = serde_json::from_slice(&raw).map_err(|_| {
                    Error::input(t(
                        "Use a complete JSON export from pkgpod --json settings branding",
                        "pkgpod --json settings branding 으로 내보낸 전체 JSON을 사용하세요",
                    ))
                })?;
                if apply {
                    read(api.client.put(url).json(&next)).await?
                } else {
                    if next.revision != current.revision {
                        return Err(Error::input(t(
                            "Branding changed. Export the latest revision.",
                            "브랜드 설정이 바뀌었습니다. 최신 설정을 다시 내보내세요.",
                        )));
                    }
                    if !json {
                        eprintln!(
                            "{}",
                            t(
                                "Preview only. Public values are validated on --apply.",
                                "미리보기입니다. --apply 실행 시 공개 항목이 검증됩니다."
                            )
                        );
                    }
                    next
                }
            } else {
                current
            };
            if json {
                return print_json(&value);
            }
            println!(
                "{} · {} · v{}\n{}\n{} · {} · {}",
                value.name,
                value.environment,
                value.revision,
                value.description,
                value.mode,
                value.color,
                value.density
            );
            println!(
                "{}: {} / {} / {}",
                t("Logo, dark logo, favicon", "로고, 어두운 테마 로고, 파비콘"),
                !value.logo.is_empty(),
                !value.dark_logo.is_empty(),
                !value.favicon.is_empty()
            );
            eprintln!(
                "{}",
                t(
                    "Export with pkgpod --json settings branding. All fields are public.",
                    "pkgpod --json settings branding 으로 내보내세요. 모든 필드는 공개됩니다."
                )
            );
            return Ok(());
        }
        Settings::Export { output } => {
            let data = crate::inspect::report(api, "configuration", &Default::default()).await?;
            let mut file = tempfile::NamedTempFile::new_in(
                output.parent().unwrap_or(std::path::Path::new(".")),
            )?;
            serde_json::to_writer_pretty(&mut file, &data)
                .map_err(|_| Error::input("Failed to write configuration"))?;
            file.flush()?;
            file.persist_noclobber(&output).map_err(|e| e.error)?;
            return crate::inspect::show(
                &serde_json::json!({"file":output,"repositories":data["repositories"].as_array().map(Vec::len)}),
                json,
            );
        }
        Settings::Import {
            input,
            apply,
            include_grants,
            ..
        } => {
            use std::io::Read;
            let mut bytes = Vec::new();
            std::fs::File::open(input)?
                .take(8388609)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 8388608 {
                return Err(Error::input("Manifest exceeds 8 MiB"));
            }
            let manifest: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|_| Error::input("Invalid manifest JSON"))?;
            let body=serde_json::to_vec(&serde_json::json!({"manifest":manifest,"include_grants":include_grants,"apply":apply}))
                .map_err(|_| Error::input("Invalid manifest JSON"))?;
            if body.len() > m::MAX_JSON_BYTES {
                return Err(Error::input(
                    "Import exceeds 2 MiB. Split the repository list into smaller manifests.",
                ));
            }
            let plan = api
                .read(
                    api.client
                        .post(api.root.join("configuration/import").unwrap())
                        .header(reqwest::header::CONTENT_TYPE, "application/json")
                        .body(body),
                )
                .await?;
            return crate::inspect::show(&plan, json);
        }
        Settings::List { query, changed } => (query.unwrap_or_default(), false, changed),
        Settings::Get { name } => (name, true, false),
        Settings::Diff => (String::new(), false, true),
    };
    let mut report: StartupReport = read(api.client.get(api.root.join("startup").unwrap())).await?;
    let term = term.to_lowercase();
    report.settings.retain(|r| {
        (!changed || r.changed)
            && [&r.name, &r.environment].iter().any(|key| {
                if exact {
                    key.eq_ignore_ascii_case(&term)
                } else {
                    key.to_lowercase().contains(&term)
                        || [
                            (
                                "저장장치 디스크 캐시 데이터 경로 storage disk",
                                &["storage", "volume", "cache", "data"][..],
                            ),
                            (
                                "로그인 인증 보안 security login",
                                &["oidc", "passkey", "auth", "tls", "cert", "key"],
                            ),
                            (
                                "호스트 서버 도메인 포트 주소 network",
                                &["listen", "host", "port", "origin", "bind"],
                            ),
                            (
                                "미러 프록시 동기화 원본 upstream",
                                &["proxy", "mirror", "upstream", "sync"],
                            ),
                            ("한도 업로드 용량 quota size", &["upload", "limit", "bytes"]),
                            ("자동화 연동 automation", &["github", "mcp", "webhook"]),
                        ]
                        .iter()
                        .any(|(terms, patterns)| {
                            terms.contains(&term) && patterns.iter().any(|p| r.name.contains(p))
                        })
                }
            })
    });
    if exact && report.settings.is_empty() {
        return Err(Error::input(t(
            "Unknown setting. Try pkgpod settings list.",
            "알 수 없는 설정입니다. pkgpod settings list 로 확인하세요.",
        )));
    }
    print(&report, json)?;
    if !json {
        if let Some(error) = report.error {
            eprintln!("{error}");
        }
        if exact {
            let row = &report.settings[0];
            eprintln!(
                "{} · {} · {:?}",
                row.environment, row.format, row.overridden
            );
        }
        eprintln!(
            "{}",
            t(
                "Read only. Edit the host configuration or service, then run pkgpod config check --host before restarting.",
                "읽기 전용입니다. 호스트에서 설정이나 서비스를 수정하고 재시작 전에 pkgpod config check --host 로 확인하세요."
            )
        );
    }
    Ok(())
}

#[derive(Debug, Subcommand)]
pub enum Package {
    /// Inspect a pinned file and optionally verify a local copy against the catalog.
    Provenance {
        name: String,
        path: String,
        #[arg(long)]
        version: Option<u64>,
        #[arg(long)]
        local: Option<PathBuf>,
    },
    /// List or search original package files by path or digest.
    #[command(visible_alias = "search")]
    List {
        name: String,
        query: Option<String>,
        #[arg(long)]
        version: Option<u64>,
        #[arg(long,default_value_t=100,value_parser=clap::value_parser!(u16).range(1..=1000))]
        limit: u16,
        #[arg(long, requires = "version")]
        after: Option<String>,
    },
    /// Publish one package file. APT defaults to pool/main/. Other layouts may require --path.
    Upload {
        name: String,
        local: PathBuf,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        format: Option<String>,
        #[command(flatten)]
        commit: Commit,
        #[arg(long)]
        dry_run: bool,
    },
}

pub async fn package(api: &Api, action: Package, json: bool) -> Result<()> {
    match action {
        Package::Provenance {
            name,
            path,
            version,
            local,
        } => {
            repo_name(&name)?;
            file_path(&path)?;
            let mut data: serde_json::Value = api
                .read(
                    api.client
                        .get(api.root.join("inspection").unwrap())
                        .query(&[("view", "provenance"), ("repo", &name), ("path", &path)])
                        .query(&[("version", version)]),
                )
                .await?;
            if let Some(local) = local {
                let mut file = tokio::fs::File::open(local).await?;
                let meta = file.metadata().await?;
                if !meta.is_file()
                    || data["size"] != meta.len()
                    || data["sha256"] != transfer::describe(&mut file, meta.len()).await?.sha256
                {
                    return Err(Error::input(
                        "Local file does not match the pinned size and SHA-256",
                    ));
                }
                data["local_verified"] = true.into();
            }
            crate::inspect::show(&data, json)
        }
        Package::List {
            name,
            query,
            version,
            limit,
            after,
        } => {
            let mut req = api
                .client
                .get(api.repo(&name, "files")?)
                .query(&[("limit", limit)]);
            if let Some(q) = query {
                req = req.query(&[("q", q)]);
            }
            if let Some(v) = version {
                req = req.query(&[("version", v)]);
            }
            if let Some(path) = after {
                req = req.query(&[("after", path)]);
            }
            let page: m::Snapshot = read(req).await?;
            print(&page, json)
        }
        Package::Upload {
            name,
            local,
            path,
            format,
            commit,
            dry_run,
        } => {
            repo_name(&name)?;
            crate::request_id(&commit.request_id)?;
            let filename = local
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| Error::input("Expected a UTF-8 filename"))?;
            let id = format.as_deref().map(format_id).transpose()?;
            if id.as_deref() == Some("oci") {
                return Err(Error::input(
                    "Use docker push or ORAS. Run pkgpod guide oci.",
                ));
            }
            let path = match (path, id.as_deref()) {
                (Some(p), _) => p,
                (None, Some("maven" | "conan" | "terraform" | "swift")) => {
                    return Err(Error::input("Specify --path. See pkgpod guide FORMAT."));
                }
                (None, Some("deb")) => format!("pool/main/{filename}"),
                (None, None) if filename.ends_with(".deb") || filename.ends_with(".dsc") => {
                    format!("pool/main/{filename}")
                }
                _ => filename.to_owned(),
            };
            file_path(&path)?;
            if dry_run {
                let meta = tokio::fs::metadata(&local).await?;
                if !meta.is_file() {
                    return Err(Error::input("Expected a regular file"));
                }
                return print_json(
                    &serde_json::json!({"name":name,"path":path,"bytes":meta.len(),"expected_version":commit.expected_version,"request_id":commit.request_id}),
                );
            }
            let version = transfer::publish(
                api,
                &name,
                None,
                commit,
                vec![Upload { path, local }],
                vec![],
                transfer::PublishOptions {
                    collect_dsc: true,
                    attributes: None,
                },
            )
            .await?;
            print(&version, json)?;
            if !json {
                eprintln!(
                    "{}",
                    t(
                        "Version saved. Public distribution is unchanged. See pkgpod distribution preview --help.",
                        "새 버전을 저장했습니다. 공개 배포는 유지됩니다. pkgpod distribution preview --help 로 확인하세요."
                    )
                );
            }
            Ok(())
        }
    }
}
