# pkgpod

A light package server for a team: it hosts, mirrors and serves
packages. Every hosted repository keeps its history: each change is a
version, labels make snapshots that stay reachable at their own address,
any two versions can be compared, and an old version can be made current
again. A mirror may keep each of its syncs as a version too.

Status: in development, nothing released.

- One binary (`pkgpod`), one SQLite database, local disks.
- **Debian**: repositories with signed indexes for every version, source
  packages, uploads by the console, the CLI, the API or `curl -T`;
  mirrors of an upstream archive (HTTP checking its signature, or
  rsync), re-signed with your key if you like, packages promoted from
  them; imports of existing apt repositories.
- **Files**: plain trees uploaded by path, or mirrored from a file server
  (rsync or HTTP listings).
- **OCI images**: a registry speaking the distribution spec (push, pull,
  referrers; tried with docker), images imported from other registries.
- **PyPI**: a simple index for pip, uploads as twine sends them;
  yanking.
- **npm**: a registry for npm (tried with npm 9); dist-tags,
  deprecation.
- **Cargo**: a registry for cargo (sparse index); `cargo publish`,
  yank, search.
- **Go**: a module proxy for go (`GOPROXY`); modules uploaded as their
  zip (`git archive`).
- **Alpine**: apk repositories by branch and repository, with an
  APKINDEX signed per version (tried with apk 2 and 3); mirrors of an
  Alpine mirror (HTTP or rsync).
- **RPM**: repositories for dnf and yum by group, with repodata made
  and signed per version (tried with dnf 4 and 5); mirrors of dnf
  repositories (HTTP checking repomd.xml's signature, or rsync).
- **Helm**: chart repositories (`index.yaml`) for `helm repo add`
  (tried with helm 3 and 4).
- **Maven**: repositories for `mvn deploy` and builds that depend on
  them, releases and SNAPSHOTs, metadata and checksums made here (tried
  with Maven 3.9).
- **RubyGems**: `gem push`, `gem install` and bundler (compact index),
  yanking (tried with RubyGems 3.6 and Bundler 2.6).
- **Arch**: pacman repositories with packages and databases signed
  (tried with pacman 7.1, `SigLevel = Required DatabaseRequired`);
  mirrors of an Arch Linux mirror (HTTP or rsync).
- **NuGet**: feeds for dotnet and NuGet (V3 API): push, restore,
  search, unlisting (tried with .NET 10).
- **Composer**: repositories for PHP's composer (packages.json, p2
  metadata), packages uploaded as zips (tried with Composer 2.11).
- **Conda**: channels for conda, mamba and micromamba, `.conda` and
  `.tar.bz2` packages (tried with conda 26.9 and micromamba 2.3).
- **CRAN**: repositories of R source packages for install.packages,
  older versions in the archive (tried with R 4.6).
- **ipk**: opkg feeds for OpenWrt and Yocto, Packages signed with
  usign (tried with OpenWrt 24.10's opkg, check_signature on).
- **Terraform/OpenTofu**: a registry of providers (signed SHA256SUMS)
  and modules, found through service discovery on its host (tried with
  Terraform 1.13 and OpenTofu 1.10).
- **Ansible Galaxy**: collections for ansible-galaxy publish and
  install (Galaxy API v3; tried with ansible-core 2.21 and 2.18).
- **Conan**: a Conan 2 remote, recipe and package revisions (tried with
  Conan 2.34 and 2.0).
- **Swift**: a Swift package registry (SE-0292) for SwiftPM's publish
  and package ids (tried with Swift 6.1).
- **Pub**: repositories for Dart and Flutter packages (hosted pub
  repository API v2): dart pub publish, get, retraction (tried with
  Dart 3.14).
- Repositories are reached by their own addresses (host name and path);
  a reverse proxy in front only provides certificates. A host's root
  that no repository has lists the repositories there and how to use
  each, under a title and Markdown of your own.
- Mirrors sync when asked or on a cron schedule; one page shows every
  mirror's schedule and the syncs of the next day, and syncs on the
  same storage take turns (`syncs_per_storage`).
- Proxy repositories (Go, Maven, npm, PyPI, Cargo, OCI, files): a
  public registry's packages, or a file server's files, fetched when
  asked for and kept, managed by hand (pin, evict, prefetch, a size
  limit), usable as the last member of a group.
- Management: a web console, a JSON API (`/api/v1`, described at
  `/api/v1/openapi.json`) and the `pkgpod` command, with one rights
  model (users, teams, roles per repository, scoped tokens).
- Trusted publishing: CI jobs (GitHub Actions, any OIDC issuer) log in
  with their OIDC token, as a trust rule allows, for a token that lasts
  minutes; no secret is kept in the CI. The server hands out the
  `pkgpod` command (`/cli/install.sh`), and `action.yml` makes
  publishing one step of a workflow.
- Webhooks: new versions, labels, ended jobs and a proxy's upstream
  failing or back, sent as JSON (signed with the time sent, when the
  hook has a secret), a GitHub `repository_dispatch`, a Slack line or
  a body of your own (Discord, Mattermost, ntfy), with a delivery log
  and retries.
- Running it: the server keeps its disks from filling (uploads refused,
  507, from `disk_refuse_percent`, 95% by default) and sheds load past
  `max_requests` requests at once (503), reads its stores through a
  share a day to find damaged files, answers `/healthz` and `/readyz`
  for systemd and reverse proxies, and says what is wrong and what
  fixes each (`pkgpod doctor`, `pkgpod admin doctor`); alerts go to
  webhooks and `/metrics`.
- Download statistics by package, version and day (`pkgpod downloads
  <repo>`), kept a year unless set otherwise; a status API, SVG badges
  for READMEs (`/.well-known/pkgpod/badges/<repo>/status.svg`; private
  repositories with a badge-only token) and `/metrics` for Prometheus.
- Group repositories (files, npm, PyPI, Maven, Go, Cargo, OCI): one
  address reading your hosted repositories before proxies of public
  registries, the first that has a package answering for it; a
  package name you have published, or reserved, never comes from a
  proxy, and a publish through the group goes to its deploy member
  (not OCI's).
- Cleanup rules (keep the newest N, pre-releases after N days, not
  downloaded for N days) for Debian, npm, Cargo, Helm and Go
  repositories, and for build directories in files repositories,
  previewed as a plan and run daily. Links in files repositories give
  stable addresses (`master/latest`).

## Quick start

```sh
pkgpod serve -c pkgpod.toml          # data_dir, listen (console + API), log
```

On a new database the server makes the user `admin` and writes its
password to `<data_dir>/admin-password`. Then, with the console at
`http://<listen>/` or the CLI:

```sh
pkgpod login -u admin --admin      # a server admin's token, for 90 days
pkgpod whoami                      # who it stands for, and until when
pkgpod key generate main "Team packages <packages@example.org>"   # or: key import; 409 if main exists (--replace)
pkgpod repo create ppa -s urls=https://ppa.example.org/ -s origin=Team
pkgpod op ppa dist-set name=noble components=main -y
pkgpod upload ppa hello_1.0_amd64.deb
pkgpod token create apt --repos ppa      # a read token for apt
```

Clients:

```sh
curl -fsSL -u token:<token> -o /etc/apt/keyrings/ppa.asc https://ppa.example.org/key.asc
echo 'deb [signed-by=/etc/apt/keyrings/ppa.asc] https://ppa.example.org/ noble main' \
  > /etc/apt/sources.list.d/ppa.list
```

Snapshots: `pkgpod label set ppa release-1`, then
`https://ppa.example.org/@release-1/` serves that version (npm
repositories: `<address>/-/label/release-1/`); `@12/` serves version
12, and `@20261101T000000Z/` (or `@20261101/`, the end of that day)
the version current then. apt finds them with `apt update --snapshot
20261101T000000Z` and nothing set on the client, where the repository
has an address and an `origin` or a `label` (one made with an address
gets its name as `origin`); a snapshot's Release files do not expire
and are signed by the current key.

Other formats are made the same way (`pkgpod repo create <name> --format
files|oci|pypi|npm|cargo|go|apk|rpm|helm|maven|gems|arch|nuget|composer|conda|cran|pub|ipk|terraform|galaxy|conan|swift`); each repository's page in the console says how its
clients use it.

## Backup, restore and upgrading

```sh
pkgpod admin backup /backups/pkgpod-$(date +%F)   # while the server runs
pkgpod admin check --deep                         # every version and blob
```

A backup holds the database, the signing keys and the content stores
(hard links when on the same filesystem); mirrors' trees only with
`--mirrors`, as they can be synced again. To restore, point the
configuration's `data_dir` at an empty directory and run
`pkgpod admin restore <backup>` before starting the server.

To upgrade, stop the server, replace the binary and start it: the
database is brought forward on start. An older pkgpod refuses data a
newer one has written.

## Documentation

- [Using repositories](docs/usage/README.md): the console, the API and
  the CLI, and a page for every format.
- [Operations](docs/operations.md): installing, configuration,
  listeners, storages and disk space, keys, backups, upgrades, health
  checks, doctor, monitoring.
- [Architecture](docs/architecture.md): the crates, the data, how a
  change and a request are handled.
- [Format plugins](docs/format-plugins.md): adding a repository format.
- [Development](docs/development.md): building, tests, conventions.

## Licence

AGPL-3.0-only. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
