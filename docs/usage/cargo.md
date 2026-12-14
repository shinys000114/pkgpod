# Cargo

A Cargo repository is a registry for cargo with a sparse index
(`index/config.json` and `index/<prefix>/<name>`, made per request),
downloads, `cargo publish`, `cargo yank`, `cargo search` and
`cargo owner --list`. Crate owners are pkgpod's rights: who may write
to the repository (`pkgpod grant`), listed to those who may write (a
reader gets one placeholder); `cargo owner --add` is refused.

Repositories, versions, labels, tokens and rights are the same for every
format: see [the common part](README.md). On this page the repository
is `crates`, served at `https://pkg.example.org/crates/`, and `<token>`
is a pkgpod token (`pkgpod token create`).

## Kinds

| Kind | What it is |
|------|------------|
| `hosted` | Crates published with cargo; every change is a version. |
| `proxy` | A cache of another sparse registry (crates.io's index unless told otherwise): crates fetched when first asked for, then kept. |
| `group` | One registry reading other Cargo repositories in order. |

## Settings

Hosted repositories have the common settings and cleanup rules:

| Setting | Default | |
|---------|---------|-|
| `description` | empty | What the repository is for. |
| `urls` | none | Addresses it is served at (`https://host/path/`); without one, `/<name>/` on every serving listener. |
| `visibility` | `private` | Who may read it without a grant: `public` (anyone), `internal` (every user who logs in), `private`. |
| `keep_versions` | `50` | Versions kept besides labelled ones and the current one. |
| `keep_days` | `30` | Versions younger than this many days are kept too. |
| `cleanup_keep_last` | `0` | Cleanup: keep this many newest versions of each crate (0: all). |
| `cleanup_prerelease_days` | `0` | Cleanup: remove pre-releases added more than this many days ago (0: never). |
| `cleanup_unused_days` | `0` | Cleanup: remove versions added, and last downloaded if ever, more than this many days ago (0: never; needs download counts kept at least as long). |
| `cleanup_max` | `50` | Cleanup: when the daily run would remove more versions than this, it removes none; preview and apply such a cleanup by hand. |

Removing a version breaks lockfiles that name it, so set cleanup rules
with care; `pkgpod cleanup crates` shows what they remove now, `-y`
applies it.

Proxies and groups: see [Proxy of crates.io](#proxy-of-cratesio) and
[Groups](#groups).

## Creating a repository

In the console: **New repository**, then **Cargo**, a name, and under
**More settings** the addresses and its visibility.

With the CLI:

```sh
pkgpod repo create crates --format cargo -s urls=https://pkg.example.org/crates/
pkgpod token create ci --repos crates --write      # for publishing
pkgpod token create build --repos crates           # read only, for builds
```

## Configuring cargo

A registry name for cargo has letters, digits, `-` and `_`; the console
uses the repository's name with `.` made `-`. In `.cargo/config.toml`
(the project's, or `~/.cargo/config.toml`):

```toml
[registries.crates]
index = "sparse+https://pkg.example.org/crates/index/"

[registry]
global-credential-providers = ["cargo:token"]
```

A private registry says so in its `config.json` (`auth-required`), and
cargo then sends its token for every request. The token, once, on
cargo's standard input, as How to install gives it:

```sh
echo <token> | cargo login --registry crates
```

or in the environment:

```sh
export CARGO_REGISTRIES_CRATES_TOKEN=<token>
```

A public registry needs the token only to publish and yank; the
`[registry]` lines may then be left out.

## Publishing

Let the crate be published there only, in its `Cargo.toml`:

```toml
[package]
publish = ["crates"]
```

```sh
cargo publish --registry crates
```

A version is published once, build metadata or not (`0.1.0+again` is
`0.1.0`).

`pkgpod upload` takes no crates: they are published with
`cargo publish --registry <name>`.

## Depending on it

```toml
[dependencies]
hello_pod = { version = "0.1", registry = "crates" }
```

A labelled version is a read-only registry of its own:

```toml
[registries.crates-release-1]
index = "sparse+https://pkg.example.org/crates/@release-1/index/"
```

## Operations

From cargo:

```sh
cargo yank --registry crates hello_pod@0.2.0
cargo yank --registry crates --undo hello_pod@0.2.0
cargo search --registry crates hello
cargo owner --list hello_pod --registry crates
```

The search (`api/v1/crates?q=<words>`) pages as crates.io's does:
`per_page` hits (10 unless given, 1 to 100) of page `page` (from 1),
with `meta.total` counting every hit; a page past the end is empty.

Or as pkgpod operations:

| Operation | Parameters | What it does |
|-----------|------------|--------------|
| `yank` | `crate`, `version` | Yanks a version: new lockfiles leave it out, existing ones keep it. |
| `unyank` | `crate`, `version` | Takes a yank back. |
| `remove` | `crate`, `version` | Removes a version, or with an empty `version` every version; lockfiles naming it break, so yank instead where you can. |

```sh
pkgpod op crates yank crate=hello_pod version=0.2.0 -y
pkgpod op crates remove crate=hello_pod version=0.1.0 -y
```

`pkgpod op` shows the plan and asks; `-y` applies it at once. Through
the API (on the management listener, here `https://pkg.example.org:8090`):

```sh
curl -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"crate": "hello_pod", "version": "0.2.0"}' \
  "https://pkg.example.org:8090/api/v1/repos/crates/ops/yank?apply=1"
```

## Proxy of crates.io

A proxy fetches a crate's index file and `.crate` files from its
upstream when they are first asked for, and keeps them. Index files
are asked for again when older than `metadata_minutes`; while the
upstream cannot be reached, the index file kept is served. A `.crate`
is fetched from where the upstream's `config.json` says, and checked
against the index's checksum. The proxy's own `config.json` names its
own address for downloads and for cargo's API, says `auth-required`
unless the proxy is public, and has an ETag (answered 304 to
`If-None-Match`). `cargo login --registry crates-public` works there;
a publish is refused (405, `crates-public is a proxy: it is read
only`), and `cargo search` fails, as a proxy has no search.

| Setting | Default | |
|---------|---------|-|
| `upstream` | `https://index.crates.io/` | The sparse index it fetches from (the URL after `sparse+`). |
| `description`, `urls`, `visibility` | | As for hosted repositories. |
| `metadata_minutes` | `30` | How long an index file is used before it is asked for again. |
| `fallbacks` | none | Sparse indexes a `.crate` whose checksum is known comes from, in order, where the upstream fails (see [Proxies](README.md#proxies)). |
| `max_mib` | `0` | Files kept at most, in MiB (0: no limit); the least recently used unpinned ones go first. |
| `include` | none | Names only asked for upstream, where it has any (a `*` at the end matches the rest). |
| `exclude` | none | Names never asked for upstream (a `*` at the end matches the rest): your own crates' names. It wins over `include`. Both read `-` and `_` as one, and upper case as lower. |

```sh
pkgpod repo create crates-public --format cargo -k proxy -s urls=https://pkg.example.org/crates-public/
```

```toml
[registries.crates-public]
index = "sparse+https://pkg.example.org/crates-public/index/"

[registry]
global-credential-providers = ["cargo:token"]
```

```toml
[dependencies]
<crate> = { version = "1", registry = "crates-public" }
```

A proxy takes no publishes and has no versions or labels. Its **Cache**
tab in the console, or `pkgpod cache`, lists what it keeps, and pins,
unpins, evicts or fetches ahead of time:

```sh
pkgpod cache list crates-public index/
pkgpod cache pin crates-public api/v1/crates/<crate>/<version>/download
pkgpod cache prefetch crates-public index/<prefix>/<crate>
```

## Groups

A group reads its hosted members first, then its proxies, each in the
order it lists them (a list with a proxy first is refused). For each
crate, the first member that has it answers alone: a later member's
versions of the same name are not added, so a hosted repository before a
proxy of crates.io keeps your names from being taken by public ones. A
crate a hosted member has held, or the group reserves, never comes from
the proxy unless the group releases it, and one it blocks from no
member, `-` and `_` read as one ([Groups](README.md#groups) has the
rule). Search lists each crate once, the first member's that has it,
less what the group blocks, and pages
the list by `page` and `per_page` as a hosted registry's search is
paged. Each hosted member is asked once, for its first 100 hits, the
most a hosted registry gives on a page (a proxy is not asked):
`meta.total` counts the hits merged from those, and a member's hits past
its first 100 are on no page of the group's.

| Setting | Default | |
|---------|---------|-|
| `members` | none | Cargo repositories it reads, hosted ones before proxies; `<name>@<label>` reads a hosted one as of its label (see [Pinning a member at a label](README.md#pinning-a-member-at-a-label)). |
| `deploy` | none | Its first member, hosted, that `cargo publish` and `cargo yank` through the group go to. |
| `reserve`, `block`, `release` | none | Names kept from its proxies (`acme_*`), answered by none, and given back to them (see [Names a group keeps](README.md#names-a-group-keeps)). |
| `description`, `urls`, `visibility` | | As for hosted repositories. |

```sh
pkgpod repo create crates-all --format cargo -k group -s members=crates,crates-public \
  -s urls=https://pkg.example.org/crates-all/
pkgpod token create build --repos crates-all
```

```toml
[registries.crates-all]
index = "sparse+https://pkg.example.org/crates-all/index/"
```

The group's `config.json` is its own: crates are downloaded through
the group and cargo's API is at its address, so `cargo search
--registry crates-all` and `cargo login --registry crates-all` work
through it. It says `auth-required` unless the group and every member
it lists are public, and has an ETag (answered 304 to
`If-None-Match`).

A token for the group reads its members through it. With a deploy
member, the api in the group's `config.json` is that member's:
`cargo publish --registry crates-all` and `cargo yank` go through the
group to it, with your own rights on it (a token that names both,
`pkgpod token create ci --repos crates-all,crates --write`). A publish
there takes no crate name the group has from another member (one
crates.io has, kept by its proxy, `serde-json` and `serde_json` alike)
unless the group reserves or releases it: cargo prints the 409 and its
reason. Without a deploy member, publishing goes to a member (`cargo
publish --registry crates`), not to the group, which refuses it (405,
`crates-all is a group: it is read only`).

## Example

```sh
# The repository and a token that may publish.
pkgpod repo create crates --format cargo -s urls=https://pkg.example.org/crates/
export CARGO_REGISTRIES_CRATES_TOKEN=$(pkgpod token create ci --repos crates --write)
mkdir -p .cargo
cat > .cargo/config.toml <<'EOF'
[registries.crates]
index = "sparse+https://pkg.example.org/crates/index/"

[registry]
global-credential-providers = ["cargo:token"]
EOF

# Publish 0.1.0 (publish = ["crates"] in Cargo.toml), label it, then 0.2.0.
cargo publish --registry crates
pkgpod label set crates release-1
cargo publish --registry crates        # after bumping the version

# A broken release yanked: new lockfiles take 0.1.0.
cargo yank --registry crates hello_pod@0.2.0
```
