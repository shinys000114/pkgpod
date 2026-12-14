# Go

A Go repository is a module proxy for go (`GOPROXY`): `<module>/@v/list`,
`.info`, `.mod`, `.zip` and `<module>/@latest`. Modules are uploaded as
their zip, as `git archive` makes it. A module that is not here is a
404, so go moves on to the next proxy in `GOPROXY`. A version list, a
`.info` and `@latest` are made for each request and asked for again
each time (`Cache-Control: no-cache`), with an ETag of what is sent: an
`If-None-Match` that names it is answered 304.

Repositories, versions, labels, tokens and rights are the same for every
format: see [the common part](README.md). On this page the repository
is `gomods`, served at `https://pkg.example.org/gomods/`, and `<token>`
is a pkgpod token (`pkgpod token create`).

## Kinds

| Kind | What it is |
|------|------------|
| `hosted` | Modules you upload; every change is a version. |
| `proxy` | A cache of another module proxy (proxy.golang.org unless told otherwise): modules fetched when first asked for, then kept. |
| `group` | One proxy reading other Go repositories in order. |

## Settings

Hosted repositories have the common settings and cleanup rules:

| Setting | Default | |
|---------|---------|-|
| `description` | empty | What the repository is for. |
| `urls` | none | Addresses it is served at (`https://host/path/`); without one, `/<name>/` on every serving listener. |
| `visibility` | `private` | Who may read it without a grant: `public` (anyone), `internal` (every user who logs in), `private`. |
| `keep_versions` | `50` | Versions kept besides labelled ones and the current one. |
| `keep_days` | `30` | Versions younger than this many days are kept too. |
| `cleanup_keep_last` | `0` | Cleanup: keep this many newest versions of each module (0: all). |
| `cleanup_prerelease_days` | `0` | Cleanup: remove pre-releases added more than this many days ago (0: never). Pseudo-versions (`v0.0.0-20240101000000-abcdef123456`) are not pre-releases here. |
| `cleanup_unused_days` | `0` | Cleanup: remove versions added, and last downloaded if ever, more than this many days ago (0: never; needs download counts kept at least as long). |
| `cleanup_max` | `50` | Cleanup: when the daily run would remove more versions than this, it removes none; preview and apply such a cleanup by hand. |

A version cleanup removes goes with its `go.mod`. Builds whose `go.sum`
names it break; `pkgpod cleanup gomods --plan` shows what the rules remove now,
`-y` applies it.

Proxies and groups: see [Proxy of
proxy.golang.org](#proxy-of-proxygolangorg) and [Groups](#groups).

## Creating a repository

In the console: **New repository**, then **Go**, a name, and under
**More settings** the addresses and its visibility.

With the CLI:

```sh
pkgpod repo create gomods --format go -s urls=https://pkg.example.org/gomods/
pkgpod token create ci --repos gomods --write      # for uploads
pkgpod token create build --repos gomods           # read only, for builds
```

## Publishing

A version is a zip whose names all start with `<module>@<version>/`,
with the module's `go.mod` in it. `git archive` makes one from a tag:

```sh
git archive --format=zip --prefix=example.com/greet@v1.0.0/ -o module.zip v1.0.0
```

The module and version come from the zip. Upload it with curl, to
`upload` below the repository's address:

```sh
curl -u token:<token> -T module.zip https://pkg.example.org/gomods/upload
```

or with the CLI, or the API on the management listener (here
`https://pkg.example.org:8090`):

```sh
pkgpod upload gomods module.zip
curl -H "Authorization: Bearer <token>" --data-binary @module.zip \
  "https://pkg.example.org:8090/api/v1/repos/gomods/upload?filename=module.zip"
```

A version is published once: another zip for it is refused (409). A zip
is at most 500 MiB.

## Operations

| Operation | Parameters | What it does |
|-----------|------------|--------------|
| `remove` | `module`, `version` | Removes a version of a module (its zip and go.mod). Builds whose go.sum names it break: retract it in a newer go.mod instead where you can. |

```sh
pkgpod op gomods remove module=example.com/greet version=v1.0.0 -y
```

`pkgpod op` shows the plan and asks; `-y` applies it at once. Through
the API:

```sh
curl -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"module": "example.com/greet", "version": "v1.0.0"}' \
  "https://pkg.example.org:8090/api/v1/repos/gomods/ops/remove?apply=1"
```

## Using it

```sh
go env -w GOPROXY=https://pkg.example.org/gomods/,https://proxy.golang.org,direct
go env -w 'GONOSUMDB=example.com/team/*'
```

`GONOSUMDB` names your own modules' prefixes: they are not in the
public checksum database, so go must not ask it for them.

A private repository wants a login in `~/.netrc` (or the file `NETRC`
names). go sends it over https only, and matches the machine against the
host and port of the address (`pkg.example.org:8443` when not on 443):

```
machine pkg.example.org login token password <token>
```

So a private Go repository must be reached over https. A public one
needs no login.

```sh
go get example.com/greet@v1.0.0
go list -m -versions example.com/greet
```

A labelled version is a proxy of its own:

```sh
GOPROXY=https://pkg.example.org/gomods/@release-1/ go list -m -versions example.com/greet
```

## Proxy of proxy.golang.org

A proxy fetches a module's files from its upstream when they are first
asked for, and keeps them. Version lists and `@latest` are asked for
again when older than `metadata_minutes`; while the upstream cannot be
reached, what was kept is served. A module whose name is excluded (or not
included), or that the upstream does not have, is a 404, so go moves
on. A go proxy takes no `fallbacks`: a module's files have no digest
known before they are fetched. So is a
path with a label in its module part (a segment starting with `@`
before `@v` or `@latest`; a module path holds no `@`), and the
upstream is not asked for it.

| Setting | Default | |
|---------|---------|-|
| `upstream` | `https://proxy.golang.org/` | The module proxy it fetches from (its base URL). |
| `description`, `urls`, `visibility` | | As for hosted repositories. |
| `metadata_minutes` | `30` | How long a version list is used before it is asked for again. |
| `max_mib` | `0` | Files kept at most, in MiB (0: no limit); the least recently used unpinned ones go first. |
| `include` | none | Module paths only asked for upstream, where it has any (a `*` at the end matches the rest). |
| `exclude` | none | Module paths never asked for upstream (a `*` at the end matches the rest): your own, such as `example.com/team/*`. It wins over `include`. |

```sh
pkgpod repo create go-public --format go -k proxy -s 'exclude=example.com/team/*' \
  -s urls=https://pkg.example.org/go-public/
go env -w GOPROXY=https://pkg.example.org/go-public/,direct
```

A proxy takes no uploads and has no versions or labels. Its **Cache**
tab in the console, or `pkgpod cache`, lists what it keeps, and pins,
unpins, evicts or fetches ahead of time. Pinning a zip pins its `.info`
and `.mod` with it:

```sh
pkgpod cache list go-public <module>
pkgpod cache pin go-public <module>/@v/<version>.zip
pkgpod cache prefetch go-public <module>/@v/<version>.zip
```

## Groups

A group reads its hosted members first, then its proxies, each in the
order it lists them (a list with a proxy first is refused). For each
module, the first member that has it answers alone: a later member's
versions of the same module are not added, so a hosted repository before
a proxy of proxy.golang.org keeps your module paths from being answered
by public ones. A module path a hosted member has held, or the group
reserves, never comes from the proxy unless the group releases it, and
one it blocks from no member ([Groups](README.md#groups) has the
rule); a module nested in one it holds is held too. The group answers
those 403, `<group>: <module>: kept for this group's own members; not
looked up upstream` (or `blocked in this group`), so that go stops
there, rather than ask what a `GOPROXY` list names after the group.
A path inside a module a hosted member has is not refused: go asks for
each prefix of a package's path as a module (`example.com/acme/tool/sub`,
then `example.com/acme/tool`, ...), and stops at a 403 though a shorter
one is the module, so the group answers `example.com/acme/tool/sub` 404,
held or reserved, and still asks no proxy for it. `go get
example.com/acme/tool/sub@latest` then finds `example.com/acme/tool`.
A hosted member has a module where it has the module's versions: a
path above one (`example.com/acme` of `example.com/acme/tool`) is no
module of it. go asks for such paths too, on its way to a package, and
where no hosted member has one as a module, the group answers it 404
and asks no proxy for it, released or not (refused 403 where it
reserves or blocks it), so that no public proxy is told your module
paths. A public module whose path is a parent of a hosted one cannot
come through the group: ask for it through another proxy, such as a
`GOPROXY` entry after the group, which go then asks for each such
path. Reserve the parent paths (`example.com/acme`) to keep go from
asking a later entry about them: the group then refuses them 403.

| Setting | Default | |
|---------|---------|-|
| `members` | none | Go repositories it reads, hosted ones before proxies; `<name>@<label>` reads a hosted one as of its label (see [Pinning a member at a label](README.md#pinning-a-member-at-a-label)). |
| `deploy` | none | Its first member, hosted, that uploads (a `PUT` of a module's zip at `upload`) through the group go to. |
| `reserve`, `block`, `release` | none | Module paths kept from its proxies (`example.com/acme/*`), answered by none, and given back to them (see [Names a group keeps](README.md#names-a-group-keeps)). |
| `description`, `urls`, `visibility` | | As for hosted repositories. |

```sh
pkgpod repo create go-all --format go -k group -s members=gomods,go-public \
  -s urls=https://pkg.example.org/go-all/
pkgpod token create build --repos go-all
go env -w GOPROXY=https://pkg.example.org/go-all/
go env -w 'GONOSUMDB=example.com/team/*'
```

The group is the one proxy: set `GOPROXY` to its address alone, with
no `,direct` or other proxy after it. Then go fetches no module from
proxy.golang.org or directly, so what the group does not have is not
found; with `,direct`, each 404 sends go to the source as well, for a
package path inside your own modules too. `GONOSUMDB` names your own
modules' prefixes, which the public checksum database does not have; go
checks every other module there. Do not put them in `GOPRIVATE` or
`GONOPROXY` instead: go fetches those from their source, past the
group. In CI, the same as environment variables:

```sh
GOPROXY=https://pkg.example.org/go-all/ GONOSUMDB='example.com/team/*' go build ./...
```

A group has no labels: a path with a
segment starting with `@` before `@v` or `@latest` is a 404, and no
member is asked for it. A token for the group reads its members
through it. Uploads go to a member, or through the group to its deploy
member, with your own rights on it (a token that names both):
`curl -u token:<token> -T module.zip https://pkg.example.org/go-all/upload`.
One there takes no module path the group has from another member (one
proxy.golang.org has, kept by its proxy) unless the group reserves or
releases it, refused with 409. Without a deploy member the group
refuses uploads (405).

## Example

```sh
# The repository and its tokens.
pkgpod repo create gomods --format go -s urls=https://pkg.example.org/gomods/
W=$(pkgpod token create ci --repos gomods --write)
R=$(pkgpod token create build --repos gomods)

# Upload v1.0.0 from its tag, label it, then v1.1.0.
git archive --format=zip --prefix=example.com/team/greet@v1.0.0/ -o module.zip v1.0.0
curl -u "token:$W" -T module.zip https://pkg.example.org/gomods/upload
pkgpod label set gomods release-1
git archive --format=zip --prefix=example.com/team/greet@v1.1.0/ -o module.zip v1.1.0
curl -u "token:$W" -T module.zip https://pkg.example.org/gomods/upload

# Use it.
echo "machine pkg.example.org login token password $R" >> ~/.netrc
go env -w GOPROXY=https://pkg.example.org/gomods/,https://proxy.golang.org,direct
go env -w 'GONOSUMDB=example.com/team/*'
go get example.com/team/greet@latest
```
