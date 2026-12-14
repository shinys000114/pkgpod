# Alpine repositories (`apk`)

apk packages, served the way Alpine's mirrors lay them out: by branch
(an Alpine release such as `v3.22`, or `edge`) and repository (`main`,
`community`, your own), with an `APKINDEX.tar.gz` signed for every
version. Format id `apk`; kind **hosted**.

See [Using pkgpod](README.md) for what is common to every format.

Each version publishes:

```text
<branch>/<repository>/<arch>/APKINDEX.tar.gz   the signed index
<branch>/<repository>/<arch>/<file>.apk       its packages
<key name>.rsa.pub                             the key clients trust
```

The index is signed with the server's RSA key, made on first use and
kept with the data; its file name is
`pkgpod-<8 hex digits>.rsa.pub`, as the repository's listing and the
How to install show it. It is not one of the `pkgpod key` keys.
A branch (or repository) is never named as a key, `<name>.rsa.pub`.
Packages need no signature of their own: the signed index names the
checksum of each package's control part, which apk checks. A `noarch`
package is listed in every architecture's index.

## Settings

Besides the [common ones](README.md#common-settings):

| Setting | Console | Default | Meaning |
| --- | --- | --- | --- |
| `architectures` | Architectures | x86_64, aarch64 | Architectures that get an index in every branch and repository (noarch packages are in each). |

Mirror, besides `description`, `urls` and `visibility`:

| Setting | Console | Default | Meaning |
| --- | --- | --- | --- |
| `source` | Source | empty | The upstream: `http(s)://dl-cdn.alpinelinux.org/alpine/` (its indexes below are followed: packages and indexes) or `rsync://host/alpine/` (the whole tree, releases too). |
| `branches` | Branches | none | Branches to mirror (http; needed there): `v3.22`, `edge`. |
| `repos` | Repos | none | Repositories (http; needed there): `main`, `community`. |
| `architectures` | Architectures | none | Architectures (http; needed there): `x86_64`, `aarch64`. |
| `schedule` | Schedule | empty | When to sync, as cron (`0 */6 * * *`); empty: only when asked. |
| `prune` | Prune | false | Delete files upstream no longer lists (otherwise only reported). |
| `max_delete` | Most deletions | 10000 | Delete nothing when more files than this would go. |
| `bwlimit` | Bandwidth limit | 0 | KiB/s; 0: none. |
| `parallel` | Parallel | 8 | Parallel downloads (http). |
| `versions` | Versions | false | Keep each sync's tree as a version, served at `@<n>/`, `@<label>/` and `@<time>/` (see [Versions of a mirror](deb.md#versions-of-a-mirror)). |
| `versions_copy` | Versions copy | false | With `versions`: copy into the store the files that cannot be hard-linked there (another filesystem, a union filesystem's branches), taking their space twice, while the disk takes new bytes; otherwise such a file fails the version (see [Versioned mirrors](../operations.md#versioned-mirrors)). |
| `keep_versions` | Versions to keep | 0 | With `versions`: the newest versions kept whatever their age, besides the labelled ones and the current one (0: none; `keep_days` alone decides). |
| `keep_days` | Days to keep | 30 | With `versions`: versions younger than this many days are kept. |

A mirror has no `lag_alert_hours`, refused when set: the lag watch asks
only deb mirrors' upstreams how far ahead they are ([mirror
status](../operations.md#mirror-status-and-lag)).

## Creating a repository

In the console (server admins): New repository, Alpine. With the CLI:

```sh
pkgpod repo create alp --format apk -s urls=https://pkg.example.org/alp/
pkgpod repo create alp --format apk -s architectures=x86_64,aarch64,armv7   # or: three architectures
```

Branches and repositories need no setting up: an upload names them.

## Uploading

Upload parameters:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `branch` | `edge` | The branch, as clients name it: an Alpine release (`v3.22`) or `edge`. |
| `repository` | `main` | The repository in the branch. |
| `replace` | false | Replace a package of the same name and version. |

As How to install gives it, for `alp` at
`https://pkg.example.org/alp/`:

```sh
curl -u token:<token> -T hello-1.0-r0.apk 'https://pkg.example.org/alp/upload?branch=v3.22&repository=main'
pkgpod upload alp hello-1.0-r0.apk -s branch=v3.22 -s repository=main
```

The same package again changes nothing; other content under the same
name and version is refused unless replaced. Who may replace
one is the repository's `replace` setting: its admins (`admin`, the
default), whoever may upload (`write`) or none (`never`).

## Operations

Alpine repositories have no format operations. A package is removed
with `pkgpod rm` and its state path
(`<branch>/<repository>/<arch>/<name>-<version>.apk`, as `pkgpod ls`
lists them) or the console's Packages tab.

## Mirrors

A mirror follows an Alpine mirror and serves it as received, upstream's
signed indexes included:

```sh
pkgpod repo create alpine --format apk -k mirror \
  -s source=https://dl-cdn.alpinelinux.org/alpine/ \
  -s branches=v3.22 -s repos=main,community -s architectures=x86_64,aarch64 \
  -s schedule='0 */6 * * *'
pkgpod sync alpine -w
```

Over http(s), each branch, repository and architecture
(`<branch>/<repo>/<arch>/`) is followed through its `APKINDEX.tar.gz`:
the packages it names are checked against it (their size and the
SHA-1 of their control part, `C:Q1…`), then the index is put in place
last, so apk never reads one whose packages are not there yet. The
index is kept as upstream signed it: apk checks that signature with the
keys it trusts (Alpine's, in `/etc/apk/keys`), so a mirror of Alpine
needs no key of ours; the mirror itself does not check it, so take an
https source. A repository that fails keeps its previous index. With
`rsync://…` the whole tree is copied (releases too), the packages first
and the indexes after them.

`prune` deletes packages no index names any more; `max_delete` stops it
when more would go. Clients list the mirror in `/etc/apk/repositories`
(`<its address><branch>/<repo>`; How to install gives the lines).

With `versions=true` its syncs are kept as versions, served at
`@<n>/`, `@<label>/` and `@<time>/` ([Versions of a
mirror](deb.md#versions-of-a-mirror)).

## Clients

```sh
wget -O /etc/apk/keys/pkgpod-<8 hex digits>.rsa.pub https://token:<token>@pkg.example.org/alp/pkgpod-<8 hex digits>.rsa.pub
echo https://token:<token>@pkg.example.org/alp/v3.22/main >> /etc/apk/repositories
apk update && apk add <package>
```

The token goes in the URL (a read token is enough); a public
repository needs none. A labelled version, as it was:

```text
https://token:<token>@pkg.example.org/alp/@<label>/v3.22/main
```

apk does not fetch an index again while its copy is younger than a
minute; `apk --cache-max-age 0 update` fetches it at once.

### setup.sh

A hosted repository serves `setup.sh` at its address: a POSIX sh
script made from the repository as it is now. It reads
`/etc/os-release` and picks the branch of this release (`v3.22` for
3.22.x, `edge` for an alpha), refusing with the branch/repository pairs
offered where it has none (`PKGPOD_BRANCH` picks one); fetches the key
to `/etc/apk/keys`; adds a line to `/etc/apk/repositories` for each of
the branch's repositories not listed yet; and runs `apk update`. A
private repository's takes a read token from `PKGPOD_TOKEN` (and
refuses without one): it goes in the lines' address, as apk takes it,
and `/etc/apk/repositories` is made mode 0600. `PKGPOD_ROOT=<dir>` sets
up another root without the update.

```sh
wget -qO- https://pkg.example.org/alp/setup.sh | sh
```

## A new key

The server signs with one RSA key, `<data_dir>/rsa/server.rsa`. To sign
with a new one (the old one was exposed, say), move it aside and start
the server again:

```sh
systemctl stop pkgpod
mv <data_dir>/rsa/server.rsa <data_dir>/rsa/server.rsa.old
systemctl start pkgpod
pkgpod job list --kind republish   # server admins: one job per repository
```

As it starts, the server makes a new key and publishes every apk
repository again, signed with it (it keeps which key each one was last
signed with): the new key's file, `pkgpod-<8 other hex digits>.rsa.pub`,
is at the repository's address, and How to install gives its name.
Until a client has it in `/etc/apk/keys`, `apk update` refuses the
index; put it there as above (the old file may stay). Labelled
versions published before stay signed with the old key: a client that
reads one keeps the old key too. A backup of the old data directory
holds the old key.

## Example

```sh
pkgpod repo create alp --format apk
pkgpod token create ci --repos alp --write
pkgpod upload alp hello-1.0-r0.apk -s branch=v3.22 -s repository=main
pkgpod label set alp release-1
pkgpod token create apk --repos alp
```

On an Alpine 3.22 machine, with the read token and the key name from
How to install:

```sh
wget -O /etc/apk/keys/pkgpod-<8 hex digits>.rsa.pub https://token:<token>@pkg.example.org/alp/pkgpod-<8 hex digits>.rsa.pub
echo https://token:<token>@pkg.example.org/alp/v3.22/main >> /etc/apk/repositories
apk update && apk add hello
```
