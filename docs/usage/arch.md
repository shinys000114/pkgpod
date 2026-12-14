# Arch repositories (`arch`)

pacman repositories, as `repo-add` makes them, with packages and
databases signed by the repository's OpenPGP key. One pkgpod repository
holds one or more pacman repositories (the `[section]` and `$repo` of
`pacman.conf`). Format id `arch`; kind **hosted**.

See [Using pkgpod](README.md) for what is common to every format.

Each version publishes, for `Server = <address>$repo/$arch`:

```text
<repository>/<arch>/<file>, <file>.sig                  the packages ("any" ones in every arch)
<repository>/<arch>/<repository>.db (.tar.gz, .sig)
<repository>/<arch>/<repository>.files (.tar.gz, .sig)
key.asc
```

A repository is never named `key.asc`, the key's name.

pacman wants signed packages (`SigLevel = Required`): with `sign` on,
each package is signed when first published (its signature kept while
package and key stay) and given in the database too; the databases are
signed every time.

## Settings

Besides the [common ones](README.md#common-settings):

| Setting | Console | Default | Meaning |
| --- | --- | --- | --- |
| `key` | Signing key | empty | Signing key; empty: the server's default key. |
| `sign` | Sign | true | Sign packages and databases with the repository's key (pacman's `SigLevel = Required` wants it). |
| `architectures` | Architectures | x86_64, aarch64 | Architectures that get a database in every repository (`any` packages are in each). |

The keys are the server's OpenPGP keys (`pkgpod key`, see
[Signing keys](deb.md#signing-keys)): signing needs one. While the key
is rotated to another, `key.asc` holds both keys and what is signed
stays signed by the old one until the end: clients add and sign
`key.asc` again meanwhile, every key in it (as below; see [Rotating a
key](deb.md#rotating-a-key)).

Mirror, besides `description`, `urls` and `visibility`:

| Setting | Console | Default | Meaning |
| --- | --- | --- | --- |
| `source` | Source | empty | The upstream: `http(s)://host/archlinux/` (its repositories below are followed through their databases: packages and databases) or `rsync://host/archlinux/` (the whole tree, ISOs too). |
| `repos` | Repos | none | Repositories to mirror (http; needed there): `core`, `extra`, `multilib`. |
| `architectures` | Architectures | none | Architectures (http; needed there): `x86_64`; `aarch64` for Arch Linux ARM. |
| `layout` | Layout | `$repo/os/$arch` | Where a repository is under the source: `$repo/os/$arch` (Arch Linux), `$arch/$repo` (Arch Linux ARM). |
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

In the console (server admins): New repository, Arch. With the CLI:

```sh
pkgpod repo create archrepo --format arch -s urls=https://pkg.example.org/archrepo/
```

## Uploading

Packages as `makepkg` makes them (`.pkg.tar.zst`, `.xz` or `.gz`).
Upload parameters:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `repository` | this repository's name | The pacman repository (`[section]` and `$repo`). |
| `replace` | false | Replace a package of the same name, version and arch. |

As How to install gives it, for `archrepo` at
`https://pkg.example.org/archrepo/`:

```sh
curl -u token:<token> -T hello-1.0-1-x86_64.pkg.tar.zst 'https://pkg.example.org/archrepo/upload'
pkgpod upload archrepo hello-1.0-1-x86_64.pkg.tar.zst   # -s repository=<section> for another
```

For another pacman repository, `?repository=pk` (or `-s
repository=pk`). The same package again changes nothing; other content
under the same name, version and arch is refused unless replaced. Who may replace
one is the repository's `replace` setting: its admins (`admin`, the
default), whoever may upload (`write`) or none (`never`).

## Operations

Arch repositories have no format operations. A package is removed with
`pkgpod rm` and its state path (`<repository>/<arch>/<file>`, as
`pkgpod ls` lists them) or the console's Packages tab.

## Mirrors

A mirror follows an Arch Linux (or Arch Linux ARM) mirror and serves
it as received, upstream's signatures included:

```sh
pkgpod repo create archlinux --format arch -k mirror \
  -s source=https://geo.mirror.pkgbuild.com/ \
  -s repos=core,extra -s architectures=x86_64 \
  -s schedule='0 */6 * * *'
pkgpod sync archlinux -w
# Arch Linux ARM: -s layout='$arch/$repo' -s architectures=aarch64
```

Over http(s), each repository and architecture (where `layout` puts
it: `$repo/os/$arch` by default) is followed through its database: the
packages it names checked against it (size and sha256) with their
signatures, then the database (`<repo>.db`, `<repo>.files` and their
signatures when upstream has them), last, so pacman never reads one
whose packages are not there yet. A repository that fails keeps its
previous database. With `rsync://…` the whole tree is copied, the
packages first and the databases after them.

`prune` deletes packages (and their signatures) no database names any
more; `max_delete` stops it when more would go. pacman uses the mirror
as any other: `Server = <its address>$repo/os/$arch` first in
`/etc/pacman.d/mirrorlist` (How to install gives the line).

With `versions=true` its syncs are kept as versions, served at
`@<n>/`, `@<label>/` and `@<time>/` ([Versions of a
mirror](deb.md#versions-of-a-mirror)).

## Clients

As How to install gives them:

```sh
curl -fsSL https://token:<token>@pkg.example.org/archrepo/key.asc -o /tmp/pkgpod.asc
sudo pacman-key --add /tmp/pkgpod.asc
sudo pacman-key --lsign-key $(gpg --show-keys --with-colons /tmp/pkgpod.asc | awk -F: '/^pub/{p=1} /^fpr/ && p {print $10; p=0}')
```

`/etc/pacman.conf`:

```ini
[archrepo]
Server = https://token:<token>@pkg.example.org/archrepo/$repo/$arch
```

The token goes in the URL (a read token is enough); a public
repository needs none. Not signed (`sign=false`), the section needs
`SigLevel = Optional TrustAll`. A labelled version, as it was:

```ini
Server = https://token:<token>@pkg.example.org/archrepo/@<label>/$repo/$arch
```

## Example

```sh
pkgpod key generate main "Team packages <packages@example.invalid>"   # once per server (then 409; --replace)
pkgpod repo create archrepo --format arch
pkgpod token create ci --repos archrepo --write
pkgpod upload archrepo hello-1.0-1-x86_64.pkg.tar.zst -s repository=team
pkgpod token create pacman --repos archrepo
```

On an Arch machine, after trusting the key as above:

```ini
[team]
Server = https://token:<token>@pkg.example.org/archrepo/$repo/$arch
```

```sh
sudo pacman -Sy hello
```
