# Debian repositories (`deb`)

apt repositories: dists with their components, binary packages and
source packages, Release files signed with an OpenPGP key for every
version. Format id `deb`; kinds **hosted** and **mirror**. Imports
from another apt archive and promotion from a mirror fill hosted
repositories.

See [Using pkgpod](README.md) for what is common to every format:
addresses, versions and labels, tokens and rights, jobs.

A hosted repository's state is its dists, each with its packages by
component, and other files beside the archive (a README, a keyring).
Each version publishes the tree apt reads:

```text
dists/<dist>/InRelease, Release, Release.gpg
dists/<dist>/<component>/binary-<arch>/Packages(.gz, .xz)   (and by-hash/)
dists/<dist>/<component>/source/Sources(.gz, .xz)           (with source packages)
dists/<dist>/<component>/Contents-<arch>.gz                 the files of its packages
pool/<component>/<prefix>/<source>/<file>
key.asc                                                     the public key (when signed)
<path>                                                      the other files
```

Packages of architecture `all` go into every `binary-<arch>` of their
dist. A pool file name has one content in a repository: uploading the
same name with other content is refused unless asked to replace it
everywhere.

## Signing keys

pkgpod signs Release files itself, with OpenPGP keys it keeps (no gpg
needed). Keys are the server admins'; the first one made or imported
is the default, and a repository may name another in its `key`
setting.

```sh
pkgpod key generate main "Team packages <packages@example.invalid>"   # a new Ed25519 key
pkgpod key import old old-secret.asc                 # as gpg --export-secret-keys --armor writes it
pkgpod key import old old-secret.asc --passphrase-file pass.txt
pkgpod key list
pkgpod key default main
pkgpod key public main > main.asc
```

A key name is made or imported once: for one that exists, `key
generate` and `key import` answer 409 unless `--replace` is given.
`key delete` answers 409 for a key repositories sign with, unless
`--force` is given. The server keeps which key each repository was last
signed with: after `key default` names another key, or `--replace`
replaces one, it publishes again every repository whose key that
changed, signed with the new one (a job of kind `republish` each;
`pkgpod job list --kind republish`). Clients need the new key before that
(`key.asc` below); one that trusts only the old key refuses the
repository after it, at its snapshot addresses too, which are signed
by the key as it is now ([Snapshots](#snapshots)). Rotating the key
(below) gives clients the time to take the new one.

`key.asc` at the repository's address is the public key its Release
files are signed with (also `GET /api/v1/repos/<repo>/key`). With
`sign=false` nothing is signed and clients use `[trusted=yes]`.

### Rotating a key

To move clients to a new key without a day when apt refuses the
repository, rotate the old key to it:

```sh
pkgpod key generate next "Team packages <packages@example.invalid>"
pkgpod key rotate main --to next --days 30   # --days: 1 to 365, 30 when not given
pkgpod key list                              # main: rotating to next until <date>
pkgpod key rotate main --cancel              # taken back: main signs alone again
pkgpod key rotate main --end                 # ended now: next signs alone
```

In the console, Server, Signing keys shows a running rotation on the
old key (the next key, the end, what each signs meanwhile) with Cancel
rotation, and marks the next key with whose place it takes and when;
Keys being rotated lists each with End now… and Stop…, and Rotate a
key… starts one.

For those days every deb repository main signs (by its `key` setting, or
as the default) is published again with its Release files signed by both
keys, in one `InRelease` and one `Release.gpg`, as Debian signs with
each archive key in use: apt takes them with either key. Its snapshot
addresses are signed so too. `key.asc` holds both keys, and the Release
names both in `Signed-By:` (apt reads it where the Release has
`Valid-Until`, `valid_days`, and then takes the next Release only signed
by one of them; outside a rotation a Release names none). Clients fetch
the new `key.asc` meanwhile. When the days are over, next signs alone in
main's place: it becomes the default where main was, and the key of each
repository whose `key` named main (an audit row `key rotation end`), and
what they sign is published again (the republish check, at start and
hourly). A re-signed mirror is signed by both keys too, its
`key.asc` holds both, and its Release names both in `Signed-By:` in
place of the upstream's ([Re-signing](#re-signing)). A key is in one
rotation at a time, and neither key may
be deleted, or replaced by another key (`--replace`), while it runs;
importing the same key again (its expiry extended) is allowed.

The other formats that main signs get both keys for those days too:

- **terraform**: each provider's `SHA256SUMS.sig` is signed by both,
  and the download answer lists both keys (`gpg_public_keys`); the
  client checks the sums with the one that signed them, so nothing is
  asked of clients. Each version keeps the keys that signed its sums,
  and the registry lists those: a labelled version signed before the
  end is still checked after it.
- **rpm and arch**: their clients refuse a signature by a key they do
  not hold (pacman wants every signature good; rpm's own parser takes
  one), so `repomd.xml.asc`, the databases and the packages stay
  signed by main alone until the end, then by next. Their `key.asc`
  holds both keys meanwhile: clients import it again before the end
  (`rpm --import`, or dnf as it reads `gpgkey`; `pacman-key --add` and
  `--lsign-key` of each key, as [arch](arch.md#clients) shows). `pkgpod
  key list` says so while a rotation runs. A client that did not is
  refused the repository after the end until it imports the next key.

## Settings

Hosted, besides the [common ones](README.md#common-settings) and the
cleanup rules:

| Setting | Console | Default | Meaning |
| --- | --- | --- | --- |
| `key` | Signing key | empty | Signing key for the Release files; empty: the server's default key. |
| `origin` | Origin | empty (its name, for one made with `urls`) | `Origin:` field of the Release files; apt reads the `Snapshots:` line only where it or `label` is set (see [Snapshots](#snapshots)). |
| `label` | Label | empty | `Label:` field of the Release files. |
| `sign` | Sign | true | Sign the Release files (InRelease, Release.gpg). |
| `valid_days` | Valid for days | 0 | `Valid-Until:` this many days after publishing; 0: none. The server publishes the repository again in the last day of that (the last half of it for 1 day); a snapshot address serves a version without it (see [Snapshots](#snapshots)). |
| `by_hash` | By-hash indexes | true | Index files can be fetched by hash (`Acquire-By-Hash`). |
| `pool_layout` | Pool layout | name | Where the pool puts a package, chosen when the repository is made (a later change is refused): `name`, `pool/<component>/<prefix>/<source>/<file>` as Debian has it; `digest`, one directory further, named by the package's sha256 (a source package's by its `.dsc`'s), so a package rebuilt under the same name gets a new address, which no cache on the way holds with the old content. |
| `deps_from` | Dependencies from | none | Where packages' dependencies are found besides their own dist: deb repositories you may read (a mirror of Debian, another hosted one), each `repo` (the dist of the same name there) or `repo/dist`. See [Dependencies](#dependencies). |
| `deps_check` | Dependency check | warn | What a change that leaves a package's dependency unmet does: `warn`, it is told with the plan or the upload's answer; `block`, it is refused (409); `off`, nothing is checked. |

Mirror, besides `description`, `urls` and `visibility`:

| Setting | Console | Default | Meaning |
| --- | --- | --- | --- |
| `source` | Source | empty | The upstream archive: `http(s)://host/debian/` (follows its Release files) or `rsync://host/module/` (the whole tree). |
| `dists` | Dists | none | Dists to mirror (http; needed there); empty with rsync: everything. |
| `components` | Components | all | Components; empty: all the Release lists. |
| `architectures` | Architectures | all | Architectures; empty: all the Release lists. |
| `sources` | Sources | false | Source packages too. |
| `udebs` | Installer packages (udebs) | false | debian-installer packages too, with their indexes (http). |
| `indexes` | Indexes | all | Index files kept (http): `all`, every file the Release lists for the components and architectures (translations, Contents, dep11, cnf, pdiffs, component Release files); `packages`, the package lists alone. |
| `extras` | Extras | none | Further files the Release lists to keep beyond `indexes` (globs under `dists/<dist>/`, e.g. `Contents-*` of every architecture). |
| `keyring` | Keyring | empty | The upstream's public key(s), armored; the Release signature is checked against them, over http before a dist switches, over rsync after the passes (a sync that fails the check fails). Empty: not checked. |
| `resign` | Resign | false | Serve the Release files signed with our key instead of the upstream's (http sources with a keyring). |
| `key` | Signing key | empty | Signing key when re-signing; empty: the server's default key. |
| `schedule` | Schedule | empty | When to sync, as cron (`0 */6 * * *`); empty: only when asked. |
| `prune` | Prune | false | Delete files upstream no longer lists (otherwise only reported). |
| `max_delete` | Most deletions | 10000 | Delete nothing when more files than this would go. |
| `bwlimit` | Bandwidth limit | 0 | KiB/s; 0: none. |
| `parallel` | Parallel | 8 | Parallel downloads (http). |
| `ignore_missing` | Missing files allowed | none | Pool files the indexes list but upstream does not serve, accepted as missing. |
| `allow_older` | Allow older | false | Take an upstream Release older than the one served (an upstream that went back on purpose); otherwise that dist fails (http). |
| `versions` | Versions | false | Keep each sync's tree as a version, served at `@<n>/`, `@<label>/` and `@<time>/` (see [Versions of a mirror](#versions-of-a-mirror)). |
| `versions_copy` | Versions copy | false | With `versions`: copy into the store the files that cannot be hard-linked there (another filesystem, a union filesystem's branches), taking their space twice, while the disk takes new bytes; otherwise such a file fails the version (see [Versioned mirrors](../operations.md#versioned-mirrors)). |
| `keep_versions` | Versions to keep | 0 | With `versions`: the newest versions kept whatever their age, besides the labelled ones and the current one (0: none; `keep_days` alone decides). |
| `keep_days` | Days to keep | 30 | With `versions`: versions younger than this many days are kept. |
| `lag_alert_hours` | Lag alert hours | 24 | How far behind its upstream, in hours, a scheduled mirror may fall before it is told as late (0: never). |

## Creating a repository

In the console (server admins): New repository, Debian. Its Dists field
takes a line per group of dists, the dists then after a colon their
components (none: `main`), for example `jammy noble: main contrib`.

With the CLI, a repository and its first dist:

```sh
pkgpod repo create ppa -s urls=https://pkg.example.org/ppa/ -s origin=Team
pkgpod op ppa dist-set name=noble components=main,contrib -y
```

`--format deb` and `-k hosted` are the defaults of `repo create`. The pool
layout is chosen there and kept: `-s pool_layout=digest` puts each
package under its sha256 (see [Settings](#settings)); `repo set`
refuses another layout later, as clients, caches and mirrors keep the
addresses they were given.

## Dists and components

A dist is what clients put in their sources (`noble`, `stable`). The
operation `dist-set` adds one or changes one; what it leaves out keeps
its value.

| Parameter | Default | Meaning |
| --- | --- | --- |
| `name` | | The dist (`dists/<name>`); several, separated by spaces, get the same settings. |
| `components` | `main` | Components. Components no longer listed are removed with their packages. |
| `architectures` | those of the packages | Architectures to publish (not `all`: arch-all packages go into every one). An upload of another architecture is refused, and so is a list that leaves out an architecture the dist has packages of (it names the first five), unless the same change drops their component. |
| `suite` | the name | `Suite:` field. |
| `codename` | the name | `Codename:` field. |
| `origin`, `label` | the repository's | `Origin:`, `Label:` for this dist; `none`: no such field, whatever the repository's. |
| `description` | empty | `Description:` field. |
| `not_automatic` | false | `NotAutomatic: yes`. |
| `but_automatic_upgrades` | false | `ButAutomaticUpgrades: yes`. |

```sh
pkgpod op ppa dist-set name="jammy noble" components=main -y
pkgpod op ppa dist-set name=noble-proposed suite=proposed not_automatic=true -y
pkgpod op ppa dist-remove name=jammy -y               # with its packages
```

## Uploading

Upload parameters:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `dists` | all | Dists to add the packages to (comma-separated). |
| `component` | `main`, or the dist's first | The component. |
| `replace` | false | Replace a package file of the same name with other content, everywhere. |
| `path` | empty | Not a package: put the file at this path beside `dists/` and `pool/`. |

Who may replace a package file is the repository's `replace` setting:
its admins (`admin`, the default), whoever may upload (`write`) or
none (`never`).

A pool file's name stays when its content changes (`replace`, a
removal and a new upload, a rollback), so caches in front are told to
ask again each time (`Cache-Control: no-cache`; the answer is a short
304 while the ETag, its SHA-256, is the same). Only an index's
`by-hash/<algorithm>/<hash>` name under `dists/` is kept for a year (a
pool directory named by-hash is not, nor a `path` file named as one).
A by-hash name stays served once a new version replaces the
index it names, as Debian's archive keeps them: apt reads `InRelease`,
then asks by hash for the indexes it lists, and an upload may come in
between, or a client still holds an older one. It is served from the
version asked (the current one, or the one a label or a version
number names, `@<label>/`) and from a version before it that is kept,
never from a later one: each version's paths are recorded as it is
made, so the server finds the first version that held the name and
looks in the 50 kept versions from it on (a request costs that much
at most, however many versions are kept). Once retention took the
versions that held it, it is not found (404).

```sh
pkgpod upload ppa hello_1.0_amd64.deb -s dists=noble
pkgpod upload ppa *.deb -s dists=jammy,noble -s component=contrib    # one version
```

At the repository's address, with a write token (`PUT`, parameters in
the query):

```sh
curl -u token:<token> -T hello_1.0_amd64.deb 'https://pkg.example.org/ppa/upload/?dists=noble'
```

and through the API (see [The API](README.md#the-api)):

```sh
curl -u token:<token> --data-binary @hello_1.0_amd64.deb \
  'https://pkg.example.org:8090/api/v1/repos/ppa/upload?dists=noble&filename=hello_1.0_amd64.deb'
```

A repository without dists takes no packages: add one first.

### Source packages

A source package is its `.dsc` with the files it lists, uploaded
together. `pkgpod upload` finds those files next to the `.dsc`; the
ones the repository already has (an orig tarball shared by Debian
revisions) may be left out.

```sh
pkgpod upload ppa hello_1.0-1.dsc -s dists=noble
```

Through the API, the same as one multipart upload:

```sh
curl -u token:<token> -F file=@hello_1.0-1.dsc -F file=@hello_1.0.orig.tar.gz \
  -F file=@hello_1.0-1.debian.tar.xz 'https://pkg.example.org:8090/api/v1/repos/ppa/upload?dists=noble'
```

A signed `.dsc` (as debsign leaves it) is kept byte for byte. Refused:
a `.dsc` whose files are neither in the upload nor in the repository,
a file no `.dsc` of the upload lists, an orig tarball of the same name
with other content than the repository's. A single `PUT` carries one
file, so source packages go by the CLI or the API.

### Other files beside the archive

Files that are not packages (a README, a keyring for clients) are put
at a path of their own with the `path` parameter, and served there:

```sh
pkgpod upload ppa README.md -s path=README.md
pkgpod upload ppa team-keyring.asc -s path=keys/team.asc
pkgpod op ppa file-remove path=keys/team.asc -y
```

A path takes one file; the same content again changes nothing. Paths
under `dists/` or `pool/`, `key.asc` itself, and paths with empty,
`.` or `..` parts are refused.

### Files of packages

As a `.deb` is uploaded, pkgpod reads the paths of its data.tar (what
is not a directory) and keeps them beside the package in the store,
for its dists' Contents files and the search below. The upload
inflates its data.tar to do so while the repository takes no other
change: about a minute for 8 GiB. A package whose data.tar is
compressed otherwise than gzip, xz or zstd (bzip2, lzma), inflates to
more than 8 GiB, needs more than 128 MiB of memory to decompress (an
xz dictionary larger than `xz -9`'s), holds more than a million files
or 64 MiB of paths, or does not read as a tar, is taken all the same,
without a list (the upload says so); it is then in no Contents file
and not found. The same package uploaded again is not read again.

Each dist publishes `<component>/Contents-<arch>.gz` for every
architecture it publishes (and `all`), listed in its Release, as
Debian's archive does: a line for each file, its path and the packages
that hold it (`<section>/<name>`), architecture-independent packages
in every architecture's file as in `Packages`. A version builds only
those whose packages changed (or their lists: one read again); the
others are the previous version's. apt-file reads them:

```sh
sudo apt install apt-file && sudo apt update
apt-file search usr/bin/hello
```

Hosted repositories take no installer packages (udebs), so there are
no `Contents-udeb-<arch>` files.

Packages uploaded before pkgpod read their files have no list until
they are read once: before the next upload to their repository takes
its locks, every package of its current version without a list is
read, whatever dist the upload goes to, so its publish only reads what
is kept and other changes of the repository are not held up meanwhile.
A version made otherwise (a plan applied: an operation, a removal, a
promotion; `pkgpod repo republish <repo>`; `pkgpod admin import`)
reads those of the dists it publishes as it publishes them. A
promotion or a hotfix that copies a package to another storage copies
its list with it. A stored file found not to
be its sha256 is marked damaged, as a check marks it, and gets no
list until a good copy replaces it ([Scrub](../operations.md#scrub))
and its dist is published again.

**Which package has a file**: `pkgpod contents <path>` (`GET
/api/v1/contents?path=`) looks through the deb repositories you may
read: a hosted repository's current version by its packages' lists, a
mirror by the Contents files its dists' Release files list (an HTTP
mirror keeps them with `indexes=all`, the default), each package's
version from the mirror's `Packages` (the newest it lists for that
architecture; none where it lists none). The path may be a glob (`*`
any characters, `/` too); without a `/`, a file of that name in any
directory. `--repo`, `--dist` and `--arch` narrow it. Nothing is
indexed: a large mirror's Contents are read at each search (seconds
for Debian's), so hosted repositories are looked through first, then
mirrors, by name, at most 200 hits and 20 seconds (the versions from
`Packages` too); what was not reached is named. Four searches run at
once, two of them at most for one client (a user; every caller who has
not logged in is one together, so they never hold every place): another
is answered 503 with `Retry-After`.
Mirrors' installer (udeb) Contents are not searched. A mirror's
Contents file is read to 4 GiB uncompressed, a line longer than 64
KiB passed over, an xz one needing more than 128 MiB of memory not at
all.

```sh
pkgpod contents usr/bin/hello
pkgpod contents 'libhello.so*' --repo debian --dist bookworm --arch arm64
```

## Operations

`pkgpod op <repo> <op> key=value ...` (lists comma-separated); each
shows its plan first. In the console: Upload & change.

| Operation | Parameters | What |
| --- | --- | --- |
| `dist-set` | see [Dists and components](#dists-and-components) | Add a dist or change one. |
| `dist-remove` | `name` | Remove a dist with its packages. |
| `remove` | `packages`, `dists`, `components` | Remove packages: `name`, `name_version` or `name_version_arch`; a source package as `name_version_source`. `dists` and `components` (empty: all) narrow it. |
| `copy` | `packages`, `from`, `to`, `component` | Copy packages from one dist to another; each keeps its component (`component`: only that one). No packages: all. |
| `move` | `packages`, `from`, `to`, `component` | The same, removing them from `from`. |
| `file-remove` | `path` | Remove a file that is not a package: one uploaded with a `path`, such as a README or a keyring. |

```sh
pkgpod op ppa remove packages=hello_1.0 dists=noble -y
pkgpod op ppa remove packages=hello_1.0-1_source -y
pkgpod op ppa copy from=noble-proposed to=noble packages=hello -y
```

`pkgpod rm ppa dists/noble/main/hello_1.0_amd64.deb` removes a state
path directly (as `pkgpod ls ppa dists/noble/main` lists them); half a
source package is refused. `pkgpod promote ppa stable-ppa
dists/noble/main/hello_1.0_amd64.deb` copies paths into another hosted
deb repository, into the same dist and component, which the target
must have already (`dists/noble` copies a whole dist's packages; `-v`
takes them from an older version).

Cleanup rules (see [Common settings](README.md#common-settings)) keep
each package's newest versions in each dist, component and
architecture, in apt's version order; pre-releases are versions with a
`~`.

## Dependencies

A change that would make a version (a plan, an upload, a promotion, a
hotfix, an import, a rollback, a cleanup) checks the packages of each
dist it touches: each `Depends` and `Pre-Depends` of their binary
packages must be met by a package of that dist (any component) or of
the dists `deps_from` names, as apt on a client of the dist's
architectures would meet it. What the change adds, a need unmet now
that no package of the same name and architecture had unmet before it,
is told with its plan and in the upload's answer (`warnings`; the
first 20, then how many more):

```text
warning: hello 1.0.0 (amd64) in stable needs libacme (>= 2), which neither stable nor deps_from has
```

A new version of a package that needs what nothing meets, as the
version it follows did, adds nothing. With `deps_check=block` a change
that adds an unmet need is refused (409), its first unmet need named;
what was unmet before it does not refuse it. An import, a rollback and
a cleanup are never refused: what they leave unmet is told and kept.
Nor is a change while a `deps_from` dist could not be read (a
repository gone, a dist it lacks, an index that does not read or is
not what its Release says): what that one may meet is not known, and
the answer says so. A `deps_from` dist with no index for an
architecture the checked dist publishes is noted (needs on that
architecture are unmet there), told with a change that adds unmet
needs, and does not keep it from being refused.

What was found is kept with each version (`pkgpod versions --json`,
the versions API's `checks.deps`): for each dist checked, its
packages, how many needs nothing meets (`unmet`) and the first 20 of
them (`missing`: package, version, architecture, the need with its
alternatives), and which `deps_from` dists were read (`from`) or could
not be (`notes`, told as warnings too: a repository gone, a dist it
lacks). A dist the change does not touch keeps what the version before
found.

```sh
pkgpod repo set ppa deps_from=debian,debian/bookworm-updates deps_check=block
```

A `deps_from` repository is named only to who may read it. To anyone
else the repository's settings leave it out and count it
(`hidden.deps_from`), and so do its versions' `checks.deps` (`hidden`);
a dist checked with it does not say what is unmet there (`withheld`,
no `missing`). A change made by someone who may not read it (a user,
or a token that reads only its own repositories, as a CI publisher's
does) is told as if it were not there: what only it meets is told
unmet, and the answer says how many `deps_from` repositories were left
out of its warnings (not which). What the check keeps, and what
`deps_check=block` refuses, read every one: such a change is refused
for a need nothing meets, its answer naming none of them, and taken
where only one it may not read meets the need. With `block`, a writer
so learns whether `deps_from` as a whole meets what it uploads; give
`block` only where that is no secret to the writers. A
repository admin who may not read one keeps it when saving the
settings; one that names it is refused as for a repository not there
(`no repository <name>`), stored or not.

The rules are apt's: alternatives (`a | b`), version relations (`<<`,
`<=`, `=`, `>=`, `>>`), `Provides` (an unversioned one meets only an
unversioned need, a versioned one, `= v`, is compared), architecture
qualifiers (`name:any` needs a package that is `Multi-Arch: allowed`,
`name:arm64` one of that architecture; otherwise one of the package's
architecture, `all`, or `Multi-Arch: foreign`) and architecture lists
(`[amd64 !arm64]`, an alternative they leave out does not count). An
`all` package's need is met if it is on any architecture the dist
publishes (its `architectures`, else those of its packages). A
mirror's indexes are read as its Release lists them and kept by their
SHA-256 (read again when a sync changes them); a hosted repository's
are its current version's. Not checked: `Recommends`, `Conflicts`,
`Breaks`, source packages' build dependencies, and whether what meets a
need can be installed itself. Without `deps_from`, every package that
needs something of the distribution (`libc6`) is told so.

## Clients

As the console's How to install gives them, for the repository `ppa` at
`https://pkg.example.org/ppa/` and its dist `noble`:

```sh
sudo curl -fsSL -u token:<token> -o /etc/apt/keyrings/ppa.asc https://pkg.example.org/ppa/key.asc
echo 'deb [signed-by=/etc/apt/keyrings/ppa.asc] https://pkg.example.org/ppa/ noble main' | sudo tee /etc/apt/sources.list.d/ppa.list
sudo apt update && sudo apt install <package>
```

Or as deb822 (apt 2.x):

```sh
sudo tee /etc/apt/sources.list.d/ppa.sources <<'EOF'
Types: deb
URIs: https://pkg.example.org/ppa/
Suites: noble
Components: main
Signed-By: /etc/apt/keyrings/ppa.asc
EOF
```

A private repository: apt logs in with `auth.conf.d` (a read token is
enough; leave `-u token:<token>` out of the key's download for a public
one):

```sh
printf 'machine https://pkg.example.org\nlogin token\npassword <token>\n' | sudo tee /etc/apt/auth.conf.d/ppa.conf; sudo chmod 600 /etc/apt/auth.conf.d/ppa.conf
```

Many machines: a master token gives each one a token of its own,
written into that file by `pkgpod token host --apt-auth` ([Master and
host tokens](sign-in.md#master-and-host-tokens)).

With source packages, `Types: deb deb-src`, or:

```sh
echo 'deb-src [signed-by=/etc/apt/keyrings/ppa.asc] https://pkg.example.org/ppa/ noble main' | sudo tee -a /etc/apt/sources.list.d/ppa.list; apt-get source <package>
```

Not signed (`sign=false`): `[trusted=yes]` in place of `[signed-by=...]`
(`Trusted: yes` in deb822).

### setup.sh

A hosted repository, and a mirror whose Release files are signed with
our key (`resign`), serve `setup.sh` at their address: a POSIX sh
script made from the repository as it is now that does the above. It
reads `/etc/os-release` and picks the dist this release's codename
names (`VERSION_CODENAME`, `UBUNTU_CODENAME`, or a dist's Codename),
refusing with the dists offered where there is none (`PKGPOD_DIST`
picks one); installs the key as `/etc/apt/keyrings/<repo>.asc`; writes
`/etc/apt/sources.list.d/<repo>.sources` with `Signed-By`; and runs
`apt-get update`. A private repository's takes a read token from
`PKGPOD_TOKEN` (and refuses without one), and writes it to
`/etc/apt/auth.conf.d/<repo>.conf`, mode 0600. `PKGPOD_ROOT=<dir>` sets
up another root (an image being made) without the update. A `setup.sh`
the repository's tree holds is served in its place.

```sh
curl -fsSL https://pkg.example.org/ppa/setup.sh | sudo sh
curl -fsSL -u "token:$TOKEN" https://pkg.example.org/ppa/setup.sh | sudo PKGPOD_TOKEN="$TOKEN" sh
```

### Snapshots

A version is served as it was at its snapshot addresses: a label's
(`@release-1/`), a number's (`@12/`) and a time's (`@20261101T000000Z/`
or `@20261101/`, sent to the number of the version current then), as
[Versions, labels and snapshots](README.md#versions-labels-and-snapshots)
has them:

```text
deb [signed-by=/etc/apt/keyrings/ppa.asc] https://pkg.example.org/ppa/@release-1/ noble main
```

There the version's packages and indexes are as published, but its
dists' Release files are made for the address: the Release the version
holds without `Valid-Until`, so it does not expire, signed by the
repository's key as it is now (by both keys during a
[rotation](#rotating-a-key), with `Signed-By` naming both), and
`key.asc` there is that key. So after a key change a snapshot is signed
by the new key, and a client trusts one key for the current address and
every snapshot. A component's Release (`main/binary-amd64/Release`)
stays as published, as the dist's Release lists it by its hash. The
current address is served as published, `Valid-Until` too.

A repository with an address (`urls`) names its snapshots in its
Release files, at its first address:

```text
Snapshots: https://pkg.example.org/ppa/@@SNAPSHOTID@/
```

apt 2.7 and later read it for `apt update --snapshot <id>` and a
deb822 `Snapshot: <id>`, with nothing set on the client: after one
`apt update`, apt asks for `@<id>/` (`@20261101T000000Z/`) under that
address.

```sh
sudo apt update --snapshot 20261101T000000Z
sudo apt install --snapshot 20261101T000000Z <package>
```

apt reads the line only where the Release has an `Origin` or a
`Label`: apt 2.8 ignores it otherwise (`apt update --snapshot` then
reads the current version, and `Snapshot: enable` fails with
"Snapshots not supported"). A hosted repository made with `urls`
therefore gets its name as `origin` unless one is given. One with
`urls` where a dist's Release has neither field is warned of by
`pkgpod repo show` (the API's `warnings`) and `pkgpod doctor`, the
dists named: a dist's `origin` and `label` are its own, or the
repository's where it has none, and `none` leaves the field out (so
a repository with neither, made before or emptied since, or a dist
set to `none`). It is not given an origin on its own, as apt may
refuse a Release whose `Origin` changed until told to take it
(`apt-get update --allow-releaseinfo-change-origin`, once per
client). A change of the
addresses publishes the repository again with the new first one. One
without an address (served at `/<name>/` of every listener) has no
such line, as apt takes only an absolute address there.

How to install's Pin a snapshot gives these lines, and the `.sources`
file with `Snapshot:`, for a time chosen there (the current version's at
first), or the address of a label chosen; for a dist whose Release has
no `Snapshots:`, or one apt ignores, it gives the time's address.

### Offline copies

`pkgpod export` writes a version as one tar for a network pkgpod does
not reach ([Offline export](README.md#offline-export)). It holds what
the version's snapshot address serves ([Snapshots](#snapshots)): the
packages and indexes as published, the dists' Release files without
`Valid-Until`, signed by the key as it is now, and `key.asc`. Unpacked
where any web server serves, it is an apt repository that does not
expire; clients trust the `key.asc` it holds, or the one they already
have.

```sh
pkgpod export ppa@release-1 -o ppa-release-1.tar
sudo mkdir -p /srv/www/ppa && sudo tar -xf ppa-release-1.tar -C /srv/www/ppa
echo 'deb [signed-by=/etc/apt/keyrings/ppa.asc] http://mirror.lan/ppa/ noble main' | sudo tee /etc/apt/sources.list.d/ppa.list
```

A repository with `sign=false` is exported unsigned, as it is served
(`[trusted=yes]` then). Its `Snapshots:` line, where it has one, names
the server's addresses, which the copy's clients may not reach.

A mirror that keeps its syncs exports a sync the same way (`pkgpod
export debian@before-upgrade`): its tree as the sync left it, its
links (`dists/stable`) as symbolic links, and, re-signed, its dists'
Release files as its snapshot address makes them with `key.asc`, our
key; otherwise the upstream's, as received.

## Mirrors

A mirror follows an upstream archive and serves what it received,
in place; it takes no uploads, and keeps no versions unless told to
([Versions of a mirror](#versions-of-a-mirror)).

Over **http(s)**, it follows the Release files of the dists it is
given, fetching what they list (`components`, `architectures`,
`sources`, `udebs`, `indexes`, `extras` narrow or widen it). With
`indexes=all` (the default) every index file the Release lists for
the components and architectures chosen comes: the package lists and
the component Release files, translations (`i18n/`), Contents
(per component, and at the dist's root as Ubuntu has them), AppStream
data (`dep11/`), command-not-found data (`cnf/`), and pdiffs (each
`*.diff/Index` with the patches it lists for download, so apt updates
by patch); those of an architecture not chosen do not, nor the
debian-installer ones without `udebs` or the source ones without
`sources`. `indexes=packages` keeps the package lists alone, and
`extras` adds files the Release lists that `indexes` leaves out (by
glob). A large index the current tree already has is linked over and,
while the hash cache knows it unchanged, not read again. With a
`keyring`, the Release signature is checked and every file against its
index; a sync that fails leaves the served tree as it was. Without one,
the job's log says the signature is not checked. Each index is checked against its
Release's SHA256 and, when given, SHA512 and served under `by-hash/` by
each, as apt asks by the strongest; a Release whose SHA512 table is
malformed or gives a file another size than its SHA256 one, or whose
InRelease and Release differ in either, is refused. An archive whose
Release and package lists give SHA512 alone (as Ubuntu's newest
releases do) is mirrored, over http or rsync, and imported the same
way, each file checked by its SHA512. A Release older
(by its `Date:`) than the one served is not taken unless `allow_older`
is set, and a pool file upstream rebuilt under the same name is put in
place only when its dist switches. The by-hash files of the Release a
switch replaces are kept until the next one. Once every dist switched,
each one's InRelease (else Release) is read from the upstream again:
where one changed while the sync ran (its `Date:` or the files it
lists; an upstream that signs as it serves gives other bytes of the
same Release, which is no change), the sync runs again, at most twice,
and a dist still changing then fails (served as the last run switched
it).

```sh
pkgpod repo create debian -k mirror \
  -s source=https://deb.example.org/debian/ -s dists=bookworm,bookworm-updates \
  -s components=main -s architectures=amd64,arm64 \
  -s "keyring=$(cat debian-archive-keyring.asc)" -s "schedule=0 */6 * * *"
pkgpod sync debian --wait
```

An upstream that wants a login (a private archive) is given an
upstream secret, as a proxy is ([upstream
secrets](README.md#proxies)): sent with what the sync asks the
source's origin, and to no other.

```sh
pkgpod repo secret set private-apt basic --user ci   # asks for the password
```

Over **rsync** (`rsync://host/module/`, or `host::module`), the whole
tree is copied verbatim in two passes, as Debian mirrors do (pool files
first, then the indexes, then deletions), with the `rsync` program on
the server. What narrows an http mirror (`dists`, `components`,
`architectures`, `sources`, `udebs`, `indexes`, `extras`) does not
apply, nor does `resign`; `keyring`, `prune`, `max_delete` and
`bwlimit` do. The first pass takes nothing under `dists/` but by-hash
files: every other index there comes with the Release that names it.

rsync writes into the served tree, so after the passes the upstream's
Release files are read again (they must be those received) and the
tree is checked: each dist's Release files (their signature with a
`keyring`; InRelease and Release must list the same files), every
index file there against its Release, and each pool file received in
this sync against the package lists that name it. Where they changed
meanwhile, or a check fails, the index pass runs again (the files that
failed are received again), at most twice; still failing, the sync ends
failed (its status and badge show it, a `job-failed` webhook goes) and
no trace is written, and the tree is served as rsync left it. Index files the hash cache knows unchanged
are not read again; pool files are read only when received (the first
sync reads the whole tree), a file rsync makes a hard link of another
it sent counting as received. With `prune` off, the Release files the
upstream no longer has (a dist it dropped, a Release and Release.gpg it
no longer serves beside InRelease), and the files a check found wrong
that the index pass run again did not receive (an index the Release
lists that the upstream no longer ships), are kept as they are and
left out of the checks, and the sync's report warns of them; with
`prune` on, the sync deletes them. Such an index costs one more index
pass once: the mirror's state (`state/<mirror>/unshipped.tsv`)
remembers it, and later syncs keep it without that pass while it is
as the check left it. An upstream that has none of the tree's Release
files (its `dists/` gone or emptied) is no dist dropped: with `prune`
off the sync fails as above and the trace stays the last good sync's
(the [lag watch](../operations.md#mirror-status-and-lag) tells it as
late past `lag_alert_hours`, unless the upstream still has the very
trace the tree has); with `prune` on, the sync deletes them as
upstream did.

A `file:///` address of a directory on the server (kept as its path,
`/srv/apt/`) is read as an http source is: it needs `dists`, and may be
re-signed. Setting one is for server admins.

As with a hosted repository, caches in front are told to ask again for
a mirror's pool files each time (`Cache-Control: no-cache`; the answer
is a short 304 while the file is the same): a sync puts other content
at a pool name when upstream rebuilt a file under it, an rsync pass
copies a changed file over, and a source moved to another upstream may
have other builds under the same names. A cache that kept the old file
would fail apt's hash check. Only the indexes' by-hash names
(`by-hash/<algorithm>/<hash>`) are kept for a year.

### Traces

A mirror with an address (`urls`) writes, after each sync that went
well (and over rsync was checked), `project/trace/<host>` (the host of
its first address) as ftpsync does, which mirror checkers and the
mirrors that sync from this one read, and `project/trace/_hierarchy`:
the upstream's hierarchy, then this mirror's line (`<trace> <mirror>
<host> <upstream>`). Of the upstream's hierarchy only lines of four
names (letters, digits and `.-_:`) are taken, at most 32, and none of
a text over 64 KiB; an rsync sync never copies the upstream's files
of those names over the mirror's own.

```text
Fri Dec  4 10:05:07 2026
Date: Fri, 04 Dec 2026 10:05:07 +0000
Date-Started: Fri, 04 Dec 2026 09:00:00 +0000
Archive serial: 2026120401
Creator: pkgpod 0.1.0
Running on host: pkg.example.org
Upstream-mirror: deb.example.org
```

`Archive serial` is the upstream's (from its `project/trace/master`,
else its trace named after its host; left out when it has none) and is
in the sync's report (`serial`); `Upstream-mirror` is the upstream's
host name alone, as the trace is public. A sync that fails writes
neither file: the trace dates the last sync that went well.

### Re-signing

With `resign=true`, a mirror serves its Release files signed with our
key (`key`, else the default) instead of the upstream's, and its own
`key.asc`; clients then trust only that key. It needs an http(s)
source and a `keyring`: what is signed with our key is checked first.
The received tree keeps the upstream's files; turning `resign` off
serves them again, and a change of key is followed without a sync.
The Release text served is the upstream's but for its `Signed-By`,
which names the upstream's keys (apt would then refuse the next
Release, signed by ours): it goes, and names our keys during a
rotation of ours, as a hosted repository's does. Its `Snapshots:`
goes too, as it names the upstream's snapshot service, whose Release
files our key does not sign; ours is put in its place where the mirror
names its own (below). A dist named in `dists` that is a link (`stable`
to `bookworm`, say) is re-signed under the name it leads to as well,
in an export too. `key.asc` is the key as it is now: one imported
again under its fingerprint (its expiry extended) is served at once.

```sh
pkgpod repo set debian resign=true key=main
```

### Versions of a mirror

With `versions=true`, each sync that went well (over rsync, checked)
is kept as a version, as a hosted repository's changes are: the files
the sync changed are hard-linked from the mirror's tree into the
repository's store, and the tree becomes the version, its origin the
sync and the upstream's archive serial (`pkgpod versions`). A sync that
changed nothing makes none. What the mirror writes of each sync, its
trace and `_hierarchy`, is in no version. On a large mirror the first
version reads the whole tree (hours for a Debian archive) and every
later sync walks it once more: see what it takes in disk, memory and
writes ([Versioned mirrors](../operations.md#versioned-mirrors)) before
turning it on.

The current files are served from the tree as before. Earlier syncs
are served from the store at the snapshot addresses a hosted
repository has ([Snapshots](#snapshots)): `@<n>/`, `@<label>/` and
`@<time>/`. On such a mirror a path whose first part starts with `@`
is a version's address. A re-signed mirror's Release files there are
made as a hosted repository's are: the upstream's Release the version
holds, without its `Valid-Until`, signed with our key as it is now.
It was checked against the `keyring` as the version was made, which
the version records: a key dropped from the keyring since (the
upstream's rotated) takes no kept sync away. One whose Release did not
check then is checked against the keyring as it is asked for (503
while no key of it signed it).

A re-signed one with an address (`urls`) names its snapshots in the
Release files it signs, the tree's and each version's: `Snapshots:
<first address>@@SNAPSHOTID@/` in place of the upstream's own, so `apt
update --snapshot` and deb822 `Snapshot:` read its syncs with nothing
set on the client, as for a hosted repository ([Snapshots](#snapshots)).
apt reads the line only where the Release has an Origin or a Label, so
it is put only where the upstream's has one (Debian's and Ubuntu's do);
a dist whose upstream Release has neither is warned of by `pkgpod repo
show` and `pkgpod doctor` (pin its syncs by their addresses, below). A
mirror that keeps the upstream's signature adds no line, which that
signature does not cover.

```sh
pkgpod repo set debian versions=true
pkgpod sync debian --wait              # ...; version 1
pkgpod label set debian before-upgrade --note "the archive before the point release"
echo 'deb [signed-by=/etc/apt/keyrings/debian.asc] https://pkg.example.org/debian/@before-upgrade/ bookworm main' | sudo tee /etc/apt/sources.list.d/debian-pinned.list
```

Labels, `pkgpod diff` and retention are a hosted repository's. `pkgpod
diff --packages` reads the Packages and Sources the two versions hold
differently, of the components a change of their `dists` touched
(their pools, whose files name no package by themselves, are not
compared at all, however many files syncs far apart changed there):
a package upgraded upstream is `changed`, one new `added`, one dropped
`removed`, each at its dist's component and its own architecture
(`stable/main all` for an architecture-independent one, listed in
every architecture's index, and in both versions while an index that
did not change lists it).
Each index is read a stanza at a time, compared and dropped; what a
component's comparison found is kept in memory for the next view. On a
large archive a sync changes every architecture's Packages of its
busiest dists (Debian's sid and testing), so the first view of a diff
reads them all in both versions: seconds of decompression each. A
diff is refused, to be compared by path (`pkgpod diff` without
`--packages`; the console's Versions tab then shows paths), past 30
seconds, past 100 000 packages that differ, or where an index lists
more than 250 000 packages or inflates past 512 MiB. Retention is
`keep_versions` (default 0: the count keeps none beyond the current
one and the labelled ones) and `keep_days` (default 30). A mirror's
version takes no upload, rollback or hotfix: what it holds is the
upstream's.

The first version reads the whole tree and hashes each file once
(hours for a large archive on disks; a sync stopped meanwhile goes on
from there), later ones only what changed; where the store cannot link
the tree's files the version fails, unless `versions_copy=true` copies
them, taking their space twice. See [the disk and the time it
takes](../operations.md#versioned-mirrors). A dump (`admin
export`) holds no mirror's versions or labels: the tree is served again
where it lies, and the next sync makes a version.

Set back to `versions=false`, a mirror makes no more versions and `@`
is a name again; those it kept go as retention lets them, the last one
too (labelled ones while they are labelled), unless versions are set
on again first.

### The Debian installer

The installer (a netboot or netinst image installing from the mirror)
needs `udebs=true`: the installer's packages and their
`debian-installer/binary-<arch>/` indexes, with the component Release
files and, of the `installer-<arch>/` directories, the checksum lists
the Release names (`indexes=all`, the default). The installer images
themselves are not in the Release and do not come. Point the installer
at the mirror by its host and directory (`/<mirror>`), asked during the
install or preseeded:

```sh
pkgpod repo set debian udebs=true indexes=all
pkgpod sync debian --wait
# preseed: d-i mirror/country string manual
#          d-i mirror/http/hostname string pkg.example.org
#          d-i mirror/http/directory string /debian
```

The installer checks the dist's Release signature with the keyring
built into it (the upstream's archive keys), not one of the system it
installs. A verbatim mirror (`resign` off) is trusted as the upstream
is. A re-signed mirror is signed with our key, which the installer does
not know: rebuild its initrd with the mirror's `key.asc` added to that
keyring, or install from a verbatim mirror of the same upstream. The
installed system's apt then needs the re-signed mirror's `key.asc`, as
any client of it does ([Clients of a mirror](#clients-of-a-mirror)).

### Files gone upstream

When the upstream answers 404 or 410 for pool files its indexes list,
the sync fails (`N file(s) gone upstream`) and the dists that list them
keep their previous indexes. The job's page in the console lists the
files; when the upstream dropped them for good, Allow these adds them
to Missing files allowed (`ignore_missing`) and syncs again. From the
CLI (the list is replaced whole):

```sh
pkgpod repo set debian ignore_missing=pool/main/h/hello/hello_1.0_amd64.deb
pkgpod sync debian --wait
```

### Clients of a mirror

The same sources line, with the mirror's address and the upstream's
key, or with `resign` on, the mirror's `key.asc`:

```sh
sudo curl -fsSL -u token:<token> -o /etc/apt/keyrings/debian.asc https://pkg.example.org/debian/key.asc
echo 'deb [signed-by=/etc/apt/keyrings/debian.asc] https://pkg.example.org/debian/ bookworm main' | sudo tee /etc/apt/sources.list.d/debian.list
```

A mirror that keeps its syncs as versions serves them to `apt
--snapshot` too. A re-signed one with an address names them in the
Release files it signs ([Versions of a mirror](#versions-of-a-mirror)),
so apt needs nothing set. Otherwise its Release is the upstream's: apt
takes the snapshots where that names them (`Snapshots:`) or where its
own settings send the archive (`snapshot.debian.org` for Debian). A
setting by the Release's `Label` (else its `Origin`) sends them to the
mirror instead, before either; How to install's Pin a snapshot gives it
with the mirror's address (to a re-signed mirror's clients too, where
it is not needed):

```sh
echo 'Acquire::Snapshots::URI::Override::Label::Debian "https://pkg.example.org/debian/@@SNAPSHOTID@/";' | sudo tee /etc/apt/apt.conf.d/50debian-snapshots
sudo apt -o Acquire::Check-Valid-Until=false update --snapshot 20261101T000000Z
sudo apt install --snapshot 20261101T000000Z <package>
```

A mirror signed by its upstream alone serves an earlier sync's Release
as the upstream signed it, with its `Valid-Until` where it has one
(Debian's security archive): apt is told not to check that for those
(`check-valid-until=no` in a pinned source). A re-signed mirror's have
none. The setting sends every source whose Release has that `Label`
(the same archive from another mirror too) to this mirror's snapshots;
where that is not wanted, pin by a label's or a time's address
(`@<label>/`, `@<time>/`), which needs no setting.

### Promotion from a mirror

A fixed set of a mirror's packages is kept by promoting them into a
hosted repository: the packages are read from the mirror's own indexes,
their files checked against the index and stored there, and taken in as
uploads would be, as one plan. They stay whatever the mirror does
later.

```sh
pkgpod promote debian kept --dist bookworm hello 'lib*=1.2-3'
pkgpod promote debian kept --dist bookworm --into pinned --component main hello -y
```

Packages are `name` or `name=version`; names may be globs. `--into` is
the target's dist (default: the mirror's; it must exist there),
`--component` the target's component (default: the package's),
`--components` and `--architectures` narrow what is read, `--replace`
replaces package files of the same name with other content. It needs
write on the target and read on the mirror. In the console: the
mirror's Packages tab, check the packages, choose the target, Preview,
then apply the plan.

## Imports

An import takes an existing apt repository (aptly, reprepro, another
server) into a hosted repository as one version: each dist as upstream
defines it (suite, components), its packages, and its source packages
unless `--no-sources`. A dist it makes publishes the source's Origin
and Label, and neither where the source has none (`origin=none`,
`label=none` on the dist), as apt refuses a Release whose Origin or
Label changed until told to take it; a dist the repository has keeps
its own.

```sh
pkgpod import ppa https://apt.example.org/ppa/ --dists focal,jammy --keyring upstream.asc --wait
pkgpod import ppa /srv/apt/ --dists focal --keyring upstream.asc --wait     # server admins
```

The source is the archive root (where `dists/` is): an http(s) address,
or a directory on the server (`/srv/apt/`, `file:///srv/apt/`; server
admins only), read where it is and left as it was. `--keyring` is the
upstream's armored public key: the signature is checked, and every file
against its index; a wrong key refuses the import. `--components`,
`--architectures` narrow it, `--replace` replaces package files of the
same name with other content, as the repository's `replace` lets the
one who starts the import (its admins, by default): else the import
fails, naming the file. Importing again what is there changes
nothing. In the console: Upload & change, Import.

## Example

```sh
pkgpod login --url https://pkg.example.org:8090 -u admin --admin
pkgpod key generate main "Team packages <packages@example.invalid>"   # once per server (then 409; --replace)
pkgpod repo create ppa -s urls=https://pkg.example.org/ppa/
pkgpod op ppa dist-set name=noble components=main -y
pkgpod upload ppa hello_1.0_amd64.deb
pkgpod label set ppa release-1
pkgpod upload ppa hello_1.1_amd64.deb
pkgpod diff ppa release-1                 # what changed since
pkgpod token create apt --repos ppa       # a read token for the clients
```

On a client, with that token:

```sh
sudo curl -fsSL -u token:<token> -o /etc/apt/keyrings/ppa.asc https://pkg.example.org/ppa/key.asc
echo 'deb [signed-by=/etc/apt/keyrings/ppa.asc] https://pkg.example.org/ppa/ noble main' | sudo tee /etc/apt/sources.list.d/ppa.list
printf 'machine https://pkg.example.org\nlogin token\npassword <token>\n' | sudo tee /etc/apt/auth.conf.d/ppa.conf; sudo chmod 600 /etc/apt/auth.conf.d/ppa.conf
sudo apt update && sudo apt install hello
```

Going back: `pkgpod rollback ppa release-1`, or pin the clients to
`https://pkg.example.org/ppa/@release-1/`.
