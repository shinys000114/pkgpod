# File trees (`files`)

A plain tree of files, served as it is, with directory listings: tools,
images, documents. Format id `files`; kinds **hosted** (filled by
uploads to a path; every change a version), **mirror** (follows a file
server over rsync or HTTP listings, served where it is received),
**proxy** (a file server's files fetched when first asked for, and
kept) and **group** (several repositories read as one tree). Imports take a whole
tree into a hosted repository as one version.

See [Using pkgpod](README.md) for what is common to every format.

Files are served with their modification time (`Last-Modified`), ETags
and ranges, so downloads can be resumed, and with the metadata their
uploads gave them ([Metadata](#metadata)). A file's search entry is its
name, with the version its directory gives (`tools/v1/tool.tar.gz`:
`v1`).

## Settings

Hosted, besides the [common ones](README.md#common-settings):

| Setting | Console | Default | Meaning |
| --- | --- | --- | --- |
| `replace` | Replace | write | Who may replace a file at the same path with other content (an upload that asks with `replace`): `write`, whoever may upload; `admin`, the repository's admins; `never`, none. |
| `file_history` | File history | none | Paths that keep their files' versions: `<prefix>=<keep>` rules (`monthly/=12, status/=1`); see [File versions](#file-versions). |

Mirror, besides `description`, `urls` and `visibility`:

| Setting | Console | Default | Meaning |
| --- | --- | --- | --- |
| `source` | Source | empty | The upstream directory: `rsync://host/module/path/` (or `host::module`), or `http(s)://host/path/` (its directory listings). |
| `excludes` | Excludes | none | Paths left out, rsync-like: a name at any depth, or `/a/path` from the top; a trailing `/` for directories; `*` within a name, `**` across. |
| `schedule` | Schedule | empty | When to sync, as cron (`0 */6 * * *`); empty: only when asked. |
| `prune` | Prune | true | Delete files upstream no longer has (within `max_delete`). |
| `max_delete` | Most deletions | 10000 | Delete nothing when more files than this would go. |
| `bwlimit` | Bandwidth limit | 0 | KiB/s; 0: none. |
| `parallel` | Parallel | 4 | Listings and downloads at once (http). |
| `versions` | Versions | false | Keep each sync's tree as a version, served at `@<n>/`, `@<label>/` and `@<time>/` (see [Versions of a mirror](#mirrors)). |
| `versions_copy` | Versions copy | false | With `versions`: copy into the store the files that cannot be hard-linked there (another filesystem, a union filesystem's branches), taking their space twice, while the disk takes new bytes; otherwise such a file fails the version (see [Versioned mirrors](../operations.md#versioned-mirrors)). |
| `keep_versions` | Versions to keep | 0 | With `versions`: the newest versions kept whatever their age, besides the labelled ones and the current one (0: none; `keep_days` alone decides). |
| `keep_days` | Days to keep | 30 | With `versions`: versions younger than this many days are kept. |

A files mirror has no `lag_alert_hours`, refused when set: the lag
watch asks only deb mirrors' upstreams how far ahead they are ([mirror
status](../operations.md#mirror-status-and-lag)).

Group: `members`, `deploy`, `reserve`, `block`, `release`, `description`,
`urls`, `visibility` (see [Groups](#groups)).

Proxy: `upstream`, `metadata_minutes`, `max_mib`, `include`, `exclude`,
`description`, `urls`, `visibility` (see [Proxies](#proxies)); no
`fallbacks`, as a file's digest is not known before it is fetched.
`include` and `exclude` take paths (`images/*`).

## Creating a repository

In the console (server admins): New repository, Files (hosted, mirror
or group). With the CLI:

```sh
pkgpod repo create tools --format files -s urls=https://pkg.example.org/tools/
pkgpod repo create tools --format files -s visibility=public -s replace=admin    # or: public, admins alone replace files
```

## Uploading

A file goes to a path. Upload parameters:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `path` | the top | Where: a directory ending in `/` (the file keeps its name) or the file's whole path. |
| `replace` | false | Replace a file at the same path with other content. |
| `mtime` | now | The file's modification time, unix seconds: at most 253402300799, the end of the year 9999 (the last an HTTP date can say). |
| `name` | the path's | Its download name, when not its path's own (`hello-20261201.img` for `hello.img`): what a browser saves it as (`Content-Disposition`), and an address of it in its directory ([File versions](#file-versions)). One file name. The CLI gives the uploaded file's own name when it uploads to a `path` of another name. |
| `content_type` | by its name | Its `Content-Type` ([Metadata](#metadata)). |
| `cache_control` | the server's | Its `Cache-Control` ([Metadata](#metadata)). |
| `meta.<key>` | none | Metadata of its own, served as `X-Pkgpod-Meta-<key>` ([Metadata](#metadata)). |
| `if_absent` | false | Store only where nothing is at the path, as `If-None-Match: *` ([Conditional uploads](#conditional-uploads)). |
| `if_match` | none | Store only where the file at the path is this content, as `If-Match` ([Conditional uploads](#conditional-uploads)). |

```sh
pkgpod upload tools tool-1.0.tar.gz -s path=tool/1.0/
pkgpod upload tools a.tar.gz b.tar.gz -s path=tool/1.0/     # several files, one version
pkgpod upload tools tool.tar.gz -s path=tool/latest/tool.tar.gz -s replace=true
```

At the repository's address, `PUT` to the file's own address, with a
write token:

```sh
curl -u token:<token> -T tool-1.0.tar.gz https://pkg.example.org/tools/tool/1.0/tool-1.0.tar.gz
curl -u token:<token> -T tool-1.0.tar.gz 'https://pkg.example.org/tools/tool/1.0/tool-1.0.tar.gz?replace=1'
```

The same content again changes nothing (and makes no version), its
metadata neither; other
content at a path that has a file is refused (409) unless `replace`
(as the `replace` setting lets it), a `file_history` rule or a matching `If-Match`
([Conditional uploads](#conditional-uploads)) allows it. A file is never put over a
directory, nor under a file; a `?path=` that differs from the URL is
refused.

### Checksums

Every upload may say the sha256 of what it sends, of any format: the
`sha256` parameter (for an upload of several files, a list of one sum
for each, comma-separated, in their order), or the
`X-Checksum-Sha256` header (both given, they must agree). What arrived
must be that, else the upload is refused (400) and the repository is
not changed. `pkgpod upload` sends each file's (one given with `-s
sha256=` is sent as it is).

```sh
curl -u token:<token> -T tool-1.0.tar.gz -H "X-Checksum-Sha256: $(sha256sum tool-1.0.tar.gz | cut -d' ' -f1)" \
  https://pkg.example.org/tools/tool/1.0/tool-1.0.tar.gz
```

### Conditional uploads

As S3 takes a conditional `PUT`, an upload may say what must be at its
path for it to be stored; where that does not hold it is refused with
412 (code `precondition_failed`; the CLI exits 3) and nothing changes.
Each is checked as the upload is taken in, so of two uploads racing
for a path one wins.

- `If-None-Match: *` (`if_absent=true`, `pkgpod upload --if-absent`):
  only where nothing is at the path; the same content there is refused
  too. A CI job that must not overwrite a release uses it.
- `If-Match: <tag>` (`if_match=<tag>`, `pkgpod upload --if-match
  <sha256>`): only where the file at the path is one the tag names: its
  sha256, bare or quoted as its ETag (`"<sha256>"`), several separated
  by commas, or `*` for any file (a weak tag, `W/"..."`, never
  matches). The upload then replaces that file without `replace`, as
  it named what it replaces. It names one file's content: an upload of
  several files with it is refused (400).

Other formats take neither (400); one that does not read is refused
(400).

```sh
pkgpod upload tools tool-1.0.tar.gz -s path=tool/1.0/ --if-absent
pkgpod upload tools now.json -s path=status/now.json --if-match <sha256 of the file there>
curl -u token:<token> -T tool-1.0.tar.gz -H 'If-None-Match: *' https://pkg.example.org/tools/tool/1.0/tool-1.0.tar.gz
```

### Metadata

An upload may say more of a file, as S3 keeps an object's metadata;
the file keeps it, and so does each of its versions (a version is
served with its own):

- `content_type`: its `Content-Type`, served as given: a media type
  with its parameters (`application/x-xz`, `text/plain; charset=utf-8`).
  Without it, the type its name says.
- `cache_control`: its `Cache-Control`, on its answers and their 304s:
  `max-age`, `s-maxage`, `stale-while-revalidate`, `stale-if-error`
  with seconds, and `no-cache`, `no-store`, `no-transform`,
  `must-revalidate`, `proxy-revalidate`, `must-understand`,
  `immutable`. `public` and `private` are refused: the repository's
  visibility says who may keep its files (a private repository's
  answers are `private, ...`). Without it, the server's (`no-cache`).
- `meta.<key>=<value>`: up to 16 values of its own, 2048 bytes
  together, each served as `X-Pkgpod-Meta-<key>`: a key of letters,
  digits and `-` (taken in lower case, as header names are), a value
  of printable ASCII (at most 256 characters). An empty one says
  nothing.

```sh
pkgpod upload storage hello-20261201.img.xz -s path=monthly/acme/hello.img.xz \
  -s content_type=application/x-xz -s meta.board=acme-1 -s meta.os=noble
curl -u token:<token> -T hello.txt \
  'https://pkg.example.org/tools/docs/hello.txt?content_type=text/plain;%20charset=utf-8&cache_control=max-age=3600'
curl -I https://pkg.example.org/storage/monthly/acme/hello.img.xz   # X-Pkgpod-Meta-Board: acme-1
```

What does not make such a header is refused (400): the upload
changes nothing. The directory listing shows a file's type and own values
beside its name; `pkgpod ls`, `pkgpod history`, the versions' page and
the API (an entry's or a version's `meta`: `content_type`,
`cache_control`, and `meta` with its own keys) show all of it. An
upload of the same content keeps the file as it is: new metadata comes
with new content.

## Links

A link is a path that serves another path of the same repository, as
a symbolic link would: `master/latest` for the newest build, `stable`
for a release. Downloads and listings through it give what it points
at; nothing is uploaded through a link.

```sh
pkgpod upload tools dist/* -s path=master/$SHA/ -s link=master/latest   # upload, then point the link
pkgpod op tools link path=stable to=tool/1.0 -y                          # by hand
pkgpod op tools link path=stable to= -y                                  # remove it
```

`link=` on an upload points the link at the upload's directory (for a
`path` ending in `/`) or at the file. A link is part of the version,
like a file: a labelled version keeps the links it had.

A plan that leaves a link pointing at nothing (`pkgpod rm` or a move
of what it points at, a promotion of the link without it) says so
before it is applied, and again with what was done:
`warning: link stable points at tool/1.0, which is not there`. The
link stays, and answers 404 until it is pointed elsewhere or what it
pointed at is back.

## File versions

A path a `file_history` rule matches keeps its files' versions, as S3
keeps an object's: an upload there replaces the file without
`replace`, and the file it replaces becomes a version of the path. A
rule is `<prefix>=<keep>`: paths starting with the prefix keep the
newest `keep` versions, the current file counted (`status/=1` keeps
only the current file, replaced freely); `0` keeps them all. The
longest prefix that matches a path is its rule; an empty prefix
(`=12`) matches every path. A path no rule matches behaves as without
the setting.

```sh
pkgpod repo set storage 'file_history=monthly/=12,status/=1'
pkgpod upload storage hello-20261201.img.xz -s path=monthly/acme/hello.img.xz
```

The second command uploads to a fixed path; the file's own name,
`hello-20261201.img.xz`, becomes its download name (`name`). With
`curl`, give it as `?name=`:

```sh
curl -u token:<token> -T hello-20261201.img.xz \
  'https://pkg.example.org/storage/monthly/acme/hello.img.xz?name=hello-20261201.img.xz'
```

A file with a download name, and every version, is served with
`Content-Disposition: attachment; filename=<name>`. A version is a
content and its download name: the content the path holds already,
uploaded under another `name` (a monthly file that did not change,
under its new dated name), is a version of its own, so its dated
address answers too; only the file's name changes. The same content
under the same name, or with no `name` (a plain `curl -T`), changes
nothing. Versions are numbered from 1 for each path, never given
again; the oldest beyond the rule's count go at each upload and in the
daily run. They are kept apart from the repository's versions, so
`keep_versions` may stay small: retention and garbage collection leave
a kept version's file.
A rule made smaller drops the oldest at the next daily run; a path no
rule matches any more keeps the versions it has (and adds none).

How a version is reached, at the repository's address:

| Address | What |
| --- | --- |
| `<path>` | The current file. |
| `<path>?version=<n>` | Version `n`. |
| `<path>?version=<YYYYMMDD>` | The newest version whose download name holds that date (8 digits between separators), else the newest that came in that day (UTC). |
| `<dir>/<download name>` | Where no file has that path: the file of the directory, or the newest version of one, with that download name. Old dated links (`monthly/acme/hello-20261101.img.xz`) keep working. |
| `<path>?versions` | A page of the versions: number, name, date, size, when it came in, metadata, sha256. The directory listing links it beside each file with more than one version (`3 versions`). |
| `<path>.sha256` | Where no file has that path: `<sha256>  <download name>` of the file, of a version (`?version=`) or of an address above. |
| `<dir>/SHA256SUMS` | Where no file has that path: a line `<sha256>  <name>` for each file of the directory, by its name there. |

A file at the path always comes first. Versions answer HEAD, ranges
and conditional requests as files do (their ETag is their sha256).

```sh
pkgpod history list storage monthly/acme/hello.img.xz   # newest first; * marks the current one
curl -fOJ https://pkg.example.org/storage/monthly/acme/hello.img.xz?version=20261101
```

The API's `GET /api/v1/repos/<repo>/history?path=<path>` lists them:
`seq`, `date`, `name`, `sha256`, `size`, `added`, `meta`, `current`.

One version is deleted by its number, as S3's DeleteObjectVersion
deletes an object's (a repository admin's who may delete for good
there; a token that writes only under some paths, under them), with an
audit row (`file version delete`). What it deletes is said first, and
done when confirmed:

```sh
pkgpod history rm storage monthly/acme/hello.img.xz 3
```

The API's `DELETE /api/v1/repos/<repo>/history?path=<path>&version=<n>`
does the same and answers the version it deleted. The current file is
not deleted so (409): remove it (`pkgpod rm`) or upload another first.
The version's addresses answer 404 from then on, its number is not
given again (nor after a dump of the repository is taken in: the dump
carries it), and its file goes at the next garbage collection unless
the tree or another version holds it. In the console, Browse has
Versions (n) beside such a file: the list, and Delete… on each version
that is not the current one.

A removed file (`pkgpod rm`) keeps its versions until they are pruned:
it is no longer in the directory listing, but `pkgpod history` and the
API list them (none current), and `?version=`, `?versions` and the
dated addresses still serve them. A rollback or a promotion that puts
other content at the path adds a version as an upload does. Dumps
(`admin export`) carry the versions and their files.

### Folding dated files

A tree imported from a server that kept a file per date
(`hello-20261001.img`, `hello-20261101.img`, ...) becomes versions with
the `fold-dates` operation: in each directory, the files whose names
differ only by an 8-digit date (YYYYMMDD, standing between separators:
`-`, `_`, `.`, ...) become the file named without it (`hello.img`), the
newest its current file, the others its versions, oldest first; each
keeps its dated name as its download name, so its old address still
serves it, a dated file whose content is the one before it too (it is
a version of its own); the dated paths keep no versions of their own
(where a rule matched them, the folded content moved). A `.sha256` beside each (`hello-20261101.img.sha256`) folds
the same way, into `hello.img.sha256`. A group whose undated name is
taken already (a file, a link, a directory) is left as it is, and the
plan says which.

```sh
pkgpod op storage fold-dates path=monthly          # the plan; -y applies it
pkgpod repo set storage 'file_history=monthly/=0'  # then upload to the undated paths
```

## Cleanup

Builds that pile up (a directory per CI run) are removed by the
cleanup rules, a whole directory at a time:

| Setting | Meaning |
| --- | --- |
| `cleanup_dirs` | Directories whose subdirectories are builds: `master`, `nightly`. |
| `cleanup_keep_last` | Keep this many newest subdirectories of each (0: all). |
| `cleanup_older_days` | Remove subdirectories whose newest file was added more than this many days ago (0: never). |
| `cleanup_max` | When the daily run would remove more subdirectories than this, it removes none; preview and apply such a cleanup by hand (default 50). |

A build's age is when its newest file came in. The newest build of
each directory is always kept, and so is one a link anywhere in the
repository points at (`master/latest`, a top-level `stable`), unless
the link is in a build that goes too (its own, say). Removing makes a
version, so a rollback brings a build back while retention keeps the
version before.

```sh
pkgpod repo set tools cleanup_dirs=master,nightly cleanup_keep_last=20
pkgpod cleanup tools        # what would go
pkgpod cleanup tools -y     # now; otherwise daily
```

## Operations

| Operation | Parameters | What |
| --- | --- | --- |
| `move` | `from`, `to` | Move or rename a file or a directory; `to` must not exist. |
| `link` | `path`, `to` | Point a link at a path ([Links](#links)); an empty `to` removes it. |
| `fold-dates` | `path` | Make the dated files under a directory (the whole tree when empty) versions of one file each ([Folding dated files](#folding-dated-files)). |

```sh
pkgpod op tools move from=docs to=manual -y
pkgpod rm tools tool/0.9 -y          # a file or a whole directory
pkgpod promote tools released tool/1.0 -y
```

## Clients

As How to install gives them, for `https://pkg.example.org/tools/`:

```sh
curl -fO -u token:<token> https://pkg.example.org/tools/<path>
wget -m -np -nH --cut-dirs=1 --user=token --password=<token> https://pkg.example.org/tools/
```

`-u token:<token>` and `--user`, `--password` are not needed for a
public repository. A labelled version: `https://pkg.example.org/tools/@<label>/<path>`.

## Directory notes

A directory's listing shows its `.HEADER.md` above the files and its
`.FOOTER.md` below them, rendered from Markdown (CommonMark with tables,
strikethrough, task lists and footnotes): what the directory holds, how
to use it, a status table. Each directory has its own; a subdirectory
does not inherit its parent's.

```sh
pkgpod upload tools HEADER.md -s path=.HEADER.md
pkgpod upload tools monthly-notes.md -s path=monthly/.HEADER.md
```

- They are files of the repository like any other: each change is a
  version, and a labelled version shows its own notes. They are left
  out of the listing they are shown in, but can still be downloaded by
  their address.
- Raw HTML in them is shown as text, and links and images may only go
  to relative, http(s) and mailto addresses (images also to inline
  PNG, GIF, JPEG or WebP data); the listing page runs no script.
- A note larger than 64 KiB is not rendered (it is listed as a file).
- A files mirror shows the notes its upstream has (regular files in its
  tree only). An HTTP-listing mirror of a pkgpod files repository does
  not receive them, as they are not in the listing it reads.

## Mirrors

A mirror copies a directory of a file server and serves it where it is
received. Over rsync (`rsync://`, `host::module`; the `rsync` program on
the server) it is one pass with deletions; over HTTP it reads the
directory listings, fetches what is new or changed, and on the next
sync fetches nothing that did not change (a local file whose time no
HTTP date can say, left by an rsync sync, is fetched again).

```sh
pkgpod repo create isos --format files -k mirror -s source=https://files.example.org/isos/ \
  -s excludes='*.tmp,/old/' -s "schedule=0 3 * * *" -s visibility=public
pkgpod sync isos --wait
```

Files the upstream no longer has are deleted (`prune`, unless more
than `max_delete` would go). Hidden files come along. Symbolic links in
the received tree are served when they point inside it, not otherwise.

With `versions=true`, each sync that went well is kept as a version,
as a deb mirror's are ([Versions of a
mirror](deb.md#versions-of-a-mirror)): the current files are served
from the tree, earlier syncs from the store at `@<n>/`, `@<label>/` and
`@<time>/` with their files' times, labelled, compared and kept as a
hosted repository's versions are (`keep_versions`, default 0, and
`keep_days`, default 30; a labelled one stays). See [the disk it
takes](../operations.md#versioned-mirrors).

```sh
pkgpod repo set isos versions=true keep_days=90
pkgpod sync isos --wait                 # ...; version 1
pkgpod label set isos release-12
curl -O https://pkg.example.org/isos/@release-12/netinst.iso
```

Over rsync with deletions too (a tree of dated releases with a
`current` link, say): a release the upstream dropped stays in the
versions that had it, and a link is kept as the link it was, so
`@release-12/current/` is the release `current` named then. A group
pins such a mirror at a label (`members=isos@release-12,tools`), and
`pkgpod export isos@release-12` writes that sync as a tar, its links as
links ([Offline export](README.md#offline-export)).

## Imports

An import takes a tree into a hosted repository as one version, under
`--path` (default: the top), with the upstream's modification times:

```sh
pkgpod import tools rsync://files.example.org/tools/ --path upstream --wait
pkgpod import tools https://files.example.org/tools/ --path upstream --exclude '*.tmp' --wait
pkgpod import tools /srv/files/ --path local --exclude '*.tmp,/docs/old/' --wait    # server admins
```

The source is `rsync://`, `host::module`, an `http(s)://` directory
(its listings), or a directory on the server (server admins only),
read where it is and left as it was; symbolic links there are left
out. `--exclude` takes the same patterns as a mirror's `excludes`;
`--replace` replaces files at the same path with other content, as the
repository's `replace` lets the one who starts the import. In the
console: Upload & change, Import.

## Proxies

A proxy reads a file server (cloud images, ISOs) when a client asks,
and keeps what it fetched; nothing is synced ahead.

```sh
pkgpod repo create debian-cloud --format files -k proxy \
  -s upstream=https://cloud.debian.org/ -s visibility=public -s max_mib=102400
curl -fLO https://pkg.example.org/debian-cloud/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2
```

- A directory is the upstream's own listing, read and shown as pkgpod
  lists a tree; files kept here show their size. A directory the
  upstream moves elsewhere within itself (`/` to `/images/cloud/`) is
  redirected to the same place through the proxy.
- A file not kept yet is passed to the client as it arrives and kept
  once it is all in, so a large image starts at once. Clients asking
  for it while it arrives read the same download as it is written: the
  upstream is asked once, and a client that leaves stops no other. The
  download goes on when every client left (eight at a time for each
  proxy) and is kept; one the upstream breaks off keeps nothing. A part
  (`Range`) of a file not kept yet is served from the download once
  its bytes are in. A HEAD of one asks the upstream's HEAD alone and
  keeps nothing; it has the headers its GET would: the length, type
  and time the upstream's HEAD gives (no length where it gives none,
  `application/octet-stream` where it gives no type) and
  `Cache-Control: no-cache`.
- A kept file is asked for again, with its validators, once it is older
  than `metadata_minutes`: a file replaced upstream under the same name
  (`latest/`) is fetched again, and one the upstream dropped answers
  404 (and is not asked for again until `metadata_minutes` passed),
  unless it is pinned: a pinned file stays, and is served as before.
  While the upstream is not there, the kept file is served: an
  upstream that does not answer is waited for 5 seconds, and then not
  asked again for what is kept for a minute.
- Another `upstream` forgets what was kept, and stops the downloads
  from the old one: their clients are answered at once, with an error.
- `max_mib` bounds what is kept (the least recently used unpinned files
  go first); `pkgpod cache list|pin|evict|prefetch <name>` lists, pins,
  evicts and prefetches.
- As a group's last member it answers what the members before it do
  not have, and its upstream's entries show in the group's listings;
  while its upstream cannot be listed, a listing of the group's other
  members says it is incomplete. It takes no uploads.

## Groups

A group reads its hosted and mirror members first, then its proxies,
each in the order it lists them (a list with a proxy before a hosted or
mirror member is refused): a path comes from the first member that has
it, and a listing names each entry once, the first member's that has
it. What a hosted member makes where it has no file (`<path>.sha256`,
`SHA256SUMS`, a version's address by its download name) comes only
where no member has a file there, a proxy's upstream included, or
where the proxy asked fails: a later member's file of that name is
not shadowed by it. A files group holds no names: a path no hosted or
mirror member has now comes from a proxy, whoever had it before. Its `reserve`,
`block` and `release` are paths, a `*` at the end matching the rest
([Groups](README.md#groups) has the rule):

- `block`: paths no member answers (404, `<group>: <path>: blocked in
  this group`), left out of the listings; a blocked directory's listing
  answers so too.
- `reserve`: paths that come from no proxy member (404, `<group>:
  <path>: kept for this group's own members; not looked up upstream`,
  where no hosted or mirror member has them); a reserved directory is
  listed from the others alone.
- `release`: exact paths a proxy member answers again though reserved.

```sh
pkgpod repo create all-tools --format files -k group -s members=tools,isos
pkgpod repo set all-tools 'reserve=tools/*' 'block=tools/old/*'
```

A token for the group alone reads through it. It has no labelled
versions, but a member listed `tools@stable` is pinned at its label
`stable`: the group reads it as of that version and follows the label
where it is moved ([Pinning a member at a
label](README.md#pinning-a-member-at-a-label)); a mirror that keeps its
syncs (`isos@release-12`) is read as of that sync, its files and
listings from the store while its tree moves on. A file's versions
(`?versions`, `?version=`) through it are the member's, as at
`tools/@stable/`. With a deploy member (`deploy`, its first member, hosted),
an upload to the group goes to that member, with your own rights on it
(a token that names both): `curl -u token:<token> -T tool-1.0.tar.gz
https://pkg.example.org/all-tools/tool/1.0/tool-1.0.tar.gz`. A files
group keeps no names, so its uploads are not guarded as other formats'
are; its first member answers a path before the others do. Without a
deploy member, nothing is uploaded to a group (405).

## Example

```sh
pkgpod repo create tools --format files -s visibility=public
pkgpod token create ci --repos tools --write
curl -u token:<token> -T tool-1.0.tar.gz https://pkg.example.org/tools/tool/1.0/tool-1.0.tar.gz
pkgpod label set tools release-1
pkgpod op tools move from=tool/1.0 to=tool/1.0.0 -y
curl -fO https://pkg.example.org/tools/tool/1.0.0/tool-1.0.tar.gz
curl -fO https://pkg.example.org/tools/@release-1/tool/1.0/tool-1.0.tar.gz    # as it was
```
