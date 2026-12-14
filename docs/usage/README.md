# Using pkgpod

How repositories work for the people who make and use them, and the
three ways to manage them: the web console, the JSON API and the
`pkgpod` command. Each format has a page of its own (see
[Formats](#formats) at the end) with its settings, uploads, operations
and client configuration.

The examples use `pkg.example.org` for the serving address and
`https://pkg.example.org:8090` for the console and the API. `<token>`
stands for a pkgpod token.

## Two kinds of listeners

A pkgpod server answers on two kinds of addresses:

- The **management listener** (`listen` in the configuration file;
  port 8090 of the loopback address unless set otherwise): the web
  console at `/` and
  the API at `/api/v1`. The CLI talks to it.
- **Serving listeners** (`pkgpod listener set <name> <addr>`, with
  `--cert` and `--key` for TLS; kept in the database, changed while the
  server runs): the repositories, as their clients read them. Uploads
  with `PUT`, client protocols (docker, helm's ChartMuseum API, ...),
  snapshot addresses (`@<label>/`, `@<n>/`, `@<time>/`) and badges are
  here.

A repository is reached by its own addresses (its `urls` setting, such
as `https://pkg.example.org/ppa/`): a request goes to the repository
whose address has its host (and port, if the address names one) and the
longest matching path. A repository without addresses is reached at
`/<name>/` on every serving listener. A reverse proxy in front only
provides certificates. The console gives such a repository the address
of a host whose page lists it, over the scheme that host is reached
with (its own address's, else `console_url`'s for a host behind the
same proxy, else its listener's), else of the first serving listener
as it is bound, alike to every reader; one on the loopback is said to
be on this machine alone, and to who may give the repository an
address, to give it one behind the proxy.

Caches in front (a CDN, a caching proxy) are told what they may keep.
Indexes, documents made per request, the notes at an address, and
every file of a hosted repository are asked again each time
(`Cache-Control: no-cache`; the answer is a short 304 while the ETag,
the file's SHA-256, is the same): a replace, a rollback, or a removal
and a new upload put other content at the same name. An index made for
each request (npm's packuments, cargo's index files, pypi's pages,
go's version lists, `.info` and `@latest`, composer's JSON, pub's
package documents, the reads of helm's chart API) has an ETag of the
bytes it sends; the note at a registry's address has none. What is
named by its content is kept a year (`immutable`), hosted or
mirrored: apt's `by-hash/` indexes, rpm's `repodata/<sha256>-*` files,
and image blobs and manifests by digest.
A mirror's other files are kept as its own format says (its indexes
asked again, the rest an hour), a proxy's files likewise by their
names and its metadata asked again. What is about the caller (npm's
`whoami`, a token Conan is given back) is kept by no cache
(`no-store`). A 304 carries the `Cache-Control`, `ETag` and `Vary` the
answer it stands for has, and no `Content-Type` or `Content-Length`.
A mirror's file whose time no HTTP date can say (before 1970 or after
the year 9999, as rsync keeps an upstream's) has no ETag and is never
answered 304. A `Range` of one span of bytes is answered 206 (416 past
its end); any other (several spans, another unit) gets the whole file.
`If-Match` and `If-Range` take the ETag a file was served with.

## Repositories

A repository has a name (lowercase letters, digits, `.`, `_`, `-`), a
format (`deb`, `files`, `oci`, ...) and a kind. Only server admins
create and delete repositories.

| Kind | What it is | Versions | Formats |
| --- | --- | --- | --- |
| hosted | Filled by uploads, operations, imports and promotions. | yes | all |
| mirror | Follows an upstream (sync jobs); its received tree is served in place. | no | deb, rpm, arch, apk, files |
| group | Reads other repositories of its format, hosted and mirror ones before proxies; holds nothing itself. | no | files, oci, npm, pypi, maven, go, cargo |
| proxy | Fetches from an upstream registry when asked, and keeps what it fetched (a cache, managed by hand). | no | oci, npm, pypi, maven, go, cargo, files |

There is no repository kind for imports: an import is a job that takes
an upstream's content into a hosted repository as one version (see
[Jobs](#jobs-syncs-and-imports)).

### Groups

A **group** is one address for several repositories of its format,
its **members** (its `members` setting, in order): files, oci, npm,
pypi, maven, go and cargo repositories have groups. It holds nothing
itself. Its readers read the members through it (a token for the group
alone is enough), and downloads count on the member.

```sh
pkgpod repo create npm-all --format npm -k group -s members=js,npmjs \
  -s urls=https://pkg.example.org/npm-all/
pkgpod repo set npm-all 'reserve=@acme/*' deploy=js
```

| Setting | |
| --- | --- |
| `members` | The repositories it reads: hosted and mirror ones first, then proxies; a hosted one, or a mirror that keeps its syncs, as `<name>@<label>` is pinned at that label (see [Pinning a member at a label](#pinning-a-member-at-a-label)). |
| `reserve` | Names, or prefixes ending in `*`, that never come from a proxy member, published yet or not. |
| `block` | Names or prefixes no member answers. |
| `release` | Exact names that come from a proxy member again, though the group holds or reserves them. |
| `deploy` | Its first member, a hosted one, that what is published through the group goes to (not for oci). |

#### Which member answers

For each package a group answers from one member, alone: a package's
versions are not merged with a later member's, so a package of the
same name further down (a public registry's, through a proxy) never
adds to or outranks it. Which member that is, is one rule, the same
for every caller, so that one address never gives two callers two
packages of one name:

1. A name the group blocks (`block`) is answered by no member.
2. Its hosted and mirror members are asked, in the order it lists
   them: the first that has the name answers.
3. If none has it, a name the group holds or reserves (see
   [Names a group keeps](#names-a-group-keeps)) is answered by none: it
   never comes from a proxy, unless the group releases it (`release`).
4. Else its proxies are asked, in the order it lists them, each only
   for the names its `include` takes (every name, when it has none) and
   its `exclude` leaves: the first whose upstream has the name answers.
5. Else no member has it (404).

So the order of what is said of a name is fixed, never a list's:
block, then release, then held or reserved, then hosted and mirror
members before proxies. A list that puts a proxy before a hosted or
mirror member is refused with 400, `<proxy> is a proxy, listed before
hosted repository <name>: list proxies after hosted and mirror
members`, not reordered. A member is a repository there, of the
group's format, not a group and not the group itself (`<name> is of
format <format>, not <format>`, `<name> is a group: groups are not
members`).

A proxy member whose upstream fails (not there, or an error) and that
keeps nothing for the name ends the search: the group answers 502 for
it, rather than serve a later member's package of the same name. A
server error of the member that has the package is answered with that
502 too, and no later member is asked. An OCI group asks on past such a
proxy for what a digest names, which is the same wherever it is found
(see [OCI](oci.md#groups)). What names no package (a file of a files
repository) comes from the first member that has it, and a member that
answers it with a server error ends the search the same way. An npm,
pypi, cargo, go, maven or files group's 502 is its own, `<group>: a
member could not be asked`: it names neither the member nor its
upstream. The server's log names them, in a warning once a while per
group: for a member's server error, the member, the path asked in the
group and the status it answered (`<group>: its member <member> could
not be asked for "<path>": it answered 502 Bad Gateway`); for a proxy
member that could not say whether it has the name, the member, the
name and the upstream's error.

#### Names a group keeps

A hosted npm, pypi, cargo, go, maven or OCI repository records every
package name it has held, from the first version that has it, by the
key its clients take it by, so that any spelling a client takes for a
package is the same:

| Format | Key |
| --- | --- |
| npm | the package's name with its scope (`@acme/tool`) |
| pypi | the project's PEP 503 name (`Hello_World` is `hello-world`) |
| cargo | the crate's name in lower case, `-` as `_` (`serde-json` is `serde_json`) |
| go | the module's escaped path |
| maven | `groupId:artifactId` (`com.acme:tool`) |
| oci | the image's name |

A package removed, rolled back or cleaned up away stays recorded. A
group **holds** the names its hosted members have held, and keeps
those of a member that leaves it: one taken out by a change of the
group's settings, or deleted, leaves the names it held with the group.
`--release` leaves none: `pkgpod repo set <group> members=...
--release` (the API's `release: true`, for the group's admins; a
member's admin who takes it out is refused it with 403), and `pkgpod
repo delete <name> --release` (`?release=1`) for every group that
lists it. A delete takes the repository out of every group that lists
it as it deletes it; the group's Activity says `member <name>
deleted`, with `; its names released` after `--release`. A files group
holds no names: files keep none.

A name the group holds never comes from a proxy member: where no
hosted or mirror member has it, the group answers 404, `<group>:
<name>: kept for this group's own members; not looked up upstream`
(npm's JSON error at an npm group; at an OCI group `NAME_UNKNOWN`, for
a tag and a digest alike, or, where a hosted member has the image but
not the digest, that member's 404), and no proxy's upstream is asked
for it. A go group answers it 403, so that go stops there rather than
ask the next entry of a `GOPROXY` list (`,direct`, the source). A go
module nested in one the group holds (`example.com/acme/tool/sub` of
`example.com/acme/tool`) is held too, and where a hosted member has
the module it lies in, the group answers it, held or reserved, 404 as
a module it has not (still asking no proxy): go asks for each prefix
of a package's path as a module, and stops at a 403. A path above a
module a hosted member has (`example.com/acme` of
`example.com/acme/tool`), which no member has as a module, is a 404
too, asked of no proxy though the group releases it: no public
upstream is told the paths of your modules. One the group reserves or
blocks is refused as any other.

The group's settings say more of names, each compared by the key
above:

- `reserve`: names, or prefixes ending in `*`, kept as held names are,
  published yet or not: your own scope (`@acme/*`, `com.acme:*`,
  `example.com/acme/*`), so that no public package of such a name
  answers for one before you publish it.
- `block`: names or prefixes no member answers, a hosted one neither:
  the group answers 404 (403 at a go group), `<group>: <name>: blocked
  in this group`, and pypi's project list, npm's and cargo's search
  and a files group's listings leave them out (a maven group's
  directory listings do not).
- `release`: exact names (no `*`) that come from a proxy member again
  where no hosted or mirror member has them, though the group holds or
  reserves them: a package your team gave back to a public registry.
  It is not `--release`, which keeps none of the names of the members
  a change or a delete takes out.

A files group's patterns are paths (`secret/*`, `tools/own/*`): a
blocked file or directory answers 404 and its listings leave it out; a
reserved one comes from no proxy, and a reserved directory is listed
from no proxy. A `*` anywhere but at the end of a pattern, and in
`release` at all, is refused with 400 where it is set, `setting block:
"a*b": a * only at the end, after a prefix`. A proxy member's `include`
and `exclude` ([Proxies](#proxies)) hold in the group too: it is not
asked for a name they keep from its upstream, so a vendor's registry
with `include=@vendor/*` answers no other name through the group.

What nothing has held yet is not held: until a hosted member has a
version of it, a name the group does not reserve comes from a proxy
whose upstream has it. Reserve your own names before you publish them.

#### One address for clients

A group is meant to be the one address its clients read: give them no
second registry, index or proxy to fall back on, which would take a
name from wherever it is found, past the group's rules. The group's
How to install gives lines like these, with its address:

```ini
# npm, .npmrc: one registry, and no @scope:registry line
registry=https://pkg.example.org/npm-all/
//pkg.example.org/npm-all/:_authToken=<token>
```

```sh
# pip: one index, and no --extra-index-url
pip install --index-url https://__token__:<token>@pkg.example.org/pypi-all/simple/ <project>

# go: the group alone, nothing after it in GOPROXY
go env -w GOPROXY=https://pkg.example.org/go-all/
go env -w 'GONOSUMDB=example.com/acme/*'
```

`GONOSUMDB` names your own modules' prefixes: they are not in the
public checksum database, which go asks of every other module. Do not
name them in `GOPRIVATE` or `GONOPROXY`: go fetches those from their
source, past the group. A private go group is read over https, with
its token in `~/.netrc` ([Go](go.md#using-it)).

```xml
<!-- Maven, ~/.m2/settings.xml: the group as the mirror of every repository, Central too -->
<settings>
  <servers>
    <server>
      <id>maven-all</id>
      <username>token</username>
      <password>&lt;token&gt;</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>maven-all</id>
      <mirrorOf>*</mirrorOf>
      <url>https://pkg.example.org/maven-all/</url>
    </mirror>
  </mirrors>
</settings>
```

A cargo group is one registry (`index =
"sparse+https://pkg.example.org/crates-all/index/"`), an OCI group one
name before the images (`docker pull pkg.example.org/all/<image>`), a
files group one tree. Each format's page has its group's lines.

#### Listings and searches

A directory listing names each entry once, the first member's that has
it, and so do pypi's project list and npm's and cargo's search, less
what the group blocks. They read the hosted and mirror members, and a
listing reads a files proxy's upstream listing too (other proxies are
not asked); when some of those, not all, could not be read, the answer
has the others' entries and says so, naming none: a `Pkgpod-Incomplete`
header (`1 of 2 members could not be read`) and, in an HTML listing or
project list, a line. The log names each member that could not be
read, once a while per group and member.

What a group makes itself (its listings, pypi's project list, cargo's
`config.json`) has an ETag of what it sends, answered 304 to an
`If-None-Match` that names it, and a HEAD has the GET's headers,
`Content-Length` too. A files or maven group's address redirects to
the address with its slash, the group's listing.

#### Who reads a group, and what they see

A group is as open as the least open of its own `visibility` and
every member it lists, one not there counting as private: a public
group with an internal member is read as an internal one, with a
private member as a private one (a member made less open later too,
which is never refused). Read as internal or private, a caller who has
not logged in is asked to (401, with the format's challenge, docker's
and cargo's too: its `config.json` then says `auth-required`), and one
who has, without a role on the group, is told it is not there (404).
Its badges, its row on a host page and the API show it only to its
readers; its status says the `visibility` it is read with, as do the
API's repository (`effective_visibility`, beside its own `visibility`),
`pkgpod repo show` (`visibility public, read as internal`) and the
console's tags; and How to install gives the token lines. A group whose
members are all public, as it is, answers every caller alike, and
caches in front may keep its answers.

A member's name is shown only to the group's admins and to those who
may read the member by itself; anyone else is told how many others
there are. A group's row on a host page says `group of hello and 1
other member` (or `group of 2 members` when it names none), and so do
the console's group pages (its header, Members tab and How to
install). The API's repository (`GET /api/v1/repos/<group>`, the list too) gives
the members the caller sees, in order, in `settings.members`, and how
many it leaves out in `hidden`, `{"members": 1}`. The group's Activity
tab, for those who may write it, shows a change of its settings with
the members the viewer sees and how many others it named (`; 1 other
member not shown`); a member it does not see, taken out as it was
deleted, is `a member deleted`. The deploy member (below) is named to
every reader of the group, as they need it to publish. What the group
reserves, blocks and releases (below) is shown to its admins alone:
anyone else is told how many patterns or names each holds (`hidden`,
`{"members": 1, "reserve": 2, "block": 1, "release": 0}`; the
console's settings say `2 patterns`), and a change of them in the
Activity tab without them (`; reserve not shown`).

The address of an npm, pypi, cargo or go group answers the group's own
note: what it is, how many members it lists and the client lines that
read through it, with the publish lines and token line of its deploy
member where it has one, the same to every caller who may read the
group and naming no other member. What the group answers for a name
(a 404, a 502, the guard's refusal) names no member either.

#### Changing members

Whoever adds a member must be able to read it and, as the group's
readers read every member through it, be its admin unless it is
public: a member's admin consents to its being read through a group.
One they may not read is refused as a name there is not (404, `no
repository <name>`); one they may read, not public, without admin on
it, with 403 `adding <name> needs admin on it: it is not public`. A
public member needs read alone, which anyone has. This holds wherever
members are set: the API's create and settings change, and so `pkgpod
repo create` and `repo set` and the console's settings. Members the
change keeps, moves or takes out are not checked again, so a group's
admin may reorder members it has no role on, and a member made private
after it was added stays. A group is no more open than any member it
lists: one set more open than a member (at create, or a change of its
`visibility`), and a member less open than the group added to it, are
refused with 400, `<group> cannot be <visibility>: member <name> is
<visibility> (...)`, naming a member the caller may see (else how many
there are). A member's own change is never refused: its groups are
read as less open at once, and a save of the group that keeps its
`visibility` (the console sends every field) is not refused for it.

A member's admin may take it out of a group whose admin they are not,
and so take back the consent they gave: a change of the group's
settings (`PATCH /api/v1/repos/<group>`, or `pkgpod repo set <group>
members=...`) that names `members` alone: the members of the group they
may read by themselves, in its order, less one or more they administer.
That is the list a reader of the group is shown; one who may not read
it is shown none (404) and sends the list as they know it. Members they
may not read stay where they are. One who may read the group is
answered the group as they see it, one who may not its name, format and
kind alone; the group's Activity tab shows the change under their name,
its members named to each viewer as above. Anything else from one who
is not the group's admin is refused as before, 404 `no repository
<group>` to one who may not read it and 403 to one who may: another
member taken out, one added or moved, a member named they may not read,
nothing changed, or another setting given, even as it is. A leave sent
with the list it was made from (`expect_members`, as the console and
`pkgpod repo member remove` send it) by one who may read the group,
after its members changed, is answered 409 with the list as they are
shown it now, as the group's admins are ([Lists changed
whole](#lists-changed-whole)). A token
limited to some repositories (`--repos`) leaves only a group it names
too. A leave makes no deploy member: one a dump kept as none, not
first, that the leave would list first is emptied with it. In the
console a repository's page says above its tabs which groups that you
may read read it, and where; to its admins who do not administer a
group it offers Leave <group>… (asked first), which sends that list
with the list it was made from: only the repository's admins may. From
a page shown before the members changed it says to reload the page.

`pkgpod admin import` checks no rights, and takes a group's list as
the group reads it: a member not there is kept and read without, and
a proxy listed before a hosted or mirror member is kept there and
asked after them, each said in a warning; a member of another format
or a group leaves that group out, as at create. A dump keeps no held
names: each hosted repository taken in holds the names its tree has,
as a publish of them would, and a name it held before the export and
no longer had, and the names a group kept of a member that left it,
are lost. Reserve the ones that matter.

#### Pinning a member at a label

A hosted member listed as `<name>@<label>` is **pinned** at that
label: the group reads it as of the version the label names, not its
current one, so a team's group serves the release it labelled while the
member takes new uploads.

```sh
pkgpod label set js stable                       # the version to serve
pkgpod repo set npm-all members=js@stable,npmjs
pkgpod label set js stable -v 12 --force         # the group follows the label
```

What the member has as of that version is what the group has of it:
a package published since is not there (the next member is asked for
it, as for a name the member has not; a name the member has held is
still kept from proxies), one removed since still is, and listings,
searches and pypi's project list are of that version. A move of the
label (`--force`, or a rolling label following each new version) moves
the group with it at once.

A mirror that keeps its syncs as versions (`versions=true`) is pinned
so too: the group reads the sync its label names from the store, as at
`<name>/@<label>/`, while the mirror's tree goes on with each sync
(files gone upstream since included); set back to `versions=false`, it
is read as a member without that label.

The label must be there when the member is listed (404, `<name> has no
label <label>`), on a hosted member or a mirror that keeps its syncs
(400, `<name>@<label>: <name> is a mirror that keeps no versions: only
a hosted member, or a mirror with versions=true, is pinned at a
label`; a proxy has no versions), and a repository is listed once,
pinned or not (400, `<name> is listed more than once: ...`). OCI groups
pin no member (400, `<name>@<label>: oci groups pin no member at a
label (yet): list <name>`): the registry reads a member's current
version. A pinned member is no deploy member (400, `deploy: <name> is
pinned at its label <label>: ...`): what is published through the
group would go to its current version, which the group does not
answer; set `deploy=` empty with the pin, or list the member without
it.

A label a group pins is not removed: `pkgpod label delete` (and `DELETE
.../labels/<label>`) is refused with 409, `label <label> of <name> is
pinned by group <group>: take <name>@<label> out of its members
first`, naming every group that pins it which the caller may read
(`... by group <group> and 2 other groups`, `... by 2 groups`): a
writer of the member is not told the name of a group it has no role
on. Moving it is not refused.
Everything else about a pinned member is as for any member: who may
add it and see it, the group's visibility (its member's), leaving the
group (its admin takes `<name>@<label>` out as any member), a delete
of the repository (it leaves the group), and the names the group
keeps: a member pinned, moved to another label or let go of its pin
stays a member, and keeps no names with the group as one taken out
does. A dump holds the labels of each repository's current version
only: `admin import` takes in a pin of a label on the current version
as it was (the member's labels come in before its groups), and keeps
one of a label the dump does not hold in the list, reading the group
without that member, with a warning, `<group>: its member <name> has
no label <label>: it is read without it`.

#### Publishing through a group

Without a deploy member, nothing is uploaded to a group: a caller who
has not logged in is asked to (401, with the format's challenge, as at
a hosted repository), and one who has and may read the group is
answered 405, which names no member, `<group> is a group: it is read
only` as plain text, at an npm group as the registry's JSON error,
`{"error":"<group> is a group: it is read only"}`, which npm prints
after the status, and at a cargo group in cargo's JSON errors,
`{"errors":[{"detail":"<group> is a group: it is read only"}]}`, which
cargo prints. A write to npm's own endpoints, under `-/`, `npm
dist-tag add` and `rm` (a `PUT` or `DELETE` of
`-/package/<name>/dist-tags/<tag>`), which a hosted registry takes, is
answered to one who logged in the hosted registry's 404,
`{"error":"Not found"}` as JSON. `npm audit`'s POSTs (which `npm
install` sends) are not writes: every caller who may read the group
gets that 404, an anonymous one too, as from a hosted registry. An OCI
group refuses a write in the registry API's words: 401 to an anonymous
caller, 405 `<group> is read through: push to a hosted repository` to
any who logged in and may read it. Publish to a member then.

An npm, pypi, cargo, maven, files or go group may have a **deploy
member**, its `deploy` setting: its first member, a hosted one, that
what is published through the group goes to, so that one address
installs and publishes (`pkgpod repo set <group> deploy=<member>`).
Being first, what is published through the group is what the group
answers. Another member, one not first or not hosted, is refused with
400, `deploy: <name> is not the group's first member: list it first,
...`, and so is an OCI group's (`deploy: oci groups have no deploy
member, ...`): Docker skips a layer another member answers for, which
the push then lacks. Whoever sets it needs write on it, besides admin
on the group (403, `setting deploy to <name> needs write on it: ...`):
its writers consent to what is written through the group. A member
taken out of the group, by a change of its list or deleted, stops
being its deploy member, the setting emptied with the change; a change
that keeps it but not first is refused. A group taken in from a dump
whose deploy member is not so has none, until a change lists that
member first: whoever makes that change needs write on it too (403,
`listing <name> first makes it the deploy member, which needs write on
it: ...`).

A write to such a group (a publish, a yank, an upload) goes to the
deploy member, sent there as it came, at the group's address, and is
answered by the member's own protocol with the caller's own rights on
the member, never with a right on the group: a caller who has not
logged in is asked to (401); one who may read the group but not write
the member is refused 403, in the group's words (npm's JSON error at
an npm group), `<group> publishes to <member>, which you may not
write: writing through <group> needs write on <member>, with a token
that names both: pkgpod token create <group>-deploy --repos
<group>,<member> --write`. A grant or a token's scope on the group is
none on the member: a token for the group alone is refused so, and so
is a trust rule's token whose rule does not list the member; a token
for the member alone may not read the group (404). A label's path
(`<group>/@<label>/...`) is not found (404): the group has no labels.
What is written is the member's, but its version's summary, and so its
Activity row and its webhooks' `summary`, ends with `(via <group>)`.
What the member takes as no write (`npm audit`'s POSTs) is answered
as without a deploy member, and `npm dist-tag add` and `rm` go to the
member as a publish does. The API's upload, and so
`pkgpod upload`, is not relayed: name the member there. cargo's
`config.json` of the group gives the group's address as its `api`, so
`cargo publish` and `cargo yank` go there.

A publish through the group is guarded: it takes no name new to the
deploy member (by the key above) that the group has from another
member, one another hosted member it lists has held or one a proxy
member keeps (fetched, not found missing), unless the group reserves
or releases it. It is refused in the format's words, with the status
its clients stop at for a name taken (npm 403, cargo 409, pypi 400,
maven and go 409), `<name>: group <group> has this name from another
of its members, so a publish through <group> does not take it;
<group> lets one through where it reserves or releases the name (its
reserve and release settings)`, naming no member. A name the deploy
member has held already (a new version of its own) is not guarded,
nor is a publish to the member itself, nor anything at a files group,
which keeps no names. The guard reads the server's database alone and
asks no upstream: a public name no proxy member has fetched yet may
still be published through the group, and an upstream that does not
answer stops no publish. Reserve your own names (`@acme/*`,
`com.acme:*`) before you publish them through a group.

### Proxies

A **proxy** fetches a file the first time it is asked for and keeps it
until it is evicted (by hand, or for the size limit `max_mib`, unless
pinned). What is pinned stays served where the upstream no longer has
it (a files proxy's file, an OCI proxy's tag). At every proxy,
requests for the same path at
once share one fetch of it, which goes on when they leave; another
`upstream` forgets what the proxy kept and stops its fetches from the
old one, their clients answered at once (a 502, or a download cut
short). Documents that change upstream (a package's version list) are
asked for again when older than `metadata_minutes`; while the upstream
is not there, the last one is served (an upstream that does not answer
is waited for 5 seconds, and then not asked again for what is kept for
a minute, or until its late answer comes, which is kept all the same
when it is in whole within that minute and nothing newer was kept
meanwhile). A document is fetched up to 256 MiB, a file up to 4 GiB
(a maven SNAPSHOT's too, which, as a file, may take longer than a
minute while its bytes keep coming; an OCI proxy's limits are
[its own](oci.md#proxies)), cargo's upstream `config.json` up to 64 KiB:
past that it is read no further and nothing is kept, and the proxy
answers as when its upstream could not be asked (below). Names in
`exclude` are never asked for upstream, so your own packages' names
are not looked up in a public registry, and where `include` lists
some, only the names it matches are (a vendor's registry asked only
for its own scope, `@vendor/*`); `exclude` wins over `include`. Both
read a name by its format's key, as a group does (pypi's `Hello_World`
is `hello-world`), and take a name or a prefix ending in `*`, refusing
a `*` elsewhere. A proxy is usable as the last
member of a group. Nothing is uploaded to a proxy:
as at a group, a caller who has not logged in is asked to (401), and
one who has and may read the proxy is answered 405, `<proxy> is a
proxy: it is read only`, which names no upstream, plain text as at a
group, and at an npm or a cargo proxy that format's JSON as at a
group, `{"error":"<proxy> is a proxy: it is read only"}` at npm; a
write to npm's own endpoints, under `-/` (`npm dist-tag add` and
`rm`), is answered 404 to one who logged in,
and `npm audit`'s POSTs 404 to every caller who may read the proxy, as
at a group. An OCI proxy refuses a write as an OCI group does: 401 to
an anonymous caller, 405 `<proxy> is read through: push to a hosted
repository` to any who logged in and may read it. A HEAD has the GET's
headers, `Content-Length` too.
`pkgpod cache list|pin|unpin|evict|prefetch <repo> [paths]` and the
console's Packages tab (Files, of a files proxy) manage what is kept;
Forget cached lists (`pkgpod cache forget-lists <repo>`, the proxy's admins,
`POST /api/v1/repos/<proxy>/cache/forget-lists`) forgets the documents it keeps that are not pinned (version lists,
tags, names not upstream), to be asked again, and keeps the files.

A proxy with `offline` set asks its upstream nothing: what it keeps is
served, a list past its time too, and a name it keeps nothing of is
answered 502, `<proxy> is offline: its upstream is not asked, and this
is not kept here`. How its upstream answered lately is kept in memory,
and a restart forgets it: the proxy's page says since when it has not
answered and why (timed out, connection refused, an HTTP status), its
Requests tab lists the last 100 requests to it and what came of each,
and the home page's row and what needs you say so too (the latter once
it has failed for three minutes). `/metrics` counts each proxy's
failed requests to its upstream ([Operations](../operations.md)).

A proxy of a private registry is given an upstream secret to log in
with: Basic (a user and a password) or Bearer (a token), for one
origin (`scheme://host[:port]`), its upstream's unless another is
named. Its admins set it, as they set the upstream; the value is never
shown again, only the origin, the kind, who set it and when, and
whether the upstream or a fallback is at that origin now (one for
another origin is kept, unused). It is sealed in the database with the server's key,
`<data_dir>/secrets.key`, and goes with its repository. A proxy sends
it with what it asks its upstream's origin, and to no other: not with
a tarball its packument names at another host, nor past a redirect to
another origin. An OCI proxy logs in to its registry with it, a Basic
secret also to a token realm of the registry's own domain
([OCI](oci.md#proxies)). A mirror with an http(s) source, of any
format, takes one the same way, for its source's origin (and sends it
there alone, as a proxy does); one of an rsync source or a directory
has none.

```sh
pkgpod repo secret set npm-private basic --user ci       # asks for the password
pkgpod repo secret set ghcr bearer --secret-stdin < token.txt
pkgpod repo secret list ghcr
pkgpod repo secret delete ghcr                                # --origin for another one
```

In the console, its Settings tab says under Upstream whether a
password is saved, who set it and when, with Set…, Replace and Remove,
each saved at once; a save of other settings leaves it as it is.

A proxy may have **fallbacks**: other registries, in order, that a file
comes from where its upstream fails, so that tarballs and layers still
come while the upstream (or the host its metadata names, a CDN) is down.
Only a file whose digest the upstream's metadata gave comes from one,
and is kept only of that digest: npm tarballs (their integrity), cargo
.crate files (their index's cksum), pypi files (their page's sha256),
maven release files with a `.sha1` beside them upstream, OCI blobs and
manifests asked for by digest. Documents (a package's version list, a
tag's manifest) come from the upstream alone. A fallback is asked where
the upstream did not answer (not reached, not in time, cut off), answered
a 5xx or a 429, or sent bytes not of their digest; never where it has no
such file (a 404 stays a 404), nor where it refused (a 401 or 403). A
fallback that fails too, or has no such file, passes to the next; where
none has it, the proxy answers as when its upstream could not be asked
(a 502), and keeps nothing. A source a file failed to come from (the
upstream or a fallback) is asked after the others for five minutes, for
each proxy; the log says so as it starts, and a webhook of the
`upstream` event is told (see Webhooks). Where a file is at a
fallback is the format's: at its path under the fallback's address for
npm and maven (as every registry of theirs lays files out); for cargo
where the fallback's `config.json` says (its `dl`), a fallback being a
sparse index as the upstream is; for pypi where the fallback's project
page says (asked in PEP 691 JSON), a fallback being an index as the
upstream is; for OCI the same image under the fallback registry's name.
What a fallback's `config.json` or page says is read for that alone,
4 MiB of it at most (a larger page finds no file there), kept nowhere
and served to no one. go and files proxies take no
fallbacks (their files' digests are not known before they are fetched),
and a proxy of theirs given some is refused. A fallback is reached as
the upstream is (below), and is sent the proxy's upstream secret for
its own origin (`pkgpod repo secret set <proxy> ... --origin <fallback>`),
an OCI fallback as its registry asks for it.

```sh
pkgpod repo create npmjs --format npm -k proxy \
  -s fallbacks=https://registry.npmmirror.com/
pkgpod repo set hub fallbacks=mirror.gcr.io            # OCI: Docker Hub's mirror
```

A proxy's upstream and fallbacks, and a mirror's source, are shown only
to those who may write the repository (and its admins), and to its
readers who have logged in too where its admins set `show_upstream`:
to anyone else, a reader of a public one and whoever has not logged in
too, a proxy's row on a host page says `proxy`
(not `proxy of <upstream>`), the API's repository leaves the settings out
of `settings` and says so in `hidden` (`{"upstream": true}`, a mirror's
`{"source": true}`), and the console's repository page, How to install,
Settings and Sync tabs leave it out, as a mirror's syncs leave out what
can name the source ([Jobs](#jobs-syncs-and-imports)). A deb
repository's `deps_from` names a repository only to who may read it
(to others it counts them, `hidden.deps_from`), and a name the caller
may not read, sent in a change of the settings, is refused as one not
there ([deb](deb.md#dependencies)). What a proxy
answers its clients names no upstream, the same to everyone: the note
at its address (npm, pypi, cargo, go and maven proxies) says what it is
and where its cache is listed, and when its upstream could not be asked
(not there, an error, or what it sent could not be used) it answers 502
`<proxy>: its upstream could not be asked` as plain text, an OCI proxy
its blob or registry error with `the proxy's upstream could not be
asked`. Why is in the server's log, with the address, in a warning
once a minute for each proxy and kind of failure (its upstream not
reached, an error status it answered, a file not its digest, what it
sent not usable, ...), with how many of that kind were not logged since
the last; so is a failure where what the proxy keeps was served in its
place (`...; what is kept is served`).

### Common settings

Every repository has these, whatever its format; the format pages list
the rest. Settings are given as `key=value` (`-s` on `repo create`,
plain arguments on `repo set`); a list is comma-separated, and setting
a list replaces it whole. `repo set` changes only the keys it names.

| Setting | Console | Default | Kinds | Meaning |
| --- | --- | --- | --- | --- |
| `description` | Description | empty | all | What the repository is for. |
| `urls` | Addresses | none | all | Addresses it is served at (`https://host/path/`); without one, `/<name>/` on every serving listener. Set by server admins, since an address takes the paths under it. |
| `visibility` | Visibility | private | all | Who may read it without a grant: `public`, anyone without logging in; `internal`, every user who logs in; `private`, those granted read. The console sets it with a select. |
| `keep_versions` | Versions to keep | 50 | hosted | Versions kept besides labelled ones and the current one (a mirror that keeps its syncs has its own, 0 by default: [deb](deb.md#versions-of-a-mirror)). |
| `keep_days` | Days to keep | 30 | hosted | Versions younger than this many days are kept too. |
| `label_path` | Label path | none | hosted | Labels a version goes through, in order (`dev,staging,prod`): each after the first names only the version of the one before it, and only the first may be rolling (see [Versions](#versions-labels-and-snapshots)). |
| `label_note_required` | Label note required | false | hosted | A label is set only with a note (`--note`). |
| `protect_names` | Protect names | true | hosted | Names uploaded here or claimed (`pkgpod name claim REPO NAME`) are not fetched by proxies of the format (404, `X-Pkgpod-Why: published here`), unless a proxy's `include` names one exactly; and a first upload of a name such a proxy already fetched upstream is refused until it is claimed. A name with no version left here is released with `pkgpod name release REPO NAME`. |
| `publish_rules` | Publish rules | none | hosted | `[{"pattern": "acme-*", "role": "admin"}]`: a new name matching a pattern is published first by an admin of the repository (a `*` at the end matches the rest). Only npm, PyPI, cargo, Go, Maven and OCI keep package names: other formats refuse it. |
| `members` | Members | none | group | The repositories it reads, in order, hosted and mirror ones before proxies; `<name>@<label>` pins a hosted one, or a mirror that keeps its syncs, at its label (see [Pinning a member at a label](#pinning-a-member-at-a-label)). |
| `deploy` | Publishes go to | none | group | Its first member, a hosted one, that what is published through the group goes to (npm, pypi, cargo, maven, go and files groups). |
| `reserve` | Never from a proxy | none | group | Names (a `*` at the end matches the rest) that never come from a proxy member, published yet or not (see above). |
| `block` | Blocked | none | group | Names (a `*` at the end matches the rest) no member answers; listings and searches leave them out. |
| `release` | From a proxy again | none | group | Exact names that come from a proxy member again where no hosted or mirror member has them, though the group holds or reserves them. |
| `upstream` | Upstream | the format's public registry | proxy | Where it fetches from (its base URL, as clients would use it; no user or password in it; an OCI proxy's is a registry: `docker.io`, `ghcr.io/team`). Shown to those who may write the proxy. |
| `fallbacks` | Fallbacks | none | proxy | Registries a file whose digest is known comes from, in order, where the upstream fails (see above); each an address as `upstream` is. Not for go and files proxies. Shown to those who may write the proxy. |
| `metadata_minutes` | Metadata kept (minutes) | 30 | proxy | How long a changing document is used before it is asked for again. |
| `max_mib` | Size limit (MiB) | 0 (none) | proxy | Files kept at most; the least recently used unpinned ones go first. |
| `include` | Only asked upstream | none (every name) | proxy | Where it lists some, the only names asked for upstream (a `*` at the end matches the rest). |
| `exclude` | Never asked upstream | none | proxy | Names never asked for upstream (a `*` at the end matches the rest). |
| `offline` | Offline: never ask the upstream | false | proxy | Its upstream is not asked at all; only what is kept is served (see above). |
| `cooldown_days` | Cooldown days | 0 (none) | proxy | A version is served only this many days after it was published upstream (or, where the upstream does not say, after the proxy first saw it): indexes leave it out and its files are refused (403, saying when it opens). |
| `cooldown_exempt` | Cooldown exempt | none | proxy | Names the cooldown does not hold back (a `*` at the end matches the rest). |
| `show_upstream` | Show the upstream to readers | false | proxy, mirror | Those who may only read it, logged in, are shown its upstream or source too, and a proxy's Requests tab. |

An address (`urls`, a proxy's `upstream` and `fallbacks`, a mirror's
`source`) is read
when it is set and kept in its normal form, which `repo show` gives
back: the scheme and host in lowercase, without a default port (`:443`
on https), a base ending with `/` (`https://h/debian/`), an rsync
daemon's `host::module` as `rsync://host/module/`, Docker Hub's names
as `https://registry-1.docker.io`, a `file:///` directory as its path.
The same address written another way is no change of it (a proxy keeps
what it fetched). Refused: a user or a password, however written (the
refusal does not quote the address then), a query or a fragment, `.`
and `..` in the path, and in `urls` an `@...` segment, where it would
name a label.

Where a repository fetches from (a proxy's `upstream` and `fallbacks`,
a mirror's `source`) is trusted as who set it last is, one trust for
all of a proxy's addresses. A server admin's, set as the repository is
made or changed after, may be on an internal network (the loopback,
private networks). A repository admin's may name public addresses and
what the server's `upstream_allow` lists
([operations](../operations.md#fetches-from-elsewhere)); where one of
the addresses is, or resolves only to, another address, the change is
refused as it is set (403). Sent back as they are (the console sends
every field), the addresses keep their trust, whoever saves the
repository; where one changed, every one is checked, and all are
trusted as who changed it is (a repository admin's new fallback makes
an upstream a server admin set on an internal network unreachable, so
it is refused). A server admin trusts the address a repository
has as it is with `pkgpod repo set <name> --trust-address` (the API's
`trust_address: true`; `false` takes the trust back). The console's
Upstream settings of a mirror or a proxy say, to who may see its
address, what the address is by its form (public, a host name, private
or local, what `upstream_allow` lists; nothing is resolved) and whether
a server admin trusted it, with Trust this address, a switch saved at
once, for server admins alone; others are told to ask one. Saving the
other settings sends no trust either way. `repo show --json` (the API's repository)
says whether it is trusted (`address_trusted`) to those who may see
the address.

What a fetch from elsewhere (a proxy's, a mirror's sync, an import) may
reach is held so that an address set by someone who is not a server
admin cannot make the server fetch from its own network (the loopback,
private networks, a cloud metadata service). It connects to public
addresses and what `upstream_allow` lists; to internal ones only on the
host of an address a server admin set or trusted (an import a server
admin started, likewise); to a cloud metadata service only where
`upstream_allow` lists its own address. A name is checked by the
addresses it resolves to as the connection is made, a host written as
an address before anything is sent. The URLs a proxy's documents name
(an npm tarball's, cargo's `dl`, pypi's file links), the token realm an
OCI registry names and the hosts redirects go to are held to public
reach, but on the trusted host itself. A fetch follows at most five
redirects, and none from https to http. `HTTP_PROXY`, `HTTPS_PROXY` and
`ALL_PROXY` in the server's environment are never used: a server that
must go out through a proxy is given the server setting `egress_proxy`,
and then a fetch is checked by its host name alone (a name of one
label, or under `localhost`, `local`, `internal` or `arpa`, counts as
internal unless it is the trusted host or listed), which is weaker. A fetch refused so fails as one whose
upstream could not be reached does: a proxy answers 502, a sync or an
import fails. Webhooks and OIDC issuers, which server admins set, may
reach internal addresses. See
[Fetches from elsewhere](../operations.md#fetches-from-elsewhere).

Formats with cleanup rules (deb, helm, npm, cargo, go) add, for hosted
repositories (files repositories remove old build directories instead:
see [files](files.md#cleanup)):

| Setting | Default | Meaning |
| --- | --- | --- |
| `cleanup_keep_last` | 0 (all) | Keep this many newest versions of each package. |
| `cleanup_prerelease_days` | 0 (never) | Remove pre-releases added more than this many days ago. |
| `cleanup_unused_days` | 0 (never) | Remove versions added, and last downloaded if ever, more than this many days ago (needs download counts kept at least as long). |
| `cleanup_max` | 50 | When the daily run would remove more versions than this, it removes none; preview and apply such a cleanup by hand. |

Each package's newest version in each place (a dist, a group) stays.
`pkgpod cleanup <repo>` shows what the rules remove now, as a plan (`-y`
applies it); the rules also run daily. Cleanup takes packages out of
the current version only: a labelled version keeps what it held. `GET /api/v1/formats` (`pkgpod
repo formats`) gives every format's kinds, settings by kind and
operations.

### Quotas

A hosted repository may have a quota, which server admins set:
`quota_mib` (0, the default: none) and `quota_refuse` (false: uploads
past it pass with a warning). New hosted repositories get the server's
`quota_default_mib` (`pkgpod settings set --quota-default-mib 500`; 0: no
quota). Proxies keep `max_mib` instead; mirrors are measured, not
limited.

What a repository holds is every version it keeps, with its held
uploads and files' versions. It is measured in the background after a
commit to a repository with a quota, at most once every 10 minutes, and
daily; `pkgpod repo usage REPO` shows the last measure, `--measure`
measures it now (its admins). The metric `pkgpod_repo_bytes{repo}`
gives it too.

With `quota_refuse=true`, an upload that would take the repository
past its quota is refused with 507, code `quota_exceeded`: before its
body, as the last measure and the length it says it sends tell, or at
commit, as the files it adds that the repository did not hold tell. An
image's layer counts as its upload completes, sent in chunks without a
length too, so the next upload past the quota is refused. conan,
ansible-galaxy and dart pub are answered in their own shapes (a 400,
Galaxy's errors, pub's finalizing address), which they show once
instead of asking again. A promote or a hotfix from another repository
is refused as it is planned. Deletes, yanks, rollbacks and cleanups always pass. Removing
packages frees room once the versions that held them are let go
(`keep_versions`, `keep_days`): measure it again after. Without
`quota_refuse`, an upload past 90% or past the quota passes, and its
answer and the server's log warn. Each crossing (`warn` at 90%, `over`,
and back `under`) is sent once to webhooks of the event `quota` and
audited. Turning `quota_refuse` on, or a refusing quota lowered, while
the repository holds more says first what would be refused, and is
asked for ([What cannot be undone](#what-cannot-be-undone)).

In the console, a hosted repository's page shows how much it holds,
of its quota if it has one, to who may upload to it: when it was
measured, Measure now (its admins), and what counts, folded. From 90%
it says what to do (remove what it no longer needs, keep fewer
versions, or ask a server admin for more), and the home page of its
admins and of server admins says so under what needs them. An upload
refused for it reads `Not uploaded: acme is full` in Upload's results,
with what package tools are told folded under it. The quota is in
Settings, Quota: server admins change it, others see it.

### Host pages

A host's root (`https://pkg.example.org/`) that no repository has
shows a page of the repositories there, whatever their format, as far
as the reader may read them: those with an address on the host, and
to a reader who may read none of those, the repositories without an
address (reached on every host), as a host with no addresses lists
them, so that the page tells nothing of addresses the reader may not
read. Each is shown with its description, kind, how it stands (a
mirror's last sync, a hosted repository's version) and how to use it
(as its How to install says, without what only publishing needs; for
a public repository, whose readers need no token, without what asks
for a token either: its logins and credentials, and a client file
that held nothing else). A repository that is not public is tagged
`internal` or `private` (a group as it is read). The mirrors come
first, in a table of how each stands, as
[`mirrors.json`](../operations.md#mirror-status-and-lag) says it: its
last sync (a failed one says the last good tree is still served), when
its last good sync ended, how long its upstream has been ahead (in step;
behind; red once that is longer than its `lag_alert_hours`; not known
where the lag watch does not ask), its next run, its size and its
upstream (the host name alone, whole to who may write the mirror), with
its How to install folded under its name, and links to `mirrors.json`
and to a deb mirror's trace files; times are UTC. The other repositories
follow, under Also on this server. A tree (files, deb,
rpm, ...) is linked to be browsed; a registry (npm, OCI, ...) is named
with its clients' commands. A shared prefix (`/team/` above
`/team/ppa/`) shows the addresses under it the same way; one above no
repository the reader may read is answered
as a path with nothing there (404), so that it tells nothing of what is
under it.

Server admins give a host's page a title and Markdown above and below
the list (rendered as a files repository's `.HEADER.md`: tables, links,
images; raw HTML shown as text). In the console: Server, Addresses,
Host pages.

A hosted repository's own address (`https://pkg.example.org/ppa/`)
shows its page to whoever may read it: its name, format, version and
description; Use this repository, its How to install as a reader is told
it (a deb repository's in ways to pick: step by step, one deb822 file,
pinned to a snapshot, the version current now by its time), with the
signing key's fingerprint and `key.asc`, a deb repository's dists and
what its Release files say (Origin, Label, Snapshots, Valid-Until,
by-hash); its packages, 200 at a time (`?page=<n>`; a deb
repository's by dist, from `?dist=<dist>`, which the commands then name
too), read once for each version; then its files, as
any directory's listing, with a files repository's `.HEADER.md` and
`.FOOTER.md`. Nothing of publishing is on it, and for a public
repository nothing that asks for a token. A label's address
(`ppa/@stable/`), a mirror's tree and every other directory are plain
listings. These pages, the host pages and the listings run no script
and load nothing from anywhere (their style is in the page); light or
dark follows the system.

Where the console is reachable by those who install, a public
repository's address can send a browser to the console's page for it
instead (the server setting `public_pages`: `own`, the default, keeps
the page above; `console` sends there, once `console_url` is set, as
the console's page is at `<console_url>/r/<repo>`). Only a browser's
GET of the repository's own address (`/ppa/`, asking for HTML first,
without a query) is sent, with a 302; its files, its indexes, its
other directories, a label's address, a package tool's request and a
repository that is not public are answered as before. In the console:
Server, Addresses, Console.

```sh
pkgpod settings set --public-pages console   # a public repository's address to the console's page
pkgpod settings set --public-pages own       # its own page again
```

```sh
pkgpod host list                                   # hosts, their repositories, their pages
pkgpod host set pkg.example.org --title "Team packages" --header README.md --footer footer.md
pkgpod host show pkg.example.org
pkgpod host delete pkg.example.org
```

A host whose root a repository has (a files repository at
`https://pkg.example.org/`, say) shows that repository there instead;
its listing has its own `.HEADER.md` and `.FOOTER.md`.

## Versions, labels and snapshots

Every change to a hosted repository makes a version: an upload, an
operation, an import, a promotion, a rollback, a change of settings
(the repository is published again with them). A new repository starts at version 1,
empty. Each version is published whole (indexes made and signed for
it), so clients always see one version, never half of a change. A
promotion's version names where it came from only to those who may
read that repository; to others its summary ends `from a repository
not shown` (in the versions, the status and the Activity tab).

Changes to a repository's tree are **plans**: the CLI first shows what
would change and asks; `-y` applies without asking; `--plan` prints the
plan and its id and applies nothing (exit 0), as `--json` prints its
JSON; with no one to ask (no terminal, or `--no-input`) it prints the
plan, applies nothing and exits 2 naming `pkgpod apply <plan>` and
`-y`. A plan is kept for an
hour and is applied only if the repository has not changed meanwhile.
Uploads are applied at once. A plan that leaves a link (a files
repository's link, an image's or a package's tag) pointing at nothing
says so, before it is applied and with what was done: `warning: link
<path> points at <target>, which is not there`. A Debian repository's
plan, or upload, says which package's dependencies it leaves unmet, and
may be refused for it ([deb](deb.md#dependencies)); each version keeps
what its checks found (the versions API's `checks`).

```sh
pkgpod versions ppa                   # number, time, who, origin, labels, summary
pkgpod versions ppa --graph           # each on the one it was made from, where it came from
pkgpod label list ppa                     # labels, their versions, kinds, protected or not
pkgpod diff ppa 4                     # what changed from version 4 to the current one
pkgpod diff ppa release-1 release-2   # between two labels (or numbers)
pkgpod diff ppa 4 --packages          # by package: the versions one has and the other not
pkgpod ls ppa dists/noble -v 4        # the state tree of version 4
pkgpod ls ppa --served                # the tree clients are served
```

Each version keeps where it came from, its **origin** (`pkgpod
versions`' ORIGIN, the API's `origin`, `{"kind": ...}` and what that
names): `create` (the first, empty version), `upload` (the API, the
console, a package client), `change` (an operation, a removal),
`cleanup`, `rollback` to a version (`version`), `promote` from another
repository (`repo`, and `version` unless it came from a mirror's dist),
`republish`, `import` (an import job's; a dump's is marked `dump` and
names the `version` it was and where that came from, `was`), `hotfix`
(on a label, `label`, and
the version it named, `version`; from another repository's version,
`repo` and `from`, where its files came from one), `sync` (a mirror's
that keeps its syncs, with the upstream's archive `serial` where it has
one). As a promotion's summary does, its origin names the source only to
those who may read it.

`pkgpod diff --packages` (the API's `diff?by=package`) compares two
versions by package: for each package and the place its clients pick
it from (deb: a dist's component and architecture), the versions the
first has and the second has not (OLD) and the other way round (NEW),
`added`, `removed` or `changed` (the same version on both sides was
rebuilt with other content). A deb mirror's syncs are compared by the
Packages and Sources they hold differently, within bounds of time and
size past which a diff is refused, to be compared by path
([deb](deb.md#versions-of-a-mirror)). Four diffs by package run at
once, two for one client (every caller who has not logged in being
one): another is answered 503 with `Retry-After`, a diff by path
never. `pkgpod versions --graph` (`GET
/api/v1/repos/<repo>/lineage`) draws the versions kept, each on the one
it was made from (a hotfix beside the current line), the current one
and the detached ones marked, each with the chain of where it came
from: a promote to the version it took (in the other repository), a
rollback to the version it went back to, a hotfix to its label's
version (or the version its files came from), and on from there; an
import to what it was before the dump. The chain ends at a repository
you may not read.

```text
* 5 [prod-fix] (detached) hotfix on prod (3) <- prod@3 promote from dev@5 <- dev@5 upload: ...
| * 4 (current) rollback to 2 <- prod@2 change: rollback to version 2
|/
* 3 [prod] promote from dev@5 <- dev@5 upload: promoted 1 path(s) from dev version 5
```

A **label** names a version (letters, digits, `.`, `_`, `-`, `+`; not
a number, `12` or `v12`, nor a time, `20261101` or `20261101T000000Z`,
which addresses read as those; `pkgpod label set ppa release-1`, by default
the current one; `-v <version>` another, `--note` a note, `--force`
moves an existing label; `pkgpod label delete ppa release-1`; `pkgpod
labels ppa` lists them). A label is **pinned**: it stays where it is
put. One set with `--rolling` is **rolling**: it names the current
version and follows each new one (an upload, a rollback, any change),
until someone moves it by hand without `--rolling`, which pins it there
(`pkgpod label set ppa edge --rolling`; `@edge/` is then always the newest).
Its moves send no `label` event: the version's own `version` event says
it. A repository admin may protect a label
(`pkgpod label protect ppa release-1`): until it is unprotected
(`pkgpod label unprotect`), no one moves it, even with `--force`, or removes it
(409 `label release-1 is protected`); a rolling one still follows the
current version. The audit log has who protected
and unprotected it. A label a group pins its member at
(`<repo>@<label>` in its `members`, see [Groups](#pinning-a-member-at-a-label))
is not removed either while it does (409, naming the groups); moved,
the group follows it.

Two settings rule the labels set by hand. `label_path`, a list such as
`dev,staging,prod`, is the way versions go: a label on it after the
first names only the version the one before it names (409 `label prod
follows staging on ppa's label_path (dev,staging,prod): staging names
version 7`), so a version reaches `prod` only through `staging`, and
only its first label may be rolling; labels not on it go anywhere.
`label_note_required` asks a note (`--note`, why it moves) of each
label set (400 without one).

```sh
pkgpod repo set ppa label_path=dev,staging,prod label_note_required=true
pkgpod label set ppa dev --rolling --note "every build"
pkgpod label set ppa staging --note "QA from today"     # dev's version
pkgpod label set ppa prod --force --note "release 2"    # staging's version
```

A labelled version is kept whatever `keep_versions` says, and is served as it was
at its own address: `<address>@<label>/`, for example
`https://pkg.example.org/ppa/@release-1/`. A version number works there
too (`@12/`), and a time, `@YYYYMMDDTHHMMSSZ/` or `@YYYYMMDD/` (the
end of that day, UTC), as `apt --snapshot` gives it: a read there is
sent (302, asked again each time) to the same path and query at the
number of the version current then (`@20261101/dists/noble/InRelease` to
`@12/dists/noble/InRelease`); a time to come is now, and a time before
the first version, or whose version retention took since, is not found
(404). Such an address is read only: an upload to it is refused
before its body is taken in (405; 404 where the label is not there;
401 first to a caller who has not logged in). A label is a snapshot,
so its index can still list a version hidden or quarantined after the
label was set; a quarantined version is still refused at download
there (403), as at the current address.
A mirror has these addresses where it keeps its syncs as versions
(`versions=true`, see [deb](deb.md#versions-of-a-mirror)); groups and
proxies have no versions, so none; OCI registries have versions and
labels but no snapshot addresses (image names cannot carry them).

A **rollback** makes a new version with the state of an old one:
`pkgpod rollback ppa release-1` (a label or a number). Nothing is
lost: the versions in between stay in the history.

A **hotfix** changes what a label serves without the newer work: a
new version made on the version the label names, beside the current
one, that gets a label of its own (pinned). It is **detached**: never
the current version, so the current one, the clients of the
repository's own address, its catalog (search, cleanup) and its
rolling labels stay as they are; no time address finds it; `pkgpod
versions` marks it `(detached)`. Its files are uploaded as an upload's,
or taken with `--from` as paths of a hosted repository's version
(`-v`, default its current one; you read it). Its plan is shown first
(`-y` applies it). The new label is held to the label rules (a name the
repository has not, `label_note_required`'s note, not a `label_path`
label after its first); applied after the label moved, it is refused
(409, compute it again). Then move the label to it, or point clients
at the new one (`<address>@prod-fix1/`). With `--with-deps` (deb), the
packages that meet what its dists then leave unmet (see
[deb](deb.md#dependencies)) are pulled too, the newest that meets each,
from the dist of the same name in `--from`'s version, or for uploaded
files the repository's current version.

```sh
pkgpod hotfix ppa --on prod --as prod-fix1 hello_1.0.1_amd64.deb --note "CVE fix"
pkgpod hotfix ppa --on prod --as prod-fix2 --from ppa-dev -v 12 dists/noble/main/hello_1.0.2_amd64.deb --with-deps -y
pkgpod label set ppa prod -v prod-fix1 --force --note "the fix"
```

Through the API, `POST /api/v1/repos/<repo>/hotfix?on=<label>&as=<label>`
(`note`, `with_deps=1`, `apply=1`) with a JSON body `{"from",
"version", "paths"}` or an upload's raw body or form.

**Where a file appeared**: `pkgpod blob <sha256>` (`GET
/api/v1/blobs/<sha256>`) lists each path of the repositories you may
read that held the file with that SHA-256, from the version that first
held it there and when, whether the current version holds it, and the
versions kept that do, with their labels: which environments shipped
this build. Every version's served tree is recorded as it is made
(deb's pool and its indexes too), and the record stays after the
file, the version or the label goes. A mirror that keeps its syncs
records only the files named by their content (deb's by-hash indexes,
rpm's repodata), and forgets those the garbage collection removed: its
other files are not found here. A file no repository you may read has
held is not found (404). Each repository lists 50 of its paths at most,
the others counted in `more` (`and N more paths in <repo>`).

```sh
pkgpod blob 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
```

Versions beyond `keep_versions` and older than `keep_days`, with
content nothing else holds, are removed by the daily garbage
collection (`pkgpod gc` runs it now; server admins).

### Offline export

`pkgpod export <repo>@<label> -o <file>.tar` writes one version as a
tar, to serve where pkgpod is not (behind an air gap): unpacked into a
directory any web server serves, it is the repository at that version,
as its snapshot address serves it. `@<n>` names a version by its
number, `@<time>` the version current then, the repository's name
alone its current version; `-o -` writes to standard output. Read on
the repository is needed (`GET
/api/v1/repos/<repo>/export?version=<label|number|time>`; the header
`x-pkgpod-version` says the version's number). The CLI writes the file
whole or not at all (`<file>.part` until the last byte came; a file of
the store that cannot be read whole ends the answer in an error).

The tar holds the version's served tree, and what its format makes
for a snapshot address in place of the stored file: a Debian
repository's Release files without `Valid-Until`, signed by its key as
it is now, and its `key.asc` ([deb](deb.md#offline-copies)). Its first
entry, `toc.json`, names the version (`repo`, `format`, `version`,
`labels`, `created`, `root`, the digest of the tree it serves, and
`exported`) and lists every file with its `path`, `size` and `sha256`
as the tar holds it (a files repository's links and a mirror's, as
symbolic links relative to where they are, apart in `links`): a copy is
checked with it. A mirror that keeps its syncs exports a sync's tree
(a re-signed deb mirror's Release files and `key.asc` made as for a
hosted one). A group, a proxy, and a mirror that keeps no versions (one
whose `versions` was turned off too: the versions it kept are not
served as its versions) have nothing to export (409). This is not
`pkgpod admin export`, which dumps a whole server for another pkgpod to
import. In the console, Export on the Versions tab downloads the
version shown, for every reader.

The version's tree is walked twice and never held whole: first to make
the format's files and `toc.json` (kept in a file of the storage's
`store/tmp` meanwhile), then to send the tar. A large version (a
mirror's sync of a whole distribution) sends its first byte once that
first walk is done, then streams its files from the store. Two exports
run at once, one of them for each client (a user; every caller who has
not logged in is one together): another is answered 503 with
`Retry-After`.

```sh
pkgpod export ppa@prod -o ppa-prod.tar
mkdir -p /srv/www/ppa && tar -xf ppa-prod.tar -C /srv/www/ppa
cd /srv/www/ppa && jq -r '.files[] | "\(.sha256)  \(.path)"' toc.json | sha256sum -c --quiet
```

### Signed state

`/.well-known/pkgpod/state/<repo>`, on every serving listener (and
`GET /api/v1/repos/<repo>/state`), is the repository's state signed
with its key: which version each label names and which is current,
each with `root`, the digest of the tree it serves, under a `serial`
that grows with each change of them (the time of the change, in Unix
seconds, or one more than the last), `issued` and `expires` a day
later. It is JSON in an OpenPGP cleartext signature, as an InRelease
is, by the repository's key (both keys during a rotation), and signed
anew each hour, so one fetched is valid for 23 hours more at least.

```text
{
  "type": "pkgpod-state",
  "repo": "ppa",
  "format": "deb",
  "serial": 1764835200,
  "issued": 1764838800,
  "expires": 1764925200,
  "current": {"version": 14, "root": "9f2c…"},
  "labels": {"prod": {"version": 12, "root": "51ab…"}}
}
```

A client that trusts the key and keeps the last serial it saw tells a
current state from one held back or served again by a mirror or a cache
in between: `pkgpod verify-state` checks the signature against a key you
give (`--key`, the `key.asc` or `pkgpod key public` you kept), that the
state is the repository's and has not expired, and with `--serial` that
it is not older than one seen before; it prints what it says (`--json`
the document) and exits 1 where it does not check. It asks the API, or
checks a document fetched from a serving listener (`--file`, `-` for
standard input). Who may read the repository reads its state; to others
it is not there (404). A mirror's is that of the syncs it keeps as
versions (`versions=true`; one that has kept none names no current
version and no label). A repository that keeps no versions has no
state (404): a mirror without `versions=true` (one whose `versions`
was turned off too), a group, a proxy. A repository no key signs has
none either (409).

```sh
pkgpod key public main > ppa.asc            # once, kept
pkgpod verify-state ppa --key ppa.asc
curl -fsS https://pkg.example.org/.well-known/pkgpod/state/ppa \
  | pkgpod verify-state ppa --key ppa.asc --file - --serial 1764835200
```

## Users, tokens and rights

People sign in to the console with a password (pkgpod's own or a
directory's), or through an account at another service ([Signing in
and tokens](sign-in.md)); scripts and package clients use **tokens**.
Server admins may do everything. Other users get a role on a
repository (or on `*`, every repository), directly or through a team:

| Role | May |
| --- | --- |
| read | read the repository (and its versions, packages, downloads) |
| write | upload, run operations, label, roll back, promote into it, import, sync, manage a proxy's cache |
| admin | change its settings (its signing key `key` is the server admins' choice) and its grants, manage its badge token, protect and unprotect its labels, add it to a group while it is not public, take it out of a group; and, unless given with `--no-destroy`, delete for good there (a file's version, a held upload, fewer versions: [Delete for good](sign-in.md#delete-for-good)) |

```sh
pkgpod user create dev                           # asks for the password (--password-stdin, --admin)
pkgpod team create builders --admin lead      # its first admin (optional)
pkgpod team add builders dev
pkgpod grant set ppa team:builders write      # or user:<name>; role read, write or admin
pkgpod grant set ppa user:lead admin --no-destroy   # manage, not delete for good
pkgpod grant set '*' user:dev read            # every repository (server admins)
pkgpod grant list ppa
pkgpod grant delete ppa team:builders
```

A team has **admins**: server admins make and delete teams and name a
new team's first admin; a team's admins add users there are to it (`team
add`), take members out (`team remove`), make members admins of it
(`team add --admin`) and members again (`team remove --admin`). They make no user,
and the team's rights are still given by the repositories' admins (and
on `*` by server admins); a team admin reads what the team reaches with
`pkgpod team show <team>`. The last admin of a team is taken away (out,
or made a member) by a server admin only. A team admin changes the team
with a password, a console session or a token of role admin naming no
repository (`pkgpod login -u <user> --admin`); the write token of a
plain `pkgpod login -u` changes no team. Every change of a team's members is in the
server's audit log (`team member`).

```sh
pkgpod team add builders dev --admin          # a team admin or a server admin
pkgpod team show builders                     # its members, roles and grants
pkgpod team list                              # all (server admins), or yours
```

A repository is **private** unless its `visibility` says otherwise:
without credentials its clients get 401 (and a repository the caller
may not read answers as one that does not exist, whatever the
request's method: the server's plain `404 Not Found` in every
format, headers and all; OCI's registry answers both as a name no
repository holds, in its own JSON). Search looks only in the
repositories the caller may read. A `public` repository is read by
anyone; writing still needs a token. An `internal` one is read by
every user who logs in (a session, a password, a token of theirs that
names the repository or no repository), not by an anonymous caller
(401) and not by a trust
rule's token without a user unless its rule names the repository.
Answers of an internal repository are the caller's alone
(`Cache-Control: private`, `Vary: Authorization`), and a host page
lists it only to those who may read it. Its How to install begins with a
line on logging in (a token of the reader's own, `pkgpod token
create <repo>-read --repos <repo>`), and its commands ask for a token
as a private repository's do.

```sh
pkgpod repo create docs --format files -s visibility=internal
pkgpod repo set docs visibility=public
pkgpod repo show docs        # visibility public
```

The console's list and repository header tag a public and an internal
repository (a group as it is read), and its Settings tab sets the
visibility with three choices (Anyone, Anyone with an account, Only
people given access); its Who can use it section says who reads it
without a grant.

A token belongs to the user who made it and can do at most what that
user may. It may be limited to some repositories, and its role is the
most it may do: read (the default), write (`--write`), or admin
(`--admin`). One of role admin does on each repository what you may: a
repository's admin changes its settings and grants with it (with a
token that writes, not); only a server admin's that names no
repository acts as a server admin (users, keys, settings), and a
server admin's write token writes and reads, as anyone's does. A token
of role admin is made with your password, a console session or such a
token (`pkgpod login -u <user> --admin` saves one).

A user made a server admin loses its tokens of role admin that name no
repository, in the same change (the audit row and `pkgpod user set`
say how many): made as a repository admin's, they would act as a
server admin's, which nobody chose. The user makes a new one with
`pkgpod login -u <user> --admin`. A user no longer a server admin
keeps its tokens, which then do what it may.

How people sign in (passwords, two-step sign-in, linked accounts, a
directory's passwords), the ways `pkgpod login` saves a token, making
tokens, master and host tokens for many machines, taking care of
tokens, and locking out someone who leaves: [Signing in and
tokens](sign-in.md). Setting sign-in up for the server (the two-step
policy, sign-in integrations, group rules, the emergency exits):
[Running pkgpod](../operations.md#sign-in).

### What cannot be undone

Deleting a repository, a user, a team or a key, deleting a file's
version, rejecting a held upload, removing a sign-in integration that
has linked accounts, and a change that loses something (fewer
`keep_versions` or `keep_days`, fewer days of records, a key replaced)
are what the console calls "delete for good": each is asked for first,
with what would go, and only some may. Who, and how it is asked:
[Delete for good](sign-in.md#delete-for-good). A quota that starts
refusing uploads the repository already holds too much for is asked
for the same way, though it deletes nothing ([Quotas](#quotas)).

## Trusted publishing (CI)

A CI job can log in with the OIDC token its CI gives it instead of a
token kept as a secret. A server admin writes a **trust rule**: which
jobs (by their token's claims) get a token of which user, for which
repositories, for how long. The token lasts minutes and can do at most
what its user may, on those repositories only; it is not kept anywhere
in the CI.

```sh
pkgpod settings set --console-url https://pkg.example.org   # once: the rules' audience
pkgpod user create ci                            # a user for CI, with grants
pkgpod grant set ppa user:ci write
pkgpod trust create release --github org/app --ref 'refs/tags/v*' \
  --workflow release.yml --user ci --repos ppa          # --expires 15m (1 to 60 minutes)
pkgpod trust list
pkgpod trust delete release
```

`--github owner/name` trusts that repository's GitHub Actions jobs
(a GitHub rule must name its repository); `--ref`, `--workflow` and
`--environment` narrow it (`*` matches any run of characters). The
first CI run a GitHub rule accepts pins it to that repository: the
rule takes the token's `repository_id` and `repository_owner_id`
(GitHub's numbers, which a name does not have), in the audit log as
`trust pin`, and from then on refuses a token of other ids. A
repository deleted and made again under the same name (or one moved
to that name) has new ids: a server admin, or a repository admin for
their rule, saves the rule again without them (`pkgpod trust create` with
the same name, or the console's form with those lines taken out of its
claims), and the next run pins it again. A `trust add` of the same
name replaces all of the rule's claims, so any one that leaves the ids
out unpins it too; the console's form keeps them unless they are taken
out. Any
other OIDC issuer (GitLab, a Gitea or Forgejo runner) works with
`--issuer <https URL>` and `--claim name=pattern` for its claims.
A rule without `--user` gives a **publisher token** instead: it writes
to the rule's repositories (reads, with `--read-only`) and nothing else,
as `trust:<rule>` in the history, whoever is granted what; it can do
what a writer can there (upload, sync, remove, roll back), not change
settings, rights or rules. It is a caller who logged in, as
`trust:<rule>`: `npm whoami`, `docker login` (the registry's `/v2/`),
`conan remote login` and the API's `GET /api/v1/status` say so.
Elsewhere it is refused as a user without a grant is: a private
repository is not there for it (404), a write to a public one is
refused (403; 405 at a proxy, a group or a label), and what needs a
user (tokens) is refused 403; `/api/v1/me` tells it its rule. A
repository's admins may make such rules themselves, for repositories
they admin, trusting GitHub Actions (in the console, with their
password, or with a token of role admin); rules that act as a user, or
trust another CI, are made by server admins. A token a rule gave changes no rule, and removing or
narrowing a rule takes its publisher tokens' rights at once.

```sh
pkgpod trust create release --github org/app --workflow release.yml --repos ppa
```

`--read-only` gives a token that only reads. In the console: Server,
Webhooks and publishing (the repositories ticked from a list; picking a rule's
name fills the form to change it), and a repository's Settings tab
lists the rules for it under Who can use it and adds one for it alone
(its admins: one without a user). To anyone but a server admin, a rule names only the
repositories they may read and counts the others (`pkgpod trust list`,
`GET /api/v1/trust`'s `hidden.repos`, the console).

In the workflow, the job asks GitHub for its token and exchanges it.
pkgpod's own action does all of it: it installs the `pkgpod` command
from the server, logs in, and uploads (`action.yml` at the top of
pkgpod's repository):

```yaml
permissions:
  id-token: write    # the job may ask for its OIDC token
  contents: read
steps:
  - uses: actions/checkout@v7
  - uses: <owner>/pkgpod@master
    with:
      url: https://pkg.example.org
      repository: ppa
      files: dist/*.deb
      params: dists=noble        # upload parameters, a line each
      # path: master/${{ github.sha }}/   link: master/latest   (files)
```

Or by hand:

```yaml
  - run: |
      curl -fsSL https://pkg.example.org/cli/install.sh | sh
      pkgpod --url https://pkg.example.org login --oidc
      pkgpod upload ppa dist/*.deb -s dists=noble
```

The server hands out the command for Linux on x86_64 and aarch64, of
its own version: `/cli/install.sh` picks the one for its machine (by
`uname -m`), downloads it, checks the SHA-256 and puts it in
`$PKGPOD_BIN` (default `~/.local/bin`). Each is a static build of the
client alone (no `serve`, no `admin`), which the server's package
carries: `GET /cli/pkgpod-linux-x86_64` and `GET
/cli/pkgpod-linux-aarch64` (`GET /cli/pkgpod`: the server's own
platform's), listed with their SHA-256 and size at `GET /api/v1/cli`.
Where the package's builds are not there (a development build, a binary
copied by hand), the server's own binary is the command for its own
platform, and no other is handed out.

`pkgpod login --oidc` asks the runner for a token made for the
audience of the server's address it talks to (`--url`, as
`https://pkg.example.org`; `--audience` otherwise, and the action's
`audience` input), sends it to `POST /api/v1/oidc/token` and saves the
token it gets. A rule made without `--audience` takes the server's
`console_url` as it is then (`pkgpod settings set --console-url
https://pkg.example.org`; a rule cannot be made without either), and
keeps it: a later change of `console_url` leaves the rules made before
as they are, so set it first, to the address the CI jobs use.
Elsewhere, put the CI's token in `PKGPOD_OIDC_TOKEN`. Without `login
--oidc` it goes the same way: where no token is given (no `--token`,
no `PKGPOD_TOKEN`, no saved login for the server, or a saved one such
an exchange made that has ended) and the job has an identity (the
runner's `id-token: write`, or `PKGPOD_OIDC_TOKEN`), the first command
that sends a credential exchanges the job's token (the server picks
the rule), uses the token it gets, saves it as `login --oidc` does and
says so in a line on stderr; one the server refuses is said there too,
and the command goes on without a token. The server checks
the token's signature with its issuer's published keys, its issuer,
audience and expiry (one that would live more than an hour more is
refused), and takes each token once: what it took is kept
in its database until the token expires, so a restart forgets none
(each is told by its issuer and what it signs, and by its `jti`).
Each exchange is in the audit log under the rule's user, with the
job's repository and ref.

A version such a token makes keeps where it came from (its
**provenance**): the claims of the job's token among `repository`,
`workflow`, `workflow_ref`, `ref`, `sha` and `run_id`, as text. That
is an upload (`pkgpod upload`, the action, the API's upload, a PUT to
the repository's address) or a publish by npm, PyPI's and cargo's
clients; a remove, roll back or promote keeps none, nor yet a publish
by another format's own client (docker, gem, helm, NuGet and the
others). The API's versions (`provenance`) and the console's
Versions tab (under who made it) show it to whoever logged in; an
anonymous reader of a public repository does not see it. The server
keeps them with the token, in its database: a version the token makes
after a restart of the server keeps them too.

## Webhooks

What happens on the server can be sent to other services as it
happens: a deploy after a publish, a chat line when a sync fails.
Server admins set webhooks (CLI, API, or the console: Server, Webhooks
and publishing, every repository or those ticked; a repository's Settings
tab lists those that send for it and adds one for it alone):

```sh
pkgpod webhook create deploy https://api.github.com/repos/org/app/dispatches \
  --kind github --events version --repos ppa --secret-stdin   # the secret: a token
pkgpod webhook create alerts https://hooks.slack.com/services/... --kind slack --events job-failed
pkgpod webhook create audit https://ci.example.org/hook --events version,label,job --secret-stdin
pkgpod webhook list
pkgpod webhook ping audit
pkgpod webhook deliveries audit           # pkgpod webhook retry audit <id>
pkgpod webhook delete audit
```

`webhook add` with the name of one changes it. A secret is kept
unless one is given, but not for another origin (scheme, host, port)
or another kind: such a change needs the secret given again
(`--secret-stdin`, empty for none; in the console, its field, or `No
secret`). Deliveries queued before its URL or
kind changed are not sent where it goes now: they fail, and
`webhook retry` sends one there.

| Event | When |
| --- | --- |
| `version` | A repository has a new version: an upload, an operation, a promotion, a rollback, a cleanup; a hotfix's too, made beside the current one (`detached`: true). |
| `label` | A label is set; and a rolling label followed a new version (`rolling`: true), with that version. |
| `unlabel` | A label is taken off. |
| `delete` | A repository is deleted. |
| `held`, `released`, `rejected` | A change is held for review, and released as a version, or rejected (by hand, or `actor` `pkgpod` when it was held past its time: `reason` `expired after N days`). |
| `state` | A package version is hidden, quarantined, or available again. |
| `redacted`, `unredacted` | A file is redacted, or no longer. |
| `job` | A sync or import ended, well or not. |
| `job-failed` | Only one that did not end well. |
| `upstream` | A proxy's source, its upstream or a fallback, began to fail (`failing`), or answers again after (`recovered`). |
| `server` | The server's own alerts, of no repository: a disk at or past a threshold or below them again, a scrub that found damaged or missing files, a garbage collection that failed. For webhooks of every repository only. |
| `quota` | A hosted repository's quota crossed: `state` `warn` (90% of it or more), `over` (past it) or `under` (back below 90%), once each way, with `bytes`, `quota` and `refuse` ([Quotas](#quotas)). |
| `mirror-lag` | A deb mirror with a schedule whose upstream has been ahead of it for longer than its `lag_alert_hours` (default 24): `behind`, once; `caught-up` once it is not behind any more ([Mirror status and lag](../operations.md#mirror-status-and-lag)). |

| Kind | Sends |
| --- | --- |
| `json` | The event as JSON; with a secret, signed: `X-Pkgpod-Signature-256: sha256=<HMAC-SHA256 of "<time>.<body>">`, where `<time>` is `X-Pkgpod-Timestamp` (below). `X-Pkgpod-Event` and `X-Pkgpod-Delivery` name it. |
| `github` | A `repository_dispatch` to the GitHub repository of the URL, `event_type` `pkgpod-<event>`, the event as `client_payload`; the secret is a token that may dispatch. A workflow `on: repository_dispatch: types: [pkgpod-version]` runs on it. |
| `slack` | A line of text, to a Slack (or compatible) incoming webhook. |
| `template` | The webhook's own body (`--template FILE`) with what happened filled in, as its content type (`--content-type`, `application/json` if left out); with a secret, signed as `json` is. For chats and push services that take a body of their own (below). |

The event's fields: `event`, `repo`, `time`, and for a version
`format`, `version`, `detached` (true for a hotfix's, which is not the
current version: see [Versions](#versions-labels-and-snapshots)),
`summary`, `actor`; for a label `label`, `version` (with `rolling`
and `actor` for a rolling label that followed); for `unlabel` `label`,
`version`, `actor`; for `delete` `actor`; for a held change `id`
(`held`: `summary`, `reason`; `released`: the `version` it made;
`rejected`: `reason`) and `actor`; for `state` `name`, `version` (the
package's), `state` (`hidden`, `quarantined`, `available`), `reason`,
`actor`; for `redacted` and `unredacted` `sha256`, `path`, `reason`,
`actor`; for a job `job`,
`kind`, `state`, `summary`; for an upstream `origin`
(`https://host[:port]`) and `state`, nothing of the file asked;
for a `server` event no `repo`, but `subject`, `state` and `summary`
(below); for a `mirror-lag` `state`, `behind` and `limit` (seconds),
`since` (Unix seconds), `serial` and `upstream_serial` (the archive
serials, where traces give them).
`version`, `label` and `job` are taken from what the server records,
so none is missed whatever caused it; the others are queued by what
does them, as it does them. A webhook is sent what happens from
the second it is made on, never what happened before, however late the
server reads it. A delivery that fails is tried again after 1, 5 and 30
minutes and 2 hours, and deliveries are kept 30 days.

`upstream` comes from a proxy with `fallbacks` only: a file that fails
to come from a source (not reached, not in time, a 5xx, a 429, not of
its digest) is asked of the others first for five minutes, and the
source's first such failure is sent as `failing`; the first file it
gives after, whenever that is, as `recovered`. A proxy sends one
`failing` an hour at most: another within the hour (another source's,
or the same one's again) is held, and sent once the hour is over if
that source still fails. An `upstream` event's `time` is when its
source began to fail or answered again, a `failing` held included, so a
webhook made after that is not sent it. A `recovered` is sent only to
the webhooks its `failing` was sent to, so a receiver sees them in
pairs. What the server tells is held in memory: one that restarts
forgets a source that was failing.

`server` tells of the server itself, so that a chat or push hook (ntfy,
Gotify) hears of trouble without a Prometheus. Its `subject` and
`state`:

| `subject` | `state` | When |
| --- | --- | --- |
| `disk` | `warn`, `refuse`, `clear` | A filesystem the server writes to reached `disk_warn_percent` or `disk_refuse_percent`, or is below both again; `of` names what is on it (`storage main and the data directory`). |
| `scrub` | `problems` | The daily scrub found files that versions name damaged or missing, or a version that cannot be read whole; `summary` says how many and which repositories (`pkgpod admin check` lists the files missing, of another size or marked damaged; `--deep` reads every file again, those that could not be read too, and with `--mirrors` those only versioned mirrors name). Files that only proxies' caches name are fetched again, not told. |
| `gc` | `failed` | A garbage collection, daily or asked for, did not run to its end. A version that cannot be read whole stops it before it removes anything but what retention let go; a failure after (a database or disk error) leaves what it had not reached to the next collection. |

Each change of a state (of each filesystem, for a disk) is sent at
once, so the last one sent is the state now: a disk that refuses again
after a `clear` is sent `refuse` again. The last state sent, told
again, is sent to none that day (UTC), and once the next day. A
webhook made after the event is not sent it, and a webhook of some
repositories (`--repos`) cannot take `server` (400).

A `template` webhook sends the body it is given, with these
placeholders filled in:

| Placeholder | Filled with |
| --- | --- |
| `{{event}}` | The event: `version`, `label`, `unlabel`, `delete`, `held`, `released`, `rejected`, `state`, `redacted`, `unredacted`, `job`, `job-failed`, `upstream`, `server`, `mirror-lag`, or `ping` for `webhook ping`. |
| `{{repo}}` | The repository; empty for a ping and a `server` event. |
| `{{version}}` | A version's or a label's version number (a package's version, of `state`); else empty. |
| `{{summary}}` | What happened, in a few words: a version's summary, `label rel-1 on version 3`, `sync failed: <why>`, `upstream https://host: failing`, `garbage collection failed: <why>`, `pkgpod webhook <name>: ping`. |
| `{{actor}}` | Who did it; empty for an upstream, a `server` event and a ping. |
| `{{time}}` | When, in RFC 3339 UTC: `2026-12-03T10:00:00Z`. |
| `{{url}}` | The repository's page in the console, `<console_url>/r/<repo>`; empty when the server setting `console_url` is not set. |

Where the content type is JSON (`application/json`, or one ending in
`+json`), each value is escaped to go between quotes: write a
placeholder inside a JSON string. Of another type, values go in as they
are. Spaces inside the braces are allowed (`{{ repo }}`). There are no
conditions or loops: `{{` starts a placeholder, and a template with one
of another name, or a `{{` that is not closed, is refused when the
webhook is saved. A template is at most 16 KiB; `pkgpod webhook ping`
sends one through it to try it.

```sh
# Discord: a message.
cat > discord.json <<'EOF'
{"content": "**{{repo}}** {{event}}: {{summary}} ({{actor}}) {{url}}"}
EOF
pkgpod webhook create discord https://discord.com/api/webhooks/ID/TOKEN \
  --kind template --template discord.json --events version,job-failed

# Mattermost: an incoming webhook.
cat > mattermost.json <<'EOF'
{"text": "#### {{repo}}: {{event}}\n{{summary}} ({{actor}}, {{time}})\n{{url}}"}
EOF
pkgpod webhook create team https://mattermost.example.org/hooks/KEY \
  --kind template --template mattermost.json --events version,label,job

# ntfy: a push notification of plain text to a topic.
echo '{{repo}}: {{summary}}' > ntfy.txt
pkgpod webhook create phone https://ntfy.sh/TOPIC --kind template \
  --template ntfy.txt --content-type 'text/plain; charset=utf-8' --events job-failed
```

A `json` webhook's delivery of a new version, with a secret:

```http
POST /hook HTTP/1.1
Content-Type: application/json
X-Pkgpod-Event: version
X-Pkgpod-Delivery: 42
X-Pkgpod-Timestamp: 1764756000
X-Pkgpod-Signature-256: sha256=<64 hex digits>

{"event":"version","repo":"ppa","format":"deb","version":7,"detached":false,"summary":"added hello 1.0 (amd64) to noble/main","actor":"ci","time":1764755999}
```

Every delivery carries `X-Pkgpod-Timestamp`, the Unix seconds it was
sent at (each attempt its own). The signature of a `json` or `template`
webhook with a secret covers that time and the body, joined by a dot,
so a receiver that checks both can refuse a delivery someone recorded
and sends again later. In Python, with the secret given to
`--secret-stdin` (as the server keeps it: blanks and a line's end at
either end left off):

```python
import hashlib, hmac, re, time

def verified(secret: bytes, headers, body: bytes) -> bool:
    sent = headers.get("X-Pkgpod-Timestamp", "")
    if not re.fullmatch(r"[0-9]{1,12}", sent):
        return False  # Unix seconds: ASCII digits only
    if abs(time.time() - int(sent)) > 300:
        return False  # not sent in the last 5 minutes
    mac = hmac.new(secret, sent.encode() + b"." + body, hashlib.sha256)
    want = "sha256=" + mac.hexdigest()
    got = headers.get("X-Pkgpod-Signature-256", "")
    # compare_digest raises on text that is not ASCII: refuse it first.
    return got.isascii() and hmac.compare_digest(want, got)
```

Take the body as the bytes received, before any JSON parsing; a
delivery tried again has a new time and signature, and the same
`X-Pkgpod-Delivery` (to take it once).

### Hooks after publish

A hosted repository's `hooks_after` names hooks of the server's
(server admins define them: `pkgpod hook list`) that are told of each
new version of it once it is published: an upload, an operation, a
promotion, a rollback, a cleanup, a hotfix's. Each is told as a webhook
is, a delivery of its own tried again after 1, 5 and 30 minutes and 2
hours when it fails, with the `version` event's JSON (above): a
command on its standard input, an HTTP hook in a POST signed as a
`json` webhook is (`X-Pkgpod-Event: version`, `X-Pkgpod-Delivery`,
`X-Pkgpod-Timestamp`, and `X-Pkgpod-Signature-256` with the hook's
secret). A hook made after a version is not told of it. What was
queued for an HTTP hook before its URL changed is not sent where it
goes now: it fails, as a webhook's does, and `hook retry` sends one
there.

```sh
pkgpod repo set ppa hooks_after=cve-scan,sbom
pkgpod hook deliveries cve-scan          # pkgpod hook retry cve-scan <id>
```

Server admins see each hook's last deliveries as a webhook's are
listed: `pkgpod hook deliveries NAME`, `GET
/api/v1/hooks/<name>/deliveries` (the last 50, newest first: what it
was sent, its state, tries, the last try's status and error, and
when), and the last three of each in the console's Server → Hooks.
`pkgpod hook retry NAME ID` (`POST
/api/v1/hooks/<name>/deliveries/<id>/retry`; in the console, Send
again beside one that did not go) sends one again now, whatever its
state, as `webhook retry` does.

A command answers by exiting with 0, an HTTP hook by a 2xx, with JSON
that has `notes` or without (all a command writes, or its last line
that starts with `{`; an HTTP hook's body). A command that exits
otherwise (whatever JSON it wrote, as before publishing), runs past
its time or cannot be run, and an HTTP answer that is not a 2xx, are
no answer: tried again. Its `notes` (a list of strings, or one) are
kept with the version, in
its checks under `hooks` by the hook's name, and shown with them to
the repository's admins by `GET /api/v1/repos/<repo>/versions`:
`"checks": {"hooks": {"cve-scan": ["libfoo 1.2: no known CVE"]}}`
(what the checks before publishing said, `gate`, too). A
later answer of the same hook replaces them. Its `result` does nothing
here: the version is out. A name the server has no hook of is refused
as the setting is saved, and the setting is shown to the repository's
admins only.

## Badges and status

`/.well-known/pkgpod/badges/<repo>/<kind>.svg`, on every serving
listener, is an SVG badge for a README or a dashboard:

| Kind | Shows |
| --- | --- |
| `status` | a mirror's last sync; a hosted repository's version |
| `version` | `?package=<name>`: its latest version |
| `downloads` | downloads in 30 days (`?package=` for one package) |
| `packages` | how many packages, by name as the console counts them (images for OCI); a files repository's files, and a mirror's (the pool files its last good sync counted), labelled `files` |

A group's badges, every kind, say `group of N`, the number of
repositories it lists: what it serves is its members'.

A public repository's badges are open. An internal or private one's
need its badge token (`?token=`), which grants nothing else, and are
never kept by a cache in between (`private, no-cache`): `pkgpod
badge show <repo>` shows it, `pkgpod badge create <repo>` makes a new
one (the old one stops working), `pkgpod badge delete <repo>` deletes
it (repository admins). The console's Settings &
rights tab shows the badges with their addresses.

`pkgpod status <repo>` (with `--package <name>`: one package's latest
version and downloads) and `GET /api/v1/repos/<repo>/status` give the
same state as JSON, with its `visibility` (a group's as it is read: its
least open member's): `packages` by name (one package in 22 files is
1), `files` apart (a mirror's: the pool files its last good sync
counted); a mirror's `sync` is its last sync, or with none listed
(pruned, or taken in from a dump) the last good one it serves. A
group's says how many repositories it lists (`members`), and has no
version and no counts.
`pkgpod downloads <repo>` lists downloads by day and package
(`--days`, `--name`); counts are kept a year unless
`pkgpod settings set --downloads-days <n>` says otherwise. `/metrics` on
the management listener is for Prometheus.

## Jobs: syncs and imports

Long work runs as a job: a mirror's sync, an import, a scan, and the
server's own republishes (when a deb repository's Release files would
lapse, or a signing key changed). A job has a log, a state (`queued`,
`running`, `ok`, `failed`, `cancelled`, or `stopped`: the server
stopped under it) and a summary. A stopped sync or republish runs
again as the server starts, as a new job that names it (`retry_of`);
an import does not (start it again). See
[operations](../operations.md#jobs-and-their-logs).

```sh
pkgpod sync debian            # start a sync; prints the job's number
pkgpod sync debian --wait     # wait for it, printing its log
pkgpod job list debian            # recent jobs of one repository (none: all)
pkgpod job show 42                 # a job and its log's end
pkgpod job cancel 42        # stop it
```

A **mirror** syncs when asked, or on its `schedule` (cron: `0 */6 * *
*`, or `@hourly`, `@daily`, ...; all of them on the console's Schedules
page, or `pkgpod schedule list`). A sync that fails leaves the served
tree as it was. Mirrors take no uploads, and keep no versions unless
told to (`versions=true`: each sync that went well, see
[deb](deb.md#versions-of-a-mirror)); promotion (deb) takes chosen
packages of a mirror into a hosted repository, where they stay whatever
the mirror does later.

A sync's log names the mirror's source as it fetches, and a failed
sync's summary holds the error, with the address it could not reach:
they are shown only to those who see its source, who may write the
mirror (and its admins), and its readers who have logged in where its
admins set `show_upstream`. Anyone else who may read it, a reader of
a public one and whoever has not logged in too, is shown a sync's
state and times; its summary says
`its summary and log are shown to those who may sync the mirror`, its
report is null, `pkgpod job` and `GET /api/v1/jobs/<id>` give none of
its log and `GET /api/v1/jobs/<id>/log` answers 403 (401 to an
anonymous caller). The same holds for a mirror's status
(`sync.summary`) and the schedules.

Who made a version and who started a job, and the summary and log of
a job other than a sync (an import, a republish), are shown to
logged-in readers. An anonymous reader of a public repository is
given an empty `actor`, a summary that says `its summary and log are
shown to logged-in readers`, a null report and none of the log
(`/log` answers 401), and a version an import made with a summary
that stops before its source (`imported 2 file(s)`, not `... from
<source>`), in the API's versions, lineage and status as in the
console, which shows them no job.

An **import** takes an upstream's content into a hosted repository as
one version: an apt archive (deb), a tree (files) or chosen images
(oci). Importing again what is already there changes nothing. An
import that reads a directory on the server's own disk (`/srv/apt/`,
`file:///srv/apt/`) is for server admins only, as is a deb mirror
source there; the directory is read where it is and left as it was.
An http(s) source, or an OCI import's registry, takes no user or
password in its address (it is shown in the version's summary, to
every reader, and in the job's log): one that holds them is refused
before any job is made. The log names the source as it was given,
never the address its host resolved to on the server (which goes to
the server's own log). An import fetches as who started it: a server
admin's may reach an internal network, anyone else's reaches public
addresses and what the server's `upstream_allow` lists, and fails
before anything is fetched when its source is elsewhere (see
[Fetches from elsewhere](../operations.md#fetches-from-elsewhere)).

```sh
pkgpod import ppa https://apt.example.org/ppa/ --dists noble --keyring upstream.asc --wait
pkgpod import files rsync://mirror.example.org/tools/ --path tools --wait
pkgpod import images https://registry.example.org --image team/app:1.0 --platform linux/amd64 --wait
```

A **scan** reads every file of every version a hosted repository
keeps (older ones are still served under `@<n>/`) for secrets, as the
server's scanner reads an upload (packages and archives opened), and
changes nothing: for a repository that had files before its checks
were on, or after the scanner learned a rule. A file is read once,
whatever paths and versions it is at, under its path in the newest
version that has it (`@<n>/<path>` where that is not the current one);
one redacted already is not read. A progress line comes every 500
files. Its log names each file with a secret, a line for each one
found (where in the file, its line, the rule, the first 4 characters
of the value), then every path and version each such file is at, and
ends with the `pkgpod redaction create` commands that would take those files out
of serving, one a file (by its path in the current version, else by
its `sha256:`), for a repository admin to run after a look. Its report
(`pkgpod job show <id> --json`, `GET /api/v1/jobs/<id>`) has the same as
JSON: `versions` read, `findings` (`file`, `path`, `line`, `rule`,
`preview`, `sha256`, and `at`: each `path` with its `versions`),
`commands`, `redacted`, and what could not be read whole
(`incomplete`). Repository admins start one (`POST
/api/v1/repos/<repo>/scan`), and only they are shown its summary,
report and log.

```sh
pkgpod repo scan ppa --wait
```

## The web console

The console is at the management listener's `/`. Every page has the
top bar: Repositories, Activity, People (server admins and the admins
of a team), Server (server admins), a search box (`/` goes to it), a
bell counting what needs you of your repositories and your own, and
your name's menu (My account, My tokens, Log in a device where device
login is on, My teams for those without People, Commands, Keyboard
shortcuts, the theme, Log out, the version and the source). On a phone
the brand, the bell and your name are the first row, the search the
second and the menu a third that scrolls sideways. What needs you is what
you may read: a mirror whose last sync failed, uploads held for
review in a repository you administer, a repository you administer
past 90% of its quota, your own tokens that end within a week (a
master token with how many hosts' tokens end with it, and a host's
token that ends before its master); for server
admins also the server admins who sign in without a second step. For
server admins, what is the server's is in a
band under the top bar on every page: a disk at its warning threshold,
an offline storage, a failed garbage collection, scrub or audit check,
a webhook whose last delivery failed, a signing key that ends within
30 days (read again every five minutes at most). Light or dark follows
the system unless the theme button says otherwise (this browser only).

Ctrl-K (⌘K on macOS), or Commands in your name's menu, opens the
command palette on every page (on macOS, Ctrl-K in a text field stays
the field's, deleting to the end of the line, and ⌘K opens the palette
there): typing filters it, the arrow keys pick
a row and Enter opens it. Its rows are the pages you may go to, the
repositories you may read (name, kind and format) and what you may do
(New repository for server admins, Sync now of a mirror and Upload to a
hosted repository where you may write, Make a token, copying the
address of the repository whose page is open, the theme); the last row
searches packages for what was typed. A row you could not use is not
there. `?` lists the shortcuts: `/` the search box, `g` then `r`
Repositories, `g` then `a` Activity, `y` copies the address of the
repository whose page is open, Esc closes a drawer, a window or a menu.
None of them acts while you type in a field.

Each setting on a repository's settings screen, and each server
setting on the Server pages, has an (i) beside it: what it does, and
what setting it costs (upstream requests, disk on the repository's
storage, a wait) or does not, in words; never how much, which the
server cannot know beforehand. Below a repository's settings, Same
change from the command line says the fields you changed on the
screen, and only those, as `pkgpod repo set <repo> key=value ...`; API
says them as the `curl -X PATCH` of `/api/v1/repos/<repo>` with
`<token>` where the token goes. Each does what Save does with them.
In Basics, each saved address of the repository (`urls`) has Check:
whether its name resolves, its certificate (an https one) and whether
it reaches this repository here, each with why not, as
[the API checks them](#whether-an-address-reaches-a-repository). The
check is made from the server itself, so a machine elsewhere may see
it otherwise. How to point a name here gives the DNS records to make
and a Caddy site that sends the name to the server's serving listener;
Caddy gets and renews the certificate.

Who has not logged in reads the public repositories in the console,
and nothing else, while the server has one (without one, the console
asks them to log in): the first page lists them; a repository's page
has its packages, files and versions (each version's changes from the
one before, by path; comparing versions is for those logged in), how
to install from it (without publishing or a token, as its own
address's page says it), a proxy's packages kept and a group's
members; a package's page and Search (by name or sha256; not files
inside packages) find what they hold, and files download. Their pages
name no one who made a version, no upstream (whatever a repository's
`show_upstream`) or whether it answers, not where an import came from,
no other repository than public ones, and of a mirror's syncs only when
the last good one ended and when the next is (not one that failed or
runs, on a group's Members tab too); nothing on them changes anything.
The top bar has Repositories, the search box and Log in, which comes
back to the page after. Every other page, a repository that is not
public and one that is not there ask to log in alike; nothing of a
session, cookie or CSRF token is made for them.

Its first page (`/`, and `/repos`) lists the repositories you may
read, with what needs you above them. It filters by kind (a tab each,
with how many), by format (when there are two or more) and by name.
Each row has its description (a mirror without one says the host it
copies, to who may see its upstream, and how often), its format and
kind, its state in a sentence (a hosted repository's last change and
who made it; a mirror's last sync, linked to its job when it failed or
warned, and its next; when a proxy last served; what a group reads, in
order) followed as syncs run, and its contents (how many packages or
members; a mirror's or a proxy's size). Copy on a row copies its
address. On a server without repositories, server admins get four ways
to start (`/new?preset=`); others are told nothing is shared yet.
Server admins make new ones from its New repository page (`/new`), in
four questions: what it holds, where its packages come from (as the
format allows), which upstream (a Debian archive, a public registry or
another address) or which repositories a group reads, then its name
and who may read it; what else the format needs (a deb repository's
dists and signing key) is asked under them. Only what the answers set
is sent; every other setting keeps its default, in Settings. A group
of a format with a public registry can be made with the two it reads
(Also make the two it reads, now): `team-<format>` for your own
packages, a cache of the registry (`npmjs`, `pypi`, ...), and the
group reading them in that order; all three or none. Search
(`/search?q=`) lists a row a package name, of the hosted repositories'
catalogs, what proxies have fetched and the mirrors' listings (deb,
RPM, Arch, Alpine; a mirror's hit opens its Packages at the first dist
or index that lists it), with its newest version and
each repository it is found in (and a group you may read that reads
one of them); Format, Kind and Repository narrow it (`format=`,
`kind=`, `repo=` in the address).
A group you may read finds what its members have, a member pinned at
a label as of that label, and names no member you may not read
itself; only what can be shown is counted. Every name that matches is
counted and comes in pages of 100 (50, 200 or 500; `page=`, `per=`);
the versions are read of the names on the page shown.
A file's sha256 (`sha256:` before
it or not) held by the current version of one repository goes to it;
else Search lists each path of a repository you may read that held
it, from which version and when, whether the current version holds
it, and the versions kept that do with their labels (as `pkgpod
blob`). Files inside packages (`/search?in=files`, or
`/search/contents?path=`) finds which packages hold a file of a path
or a glob, as `pkgpod contents` does, in the deb repositories you may
read: each with its version, repository, dist and architecture, a
hosted repository's package linked to its page; at most 200, saying
when there are more, and naming the repositories not looked through
in time. Mirrors
(`/mirrors`, Mirror status on the first page and on Schedules)
shows how each mirror you may read stands, as a host's page does: its
last sync (linked to its job), its last good one, how far its upstream
is ahead, its next run, its size and its upstream (whole to who may
write the mirror, else its host name), and links the `mirrors.json` of
each host that lists one of them (the host of a mirror's address, the
serving listener for those without one). Schedules shows every mirror's schedule
on one page, with the syncs of the next day (see
[operations](../operations.md#scheduled-mirror-syncs)). My account
(`/account`) holds how you sign in (two-step sign-in with its app,
security keys and recovery codes, your password, your linked
accounts), where you are signed in, and your tokens; Log in a device
(`/device`) approves the code of a `pkgpod login --device` ([Signing
in and tokens](sign-in.md)). Activity (`/activity`) has what runs now
(with its log, and Stop for who may write its repository), what comes
in the next 24 hours (scheduled syncs; for server admins the daily
cleanup and check, about when it runs), and what happened, a day at a
time, each line opening to its detail: server admins see everything,
sign-ins when asked, with All jobs, the Audit log and Export (the
audit log as JSON); others the jobs of the repositories they may read
and what was done to those they may write, nothing of the server's;
a repository's admins have its Audit log ([The audit
log](#the-audit-log)).
It filters by repository, by what (uploads and removals, syncs and
jobs, settings and rights, sign-ins) and by who, in the address; Older
goes back 200 lines at a time (`before=`, a time), Newer forward again
(`after=`, a time; the newest page once less than a page is left),
← Newest to now. A job's line is at when it ended.
People (`/people`; `/teams` and `/admin/people` lead there) lists
people, teams and tokens with what each the viewer may open can do and,
for server admins, when each last signed in or was used; a name opens
what they can do in each repository and why, in one clause (server
admin, given here, on every repository, a team's grant, the team named
to its members and server admins, the repository's visibility, a
token's limits), of the repositories the viewer may read alone. Its
Signs in with column says how each person signs in (a password, a
directory, a linked account) and with which second step, chipped
where the server asks one they have not set up; server admins see
the address each was last seen from. A master token's hosts are
listed under it, each with its last use and address. A
token for paths of a files repository (`storage:monthly/`) uploads
there: Upload to monthly/, on that repository only. One that may
upload reads a proxy, which no one uploads to: Read, and why. Server admins
see everyone and every token, invite people, add teams, change teams
and give rights on every repository there; a person's drawer resets
their password (or gives one to a person who has none, or to a
directory's user), turns their two-step sign-in off, unlinks their
linked accounts, logs them out everywhere, and Lock out… opens what
locking them out does before it does it; Review access lists who and
what reaches each repository ([Taking care of
tokens](sign-in.md#taking-care-of-tokens)); a team's admins see their
teams and the people in them, and add or take out members (by name);
anyone else sees the teams they are in. Asked of anyone else, or of no
one there, it answers alike, `no such person, team or token`. Make a
token, there, makes one of yours and shows it once. Server admins also
have Server, its sections down the side,
each at its own address: Health (`/admin/server`), Addresses (the
console's address, serving listeners, each host's `mirrors.json`,
host pages, the requests the serving addresses take at once,
`max_requests`), Signing keys (with a running rotation, and Cancel
rotation; Keys being rotated, each with End now… and Stop…, and
Rotate a key…), Storage (storages, disk use by repository, upkeep,
download statistics; when a disk is warned of and when it takes no new
bytes, `disk_warn_percent` and `disk_refuse_percent`, the days a scrub
reads every file over, `scrub_days`, a new hosted repository's quota,
`quota_default_mib`, and each storage's read cache, `storage_cache`,
added or taken off), Outbound (where the server's own fetches may go:
`upstream_allow`, each item said in words, a host name, every name
under one, a network with how many addresses, refused in the server's
own words, and `egress_proxy`), Sign-in (who is asked a second step, the services people
sign in with and their group rules, device login, unused tokens, the
reverse proxies: [Sign-in](../operations.md#sign-in)), Webhooks and
publishing (trusted publishing, webhooks),
Hooks (the server's hooks, each with what it runs, its time limit and
the repositories that run it: Add hook and Change… in a drawer, a
command one argument a line or an HTTP address with a secret never
shown again; Test runs one on a sample upload and says its answer;
Remove… is off while a repository runs it, saying which), Branding (the
server's name, logo and accent colour: [Branding](#branding)), Jobs, Logs (the server's recent events) and Audit log (who changed
what, filtered and a page at a time, and how long rows are kept: [The
audit log](#the-audit-log)). Health, drawn again every 15 seconds, says how
many checks need you and lists every check the server tells without
asking anything outside (listeners, signing keys, each disk and
storage, the last garbage collection, scrub and audit check, the
clock, failed jobs, what was logged, the read caches), those that need
you first (errors logged since the start need you while another check
is bad or for 10 minutes after the last; then they are said as past,
`1 error at 17:52, cleared`), each with what fixes it and where; Run every check runs
what `pkgpod doctor` asks of the running server (the database read
whole, TLS files, keys' expiry, upstreams), an upstream's key apt
warns of a note only. Storage's disk use counts, when asked, what each
repository takes, its files and the storage they are on: the count
runs in the background and shows when it ends, also if the page was
left meanwhile; the last count stays until Count again (until the
server restarts). A count that failed says why, and is tried again
when the page is opened again or Count again is pressed, never while
the page waits for it. Its upkeep
has the last cleanup (Run now), the last full check (Check all now
reads every stored file, as a job) and the last backup: Make a backup
writes one, as a job, into a new directory, named by its time, of the
backup directory set there (`backup_dir`); none set, it is not offered
and `pkgpod admin backup DIR` makes one from a terminal.

Server admins' home starts with Finish setting up this server while
something is left of it: the public address (`console_url`), a
default signing key, a backup directory (`backup_dir`), two-step
sign-in for every server admin (or `two_factor` asking it of them),
and the first admin's password file gone (Delete it deletes only the
file the first start wrote, asked first, audited as `admin password
file delete`; when the file is gone already it says so and audits
nothing); each says what is done and links where the rest is
done. Hide keeps it off home until what is left changes; Health lists
it while anything is. It is loaded after the page, so home is as
quick as before.

An empty hosted repository shows who may upload to it Get <name> going
above its tabs, gone once it holds a package: Connect a machine (the
setup.sh line where the format has one, else How to install's first
lines), Make a token (one that may upload there alone, for 90 days,
made as How to install's token form makes one and shown once, in
place) and Upload (the command, and files dropped or chosen). An empty
proxy's Cache tab says Nothing cached yet, with the format's command
that asks for a package through it. A proxy's package nobody has asked
for yet (`/r/<proxy>/p/<name>`) says so instead of an error: its
writers have Fetch from upstream now (the API's cache prefetch of the
name's document, said in a toast: fetched, the page then showing it,
or the upstream has none either), its readers the command that asks
for it once; the upstream's host only to who may see it.

A package's page (`/r/<repository>/p/<name>`, from its name in
Packages or Search; `?v=<version>` for another version, also picked
beside its name) says in its head what it is, its size, release and
architecture, and who uploaded it in which version; the line under it
installs this version (for deb, apt with the version), and Install
opens how to set the repository up on a machine. Its writers have Copy
to another repository… and Remove… under ⋮. Its tabs: Files (each file
with its size, SHA-256 to copy and a download; its downloads a day
over 30 days in a small line beside the count, with Show as table; for deb, RPM, Arch and
Alpine what it depends on, linked where a repository or a mirror of
its format you read has it (a mirror with its dists said short:
`debian: trixie, bookworm, bullseye and 4 more`), a file, a library or
a provided name (`/bin/sh`, `libalpm.so`, `so:libc.musl-x86_64.so.1`)
said as not a package name; the
labels whose version
holds it, where it came from, what a CI job's token said of it and the
fields the package states but nothing checks; for those formats what
depends on it (with the relation as written, `Depends: hello (>= 1.0)`;
a mirror's packages that depend on the name it has there too; of RPM,
only the mirrors'), and for deb what it holds, as its upload listed it,
the first 2000 shown, or why there is no list), Versions (each version here with its
state, release, the version it came in, when and by whom, size and downloads)
and Also in (the same package in the other repositories you read, and
how it got there). A deb or RPM package also has Scripts: what dpkg
runs (preinst, postinst, prerm, postrm, config, triggers) or the rpm
header's scriptlets and triggers, each folded, with when it runs, its
size and its interpreter, read from the stored package when the tab
opens and cut at 64 KiB (nothing of it is kept). With more than one
version here, Compare sets the version shown beside another: for deb
the files added and removed (as their uploads listed them; an RPM's
files are not compared), the package's size before and after, and
each script that differs as a unified diff whose lines carry their
`+` and `-` signs. Scripts are compared whole: two whose first 64 KiB
are alike but which differ further on are said to differ after the
first 64 KiB, not to be the same. The scripts of a quarantined or
redacted file are not shown. A version's state (Hidden, Quarantined) and a
redacted file are shown to every reader with why; a quarantined or
redacted file has no Download. The repository's admins also see who
set it and when, uploads of it held for review (with Review), and a ⋮
menu on each row: Hide…, Quarantine… and Make available… (each asking
why), Redact… and Serve again… for its file, and Download for a look
of a redacted one. A proxy's package (`/r/<proxy>/p/<name>`, from its
name in Packages) lists each version its upstream lists, when the
proxy first saw it, its state and, under a cooldown, when it opens,
then the files kept; its admins change a version's state and redact a
file kept there.

A repository's head says in a sentence what it is (a hosted one's
description, what a mirror copies and how often, what a proxy caches,
which repositories a group reads) and who may install from it; under
it, how much it holds, its versions, its downloads in 30 days and the
key that signs it. To who may upload, under its address, a hosted
repository's use of its quota ([Quotas](#quotas)). Under that, a
hosted repository's Downloads: a bar a day over 30 days, or 1 year in
52 bars of a week, each saying its day and number when pointed at or
focused (Tab), with Show as table; only of the days counted
(`downloads_days`, from the day counting began), none where nothing is
counted. How to install
opens the client commands in a drawer; Upload and More changes… (to
who may write) open theirs; its address is under the head, with Copy.
Scan for secrets (a hosted repository's admins, under ⋮) reads every
file of its current version as an upload's are read, changing nothing;
its job's page lists each file a secret is in, what and where, with
Redact… for each and Redact all…, and the files it did not read whole.
Its page has these tabs (which ones depends on its kind and your role):

| Tab | What it does |
| --- | --- |
| Packages (Images for OCI, Files for files) | A hosted repository's current version, a row per file, filtered by name, release and component (deb), in pages of 100 rows (50, 200 or 500 to choose) counted as `1–100 of 1,240`, with the filter, release, page and size in the address (`q=`, `dist=`, `page=`, `per=`; a filter changed goes back to the first page); a package's name opens its page; downloads in 30 days; Files beside the list shows the tree (a files repository opens on it). Writers tick rows for Copy to another repository…, Move to another release… (deb) and Remove…, which asks first, says the version it makes, and answers with Undo, which goes back to the version before (refused once another change came after it). A mirror's Packages come from its own indexes, read once after each sync (until then, it says the listing is being prepared): a deb mirror's by dist, component and architecture (only those it keeps an index of, not every one its upstream lists; a dist with its other names, `trixie (stable)`, the newest first, shown at first the mirror's first dist, else stable, else the newest), with promotion of the checked ones into a hosted repository; an RPM, Arch or Alpine mirror's by repository (as its settings name them, or as found in an rsync tree), each file linked where the mirror serves it; a mirror's Packages in pages as a hosted repository's. |
| Browse | The repository's tree, by directory. A hosted files repository's file with more than one version kept ([file versions](files.md#file-versions)) has Versions (n): the list, newest first, the current one marked, and Delete… for the others, its admins' who may delete for good there (asked first). |
| Versions | Hosted repositories, and mirrors that keep their syncs as versions (`versions=true`: each sync that changed something, with the upstream's archive serial; labels, no rollback). Each label a chip on the version it names (those of `label_path` first, in its order), pinned or rolling: it says who set it and when (to writers), its address to copy and, for admins, Move it to another version; the versions kept, newest first, the current one marked and a hotfix's (detached) marked not current, with their lineage drawn beside them when they are more than one line; where a CI deploy came from, under who made it. One version in detail (the current one, or the one picked: `?tab=versions&v=<number>`): how it was made and where that came from, step by step across repositories you may read (a source you may not read is not named), its labels with their addresses (copy, protect or unprotect for repository admins, remove), its own address and its time's (none for a hotfix, never current), what it changed from the version it was made from (by package, every path under it), what the dependency check found when it was made (deb), and Compare with another version, Go back to this (repository admins: shown first, then applied), Export (the version as one tar, as `pkgpod export`, for every reader), Label (pinned, or for the current one rolling). Two versions ticked in the list compare too. |
| How to install | One line first, where the repository has a `setup.sh` ([Setting a machine up](#setting-a-machine-up)): `curl -fsSL <address>setup.sh \| sudo sh` (a private repository's takes a read token in `PKGPOD_TOKEN`, put in by Make a token), the script it runs folded below it to read first; then the client commands for this repository with its address (for deb, per dist, in ways to pick: step by step, one deb822 file, pinned to a snapshot, and publishing to who may write; rpm, per group; apk, per branch/repository; ipk, per feed). Pin a snapshot pins a hosted deb repository's machines to the version current at a time (the current version's at first), with `apt --snapshot` and a deb822 `Snapshot:` where its Release names its snapshots, else at the time's address, or to a label's address: a time (`YYYYMMDDTHHMMSSZ`, UTC) or a label is chosen there. A deb mirror's dists and components are those it keeps an index of (of a dist it keeps none of, the components its Release names, else those it has directories of; while its listing is being prepared, those it is set to sync). A deb mirror that keeps its syncs as versions is pinned the same way, with apt's setting that asks the mirror for its snapshots ([deb](deb.md#clients-of-a-mirror)) where its Release has a `Label` or an `Origin`, else at the time's address; Make a token puts a token for this repository in them. The key that signs it (its name, the fingerprints signing now, `key.asc`) and, for a public repository, its page for people without an account. |
| Held for review | Hosted repositories' admins, while an upload is held (`?tab=held`): each held upload with what it brings, who uploaded it, why it is held and when it goes. Its page (`/r/<repository>/held/<id>`) says what each check found and said, the files with Download, and Release… (publishes it as uploaded, then opens the version it made) and Reject… (with an optional reason), each asked first. |
| Activity | What was done to the repository since it was made, and by whom (writers): not what was done to a deleted repository of its name, nor to a user, team, webhook or trust rule of that name (those stay in the server's audit log). |
| Upload & change | A hosted repository's writers: Upload in a drawer (files dropped or chosen, all in one version, with the format's upload fields, each file said with the version it went into or why it was refused; not for OCI and npm, whose clients publish); More changes… under ⋮, the format's operations (each previewed as a plan before it is applied), Import (deb, files, oci) and Promote into another repository of the format (`?tab=actions` still opens them all). |
| Syncs | Mirrors (opened first after a failed sync): a chart of the last 20 syncs that ended, the oldest on the left, how long each took in bars and what it fetched in a dotted line (as its report says, to those shown it), a failed one in its own colour and marked ✗, each bar saying its numbers when pointed at or focused, with Show as table; then each sync with when it started, its result (why it failed in plain words, the summary as written under it, to those who may see the upstream), how long it took and what it fetched. Its log opens in a drawer: how it ended, the upstream (to those who may see it), the next sync, the files it found gone upstream (Allow these and sync again, to the mirror's admins) and the whole log. A mirror's head says what it copies (the upstream to those who may see it) and how often (admins change it there), and its last sync when it failed, runs or warned; Sync now (to who may sync it) is off while a sync runs, with Stop beside it; the notice follows a running sync and the page shows its end. |
| Members | Groups: the repositories it reads, in order, each with its state; its admins move one up or down where the engine allows it (a proxy never before a hosted or mirror member, the deploy member first), take one out, add one found by name (read first or last; one of another format, a group, or one not public that they do not administer is listed dimmed with why; a proxy refused before a hosted or mirror member is offered to add last instead), and choose where uploads through it go. Each change is sent with the list as shown: one someone made meanwhile is not written over, and the tab says to reload. Where would a name come from? says which member would answer it, asking no upstream. |
| Packages | Proxies: the packages kept, by name (opening the package's page), with their versions, size and last use, the most recently used first, in pages of packages as a hosted repository's (filtered by name or path, `q=`); pin, unpin, remove from the cache, and fetching paths now, each drawing again the page and filter shown. Only what someone installed through it is listed. |
| Requests | Proxies, to those shown its upstream: its last 100 requests to the upstream since the server started, and what came of each. |
| Settings | Repository admins (others read what they may at `/r/<name>/settings`, off): the settings in sections by kind, listed beside them: Basics (description, who can read it, its own address, which server admins change; a change that drops an address says which clients stop working); Who can use it (grants, each Can read, Can upload, Can manage or Can manage, not delete for good, a role changed or removed at once with Undo, Give access…, everyone who has access and why, trusted publishing; server admins also webhooks); Upstream (a mirror's or proxy's address, the password for it, set or removed at once, the upstream's signing keys, whether readers see it); What to copy and Schedule (mirrors; the schedule saved at once, with its next runs); Freshness, Cooldown (a proxy of npm, PyPI, Cargo, Go or Maven) and Offline (proxies); Checks before publishing (hosted: the secret scan and what a secret found does, the server's hooks that check each upload and what a failing one does, how long a held upload waits, how many are held now, and Scan for secrets); After publishing (hosted: the hooks told of each new version); Names and replacing (hosted: keeping proxies from fetching names published here and Claim a name…, new names only admins may publish, who may replace a version's file, an OCI repository's tags that never move; names only where the format has them); Members (groups, and where uploads through it go); Keeping versions (how many and for how long, with how many versions would go now, and more cleanup rules); Quota (hosted: server admins set it, others see it); Signing; Advanced (the format's own, Republish, Badges); Copy or delete (server admins). Cooldown, the checks, the hooks and the names are shown to the repository's admins alone. Save changes sends only what changed, and once saved the page's head shows the new description and who can read it; a value refused is said under its field; leaving with changes asks first. |

## The API

The JSON API is under `/api/v1` on the management listener. The CLI
uses nothing else, and every change the console makes goes through the
same handlers, with the same rights and plans; a few of the console's
views (a repository's Activity for its writers, storage use) are its
own. `GET /api/v1/openapi.json` describes every route, its parameters
and its replies (OpenAPI 3.1).

Authentication: `Authorization: Bearer <token>`, or Basic with a user
name and its password or a token. A user who signs in in two steps or
at a directory sends a token: their password is refused there ([What
works where](sign-in.md#what-works-where)). Without either, a request
is anonymous (it may read public repositories, not internal ones).

```sh
curl -H 'Authorization: Bearer <token>' https://pkg.example.org:8090/api/v1/repos
curl -u token:<token> https://pkg.example.org:8090/api/v1/repos/ppa/versions
```

Calls that change a repository's tree (operations, remove, rollback,
promote, cleanup) return a plan: what would change, its `warnings`
(links it leaves pointing at nothing) and a plan id. Add `?apply=1` to
apply at once, or `POST /api/v1/plans/<id>/apply` later.

The main routes:

| Route | What |
| --- | --- |
| `GET /api/v1/status` | Server version and who you are. |
| `GET /api/v1/formats` | Every format: kinds, settings per kind, operations. |
| `GET, POST /api/v1/repos` | Repositories you may read; create one (`{name, format, kind, storage, settings}`, `settings.visibility` among them). A repository says its own `visibility`, and a group as it is read `effective_visibility`. |
| `GET, PATCH, DELETE /api/v1/repos/<repo>` | One repository; change settings (`{settings: {...}}`, `{"settings": {"visibility": "internal"}}` too; a member's admin may take it out of a group, see groups above); delete. |
| `GET /api/v1/repos/<repo>/versions`, `.../versions/<n>` | Versions, each with its `origin`; a CI deploy's `provenance` to a caller who logged in (trusted publishing). |
| `GET /api/v1/repos/<repo>/diff?from=&to=` | What changed. |
| `GET /api/v1/repos/<repo>/tree?path=&version=&served=1` | A directory of a version. |
| `GET /api/v1/repos/<repo>/packages?q=`, `GET /api/v1/search?q=&repo=&format=&kind=` | Packages (search: in the repositories you may read, narrowed to one repository, format or kind; what a group you read finds through its members is answered as the group's, `repo` the group: what a member you may not read has, what a member pinned at a label has there, and with `kind=group` or `repo=<group>` what every member has). |
| `POST /api/v1/repos/<repo>/upload` | An upload: the file as the body (`?filename=`), or a multipart form whose file fields are one upload; the query (or the form's other fields) holds the format's upload parameters, and `sha256`, what each file must be ([Checksums](files.md#checksums)). |
| `POST /api/v1/repos/<repo>/ops/<op>` | A format operation; the body holds its parameters. |
| `POST /api/v1/repos/<repo>/remove` | Remove paths (`{paths}`). |
| `POST /api/v1/repos/<repo>/rollback` | `{version}`. |
| `POST /api/v1/repos/<repo>/promote` | Copy `{from, version, paths}` into this repository; from a deb mirror `{from, dist, packages, components, architectures, into, component, replace}`. |
| `GET, POST /api/v1/repos/<repo>/labels`, `PATCH, DELETE .../labels/<label>` | The labels (`{name, version, note, created, protected, kind}`); label a version (`{name, version, note, force, rolling}`); protect or unprotect a label (`{protected}`, repository admins); remove a label. A protected label's move or removal is refused (409), and so is a move `label_path` does not allow, and the removal of a label a group pins its member at (naming the groups). |
| `GET /api/v1/repos/<repo>/export?version=` | A version as a tar with its `toc.json` ([Offline export](#offline-export)). |
| `GET /api/v1/repos/<repo>/state` | Its signed state ([Signed state](#signed-state)). |
| `GET /api/v1/blobs/<sha256>` | Where and when a file appeared, in the repositories you may read (`{sha256, seen: [{repo, format, path, version, added, current, versions, labels}]}`). |
| `GET /api/v1/contents?path=&repo=&dist=&arch=` | Which deb packages hold a file (a glob too), in the repositories you may read (`{path, results: [{repo, dist, component, arch, package, version, path}], more, unsearched}`; [Files of packages](deb.md#files-of-packages)). |
| `POST /api/v1/repos/<repo>/republish` | Publish the current state again (and let the server's republishes of it run again, if the server stopped during them three times). |
| `POST /api/v1/repos/<repo>/sync`, `POST .../import` | Start a job; the reply names it (`{job}`). |
| `GET /api/v1/jobs`, `.../repos/<repo>/jobs`, `.../jobs/<id>`, `.../jobs/<id>/log`, `POST .../jobs/<id>/cancel` | Jobs (a job with its log's end; `/log` the whole log). A job of a repository the caller may not read is answered as an id of no job. |
| `GET, PUT /api/v1/repos/<repo>/grants`, `DELETE .../grants/<subject>` | Rights. |
| `GET, PUT, DELETE /api/v1/repos/<repo>/secrets` | A proxy's upstream secrets (repository admins): listed without their values; set (`{kind: basic\|bearer, user, secret, origin}`, the origin its upstream's unless given); removed (`?origin=`). |
| `GET, POST /api/v1/tokens`, `DELETE /api/v1/tokens/<id>` | Tokens; made with `{name, repos?, role?, expires_days?, kind?, destroy?}`, `kind` `master` for a master token ([Tokens](sign-in.md#tokens)). |
| `POST /api/v1/tokens/host` | A host's token, `{host, expires_days?}`, sent with a master token alone ([Master and host tokens](sign-in.md#master-and-host-tokens)). |
| `POST /api/v1/login` | A login token for `{user, password, code?, name?, admin?, destroy?}`, with no other credential; `code` the second step of a user who signs in in two steps (401 `second_factor` without it, 403 `second_factor_setup` for a user who must turn it on first); `destroy` makes one that may delete for good, for a day. |
| `POST /api/v1/device`, `POST .../device/token` | A device's login by a code approved in the console ([Device login](sign-in.md#device-login)). |
| `GET /api/v1/me/two-step`, `POST, DELETE .../me/totp`, `POST .../me/totp/confirm`, `POST .../me/recovery-codes`, `POST .../me/keys/options`, `POST .../me/keys`, `PATCH, DELETE .../me/keys/<id>` | One's own two-step sign-in, from a console session only ([Two-step sign-in](sign-in.md#two-step-sign-in)). |
| `GET, DELETE /api/v1/me/sessions`, `DELETE .../me/sessions/<id>`, `DELETE .../users/<user>/sessions` | Console sessions: one's own listed and ended; all of a user's ended (server admins). |
| `DELETE /api/v1/users/<user>/two-step`, `GET /api/v1/settings/two-factor-preview?value=` | A user's two-step sign-in turned off; who a `two_factor` value would ask to turn it on (server admins). |
| `GET /api/v1/access-review?repo=`, `GET, POST /api/v1/users/<user>/offboard`, `GET /api/v1/settings/token-idle-preview?days=` | Who and what reaches the repositories (server admins: all; a repository's admins: theirs); what locking a user out does, and doing it; the tokens `token_idle_days` would delete (server admins) ([Taking care of tokens](sign-in.md#taking-care-of-tokens)). |
| `GET /api/v1/repos/<repo>/usage`, `POST .../usage/measure` | What a repository holds and its quota; measured now (its admins) ([Quotas](#quotas)). |
| `GET /api/v1/repos/<repo>/key` | The public key the repository signs with. |
| `GET /api/v1/repos/<repo>/status`, `.../downloads`, `.../cache`, `.../badge-token` | State, downloads, a proxy's cache, the badge token. |
| `GET, POST /api/v1/teams`, `GET, DELETE .../teams/<team>`, `PUT, DELETE .../teams/<team>/members/<user>`, `PUT, DELETE .../teams/<team>/admins/<user>` | Teams: listed (all to server admins, their own to others), made with `{name, admin?}` and deleted by server admins; read with what they reach, and their members added, taken out, made admins and members again, by server admins and the team's admins. |
| `GET, POST /api/v1/signin`, `GET, PATCH, DELETE .../signin/<name>`, `GET, PUT .../signin/<name>/groups` | Sign-in integrations (server admins): listed, added (`{name, kind, config, secret, auto_signup, allow_http, enabled}`), changed (`config` merged into its own), removed; never their secret, only `secret_set`. Their group rules, a list of `{pattern, team, role}`. |
| `GET /api/v1/me/identities`, `DELETE .../me/identities/<id>`, `GET /api/v1/users/<user>/identities`, `DELETE .../users/<user>/identities/<id>` | Linked accounts: yours (unlinked while you keep another way to sign in), a user's (server admins). |
| `/api/v1/users`, `/keys`, `/listeners`, `/storages`, `/settings`, `/gc`, `/cleanup`, `/audit` | Server administration. |

Uploads through the API go to the management listener; package
clients upload to the repository's own address (see each format's
page). For example, a Debian package and a source package through the
API:

```sh
curl -u token:<token> --data-binary @hello_1.0_amd64.deb \
  'https://pkg.example.org:8090/api/v1/repos/ppa/upload?dists=noble&filename=hello_1.0_amd64.deb'
curl -u token:<token> -F file=@hello_1.0-1.dsc -F file=@hello_1.0.orig.tar.gz \
  -F file=@hello_1.0-1.debian.tar.xz 'https://pkg.example.org:8090/api/v1/repos/ppa/upload?dists=noble'
```

### The credential in use

`GET /api/v1/me` says what a request is made with, whatever it is: a
console session (`kind` `session`), a password (`password`), or a token
of a user (`user`), of a login (`login`), one a trust rule gave a CI job
for its user (`trust`), a host's (`host`), a repository's (`repo`) or a
trust rule's of no user (`publisher`). With it come its user (null for
a repository's token and a publisher token), the token's `id` and
`name`, the trust `rule` or the `repo` it stands for, the most it may
do (`role`), the repositories it is limited to (`repos`), when it ends
(`expires`) and whether it may destroy (`destroy`); never its secret.

`DELETE /api/v1/me/token` deletes the token the request is made with,
of any kind, audited as that kind's deletes are (`token delete`,
`repo token revoke`, and `trust token delete` for a publisher token);
the token works no more. A session or a password is no token: 400.

```sh
curl -H "Authorization: Bearer $TOKEN" https://pkg.example.org:8090/api/v1/me
curl -X DELETE -H "Authorization: Bearer $TOKEN" https://pkg.example.org:8090/api/v1/me/token
```

### Presets

`GET /api/v1/presets` lists the upstreams a mirror or a proxy may be
made of, each with its `name`, `title`, `format`, `kind` and the
`settings` it fills: Debian, Debian security, Ubuntu and Ubuntu ports
(deb mirrors), Alpine (an apk mirror of latest-stable), and the proxies
of pypi.org, registry.npmjs.org, crates.io, Docker Hub, Maven Central
and proxy.golang.org. RubyGems and NuGet repositories are hosted ones
alone: they have no preset. `POST /api/v1/repos` with `preset` takes
from it what it is not sent: its name, format and kind, and each
setting not given (those given win); a format or a kind that is not the
preset's is refused. The console's questions for a new repository offer
the same ones.

```sh
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"preset": "debian", "name": "debian-amd64", "settings": {"dists": ["trixie"]}}' \
  https://pkg.example.org:8090/api/v1/repos
```

### Lists changed whole

A group's `members`, `reserve`, `block` and `release` are each sent
whole. `PATCH /api/v1/repos/<group>` takes, with the list changed, the
one it was changed from (`expect_members`, `expect_reserve`,
`expect_block`, `expect_release`): when another change came first and
the stored list is not that one, nothing is changed and the answer is
409, naming the field and giving the list as it is now (`current`, as
the caller is shown it), to be changed again from there.

```json
{"settings": {"members": ["team-npm", "npmjs"]}, "expect_members": ["team-npm", "old", "npmjs"]}
```

### Branding

Server › Branding sets how the server presents itself: its name
(`brand_name`, at most 40 characters: in the console's top bar and its
pages' titles, and on a public repository's page and a host page that
has no title of its own), its accent colour (`brand_accent`: blue, the
default, teal, green, purple, magenta, orange, brown or graphite, each
a light and a dark shade that read clearly as buttons and links) and a
logo shown in place of the square beside the name: an SVG (without a
document type) or a PNG of at most 64 KiB, set by server admins with
`PUT /api/v1/settings/logo` (the file as the body) and removed with
`DELETE` there, audited by its version, kind and size. Anyone reads the
logo at `/ui/logo` of the console and at `/.well-known/pkgpod/logo` of
every serving host (pkgpod's own square where none is set), as an image
whose scripts never run. Back to pkgpod's own clears all three. The
name and the accent are settings as the others are (`pkgpod settings
set --brand-name ... --brand-accent ...`); a dump carries all three.
Directory listings below a repository's root keep pkgpod's colours.

A link to a page anyone may see (a public repository's page here or in
the console, a public package's, a host page) says, where it is pasted,
what it links to: its title, a line about it and its address (Open
Graph; no image). A host page's names no repository.

### The settings described

`GET /api/v1/settings/schema` describes each server setting
`/api/v1/settings` shows and sets, for a client that builds its options
from the server: its `name`, `kind` (`count`, `flag`, `text` or
`items`), what it is (`help`), its `default`, a count's `max` and what
its 0 means (`zero`), a text's `choices` where they are a few words,
and why it is going away (`deprecated`). No credentials are needed: it
describes the build, not the server's values.

### Uploads run dry

An upload with `dry_run=1` (in the query, or a field of a form) runs
as the upload up to its commit and commits nothing: its format reads
its files (their names and rules), then what a commit refuses
(`publish_rules`, immutable tags, a version's file replaced, the
quota) and the built-in secret scanner. No hook of the repository's
(`hooks_before`) is called, and nothing is recorded. It is taken at
`POST /api/v1/repos/<repo>/upload` and at a PUT of a file to the
repository's address; a format's own write (npm publish, twine) does
not take it (400). The answer is 200 whatever it would do: the
repository, `would` (`publish`, `hold` for review with its `message`,
`nothing`, or `refuse`), what each file was read as (`path`, `name`,
`version`, `extra`: a deb's dist, component and architecture), and,
where it would be refused, the `status`, `code` and `error` the upload
would get. Wanting the rights to upload is answered as it is (401,
403).

```sh
curl -u token:$TOKEN -T hello_1.0.0_amd64.deb \
  'https://pkg.example.org/ppa/upload/?dists=noble&dry_run=1'
```

### Whether an address reaches a repository

`POST /api/v1/repos/<repo>/addresses/check` (its admins) checks each
of the repository's addresses (`urls`): what its name resolves to
(`dns`), whether TLS is right for an https one (`tls`), and whether a
request to it reaches this repository on this server (`reaches`): the
server keeps a one-time token and asks for
`<address>.pkgpod-check/<token>` through its own egress, which it
answers for that token alone. Each has a `reason` in a line: "it
reaches this repository here", "the name points elsewhere", "TLS: the
certificate is for another name", "no answer in 5 s", or "pkgpod's
egress rules refuse it" (the address is internal and `upstream_allow`
does not name it). Each address is waited for 5 seconds, the whole
check 30; a second check of a repository while one runs is 409.

## The CLI

`pkgpod` is the server and its client. As a client it talks to the
management listener's API: `--url` (or `PKGPOD_URL`), else the saved
login, else port 8090 of the loopback address over http; `--token` (or `PKGPOD_TOKEN`),
else the saved login's token when the URL is the saved login's server
(another server gets none), else in a CI job with an identity its OIDC
token, exchanged ([Trusted publishing](#trusted-publishing-ci)).
`pkgpod <command> --help` describes every command.

Output is for a person by default, a pipe or not. `--json` prints JSON
instead, from every command: the API's answer, or what was done
(`{"deleted": "ppa"}`); a login's says who logged in, never the token.
`-q` (`--quiet`) prints less: a list a name or id a line (`pkgpod repo
list -q`), a plan with `--plan` its id alone, any other command nothing
when it succeeds but a token or link it makes. With both, `--json`
wins. Warnings (a plan's, an upload's, a user left with no way to sign
in) go to stderr whatever the mode, so `-q` hides only the normal
output and `--json` leaves standard output JSON alone; with `-q`, an
upload held for review says so on stderr too.

What deletes something or cannot be undone asks first on the terminal
(`-y` goes ahead without asking), as plans do. Where no one can
answer, standard input not a terminal or `--no-input` given
(`PKGPOD_NO_INPUT=1`), nothing is asked and nothing of that is done: the
command exits 2 with a line saying what to add (`-y`, or `pkgpod apply
<plan>`), and a password or a code it would ask for names
`--password-stdin` or `PKGPOD_OTP` instead. Exit codes: 0 done, 1 any
other failure, 2 a usage error, an invalid request or an answer needed,
3 a conflict (plan again), 4 not found, 7 not allowed.

```sh
pkgpod login --url https://pkg.example.org:8090 -u admin --admin   # asks for the password
pkgpod login --url https://pkg.example.org:8090                    # asks for a token made in the console
```

`login -u` makes a write token for you and saves it, with the URL, in
`$XDG_CONFIG_HOME/pkgpod/client.json` (`~/.config/pkgpod/client.json`).
With `--admin` the token is of role admin, as an admin's commands
need: a server admin's administers the server (users, keys, listeners,
settings), a repository admin's the settings and grants of its
repositories; without it the token writes at most. Either lasts 90 days
(`pkgpod token list` shows it, of kind `login`); log in again then.
A login token is made only with your password (the API's `login`
field, which a token may not send). For an account that signs in in two
steps, `login` then asks for the code from its authenticator app (or a
recovery code); with `--password-stdin` the code comes from
`PKGPOD_OTP`. The token is named `cli <host name>`. Without `-u`,
`login` asks for a token made in the console (My account, Tokens),
checks it with the server and saves it; `--device` has someone signed
in to the console approve a code instead, and `--destroy` (with `-u`
and `--admin`) makes a login token that may delete for good, for a day ([The pkgpod
command](sign-in.md#the-pkgpod-command)).
`pkgpod status` shows the server's version and who you are.
`pkgpod whoami` says what the credential in use stands for, as `GET
/api/v1/me` tells it ([The credential in use](#the-credential-in-use)):
its user (or the repository or trust rule), the token's id, kind and
role, the repositories it is limited to, when it ends, whether it may
destroy, the server, and where the credential came from (`--token`,
`PKGPOD_TOKEN`, the saved login, the CI's OIDC token). `pkgpod logout`
deletes the token in use on the server (`DELETE /api/v1/me/token`) and
removes the saved one from `client.json`, keeping the server's address;
a token the server knows no more (expired, deleted) is removed all the
same, and the command still succeeds. With `PKGPOD_TOKEN` (or
`--token`), that token is deleted on the server and nothing saved is
touched: unset the variable then, as the command reminds you.
`pkgpod doctor` says what is wrong between you and the server (it
answers, its TLS, the CLI's version and the server's, your token's
expiry, the two clocks' difference) and, to a server admin, what is
wrong with the server, each finding with the command that fixes it
([Doctor](../operations.md#doctor)).

Commands name a thing, then what to do with it: `list`, `show`,
`create`, `set` (create or change), `delete`; `add` and `remove` put
something in a list or take it out (a team's members). Actions on a
repository's content are verbs of their own (`upload`, `ls`, `rm`,
`promote`, `rollback`, `sync`), and so are reports (`status`,
`versions`, `downloads`, `contents`, `search`). A duration (`--expires`)
is minutes, hours or days, `90m`, `12h`, `30d`; a number alone is days.

| Command | What |
| --- | --- |
| `repo list`, `repo show <name>` | Repositories you may read; one with its visibility (a group's as it is read too) and settings. |
| `repo create <name> --format <format> -k <kind> -s key=value ...` | Make a repository (server admins); `--storage` picks a storage; `--preset <preset>` a mirror or proxy of a known upstream, its format, kind and settings (`-s` settings win). |
| `repo preset list` | The presets: name, format, kind, what each fetches from. |
| `repo set <name> key=value ...` | Change settings (`--release`: a group keeps none of the names of the members taken out). Names taken out of a group's `release` are named and asked about first (`-y`). |
| `repo member list\|add\|remove\|move <group> ...` | A group's members one at a time ([Members one at a time](#members-one-at-a-time)). |
| `repo delete <name>` | Delete it with all its versions and its jobs (`--remove-tree`: a mirror's received files too; `--release`: the groups that list it keep none of the names it held). |
| `repo republish <name>`, `repo packages <name> [query]`, `repo formats` | Publish again; list packages; every format's kinds, settings by kind and operations. |
| `repo scan <name>` | Scan every version it keeps for secrets, changing nothing (repository admins; `--wait`: print the log, which ends with the `pkgpod redaction create` commands for what it found). |
| `repo secret list\|set\|delete <name>` | A proxy's upstream secrets (repository admins); `set` asks for the password or token, or reads it with `--secret-stdin`. |
| `repo token list\|create\|delete <name>` | Tokens that read one repository alone ([Repository tokens](supply-chain.md#repository-tokens)). |
| `repo usage <name>` | What a hosted repository holds, and its quota ([Quotas](#quotas)). |
| `repo address check <name>` | Whether each of its addresses (`urls`) reaches it here, a line each with why; exit 1 where one does not (its admins). |
| `repo setup <name>` | The line that sets a machine up to install from it ([Setting a machine up](#setting-a-machine-up)). |
| `upload <repo> <files>... -s key=value` | Upload; several files go in one version, each sent with its sha256, which the server checks ([Checksums](files.md#checksums)); files: `--if-absent`, `--if-match` ([Conditional uploads](files.md#conditional-uploads)); `--dry-run` uploads nothing ([Dry runs](#dry-runs)). |
| `op <repo> <op> key=value ...` | A format operation (lists comma-separated); shows the plan first. |
| `rm <repo> <paths>...` | Remove paths of the state tree (as `ls` shows them). |
| `ls <repo> [path]` | A directory (`-v` a version, `--served` the client tree). |
| `history list\|rm <repo> <path>` | The versions a files repository keeps of a file; delete one ([File versions](files.md#file-versions)). |
| `versions`, `diff`, `rollback` | History (see above). |
| `label list\|set\|delete\|protect\|unprotect <repo>` | Labels (see above); `protect`, `unprotect`: repository admins. |
| `export <repo>[@<version>] -o <file>` | A version as a tar to serve elsewhere ([Offline export](#offline-export)). |
| `verify-state <repo> --key <file>` | Check its signed state ([Signed state](#signed-state)). |
| `promote <from> <to> <paths>...` | Copy paths of one repository into another of the same format (`-v` a version); from a deb mirror, packages of one dist (`--dist`). |
| `search <query> [-r repo]` | Packages by name. |
| `apply <plan>` | Apply a plan shown earlier. |
| `sync`, `import`, `job list\|show\|cancel` | Jobs (see above); `job log`: the server's own log (server admins). |
| `cleanup [repo]`, `downloads`, `status` | Cleanup rules, statistics. |
| `cache list\|pin\|unpin\|evict\|prefetch\|forget-lists <repo>` | A proxy's cache. |
| `badge show\|create\|delete <repo>` | A private repository's badge token. |
| `state list\|set <repo>`, `redaction list\|create\|delete <repo>`, `name claim\|release <repo>`, `held list\|show\|release\|reject <repo>` | Supply chain ([Supply chain](supply-chain.md)). |
| `user`, `team`, `grant`, `token`, `access review` | People and rights; who and what reaches a repository ([Signing in and tokens](sign-in.md)). |
| `signin`, `trust`, `webhook`, `hook`, `host` | Sign-in integrations and their group rules, trust rules, webhooks, hooks, host pages (server admins; [Sign-in](../operations.md#sign-in)). |
| `key`, `listener`, `storage`, `settings show\|set`, `gc` | Server administration (server admins). |
| `doctor` | What is wrong, with what fixes each; nothing is fixed (`--strict`: warnings exit 1 too). |
| `whoami`, `logout` | The credential in use, and where it came from; delete it on the server and forget the saved one. |
| `completion bash\|zsh\|fish` | The shell's completion script ([Shell completion](#shell-completion)). |
| `audit [--repo <repo>]` | The audit log, filtered, a page at a time ([The audit log](#the-audit-log)). |
| `credential install\|uninstall docker\|cargo` | Make docker or cargo ask pkgpod for this server's credentials ([Credential helpers](#credential-helpers)); `credential docker` and `credential cargo` are what they run. |
| `admin reset-password`, `admin unlock`, `admin reset-2fa`, `admin token`, `admin backup`, `admin restore`, `admin export`, `admin import`, `admin check`, `admin doctor` | Work on the database directly, without the server's API (on the server, `-c` its configuration; [Emergency exits](../operations.md#emergency-exits)). |

### Shell completion

`pkgpod completion bash|zsh|fish` prints the shell's completion script
for every command and option; no server is asked. The Debian package
installs all three where the shells look for them. Otherwise:

```sh
pkgpod completion bash > ~/.local/share/bash-completion/completions/pkgpod
pkgpod completion zsh > ~/.zfunc/_pkgpod    # with fpath+=(~/.zfunc) before compinit in ~/.zshrc
pkgpod completion fish > ~/.config/fish/completions/pkgpod.fish
```

### Members one at a time

`pkgpod repo member list <group>` lists a group's members in the order
it reads them (and how many it lists that you may not see).
`add <group> <member> [--at N]` puts one in, last or at place N (1 the
first), `move <group> <member> N` moves one, `remove <group> <member>`
takes one out (`--release`: the group keeps none of the names it
held). Each change is sent as the whole list with the list it was made
from (`expect_members`), so one made by someone else in between is
refused and nothing is changed: the command says the members changed
meanwhile and exits 3; run it again. A member's own admins may remove
it from a group they may read but do not administer.

```sh
pkgpod repo member add npm-all team-npm --at 1
pkgpod repo member move npm-all npmjs 3
```

### Dry runs

`pkgpod upload <repo> <files>... --dry-run` sends the upload with
`dry_run=1`: the server runs it up to its commit (the format's parse
and name rules, `publish_rules`, what it replaces, the quota, the
secret scanner), commits nothing and calls no hook. Each file's line
says what it was read as (path, name, version, size, whether it
replaces a file) and whether it would go in, be held for review, change
nothing, or be refused, and why. It exits 0 where every one would go in
(held counts), otherwise with the exit code the real upload would get,
saying nothing was uploaded. `--json` prints the server's answers, an
array.

### Setting a machine up

`pkgpod repo setup <repo>` prints the line that sets a machine up to
install from a hosted deb, rpm or apk repository (or a deb mirror
signed again with the server's key, `resign`): its `setup.sh`, piped to
`sh` as root. The address is the repository's first `urls`, or
`--address`; one with neither is written as `<serving address>/<repo>/`
for you to fill in. A private repository's line takes a read token
from `PKGPOD_TOKEN` (`pkgpod repo token create <repo> <name>`).
`--script` prints the script instead, fetched with your credential
where the address is on the server's host or one of the repository's
`urls`.

```sh
pkgpod repo setup ppa
curl -fsSL https://pkg.example.org/ppa/setup.sh | sudo sh
```

### Credential helpers

`pkgpod credential install docker` makes docker ask pkgpod for this
server's credentials: it adds `credHelpers` entries naming `pkgpod` to
`~/.docker/config.json` (`$DOCKER_CONFIG/config.json`) for the
server's address and every OCI repository's (`--repo <repo>`: that
one's), keeping what the file holds, and makes `docker-credential-pkgpod`,
a link to pkgpod, in `~/.local/bin` where that is on `PATH`, else next
to pkgpod. Docker then gets the token pkgpod has (`PKGPOD_TOKEN`, the
saved login) for those addresses alone, as user `token`; `docker
login` to one keeps the token it is given (or logs in with the user's
password for a login token) as the saved login, `docker logout`
forgets it here (it still works on the server: `pkgpod logout`
deletes it there). `pkgpod credential install cargo` sets
`credential-provider` in `~/.cargo/config.toml` (`$CARGO_HOME`) for
each cargo repository (`--repo <repo>`: one), its `[registries.<repo>]`
table made with its index where the repository has `urls`; cargo then
asks pkgpod for the token of those registries (`cargo login --registry
<repo>` and `cargo logout` keep and forget the saved one). A file set
up in a shape pkgpod does not edit (dotted keys, an inline table) is
left as it is, and the lines to put there are printed. `pkgpod
credential uninstall docker|cargo` takes out what names pkgpod and
leaves the rest. No OS keyring is used: the token is where pkgpod
keeps it.

```sh
pkgpod credential install docker
pkgpod credential install cargo --repo crates
```

### The audit log

`pkgpod audit` reads the audit log, newest first: the server's (server
admins), with each row's client address (`ADDRESS`, where the server
knows it: behind `trusted_proxies`), or with `--repo <repo>` one
repository's, as its admins are shown it (a server admin gets that
repository's rows with their addresses). Filters: `--who` (an actor as
written: a user, `trust:<rule>`, `host`), `--kind` (what a row is done
to: `repo`, `user`, `team`, `host`, `webhook`, `hook`, `trust`,
`listener`, `key`, `storage`, `share`, `signin`, `server`), `--target`
(a part of it), `--since` and `--until` (RFC 3339, or a day in UTC,
`--until` a day taking it whole), `--limit` (rows a page, 100 unless
told, 500 at most). A page ends with the option that reads the next
one (`--older <id>`); `--all` reads every page, up to 10000 rows.
`--json` prints `{rows, next}`, `-q` the rows' ids.

```sh
pkgpod audit --who alice --since 2026-12-01
pkgpod audit --repo ppa --kind repo --limit 20 --older 1234
```

The console's Server › Audit log (`/admin/server/audit`, server
admins) shows every row with its client address; Activity › Audit log
(`/activity/audit`) shows a repository's admins the rows of those they
administer, as their Activity tabs show them, without addresses. Both
filter by who, what kind (server admins), repository, target and days
(From, To: days of the server's time zone, as the times shown, where
the API's are UTC's; one picked is sent at once, one typed by Enter or
Show), by the API's names in the address (`who=`, `kind=`, `repo=`,
`target=`, `since=`, `until=`), a hundred rows a page: Older
(`before=` a row) and Newer (`after=` one). A time is short, its exact
UTC time on hover; ▸ opens a row's detail. Export these rows (CSV)
(`.csv` after the page's path) gives every row filtered, the newest
50,000 at most, times in the server's time zone with its offset; a
file cut there says so in its last line and in its name
(`audit-<day>-cut-at-50000-rows.csv`).
Under the rows, server admins set how long rows are kept (`audit_days`;
0 keeps all), which the daily check prunes once it finds their chain
whole; the newest row always stays.

## Formats

| Format | Id | Kinds | Page |
| --- | --- | --- | --- |
| Debian (apt) | `deb` | hosted, mirror | [deb](deb.md) |
| RPM (dnf, yum) | `rpm` | hosted, mirror | [rpm](rpm.md) |
| Alpine (apk) | `apk` | hosted, mirror | [apk](apk.md) |
| Arch (pacman) | `arch` | hosted, mirror | [arch](arch.md) |
| ipk (opkg) | `ipk` | hosted | [ipk](ipk.md) |
| Files | `files` | hosted, mirror, group, proxy | [files](files.md) |
| OCI images | `oci` | hosted, group, proxy | [oci](oci.md) |
| Helm | `helm` | hosted | [helm](helm.md) |
| Conda | `conda` | hosted | [conda](conda.md) |
| CRAN (R) | `cran` | hosted | [cran](cran.md) |
| Python (PyPI) | `pypi` | hosted, group, proxy | [pypi](pypi.md) |
| npm | `npm` | hosted, group, proxy | [npm](npm.md) |
| Cargo | `cargo` | hosted, group, proxy | [cargo](cargo.md) |
| Go | `go` | hosted, group, proxy | [go](go.md) |
| Maven | `maven` | hosted, group, proxy | [maven](maven.md) |
| RubyGems | `gems` | hosted | [gems](gems.md) |
| NuGet | `nuget` | hosted | [nuget](nuget.md) |
| Composer | `composer` | hosted | [composer](composer.md) |
| Pub (Dart) | `pub` | hosted | [pub](pub.md) |
| Terraform/OpenTofu | `terraform` | hosted | [terraform](terraform.md) |
| Ansible Galaxy | `galaxy` | hosted | [galaxy](galaxy.md) |
| Conan | `conan` | hosted | [conan](conan.md) |
| Swift | `swift` | hosted | [swift](swift.md) |

What the checks before publishing, states, cooldowns and package names
do in each format, and how clients see a held upload: [Supply
chain](supply-chain.md).
