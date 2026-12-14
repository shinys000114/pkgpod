# Changes

## Unreleased (to be 0.1.0)

The first release. From it on, data one release writes is opened by the
next (schema steps are only appended), and configuration keeps its
meaning. Data of the development builds before it is refused (their
schema was one baseline, edited in place); it moves with `pkgpod admin
export`, run by the build that made it, and `pkgpod admin import`.

Coming from a development build, these change what people, clients and
scripts see (each is described below):

- Admins log in again with `pkgpod login --admin`: the token a plain
  `pkgpod login` saves writes at most, and only a token of role admin
  does an admin's work, of the server or of a repository's settings
  and grants. Console sessions are as they were.
- A token of an older shape is refused: a token is `pkgpod_` and 36
  base62 characters, the last six a checksum. Make such CI and client
  tokens anew; `admin import` takes in those a dump made with
  `--tokens` carries, which then work as before.
- Webhook receivers check the new signature: `X-Pkgpod-Signature-256`
  is the HMAC of `<X-Pkgpod-Timestamp>.<body>`, no longer of the body
  alone, and a delivery says when it was sent.
- The API's errors, and the console's JSON ones, are one envelope,
  `{"error", "code", "class", "id", "field"}` (`error` is still the
  sentence); a body with a top-level field the API does not know is
  refused (422), and an anonymous write to a repository the caller may
  read is 401, not 403.
- A caller who has not logged in no longer sees who made a version or
  started a job, nor an import's or a republish's summary and log.
- A group that lists a proxy before a hosted or mirror member is
  refused (400), not reordered; a name a hosted member has held no
  longer comes from a proxy member.
- Each storage holds its mark, `.pkgpod-storage`: one without it (a
  storage an import took over in place) is offline, its repositories
  answering 503, until `pkgpod storage adopt <name>`; meanwhile `admin
  backup` and `admin export` are refused.
- Two limits are on by default: a disk at or past 95% full takes no
  new bytes (uploads and publishes are answered 507, syncs and imports
  do not start; `disk_refuse_percent`), and the serving listeners take
  256 requests at once (`max_requests`), answering one more 503 with
  `Retry-After: 1`. 0 turns either off.
- A job the server stopped under is `stopped`, not `cancelled`, and a
  sync or republish so stopped runs again at the next start.
- `pkgpod login --oidc` and the action ask the CI for a token for the
  server's address, no longer for `pkgpod`: a trust rule made again
  from a dump keeps the audience it had, so give the job `--audience`
  (the action's `audience`) as the rule names it, or make the rule
  again without one, which then takes `console_url` (set it first).
- What cannot be undone is asked first and needs the right to destroy: a
  script that deletes a repository, a user, a team, a key or a file's
  version, rejects a held upload or keeps fewer versions sends the call
  again with `?confirm=<id>` (the CLI takes `-y`), with a token made
  with `--destroy`; deleting a file's version is its repository's
  admins', no longer its writers'. `pkgpod admin password` is `pkgpod
  admin reset-password`.
- Behind a reverse proxy, set `trusted_proxies`: password logins lock
  for 15 minutes after more than ten failures in a row, by user alone
  where the setting does not say who the client is.
- A label shaped like a time (`20261101`, `20261101T000000Z`), which an
  address now reads as a time, is refused, and `admin import` does not
  take in a repository whose dump has one: rename it before the export.
- A deb repository's labelled versions are served without `Valid-Until`
  and signed by its key as it is now, and a hosted one with an address
  has a `Snapshots:` line in its Release files. An HTTP deb mirror
  keeps every index file its Release lists (`indexes=all`), so its next
  sync fetches more; `indexes=packages` is the old behaviour. An rsync
  deb mirror is checked after its passes and may fail while its
  upstream changes under it. A deb mirror's trace is in ftpsync's
  fields.
- The console's `/` is the list of repositories (as `/repos` is),
  with what needs you above it; there is no Overview page.
- An RPM, Arch, Alpine or files mirror has no `lag_alert_hours` (the
  lag watch asks deb mirrors' upstreams alone): naming it is refused.
- A repository's status (`GET /api/v1/repos/<repo>/status`) counts
  `packages` by name, as the console does (one package in 22 files is
  1; a mirror's and a group's are null), and gives what it counted
  before apart as `files` (a mirror's: the pool files its last good
  sync counted). `GET /api/v1/schedules` gives each mirror's last good
  sync's end as `synced`.
- `GET /api/v1/search` finds through groups as the console does: what
  a member has that the caller may not read itself is the group's
  (`repo` the group, the member not named), `kind=group` and
  `repo=<group>` give each member's finds as the group's, and a member
  pinned at a label is searched as of that label.
- `/metrics`' `pkgpod_repository_packages` counts package names, as a
  status does, and none for a mirror or a group;
  `pkgpod_repository_files` counts the files. A sync job's tree figures
  (`measure.tree_*`, the mirror's `synced.bytes`) come once its tree is
  walked, after the job has ended. Each mirror's console listing is
  read once more after the update, in the background or at its next
  sync.
- A hosted repository checks client uploads for secrets by default
  (`scan_secrets`): an upload with a token or a private key in it is
  held for review and answered 202 (an OCI push by tag 201, so docker
  and helm end well; its tag moves once the change is released). Turn
  it off per repository, or set `scan_verdict` to `warn` or `reject`.
  A zip it cannot read counts as a finding; a scan that runs past its
  600 seconds warns, as a file past its limits does. An OCI push, by
  tag or by digest alone, is scanned with its configs and layers.
- A command hook that exits with 1 rejects the upload whatever JSON it
  prints; after publishing, a hook's JSON counts only when it exits
  with 0 (another exit fails and is tried again). npm is answered 403
  when the checks reject a publish (npm takes a 409 for a race and
  publishes again). Adding, changing or removing a server hook is
  audited with kind `hook`, no longer `webhook`. An HTTP hook needs
  the server's `console_url`, to fetch the files by; without it the
  hook cannot be added and its runs fail.
- Who may upload a package file again under the same name and version
  is the setting `replace` (`never`, `admin`, `write`): admins alone in
  Debian, RPM, Alpine, Arch, Helm and Maven repositories, every writer
  in files repositories. It takes the place of files' `overwrite` and
  Maven's `redeploy` (a dump's `true` is taken in as `write`).
- A hosted repository's names are its own (`protect_names`, on): a
  proxy of the same format no longer fetches a name published here by
  upload, and a name a proxy fetched first is claimed (`pkgpod names
  claim`) before its first upload; OCI proxies count too. `pkgpod
  names release` waits until no version the repository keeps has the
  name.
- Hooks before publishing get an OCI image's configs and layers as
  files named `<manifest path>!sha256:<hex>` (configs were
  `<image>/_blobs/sha256:<hex>`), and a manifest pushed by its digest
  alone is checked too. A blob uploaded that no manifest names is
  served to writers only; readers get 404.
- A proxy of any format with package names sees a name upstream when
  it serves one of its files by path (a Maven jar, an OCI manifest by
  digest), so a hosted repository claims it before its first upload.
- Imports (`pkgpod import`, the console's Import) follow `replace` and
  `publish_rules` as the user who starts them: a writer's import that
  replaces a package file only admins may replace, brings in a name
  `publish_rules` give to admins, or moves an OCI immutable tag, fails
  naming it.
- CLI commands follow one rule, a singular noun and then `list`,
  `show`, `create`, `set` or `delete` (`add` and `remove` for a place
  in a list), and the old names are gone: `user add` is `user create`,
  `jobs` is `job list`, `logs` is `job log`, `labels` and `unlabel` are
  `label list` and `label delete`, `hooks` is `hook`, `redact` is
  `redaction create` (the help lists them all). `--expires` takes a
  duration (`90m`, `12h`, `30d`; a number alone is days) where
  `--expires-days` and `trust --minutes` were. A command that deletes
  or cannot be undone, a plan included, does nothing without a
  terminal unless given `-y`, and exits 2 (a plan exited 0).
- `GET /api/v1/audit` answers `{"rows", "next"}`, newest first, 100
  rows unless `limit` says otherwise.
- The CLI's warnings (a plan's links left pointing at nothing, an
  upload's, a user left with no way to sign in) go to stderr in every
  mode: `-q` hides only the normal output, `--json` prints JSON alone,
  and a script that looked for `warning:` on stdout reads stderr.

Formats:

- **Debian**: hosted repositories with signed indexes for every version
  (including `binary-all` for architecture-independent packages, and
  `by-hash` by SHA256 and SHA512), source packages, other files beside
  the archive (a README, a keyring), imports of existing apt
  repositories (binaries and sources, from a URL or a directory on the
  server; a dist made takes the source's Suite, Codename, Origin and
  Label, and has no Origin or Label the source has not, so that apt
  takes its Release as it took the source's; a dist's `origin` or
  `label` `none` leaves the field out);
  mirrors over HTTP (the dists named, signature checked) or
  rsync, optionally re-signed with your key, packages promoted from
  them (an index a promote or an import cannot read is named by its
  path in the mirror or the source, never where the server keeps it).
  Uploads are held to dpkg's rules for `Package`, `Version` and
  `Architecture` (a refusal names the field and the rule); copy, move
  and promote check the target dist's architectures as uploads do, and
  `dist-set` refuses architectures that would leave packages of the
  dist in no index (naming those packages) unless the same change
  drops their component; the text that goes into a signed Release
  (`dist-set`'s suite, codename, origin, label and description, the
  origin and label settings) may hold no control characters. An HTTP
  mirror refuses an upstream Release older by its `Date` than the one
  it serves unless `allow_older` is set, and accepts pool files
  upstream does not serve as missing only when `ignore_missing` names
  them. It checks each index against its Release's SHA256 and, when
  listed, SHA512 and serves it by-hash under each, as apt asks by the
  strongest; a Release whose SHA512 table is malformed or gives a file
  another size than its SHA256 one, or whose InRelease and Release
  differ in either, is refused (imports read Release files the same
  way). An archive whose Release and package lists give SHA512 alone
  (Ubuntu's newest releases) is mirrored, over HTTP or rsync, and
  imported, each file checked by its SHA512. It keeps every index file
  the Release lists for the components and architectures chosen
  (`indexes=all`, the default: translations,
  Contents, dep11, cnf, pdiffs with the patches their Index lists,
  component Release files, the debian-installer ones with `udebs`);
  `indexes=packages` keeps the package lists alone. The usage guide
  says how to run the Debian installer from a mirror. An rsync mirror
  is checked after its two passes (the signature against `keyring`,
  which rsync mirrors now take; the index files against their Release;
  the pool files received against the indexes) and the upstream's
  Release files read again; while a check fails or they changed, the
  index pass runs again, at most twice. Then a check that fails fails
  the sync; Release files changed upstream again, and nothing else,
  pass with a warning when the tree as received is what its own
  Release files list (Ubuntu publishes more often than the pass of a
  large tree takes, which failed every such sync). An
  HTTP mirror reads each InRelease again after the switch and runs
  again (at most twice) when it changed (its `Date:` or the files it
  lists; another signature of the same Release is no change). An
  rsync mirror with `prune` off keeps the Release files upstream no
  longer has, and the files a check found wrong that the index pass
  run again did not receive (an index its Release lists that upstream
  no longer ships), left out of the checks and warned of; an upstream
  that has none of the tree's Release files fails the sync, which
  keeps the last good trace. A mirror with
  an address writes ftpsync's trace after a sync that went well:
  `project/trace/<host>` (Date, Date-Started, the upstream's Archive
  serial, Creator, Running on host, Upstream-mirror by its host name
  alone) and `project/trace/_hierarchy` (of the upstream's, only lines
  of four host-like names, at most 32, none of a text over 64 KiB; an
  rsync pass never copies the upstream's files of those names over
  ours).
  A hosted repository with an address (`urls`) has `Snapshots:
  <first address>@@SNAPSHOTID@/` in its Release files, published again
  when its addresses change, for `apt update --snapshot` and deb822
  `Snapshot:` without a client setting (apt 2.8 reads it where the
  Release has an Origin or a Label: one made with urls gets its name
  as origin unless given one, and `repo show` and the doctor warn of
  one with urls where a dist's Release has neither, its own fields or
  the repository's, naming the dists; How to install pins such a dist at
  the time's address). At a snapshot address (a label's,
  a number's, a time's) a version's dist Release files are served
  without `Valid-Until` and signed by the repository's key as it is
  now (both keys during a rotation), and `key.asc` there is that key,
  so a snapshot neither expires nor needs the key it was published
  with; the current address is as published. `pool_layout=digest`,
  chosen when a hosted repository is made (another layout is refused
  later), puts each package one pool directory further, named by its
  sha256, so a package rebuilt under the same name gets a new address.
  A change of a hosted repository (a plan, an upload, a promotion, a
  hotfix, an import, a rollback, a cleanup) checks the `Depends` and
  `Pre-Depends` of the packages of the dists it touches against those
  dists and the ones `deps_from` names (a mirror of Debian, another
  hosted repository; `repo` or `repo/dist`), as apt does (alternatives,
  version relations, `Provides`, `:any` and architecture qualifiers and
  lists). A need it adds, unmet now where no package of that name and
  architecture had it unmet before, is a warning of its plan and its
  upload's answer (20 named, the rest counted) and refuses it with
  `deps_check=block` (`off` checks nothing), but not an import, a
  rollback or a cleanup, nor a change while a `deps_from` dist could not
  be read. What was found is kept with the
  version (`checks.deps` in the versions API: each dist's packages, how
  many needs nothing meets and the first 20). A `deps_from` repository
  is shown only to who may read it: to others the settings and the
  checks count it (`hidden`), and what a change they make is told is
  found without it, while what is kept and what `block` refuses read it
  (a CI publisher's token is refused alike, told no name of it), and
  its indexes are read before the change takes the repository's lock;
  a repository admin who may not read one keeps it
  when saving the settings, and one that names it is refused as for a
  repository not there (`no repository <name>`), stored or not.
  A `.deb`'s files are read from its data.tar as it is uploaded and kept
  beside it in the store (not in the tree); each dist publishes
  `<component>/Contents-<arch>.gz` of them, listed in its Release, for
  apt-file. `pkgpod contents <path>` (`GET /api/v1/contents?path=`,
  `repo`, `dist`, `arch`) says which packages hold a file, or files a
  glob matches, in the deb repositories the caller may read: hosted
  ones by those lists, mirrors by their dists' Contents files (with
  versions from their Packages), at most 200 hits in 20 seconds, four
  searches at once and two for one client, every caller who has not
  logged in being one (another is answered 503 with `Retry-After`), a
  mirror's Contents line past 64 KiB passed over. Packages uploaded
  before have no list until they are read once: before the next upload
  to their repository takes its locks, whatever dist it goes to (a
  republish or a plan applied reads them as it publishes their dist; a
  stored file not of its sha256 is marked damaged, not listed); a copy
  to another storage takes the list along. A data.tar is listed
  up to 8 GiB inflated, an xz one within 128 MiB of memory; a dist's
  Contents files are built again only where their packages changed.
- **Files**: trees uploaded by path, each file with the modification
  time given (`mtime`, whole unix seconds up to the end of the year
  9999; another value is refused) or the upload's; links
  (`master/latest`) that serve another path of the tree; a directory's
  `.HEADER.md` and
  `.FOOTER.md` shown above and below its listing; cleanup of old build
  directories; mirrors and imports over rsync and HTTP listings
  (imports also from a directory on the server); proxies of a file
  server. Per-file versions, as S3 keeps an object's: paths a
  `file_history` rule (`monthly/=12`) matches keep their files'
  versions, replaced by an upload without `replace`, each served by
  number or date (`?version=20261201`) and by its download name in
  its directory (an upload's `name`, also sent as
  `Content-Disposition`), listed by `pkgpod history` and the API,
  kept apart from the repository's versions and carried by dumps;
  a version is a content and its download name (the same content
  uploaded under a new dated name is one); one that is not the
  current file is deleted by its number, as S3's DeleteObjectVersion
  (`pkgpod history --rm`, the API's `DELETE .../history`), its number
  not given again (after a dump is taken in too);
  `<path>.sha256` and a directory's `SHA256SUMS` where no file is,
  through a group only where no member has a file of that name;
  `fold-dates` makes a tree of dated files versions of one file each.
  An upload may give a file metadata as S3 keeps an object's
  (`content_type`, `cache_control`, `meta.<key>`), kept with it and
  its versions, served as `Content-Type`, `Cache-Control` and
  `X-Pkgpod-Meta-<key>`, shown by the listings, `pkgpod ls`, `pkgpod
  history` and the API. Conditional uploads, as S3 takes a conditional
  PUT: `If-None-Match: *` stores only where nothing is at the path,
  `If-Match` only where the file is the one named (then replacing it);
  otherwise 412 (`pkgpod upload --if-absent`, `--if-match`).
  FTP is neither served nor followed: the clients that still speak it
  reach the same trees over HTTP.
- **OCI images**: a registry (distribution spec: uploads, mounts,
  manifests and indexes, tags, referrers with their annotations);
  imports of chosen images from other registries. A manifest an index
  lists is not deleted (409 `MANIFEST_INVALID`, naming the index), and
  an upload session is cancelled only through its own repository (404
  `BLOB_UPLOAD_UNKNOWN` otherwise). A mount's `from` names a repository
  of the registry the request came to (a registry at some host's root
  no longer takes every name).
- **PyPI**: a simple index (PEP 503, 691, 592, 658/714) for pip; twine's
  upload; yanking.
- **npm**: a registry for publish and install, dist-tags, deprecation
  and unpublish (from npm itself too), npm search.
- **Cargo**: a registry with the sparse index protocol: `cargo publish`,
  yank and unyank, search, `cargo owner --list` (who may write, shown
  to writers; a reader gets a placeholder); labelled versions as
  read-only registries.
- **Go**: a module proxy (`GOPROXY`): list, info, go.mod, zip, latest;
  modules uploaded as their zip; private ones over https. Go, NuGet,
  Composer, Swift, conda and Terraform uploads may be zip64, and a
  zip member they do not need may be encrypted.
- **Alpine**: apk packages by branch, repository and architecture, an
  APKINDEX per architecture signed with the server's RSA key (made on
  first use, kept in `<data_dir>/rsa` and backed up); noarch packages in
  every architecture; mirrors of an Alpine mirror over HTTP or rsync.
- **RPM**: packages by group, repodata (primary, filelists, other) as
  createrepo_c makes it, repomd.xml signed for `repo_gpgcheck`; a dnf
  repository file per group at `<address><group>.repo`; mirrors of dnf
  repositories over HTTP (repomd.xml's signature checked against the
  `keyring`, an older one refused unless `allow_older`) or rsync.
- **Helm**: chart repositories: packaged charts uploaded (also through
  ChartMuseum's API, `api/charts`, as `helm cm-push` uses it),
  `index.yaml` made per version with relative URLs, so a label is a
  repository too; the fields helm reads as strings (`appVersion`,
  `version`, ...) kept as written, so `1.10` stays `1.10`.
- **Maven**: files deployed at their Maven paths; maven-metadata.xml
  (artifact and SNAPSHOT version) and md5/sha1/sha256/sha512 made here,
  uploaded checksums checked; releases deployed once unless `redeploy`;
  the group metadata of Maven plugins, for `mvn <prefix>:<goal>`.
- **RubyGems**: `gem push` and `gem yank`; the compact index (versions,
  names, info, served with their MD5 as ETag, which bundler before 2.5
  checks), the full index (specs.4.8.gz and its latest and prerelease
  kin, for `gem search -r`) and marshalled gemspecs (quick/Marshal.4.8)
  made from each gem's metadata.
- **Arch**: pacman repositories by name and architecture: the .db and
  .files databases with the newest version of each package (in
  pacman's own version order: `1.0rc1` comes before `1.0`), packages
  and databases signed with the repository's key, `any` packages in
  every architecture; mirrors of an Arch Linux mirror over HTTP or
  rsync.
- **NuGet**: the V3 API (service index, flat container, registrations,
  search) made per request; `dotnet nuget push` with the token as API
  key, symbol packages (.snupkg) kept beside their package, each pushed
  once (no symbol server serves them); delete unlists.
- **Composer**: packages.json and p2 metadata made per request; packages
  uploaded as zips (composer.json at their top or in one directory), the
  version from the upload or composer.json, known by the form composer
  normalizes it to, so what composer takes for one version is one here
  (`v1.0.0` and `1.0.0`; `1.0.0-beta1`, `1.0.0-beta.1`, `1.0.0-b1` and
  `1.0.0-beta01`), and a suffix composer refuses (`1.0.0-beta_1`) is
  refused, as are dev versions and `+build` metadata; white space around
  a version is taken off.
- **Conda**: channels with a repodata.json per subdir (noarch and the
  usual platforms always), `.conda` and `.tar.bz2` packages read for
  their info/index.json.
- **CRAN**: R source packages (as R CMD build makes them); PACKAGES and
  PACKAGES.gz with the newest version of each, the older ones under
  src/contrib/Archive/<package>/.
- **ipk**: opkg feeds (OpenWrt's tar.gz packages and Yocto's ar ones):
  Packages, Packages.gz and a usign Packages.sig per feed (the server's
  usign key, made on first use and backed up), the newest version of
  each package listed, every version kept.
- **Terraform/OpenTofu**: the provider and module registry protocols;
  `/.well-known/terraform.json` at a host's root names the repository
  serving it; each provider version's SHA256SUMS is signed (binary
  detached) with the repository's key, and the registry lists the keys
  that signed it, kept with the version, so a labelled version made
  before a key changed is still checked; the packages, sums and module
  archives the clients fetch without a token are reached by short-lived
  signed URLs.
- **Ansible Galaxy**: Galaxy's API v3 for collections: publishing (the
  multipart upload ansible-galaxy sends, its file base64-encoded, and
  the import task it polls) and installing, `Token` authorization.
- **Conan**: a Conan 2 remote (REST API v2, revisions): logging in
  with a pkgpod token as the password, search, recipe and package
  revisions and their files; a revision's files wait until its
  manifest, uploaded last, brings them in as one version; conan remove
  removes revisions as versions too. A private remote answers a
  logged-in user without a grant 404 and an anonymous ping 401, as its
  other calls do.
- **Swift**: the Swift package registry API (SE-0292, version 1):
  releases, release metadata, source archives (with a Digest header),
  manifests and their Swift-version variants, identifiers by repository
  URL, publishing (unsigned releases) and logging in; scopes and names
  case-insensitive, versions as they are spelt (`1.0.0-RC1`).
- **Pub**: Dart and Flutter packages with the hosted pub repository API
  (v2): package documents made per request, dart pub publish with the
  outcome told at the finalizing URL, retract and unretract.

Everywhere: versions of every hosted repository with labels
(`@label` addresses, `@<n>` for a version's number, and `@<time>`,
`@20261101T000000Z/` or `@20261101/` (the end of that UTC day), sent
by a 302 to the number of the version current then, a time to come
being now, one before the first version or whose version retention
took not found; `-/label/<label>/` for npm; a repository's admins
protect one, which then is neither moved nor removed, 409, until it is
unprotected: `pkgpod label --protect`, `--unprotect`; a rolling label,
`pkgpod label --rolling`, follows the current version at each commit
until it is moved by hand; a repository's `label_path`, such as
`dev,staging,prod`, lets a label after its first name only the version
of the one before it, and `label_note_required` asks a note of each
label set; a label shaped like a time, `20261101` or
`20261101T000000Z`, is refused), each version with where it came from
(`origin`: an upload, a change, a cleanup, a rollback to which
version, a promotion from which repository and version, a republish,
an import, a hotfix, a mirror's sync; in `pkgpod versions` and the
versions API), where and when
a file appeared (`GET /api/v1/blobs/<sha256>`, `pkgpod blob`: every
path of the repositories you may read that held it, from which
version, and the versions kept that hold it; 50 paths of a repository
at most, the others counted in `more`), hotfixes on a label
(`pkgpod hotfix REPO --on LABEL --as NEW <files | --from REPO
PATHS>`, `POST /api/v1/repos/<repo>/hotfix`: a version made on the
label's version beside the current one, detached, labelled NEW, the
current version and rolling labels left as they are, its `version`
webhook event `detached`; deb's `--with-deps` pulls the packages its
dists then need), a version's
lineage (`pkgpod versions --graph`, `GET
/api/v1/repos/<repo>/lineage`: each version on its parent, with where
it came from step by step across promotes, rollbacks, hotfixes and
imports, as far as the caller reads), diffs by path or by package
(`pkgpod diff --packages`, `diff?by=package`: each package's versions
one side has and the other not; four at once, two for one client,
another answered 503 with `Retry-After`), a version exported as one
tar to serve with any web server where pkgpod is not (`pkgpod export
REPO@LABEL -o x.tar`, `GET /api/v1/repos/<repo>/export?version=`, read:
the tree its snapshot address serves, deb's Release files and
`key.asc` as made there, and `toc.json` first, each file's path, size
and sha256; the tree walked twice, never held whole; two at once, one
for each client, another answered 503), a repository's
signed state (`/.well-known/pkgpod/state/<repo>`, `GET
/api/v1/repos/<repo>/state`: the version each label names and the
current one, under a serial that grows with each change, valid a day,
signed with its key, outside the database's writer and once when many
ask together; none, 404, of a group, a proxy or a mirror that does
not keep its syncs as versions; `pkgpod verify-state` checks it
against a key you keep, and with `--serial` refuses an older one),
rollback
and promotion as previewed plans, which say which links (files links,
OCI and npm tags) they leave pointing at nothing; repositories reached
by their own host names and paths; users, teams, roles per repository
and scoped tokens;
each repository's `visibility`: `public` (anyone reads it), `internal`
(every user who logs in, a token only within its scope) or `private`
(the default: those granted read), a group's the least open of its
own and its members' (the API's `effective_visibility`); a web
console, the `/api/v1` API (described at `/api/v1/openapi.json`) and
the `pkgpod` command.

Host pages: a host's root that no repository has lists the
repositories there that the reader may read, how each stands and how to
use it, under a title and Markdown a server admin gives it (`pkgpod
host`, the console's Server page); its mirrors first, in a table of how
each stands as `mirrors.json` has it, with links to that and to a deb
mirror's traces. A hosted repository's own address shows its page to
whoever may read it: what it is, how to use it (nothing of publishing,
and for a public one nothing that asks for a token), its key, a deb
repository's dists and what their Release files say, its packages 200
at a time (by dist for deb), then its files.

Trusted publishing: a CI job (GitHub Actions, or any OIDC issuer)
logs in with its OIDC token, as a trust rule allows, for a token that
lasts minutes; no secret is kept in the CI. Server admins make rules
for any user and issuer; a repository's admins make rules for it that
trust GitHub Actions and give a publisher token, which may do no more
than write there. Each OIDC token is taken once (by its `jti` and by
what is signed), an issuer is https (http only on a loopback address),
and changing or removing a rule deletes the tokens it gave; a token is
made only if its rule, read again as it is made, still says what it
said when the CI's token was checked (else the CI asks for a new OIDC
token). An exchanged token is remembered in the database until it
expires, so a restart forgets none; one that would live more than an
hour more is refused. A GitHub rule is pinned by the first token it
accepts to that token's `repository_id` and `repository_owner_id`
(an audit row, `trust pin`), refusing tokens of other ids after. A
rule made without `--audience` takes the server's `console_url` as it
then is, and `pkgpod login --oidc` and the action ask the CI for a
token for the address of the server they talk to. A version such a
token makes by an upload, or by npm's, PyPI's or cargo's publish,
keeps where it came from (the job's `repository`, `workflow`,
`workflow_ref`, `ref`, `sha` and `run_id`): its `provenance` in the
API and the console's Versions tab, for callers who logged in. An
issuer's keys are fetched for one exchange at a time, the
others waiting for its answer, and a failed fetch is remembered for a
minute and given to the exchanges that need its keys meanwhile; kept
keys older than ten minutes are not used while it fails. The server
hands out the `pkgpod` command (`/cli/pkgpod`, `/cli/install.sh`, `GET
/api/v1/cli`), and `action.yml` makes publishing one step of a
workflow.

Webhooks: new versions, labels and ended jobs (or only failed ones),
a proxy's source (its upstream or a fallback) that begins to fail or
answers again (`upstream`: a `failing` an hour at most for each proxy,
a `recovered` after each one sent), and a mirror that falls behind its
upstream and catches up (`mirror-lag`, below), sent as JSON, a GitHub
`repository_dispatch`, a Slack line, or a body of the hook's own
(`template`: `{{event}}`, `{{repo}}`, `{{version}}`, `{{summary}}`,
`{{actor}}`, `{{time}}`, `{{url}}` filled in, escaped where its
content type is JSON; another placeholder is refused as the hook is
saved), for Discord, Mattermost, ntfy and the like; retried after 1, 5
and 30 minutes and 2 hours, with a delivery log kept 30 days. Each
delivery has `X-Pkgpod-Timestamp`, the Unix seconds it was sent at,
and a `json` or `template` hook with a secret signs that time and the
body, `sha256=` and the HMAC-SHA256 of `<time>.<body>`, so a receiver
can refuse one sent again later. A hook is sent only what happens
after it was made.

Rights: a token does at most what its user may, and at most its role:
read, write, or admin, which a token has only when asked for (`token
create --admin`, `login --admin`, by any user): it is its user's admin
where the user is one, so a repository's admin changes its settings
and grants with it, not with a token that writes, and only a server
admin's naming no repository acts as a server admin; a token it makes
does neither more nor lasts longer (one a trust rule gave makes none);
`pkgpod login` makes a token that writes at most, or of role admin
with `--admin`, and lasts 90 days (only with a password: a token makes
no login token), so an admin of the server or of a repository logs in
again with `--admin` (console sessions are unchanged);
`POST /api/v1/login` takes a user's password and, for a user who signs
in in two steps, a code from an authenticator app or a one-time
recovery code (401 `second_factor` without or with a wrong one, wrong
codes locking apart from passwords; 403 `second_factor_setup` while
the server's `two_factor` setting, `off`, `admins` or `everyone`, asks
the user to turn two-step sign-in on first), and gives a login token;
such a user's password sent with HTTP Basic, to the API or to a
client's repository, is refused (401 `token_required`): clients use a
token;
a password a server admin sets (`user set --password`, `admin
reset-password`) deletes the user's tokens unless `--keep-tokens`, one
the user changes only with `--revoke-tokens`; only a
token without limits manages its user's tokens; `token create` names
only repositories its user may read (another name is a 404, as one
that is not there) and takes `--expires-days` from 1 to 36500 (left
out, the token never expires; anything else is a 400); a `--repos`
entry `<repo>:<prefix>/` makes a token that reads the repository and
writes a files repository only under that path (uploads, PUTs and
their links, operations, `rm`, plans applied; elsewhere 403 `this
token may write only under ...`), another format's not at all, and a
token makes only its own entries or narrower ones; a repository's
addresses (`urls`) are set by server admins, as an address takes the
paths under it, and so is its signing key (`key`), as any of the
server's keys could be named. A caller without a right to a
repository gets 404, an anonymous one 401, from every protocol,
whatever the request names (an `@label` too) and whatever its method
(twine's upload too); 403 is for a reader who may not write. Search
looks only in the repositories the caller may read, so its list and
`x-pkgpod-more` tell nothing of the others, and one it names that the
caller may not read answers as one that is not there.
A token is `pkgpod_`, 30 random base62 characters and
their CRC32 in 6 more, so that leak scanners recognise one offline; a
token that fails the check is refused before the database is read, and
tokens of an earlier shape no longer work. A password beginning with
`pkgpod_`, as tokens do, is refused. Password logins (the console's,
and a password in Basic on the API and the serving listeners) wait
from the third failure in a row, a second doubling up to 8, and after
more than ten are locked for 15 minutes (429 with `Retry-After`), the
right password too; tokens are never locked. They are counted by user
and client address where the server setting `trusted_proxies` names
the reverse proxies whose `X-Forwarded-For` says who the client is,
else by user alone. A lock is an audit row, kept across a restart, and
lifted by `pkgpod admin unlock <user>` or `DELETE
/api/v1/users/<user>/locks`. A team has admins, who add and take out
its members and make them admins (`pkgpod team join`, `leave`,
`admin`, `unadmin`, `show`); server admins make and delete teams,
name a new one's first admin and alone take its last admin away. Who
made a version and who started a job, and an import's or a
republish's summary and log, are shown to callers who logged in, not
to anonymous readers. Failed logins are logged as warnings and
counted, every one, in the audit log (counts held back are written
every ten seconds and when the server stops); a refused token,
however it is sent (as a password, `Bearer`, `Token`, alone, or as
NuGet's API key), is counted in its surface's `tokens` row and logged
for each of the first ten, then with its count at most every ten
seconds. The API refuses writes
a browser sends from another site (by `Origin` and `Sec-Fetch-Site`),
as the serving listeners do.

Sign-in: two-step sign-in, with an authenticator app (a QR code at the
console, or through the API) or a security key (which needs
`console_url`), and ten recovery codes shown once; after the password
the console asks for it at `/login/second`, and `pkgpod login -u` for
the app's code (`PKGPOD_OTP` with `--password-stdin`), while `pkgpod
login` without `-u` saves a token pasted from the console. `two_factor`
(`off`, `admins` or `everyone`) makes those it names turn it on before
their password does anything else; `GET
/api/v1/settings/two-factor-preview` and `pkgpod settings --two-factor`
say whom (directory users counted). Turning the app off, removing a key
and making new recovery codes each ask one current step: an app code, a
recovery code or a key's touch (`POST /api/v1/me/keys/challenge`). A
server admin turns a user's off (`pkgpod user reset-2fa`, or on the
server's machine `pkgpod admin reset-2fa`). Console sessions are
listed and ended (`/api/v1/me/sessions`; a server admin ends all of a
user's). Sign-in integrations: OIDC, Google, GitHub, Gitea or Forgejo,
and LDAP (`/api/v1/signin`, `pkgpod signin`, server admins), each secret
sealed and never answered; the console's login page offers each, the
flow bound to the browser by a cookie of its own, the account found by
its link (never by e-mail) or made (`auto_signup`), its teams set by the
integration's group rules. Linked accounts are listed and unlinked (My
account, `/api/v1/me/identities`, `pkgpod user identities`). An LDAP
integration checks passwords at the directory for the console and `POST
/api/v1/login`, never for HTTP Basic (answered as for a name no one
has, so Basic does not tell its users' names), and its users' passwords
stay the directory's.
`pkgpod admin reset-password` lifts the user's login locks too, and the
first admin's `admin-password` file goes when that password changes;
`pkgpod admin token --destroy` makes, on the server's machine, a token
that may delete for good (a day unless `--expires`, audited as the
host).

Tokens: a master token (`token create --master`) hands out read tokens
for hosts (`token host HOST`, `--apt-auth REPO_URL`), listed under it
with each host's last use and address, and deleted with it; a device
logs in by a code someone approves at `<console_url>/device` (`pkgpod
login --device`; setting `device_login`, off by default); a token
records the address it was last used from; ending tokens are warned of
on the console's home page, in `GET /api/v1/me`, by the CLI and by
webhook event `token`, 14, 7 and 1 days before; `token_idle_days` has
the daily cleanup revoke tokens unused that long (`pkgpod settings
--token-idle-days` says which first). `pkgpod access review [REPO]`
lists grants, team members, tokens, trust rules and hooks with their
last use, flagged when never used, unused for 90 days, without expiry or
an admin without two-step sign-in; `pkgpod user offboard USER` disables
a leaver, ends their sessions, device logins and sign-ins under way,
revokes their tokens, keeps their linked accounts while they are locked
out (so no sign-in service makes a new account of one; letting them back
in unlinks them) and takes the team places sign-in integrations gave,
and names the trust rules acting as them and the repositories they alone
administer.

Quotas and what cannot be undone: a repository's `quota_mib` and
`quota_refuse` (server admins), and `quota_default_mib` for new hosted
ones; what a repository holds is measured after commits (at most every
ten minutes), warned of at 90% and past it (webhook event `quota`), and
refused past it with 507 `quota_exceeded`, before the body (`pkgpod repo
usage`, `GET /api/v1/repos/{repo}/usage`, metric `pkgpod_repo_bytes`).
Deleting a repository, a user, a team, a key, a file's version or a
sign-in integration with linked accounts, rejecting a held upload, and a
change that loses something answer 428 `confirm_required` with what goes
and an id, done by the same call with `?confirm=<id>` within ten minutes
(the CLI shows it and asks unless `-y`; the console's dialog lists it).
Doing it needs the right to destroy: a server admin, or one whose admin
grant may (`grant set ... --no-destroy` gives one that may not, and one
who may not destroy is refused a grant that may); through a token, one
made with it (`login --admin --destroy`, a day; `token create
--destroy`). A deleted user's loss names their linked accounts, console
sessions and the repositories left with no admin, and deleting the last
server admin is refused before any confirm. A change held for review
counts against the quota as it is held, so a refusing quota refuses it
then.

Console: the login page offers each sign-in integration as a plain link
and asks the second step (a security key, an app code or a recovery
code); recovery codes are shown on one screen that asks they be saved.
My account sets up and changes two-step sign-in, sets a password where
there is none (none for directory users), unlinks accounts but the last
way in, and lists where one is signed in. People shows how each person
signs in and was last seen from, turns off a second step, unlinks,
logs out everywhere, and locks a person out by the offboard plan (Let
back in gives back signing in only); `/people/review` is the access
review, with CSV. Make a token makes master tokens (with the host
command) and tokens that may delete for good (Manage only, 7 days
suggested); host tokens are listed under their master. Server, Sign-in
sets the two-step policy, the sign-in integrations and their group
rules, device login, unused-token cleanup and trusted proxies, each with
a preview before saving. What cannot be undone is asked in one dialog
listing the loss, with "Turn off instead" or "Lock out instead" where
there is one, and buttons the caller may not use are off with the
reason; Give access offers "Can manage, not delete for good"; a
repository shows its usage against its quota, warned of on the home page
from 90%. The sign-in and tokens guide is docs/usage/sign-in.md; the
operator's sign-in setup, Cloudflare in front included, is in
docs/operations.md.

Sign-in held against guessing and misuse: the code an authenticator app
shows while it is set up belongs to the browser session that began it,
for ten minutes, and a new password drops it; adding another step (an
app or a key) asks for one you have now (`POST /api/v1/me/totp` and
`/api/v1/me/keys/options` take it); wrong codes count per user from
every address as well as per address, so more than ten lock that user's
code step wherever it is asked (`pkgpod admin unlock` lifts it in the
running server), and a typed name no user may have touches no one's
counts; `POST /api/v1/me/password` with a token is refused for a user
the policy asks to turn two-step on first. A directory name typed in
another case or with spaces counts against the user it reaches, and a
refused directory sign-in takes as long as any wrong password. An
integration with no group rules left takes people out of the places its
rules gave at their next sign-in; changing its issuer, GitHub Enterprise
address or directory url takes its secret again (its linked accounts
stay linked); its flow cookie is `__Host-pkgpod_sso`; sign-ins under way
are capped at 50 and device logins at 20 per client address where the
address is known. Deleting a user names the trust rules acting as them,
and deleting a team the group rules that put people in it. The access
review shows where tokens were last used from to server admins only, and
unlinking an account through a token needs an admin token.

Ways in: My account links one's entry at an LDAP directory by its name
and password, also where the directory lets nobody new in; wrong
passwords count as a sign-in with that name does, an entry linked to
someone else is refused, and linking asks what a password change asks (a
current step, else the current password), then drops the password here,
so the directory's signs in from then on (sessions end, tokens stay).
Let back in of someone left with no way to sign in, and a server admin's
unlink of one's last way in, warn of it: `no_way_in` in the answers of
`PATCH /api/v1/users/<u>` and `DELETE /api/v1/users/<u>/identities/<id>`
(now 200 with a body), printed by `pkgpod user set` and `user identities
--unlink`. A sign-in, device login or link under way while someone is
locked out leaves them no session or token. A first password set from a
session asks one of the person's second steps. A token of role read or
write is not made with destroy (400; the CLI's `--destroy` wants
`--admin`). Server, Sign-in lists who removed group rules put in teams
until their next sign-in takes them out; an OpenID groups claim that is
no list of names (a number, an object) leaves teams as they are, and
null is no groups. `GET /login/sso` is gone, and a second-step code sent
after its five minutes goes back to the login page with where you were
going.

Console and quotas: My account lists and makes tokens as People does
(host tokens under their master, the Make a token drawer); deleting a
master token with host tokens asks first, naming each; the home page
also tells of a host token that ends before its master; the access
review's CSV uses the page's words; the authenticator QR code has a
white ground. Browse lists the versions a files repository keeps of a
file, and its admins who may delete for good delete one there. People's
Give on every repository offers Manage with and without deleting for
good, and an admin grant whose console form does not say which may not
delete for good. The menu has Log in a device where device login is on,
and Jobs and Logs filters keep a `+`. A layer pushed in chunks counts
against the quota as its upload completes, and conan, dart pub and
galaxy are answered at a full quota in the form each shows once (conan
gets a 400). terraform's signed download addresses hash an HMAC key
longer than a block first, as RFC 2104 says.

The CLI: a global `--no-input` (`PKGPOD_NO_INPUT=1`) asks nothing, even
on a terminal; `--plan` makes a plan, prints it and its id, and applies
nothing; a global `-q` prints one name or id a line for lists and
nothing else on success; every command answers `--json`, logins too
(never the token). Human output stays the default when the output is a
pipe.

For clients: `GET /api/v1/me` tells every kind of credential what it is
(its id, kind, role, repositories and end), and `DELETE
/api/v1/me/token` deletes the token in use, whatever its kind. `GET
/api/v1/presets` lists the upstreams a mirror or proxy may start from
(Debian, Ubuntu, PyPI, npm, Docker Hub and more), which `POST
/api/v1/repos` takes as `preset` and the console's new repository uses.
A group's lists may be changed from what was read (`expect_members`,
`expect_reserve`, `expect_block`, `expect_release`): a stale edit is 409
with the current list. `GET /api/v1/settings/schema` describes each
server setting. An upload with `dry_run=1` runs up to its commit, calls
no hook, commits nothing and tells inside a 200 what it would get; a
registry's or another format's own write asked dry is refused (400).
`POST /api/v1/repos/<repo>/addresses/check` tells whether each of a
repository's addresses resolves, has the right certificate and reaches
this server. Hosted deb, rpm and apk repositories serve a generated
`setup.sh` that sets a machine up to install from them (`curl -fsSL
<address>/setup.sh | sudo sh`; a private one's takes `PKGPOD_TOKEN`).
The audit log keeps each request's client address, shown to server
admins only and held in the hash chain, and is read by who, kind,
repository, target, time and a cursor; a repository's admins read
their repository's at `GET /api/v1/repos/<repo>/audit`.

The CLI's own commands: `pkgpod whoami` tells what the credential in
use stands for and where it came from, and `pkgpod logout` deletes it
on the server and forgets the saved one. `pkgpod completion
bash|zsh|fish` prints a completion script (the Debian package installs
all three). `pkgpod audit` reads the audit log by who, kind, target and
time, a page at a time (`--older`, `--all`; `--repo` for a
repository's admins). `pkgpod repo member list|add|remove|move` changes
a group's members one at a time and refuses (exit 3) a change someone
made meanwhile; `repo set G release=...` asks before names leave the
release list. `pkgpod repo preset list` and `repo create NAME --preset
P` start a mirror or proxy from a known upstream. `pkgpod upload
--dry-run` says what each file is read as and whether it would go in,
and exits as the real upload would. `pkgpod repo address check R`
checks a repository's addresses, and `pkgpod repo setup R` prints the
line that sets a machine up from it (`--script`, the script). In a CI
job with an identity and no token given, the CLI exchanges the job's
OIDC token at its first call and saves it, as `login --oidc` does,
saying so on stderr. `pkgpod credential install docker|cargo` makes
docker (`docker-credential-pkgpod`) and cargo (a credential provider)
take the saved token for this server's registries, keeping the secret
in the CLI's own file; `uninstall` undoes it. Every change command
says what it did in a line (`token 5 deleted`), which `-q` hides.

The client alone: `cargo build -p pkgpod --no-default-features` builds
the CLI without the server (no `serve`, `admin` or offline doctor),
about a quarter of the server's size. The release carries it for
Linux x86_64 and aarch64 (`pkgpod-cli_<version>_linux_<arch>`), the
Debian package in `/usr/lib/pkgpod/cli/`, and the server hands it out
at `/cli/` (`/cli/pkgpod-linux-x86_64`, `-aarch64`, from the
configuration key `cli_dir`), install.sh picking it by `uname -m`; `GET
/api/v1/cli` lists each build with its sha256 and size. A server with
no client files hands out its own binary for its own platform.
`pkgpod settings set` takes the server's settings as the server
describes them (`GET /api/v1/settings/schema`), so a CLI newer or older
than its server offers that server's settings.

Fetches from elsewhere: every fetch the server makes (proxies, mirrors'
syncs, imports, webhooks, OIDC issuers' keys) goes out held to what it
may reach. An address someone other than a server admin set (a proxy's
upstream or a mirror's source a repository admin set, an import a
writer started) reaches public addresses and what the server's
`upstream_allow` lists (host names, `*.suffix`, networks, addresses): a
proxy's upstream or a mirror's source whose host is, or resolves only
to, another is refused as it is set (403), and such an import fails
before anything is fetched. One a server admin set may be on an
internal network (the loopback, private networks), on its own host
only: the URLs a proxy's documents name and the hosts redirects go to
are held to public reach (an OIDC issuer's key set too, off the
issuer's own origin). A cloud metadata service is reached only
where `upstream_allow` lists its own address. A name is checked by the
addresses it resolves to as each connection is made; redirects stop
after five and never go from https to http. Whether a server admin set
an address is kept with it (`address_trusted` in `repo show --json`):
saved again as it is, it keeps its trust, and a server admin trusts one
as it is with `repo set --trust-address` (the API's `trust_address:
true`). `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` are never used: the
server setting `egress_proxy` sends every HTTP fetch through a proxy,
and what a fetch may reach is then checked by its host name alone.
rsync is run against the address checked, with no environment but
`PATH`. Addresses are read once, as they are set, and kept in a normal
form, which `repo show` gives back; `admin import` reads a dump's
again, takes nothing in when it refuses one (naming each), and prints
the repositories whose address is on an internal network that
`upstream_allow` does not list.

The API and the CLI:

- Every error of the API, and every JSON error of the console, is one
  envelope: `error` (a sentence), `code` (`not_found`,
  `unknown_field`, ...), `class` (`validation`, `auth`, `rate`,
  `transient`, `permanent`), `id` and, where one is at fault,
  `field`. The server logs one line with the id (`answered <status>
  <code>, id <id>: ...`), and `pkgpod` prints an error with it. A body
  with a top-level field the API does not know is refused (422,
  `unknown_field`); an anonymous write to a repository the caller may
  read is 401. A write that changes nothing (a file uploaded again, a
  tag moved to the version it names) writes no audit row.
- A list cut at its limit says so: `x-pkgpod-more: true` on a
  repository's packages and on search, `more` in a proxy's cache list;
  the CLI's `--limit` sets the limit, and the CLI says when a list was
  cut. `GET /api/v1/jobs` takes `limit` and `before` (the CLI's `jobs
  -n` and `--before`), `/repos/<repo>/jobs` too, and refuses an
  unknown state or kind.
- Operation and upload parameters an operation or format does not take
  are refused with 400, naming those it takes; yes/no and number values
  must read as such. Integer settings are never negative and are
  bounded where they count days, minutes, bytes or downloads. A change
  of the server settings is checked whole and written in one
  transaction. A change of a repository's settings that republishes it
  answers with the version the republish made. The kinds are hosted,
  mirror, group and proxy: an import is a job that fills a hosted
  repository, not a kind.
- `GET /api/v1/jobs/<id>` returns at most 256 KiB of the log, its end
  or from `?from=` (with `?max=`), with `log_from`, `log_next` and
  `log_size`, in whole lines (of a last line longer than that, its
  end; a piece of a longer line read with `?from=` ends where a
  character does). `GET /api/v1/jobs/<id>/log` streams the whole log. A
  mirror status's `sync.next` is unix seconds, like the schedules'.
- `key generate` and `key import` answer 409 for a name that is taken,
  unless `--replace` (`?replace=1`); `key delete` answers 409, naming
  the repositories that sign with the key, unless `--force`. `listener
  set` refuses (409) an address that clashes, as binding it would, with
  the management listener's or another enabled listener's: a host name
  counts as the addresses it resolves to, `[::]` takes IPv4 too and
  `0.0.0.0` does not take `[::1]`. A listener is `starting` (a field
  of the API's listener list) until it listens on its address, and
  `running` only then. `grant list '*'` lists the grants on every
  repository (server admins).
- A mirror's or an import's source of any scheme (an OCI import's
  registry too) or a proxy's upstream that holds a password is
  refused, without echoing it (an import's before any job is made);
  an rsync source may name a plain user, and an http(s) one none. A
  proxy's upstream may have path segments starting with `@` (an npm
  scope); a repository's own addresses may not, as `@label` picks a
  version there. An rsync
  source is `rsync://[user@]host[:port]/...` or `[user@]host::module`,
  the host a name of letters, digits, `.` and `-`, or a bracketed IPv6
  address.
- The CLI sends the saved login's token only to the server it was
  saved for (the same scheme, host and port); to another it sends none
  and says so (`--token` and `PKGPOD_TOKEN` are sent as given). Before
  an upload it asks for the repository, so a refusal is the server's
  own answer, and it tells a proxy's answers from pkgpod's: an HTML 413
  is the proxy's size limit, and after a 504 or 524 the server may
  still finish the call. It sends `User-Agent: pkgpod/<version>`, and
  each file's sha256 with an upload, which the server checks what
  arrived against (the API's `sha256`, a PUT's `X-Checksum-Sha256`: 400
  where it differs, the repository unchanged).
  `pkgpod --version`, `/api/v1/cli` and `install.sh` give the version
  with its commit.
- `user set` and `passwd` take `--password-stdin`; `logs -f` ends when
  the server refuses it; `logs -n` takes 1 or more (`GET
  /api/v1/logs?limit=0` is refused) and `--level` up to `trace`; counts
  read as words (`1 download`, `2 versions`); every command and option
  has its help.

Caching: answers of a repository that is not public (an internal or
private one, or a group with a member that is not public: its answers
depend on who asks), and answers to a request with credentials, are
`Cache-Control: private` (`private, no-cache` where they are
revalidated) with `Vary:
Authorization` (serving listeners, registry protocols and the console's
download). What changes under one name is `no-cache`, revalidated by
its ETag: indexes, every file of a hosted repository but what is named
by its content (`by-hash`, rpm's `repodata/<sha256>-*`), a mirror's
pool files (a sync of a file upstream rebuilt puts other content at a
pool name), an ipk feed's Packages, Packages.gz, Packages.sig and
key.pub, OCI manifests by tag, the tag and referrer lists and the
catalog; what is named by its content (`by-hash`, rpm's
`repodata/<sha256>-*`, hosted or mirrored) is kept for a year, and a
by-hash name of an index, or an rpm repodata file, a hosted version
replaced is served from the kept versions before the one asked
(found through the record of each version's paths: the 50 from the
first that held it), never a later one's.
Each answer's `Cache-Control` comes from its cache class
(stored file, content-named, index, mirror tree, proxy copy, note,
answer, error, personal); a mirror's files are kept by its own
format's rules only (none: revalidated), by-hash is an index's
`by-hash/<algorithm>/<hash>` alone, notes at an address are
`no-cache`, and npm's whoami and Conan's token given back are
`no-store`. A group's answer
for a name is revalidated too (a member before the one answering may
come to have it), as is the console's download whatever version it
names, and a 304 carries the `Cache-Control`, `ETag` and `Vary` its
200 would and nothing of a body, so a cache that kept a file under an
older rule learns the new one. `If-None-Match` matches
weak validators too, as a CDN sends them. A file a version names that
the store has lost is a 500 with `no-store`, and logged. A mirror's
files are served with the types a hosted repository gives the same
names (a files mirror keeps the extension's where those have none),
and what its engine keeps for itself (a pool file's replacement
waiting for its dist) is neither listed nor served. A mirror's file
with a time before 1970 or after the year 9999 (rsync keeps an
upstream's) is served with the nearest time an HTTP date can say, but
with no ETag and never a 304, as other such times share it; a range of
a mirror's file only when `If-Range` names the file as it is now (its
ETag or its Last-Modified), else the whole file, so a download resumed
after a sync never splices two files. A `Range` of one span of bytes
is answered 206 (416 past its end), any other (several spans, another
unit) with the whole file, and `If-Match` takes the ETag a file was
served with. OCI answers of
a repository that is not public, or of a group with such a member,
carry `Vary: Authorization` too. OCI blobs and manifests by digest
are kept a year (`immutable`); a manifest's ETag is its digest, a
proxy's too, and an `If-None-Match` that names it is answered 304.

Input is bounded: a .deb's control file is read up to 1 MiB and its
control.tar up to 64 MiB, and the ar name table and long names of a
.deb or a Yocto ipk up to 1 MiB (a long name past the table is
refused); an OpenWrt ipk's outer tar is inflated up to twice the
largest package and its control.tar.gz up to 64 MiB; a zip member
stops at the size it claims (conda's info member at 64 MiB); YAML
(Chart.yaml, pubspec.yaml, gem metadata) whose aliases stand for more
than the file may hold, or that nests deeper than 128 levels, is
refused; the text fields of the API's, twine's and SwiftPM's upload
forms are read up to 64 KiB, and galaxy's form only for its file and
sha256. Galaxy's file (base64 too) and ipk packages go to the store as
they come and are read from there, not held in memory. A backslash in
a files path or a Debian upload's `path`, and an `@` first segment of
the latter, are refused.

The console has a bar on top: Repositories, Activity, People (server
admins, and team admins for their teams), Server (server admins), a
search box (`/` goes to it), a bell with what needs you and a menu
with your account, your tokens, the theme and Log out; a notice for
the whole server (a disk past its warning, a storage offline) is a
band under it. Its first page, `/` (and `/repos`), lists the
repositories by kind and format, each with its state in a sentence (a
mirror's last sync and how far behind it is, why one failed in plain
words; whether a proxy is used or its upstream does not answer; what a
group reads, in order; a schedule said by when it runs, as on every
page, its cron its title), its packages counted by name and its
address to copy, under what needs you
(a failed sync, a failing proxy, a token ending within a week; for
server admins failed upkeep and webhooks); an empty server offers the
four ways to start instead.

Each repository has one page by its kind. Its head says what it is (a
hosted one's description, what a mirror copies and how often, what a
proxy caches, which repositories a group reads and which of those you
see are failing) and who may install from it; How to install, Upload
and More changes… (the format's operations, import, promote) open in
drawers, each named by its heading. How to install has the
commands first, then a token where uploads or a repository that is not
public need one, never as the primary button. Its tabs: Packages
(Files for a files repository), with a selection to copy to another
repository, move to another release (deb) or remove, which says the
version it makes and offers Undo; Versions, with labels (each with its
pinned address) and Go back to this; a mirror's Syncs, each with its
result in plain words and its log in a drawer (what it fetched, what
clients get now, Allow these and sync again), Sync now off while one
runs, with Stop, and the page following a running sync; a proxy's
Packages (Files for a files proxy: what is kept, by name, with pin,
unpin, evict and fetch now)
and Requests (its last 100 requests to the upstream since the server
started, to those shown the upstream); a group's Members, moved up or
down where the engine takes the order, where uploads through it go,
and Where would NAME come from?; and Settings for its admins. Settings
are in sections by kind (Basics, Who can use it, Upstream, What to
copy, Schedule, Freshness, Offline, Members, Keeping versions,
Signing, Advanced, Copy or delete); a save sends only the fields
changed and says a refusal under its field, a changed address warns
that clients using the old one stop, keeping versions previews how
many would go, an upstream's password is set, replaced or removed
there and never shown, and grants change in place. A package has a
page (`/r/<repo>/p/<name>`): its install line, its files, its versions
here, for deb what it depends on and what depends on it, and the same
package in the repositories you read, with how it got there (a
version loaded from a dump says it was imported from one, and when).
A mirror's Packages tab, search by name and a package's Depends and
Used by (deb, RPM, Arch, Alpine), and a deb mirror's How to install,
read a listing of its packages made once as each sync ends (or once in
the background), never its indexes in the request; listings are kept
in memory at about their files' size, up to 192 MiB in all. A deb
mirror's dist shows with its other names (`trixie (stable)`), newest
first, and at first the mirror's first dist, else stable, else the
newest; How to install names the components it keeps an index of,
and for a dist it keeps none of, those its Release names (else those it
has directories of), not `main`. A mirror's search hit opens its
Packages at the first dist or index that lists it. An RPM, Arch or
Alpine package's page says what it depends on (RPM requires, Arch and
Alpine depends that name a package; a file, a library or a provided
name is shown as not a package name) and what depends on it in the
mirrors of its format and in hosted Arch and Alpine repositories (an
RPM page's Used by looks through mirrors only, and says so). A package
page says a mirror's dists short (`debian: trixie,
bookworm, bullseye and 4 more`), and Used by's mirror rows give the
relation as written (`Depends: hello (>= 1.0)`). A files
repository's changes are listed by path (by folder when many), its
folders have no size, and a files proxy speaks of files. Tables break
names at their parts (`/`, `-`, `_`, `.`), not inside words; removing
a file of the tree, a token, a storage, a trust rule or rights on
every repository is a Remove… link, not a red button.

A new repository is four questions (what it holds, where its packages
come from, which upstream or members, its name and who may read it),
with Debian, Ubuntu and Ubuntu ports mirrors and the formats' registries
to pick, and a team's set at once (a hosted repository, a proxy and a
group reading both; none is left made when one fails); a group's members
to pick say who reads each, as a group is no more open than any of them.
Settings and New say the address a repository without one is reached at
as the serving listener is bound: a host page's that lists it (over the
scheme that host is reached with: its own address's, else
`console_url`'s for a host behind the same proxy, else its listener's),
else the listener's own, the loopback said to be on this machine alone,
alike to every reader (How to install, home and `mirrors.json` give the
same), with what to do of it to who may give the repository an address.
Search lists a package name once with where it is found, filtered by
format, kind and repository (`GET /api/v1/search` takes `format=` and
`kind=`), goes to the file a sha256 names, and finds the deb packages
that hold a path; who reads a group finds what its members have, in the
group, also of a member they may not read themselves (not named), and a
member pinned at a label as of that label; only what can be shown
counts to its limit.
Activity (`/activity`) has what runs now, what comes in the next 24
hours and what happened, by repository, kind and who; others than server
admins see only the repositories they read, and no sign-ins, people or
server settings; it reads what was done to the repositories they change
at once, 400 rows of each a read, and Older goes back. People
(`/people`) lists people, teams and
tokens, each with what it can do in each repository and why, in one
clause (a token for paths of a files repository uploads there: Upload to
monthly/; one that may upload reads a proxy or a mirror, and is told
what more it may do there: pin, evict and fetch a proxy's files, sync a
mirror now or stop a sync, label a versioned mirror's versions); it
invites, makes a token (shown once), takes server admin away by a quiet
Remove…, and lets team admins manage their teams; a token deleted is
audited as its owner's, an admin's delete of another's too. Server is in
sections: Health (the checks that need you; an error logged needs you
while another check is bad or for 10 minutes after the last, then is
said as past, `1 error at 17:52, cleared`), Addresses (with each host's
`mirrors.json`), Signing keys (a running rotation, with Cancel
rotation), Storage (disk use by repository, counted in the background
and shown when it ends, the last count kept until Count again; one that
failed says why and is counted again when asked, not while the page
waits for it; and upkeep: cleanup, a full check and a backup, which run
as the server's own jobs, `POST /api/v1/check` and `POST
/api/v1/backup`, a backup into a new dated directory under
`backup_dir`), Webhooks and publishing, Jobs, Logs and the audit log.

A public repository's pages (the list, its page, its packages, How to
install, search) are read without logging in, with no one's name, no
upstream, no job and no change offered; a repository that is not
public and one that does not exist are alike to such a viewer, sent to
log in and back. `public_pages` (`own`, the default, or `console`)
sends a browser at a public hosted repository's address to its console
page where `console_url` is set.

A page it cannot show is an error page in its frame, with the error's
status. A private repository's badge token is shown to its admins
only. The login page says where the first admin's password is kept
only until the first login to the console. Every answer of the
management listener (the API's and its 404 too) has
`X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin`,
its pages also `no-store` and a Content-Security-Policy that runs only
the console's own script and style. Over https (TLS, or
`X-Forwarded-Proto: https`) the session cookie is
`__Host-pkgpod_session`, `Secure`, which no other host or plain http
page can set in its place.

The console's tools: Ctrl-K (⌘K) opens a command palette that goes to
a page, a repository or an action the viewer may take, and keys do the
rest (`?` lists them: `/`, `g r`, `g a`, `y`, Esc). Server › Branding
gives the console, the public repository pages and the host pages a
server name, one of eight accent colours and an SVG or PNG logo
(settings `brand_name` and `brand_accent`; the logo by `PUT` and
`DELETE /api/v1/settings/logo`, served at `/.well-known/pkgpod/logo`
on every host; all three in the dump); the pages anyone may see carry
link previews (og:title, og:description, og:url). Each repository and
server setting has an (i) that says what it does and what it costs; a
repository's Settings show the change made as `pkgpod repo set` and as
the API's PATCH; Basics checks each saved address from the server and
tells server admins how to point a name here (DNS records, a Caddy
site). How to install opens on one line (`curl -fsSL <address>setup.sh
| sudo sh`, the script folded below it) for hosted deb, rpm and apk
repositories and re-signed deb mirrors.

Lists are in pages: Packages (hosted and mirror), a proxy's Packages
and Search say "1–100 of 1,240", 50 to 500 a page, with the filter,
release, page and size in the address. Server › Audit log filters by
who, kind, repository, target and days, pages by row (Older, Newer),
shows each row's client address and detail, exports the rows found as
CSV and sets `audit_days`; Activity › Audit log shows a repository's
admins the rows of the repositories they administer, and Activity goes
back with Older under any filter. Charts are drawn from stored data,
each with its table: a hosted repository's downloads (30 days, or a
year by week), a package's 30 days and a mirror's last 20 syncs (time
taken, bytes fetched, failures).

A package's Scripts tab shows its deb maintainer scripts or rpm
scriptlets (read from the stored package when viewed, capped), and
Compare sets another version of it in the same repository beside it
(files added and removed, the size change, the scripts as a diff). A
group's Members tab adds a member found by name, takes one out and
moves one in place, each change sent with the list as shown, so that a
change made meanwhile is not written over. A repository's page names
the groups that read it, and its admins may leave one they do not
administer. A mirror's or proxy's Upstream says whether a server admin
trusted its address, with Trust this address (`trust_address: false`
in `PATCH /api/v1/repos/<name>` takes it back). Server › Outbound sets
`upstream_allow` and `egress_proxy`; Storage gains the disk
thresholds, `scrub_days`, `quota_default_mib` and the read caches;
Addresses gains `max_requests`; Signing keys lists rotations, starts
one and ends one now (End now, `POST /api/v1/keys/<name>/rotate/end`,
`pkgpod key rotate <key> --end`) or stops it. A server admin's home
lists what setting the server up leaves (a public address, a signing
key, backups, two-step sign-in for admins, the first admin's password
file, with Delete it) until Hide; an empty hosted repository shows
three first steps, an empty proxy how to fill its cache, and a proxy's
package not fetched yet offers Fetch from upstream now to writers and
the client command to readers instead of an error.

After the console's review: an rpm whose header claims more entries
than its header holds (or more than 2^20) is refused as it is read, at
upload and in the Scripts and Compare tabs, instead of taking the
server down; at most 1024 triggers are read, and Compare tells apart
scripts that differ only after their first 64 KiB. Only a package page
that is shown carries a link preview. A proxy's Packages keeps its
page and filter after Pin, Unpin, Remove from cache or Fetch, and
Search pages over every matching name. A mirror synced by rsync charts
and lists what each sync fetched. The audit log's From and To are days
of the server's time zone, as its times are shown (the API's days stay
UTC); its CSV gives times with the server's offset, and its 50,000-row
cap is said beside the link and, in a cut file, in its last line and
name; a typed day is sent by Enter or Show. Activity places a long job
at its end on every page, shows a line once when one second holds more
rows than a read, and has Newer (`after=`) besides ← Newest. Server ›
Outbound's allow list and Storage's read caches change the list as
stored, in one transaction, so two changes at once both stay, and a
read cache set through the API is used at once; ending a key rotation
waits for a repository's settings change under way. A Leave (or `repo
member remove`) from a list made before the members changed is
answered 409 with the list as it is now, where the caller may read the
group. Delete it on the first admin's password file says when it was
already gone and audits nothing then, and its deletion is filed under
the server. The sign-in integration pages carry the server's brand; on
macOS Ctrl-K in a text field stays the field's, ⌘K opens the palette
there.

Signing keys are kept by pkgpod itself: OpenPGP keys are generated
(Ed25519) or imported (`pkgpod key import`, as `gpg
--export-secret-keys --armor` writes them, with their passphrase; a
key whose elliptic-curve secret gpg wrote zero-padded, as it does one
key in 256 or so, is read too, with its passphrase or without one) and
kept in `<data_dir>/keys`; signing (InRelease, Release.gpg,
repomd.xml.asc, pacman signatures) and checking upstream signatures run
in process, without gpg. `pkgpod key rotate NAME --to NEW [--days 30]`
rotates a key: meanwhile deb Release files (hosted, at snapshot
addresses too, and re-signed mirrors), terraform providers' sums (the
registry lists the keys that signed each version's) and repositories'
signed state are signed by
both keys, every `key.asc` holds both and a deb Release names both in
`Signed-By:`; rpm and arch repositories stay signed by
the old key, their clients importing `key.asc` again meanwhile (`key
list` says so); after the days the new key signs alone, as the default
and the repositories' key where the old one was. A key in a rotation
is neither deleted nor replaced by another key. A publish reads the
keys that sign once, so its files agree across a rotation's end; a
snapshot's or re-signed mirror's failure to sign is logged once until
it signs again, and the re-signed files kept are dropped least
recently used first.
The console's key forms have a "Replace the
existing key" box and its keys table a "Delete although repositories
sign with it" box, for what the CLI's `--replace` and `--force` do; a
browser does not tick them again on reload.

Supply chain:

- Uploads are checked before they are published: the built-in secret
  scanner (`scan_secrets`, `scan_verdict`) opens deb, RPM, Alpine,
  tar, zip, wheel, gem, crate and conda packages (within 1 GiB
  unpacked, 100 000 entries and 32 MiB a file; past that it warns) and
  looks for pkgpod, GitHub, npm, GitLab, PyPI, Slack and AWS
  credentials, private keys and tokens in `.npmrc`, `.pypirc` and
  `.netrc`, checking their checksums where they have one; server hooks
  (`hooks_before`) run a command or call an HTTP address with the
  upload's files and say pass, warn, quarantine or reject, and
  `hooks_on_failure` (`reject` by default) says what a hook that fails
  counts as. A warning is kept with the version's checks; a reject
  refuses the upload with the hook's message (409, npm 403, "rejected
  by the checks: …"). An OCI push by tag is checked as the image the
  tag names, and a push by digest alone as its own manifest: their
  manifests, configs and layers, each layer within the limits of a
  file uploaded alone (a foreign or encrypted layer warns, unread). A
  scan past its 600 seconds warns.
- A quarantined upload is held for review: the client gets 202 (an
  OCI push by tag 201) with the reason, the held change's id and
  `X-Pkgpod-Held`; repository admins list, inspect, download, release
  or reject held changes, a reject with a reason kept in the audit log
  and the webhook (`/api/v1/repos/{repo}/held`, `pkgpod held list`,
  `release`, `reject [--reason]`). A release puts the change on the
  repository as it is then (a tag moved meanwhile stays where it is),
  guarded again by the group it was written through; held changes are
  rejected after `held_days` (14). A held image's manifests are
  refused by digest (403) to those who may not write. An upload whose
  checks pass while another is published moves its tags as an upload
  made then would.
- Server admins keep the hooks (`/api/v1/hooks`, `pkgpod hooks list`,
  `add`, `remove`, `test`); an HTTP hook gets the files by a signed
  address good for its timeout. `hooks_after` names hooks told of each
  new version once it is published (a command gets the event as JSON,
  an HTTP hook a signed POST), retried as webhooks are; what they note
  is kept with the version's checks under `hooks`, shown (as the
  gate's warnings are) to repository admins only. `pkgpod hooks
  deliveries NAME` (`GET /api/v1/hooks/{name}/deliveries`, and the
  console's Server → Hooks) lists a hook's last deliveries, and
  `pkgpod hooks retry NAME ID` (Send again) sends one again; those
  queued before its URL changes fail unsent, as webhooks' do.
- A package version can be hidden (left out of the indexes clients
  pick from, still downloadable, as a yank), quarantined (left out and
  its files refused, 403) or available again, and a file redacted (410
  on every path, kept for its admins to look at and serve again):
  `pkgpod state`, `redact`, `unredact`, `redactions`,
  `/api/v1/repos/{repo}/states` and `/redactions`. Hosted Debian, RPM,
  Alpine, Arch, Helm, Maven, PyPI, RubyGems, npm, Cargo, Go and NuGet
  indexes leave hidden and quarantined versions out; other formats
  refuse their files only.
- Proxies hold back new upstream versions for `cooldown_days` (npm,
  PyPI, Cargo, Go and Maven; from the upstream's publish time where it
  gives one, else from when the proxy first saw the version; a name's
  versions the proxy saw in its first answer count as old):
  `cooldown_exempt` names exceptions, and a version's file asked for
  early is refused (403) with when it opens. `pkgpod state REPO
  NAME@VER available` on a proxy opens one early (audited).
- `publish_rules` give new names matching a pattern to a repository's
  admins (formats with package names: npm, PyPI, Cargo, Go, Maven and
  OCI); OCI `immutable_tags` keep matching tags from being moved or
  deleted by uploads and promotes, and cleanup keeps them (a rollback
  or an import by an admin of the repository may move them, checked
  again as whoever applies a plan, and says which as it is applied).
  `pkgpod names release REPO
  NAME` (`DELETE /api/v1/repos/{repo}/names/{name}`) frees a hosted
  name no version of which is left, for proxies to fetch again.
- `pkgpod explain REPO NAME[@VERSION]` (`GET
  /api/v1/repos/{repo}/explain`) says why a version is not served:
  its state, a proxy's cooldown, redacted files, held changes that
  would add it, claimed and protected names, publish_rules and, through
  a group, which member answers, in the words clients are refused
  with (who and when to admins only).
- `pkgpod share create REPO PATH [--expires 7d] [--uses N]` makes a
  link that downloads one file without a login until it expires (1
  hour to 30 days) or its uses run out, under the name the format's
  clients get it by (npm's `<name>-<version>.tgz`, Cargo's `.crate`,
  NuGet's `.nupkg`), and takes the path clients download it at as
  well as the repository's; only its hash is kept, writers list and
  revoke links (`share list`, `share revoke`), their audit rows are in
  the repository's Activity, and redacted and quarantined files stay
  refused.
- `pkgpod repo token create REPO NAME` makes a repository token: no
  person's, reading that repository alone (not a group with it),
  revoked by its admins and with the repository, carried by `admin
  export --tokens`.
- `pkgpod repo scan <repo>` (`POST /api/v1/repos/{repo}/scan`) scans
  every version a hosted repository keeps for secrets, each file once,
  says every path and version each finding is at, changes nothing, and
  ends its log with the `pkgpod redact` commands to run, one per file.
- Webhooks are also told `held`, `released`, `rejected`, `state`,
  `redacted`, `unredacted`, `unlabel` and `delete`, and `label` when a
  rolling label follows a new version (`rolling: true`); a delivery
  error keeps the address without its query or credentials.
- A dump carries package states, redactions, held changes, first
  sightings and server hooks.
- Redacting a PyPI wheel redacts its `.metadata` (PEP 658) with it,
  and unredacting brings both back. Blobs that only images held for
  review use are refused, by digest, to those who may not write, a
  mount copies neither them nor a redacted blob into another
  repository, and referrers lists leave held-only manifests out; an
  OCI proxy refuses, by digest, the platform manifests of a
  quarantined tag's index. Pushing again what waits for review answers
  with the held change already there.
- npm repositories answer withheld and cooldown refusals as `{"error":
  why}`, so npm prints the reason; npm search's latest leaves hidden
  and quarantined versions out.
- `pkgpod explain` also says when a proxy's `include` or `exclude`
  leaves a name out. A repository of a format without package names
  refuses publish_rules only when a change sets them (rules it kept,
  from an import, are left, with a warning). ansible-galaxy's import
  task for a held upload that was rejected says failed (`error.code`
  rejected). docs/usage/supply-chain.md is a guide to all of this,
  with which format supports what.
- A quarantined version's files are refused in every version the
  repository keeps (labels, `@<n>/`, npm's `-/label/`, the console's
  download, share links, exports), with the files served beside them
  (a NuGet `.nuspec`, a deb source package's tarballs, a Maven
  artifact's files, a Go `.mod`); a quarantined OCI tag withholds its
  whole image by digest, in hosted repositories and proxies, but for
  layers another tag uses. Promote, copy and hotfix refuse (409) what
  their source withholds, and a hotfix pulls only available
  dependencies. A files proxy no longer streams a redacted file again
  after an eviction, and a Maven proxy refuses a quarantined
  SNAPSHOT's files.
- What a repository's rules refuse (publish_rules, replace, an
  immutable tag, a name a proxy fetched first) is refused at upload,
  never held, and a held upload is released as its uploader's. Release,
  reject and expiry write their audit row in the same transaction. An
  upload of a name that came in by import or promote publishes it here.
  A dump import loads states and redactions before it publishes.
- A client whose upload a hook refused is told which hook and the
  first line of its reason; what the hook wrote is kept for admins.
  The scanner reads a zip behind a launch script and shares one budget
  and time across an upload; a command hook whose children keep its
  output open no longer holds the server. Writers who are not admins
  see that an upload was held or warned in Activity, not what the
  checks said. A share link lasts no longer than the token that made
  it, and a CI token from a trust rule makes none; Activity names
  share links' repository. `pkgpod repo set` sends a JSON list or
  object as JSON, so `publish_rules=[]` clears them.
- Proxy cooldowns fail closed (503) when first sightings cannot be
  read or written; a Go version is dated from the proxy's first sight
  of it after the module's first document, a PyPI file by its own
  upload time (a file added to an old release is held while new), and
  Go versions with capitals match their states and cooldown.
- A quarantined Terraform provider version's `SHA256SUMS` and
  `SHA256SUMS.sig`, and a quarantined or redacted Maven file's
  checksums and `.asc`, are refused with it; redacting a Maven file
  redacts them too. NuGet search leaves hidden and quarantined
  versions out, and a files proxy answers a HEAD of a redacted file it
  no longer keeps with 410, as it answers a GET.
- A share link to a file of a repository with an address of its own
  is on that address, at `/.well-known/pkgpod/share/<token>`;
  `/share/<token>` on the console's listener keeps working.
- An OCI proxy refuses what it could not read whole of a quarantined
  image, and follows the tags it keeps or evicts on the next request;
  an error reading held changes refuses an OCI manifest or blob
  instead of serving it.
- A Go module that has only pseudo-versions is first seen by the first
  version asked, so the cooldown holds its later pseudo-versions back
  and hosted repositories must claim its name. The daily run forgets
  hosted repositories' first sights that no kept version holds.
  `pkgpod explain` says when a cooldown ends in words, and `pkgpod
  repo scan` names a current npm scope's files by their path.
- npm: of two first publishes checked at once, one tagged beta no
  longer takes `latest` from a version published while it was
  checked. `pkgpod state … available` on a proxy says when opening the
  version's cooldown failed after its state was taken off
  (`open_failed`); the state change is audited and told.
- A galaxy task of a held import still says how its change ended
  after a dump and import (its link ends with the change: at once on
  release, after `audit_days` on a reject or expiry). The console's
  webhook form keeps the events it has no box for. `pkgpod admin
  import` of a dump made with `--blobs none` (the default) says it
  needs `--blobs-from`, and refuses one that is not a directory.
- A held OCI push that is rejected or expires leaves nothing it alone
  brought (its manifests, the index children pushed by digest, their
  configs and layers) pullable by digest: they answer 404 until pushed
  again or a tag reaches them, and dumps carry that; layers that a
  tagged image shares stay served. A proxy, with or without a
  cooldown, sees a name upstream when it serves one of its files by
  path (a Go module's pinned `.info`, `.mod` or `.zip`, a Maven jar,
  an OCI manifest by digest), so a hosted repository claims the name
  before its first upload; no version is dated by that.
- OCI referrers leave out what a rejected push alone brought, and a
  rejected manifest has none. A manifest held for review is given by
  its digest to who may write, as it was pushed, and an index's push
  takes in a child held on its own. A push released after another
  moved its tag is summarized by its digest; an npm publish names the
  dist-tags it set. A referrer held for review is listed to who may
  write. An index's push leaves out of its checks the children they
  passed or warned of at their own push within a day, and is held
  with a child held for review.
- Redacting a file also withholds what is beside its beside files (a
  Maven jar's signature's checksums); unredacting it brings back those
  redacted with it, not one redacted on its own. The redactions list
  says which file each was redacted with (`with`), and dumps carry it.
  `pkgpod redact REPO sha256:<hex>` takes a blob any kept version
  references, as `pkgpod repo scan` prints it (an older OCI layer).
- Deletes, yanks and unlists (Helm, RubyGems, NuGet, Conan, OCI) and
  the console's Debian dists act with the caller's admin role and
  reads, as uploads do; an applied plan is checked as whoever applies
  it. A label is a snapshot: its index can list a version quarantined
  later, which is still refused at download.
- Imports follow the repository's `replace` and `publish_rules` as the
  user who starts them (the checks still skip them; `pkgpod repo scan`
  reads what came in), with the caller's admin role read again as
  the change is committed; an import job's log has its change's
  warnings (only how many where the repository reads `deps_from`).
  `admin import` of a dump is not judged, its versions' origin is
  marked `"dump": true`, and it writes an audit row with what it took
  in, shown in Activity. A galaxy task id the server did not give
  answers 404.
- The console: a repository's Held for review tab (shown while any
  upload is held) and a page for each held upload, with what the
  checks found, each check's answer and the files, and Release… and
  Reject… (with an optional reason); repository admins get a line on
  the home page, counted by the bell. Package pages show each
  version's state and redacted files, with why (who and when, and
  Hide…, Quarantine…, Make available…, Redact… and Serve again…, for
  its admins); a proxy's package page lists the versions seen
  upstream, when each was first seen, its state and when a cooldown
  lets it through. Repository settings gain Checks before publishing,
  After publishing, Names and replacing (with Claim a name…) and
  Cooldown, for its admins, without the settings its format ignores;
  Server → Hooks lists, adds, changes, tests and removes hooks; Scan
  for secrets, from a repository's ⋮ menu, ends on a job page with
  Redact… for each file and Redact all…. Package pages say why a
  version is not served (from explain; who and why, and Review it for
  a held change, to admins), and Make available… on a proxy opens a
  version its cooldown holds back early. Repository admins make
  (shown once), list and revoke repository tokens and share links
  under Settings,
  Who can use it, and People lists repository tokens for server
  admins; Share… on a file's row (Browse, package Files) makes a link.
  Browse shows Redacted or Quarantined instead of Download (Download
  for a look, to admins), the Versions tab shows its admins what the
  checks warned of and what hooks noted, and the Upload drawer says
  when an upload is held for review, linking to its page.

Operations:

- `pkgpod admin check [--deep [--mirrors]]` checks that every version
  reads whole and every blob it names is stored (and, deep, has its
  hash; the blobs only versioned mirrors name with `--mirrors`, which
  is refused without `--deep`), and that
  the audit log's hash chain holds; it gives the total when there are
  more problems than it lists. Each blob damaged or missing is named
  with what it affects: the versions that name it (the current one,
  the labelled ones, the newest others), where in them, and the
  proxies' caches. Like the server, it reads the storages' marks
  first, and skips and names a storage offline rather than finding its
  every blob missing; `admin backup` and `admin export` are refused
  while one is.
- The audit log: each row has what its target is, a repository's id
  and a hash chained to the row before, so a row changed or removed by
  hand shows (the daily run checks it, `/metrics` has
  `pkgpod_audit_chain_broken`); rows older than `audit_days` (0, the
  default: none) go in the daily run, which `pkgpod cleanup` runs
  now, unless the chain is broken. `admin export --audit` writes them
  with their hashes.
- `pkgpod admin backup <dir>` and `pkgpod admin restore <dir>`: the
  database, signing keys, job logs and content stores (mirrors' trees
  and versioned mirrors' versions with `--mirrors`; without it those
  versions and the files only they name are left out, as a dump leaves
  them, and the backup names the protected labels left out and each
  group that pins one), while the server runs. Copied files keep their
  times, and a file of two names is copied once.
- `pkgpod admin token --user <user> [--admin] [--repos ...] [--expires
  <days>] [--name ...]`: a token for a user there is, made on the host
  with the server stopped or running, as the API makes the user's own
  (it writes at most; `--admin` is of role admin, a server admin's
  only), printed alone on stdout, its audit row by `host`: an admin
  token after an import without the admin's password.
- `pkgpod admin export <dir>`: a portable dump, rows by name rather
  than by id (users, rights, pages, settings, listeners, keys, each
  repository's settings and current tree, proxies' caches), for data
  that has to cross a change of the database schema. Its blobs stay in
  the stores or are hard-linked or copied in (`--blobs`); blobs it
  names that are missing or marked damaged by a check are listed, not
  carried, and it exits 1. A protected label
  on a version before the current one stops it, unless
  `--drop-protected-labels` leaves the label out. The current version
  goes with where it came from and what its checks found, its labels
  pinned or rolling; the import's version of it is an import's that
  names the version it was and where that came from, and holds where
  each of its files appeared as of itself. `pkgpod admin
  import <dir>` takes one into a new data directory: keys checked by
  fingerprint, the server's rows at once (every server setting read
  again as this build reads it, one it refuses or does not know left
  out with a warning), each repository whole or not at all (blobs from
  the dump or `--blobs-from` stores, one its storage has marked damaged
  written over with a good copy; its `"public": true` or `false`
  of a development build taken as `visibility` `public` or `private`,
  with a warning), each tree reported the same as
  exported or not; trust rules are made again, as it prints, and so
  are API tokens unless the dump carries them (`--tokens`, all but
  those trust rules gave, which CI jobs get again): those it
  carries are taken in, each working with its secret as before (an
  entry of a repository not taken in dropped, a token left with none
  of its entries left out, each said). The secrets the server keeps
  sealed (authenticator apps' seeds, sign-in integrations' secrets,
  proxies' upstream secrets) are in a dump only with `--secrets`,
  unsealed, and the import seals them with its own key; without it
  the import counts what it left out and says what to set again (an
  authenticator app is turned on again; recovery codes and security
  keys come either way). A dump carries the package
  names each repository has held
  (`names.jsonl`), so that a group still keeps them from its proxies
  after the import; one an older build made has none, and is taken
  in as before. The import ends by naming each storage the server will
  find offline (one taken over in place holds the old server's mark),
  with `pkgpod storage adopt <name>`.
- `pkgpod serve` holds a lock on `<data_dir>/pkgpod.lock` (its pid in
  it): a second server on the same data directory is refused. At start
  it removes what a stopped or killed server left half done (import
  staging, `state/.<id>.import` beside the mirrors' state, by the
  repository's id, and partial uploads).
- Stopping answers the requests in flight (30 s) and gives the jobs it
  stops 10 s to end; they are recorded `stopped`, "the server
  stopped", as are those of a server that was killed, at its next
  start. Then each stopped sync or republish that is its repository's
  newest of its kind runs again, as a new job by `server` (its
  `retry_of` the stopped one), until three runs of it have started;
  an import is not run again. The repository's status, the console's
  jobs and `/metrics` (`pkgpod_jobs_stopped`, `pkgpod_jobs_retried`)
  say so. The data survives the server being killed. The Debian
  package's unit sends SIGTERM to the server alone, kills what is left
  once it is gone (`KillMode=mixed`), waits 60 s and allows 65536 open
  files.
- Connections: an idle kept-alive HTTP/1 connection is closed after 3
  minutes (keep a reverse proxy's idle connections to it shorter); a
  connection's first bytes must come within 30 s and a TLS handshake
  within 10 s; an HTTP/2 connection that has sent nothing for 30 s is
  pinged and closed if it does not answer within ten minutes (a client
  reading a long download slowly answers late).
- Mirrors sync when asked or on their `schedule` (cron, read as Vixie
  cron reads it, where summer time begins and ends too; a step larger
  than its field's range, or a schedule that matches no day of any
  year, is refused; one kept from before that the scheduler does not
  read is warned of once, and doctor fails it). The console's
  Schedules page and `pkgpod schedule` show every mirror's schedule,
  next and last sync, and the syncs of the next 24 hours with what
  each will wait for;
  `pkgpod schedule pause` stops scheduled syncs until resumed. At most
  `syncs_per_storage` syncs (2) run at once on one storage; the others
  queue. A failed rsync pass reports rsync's first error line.
- A mirror with `versions=true` keeps each sync that went well as a
  version: the files the sync changed are hard-linked from its tree into
  the repository's store (where the store refuses the link, as on
  another filesystem or a union filesystem's branch, the version fails
  and says why, unless `versions_copy=true` copies such files while the
  disk takes new bytes), and the tree
  is committed with the sync (and the upstream's archive serial) as its
  origin; a sync that changed nothing makes none. The current files are
  still served from the tree; earlier syncs from the store at `@<n>/`,
  `@<label>/` and `@<time>/` (a re-signed deb mirror's Release files
  signed with our key, without the upstream's `Valid-Until`, checked
  against the keyring as the version was made, so a key dropped from it
  since keeps the syncs kept), with
  labels, diffs, retention (`keep_versions`, default 0: by age alone;
  `keep_days`, 30) and the collection as for a hosted repository, which
  never touches the tree. The first version hashes the whole tree once,
  resumed by the next sync where a sync stopped (what it hashed appended
  to a cache in the mirror's state, never rewritten whole at each
  save), its progress in the job's log; later ones look at every file
  and hash only those whose size or time (to the nanosecond) changed,
  and commit their change as they read it. Set back to
  `versions=false`, a mirror's versions go by its retention, the last
  one too (labelled ones while labelled; `pkgpod admin check` and the
  daily scrub still read their blobs), and a version's number is
  never given again. A dump holds no mirror's
  versions; a mirror taken in again with its tree and state in place
  hashes nothing again. Its versions record only their by-hash names
  (rpm: repodata) for the blob search and earlier snapshots' indexes,
  forgotten as the collection removes the files. A re-signed one
  with an address names its snapshots in the Release files it signs
  (`Snapshots: <first
  address>@@SNAPSHOTID@/`, where the upstream's Release has an Origin
  or a Label; `repo show` and the doctor warn of a dist whose has
  neither), so `apt update --snapshot` reads its syncs with nothing
  set on the client; a re-signed mirror's Release no longer carries
  the upstream's `Signed-By`, with which apt would refuse the next,
  nor its `Snapshots:`, which names the upstream's snapshots our key
  does not sign. A sync is exported as a hosted version is (`pkgpod
  export mirror@label`): its links as symbolic links, and a re-signed
  one's Release files and `key.asc` as its snapshot address makes them,
  under the dist a link in `dists` leads to too.
  `pkgpod diff --packages` compares a deb mirror's syncs by the
  Packages and Sources they hold differently, of the components a
  change of their dists touched (their pools are not compared), within
  30 seconds and 100 000 packages that differ (past them it is
  refused, to be compared by path).
- Jobs: syncs, imports and the server's republishes, one at a time per
  repository, each with a log (streamed live in the console, in
  backups); a job's id is never given again. Ended jobs older than
  `jobs_days` (90) go with their logs in the daily run, each
  repository's newest ten kept.
- Storages: each directory holds its storage's mark
  (`.pkgpod-storage`, its name and id), written by `storage set` into
  an empty directory (one holding other files is refused, 409, and an
  empty one for a storage that holds repositories, a disk not mounted,
  unless `--empty` says to start it so). A
  storage whose directory lacks its mark as the server starts (a disk
  not mounted, another server's storage) is offline: its repositories,
  and groups listing one, answer 503, nothing is written or collected
  there, and `storage list`, a status and `/metrics` say so, while the
  other storages serve. `pkgpod storage adopt <name>` takes files that
  are the storage's for its own.
- Disk space: each filesystem holding an online storage or the data
  directory is read as the server starts, every 30 seconds, after a
  507 and when the disk settings or storages change; it is `ok`,
  `warn` or `refuse` by `disk_warn_percent` (85) and
  `disk_refuse_percent` (95), 0 turning either off. At `refuse` no new
  bytes go to that disk, refused before the body is read with a 507 of
  code `disk_full` that says how full and the threshold: uploads,
  publishes and registry pushes to the repositories there (to every
  repository while the data directory's is), and the start of a sync
  or an import (a scheduled sync is skipped). Reads, deletes and
  yanks, labels, promotions, collections, logins, a running sync and
  proxies' caching go on. The storage list gives each storage's
  `used`, `free` and `state`, and the console's Server page, Storage,
  each filesystem's (the data directory's too).
- Read cache: a storage on slow disks may have one on a faster disk
  (`pkgpod settings --storage-cache hdd=/var/cache/pkgpod:500`). Blobs
  and mirrors' tree files read twice within 10 minutes (under 1 MiB, at
  once) are copied there in the background and answered from there
  alike; a blob only while it is in the store, so one lost from it is
  still a 500. It stays under its size and leaves 5% of its disk free,
  dropping the least recently used first, in an order of use that
  outlives a restart. `/metrics` and doctor show each cache.
- The last garbage collection (daily or `pkgpod gc`, not a dry run),
  the last scrub and the last check of the audit log are kept, failed
  or not: when, how long, `ok`, `problems` (a broken chain, files
  damaged or missing) or `failed`, what each counted, and when one last
  went well and last failed. A
  collection a broken version stops is no longer only a log line: the
  console's what needs you and the Server page's Health mark the last
  one failed, with why.
- Garbage collection lets commits go on: it marks what stays without
  the lock commits take, and removes in short rounds, marking first
  what was committed meanwhile; a large directory changed in one file
  is marked by its new parts only. One collection runs at a time:
  another (the daily one, another admin's) waits for it, a dry run
  does not. A change whose new files reference blobs a collection
  removed (an image's layers) is refused as stale.
- A daily scrub, after the garbage collection: every blob a version or
  a proxy's cache names is checked to be there with its size, and a
  share of them read through for its sha256, so that every one is read
  in `scrub_days` days (30; 0 hashes none), at most 50 MiB/s and
  resting while the server is busy; a storage offline, or one whose
  mark went since the start, is skipped and said. A blob damaged or
  missing that only proxies' caches name is forgotten and fetched
  again when next asked; one a version names is never moved or
  removed, but told with every version, label and path that names it
  (an error in the log, an audit row on each repository, the `server`
  event, its run kept `problems`). A blob found of other bytes or of
  another size is marked so, and told by every check and scrub after
  until the next write of the same content (an upload, a proxy's
  fetch) replaces it though it has the right length, or a deep check
  reads it whole. A blob that could not be read, tried twice, is told
  and nothing more is done of it.
- Doctor says what is wrong, each finding `ok`, `warn` or `fail` with
  the command that fixes it, and fixes nothing: `pkgpod admin doctor`
  on the server's host, the server stopped or running (the
  configuration file, the data directory's owner and modes, the
  database, its schema and `quick_check`, the storages' marks, the
  disks, signing keys and their expiry, signing keys and the keyrings
  of deb mirrors that do not sign again by apt's signature policy as
  apt applies it (SHA-1 self-signatures, SHA-224, version 3 keys, DSA
  and RSA under 2048 bits fail; Brainpool and RSA under 3072 bits warn
  until apt refuses them in 2028 and 2030; an older self-signature apt
  accepts still counts; a mirror's key is told once apt refuses all it
  may sign with, and only warns, being the upstream's; the server's own
  by the key it signs with), deb
  repositories whose `Snapshots:` line apt would ignore (above),
  mirrors' schedules that do not read, TLS
  files, the listeners'
  addresses, the limit of open files, the kernel's clock, the last
  runs, the settings); `pkgpod doctor` from any host (the server
  reached and its certificate, the CLI's and the server's versions,
  the token's expiry, the clocks' difference) and, to a server admin,
  `GET /api/v1/doctor`, the running server's own (its listeners,
  storages, long jobs, upstreams, logins through a proxy
  `trusted_proxies` does not list, failing webhooks). A failure exits
  1, a warning only with `--strict`; `--json` prints the report. The
  console's Server page, Health, shows its quick checks, each with what
  fixes it.
- Webhook event `server`, for webhooks of every repository: the
  server's own alerts (a disk past a threshold or below them again, a
  scrub's problems, a failed garbage collection), each change of a
  state at once (the last one sent is the state now) and the same
  state again once a UTC day at most, so a chat or push hook hears of
  them without Prometheus.
- Mirror status: `/.well-known/pkgpod/mirrors.json` on every serving
  listener lists the host's mirrors the caller may read in tunasync's
  fields (status, last update, last start and end, next schedule, size,
  upstream), the upstream's host name alone below Write. An hourly lag
  watch asks each deb mirror with a schedule where its upstream stands
  (its trace's archive serial, one file of 16 MiB at most over rsync
  or a GET, else its dists' Release dates; one that has neither is
  ahead since found so): `pkgpod_mirror_behind_seconds`, the `behind`
  field, and a `mirror-lag` webhook event past the mirror's
  `lag_alert_hours` (24), to a webhook added after the lag was found
  too, and once it caught up. A sync's report `measure`s it: how long,
  and the memory peaks of the server, its cgroup and its rsync while
  it ran; after a good sync its tree's files and bytes (a file under
  several names once, as far as 262 144 such files are remembered; a
  versioned mirror's files are not, for the store's name alone),
  walked at most once a day, after the sync's job has ended (so the job
  is not held running while it is walked), one walk at a time. An rsync
  sync looks for `.rsync-partial` directories, and the temp files
  (`.name.XXXXXX`) an interrupted transfer left beside their files,
  only after a run that may have left them (one interrupted, or with a
  pass that did not exit 0). Its "rsync again" pass, on an upstream
  without `project/trace/_hierarchy`, logs one line saying so instead
  of rsync's two error lines. Making a mirror's console listing holds
  far less memory (each index read as a stream and dropped before the
  next, its strings kept once: 817 MB at most before, 255 MB after, on
  an 800-index test tree), and an rsync RPM, Arch or Alpine tree is
  walked once for its indexes at a sync's end.
  A mirror's last good sync is kept with its repository (`repos.synced`,
  and in its dump), not read from its jobs, which are pruned after
  `jobs_days`: `mirrors.json`, a repository's status, the mirror gauges
  of `/metrics` and `pkgpod schedule list` say it, and a mirror is
  said never synced only where its tree serves nothing. Its state
  directory goes with the repository (the lag watch no longer makes a
  deleted mirror's again, and drops its entry at once).
- Health and readiness without a login: `/healthz` and `/readyz` on the
  management listener, `/.well-known/pkgpod/healthz` and `readyz` on
  every serving listener. readyz is 503 while the server stops or its
  database cannot be read, on a serving listener while that one does
  not listen, and 200 `degraded` with reason codes for another
  listener not listening, a storage offline or a full disk; a
  server admin (a token or a console session, never a password) is
  told what each is about on the management listener. What readyz
  finds is kept a second.
- Requests at once: the serving listeners take `max_requests` (256; 0
  no limit), the management listener 64, counted until the answer's
  headers go out, a refused request's place given back before its
  body is read off; one more is answered 503 with `Retry-After: 1` at
  once (code `unavailable` on the API), and `pkgpod` asks again up to
  three times. A request body whose client sends nothing for 60
  seconds is cut.
- Republishing on the server's own (a job of kind `republish`): a deb
  repository with `valid_days` in the last day of its validity, and a
  repository whose signing key is no longer the one it was signed with
  (`key default` naming another, a key replaced, one imported again
  under its fingerprint with its expiry extended, a new RSA or usign
  key), checked at start, hourly and after a key changes. A re-signed
  mirror's `key.asc` is the key as it is now, at once.
- The public address of the console (`console_url`) and the GitHub
  action's place (`ci_action`) are server settings, which the install
  script and the console's CI examples name; without `console_url` a
  request's `Host` is used only when it is a plain host and port.
- The server logs to standard output, coloured only on a terminal and
  without time stamps of its own when that is the journal; its newest
  events are kept for the console's Logs and `pkgpod logs`. A download
  of a kept file or of a mirror's file that ends before its end says
  why there: a read error or a file short of its length (a warning), or
  its client gone (info, once a minute).
- Download statistics: packages served whole to a GET are counted by
  repository, day, package and version (indexes, HEAD, 304 and resumed
  ranges are not; an image pull is a GET of the manifest its tag
  names), written every few seconds and when the server stops, kept a
  year by default (`pkgpod settings --downloads-days`). `pkgpod
  downloads <repo>`, `GET /api/v1/repos/<repo>/downloads`, and the
  console's repository and package pages show them.
- A repository's status (`pkgpod status <repo> [--package]`, `GET
  /api/v1/repos/<repo>/status`): its version, packages by name and its
  files apart, downloads, a mirror's last sync, a package's latest
  version in the format's order.
- SVG badges at `/.well-known/pkgpod/badges/<repo>/<kind>.svg` on every
  serving listener (status, version, downloads, packages): open for
  public repositories; an internal or private one's need its badge
  token (`pkgpod badge <repo> --new`), which shows its badges and
  nothing else. The
  console's Settings, Advanced, has the Markdown for them.
- Cleanup rules for Debian, npm, Cargo, Helm and Go repositories (the
  formats whose version order pkgpod has as their clients do, and whose
  versions leave nothing behind): keep the newest N versions of each
  package, remove pre-releases after N days, remove versions not
  downloaded for N days (only once downloads have been counted and kept
  that long). Each package's newest version in each place clients pick
  from (a Debian dist's component and architecture) always stays. Files
  repositories remove old build directories (`cleanup_dirs`) the same
  way, keeping the newest and those a link points into, unless the link
  is in a build that goes too (a build linking into itself is not kept
  by that; a chain of links from a kept build is). A cleanup is a plan,
  previewed with `pkgpod cleanup <repo>` or in the console's Settings
  tab, and runs daily; a daily run that would remove more than
  `cleanup_max` versions removes none, and such a cleanup is previewed
  and applied by hand. Removed versions come back by rollback while
  retention keeps the version before; the space is freed when it no
  longer does.
- Group repositories for files, npm, PyPI, Maven, Go, Cargo and OCI
  (`pkgpod repo create <name> -f <format> -k group -s members=a,b`): one
  address that reads its members in order, hosted and mirror ones before
  proxies (a list that puts a proxy before them is refused; an imported
  one is read so). For each package the first member that has it answers
  alone (versions are not merged, so a package further down never adds
  to or outranks it); a proxy member whose upstream fails, keeping
  nothing for the name, ends the search with a 502. Names are compared
  by the key their clients take them by (pypi's PEP 503 name, a crate's
  with `-` as `_`, ...). A name a hosted member has held (from its first
  version on, removed since or not, and kept by the group when the
  member leaves it, unless `--release`) or one the group's `reserve`
  names never comes from a proxy member; its `block` names come from
  none, and its `release` names from a proxy again (a go group answers
  the refused ones 403, so that go stops there, but a path inside a
  module a hosted member has 404, as go asks each prefix of a package's
  path as a module, and a path above one 404 too, asked of no proxy);
  a proxy member is asked only for what its
  `include` takes and its `exclude` leaves.
  Listings, pypi's project list and npm's and cargo's search show each
  name once, the first member's, less what the group blocks. Readers
  of a group read its members through it (a group is read as open as its
  least open member, so while it has one that is not public its answers
  are private, as above; it may not be set more open than a member it
  lists, nor be given a member less open than itself); adding a member
  that is not public needs admin on it, a member's admin may take it
  out, and a member's name is shown only to the group's admins and its
  own readers; a deleted member leaves its groups. A group of npm, PyPI,
  cargo, Maven, Go or files may have a deploy member (`deploy`), its
  first, hosted: what is published through the group goes there, with
  the caller's own rights on it, and takes no name new to it that the
  group has from another member unless the group reserves or releases
  it (npm 403, cargo 409, PyPI 400, Maven and Go 409). Without one,
  publishing goes to a member. A hosted member, or a mirror that keeps
  its syncs as versions, listed `name@label` is pinned at that label
  (not in OCI groups): the group reads it as of the version the label
  names (a mirror's sync from the store while its tree moves on) and
  follows the label where it moves; the label must be there, the
  member is no deploy member, and the label is not removed while a
  group pins it (409, naming the groups the caller may read and
  counting the others).
- Proxy repositories (`-k proxy -s upstream=<registry>`): a registry's
  files fetched when asked for and kept (garbage collection keeps them),
  its metadata asked for again after `metadata_minutes` and served as it
  was while the upstream is not there (after waiting 5 s for it, then
  without asking it for a minute or until its late answer, which is
  kept all the same when it is in whole within that minute and nothing
  newer was kept meanwhile); names in `exclude` are never asked
  upstream, and where `include` names some, only those are; only the
  upstream and URLs its own metadata named are
  fetched, and a file whose digest is not the one its metadata gives is
  refused and not kept. The cache is managed by hand (`pkgpod cache
  <repo> list|pin|unpin|evict|prefetch|forget-lists`, the console's
  Packages tab of a proxy), with
  a size limit (`max_mib`) that evicts the least recently used unpinned
  files; a pinned file or tag stays served when the upstream drops it.
  The cache is forgotten when the upstream changes (what a fetch from
  the old one brings in after that is not kept); `forget-lists` drops
  its kept metadata alone, asked again, the files staying. `offline`
  keeps a proxy from asking its upstream at all: what is kept is
  served, a name never fetched fails as when the upstream is down. How
  its upstream answers is kept in memory (since when it fails, how
  often, why, its last 100 requests) and on `/metrics`
  (`pkgpod_proxy_upstream_failures_total`,
  `pkgpod_proxy_upstream_failing_since_timestamp_seconds`,
  `pkgpod_proxy_upstream_last_success_timestamp_seconds`). A proxy's
  or a mirror's upstream is shown to those who may write it, and with
  `show_upstream` to those who may read it too. In a group after
  hosted repositories, a proxy answers for what they do not have.
  A proxy of a private registry logs in with an upstream secret
  (below). Per format:
  - Go: a module's list and @latest are metadata; .info, .mod, .zip
    files.
  - Maven: maven-metadata.xml and a SNAPSHOT's files are metadata; a
    release's files are checked against the upstream's `.sha1`.
  - npm: the package document is kept as sent and served with its
    tarball URLs made the proxy's; tarballs come from where it says
    and are checked against its integrity.
  - PyPI: the upstream index's PEP 691 JSON is kept and served as JSON
    or HTML, its files through the proxy, each checked against its
    sha256.
  - Cargo: the sparse index's files are kept; .crate files come from
    where its config.json says and are checked against the index's
    cksum.
  - OCI: `upstream=docker.io`, a registry URL, or one with a name
    prefix; manifests by tag are metadata (a kept one served when the
    upstream has not answered in 5 s, as above), by digest and blobs
    are files, each checked against its digest; pinning a tag pins
    what it names.
  - Files: a file server's directories are read from its listings;
    files are asked for again after `metadata_minutes`, as a file
    server replaces files under the same name, and a kept one is served
    when the upstream has not answered in 5 s, as metadata is; a file
    not kept yet is passed to the client while it is stored.
- `/metrics` on the management listener for Prometheus: repositories
  (those the caller may read), versions, packages (names) and files,
  whether each is
  offline, mirrors' syncs, files served and downloads since start; to
  server admins the server's own: storages offline, each disk's size,
  free bytes, use and state, the requests in flight, refused and the
  limits, the last collection's and scrub's outcome, times and
  problems, the audit chain, settings rows going away, failing
  webhooks, and the process's memory, files and threads with its
  cgroup's memory.
- A release has the .deb files, the source package, static binaries
  for x86_64 and aarch64, `checksums.txt` and `THIRD-PARTY-NOTICES`
  (the licences of the crates the binary links, also in
  `/usr/share/doc/pkgpod`), all from the CI run that tested them, each
  with a build provenance attestation (`gh attestation verify`);
  `cargo deny` checks the dependencies' advisories and licences first.
  `SECURITY.md` says how to report a vulnerability.

Proxies fetch through one coordinator: requests for the same document
or file at once share one fetch, which goes on when they leave (for
files, up to eight such fetches for each proxy and 64 in all); of two
answers the one asked for later is kept, whichever lands first; a new
`upstream` stops the old one's fetches, and nothing they bring is kept.
A document is read up to 256 MiB, a file up to 4 GiB, cargo's
`config.json` up to 64 KiB and a maven `.sha1` up to 4 KiB; a fetch
waits a minute for headers and for each next bytes, with at most 32
connections to one origin. A proxy of a private registry logs in with
an upstream secret (`pkgpod repo secret <proxy> set basic|bearer`,
`/api/v1/repos/<repo>/secrets`): Basic or Bearer for one origin, sent
to that origin alone, written and never shown again (its origin, kind,
who set it and when are), sealed with `<data_dir>/secrets.key`, which
backups hold; `admin export` leaves the secrets and the key out, and
`admin import` prints the commands that set them again. A mirror with
an http(s) source (of any format) takes one the same way, for its
source's origin, and sends it to that origin alone.

An OCI proxy fetches the same way: a layer not kept yet is streamed to
its clients while it is kept, and a HEAD of one asks the registry's
HEAD alone. It reads its registry's answer as one of three: there; not
there (a 404: a 404 or 410, an error code that says unknown, or, to a
proxy without a secret, a 401 or 403 that says `DENIED` or
`UNAUTHORIZED`); or not asked (a 502, unless a tag's manifest is kept).
What it could not store is a 500 (507 on a full disk), and a reference
neither a tag nor a digest is refused (400) before anything is sent. It
reads a manifest up to 4 MiB, a blob up to 16 GiB and a token reply up
to 64 KiB, sends a Basic secret to a token realm only of the registry's
own registrable domain (by the public suffix list: Docker Hub's
`auth.docker.io`), never from https to http, asks a realm elsewhere for
an anonymous token, and keeps its tokens for its upstream and secret as
they are. In an OCI group, a proxy whose registry could not be asked
ends the search for a tag with its 502; for a digest, the next member
is asked, and the group answers 502 only when no member has it and a
proxy failed.

Before 0.1.0 is tagged, to decide:

- whether `/api/v1` is under the same promise as the data, or may
  still change;
- whether a group's readers may tell the names it keeps from others:
  one it blocks, and one it holds or reserves that no hosted or mirror
  member has, are answered in words of their own (`blocked in this
  group`, `kept for this group's own members`), not as a name no
  member has, so any reader can find them out by asking, though the
  patterns are shown to the group's admins alone;
- whether a proxy's `include` and `exclude` stay shown to every reader
  of the proxy, or, as its `upstream`, only to those who may write it;
- whether a maven pattern in path form (`com/acme/x`) is refused:
  `reserve`, `block`, `release`, `include` and `exclude` compare
  `groupId:artifactId` (`com.acme:x`), so it matches nothing, and is
  taken without a word;
- whether a maven group's `reserve` is to keep a groupId's own
  `maven-metadata.xml` (`com/acme/maven-metadata.xml`, where plugin
  prefixes are listed) from its proxies: that file is read as the
  artifact `com:acme`, so `com.acme:*` does not keep it.
