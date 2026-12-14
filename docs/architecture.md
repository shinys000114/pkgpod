# Architecture

How pkgpod is put together: its crates, its data, and what happens to
a change and to a request. Names are those of the code; read the
module's doc comment for more.

## Crates

One binary, `pkgpod`, built from a Rust workspace (`crates/`: `core/` the base, the engine, `proto` and `net`, `formats/` one crate per format, `mirror/`, `server/`, `cli/`):

- **`pkgpod`**: the binary. `pkgpod serve` runs the server; every other
  command is a client of the JSON API (`--url`, `--token`, `--json`),
  except `pkgpod admin ...`, which works on the database directly
  (password, unlock, backup, restore, export, import, check, doctor).
  Built without its feature `server`, it is the client alone (no
  `serve`, no `admin`, no `pkgpod-server` linked): the builds for Linux
  x86_64 and aarch64 the server's package carries and `/cli/` hands out
  (`ops/cli_dl.rs`, from the configured `cli_dir`; the server's own
  binary for its own platform where none is there).
- **`pkgpod-server`**: everything that answers a request. The serving
  listeners (`serving/mod.rs`, `routes.rs`, `ops/listeners.rs`), the
  formats compiled in and what it asks of each (`registry.rs`), what
  it lends the formats' client protocols and which requests are theirs
  (`protocols/`: `npm.rs`, `cargo.rs`, `oci/`, `nuget.rs`, ...; the
  one way a request's versions are written, its `Writer`, `write.rs`;
  formats' own state, `kv.rs`), proxy
  and group repositories and host pages (`serving/proxy.rs`,
  `group.rs`, `hosts.rs`), the fetch coordinator, whose fetches are
  tasks of its own that a stopping server aborts (`fetch/`: `mod.rs`,
  `flight.rs`, `follow.rs`, and `backend.rs`, its side in the server),
  the management listener with the API (`api/mod.rs`, `openapi.rs`,
  `secrets.rs`, `logins.rs`, `teams.rs`, `labels.rs`, `storages.rs`,
  `trust.rs`; its errors' envelope, `envelope.rs`; what each of its
  routes and each change of the console does, read, change or
  destroy, `classes.rs`) and
  the console (`console/`, askama templates, htmx), rights, login
  locks, trusted publishing, signing keys and proxies' sealed upstream
  secrets, the audit log's hash chain (`auth/`: `mod.rs`, `lockout.rs`,
  `oidc.rs`, `keys.rs`, `rsa_key.rs`, `usign_key.rs`, `seal.rs`,
  `audit.rs`), jobs (`jobs/`: `mod.rs`, `import.rs`, `republish.rs`,
  `cron.rs`, `schedules.rs`), cleanup rules, backup and restore, dumps
  (`jobs/cleanup.rs`, `backup.rs`, `dump/`), download counts, status
  and badges
  (`serving/stats.rs`, `status.rs`, `badge.rs`), and what runs the
  server (`ops/`, see [Running the server](#running-the-server)): its
  settings, the limit of requests at once, health and readiness, its
  disks, the daily run and the runs it keeps, doctor, metrics,
  webhooks, the CLI it hands out, and the one `Egress` every fetch
  from elsewhere goes out by (proxies, mirrors, imports, webhooks,
  OIDC issuers; `App::egress`).
- **`pkgpod-engine`**: repositories of any format, their versions as
  state trees, labels, rollback, promotion, retention, the catalog,
  the names hosted repositories have held and what a group's members
  may be, with its deploy member's guard (`group.rs`), storages' marks
  (`storage.rs`), the proxy cache table, proxies' upstream secrets as
  the server sealed them (`secrets.rs`), garbage collection and the
  consistency check.
  It defines the `Format` trait and never looks inside a blob.
- **`pkgpod-proto`**: what a format's client protocol is held to and
  given, whichever crate serves it: the rights rule (`gate.rs`), how
  long an answer may be kept (`cache.rs`), request and reply bodies
  and replies (`body.rs`, `reply.rs`), forms and queries (`form.rs`,
  `query.rs`), what it asks of the server (`host.rs`), what a
  format says of its trees' files (`tree.rs`), of its proxies and
  groups (`rules.rs`), which member of a group answers a name
  (`group.rs`, `choose`), and the port of the
  server's fetch coordinator: what a proxy asks for, what it is
  answered, and the upstream the coordinator asks (`fetch.rs`).
- **`pkgpod-base`**: the SQLite database with per-component migrations
  (`db.rs`), the content store (`store.rs`), sha256 digests
  (`digest.rs`), a small zip reader (`zip.rs`), a YAML loader that
  bounds what aliases expand to (`yaml.rs`), and addresses (`addr.rs`):
  one parse of a mirror's source, a proxy's upstream, an import's
  source, a repository's own address and the URLs metadata names, by
  the parser the HTTP client uses, into a typed value with a normal form
  and no place for a password; and the class of an IP address
  (loopback, private, metadata service, ...) that the reach of a fetch
  is decided by.
- **`pkgpod-net`**: what fetches from elsewhere go out by (`Egress`):
  every outbound HTTP client, held to a reach (global addresses only,
  or also internal ones for the trusted host of an address a server
  admin set), and the server's `upstream_allow`, which opens names and
  networks to every fetch (`allow.rs`). A client's resolver drops the
  addresses outside its reach at connect time; a host written as an
  address, which no resolver sees, is checked before a request and at
  each redirect; redirects stop after five hops and never go from
  https to http; `HTTP(S)_PROXY` in the environment is never used
  (`policy.rs`, `egress.rs`). With the server's `egress_proxy` set, the
  proxy resolves names, so the check sees host names only and is
  weaker. rsync is run against the checked address in place of the
  name, with its environment cleared, and never through the proxy.
- **`pkgpod-mirror`**: the engines that fetch from elsewhere, from a
  parsed source: apt archives over HTTP following their Release files
  (`http.rs`, `release.rs`), dnf, Arch and Alpine repositories over
  HTTP following their indexes (`rpm.rs`, `arch.rs`, `apk.rs`, with
  what they share in `pkgs.rs`), all through the Egress client they
  are given (`fetch.rs`), rsync (`rsync.rs`, which runs the rsync
  program against the address the Egress checked, its environment
  cleared), plain trees from HTTP directory listings
  (`files.rs`), the known hashes of received files (`cache.rs`),
  Debian's trace files (`trace.rs`), and a
  registry client for importing OCI images and for OCI proxies
  (`oci.rs`).
- **One crate per format**: `pkgpod-deb`, `pkgpod-files`, `pkgpod-oci`,
  `pkgpod-pypi`, `pkgpod-npm`, `pkgpod-cargo`, `pkgpod-go`,
  `pkgpod-apk`, `pkgpod-rpm`, `pkgpod-helm`, `pkgpod-maven`,
  `pkgpod-gems`, `pkgpod-arch`, `pkgpod-nuget`, `pkgpod-composer`,
  `pkgpod-conda`, `pkgpod-cran`, `pkgpod-pub`, `pkgpod-ipk`,
  `pkgpod-terraform`, `pkgpod-galaxy`, `pkgpod-conan`, `pkgpod-swift`.
  Each implements `Format`, and a format whose clients speak more than
  static files has its protocol there too (`src/protocol.rs`, OCI's
  `src/protocol/`); see [format-plugins.md](format-plugins.md).

Dependencies (normal ones; tests add a few):

```text
pkgpod ─────────────┬──> pkgpod-server ─┬──> pkgpod-mirror ──> pkgpod-deb, pkgpod-apk
                    │                   ├──> pkgpod-<format> (all 23)
                    │                   ├──> pkgpod-net
                    │                   ├──> pkgpod-proto
                    │                   ├──> pkgpod-engine
                    │                   └──> pkgpod-base
                    └──> pkgpod-deb, pkgpod-base

pkgpod-<format> ──> pkgpod-proto ──> pkgpod-engine ──> pkgpod-base
                    (and the engine and the base directly)
pkgpod-ipk ──> pkgpod-deb            (control files, package reading, version order)
pkgpod-mirror ──> pkgpod-base, pkgpod-net, pkgpod-deb, pkgpod-apk   (and through them the engine)
pkgpod-net ──> pkgpod-base
```

The formats compiled in are the rows of the server's registry
(`registry.rs`), whose formats `pkgpod_server::formats()` lists; the
engine is opened with that list (`Engine::open`) and the server's keys
as its `Signer`.

## Data on disk

The configuration file holds only what is needed to start
(`data_dir`, `listen`, `tls_cert`, `tls_key`, `log`; default
`/etc/pkgpod/pkgpod.toml`). Everything else is in the database and is
changed through the console, the API or the CLI.

```text
<data_dir>/
  pkgpod.db                 the database (SQLite, WAL)
  pkgpod.lock               held by the running server, its pid in it
  admin-password            the first admin's password, on a new database
  keys/<name>.asc, .pass    OpenPGP secret keys (kept by pkgpod, no gpg)
  rsa/                      the RSA key (apk) and the usign key (opkg)
  secrets.key               what proxies' upstream secrets are sealed with
  jobs/<id>.log             job logs
  storages/main/            the storage main, unless set elsewhere
    .pkgpod-storage         its mark: its name and id
    store/<2 hex>/<sha256>  blobs (store/tmp: blobs being written;
                            <sha256>.files: a .deb's file list); a
                            versioned mirror's are links of its tree's
    trees/<repo>/           a mirror's received tree
    state/<repo>/           what a mirror engine keeps between runs
                            (versions/: what its versions' reads hashed)
    state/.<id>.import/     an import's staging (and
                            .<id>.import-cache), by the repository's
                            id; no repository name starts with a '.'
```

A **storage** is a named directory (`pkgpod storage`); each repository
lives in one (`main` by default), and its blobs are in that storage's
store. Its directory holds its mark, `.pkgpod-storage`, with its id
(`pkgpod_engine::MARK`, engine `storage.rs`): written into an empty
directory as the storage is set, and by `storage adopt` or a restore.
As the server starts, a storage whose directory does not hold its mark
is offline (`Engine::check_storages`): the engine refuses writes there
(`Error::Offline`, a 503), GC and the start's cleanup skip it, and the
serving layer answers its repositories, and groups listing one, 503.

### The database

One SQLite file, one writer and a few readers (`pkgpod_base::db::Db`).
Each component owns its tables and brings an ordered list of
migration steps (`schema.rs` in the engine and in the server); the
`schema` table records how many of each are applied and a digest of
them, so a database whose steps were others is refused rather than
opened. Before the first release the list is one baseline, edited in
place; the release freezes it, and later steps are only appended.

- Engine: `storages` (each with an id of its own, kept when its path
  changes), `repos` (name, format, kind, storage, settings as
  JSON, current version, whether a server admin set its address last,
  its upstream generation; its id, AUTOINCREMENT, is never given
  again, so what holds one never finds another repository),
  `versions` (with where a deploy came from, when a CI's token made
  it; its `origin`; whether it is `detached` from the line of current
  ones; when the next one `replaced` it; its `checks`), `checks` (what
  the checks of versions' trees found, once for each result, by its
  SHA-256: the versions that found the same share a row, which goes
  with the last of them), `labels` (protected or not, pinned or
  rolling), `seen` (each path of a repository's served trees that held
  each blob, from the version that first did), `objects` (tree objects),
  `catalog`, `cache` (proxy caches, each row with the fetch it came
  from), `names` (every name a hosted repository has held, and those
  a group keeps of members that left it), `upstream_secrets` (what a
  proxy logs in to its
  upstream with, per origin, Basic or Bearer, sealed by the server with
  `<data_dir>/secrets.key` and bound to its repository, origin and
  kind).
- Server: `users`, `teams`, `team_members` (each a member or an admin
  of the team), `grants` (on a repository by its id, dropped with its
  row, or on every repository), `trust_rules`, `tokens` (each made by
  `token create`, `pkgpod login` or a trust rule, with its role; a
  trust rule's with its CI job's claims, which the versions it makes
  keep), `publish_tokens` (with theirs too), `oidc_seen` (OIDC tokens
  exchanged, until they expire), `login_locks` (password logins locked
  after too many wrong ones), `sessions`, `listeners`, `keys`,
  `settings` (server-wide, an admin's), `state` (the server's own
  markers), `audit` (with what
  each row's target is and a repository's id, which its Activity
  selects by, and its hash in the chain), `jobs` (of a repository by
  its id, dropped with its row; an id never given again; with the job
  one runs again),
  `format_state` (formats' own state of their repositories, by the
  repository's id: the database drops it with the repository's row;
  a row past its expiry is dropped when garbage is collected),
  `downloads`, `badge_tokens`, `webhooks` (a template hook with its
  body and content type), `webhook_deliveries`,
  `host_pages`.

## Repositories

A repository has a name, a format, a kind, a storage and settings.
Settings are described by a schema (`pkgpod_engine::settings::Field`):
the common ones (`description`, `urls`, `visibility`; for hosted
repositories `keep_versions`, `keep_days`, `label_path`,
`label_note_required`; for proxies `upstream`, `metadata_minutes`,
`max_mib`, `exclude`; for groups `members`), the cleanup rules for
formats that have them, and the format's own. A mirror's format gives
how it syncs (rpm, arch and apk `settings::mirror_common`, deb and
files rows of their own) and adds what every mirror keeps of its
syncs, `settings::mirror_kept`: `versions`, `versions_copy`,
`keep_versions`, `keep_days`, and for deb mirrors alone `lag_alert_hours`
(the lag watch asks only theirs). The console builds its forms from the
same schema the API checks against.

A change of a repository's settings (the API's `PATCH`, which the
console and `repo set` use) is made one at a time per repository
(`App::hold_settings`): from the read of what it is computed from (the
stored settings, a group's members as a leaving member's admin is
shown them, which members are new and so checked) through its write
and republish. A member added meanwhile is not dropped by a leave
computed before it, nor one taken out meanwhile put back unchecked.
The console's Allow missing files on a sync's page reads the mirror's
list and adds to it inside the same hold, so a change of the list
made meanwhile is kept.

Kinds (`pkgpod_engine::Kind`):

| Kind     | Holds                                   | Versions                     |
|----------|-----------------------------------------|------------------------------|
| `hosted` | what uploads and operations put in      | every change                 |
| `mirror` | an upstream's tree, received on disk    | each sync, with `versions`   |
| `group`  | nothing: reads its `members` in order   | no                           |
| `proxy`  | what it fetched from `upstream` (cache) | no                           |

A format says which kinds it has: `hosted` and `mirror` through
`Format::kinds()` (deb, rpm, arch, apk and files have mirrors),
`group` and `proxy` through `Format::groups()` and `Format::proxy()`.
There is no kind for imports: they are jobs that fill a hosted
repository (see [Jobs](#jobs)), and the API refuses `import` as a
kind.

## Blobs, state trees and served trees

**Blobs** are files in a storage's content store, named by their
sha256 (`pkgpod_base::store::Store`). A blob arrives through a
temporary file in `store/tmp`, is hashed on the way in and renamed into
place, so it is either complete or absent. Blobs never change. One
stored again is taken as there, unread, where a file of its length is,
unless a check found it damaged (other bytes, read through, or another
length) and marked it (`<sha256>.damaged` beside it): then it is
written anew and the mark dropped, and every check until then takes it
as damaged. A blob marked so is not there to what would copy or fetch it
in (`Store::keep`: a promotion to another storage copies the good one
over it), nor to the registry, which answers a HEAD of it 404 so that
a push sends it again.
A blob may have side files beside it, `<sha256>.<ext>`
(`store::SIDES`): what was read of it once, kept to be read again,
removed with it, copied with it to another storage (a promotion, a
hotfix) and never taken for a blob. A Debian package's is
`<sha256>.files`, the paths of its data.tar (gzipped, a line each),
written at its upload or, for one without it (taken in before, its
list lost), before the next upload to its repository takes the locks
(`Format::ready_check`, of every change made at once; a version made
otherwise, as a plan applied, reads it at the publish of its dist:
`pkgpod_deb::contents`); not in its tree entry, which every version
and plan carries.

A hosted repository's content is a **state tree**
(`pkgpod_engine::tree`): directories stored as content-addressed
objects in the `objects` table, as git keeps trees. An entry is one of

- `Dir { id }`: a subdirectory, the digest of its tree object;
- `Blob { sha256, size, meta }`: a file in the store, with metadata the
  format keeps beside it (a .deb's control data, a file's `mtime`);
- `Ref { target }`: a path of the same tree (OCI tags, npm dist-tags);
- `Value { value }`: a small inline value (a deb dist's settings).

Tree objects are canonical JSON, so equal content has an equal digest;
two versions share every unchanged subtree, and a diff walks only the
subtrees whose digests differ. A directory of more than 512 entries
(`SHARD_MAX`) is stored in parts. What a path means is the format's
business: each format crate documents its state tree in its top doc
comment.

A version may also have a **served tree** (`view`): what clients are
served, built by `Format::publish` (a deb repository's `dists/` and
`pool/`, a PyPI repository's `simple/` pages). Formats without one
serve the state tree as it is (files) or answer from it per request
(npm, cargo, OCI, ...). `Version::served()` is the view if there is
one, else the root.

## Versions, labels and changes

A version (`pkgpod_engine::Version`) has a number in its repository
(`seq`), its state root, its view, its parent, a time, an actor, a
one-line summary and where it came from (`Origin`, said by the edit
that made it: `Edit::set_origin`, a change unless said). The
repository's `current` points at one. `Engine::resolve_at` finds the
version that was current at a time: the newest made by then that is
not detached, unless the one made after it, which retention took
since, replaced it by then.

Every change goes the same way:

1. **Compute.** `Engine::preview` opens an `Edit` on the current root
   and lets a function change it: `Format::op` for an operation,
   `Format::ingest` or `ingest_batch` for an upload, a removal, a
   rollback (the old root's entries put back), a promotion (paths of
   another repository of the same format, checked by
   `Format::check_copy`). `Edit::finish` writes the changed
   directories and gives the new root. The result is a `Plan`: the
   version it was computed from, the new root, the summary, the
   changes, and warnings: the links (`Entry::Ref`: files links, OCI
   and npm tags) it leaves pointing at nothing, followed as a request
   is (`Objects::follow`), that reached their target before or are
   new. Only a change that removes something reads all the links.
   Then `Format::check` looks at the new tree (deb: the dependencies
   of the dists the change touches, `pkgpod_deb::deps`), reading other
   repositories only as the caller may: its warnings join the plan's,
   its refusal refuses the change (a conflict; never an import, a
   rollback or a cleanup), and what it found goes with the plan.
2. **Apply.** The API keeps a plan for an hour and returns its id; it
   is applied with `apply=1` (the CLI's `-y`) or later by
   `POST /api/v1/plans/<id>/apply`. Applying fails with a conflict if
   the repository moved on since the plan's base. Uploads use
   `Engine::change`, which computes and applies under the repository's
   lock, so parallel uploads queue instead of conflicting.
3. **Commit.** Under the lock, the engine checks the base again; the
   same root as now makes no version (unless republishing). It calls
   `Format::publish` with a `PublishCx` (the root, the new `seq` and
   time, the store, the `Signer`, the previous view), and an error
   there refuses the version. A republish that gives the same root and
   view as now makes no version either. Then, in one transaction: the
   version row (with its origin and its checks' row), the repository's
   `current`, when the
   version before was replaced, the rolling labels moved onto it, the
   catalog rows of the paths that changed (`Format::catalog`), and the
   paths of its served tree that hold a blob they had not held
   (`seen`).
4. **After.** The engine's generation counter is bumped (the server's
   caches of routes, repositories and labels follow it), and retention
   runs.

A version's **origin** (`versions.origin`) is the kind of change that
made it and what that names: `create`, `upload`, `change`, `cleanup`,
`rollback` (the version), `promote` (the repository and version, none
from a mirror's dist), `republish`, `import` (a dump's: the version it
was and its origin then, `was`), `hotfix` (the label and its version,
and where the files came from), `sync` (a mirror's, with the
upstream's archive serial). The API leaves out what it names of a
repository the caller may not read. The lineage (`api/lineage.rs`)
follows the origins from version to version, across repositories as
far as the caller reads.

A **detached** version (`versions.detached`) is made beside the line
of current ones: a hotfix (`Engine::plan_hotfix`) is computed on the
version a label names, and committed with a label of its own, pinned,
moving nothing else: not the repository's `current`, its catalog, its
rolling labels nor `replaced`, so `resolve_at` never finds it.

Each commit records in **`seen`** every path of the served tree that
holds a blob it did not hold before, with the version and its time;
the rows stay when the path, the version or the blob goes. A
versioned mirror's sync records only the paths its format names by
their content (`TreeRules::content_named`: deb's by-hash, rpm's
repodata), in batches of `seen::BATCH` written before the version, and
the garbage collection forgets mirrors' rows of the blobs it removes.
`Engine::seen` answers where a blob appeared (`GET
/api/v1/blobs/<sha256>`, which reads each repository's kept versions
once and looks 50 of its paths up in them at most), `Engine::holding`
which kept versions hold it, and `Engine::held_before` the by-hash
name a version asked lacks,
in the kept versions (not detached) from the first that held one there
on, `HELD_WALK` (50) of them at most.

**Labels** name a version (`pkgpod label set <repo> <label>`); a label
does not look like a version number or a time (`crate::check_label`)
and moves only with `force`. A
labelled version is served at `<address>/@<label>/` (npm:
`<address>/-/label/<label>/`); a version number works there too, and
a time (`@20261101T000000Z/`) is sent (302) to the number of the
version current then (`Engine::resolve_at`). At these snapshot
addresses deb's Release files are signed anew by the key the
repository has now, without `Valid-Until` (`jobs::resign`), and an
index's by-hash name not in the version asked is looked for in the
kept versions before it (`Engine::held_before`). A
repository admin may protect a label (`labels.protected`,
`Engine::set_label_protected`): `Engine::set_label` and
`Engine::unlabel` refuse to move it, even forced, or remove it (a
conflict, 409) until it is unprotected. A move writes the label's row
anew, so webhooks see it; a forced move onto the version it names, of
the same kind, writes nothing. A rolling label (`labels.kind`) is
moved by each commit in place, its row kept (the version's event says
it); one set by hand without `rolling` is pinned. `set_label` also
holds the repository's `label_path` (a label after its first names
the version of the one before it, and is not rolling) and
`label_note_required`; `Engine::restore_label` puts a dump's labels
back without asking them.

**Retention** (`Engine::prune`) deletes versions that are not current,
not labelled (protected or not), beyond `keep_versions` newest and
older than `keep_days`. Cleanup rules take packages out of the current
version, as a new one, so a labelled version keeps what it held.
It runs after every commit and before garbage collection.

**Rollback** is a new version with an old version's state; history is
never rewritten. `pkgpod diff` compares any two versions.

The **catalog** holds one row per package version (name, version, a
format-specific `extra`, the blob's digest and size, when it came in)
of each repository's current version. Search, the console's package
lists, download counts and cleanup rules read it. Search looks only
in the repositories it is given (`Engine::search_in`): the API gives
it those the caller may read, so its limit, and whether it cut the
list, count nothing of the others.

## Serving

Repositories are served on **serving listeners**, kept in the
`listeners` table (name, `host:port`, optional PEM certificate and key)
and started, changed and stopped while the server runs
(`ops::listeners::reconcile`): a listener is starting until its task
has bound its address (it tries for a few seconds), and running only
then. A new database has one, `default`, on 127.0.0.1:8080, for a
reverse proxy in front. The **management listener** (`listen` in the
configuration, 127.0.0.1:8090 by default) serves the API at
`/api/v1`, the console, `/metrics`, `/healthz` and `/readyz`, and no
repository.

Before anything else looks at a request on a serving listener, the
health paths `/.well-known/pkgpod/healthz` and `readyz` are answered,
on any host (`ops::health`); then the request takes a place in the
serving listeners' one pool of `max_requests` (`ops::limit`), held
until its answer's headers go out, or is answered 503 at once
(`Retry-After: 1`); a refused request's body is read off after its
place is given back (`serving::drain_refused` is the layer outside
the limit). The management listener has a pool of its own (64),
which its health paths are outside of, and of it one client address
takes 8 at most (the address failed logins are counted by,
`auth::lockout::client_addr`: no cap without `trusted_proxies`). On
both, a request body whose
client sends nothing for 60 seconds is cut
(`pkgpod_proto::body::cut_idle`). `App::busy` is true while more than
half the serving pool is taken: what may wait (a scrub) rests.

A request on a serving listener (`serving::handle`):

```text
request (Host, path)
  │
  ├─ /.well-known/pkgpod/healthz|readyz   answered first (ops::health)
  ├─ a place among max_requests, else 503 (ops::limit)
  ├─ caller: Authorization header (Basic user:password or user:token,
  │          Bearer or Token <token>, a bare token) or anonymous
  ├─ at any host's root:
  │     /.well-known/terraform.json      Terraform service discovery
  │     /.well-known/pkgpod/badges/...   badges
  │     /v2/...                          the OCI registry (protocols/oci/), when
  │                                      an OCI repository is reachable there
  ├─ routes::Table::route(host, path)
  │     repository whose url has this host and the longest path prefix,
  │     else /<name>/ of a repository without urls,
  │     else a listing of the repositories there, else 404
  ├─ Auth::role(caller, repo, public)        read < write < admin
  └─ serve_repo (no role: 401 or 404, whatever the method)
        group  ──> group::serve ──> serve_repo for each member (as reader)
        proxy  ──> proxy::serve ──> cache, else upstream, then kept
        npm, cargo, go, nuget, conan, swift, ... ──> the format's protocol,
                   for the requests it claims (registry::Serve)
        PUT    ──> Engine::upload (write right)
        GET    ──> mirror: the file in trees/<repo>/ (versions=true:
                           @<n>, @<label> from the store, @<time>: 302)
                   else: current version or @<label> (@<time>: 302
                         to @<n>), its served tree,
                         a directory as a listing, a blob from the store
```

Each repository lists its addresses in `urls`
(`https://pkg.example.org/ppa/`). The route table is built from every
repository's addresses and cached until a repository changes. A
reverse proxy in front only provides certificates; pkgpod itself routes
hosts and paths. Only `Dir` and `Blob` entries are served; names the
formats keep for themselves (`_inputs`) are `Value` entries and answer
404.

Writes from a browser on another origin are refused. A request the
serving dispatch refuses before anything takes its body in (by its
rights, its method, a label, no repository) has the body read off and
dropped first, up to 16 MiB and for five seconds at most, so that a
client still sending it gets the refusal rather than a reset and keeps
its connection (`serving::drained` marks the answer, and drops the
request, which hands the body back to `serving::drain_refused`, a
layer outside the limit of requests at once: the request's place is
given back first); a larger body, one still coming after that, or
one whose client waits to be asked for it (`Expect: 100-continue`),
is not read further, and the refusal says `Connection: close`. What
any other refusal leaves of a body is read off alike, on
the serving listeners and the management one, whoever refused it (the
registry, a format past its body limit or at an endpoint it does not
offer, as npm's 404 to `npm audit`'s POSTs, the API), the bytes read
before counting toward the 16 MiB (`serving::drain_refused`). Only
over HTTP/1: over HTTP/2 a refusal ends its own stream, the connection
goes on, and it is answered at once. A 429 or a 503 sheds load: its
body is not read, and its connection closes after it; so is a
refusal of the serving dispatch while more than half its pool is
taken (`ops::limit::Busy`).
Downloads served whole are counted by package, version and day
(`serving/stats.rs`), named as they are served (a hosted file by its
catalog row then, so one removed a moment later still counts). They
wait in memory by repository id a few seconds and are then written
with the repositories' names held, only for those still there: a
deleted repository's, even one served as it was deleted, are dropped,
never written for one made again under its name.
Every answer's `Cache-Control` comes from its cache class
(`pkgpod_proto::cache::Class`), picked where the answer is made:
Stored (a stored version's file at a name: `no-cache`, revalidated by
its ETag, as a replace or a rollback may put other content there),
Content (named by its content, as its format says: deb's
`by-hash/<algorithm>/<hash>` indexes, rpm's `<sha256>-*` repodata;
kept a year, `immutable`), Index (made per request: packuments, index
lines, listings; `no-cache` with an ETag), Tree (a mirror's file, by
its own format's rows, `serving::tree_rule`, then the rows of every
tree: indexes and pool files `no-cache`, most other files an hour; a
format without rows has its mirrors' files Stored), Upstream (a proxy's
copy: metadata `no-cache`, files by their names), Note (`no-cache`),
Answer and Error (`no-cache`; a file lost from the store `no-store`)
and Personal (whoami, a token given back: `no-store`).
`serving::tree_class` picks a tree file's: a files repository's are
all Stored (any path may get other content). A 304 carries the 200's
`Cache-Control`, `ETag` and `Vary` and nothing of a body
(`pkgpod_proto::reply::not_modified`). A stored file's conditions are
answered by the validators pkgpod gives it, not the store file's
(`serving::precondition`, RFC 9110's order), a mirror's by its tree
file's (no ETag and no 304 where its time is not an HTTP date's); a
`Range` other than one span of bytes is dropped, so the whole file is
answered (`serving::one_range_only`), and so is an `If-Range` that
does not name the file as it is now (a stored file by its ETag, a
mirror's by its ETag or Last-Modified). After the class, what not
everyone may read (a private or internal repository, a group with a
member that is not public, a request with credentials) is made
`private` with `Vary: Authorization` (`serving::private`).

### Read cache

A storage may have a read cache on a faster disk (`ops/cache.rs`,
setting `storage_cache`: `<storage>=<dir>:<GiB>`), between the files of
the storage and whatever serves them: every blob answered goes through
`cache::serve_file` (`serving::serve_tagged`, so every format's stored
files, a versioned mirror's earlier ones, a proxy's kept ones and an
OCI registry's blobs), and a mirror's tree file through
`serve_mirror`'s file system (`cache::tree`). Each
storage's cache in use is listed process-wide and found by the file's
path, nothing passed down.

A blob's copy is keyed by its sha256 (good for as long as anything
names it); a tree file's by the storage's id, the file's real path,
size and modification time to the nanosecond, so a sync that changes
the file never has the old copy served. A blob is answered from its
copy only while its store file is there (a stat): the copy of a blob
lost from the store is dropped, and the answer is the store's (the 500
of a lost blob). A tree file is looked up only after it is found and
stat'ed in the tree.

A file fills in on its second GET within ten minutes, at once when
smaller than 1 MiB, never when larger than a tenth of the cache: the
answer is the storage's, and the copy is made after it by two threads
of their own (at most 256 waiting), into `tmp/`, checked (a blob by its
sha256, a tree file by its size and time before and after), synced and
renamed into place. The cache evicts the least recently used under its
size and to leave 5% of its filesystem free. Its index (keys, sizes,
order of use) is in memory; a hit sets its copy's modification time at
most once an hour (`cache::STAMP`), and the index is rebuilt from the
directory as the server starts, ordered by those times. The setting and
the storages are read again every 2 seconds (`cache::watch`); one that
does not read leaves each cache as it was.

`cache::serve_file` also watches the body of every GET of a blob it
answers, from a copy or not (`cache::Watched`): an answer that ends
before the length it says is logged, a read error or a file ending
short as a warning with the file and why (a copy so is dropped), a
client gone as info, once a minute for each store
(`serving::proxy::tell`). `serve_mirror` watches a mirror's tree file
so too (`cache::watch_answer`), a client gone told once a minute for
each mirror.

## Mirrors

A mirror (deb, rpm, arch, apk or files) follows an upstream: a sync
job runs a mirror engine of `pkgpod-mirror` into the repository's
received tree, `<storage>/trees/<repo>/`, which is served where it
lies. The `source` setting picks the engine
by the kind of address it is (`pkgpod_base::addr::Address`, kept in
its normal form): `rsync://` or `host::module` for rsync, run against
the address the Egress checked; `http(s)://` for the HTTP engines (apt
archives by their Release files and dnf repositories by `repomd.xml`,
signatures checked against the `keyring` if one is set; Arch and
Alpine repositories by their databases and indexes, whose signatures
their clients check; plain trees by their directory listings), which
for deb also read a directory on the server. The HTTP engines switch
indexes in only after the files they name are in place, so a failed
run leaves the old state. A deb mirror with `resign` serves its
Release files signed with the server's key instead of the upstream's
(`jobs/resign.rs`).
Packages of a deb mirror can be promoted into a hosted repository
(`jobs/promote.rs`).

rsync writes in place, so an rsync deb mirror is checked after its two
passes (`rsync::checked`): the upstream's Release files read again,
their signature against the `keyring`, every index against its Release
and each pool file received against the indexes; while a check fails
or the upstream changed, the index pass runs again, at most
`rsync::RERUNS` times. Then a check that fails fails the sync, the
tree left as rsync left it; Release files changed upstream again, and
nothing else, do not: the tree as received is checked, and passes with
a warning when it is what its own Release files list (an upstream that
publishes more often than the pass takes would fail every sync).
After a sync that went well a deb mirror with an address
writes ftpsync's trace and `_hierarchy` (`trace.rs`; neither pass
copies the upstream's files of those names). `serving/mirrors.rs`
answers each host's `mirrors.json` from the mirrors' last syncs and
measures (`rows`), and its hourly lag watch (`watch`) compares each deb
mirror with a schedule with its upstream (the archive serial of its
trace, else its dists' Release dates): `pkgpod_mirror_behind_seconds`
and the `mirror-lag` webhook event.

A mirror with `versions` (`RepoInfo::versioned_mirror`) keeps each
sync that went well as a version of the engine's
(`jobs/mirror_version.rs`): its tree is read into a state tree, the
files the sync changed hard-linked into the repository's store as
blobs, and committed by `Engine::commit_sync` with the origin `sync`;
nothing where nothing changed. A link refused (another filesystem, a
union filesystem's other branch; one is tried before the tree is read)
fails the version, unless `versions_copy` has such files copied while
the storage takes new bytes (`ops::disk`). Only what changed is read: a
file of the size and time (to the nanosecond) of the current version's
entry is that entry, another is looked up in the ingest's own hash
cache and the mirror's (the http engine puts the sums its indexes give
there), else hashed. The ingest's cache keeps every file of the current
version and what a first version hashed as it goes (saved at doubling
intervals), so a sync stopped meanwhile goes on, and a mirror whose
versions went (an import) hashes nothing again. Such a version has no view
and no catalog rows; the current files are still served from the tree,
the earlier ones from the store (`serving::tree_route`), and retention,
labels, diffs, groups' pins, export and garbage collection take them as
a hosted repository's (the collection takes only the store's name of a
linked file). What the engine writes of its own syncs (a deb mirror's
trace) is left out of the versions. A re-signed deb mirror's Release
files at a version's address are the upstream's the version holds,
checked against the keyring and signed anew (`jobs::resign`), as a
hosted one's are: checked as the version is made, by the ingest, which
records with the version the sha256 of those that checked
(`versions.release_checked`), so a keyring changed since does not
withdraw a kept sync; one not recorded is checked as it is asked for.
A mirror set back to `versions=false` has no current version (its
versions go by retention, the last one too); `repos.last_seq` keeps the
number of its last version, so a number is never given twice.

## Proxy repositories

A proxy (`serving/proxy.rs`; OCI's in its format crate,
`crates/formats/oci/src/protocol/proxy.rs`) fetches from its
`upstream` when a client asks and keeps what it fetched, by path, in
the engine's `cache` table and the storage's store. The format's
classifier says what a request is: a **file** (an artifact that never
changes, kept until it is evicted by hand or for `max_mib`, unless
pinned) or **metadata** (a version list, asked for again when older
than `metadata_minutes`, with its validators, and served as it was
while the upstream is not there). Asked again for what is kept, the
upstream is waited for 5 s, and after it did not answer in time the
proxy serves what it keeps without asking it for a minute: the fetch
coordinator does this for every proxy.
A **miss** records that the upstream had nothing there; it never
replaces a pinned file or document of the same upstream generation
(`cache_commit` and `cache_put` refuse it), which a 404 renews instead,
as a 304 does, so a pinned file stays served after the upstream drops
it. A miss is never pinned. A fetch is
held to the limit the format's rules
give (`ProxyRules::limit`: a document 256 MiB, a file 4 GiB, cargo's
upstream `config.json` 64 KiB, a maven checksum 4 KiB); past it the
body is read no further and nothing is kept. Maven's `.sha1` beside a
file is peeked at (`ProxyCx::peek`): what a request for it kept, while
fresh, else a side fetch the coordinator runs once for all who peek at
it, kept nowhere. A side fetch (so too a fallback's document that says
where a file is, `FallbackCx::get`) is held in memory, so it reads
4 MiB at most (`MAX_LOCATE`). Names in `exclude` are never asked for
upstream. A files proxy renews its files as metadata (a file server
replaces files under the same name), lists directories from the
upstream's HTML listings, and streams a file not kept yet to the client as the
coordinator stores it. A file's answer streamed so that ends before its
end (its fetch failed, what came could not be read, its length not
reached) is logged as a warning each time, as its client is told
nothing: the proxy, the path and its upstream, how far it came and
why; one whose client (or a proxy between) left, as info, once a
minute for each proxy (`proxy::answer_cut`, the stream
`pkgpod_proto::fetch::Watched`), as an OCI proxy's blobs are (below).
In the engine, a change of a proxy's
upstream raises its `upstream_gen` in the same transaction, and each
cache row records the fetch it came from: its
place in order (`seq`, from `Engine::next_seq`, taken before the
fetch is sent; after every row kept, across restarts) and the
generation. `cache_commit` and `cache_renew` keep an answer only
while its generation is the proxy's, and only over a row from an
earlier fetch, so the later-sent answer wins whichever lands first;
the fetch coordinator keeps what it fetches through them. A path the
classifier makes nothing of (a go module path with an `@` segment, a
lone npm `@scope`) is answered 404, and the upstream is not asked. A
cargo proxy's `index/config.json` is its own, made as a cargo group's
is (`pkgpod_cargo::rules::config`).
The **fetch coordinator** (`fetch/`) is what proxies ask their
upstreams through: the proxies of npm, pypi, cargo, go and maven for
their documents and files (a request for a file reads it to its end,
then serves it from the store), a files proxy for its listings and
its files, which a request streams as they arrive (a part once its
bytes are in; a HEAD of a file not kept asks the upstream's HEAD alone,
and keeps nothing), and an OCI proxy for its manifests and blobs,
through its registry's own port (`From::Via`, below). Its backend in
the server (`fetch/backend.rs`) keeps rows in the engine and files in
the proxy's store, and asks a URL through the Egress: one client for
each proxy and upstream generation, held to the reach of who set the
upstream (`addr_trusted`: internal addresses for the upstream's own
host only where a server admin set it, every other host a document or
a redirect names at public reach), made again when the server's
egress settings or the trust change; the proxy's upstream secret goes
to its upstream's origin alone (reqwest drops it on a redirect to
another). A URL a document names is parsed as such (`Use::Named`)
before it is asked. One fetch, a flight, runs for each key (proxy
id, upstream generation, path, GET or HEAD), a task of the
coordinator's: requests follow it, and one leaving does not end it. A
file's flight no request follows goes on, eight for each proxy and 64
in all at most, as does a document's that may be as large as a file
(above `MAX_META`: a maven SNAPSHOT's file, `fetch::uncapped`). A
flight takes a seq as it starts (microseconds, after every one taken
and every one kept) and keeps what it fetched in one commit the
backend guards: a row of a later seq is never replaced, nor anything
kept for an upstream the proxy left. A file is written to a spool as
it arrives and followed by every request that wants it, the chunk
that would end it (each, where a digest is expected; else the one that
completes the length the upstream said) held back until its length and
digest are checked, so that a follower of the whole file whose fetch
fails gets an error, never a clean end. The digest expected (a sha256
too) is hashed as the file is written, so it is checked in memory
before the file is stored. A request that sends the file on as it
reads it (an OCI blob's, `fetch::Ends::Checked`) has its end then,
while the file is stored (fsync, then the commit): a slow disk or
database leaves its client no idle wait for its last bytes (Cloudflare
in front closes an origin connection idle for 100 s). A failure to
store it after is logged as an error with the proxy and the path, and
the next request fetches it again; a flight whose file is checked goes
on to be stored though no request follows it any more. Every other
follower (`Ends::Stored`, one that serves the file from the store after)
has its end once the file is kept. A range is answered
from the spool once its bytes are in: one that ends before the chunk
held back ends cleanly before the file's digest is checked, even where
the file then turns out not of it (not kept; the next request fetches
it again). Keeping a file shrinks the proxy's cache to its `max_mib`. Asked
again for what is kept, a request waits 5 s for a document's whole
answer or a file's headers, then gets
what is kept, and the proxy (at that generation) is not asked for a
minute; the flight goes on and keeps what comes. Headers are waited
for a minute, a document's whole flight a minute, a file's next bytes
a minute, with no cap on its whole (so too a document's that may be as
large as a file); 32 connections to one origin at a time. A flight whose
proxy's upstream changed meanwhile keeps nothing, its followers
reading what they asked the old upstream for whole; `abort_repo`,
which `proxy::forget_all` calls as the upstream changes, aborts a
proxy's flights of older generations (their followers answered at
once, with an error), and none of them starts again.
`pkgpod cache` lists, pins, unpins, evicts and prefetches. Proxies take
no uploads, refusing a write in their own words, which name no
upstream, and have no versions. Every 502 of a proxy is its own, one
text for every failure and caller (`proxy::upstream_failed`,
`<proxy>: its upstream could not be asked`; an OCI proxy's
`UPSTREAM_FAILED` in its registry error), and its note names no
upstream either: why it failed, with the address, is logged in a
warning once a minute for each proxy and kind of failure
(`proxy::log_failed`, which an OCI proxy reaches through its `Host`;
the kinds are `pkgpod_proto::rules::Failure`: not reached, a status
answered, not its digest, what it sent unusable, ...), the minute
counted from the line logged, with how many of its kind were not
logged since the last: one failure going on keeps no other untold,
and a caller cannot make more kinds. The errors inside, which a
group's log and a writer's prefetch report, keep the address. Where a
proxy or a mirror fetches from is shown only to callers who may write
it (`serving::sees_upstream`): the host index, the API's repository
(`hidden`), the console's pages and a mirror's syncs ([Jobs](#jobs))
ask it.

An OCI proxy fetches through the coordinator (`Host::lookup` of its
registry's port): a manifest by tag is a document, kept with the
manifest at its digest in one commit; a manifest by digest and a blob
are files, checked against their digest as they arrive; a blob not
kept is streamed to its requests, and a HEAD of one is asked upstream
as a HEAD and kept nowhere. A blob streamed so is sent whole once it
is all there and of its digest, as it is stored (`Ends::Checked`); one
not of its digest is cut off before its last bytes. A blob's answer
streamed so that ends before its end (its fetch failed, what came could
not be read, its length not reached) is logged as a warning each time,
as its client is told nothing: the proxy, the path and its upstream,
how far it came and why, with where the bytes came from after the
redirects (an origin, never a CDN's signed path); one whose client
left, as info, once a minute for each proxy (`Host::answer_cut`, the
same as a files proxy's). Its upstream is the
coordinator's `From::Via` port (`protocols/oci/upstream.rs`):
pkgpod-mirror's async registry client on an Egress client at the
reach of who set the address, logged in with the proxy's upstream
secret, one for each proxy as its upstream generation, secret and the
Egress's settings are, so a Bearer token (kept by realm and scope, for the 256 image
names asked last) never goes to another upstream. A Basic secret goes to a token realm only of the registry's
own registrable domain (`pkgpod_mirror::oci::realm_takes_credentials`,
by the public suffix list compiled in, crate `psl`), never from https
to http. The port says what the registry said as the coordinator reads
it: missing (`pkgpod_mirror::oci::missing`: 404 or 410, a client error
whose code says unknown, and to a proxy that holds no secret a 401 or
403 that says DENIED or UNAUTHORIZED; a HEAD's error is read from a
GET, as a HEAD has no body) is a 404, kept as a miss, and a tag's miss
is still a 404 while the upstream cannot be asked; another error is
its status, a failure, logged and answered 502 unless a tag's manifest
is kept. What the proxy could not store is the server's failure (500,
or 507 on a full disk), and a manifest reference that is neither a tag
nor a digest is answered 400 before anything is sent. A blob is
fetched up to `MAX_BLOB` (16 GiB, as an upload), a manifest up to 4
MiB, a token reply up to 64 KiB. An import asks the same client
through a blocking wrapper (`pkgpod_mirror::oci::Blocking`).

## Group repositories

A group (`serving/group.rs`; OCI's in
`crates/formats/oci/src/protocol/group.rs`) reads its `members`
(repositories of its format that are not groups) hosted and mirror
ones first, then proxies, each in the list's order, skipping one not
there (`pkgpod_engine::read_members`). The engine checks a list
wherever a group is made or its settings change
(`Engine::check_group`, in `crates/core/engine/src/group.rs`): its
format has groups; a member the change adds is there, of its format,
not a group nor the group itself; no proxy comes before a hosted or
mirror member it did not come before already (refused, not
reordered); and its deploy member, if any, is its first, hosted, of a
format whose groups take one (`Format::deploys`). `admin import` takes
a dump's list as it is read (`Listed::Imported`): a member not there
and the order are kept, the rest checked. Who may add which member is
the API's (`group::check_members`), checked before what it is.

Which member answers a name is one rule, the same for every format and
caller (`pkgpod_proto::group::choose`, a step the caller runs, asking
the member it names and choosing again with its answer): a name the
group's `block` matches answers nothing; its hosted and mirror members
are asked in order, the first that has it answering alone; then a name
the group holds or its `reserve` matches is answered by none, unless
its `release` names it; then its proxies are asked in order, each for
the names its `include` takes and its `exclude` leaves. Names and
patterns are compared in the format's canonical key
(`Format::name_key`; a request's name by `GroupRules::canon`), so any
spelling a client takes for a package is the same. What a group holds
is in the engine's `names` table: every key a hosted repository's
catalog has had, written as a version is committed
(`Engine::commit_locked`), and the rows of a member that left the
group, copied under the group's id in the transaction that takes it
out (`group::Leave::Keep`; none with `--release`); `Engine::held` asks
for the group's and its hosted members' rows. Versions are not merged,
so a public package of the same name further down never adds to or
outranks yours. A proxy member whose upstream fails while it keeps
nothing for the name ends the search with a 502, rather than let a
later member answer for it. An OCI group reads what its proxy's answer
says (`Said`): by tag, as above; by digest, a failing proxy and a
member without it (a hosted one with the image too) go on to the next
member, and the group answers 502 only when no member has it and a
proxy failed. A group is read through: its readers read every member
through it (a group is read as open as its least open member:
`pkgpod_proto::gate::visibility`, which the server asks as
`serving::visibility`), and downloads count on the member.

A member may be pinned at one of its labels: listed `name@label`
(`group::member_entry`; neither a name nor a label holds an `@`), a
hosted member or a mirror that keeps its syncs as versions
(`RepoInfo::versioned_mirror`), in a group of a format that pins
(`Format::pins`, its `groups` but for OCI's, whose registry reads its
members' current versions itself). `check_group` refuses a repository
listed twice, pinned or not, a pin in a group whose format pins none,
of a member of another kind or at a label the member has not (one from
a dump is taken in, and read as a member not there), and a pinned
deploy member; whatever reads the member as a repository (its rights,
its visibility, its leaving the group) reads the name. The group reads
a pinned member as of the version its label names, the label read
again as each request is answered, so moving the label moves the group
(`serving/group.rs`, `pinned`): a label not there (a dump may lack
one) or a mirror set back to `versions=false` leaves the member
unread, never read as of its current version. A pinned mirror is read
from its store at the label's address, never from its received tree:
its names (`has`) and listings (`entries_of`, links followed) are the
version's (`mirror_pin`). A label a group pins is not removed
(`group::pinning`, 409): the refusal names the pinning groups the
caller may read and counts the others (`pinned_by`), and an entry is
named with its label only to who may see the member (`sees_member`,
below).

A write to a group goes to its deploy member where it has one
(`Engine::deploy_of`; `group::from_write`), at the member's own route,
with the caller's own role on the member, and is written through the
request's writer with the group as its `via`
(`protocols/write.rs`, `pkgpod_engine::Via`): as the version is
committed, the guard reads the group again and refuses a name new to
the member that another hosted member has held or a proxy member keeps
(not as a miss), unless the group reserves or releases it
(`Error::Conflict`, which each format answers with the status its
clients stop at). Without a deploy member a write is refused in the
group's own words, which name no member.

In `serving/group.rs`, a 5xx of the member that has the package is
answered with that 502 too, and so is a member's 5xx for what names no
package, which ends the search (`relayed`): the member's own words may
name it or its upstream. The 502 is the group's own, `<group>: a
member could not be asked`, and names no member. The log does, in a
warning once a while per group (`member_failed`): the member, what
was asked (the path in the group, or the name a proxy member could
not say it has) and why (the status the member answered, or the
proxy's upstream error), control characters escaped. Listings, pypi's
project list and search name each entry once, the first member's that
has it, of the members they ask (hosted and mirror members, and in a
listing a files proxy: `unioned`); one that could not be read is left
out and logged as one that could not be asked is (the directory, or
the search and its query), but once a while per group and member
(`union_failed`), as several may fail in one request. While others
were read, the answer says how many could not be
(`Pkgpod-Incomplete`). What a group makes itself names no member: its
note at the address of an npm, pypi, cargo or go group
(`GroupRules::note`), cargo's `config.json`
(`pkgpod_cargo::rules::config`), and its listings and pypi's project
list; all but the note have an ETag of
what they send (`union_listing`, and `pkgpod_proto::reply::document`,
which answers a proxy's npm packument and pypi project page too, and
of a hosted repository npm's packument, go's version lists, `.info`
and `@latest`, composer's JSON, pub's package documents and the reads
of helm's chart API); the note is `no-cache` (`serving::client_note`),
as every other index is. Where a group's members are named to a
caller (a host page's row, the API's repository, the console's group
pages and How to install), one rule decides which: `group::sees_member`,
the group's admins and whoever may read the member by itself; the
others are counted (`group::shown_members`).

## Jobs

Jobs (`jobs/mod.rs`) run in the background, one at a time per
repository, each on its own thread: mirror syncs (`sync`, by hand or by
the mirror's `schedule`, a cron expression checked every minute), the
server's own republishes (`republish`, `jobs/republish.rs`: a deb
repository's Release files before its `valid_days` lapse, and a
repository whose signing key is not the one it was last signed with,
checked at start, hourly and after a key changes; one at a time on a
storage, `jobs::REPUBLISHES_PER_STORAGE`, the others queued) and
imports (`import`, `jobs/import.rs`): an apt archive into a hosted deb
repository, a tree (rsync, HTTP listings or a directory on the server)
into a hosted files repository, chosen images of a registry into an OCI
repository. An import is one version. Its source is parsed once, as
the import is asked for (`Use::Import` of the repository's format), and
the job is given the typed address and the reach of who asked: a server
admin's import may read a directory on the server and fetch from an
internal network, anyone else's fetches at public reach. A sync
waits for a slot on its storage (`syncs_per_storage`) and a republish
for one of its own (`jobs::Slots`): each draws a ticket as it is asked,
with its id, and a slot freed goes to the oldest ticket waiting on that
storage, so they start in the order asked; a cancel gives up its
place, and a change of the limit applies to those waiting.

A job is a row in `jobs` (state `running`, then `ok`, `failed`,
`cancelled` or `stopped` by the server's stop, a summary, a JSON report,
and `retry_of`, the stopped job it runs again) and a log file,
`<data_dir>/jobs/<id>.log`. The console's job page reads the log as
Server-Sent Events from `/jobs/<id>/stream`: `log` events carry the
lines written after a byte offset (the event id, so a browser that
reconnects continues where it was), `state` events the job's state,
first and whenever it changes (a queued job starts), and an `end`
event the final state. `pkgpod job show <id>` and `GET /api/v1/jobs/<id>`
give the log's end, at most 256 KiB in whole lines (a last line longer
than that: its end, from a character's start; `?from=` reads on from a
byte, as `sync --wait` follows it, a piece of a longer line ending
where a character does), and `GET /api/v1/jobs/<id>/log` all of it,
streamed: an rsync log can be gigabytes. A stopping server cancels its
jobs and waits up to 10 seconds for them; they, and any it did not
wait for, end `stopped` (`jobs::stopped`), and jobs still queued or
running when a server was killed are marked so at the next start
(`jobs::recover`). Then each stopped sync or republish that is still
its repository's newest of its kind runs again as a new job by
`server` whose `retry_of` names it (`jobs::requeue`); once three runs
of its chain have started (`jobs::STARTS`), the stopped one is marked
failed instead. A republish check that finds a repository's newest
republish stopped runs it in its chain too, and a republish chain
failed so holds the repository's republishes (`republish_held:<id>`
in `state`) until one by hand: the check runs at every start, and
would begin the chain again with each. An import is not run again (what it imports is not
kept). Job ids are AUTOINCREMENT: never given again.

Who may read a repository may read its jobs; anyone else is answered
as for an id of no job (`no job N`, or 401 if anonymous), as ids are
sequential and a job names its repository. A sync is shown whole
only to who sees the mirror's source (`jobs::whole_to`, which asks
`serving::sees_upstream`): its log names the source as it fetches, and
a failed sync's summary and report hold the error, with the address it
could not reach. To anyone else, the API's jobs, a mirror's status and
the schedules give a sync's state and times, `jobs::HIDDEN` for its
summary and a null report; `GET /api/v1/jobs/<id>` gives none of its
log, `/log` answers 403 (401 to an anonymous caller), and the
console's Sync tab, job page and log stream show none of it. What is
stored is the same for everyone.
Another job (an import, a republish) is shown whole to logged-in
readers; to an anonymous one as a sync is to a reader, with
`jobs::HIDDEN_ANONYMOUS` and `/log` answering 401. Who started a job
and who made a version (`api::shown_version`) are shown to logged-in
readers too: an anonymous one is given an empty `actor`.

## Rights

`auth/mod.rs`: users, teams, grants and tokens, one model for the
console, the API, the CLI and every client.

- A server admin may do everything.
- Others get a role per repository, `read`, `write` or `admin`, from
  grants to themselves or their teams; a grant on `*` covers every
  repository. The highest applies.
- A team's admins (`team_members.role`) change its members and their
  roles (`api/teams.rs`, `Auth::change_member`, whose write checks
  that a team admin leaves the team an admin); they give it no grant.
- A repository's `visibility` gives every caller's role a floor: a
  `public` one may be read by anyone, an `internal` one by every caller
  with a user (a session, a password, a user's token within its scope;
  a trust rule's token without a user only for its rule's
  repositories), a `private` one by its readers alone. A group's is the
  least open of its own and every member it lists, one not there
  counting as private (`pkgpod_proto::gate::visibility`, which the
  server asks as `serving::visibility`; `Auth::role` takes it).
- A token (`pkgpod_`, 30 random base62 characters and their CRC32 in
  6 more, checked before the database is read: `auth::well_formed`;
  stored hashed) acts for its user, limited to the repositories it
  names (all if none) and to its role (`read`, `write` or `admin`), a
  ceiling: on each repository it does the least of its role and its
  user's (`Auth::role`), and only a server admin's of role admin naming
  no repository acts as a server admin. Its kind says how it was made:
  `user` (`token create`), `login` (`pkgpod login`, 90 days, made only
  with a password) or `trust` (a trust rule's, `tokens.rule`, deleted
  with the rule). It may expire.
- A token's entry may name a repository by a path prefix,
  `repo:prefix/` (`Caller::fence`): on a repository named only so,
  `Auth::role` gives it read at most, and the writes that check their
  paths ask `Auth::fenced_role` instead (`App::repo_to_write`): a
  files repository's PUT and upload (their path and link, before the
  body is read where they are known), and an operation's, a removal's
  or a plan's changes. Every other write, and any write to another
  format, stays refused by the role.
- Console sessions are cookies (stored hashed); changes need the
  session's CSRF token. Over https (TLS, or `X-Forwarded-Proto`) the
  cookie is `__Host-pkgpod_session` (Secure, Path=/, no Domain), over
  plain http `pkgpod_session`; a request's own is the only one read.
- A caller without a right to a repository gets 404, as if it were not
  there, whatever the method; an anonymous one gets 401, so clients
  send credentials. A path no repository holds gets the same 404, byte
  for byte, in every format: the server's, never the format's words
  (OCI's registry answers both in its own, as a name no repository
  holds). To a request with credentials (Authorization, a NuGet key)
  it says `Vary` on them as a private repository's does. One that may
  read but not do what it asks is refused (403) if it logged in, and
  asked to (401) if it did not, by the API as by the serving gate.

Changes are written to the `audit` table; a write that changes
nothing (a file already there, a tag already on its version) writes no
row. Each row carries what its target is (`kind`), a repository's id
and a hash chained to the row before (`auth/audit.rs`), written in the
transaction that adds it; the chain shows rows changed by hand, and is
no signature. Failed logins are counted
in one row per user (unknown users share one, tokens another) and
place for an hour, the count written now and then. A row or a count
the database does not take (busy, disk full) is in the server's log
instead, `not in the audit log: ...`: a failed login's count once its
row is let go (its hour over, 1024 rows held, the server stopping),
retried until then. A failed login's row the database refuses is held
with its count, the failures after it counted without a write of
their own, and tried again every 10 seconds; while rows are refused,
one warning every 10 seconds at most says so for all of them (`not in
the audit log yet: ...; 3 more held back since, not logged`).

Failed password logins are also counted in memory by user and client
address (`auth/lockout.rs`; the address from `X-Forwarded-For` only
behind a proxy `trusted_proxies` lists): the answer waits from the
third in a row, and past ten the logins are locked for 15 minutes. A
lock is checked before the password, a cached one's too; an existing
user's is also a `login_locks` row (none for a name that is no user's,
so the table stays bounded), which a restart keeps and `pkgpod admin
unlock` deletes: a lock in memory whose row is gone is lifted. A typed
name no user may have is counted under one name for them all. Wrong
second-step codes are counted in counts of their own, by user and
address and by user from every address (one per user, never pushed
out), so that more than ten lock the user's codes from everywhere.

## Garbage collection and check

Nothing is deleted when a version goes; garbage collection
(`Engine::gc`) does it. It prunes versions, then keeps every tree
object reachable from the root and view of every version that is left,
every blob those name, what `Format::references` says those blobs
reference (an OCI manifest's layers), and every blob a proxy's cache
names. Tree objects and blobs younger than the grace period stay too,
since a plan computed a moment ago may name them. The rest is removed;
a plan applied later that names what was removed is refused as stale.
Mirrors' received trees are not the collector's.

Commits go on while it runs. It marks what stays first, without the
lock commits hold (shared), then removes tree objects, then blobs, in
rounds of at most 256. Each round holds that lock exclusively, after
marking the versions committed meanwhile: version ids grow in the
order versions are committed, so those are the ids past the last it
marked. A proxy's cache rows are written without that lock; they are
read again before each round of blobs, and a blob fetched after that
is kept by its time, which storing it (or storing it again) sets. A
dry run takes no lock. Marking reads each tree object once
(`Objects::reach`), a large directory part by part, so a version that
changed one file of it costs the parts that changed, not the whole
directory again.

The server's daily run (`ops::daily`), the first time an hour after
start, prunes ended jobs past `jobs_days`, checks the audit log's hash
chain and, while it holds, prunes its rows past `audit_days`
(`auth::audit::daily`), applies the cleanup rules (these three are
`jobs::cleanup::daily`), drops formats' state past its expiry
(`protocols::kv::sweep`), runs GC with a grace of a day, measures
each hosted repository (`ops::daily::measure_usage`), and then the
scrub (`ops::daily::scrub`).
A measure (`Engine::measure`, engine `usage.rs`) is GC's mark of one
repository: the logical bytes of every blob its versions' trees name,
what their formats say those reference (an OCI manifest's layers,
sized by their files in the store), its held changes' blobs and its
files' versions', each blob once in the repository (one shared with
another repository counts in both). It is kept in `repo_usage`, which
a dump leaves out; a line is logged where it moved by more than 1 %.
The same walk says what an operation that cannot be undone would lose
(engine `loss.rs`), read before it is done: a repository's delete (its
versions, held changes and measured bytes), settings that keep fewer
versions (the versions retention would let go at once and the blobs
only those name), a file's version deleted.
`pkgpod cleanup` (`POST /api/v1/cleanup`) runs the jobs', the audit
log's and the rules' part now, and `pkgpod gc` (server admin,
`--dry-run`, `--grace-hours`) the GC and the sweep of expired state. A
storage found offline is left alone by both. Each GC that is not a
dry run, the daily one or one asked for, goes through `ops::runs::gc`,
which keeps it as the last run of its kind (a state row, `runs.gc`),
failed or not; the audit check keeps its own (`runs.audit`), and a
scrub's is `runs.scrub`.

`pkgpod admin check` (`Engine::check`) reads every version of every
versioned repository whole and checks that every blob it names, and
every blob a proxy's cache names, is in the store with its size;
`--deep` also hashes each blob. A storage found offline is skipped and
named (`Engine::offline_storages`).
The admin commands `check`, `export` and `backup` read the storages'
marks first (`Engine::check_storages`), as the server does as it
starts; the last two are refused while one is offline.
A blob found damaged or missing is then looked for again without
reading a blob (`check::Bad::uses`): every proxy cache and every
version on its storage that names it, with its labels and paths, each
tree object read once. It also checks the audit log's hash chain
(`auth::audit::verify`), naming the first row that does not follow
from the one before. It lists problems and exits 1 if there are any.

The scrub is the same check (`Engine::check_with`) of a share of the
blobs' sha256 a day: those whose sha256's first byte falls in day
`d mod scrub_days`'s share of the 256 (`check::Hash`), every blob's
presence and size each day, reading at most 50 MiB/s and resting a
second at a time while `App::busy` says so. It also reads each online
storage's mark, read only (`check::Options::marks`,
`Engine::marks_lost`): one whose mark went since the server started
is skipped and told, and nothing is forgotten there. A bad blob only
proxies' caches name is forgotten with them
(`Engine::cache_forget_blob`): its rows; its file, marked, is left to
the garbage collection, as an upload of the same content may have put
a good one in its place meanwhile. One a version
names is never moved or removed, only told: log, an audit row on each
repository naming it, the `server` webhook event, and its run
(`runs.scrub`) kept `problems`, counting those `found` and those left
after what it settled (`problems`, which `/metrics` and doctor read).
The check marks a blob of another length, or read through and found of
other bytes (`Store::mark_damaged`), so that the next write of its
content (an upload, a proxy's fetch) replaces it; every check after
takes a marked blob as damaged (`check::Damage::Marked`) until one
reads it through whole, and the registry's answer to whether it has a
blob (`has_blob`) takes it as not there, so a `docker push` sends it
again. A read that fails is tried once more, then told
(`Damage::Unreadable`) and nothing more: not marked, not forgotten. A
version that retention let go during the check, its trees removed by a
collection, is skipped as the collection skips it.

## Running the server

`ops/` holds what runs the server rather than a repository. Each of
its modules owns one piece of state, on `App` or in the database, and
the others only read it: a disk's figure or a run's outcome is the one
reading in readyz, doctor, `/metrics` and the console alike.

- `settings.rs`: the server settings in one list (`settings::LIST`),
  each with its name, kind and default, its check, whether a dump
  carries it and why it is going away. The settings API and `pkgpod
  settings` (a flag each) are made from it, a dump's import reads each
  value again by its check, and a `settings` row it does not name is
  no setting of this build (`settings::deprecated`, which doctor and
  `/metrics` tell).
- `listeners.rs`: the serving listeners, rows of `listeners` that
  `reconcile` starts, changes and stops, each binding on a task of its
  own; `Running` says which listen and why one failed.
- `limit.rs`: `App::limits`, the requests in flight, one pool for the
  serving listeners (`max_requests`, read again each second) and one
  for the management listener (64, of which 8 per client address); the
  cut of a body that sends nothing for 60 seconds; `small_body`, a body
  read before its caller is known (the console's login form, an OIDC
  token's exchange), whole
  within 10 seconds and no larger than its most, else 408 or 413;
  `App::busy`, more than half the serving pool taken (see
  [Serving](#serving)); `Busy`, the mark of a request taken past half
  its pool, whose refusal reads no body off.
- `health.rs`: `/healthz` and `/readyz`, and the serving listeners'
  `/.well-known/pkgpod/healthz` and `readyz`. `health::ready` reads
  `App::stopping`, the listeners, the storages' marks and the disks'
  last reading, off the async threads and five seconds at most; what
  it found is kept a second for every listener (`App::ready`). Each
  listener's readyz judges its own: a serving router carries its
  listener's name (`health::on_listener`), and another listener's
  start or failure is `degraded` there and on the management listener.
  readyz never checks a password: the serving listeners' reads no
  credentials, and the management one's takes a token or a session.
- `disk.rs`: `App::disk`, each filesystem as last read (`Disks`):
  as the server starts, every 30 seconds (`disk::watch`), at once after
  a 507 (`disk::answered`, a layer of both routers) and by whatever
  changes the thresholds or the storages (`Disks::sample`: the
  settings API, `storage set`, `delete` and `adopt`). A reading gives
  each storage its figure in the engine (`Engine::set_disks`, which
  `GET /api/v1/storages` lists) and tells each change of a
  filesystem's state once: a log line, an audit row and a `server`
  event. `Disks::takes` is the guard: the paths that take new bytes
  (`serve_repo` and the registry's push on the serving listeners,
  `api::upload_to`, which the console's upload shares) and the start
  of a sync or an import ask it before a body is read or a job made.
  `serve_repo` asks it for a write that sends a body, unless its route
  adds no bytes (`Route::adds_no_bytes`: npm's unpublish, gems' yank).
- `daily.rs`: the daily run (`daily::spawn`) and the scrub's part
  after the engine's check: what it forgets, what it tells (see
  [Garbage collection and check](#garbage-collection-and-check)).
- `runs.rs`: the last run of each of the server's tasks, a `state`
  row each (`runs.gc`, `runs.scrub`, `runs.audit`), written by
  `runs::gc` (every collection that removes, daily or asked for), by
  the scrub and by the audit check (`auth::audit::daily`); a failed
  collection is sent as a `server` event.
- `webhooks.rs`: hooks, their deliveries and the worker that sends
  them; `webhooks::server_event` queues the server's own alerts (disk,
  scrub, gc) for hooks of every repository, each change of a thing's
  state at once and its last state again once a UTC day (the `state`
  row `webhooks.server`), and `webhooks::failing` names the hooks
  whose last delivery failed.
- `doctor.rs`: checks and nothing else, each finding with the command
  that fixes it: `doctor::offline` for `pkgpod admin doctor` (the
  configuration file and the data directory read by themselves, the
  database read only, whether a server runs or not),
  `doctor::running` for `GET /api/v1/doctor` (`api/doctor.rs`: the
  running server's own state, and a `HEAD` to each upstream) and
  `doctor::quick` for the console's Status (the Server page's first
  tab) and the band of what needs attention. `pkgpod doctor`
  (`crates/cli/src/doctor.rs`) adds what its own host sees and, for a
  server admin, the API's report.
- `metrics.rs`: `/metrics`, read from the others: a repository's
  series for who may read it, the server's own for server admins.
- `egress.rs`: `App::egress`, the one `Egress` every fetch from
  elsewhere goes out by, made from `upstream_allow` and `egress_proxy`
  as the data is opened and again when either is set.
- `logs.rs`: the newest log events, in memory, for `pkgpod job log` and
  the console; `cli_dl.rs`: the `pkgpod` binary and its install script
  from the management listener; `notes.rs`: a files directory's
  `.HEADER.md` and `.FOOTER.md`, rendered for its listing.

`run()` (`lib.rs`) starts them in order: the data directory's lock;
the storages' marks (`Engine::check_storages`); the disks' first
reading; the jobs a stop left (`jobs::recover`, `jobs::requeue`); the
serving listeners (`listeners::reconcile`); the background tasks (the
scheduler, republishes, download counts, failed logins' rows,
webhooks, `disk::watch`, `daily::spawn`); the management listener
last. So readyz answers only once the marks, the disks and the jobs
are read, and says `listener_starting` while a serving listener binds.
A stop sets `App::stopping` first (readyz is then 503, `stopping`),
then closes the listeners, which answer what is in flight for 30
seconds at most, and stops the jobs and the tasks.

On both routers the health paths are outside the limit: a layer in
front of it answers them on the serving listeners, and the management
listener's limit lets its two routes by. Then come the limit,
`disk::answered` and the reading off of refused bodies, and then the
routes.
