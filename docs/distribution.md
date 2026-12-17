# Package distribution

[Documentation](../README.md)

## Publish a snapshot

A working repository is private. A distribution explicitly exposes a chosen
version to unauthenticated downloads on a configured host and prefix.
The active distribution stays pinned when the repository changes. Indexes,
signatures, package paths and enabled public key routes switch together.
The loopback listener supports HTTP and direct TLS. Keep all data and keys
in these examples disposable.

With the CLI on PATH and an administrator login, publish two Files entries from version 1
of the example repository and inspect the result.

```sh
pkgpod distribution publish demo --version 1 --format files \
    --host 127.0.0.1:9090 --prefix downloads --public
curl -fsSL http://127.0.0.1:9090/downloads/README.md -o /dev/null
```

### Move a public read address

In **Public distribution → Review URL migration** or the CLI, preview the current and proposed
address, repository ID, pinned version, format and last use. No DNS or
certificate settings are changed. Keep both hosts routed to this server.

```sh
pkgpod distribution address demo --host 127.0.0.1:9090 --prefix releases
# Supply generation and revision from the latest preview for each change.
pkgpod distribution address demo --host 127.0.0.1:9090 --prefix releases \
    --action stage --generation "$GENERATION" --revision "$REVISION"
curl -fsSL --range 0-15 http://127.0.0.1:9090/releases/README.md
```

Both addresses directly serve the same active generation. Compare reads,
resume, pinned versions and a new publication. Use the original address
from `distribution show` for subsequent publications. Repeat the preview,
then use `--action promote` after reading the current generation through
the new address. This updates installation instructions, public listings
and download pages. Uploads are unchanged. To revert the recommendation,
verify and promote a compatible address again.

Review lockfiles, CI, shares, key URLs and pinned Bundles separately.
If moving the console, also check the passkey RP ID, external login
callbacks and CLI contexts. Only the latest successful public file lookup
per address is recorded, at second precision since this upgrade, on a
best-effort basis. It does not prove a completed transfer. Compare external
logs before repeating the preview with the **old** host and prefix and
using `--action retire`. Retired paths remain reserved permanently.

This workflow requires a hosted release or fork and disjoint address
prefixes. Keep the original format and publication path after staging.
A prefixed release needs a prefixed destination. Use a repository or
central key when moving between hosts. Origins referenced by absolute
metadata or shared keys must stay online. OCI and Terraform use separate
protocol discovery and cannot use these aliases.

### Signed APT and RPM snapshots

For APT, place all inputs under `pool/COMPONENT/`. For RPM use
`Packages/`. These formats consume only package files. Use a new repository
per format, and ensure every package matches the configured components and
architectures. Here is a local APT example with a prebuilt test package.

```sh
pkgpod repo create archive
pkgpod file publish archive --put pool/main/example.deb=example.deb \
    --expected-version 0 --request-id initial
pkgpod key create test --uid 'Example archive <archive@example.test>'
pkgpod distribution publish archive --version 1 --format deb --suite stable \
    --architecture amd64 --component main --host 127.0.0.1:9090 --prefix apt \
    --key test --host-key --repo-key --public
pkgpod distribution install archive
```

To publish several suites at one address, add the suite directory under
each component, including for source files. For example, with the signing
key above and two local packages, use

```sh
pkgpod repo create tools
pkgpod file publish tools --expected-version 0 --request-id initial \
    --put pool/main/jammy/example.deb=jammy.deb \
    --put pool/main/noble/example.deb=noble.deb
pkgpod distribution publish tools --version 1 --format deb --suite jammy \
    --additional-suite noble --component main --architecture amd64 \
    --host 127.0.0.1:9090 --prefix tools --key test --repo-key --public
pkgpod distribution install tools --suite noble
pkgpod distribution install tools --suite noble --deb822
pkgpod distribution history tools --suite noble
```

Choose one of the two install recipes per repository. The default prints
a `.list` recipe. With a published key URL, `--deb822` prints a `.sources`
recipe for the selected suite, including `deb-src` when enabled. Check the
fingerprint before installing the key. The console offers the same choice.

For hosted APT, repeat `--additional-suite` up to 15 times. The API uses `suite` and
`additional_suites`. The selection shares components, architectures,
signer and APT policy. Each suite has its own signed indexes. Empty
combinations get empty indexes. All suites become visible together.
Use `--suite` on `distribution export-proof` to match the history selection.
Without a selection the history uses the primary suite of each generation.

For a mirror or proxy, use the same suite flags on `source create` for up
to 128 suites total. Optional `--apt-selection noble:main,universe:amd64,arm64`
replaces both defaults for one selected suite. Repeat once per override.
The API accepts `config.apt_selections` with `suite`, `components` and
`architectures` per item. The upstream keeps its original pool paths. All selected suites must
have the same signer and agree on the bytes of each shared path.
A fork keeps those paths. For a multi-suite hosted publication, arrange
the files under `pool/COMPONENT/SUITE/` first. An inherited APT policy
comes from the primary upstream suite. Use separate repositories for
different policies. APT groups accept single-suite members only.

For Debian sources, keep the original names in one `pool/COMPONENT/`
directory. The standalone CLI can inspect a descriptor offline and collect
its companion files in a single publication.

```sh
pkgpod file inspect-dsc example_1.0-1.dsc
pkgpod file inspect-dsc example_1.0-1.dsc --keyring maintainers.gpg
pkgpod file publish archive --put pool/main/example_1.0-1.dsc=example_1.0-1.dsc \
    --expected-version 1 --request-id source
pkgpod status archive --package example_1.0-1.dsc
```

The CLI checks the sizes and SHA256 digests of files next to the descriptor.
A missing file must already match at the expected version, or be supplied
with another `--put`. Use `--no-dsc` for plain files with this suffix.
By default, inspection reports the presence of a clear-signature wrapper.
For offline verification, pass a trusted binary public keyring exported
with `gpg --export`. The CLI runs GnuPG in a temporary home without key
retrieval and prints the signing fingerprint (`verified_signer` in JSON).
This mode requires a signed descriptor and a successful verification.
Publishing still checks companion file digests independently.
`status REPO --package PATH` matches an exact repository path or basename.

Select `--architecture source` for a source-only
archive or add it alongside `--architecture amd64` for a mixed archive.
The publisher checks each size and SHA256 before signing Release. It keeps
the maintainer's descriptor intact. Verify maintainer signatures separately.
Use the guide's `deb-src` line before running `apt-get update` and
`apt-get source --download-only PACKAGE`.

Use `--apt-policy automatic` for the standard priority 500, `manual` for
`NotAutomatic: yes` (1), or `upgrades` for both `NotAutomatic: yes` and
`ButAutomaticUpgrades: yes` (100). Client pinning can override these defaults.
Omit the option to keep the current suite policy. A new suite copies the
signed Release pinned at fork time when available, otherwise using 500.
`--apt-policy inherit` explicitly copies that original policy and fails if
the fork has no matching Release. Use `distribution preview` to check it.

Use `--host-key`, `--repo-key`, and/or `--central-key` to publish the OpenPGP
certificate at `/_key.asc`, `/PREFIX/key.asc`, and `/keys/ID/key.asc`.
Without those flags the metadata is still signed, and clients need a separately
provided certificate. Check the fingerprint independently before using a key.

To preview the key addresses and installation commands, run
`pkgpod distribution preview` with the publish arguments above, omitting
`--public`. Use `--host-key-name public.asc --host-key-alias legacy.asc`
to retain an older address. The corresponding `--repo-key-name` and
`--central-key-name` options also accept separate repeatable alias flags.
Names are relative to the chosen scope. Only enabled scopes claim paths.
`--prefer-key repo` selects the repository URL if enabled. Automatic
selection tries host, repository, then central. With no URL enabled,
`--manual-key "Request the keyring from the archive owner."` adds plain
text to the guide. Preview checks the pinned version and public key
collisions. Publication checks all generated paths before switching.

For APT rotation, first publish with `--key old --extra-key new
--transition-until 2030-01-15`. Have clients refresh the local keyring and
verify both fingerprints. Switch to `--key new --extra-key old` with the
same deadline. End the overlap by publishing with just `--key new`.
The date is advisory. All enabled installation addresses serve the same
certificate set. When other repositories still use a shared URL, move to a dedicated
address before changing its certificate set. Mirrors keep upstream keys.

Use `--central-key --central-key-host keys.example.test` to publish central
key files on a separate host routed to this server. Preserve the Host
header and port. This setting moves only the central keys. On APT, repeat
`--pin-key "$FINGERPRINT"` for up to eight current or prior signers of the
same repository. Each `/keys/by-fingerprint/FINGERPRINT.asc` file holds one
certificate for historical verification. These addresses are excluded from
installation choices. Removing a pin or disabling central distribution
closes that route unless another repository also publishes it.

APT keeps the signed InRelease and original signer even when all public
key routes are off. Use the generation from `distribution history` since
one source version can be signed several times. Record the expected
fingerprint and InRelease SHA-256 independently before exporting.

```sh
pkgpod distribution history archive
pkgpod distribution export-proof archive --generation "$GENERATION" --output proof.json
pkgpod verify-apt-proof --input proof.json --fingerprint "$FINGERPRINT" --sha256 "$SHA256"
```

Run the last command offline with the server binary. It checks the signed
metadata and signer against the recorded values. Package payloads and
the current trust status of a retired key are outside this check. Older
releases without a preserved single certificate show as unavailable.

To retain an existing signing identity, use the server binary on the
local host with an existing data directory. Supply the independently
verified full fingerprint without spaces and a new ID.

```sh
pkgpod import-signing-key --data-dir ./data --id archive \
    --file "$KEY_FILE" --fingerprint "$FINGERPRINT"
```

The input must be one unencrypted OpenPGP v4 software key with a usable
primary signing key, binary or ASCII-armored, up to 64 KiB. Unix files
must be owner-only. Registration checks a trial signature and cannot
replace an existing ID. No HTTP endpoint accepts this material.
The server stores signing keys unencrypted in its private key directory.
RPM metadata signatures and individual package signatures may have different
signers. The generated guide keeps both checks enabled.

Public distribution changes are currently restricted to administrators and
unprotected repositories. Replacing a distribution changes its active URLs.
There is no separate unpublish operation yet.

## Mirrors, proxies and forks

Start the server with one `--allow-upstream URL/` per approved HTTP or HTTPS
base. The trailing slash is required. HTTPS uses the system trust store.
The server does not follow redirects. The sources below create a
public distribution. Source administration requires an administrator.

```sh
pkgpod source create remote --mode proxy --url http://127.0.0.1:9000/files/ \
    --format files --host 127.0.0.1:9090 --prefix remote --interval 300 --public
pkgpod source show remote
pkgpod source sync remote --expected-version 1
pkgpod repo fork remote --version 1 --to independent
```

Use `serve --isolate-sync` to run each queued preparation in a child
process of the same binary. The scheduler checks the job and attempt
numbers over private pipes, then commits the prepared manifest. Objects
stay on the configured volumes. An interrupted pipe returns the job to
the queue on the next pass, up to three total attempts. A remote error
ends the attempt normally as a failure. The input limit is 2 MiB and
the child sends inventories in batches of 256 rows with a 4 MiB frame
limit. The parent accepts up to 1,000,000 APT pool rows and builds the
corresponding public entries locally. Other file inventories and the
separate metadata inventory retain a 300,000-row limit each. Both
inventories share a 512 MiB accounting budget for received entries.
Manual synchronous operations still run in the server. For a shared
bandwidth policy, use the default in-process mode. Isolated preparation
and `--external-worker` are mutually exclusive.

The built-in scheduler and standalone worker share a persistent refresh
queue. Run the server with `--external-worker` to use a separate
`pkgpod worker --data-dir "$data" --once` process. Supply the same
`--volume` and `--allow-upstream` options to both. Each pass attempts up
to 32 jobs and leaves blocked work for a later pass.

```sh
pkgpod queue sync remote --expected-version 1 --request-id refresh-1 --approval-required
pkgpod queue list
pkgpod queue decide 1 approve
pkgpod queue sync other --expected-version 3 --request-id refresh-2 --after 1:success
pkgpod --json queue show 2
```

Use the job IDs returned by your server. Another administrator reviews
requests marked for approval. A reviewer can `reject` a request and an
administrator can `cancel` before execution. Approval covers a refresh of
the specified local version. The worker reads the upstream at execution
and refuses a changed local base. Repeat `--after` to require all listed
conditions. Choices are `success`, `failure` (failed or rejected), and
`finished` (any terminal outcome). JSON includes each parent's published
version and every execution attempt. Retrying an identical request ID as
the same administrator returns the original job.

Set `--priority 0` through `4` in descending urgency. Manual refreshes
default to 2 and scheduled runs to 3. Jobs gain one level every five
minutes. Equal priorities rotate between repositories. At most 1,024
requests can be outstanding. Due intervals coalesce per source and are
reconsidered when capacity returns. A restart retries unfinished fetches
with a new generation. Publication and completion share one transaction.

For a calendar, pass `--sync-schedule ./sync.toml` to the process that
runs the worker. The integrated scheduler also accepts `sync_schedule`
in startup TOML or `PKGPOD_SYNC_SCHEDULE`. Use up to 128 uniquely named
schedules, each pointing to a registered source. Restart to reload.

```toml
[[schedule]]
name = "weekday"
repo = "remote"
cron = "*/30 9-17 * * 1-5"
offset_minutes = 540
start = "09:00"
end = "18:00"
missed = "skip"

[[schedule]]
name = "nightly"
repo = "other"
at = 1800000000
every_seconds = 86400
```

Use `at` alone for one run at a Unix timestamp. Optional intervals
start at 60 seconds. Numeric cron fields are minute, hour, day of month,
month and weekday (0 or 7 for Sunday), with lists, ranges and steps.
Either day can match when both day fields are restricted. The fixed
UTC offset defaults to zero. Optional start and end times allow
overnight windows. They control admission and leave active work alone.
The default `missed = "latest"` coalesces missed slots into one refresh
and looks back seven days for cron. `"skip"` admits a slot only within
60 seconds. The calendar replaces an interval on the same source.
Queued calendar jobs retain their original ID and pinned local base.
If their schedule is removed, cancel them or restore that schedule.

The scheduler samples header latency, active requests and transfers,
throughput, object open and write latency, SQLite writer wait and queue age
every five seconds. Two consecutive samples at 16 requests, 8 transfers,
500 ms to headers or 100 ms of storage or writer delay reduce each pass
to one urgent, manual or long-waiting job. The same restriction applies
immediately at either concurrency threshold and for five seconds after
a peak. During lighter transfer activity the cap is four. Recheck before
each claim without cancelling ongoing jobs. A quiet sample doubles the
limit until it returns to 32. **Operations → Sync** shows the server's
measurements. Standalone workers observe their own storage and writer
contention. Use the integrated scheduler to include HTTP pressure.
An isolated sync child uses its own idle mirror ceiling. It cannot
observe live HTTP pressure in its parent during the fetch.

Files sources default to a `manifest.json` object with a `files` array. Each
item has a relative `path`, a lowercase `sha256` digest and a byte `size`.
For public HTTP trees without this manifest choose a Files mode explicitly.
Only use bases whose complete contents are suitable for public distribution.
Allow each exact URL with `--allow-upstream` at startup.

```sh
pkgpod source create images --mode mirror --format files --files-mode directory \
    --url https://origin.example.org/releases/ --host mirror.example.org --prefix images --public
pkgpod source create cloud --mode proxy --format files --files-mode on-demand \
    --url https://origin.example.org/images/ --host mirror.example.org --prefix cloud --public
```

Directory mode reads direct child anchors in HTTP autoindexes. It skips links
outside that layout and supports up to 100,000 files, 4,096 directories,
16 levels, 32 MiB of paths and 8 MiB per listing (64 MiB total). A strong
ETag can avoid another transfer within one server process. Always compare
the expected tree before switching. HTML can omit links and the server
cannot verify a publisher signature from a listing.

On-demand mode makes no initial upstream request. Even a cold Range request
fills the complete object before serving the requested bytes. Each proxy
has a live cache of up to 10,000 paths and 16 GiB. Sync snapshots its
contents for versioned access and marks paths for refresh on next read.
A transient failure can serve the last cached file. An upstream 404 or 410
removes a stale path from the live cache. Retained versions still use disk.
Both modes accept files up to 10 GiB and calculate SHA-256 locally.

The CLI waits up to seven days between response reads on `source create`
and `source sync`. Check any reverse proxy timeout separately. Prefer
scheduled refreshes for established large mirrors.


APT accepts InRelease or a Release signed with Release.gpg. It checks both
when present. Select `--architecture source` to include Sources and its
archives. The mirror and proxy prefer SHA256 by-hash URLs when advertised
and check the signed index digest even when falling back after a 404.
RPM sources use repomd.xml with its detached signature and primary XML.
Pass the upstream public certificate with `--key-armor FILE` and assign a
local label using `--key ID`. The original signed indexes are preserved.
Use a fork for edits and local signing.

IPK and Conda support both mirror and proxy mode. Specify the opkg
feed directory or the root of a small Conda channel. Example commands
assume that the exact loopback upstream bases are allowed on the server.

```sh
pkgpod source create openwrt --mode mirror --format ipk \
    --url http://127.0.0.1:9000/feed/ --host 127.0.0.1:9090 --prefix feed --public
pkgpod source create science --mode proxy --format conda --architecture linux-64 \
    --url http://127.0.0.1:9000/channel/ --host 127.0.0.1:9090 --prefix science --public
pkgpod repo fork science --version 1 --to science-local
```

IPK reads `Packages` or `Packages.gz` with `Filename`, `Size` and
`SHA256sum`. When present, the original `Packages.sig` is forwarded for
verification by opkg. A fork contains package files only. Publishing a
fork rebuilds its own index without the upstream signature.

Conda reads `repodata.json` for up to 16 requested platforms (default
`linux-64`) and always includes `noarch`. The combined JSON limit is
64 MiB. Both `packages` and `packages.conda` require SHA-256 and byte size
for each archive. Both formats are limited to 10,000 files and 256 MiB
per file. Proxy forks download all remaining package bodies before commit.

APK mirrors and proxies consume unsigned pkgpod v2 indexes for the selected
architectures. Proxy mode requires the companion `APKINDEX.pkgpod.json`
from a pkgpod publisher to pin the compressed index and each package by
SHA256. Use trusted sources only. These checks do not verify the publisher.

Arch mirrors and proxies use the directory containing one pacman database. Set
`--suite core` for `core.db` and `core.files`. The default is `pkgpod`.

```sh
pkgpod source create arch-core --mode mirror --format arch --suite core \
    --url http://127.0.0.1:9000/core/os/x86_64/ --key-armor archive.asc \
    --host 127.0.0.1:9090 --prefix arch-core --public
```

Use `--mode proxy` to fetch packages on demand. Indexes and detached
signatures are still collected together during each synchronization.
Signed indexes require one upstream public certificate. Each index is
limited to 16 MiB compressed. Both detached signatures are verified before
publication. Two HTTP 404 responses for the signatures allow an unsigned
generation even with a configured certificate. Other fetch errors, a
single missing signature or disagreeing package descriptions keep the
old release. Use a trusted origin and enforce the desired signature policy
in pacman. Package SHA-256 and size are checked here. Pacman verifies
package signatures. Forks retain packages and their signatures, and
publishing an Arch fork rebuilds unsigned `pkgpod.db` and `pkgpod.files`.

For classic Helm repositories and CRAN sources, repeat `--component` to
select 1–64 names or exact `NAME@VERSION` labels from the current index.
The API uses `config.components`. Allow the exact repository root on the
server. A missing selector or a checksum mismatch during sync keeps the last publication.
Use `repo fork` to copy an immutable snapshot to an editable repository.

```sh
pkgpod source create charts --mode proxy --format helm --component demo@1.2.3 \
    --url http://127.0.0.1:9000/charts/ --host 127.0.0.1:9090 --prefix charts --public
pkgpod source create r-packages --mode mirror --format cran --component example \
    --url http://127.0.0.1:9000/cran/ --host 127.0.0.1:9090 --prefix r --public
pkgpod repo fork r-packages --to local-r --version 1
pkgpod source create lazy-r --mode proxy --format cran --component example \
    --url http://127.0.0.1:9000/cran/ --host 127.0.0.1:9090 --prefix lazy-r --public
```

* Helm reads classic v1 `index.yaml`, keeps selected versions with SHA-256,
  rewrites chart URLs beneath the repository root and retains adjacent
  `.tgz.prov` bytes when available. Use Helm to verify provenance. Mirror
  mode checks archive metadata during sync. Proxy mode uses HTTP HEAD
  with Content-Length and checks the chart digest on first download.
  The chart URL must resolve to a simple path under the allowed base.
* Both CRAN modes read `src/contrib/PACKAGES.gz` or, on HTTP 404, plain
  `PACKAGES`. Use a trusted origin. The required `MD5sum` detects common
  transmission errors. It cannot establish authenticity or reliably
  distinguish deliberately colliding inputs. Optional `SHA256` or
  `SHA256sum` fields must be full 64-digit hex digests and are checked too.
  No checksum served alongside the archive authenticates its publisher.
* CRAN mirrors check package names and versions against DESCRIPTION and
  rebuild local indexes during sync. A proxy publishes a filtered plain
  and gzip index first, with one current version per selected package.
  The first download checks the tarball (up to 128 MiB), DESCRIPTION
  identity and declared checksums before storing it by local SHA-256.
  Subsequent requests must still match the active index. A cached filename
  is immutable. If the origin reuses a name with different bytes, publish
  a new package version.
* Use ordinary R source clients, for example
  `install.packages("example", repos="http://127.0.0.1:9090/lazy-r", type="source")`.
  Select dependencies explicitly. Only canonical
  `src/contrib/NAME_VERSION.tar.gz` paths in the index are proxied.
  Binary packages, `PACKAGES.rds`, archive crawling and custom `File` or
  `Path` fields are excluded. A proxy starts with zero cached packages.
  Download the packages you need, then run `source sync` to checkpoint
  the verified cache before forking the returned version. The checkpoint
  includes earlier cached versions, even if absent from today's index.
* A selection covers at most 128 indexed versions. Mirror payloads share a
  128 MiB limit. Helm proxy charts can be up to 256 MiB each.

OCI sources can use [namespace-wide pull-through and registry
authentication](../deploy/README.md#oci-pull-through). In selected mode,
import 1–64 image tags or SHA-256 digests from a registry. Allow the exact API base including `/v2/` and any
namespace. Repeat `--image` to select additional references. Tags move
only on sync. Use `--image demo/app@sha256:DIGEST` to pin one manifest.

```sh
pkgpod source create cache --mode proxy --url http://127.0.0.1:9000/v2/images/ \
    --format oci --image demo/app:latest --host 127.0.0.1:9090 --public
docker pull 127.0.0.1:9090/cache/demo/app:latest
pkgpod repo fork cache --version 1 --to local
```

Use `--mode mirror` to import all selected content immediately. Both modes
follow child manifests and the OCI referrers API when available. A sync
accepts up to 512 manifest downloads, 128 MiB of metadata and 10,000 links.
Paginated referrer responses are rejected. A fork creates an independent,
editable OCI repository with all selected blobs.

A mirror fetches declared bodies before switching generations. A proxy
downloads and verifies bodies on demand. A fork materializes all bodies
from one pinned version and has no sync schedule. A failed refresh leaves
the previous generation active. An uncached proxy object still requires
the upstream to serve the exact declared bytes. Unless noted above, allow
up to 10,000 distinct files and 256 MiB per body (4 GiB per OCI blob,
10 GiB per Files object). Signed sources use one trusted OpenPGP certificate.

APT mirrors and proxies accept up to 1,000,000 distinct pool paths and
10 GiB per file. A signed index may expand to 512 MiB. The compressed
limit is 128 MiB per index. Selected index variants together may occupy
4 GiB with 8 GiB total expansion. Further limits include 4,096 index
targets, 128 MiB of Release metadata, 128 MiB of pool paths and 128 MiB of
mounted paths including repeated prefixes. Each streamed index accepts
up to 1,000,000 records and 64 MiB of paths before deduplication.
APT verifies signatures on each sync and reuses complete objects by digest.
Interrupted individual files restart from byte zero.
For unchanged paths matching the previous digest and size, the mirror
checks presence on the data volumes. Schedule full content checks separately.

Size a proposed source offline with the server binary and a frozen copy
of signed metadata. Provide one independently trusted public certificate
and at least one signed representation of each selected index under
`dists/`. No catalog, network or package payloads are needed.

```sh
pkgpod --json inspect-apt --tree ./snapshot --key-armor ./archive.asc \
  --prefix ubuntu --apt-selection noble:main,universe:amd64 \
  --apt-selection noble-updates:main,universe:amd64
```

The report counts paths once and groups object bytes by SHA-256. It excludes
indexes, database space and retained versions. Exit 3 returns a complete
report with exceeded limits. Verification errors and inspection budget
failures return 1 without a partial report. A successful estimate cannot
confirm availability of other index variants or package bodies. See the
[cutover checklist](../tests/cutover.md) for a local replay with apt-get.

### Registry proxies

For npm, PyPI, Cargo, Go, Maven, Dart pub, NuGet, RubyGems, Composer,
Conan 2, Galaxy, SwiftPM or Terraform, pass the root of a compatible registry.
For example, allow the origin when starting the server, then run

    pkgpod source create packages --mode proxy --format npm --public \
        --url https://registry.npmjs.org/ --host pkg.example.org --prefix npm
    npm view --registry https://pkg.example.org/npm/ my-package version
    pkgpod source sync packages --expected-version 1

The first request populates the cache. Sync records its current contents
as a snapshot and marks mutable metadata for refresh on the next request.
A transport failure can reuse the previous cached index. A missing package
returns 404. The snapshot contains only paths already requested. Use the
original public registry route to install with native clients. An exported
snapshot can contain links back to that route.

Use a PEP 691 JSON index under simple/ with packages/ on the same origin.
For https://pypi.org/ explicitly allow https://files.pythonhosted.org/ too.
Cargo uses the sparse index with crates/{name}/{version}/download under
the base. For https://index.crates.io/ also allow the download base
https://static.crates.io/crates/. npm tarballs must use the registry base.
npm and Cargo searches query the upstream live and are excluded from
snapshots. For the public Cargo index, explicitly allow https://crates.io/
for search. A private index served from a host root uses the pkgpod
search route under -/cargo/.
The proxy accepts ordinary module reads for Go and release artifacts,
checksums and metadata for Maven. It does not forward client credentials.

Terraform uses one discovery document per public HTTPS host. Point the
source at a registry root with `.well-known/terraform.json` or a base
serving `v1/modules/` and `v1/providers/` directly. For example,

    pkgpod source create infra --mode proxy --format terraform --public \
        --url https://upstream.example.org/ --host tf.example.org --prefix infra

Use `tf.example.org/namespace/name/system` for module sources and
`tf.example.org/namespace/name` for providers. Approve every delegated
service and download base via `--allow-upstream`. Modules require direct
ZIP or tar.gz downloads. Git getters, HTTP redirects and query URLs are
unsupported. Providers require SHA-256 checksums signed by a key listed
by the upstream registry. The proxy verifies the signature and ZIP digest
before caching them together. It preserves the registry's signing keys,
so trust in the publisher depends on the upstream registry.

For the following proxies, use a registry serving its indexes and
packages beneath a single allowed base URL. These layouts match pkgpod
hosted registries. Multi-host registries and CDN redirects are outside
this scope.

| Format | Supported reads | Client configuration |
| --- | --- | --- |
| `pub` | pub v2 package and version metadata, archive URLs under `api/archives/` | Set `PUB_HOSTED_URL` to the proxy root. |
| `nuget` | v3 service `index.json`, `v3-flatcontainer/`, optional `registration/`, package documents and SHA-512 files | Add the proxy's `index.json` as a NuGet source. |
| `gems` | Compact indexes, Marshal 4.8 indexes, quick gemspecs and `.gem` archives | Use the proxy root as the Gemfile source. |
| `composer` | Composer v2 `packages.json`, full `p2/%package%.json` metadata and ZIPs under `files/VENDOR/NAME/` | Configure the proxy root as a Composer repository. |
| `galaxy` | Galaxy discovery, `api/v3/collections/`, versions and collection archives under `download/` | Use the proxy root as the Ansible Galaxy server. |
| `swift` | Swift Package Registry v1 releases, metadata, manifests and source archives | Run `swift package-registry set --scope SCOPE URL` using the proxy base. |
| `conan` | Conan 2 ping, recipe and binary searches, revision lists, latest pointers, file lists and revision files | Choose a prefix such as `--prefix conan` to leave `/v2/` for OCI, then run `conan remote add pkgpod https://pkg.example.org/conan`. |

Composer preserves ZIP checksums and dependencies. Its proxy requires
full release records and omits source checkout and repository fallbacks.
Packagist's minified metadata and third-party archive hosts fall outside
this layout. Galaxy combines upstream pages before applying filters and
pagination locally. Each listing may have up to 10,000 rows in at most
100 upstream pages using limit and offset, within the 16 MiB index limit.

Swift release links and optional source archive URLs must resolve under
the registry base. The proxy rewrites them to its public address. The
first ZIP download pins release metadata and checks the SHA-256 before
caching. Sync refreshes version lists on the next read. The cache keeps
`Package.swift` and each `swift-version` selection separately. Release
JSON retains signing information. SwiftPM handles signature policy.
The proxy does not relay upstream HTTP signature or alternate-link
headers. Request alternate manifests by Swift tools version.

Conan searches cache each filter combination separately. Sync refreshes
searches and revision metadata on the next read. Revision files remain
pinned. Use an anonymous read-only remote under a single base URL.

NuGet advertises only matching flat container and registration resources.
The proxy rewrites package, dependency and registration URLs to the public
mount. Dart package documents retain archive hashes and retraction flags.

Limits per proxy are 10,000 paths, 16 GiB of cached content, 256 MiB per
object and 16 MiB for transformed metadata. Historical snapshots continue
to retain referenced content.

## Hosted package indexes

Use `distribution publish` after publishing the input files as a single
repository version. The console shows input layout hints for every format.
The static index builders currently accept up to 128 MiB in aggregate, with
at most 10,000 files. Native consumers use the generated registry routes.
Uploading through the management API and serving a public index does not
imply support for every protocol's native push commands.

| Format | Input for the selected version |
| --- | --- |
| apk, arch, ipk | Alpine v2 APK, one active Arch version per package, or IPK with control.tar.gz. These indexes are unsigned. |
| pypi, npm, cargo | Wheel or source tarball, npm pack tarball, or a Cargo .crate archive |
| maven, go, gems, nuget | Maven 2 paths, Go module ZIP, .gem or .nupkg |
| composer, pub, cran, conda | Tagged Composer ZIP with explicit version, pub or R tarball, .conda or .tar.bz2 |
| helm, galaxy | Chart .tgz with optional .prov, or collection tarball |
| conan, swift | Conan 2 recipes and revisions under a path prefix, or scope/name/version.zip |
| terraform | modules/namespace/name/system/version.tar.gz or providers/namespace/type/version/terraform-provider-type_version_os_arch.zip |

Search a newly published npm registry with `npm search --registry URL TERM`.
After configuring the sparse Cargo registry, run `cargo search --registry
pkgpod TERM`. Results have one row per package, sorted by name after group
conflicts have been resolved. npm accepts `text`, `from` and `size` (up to
250) at `-/v1/search`. Cargo accepts `q`, `page` (starting at 1) and
`per_page` (up to 100) at `api/v1/crates` under the API base advertised in
`config.json`. Each response counts all matches before slicing a page.

### PyPI and Dart pub withdrawals

Include `pkgpod-yanks.json` at the root of the selected snapshot to mark
releases as withdrawn. The file and its reasons are public. This PyPI
example withdraws all builds of one version and one file of another.

```json
[
  {"name": "sample-pkg", "version": "2.0", "reason": "Broken dependency"},
  {"name": "sample-pkg", "version": "1.9", "filename": "sample_pkg-1.9-py3-none-any.whl"}
]
```

Use the exact version from package metadata. Keep the rule in subsequent
snapshots to cover new builds of the same version. A whole-version rule
takes precedence over individual file reasons. PyPI includes the marks in
both Simple HTML and JSON. Exact pip pins can still install a yanked file.

Dart pub accepts only version rules, for example
`[{"name":"sample_pkg","version":"2.0.0"}]`. The latest version is the
highest non-retracted stable release, then the highest non-retracted
prerelease, or JSON `null` if all versions were retracted. Archives remain
downloadable. Remove a rule and republish to restore an entry. Duplicate
or unmatched rules fail publication. The limits are 1,000 rules per file,
1 MiB total, and 512 bytes per single-line reason.

### Registry connections and client tests

For a direct TLS listener, pass both `--tls-cert chain.pem` and
`--tls-key key.pem` to `pkgpod serve`. Use a certificate matching the
client hostname. With an isolated local TLS terminator, preserve Host
and use `--public-https` on the HTTP backend. That flag sets the scheme
in generated URLs and marks session cookies Secure. The server prints
its local listener URL on startup. Terraform service discovery reserves one host-wide
`/.well-known/terraform.json` route. Providers require `--key` to sign
their platform checksums. Modules alone need no signing key.

The format-specific native tests are in `tests/registry_*.py`. For example,
run `python3 tests/registry_pypi.py --bin target/debug/pkgpod`. Each test
uses a temporary catalog. For registry distribution tests, append `--group`
to consume the same inputs through two pinned members. For Terraform select
`--group test_module test_proxy_module`. Some clients require locally prepared Docker
images or extra tools as described in the corresponding script.

## Hosted OCI images

Create a repository first. The first component of an image name selects
that repository. Use a scoped pkgpod publisher token as the Docker password,
supplied via stdin. For a disposable local server running with `--dev`, skip
the login. Clients must support loopback HTTP.

```sh
pkgpod repo create images
printf '%s' "$PKGPOD_TOKEN" | docker login 127.0.0.1:9090 -u pkgpod --password-stdin
docker tag my-local-image 127.0.0.1:9090/images/demo/app:latest
docker push 127.0.0.1:9090/images/demo/app:latest
docker pull 127.0.0.1:9090/images/demo/app:latest
```

A tag update keeps the original manifest addressable by digest. Image entries
are part of repository versions. Upload checkpoints survive restarts and
expire after 24 hours of inactivity. The current limits are 4 GiB per blob
and 4 MiB per manifest. The registry supports OCI indexes, Docker schema 2,
cross-repository blob mounts and artifact referrers. Blob deletion is not
enabled. Clients using an old APT or RPM index have a 24-hour grace period
for immutable indexes and unambiguous bodies on the same mount.

### Read-only OCI groups

Publish two or more complete OCI versions under a new registry name. Use
the lower-case group name as the prefix or omit the prefix. An administrator
can preview conflicts and choose an origin for each image tag.

```sh
pkgpod group preview stable --format oci --host 127.0.0.1:9090 \
    --expected-version 0 --member images@5 --member extras@7
pkgpod group publish stable --format oci --host 127.0.0.1:9090 \
    --expected-version 0 --member images@5 --member extras@7 \
    --prefer demo/app:latest=images --public
docker pull 127.0.0.1:9090/stable/demo/app:latest
```

Each member must contain complete OCI manifests with their descriptors,
media links and referenced blobs. Unrelated files and unreferenced blobs
are rejected. A tag preference chooses only the tag target. Both manifests
remain available by digest. Anonymous pulls on the selected host use
the registry API. Internal links have no public file URLs.
