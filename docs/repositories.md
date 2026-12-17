# Repository workflows

[Documentation](../README.md)

## Publication model

- Stage bytes in the immutable SHA-256 object store, then atomically publish a
  batch of up to 1,000 changes. Staging receipts last 24 hours. Each streamed Files object can be up to 10 GiB. Repository rules may lower this limit.
- Version 0 is empty. A stale base conflicts. Retrying the same request ID and
  body returns the persisted result. Reusing that ID for a different operation
  conflicts. An unchanged upload leaves the current version in place.
- Deleting a path leaves its previous snapshots intact. A rollback publishes
  a new version. File downloads support a single byte range.
- Unreferenced staged bytes are retained. Delete the disposable data directory
  after stopping the server when finished testing.

### Transfer limits and retries

Read `GET /api/v1/repos/{name}/upload-limits` for the effective file rule
and server limits. The 2 MiB publication JSON contains paths and hashes.
File bytes travel separately, with up to 8 MiB per resumable chunk.
Registry indexing (including Cargo and npm) accepts up to 10,000 files
and 128 MiB of input, with a separate 128 MiB budget for generated indexes.
APT and RPM apply the 128 MiB limit to metadata. Native OCI pushes allow
4 GiB per layer and 4 MiB per manifest. A reverse proxy may impose a lower
limit or an earlier timeout.

The browser pauses between requests and keeps completed files in the
open dialog. For files of 8 MiB or more, select the same file again after
a reload to resume from the server checkpoint. Checkpoints expire after
24 hours of inactivity. Terminal uploads report file and byte progress.
A stalled upload body returns HTTP 408 after 60 seconds without data.
Interrupted input and payload size errors have distinct responses when
the connection is still available. A dropped connection may yield no
response. Retry a publish with the same request ID and unchanged inputs.

## Branches and labels

Branches in an editable repository share one sequence of version numbers.
Publishing checks the selected branch head. An ordinary publication uses the
default branch, initially `main`. A movable label can follow a release, while
a fixed label permanently names one version. Both `file list` and
`file download` resolve `--ref NAME` once at the start of the read.

```sh
pkgpod repo create trial
pkgpod file publish trial --put README.md=README.md --expected-version 0 --request-id start
pkgpod branch create trial work --version 1
pkgpod file publish trial --branch work --put LICENSE=LICENSE --expected-version 1 --request-id add
pkgpod label create trial candidate --version 2
pkgpod file list trial --ref candidate
pkgpod branch merge trial --branch main --version 2 --expected-version 1 --request-id integrate --dry-run
pkgpod branch merge trial --branch main --version 2 --expected-version 1 --request-id integrate
pkgpod branch list trial
```

A branch merge takes the incoming version from the same repository and
updates the named destination. Resolve each conflict with
`--resolve PATH=current` or `--resolve PATH=incoming`. Use `repo merge` for
a separate fork. Branch and label edits require repository administration.

To take a subset, repeat `--path` for each incoming file, package or
deletion. Review conflicts with `--dry-run`, then supply any required
`--resolve PATH=current` or `--resolve PATH=incoming` choices. A promote
updates a branch without marking the whole source as merged. Hotfix
applies changes over the specified base and writes a new fixed label.
It leaves existing branches and public distributions in place.

```sh
pkgpod branch promote demo --target main --expected-version 1 --version 2 \
    --path app.deb --request-id promote-app --dry-run
pkgpod branch hotfix demo --target fix-1 --expected-version 1 --version 2 \
    --path app.deb --request-id hotfix-app --dry-run
```

### Preview files and download a selection

Open a file in the console and select **Preview file**. The API equivalent
is `POST /api/v1/repos/{name}/file-preview` with a repository version,
path and member. Use an empty member to inspect the file itself. A preview
never fetches missing proxy contents. Use the original download link to
request those bytes explicitly.

- UTF-8 text is displayed as plain text with line numbers and a copy
  action, up to 64 KiB. PNG previews accept up to 4 MiB and 4096 pixels
  per side.
- ZIP, wheel, JAR, NuGet, tar, gzip, xz, bzip2 and zstd tar variants,
  npm tarballs, Cargo crates and Debian data archives support member
  search and comparison at the same path across two versions. The
  browser shows regular files without expanding nested archives.
  **Find included paths** searches confirmed paths across the last eight
  packages opened in the current file view. This in-memory list resets
  when leaving the view. It does not index other repositories.
  RPM entries show installation paths and sizes from the header.
  Equal sizes alone do not establish identical contents.
- Inspection is limited to local inputs up to 16 MiB. Archive scans use
  up to 2,048 entries, 32 MiB expanded and a three-second budget checked
  between entries. Partial listings distinguish unchecked paths.
  Inspections and TAR generation share two work slots.

For read-only snapshots, click **Select files** to enable multi-selection.
Choose **Download selection** for a pinned JSON list or an on-demand TAR.
Both `POST /api/v1/repos/{name}/download-list` and `download-tar` accept
the same body, for example `{"version":1,"paths":["a.txt","folder/b.txt"]}`.
The list accepts up to 1,000 distinct paths. It records root-relative
download URLs, sizes and SHA-256 digests. The TAR accepts up to 128 local
files totaling 16 MiB, with no file and directory name collisions.
It contains `MANIFEST.json` and the original files under `files/`.
The browser checks the TAR bytes against `X-Checksum-SHA256` before
saving. The server retains no TAR, so use the pinned individual URLs
when range requests or larger transfers are needed.

## Sync and restore files

A push publishes the contents of a directory in one version. Pull pins
the snapshot before reading any bytes. Each file is verified before a
local replacement. Both commands include dotfiles, skip unchanged paths,
and keep files found only on the destination. Use repeated `--include`
or `--exclude` arguments for relative file or subtree names. Exclusions
win. Symlinks and special files stop the scan. Empty directories and
filesystem metadata are not stored.

```sh
pkgpod file push ./dist demo:/linux/ --dry-run
pkgpod file push ./dist demo:/linux/
pkgpod file pull demo:/linux/ ./copy --repo-version 2
pkgpod file push ./dist demo:/linux/ --exclude notes --delete --dry-run
pkgpod file push ./dist demo:/linux/ --exclude notes --delete --apply DIGEST
pkgpod file restore demo linux/ --repo-version 1 --expected-version 2 --request-id restore-linux --dry-run
pkgpod file download demo linux/tool --repo-version 1 --resume -o tool
```

Use the digest from the same preview for `--apply`. A changed inventory
invalidates it. `--delete` requires this review, and deleting from an empty
source also requires `--allow-empty` at apply time. Local replacement is
atomic per file. Rerun a pull to skip completed files after interruption.

Restore selects a single path or a subtree ending in `/`. Omit `--dry-run`
to publish. Newer paths remain unless you explicitly review and apply
`--delete`. A protected rollback policy blocks selective restore. In the
console open an older snapshot and choose **Restore selection**.

The CLI checks the SHA-256 ETag on complete downloads. For a digest from
a separate trusted source, use `pkgpod file download demo linux/tool
--repo-version 1 --sha256 HEX -o tool`. A mismatch exits 6 and leaves
the destination unpublished. With stdout, bytes can reach a consumer
before the final hash check. Use a file for verify-before-use workflows.
A single byte range cannot verify the complete object. The CLI rejects
`--range` together with `--sha256` or `--resume`.

Retry the same `--resume` download to continue a hidden `.pkgpod-*.part`
beside the destination. The CLI checks the pinned range, ETag, length and
full SHA-256 before creating the output. A changed digest selects a new
partial file. Existing output files are never replaced by this command.

### Exchange ordinary directories

Use `file import` to bring a directory into an existing hosted Files
repository, `file export` to copy a snapshot to a local directory and
`file compare` to check the result. These commands use the existing
authenticated Files API and the caller's current path permissions. Only
paths visible to that identity participate in the comparison. Use a stable
local directory under your control. Dotfiles count. Empty directories,
permissions, timestamps, repository history and credentials do not travel
with the files. Symlinks and special files stop the scan.

Both transfers default to a **read-only preview**. Use `--json` for
`version`, `plan.digest`, `plan.blocked`, `plan.transfer_bytes` and
`plan.batches`. Review the list of differences and keep the original
command, digest and version for retries. For example, starting at v0
and assuming the import produces two batches, run the following commands
with the corresponding preview digests.

```sh
pkgpod --json file import ./dist demo:/linux/ --batch-size 500
pkgpod file import ./dist demo:/linux/ --batch-size 500 --expected-version 0 --apply IMPORT_DIGEST
pkgpod --json file export demo:/linux/ ./copy --repo-version 2
pkgpod file export demo:/linux/ ./copy --repo-version 2 --apply EXPORT_DIGEST
pkgpod file compare ./copy demo:/linux/ --repo-version 2 --verify --check
```

- Import preserves destination-only paths. A differing file blocks the
  operation unless you include `--replace` in both preview and application.
  Each batch publishes a visible version with up to 1,000 changes, subject
  to the 2 MiB JSON limit. The transfer estimate counts each distinct
  payload once per batch. The server enforces its policies on each
  publication. Check quotas and required paths before a multi-version
  import. For atomic publication use `file push` within its limits.
- After interruption, repeat the apply command with the original base
  and identity. The CLI replays completed requests without uploading
  their bodies again and checks each version receipt. An intervening
  publication or a changed plan stops the operation. Earlier versions
  remain available. Inspect the current inventory before starting a new
  plan. The report describes the original comparison. On success
  `plan.completed_version` identifies the resulting snapshot.
- Export verifies each downloaded file before making it visible. A rerun
  skips completed files by size and SHA-256. Existing files with different
  content block the export. Local extras stay in place. Keep the version
  pinned for retries. A file interrupted mid-download starts again.
- All three commands support repeated `--include` and `--exclude` relative
  to the selected directory. Compare reports local-only, remote-only and
  changed paths. It hashes local files and compares them to the snapshot
  inventory. `--verify` also streams every selected remote body through
  SHA-256. `--check` exits 3 after printing differences. A malformed or
  corrupt download fails verification even without `--check`.

In the console, open the current or a historical file list and select
**Compare folder** in a browser with directory selection. Choose a repository
subdirectory or leave the field blank for the root. The browser compares
the selected directory with the visible snapshot metadata locally. It sends
no local paths or file contents to the server.

## Recover a repository from trash

Instance administrators can move hosted repositories and forks to trash
from repository settings. The name stays reserved, and normal file access
stops. The minimum retention period defaults to 30 days and accepts 1 to
3650 days. Reaching that date does not erase data.

```sh
pkgpod repo trash demo --expected-version 3 --days 30
pkgpod trash list
pkgpod trash restore demo --id "$TRASH_ID"
pkgpod repo settings demo
pkgpod repo unarchive demo --expected-revision "$REVISION"
```

Use the current entry ID from the list. Recovery preserves history and
opens the repository read-only. Check the settings revision before
unarchiving to resume writes. Active distributions or shares, current
group members, bundle pins, pending rollback plans and required approval
prevent moving a repository to trash.

## Temporary repositories and branches

Instance administrators can set an absolute expiry in Unix seconds when
creating a hosted repository or branch. For an existing repository or
branch use `expiry set` with its current version. An empty repository
starts at zero.

```sh
deadline=$(( $(date +%s) + 86400 ))
pkgpod expiry create trial --expected-version 0 --expires-at "$deadline"
pkgpod expiry create builds --branch pr-42 --expected-version 3 --expires-at "$deadline"
pkgpod expiry list
pkgpod expiry extend "$ID" --expires-at "$((deadline + 86400))"
```

Use the latest schedule ID after each change. Run `expiry hold ID
--reason "Pending merge"` for external work such as a scheduled merge.
Use `expiry resume ID` to release the hold or `expiry convert ID` to
cancel expiry. The server checks overdue schedules at startup and every
30 seconds. `expiry run` requests an immediate check. The list shows
why expiry is postponed, including the default branch, archived or
protected repositories, active plans and fixed labels.

Repository expiry uses the 30-day trash journal. Branch expiry reserves
the name and records the exact head for recovery with `expiry restore ID`.
The minimum branch retention is one day. Neither action erases data.

## Preview history retention

An instance administrator can set a rule per branch and a separate rule
for each exact path. Use revision zero when adding a rule, then the
revision from `retention list REPO` for subsequent changes.

```sh
pkgpod retention preview builds --branch main --keep-last 10 --keep-days 30
pkgpod retention set builds --branch main --keep-last 10 --keep-days 30 --expected-revision 0
pkgpod retention set builds --branch main --path notes.txt --keep-last 3 --expected-revision 0
pkgpod retention show builds --branch main --path notes.txt
```

The preview follows first parents. It keeps a version or edit when either
window includes it. Zero disables a window, and two zeros keep all.
Protected references and active plans take precedence. A retained
snapshot can still require a file body even if the path rule would omit
the edit. These rules are advisory. Existing history and downloads remain
complete, and no objects are reclaimed.

## Review a rollback

With the example repository now at version 3, review a rollback to version 2.
A preview is read-only. Saving a plan fixes both endpoints for one hour.

```sh
"$bin" version rollback demo --expected-version 3 --to-version 2 --request-id review --dry-run
"$bin" --json version rollback demo --expected-version 3 --to-version 2 --request-id review --save-plan
```

Use the returned ID with `pkgpod plan show ID` and `pkgpod plan apply ID`.
The same one-hour window applies to saved template, mirror and channel
operations. A restart preserves the plan. Repeating the save with the
same input and request ID keeps the original deadline.

If an apply response is lost, check `plan show` and retry the same plan.
A completed plan returns its original receipt even after the deadline.
An unapplied expired plan (HTTP 410, `plan_expired`) or a changed base
(HTTP 409, `version_conflict`) exits with code 3. Review the current
state and save a fresh plan with a new request ID. If only approval is
missing (HTTP 409, `approval_required`, exit 8), keep the plan and ask
the reviewer before it expires. See `/api/v1/openapi.json` for the API.

An administrator can require independent review with
`pkgpod repo set-policy demo --approval-required true`. After saving a plan,
share its ID with a different user assigned the approver role. They can review
it with `pkgpod plan show ID` and approve with `pkgpod plan approve ID`. The
requester can inspect approval status with `pkgpod plan review ID` before
applying. The server checks the current eligibility of both users at apply time.

## Group distributions

An administrator can combine 2–32 pinned source versions of the same format.
Preview and publish use identical input. The expected version is the current
group version or zero on first publication.

```sh
pkgpod group preview downloads --expected-version 0 --member builds@1 --member extras@2 \
    --format files --host 127.0.0.1:9090 --prefix downloads
pkgpod group publish downloads --expected-version 0 --member builds@1 --member extras@2 \
    --format files --host 127.0.0.1:9090 --prefix downloads --public
pkgpod group show downloads --version 1
```

Identical content retains all origins. If two files at one path or two
packages of one identity differ, publication stops and the last generation
remains available. Add `--prefer PACKAGE=REPO` to both commands to choose an
origin. Use package identities for binary APT and RPM packages and exact input
paths for Debian source files and other snapshot formats. After resolving
path conflicts, preview checks the resulting index. If distinct paths
yield an invalid duplicate
release, fix the member versions before publishing. All selected inputs
may become public. APT and RPM groups
generate a new signed index using the distribution options above. Nested
groups and approval-protected sources are excluded. A preview accepts up to
10,000 input files across all members.

### Optional live Maven proxy

A Maven group may use one existing Maven proxy for paths missing from
its pinned inputs. Choose the live source explicitly. For example, with
a proxy named `central` already configured, publish a read-only address
without any pinned members.

```sh
pkgpod group preview java --format maven --live-proxy central \
    --host pkg.example.org --prefix java --expected-version 0
pkgpod group publish java --format maven --live-proxy central \
    --host pkg.example.org --prefix java --expected-version 0 --public
```

Add up to 31 separate `--member REPO@VERSION` pins to serve those paths
first. POM, JAR and checksum requests go directly to the backing proxy
on a miss, even if the origin has no `maven-metadata.xml`. An existing
metadata document wins at its exact path. The group does not merge live
metadata into a pinned index.

The group version records the proxy choice. Live responses share the
source cache and may change independently. They are excluded from the
group snapshot and forks. To return to a fully pinned publication,
publish the next group version with 2–32 pins and omit `--live-proxy`.

### Upload through a pinned group

The public endpoint remains read-only. An administrator can designate a
hosted member when publishing the group, then upload through the management
API. This option is unavailable for APT and RPM.

```sh
pkgpod group publish combined --expected-version 0 --format pypi \
    --member incoming@1 --member stable@1 --write-target incoming \
    --host packages.example.org --prefix python --public
pkgpod group upload combined --expected-version 1 --request-id release-2 \
    --put package-2.0-py3-none-any.whl=dist/package-2.0-py3-none-any.whl --public
```

The group version selects the destination and its expected member version.
A direct change to that member requires repinning it before the next upload.
An upload publishes the member version, group snapshot and generated index
together. Unresolved conflicts leave both heads unchanged. Retry the same
command with the original request ID and expected version after an interrupted
response. Omitting the write target when republishing disables this feature.

## Plan a project

Administrators can save a project and environment as a view of several
repositories. A view leaves repository names and access policies intact.

```sh
pkgpod project presets ubuntu
pkgpod project example release > project.json
pkgpod project preview project.json > plan.json
# Review the resolved repositories and versions before applying.
pkgpod project apply plan.json
pkgpod project list --environment production
pkgpod project show release
```

Presets and examples work offline. Use `--json` to see scope and verification
fields. Catalog-only presets have no live check date. Selecting one in the
console fills the source form. Review the URL, scope and signing key before
connecting. The `python` example expects an existing `pypi-cache` proxy.

A JSON or TOML project input lists 1–64 targets. Use `create` for an empty
hosted repository or a pending group, `link` for an existing repository of
the specified kind and format, and `exclude` to skip a target. Preview and
apply do not sync sources or publish distributions. Apply checks linked
repository identities and heads again, then saves the whole configuration
in one transaction. Reapplying the same plan ID and content returns the
saved view.

After publishing member versions, run
`pkgpod project resume ID group.json --public` for each pending group.
Supply a GroupInput with the original members, explicit positive member
versions and distribution version zero. A failed group is marked
`failed_group` and can be retried independently.
Use `pkgpod project edit ID --base 1 --project NAME --environment qa --closed`
with the current revision to close a view. Repositories and public routes
remain available. Find closed views with `pkgpod project list --closed`.

### Publish a download center

In **Projects → Download center**, choose a project, add the individual
distributions to display, and review the title, release notes, platform
labels and publication address. The console can fill the active generation
for you. Adding a page never changes repository roles or publishes files.

For example, copy the generation from
`pkgpod --json distribution show pkgpod-files` and save a page as
`downloads.json`. The sample assumes the release project from the previous
section and an active Files distribution at the `artifacts` prefix.

```json
{
  "id": "public",
  "revision": 0,
  "project": "release",
  "title": "Product downloads",
  "visibility": "public",
  "host": "pkg.example.org",
  "mount": "downloads",
  "items": [{
    "repo": "pkgpod-files",
    "version": 1,
    "generation": "REPLACE_WITH_ACTIVE_GENERATION",
    "path": "artifacts/tool.tar.gz",
    "label": "Tool 1.0",
    "stage": "stable",
    "platform": "Linux",
    "architecture": "amd64",
    "notes": "Compare the SHA-256 digest after downloading.",
    "bundle": "",
    "channel": ""
  }]
}
```

Run `pkgpod project center downloads.json` and visit
`https://pkg.example.org/downloads/` on the distribution listener.
`downloads/ID` is also available. An empty mount serves the host root on a
separate distribution listener. Existing protocol routes remain in place.
Use `pkgpod project centers` to retrieve current revisions. Set visibility
to `closed` with the current revision to withdraw the page. Closing its
project also hides the page.

* Public entries require an active matching generation, version and
  project member. The path includes the public prefix and has no leading
  slash. Leave it empty for a package installation guide alone. Add an
  SBOM or signature as a separate selected public file. Replacing a
  generation hides stale entries until the operator updates the page.
* Choose `stable`, `preview`, `previous` or `withdrawn`. Withdrawn entries
  show a notice without links. A recommendation requires an explicit
  bundle pin and a channel whose current bundle matches it.
* For an internal page set visibility to `internal`, use empty strings
  for host, mount and generation, and specify repository-relative file
  paths. Sign in on the management listener and open
  `/api/v1/centers/ID/page`. Each visit checks current repository read
  permissions. Existing individual share links retain their original scope.
