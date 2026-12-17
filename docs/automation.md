# Releases and integrations

[Documentation](../README.md)

## Sharing, release channels and automation

`pkgpod search` and `GET /api/v1/search` accept `mode=contains` (default),
`exact`, and `prefix`. Contains searches path substrings and SHA-256
prefixes, ignoring case. To avoid scanning a large snapshot when the
relative path or its start is known, choose exact or prefix. Both use
the existing path index, preserve case and spaces and treat wildcard
characters literally. The same repository, version and visibility
rules apply to all three modes.

```sh
pkgpod search summary --repo builds --version 1
pkgpod search report.txt --mode exact --repo builds --version 1
pkgpod search dist/ --mode prefix --repo builds
pkgpod share create builds report.txt --version 1 --ttl-seconds 3600
pkgpod share list builds
pkgpod bundle create candidate --pin builds@1 --pin archive@2
pkgpod channel promote testing --bundle candidate --expected-generation 0
pkgpod channel show testing --generation 1
pkgpod file list builds --bundle candidate
pkgpod file download builds report.txt --channel testing --generation 1
```

Share URLs are returned only at creation and are bearer secrets. A link
pins one file and rechecks the issuer's current permissions. A release
bundle pins one or more repository versions and their content hashes.
Promoting it updates a named channel and its history. File listing and
download resolve a bundle or channel once per command. Pin a generation
to reuse the same selection across commands. Missing members cause an error. Public distributions
continue to use their explicitly published versions.

### Collect files for review

A repository administrator can open **File requests** in a hosted Files
repository, set a destination, expiry, counts and byte limits, then copy
the one-time display of the upload link. Leave the account blank for a
link anyone can use, or name an enabled account that signs in on the
management origin. No message is sent. Use a secure browser context
(HTTPS or loopback) and select the same file again in the same browser
to resume or check the receipt. After submission, **Check review status**
refreshes the decision without sending the file again. The browser hashes
one file in memory.

Finishing an invitation upload returns HTTP 202 with the pending receipt.
Resolve the relative `Location` header against the finish URL and use GET
after the suggested `Retry-After` interval. A successful lookup returns
HTTP 200 with just `id` and `state`. A repeated finish returns HTTP 202
while pending or HTTP 200 after approval or rejection. The same rules
apply on both listeners. Lookups require the original open invitation
and the designated user when specified.

Each reservation consumes one slot and its full declared size, including
incomplete and rejected files. An idle checkpoint expires after 24 hours.
Closing a request immediately stops transfers. Pending files stay available
for review for 1–30 days after closure or expiry. Rejected and expired
objects become eligible for normal offline cleanup. Backups include pending
files. Review paths and SHA-256 values in the inbox, then approve selected
files as one version. Each path includes a separate receipt ID. Receiving
files does not publish them or change a public distribution.

Use the CLI from a private terminal. The issue response includes the
upload path once. Only give this path to the intended uploader. Use the
request ID for administration and the receipt IDs for decisions.

```sh
pkgpod file request issue builds --title "Diagnostics" --directory incoming
pkgpod file request list builds
pkgpod file request inbox builds "$request"
pkgpod file request close builds "$request"
pkgpod file request review builds "$request" approve "$receipt" \
  --expected-version "$head" --request-id diagnostics-1
```

Use the head version shown in the inbox. Replace `approve` with `reject`
to discard selected submissions. Both decisions take one or more receipt IDs.

### Review a release before distribution

```sh
pkgpod bundle sbom candidate -o candidate.cdx.json
pkgpod bundle impact candidate --dependency helper --ecosystem cargo
pkgpod bundle impact candidate --sha256 "$FILE_SHA256"
pkgpod bundle licenses candidate --usage external -o NOTICE.draft.txt
pkgpod bundle licenses candidate --usage external --review review.json --json
```

Dependency impact groups direct Cargo and NuGet lock references,
unresolved references and npm declarations separately. Use
`--resolved-version` for exact locked matches. A declaration alone
provides no evidence of installation. SHA-256 impact starts with a file
in the chosen bundle and reports matching repository versions, bundles
and observed channel generations. It checks up to 128 additional pinned
snapshots and reports any skipped pins. Channel heads can change.

The license report checks standalone package.json, Cargo.toml and
pyproject.toml declarations and collects UTF-8 LICENSE, NOTICE, COPYING,
COPYRIGHT and AUTHORS documents. It verifies each inspected file against
the pinned digest, up to 4 MiB per file and 32 MiB total. It preserves
raw declarations and recognizes common SPDX identifiers, parentheses,
`WITH`, `AND` and `OR`. Unsupported expressions and missing evidence are
flagged for review. Archives and transitive dependencies are outside
this check. The draft needs human review before distribution.

Use `internal` (default), `external` or `source` to record intended use.
A local review file can record decisions independently of declarations.
Substitute the bundle digest and the package manifest's SHA-256 from
the report. The CLI checks these bindings and the intended use. It does
not authenticate reviewers or store decisions on the server.

```json
{"digest":"BUNDLE_SHA256","usage":"external","decisions":[
  {"repo":"builds","path":"web/package.json","sha256":"MANIFEST_SHA256",
   "reviewer":"Release team","conclusion":"MIT","basis":"Chose MIT under the OR declaration"}
]}
```

### Pin custom attributes

In a Files repository, publish `fields.json` with the release files.

```json
{"schema_version":1,"custom_fields":[
  {"key":"org.product","title":"Product","revision":1,"target":"bundle",
   "type":"enum","values":["alpha","beta"],"value":"alpha","searchable":true}
]}
```

```sh
pkgpod file publish builds --expected-version 2 --request-id build-3 \
    --put bin/app=app --attributes fields.json
pkgpod bundle create release-3 --pin builds@3
pkgpod bundle attributes release-3 --filter org.product=alpha
```

The CLI validates and writes a regular `pkgpod.attributes.json` entry
in the same version. Its field definitions, revisions and values travel
with the bundle, including offline exports. All readers of that version
can read it. A new publication can replace the document. Old versions
retain their values. Normal file permissions and publication rules apply.

Use up to 256 distinct `org.*` fields of type `string`, `integer`,
`boolean`, `date` (YYYY-MM-DD), `enum` or `multi_enum`. Choices require
`values`. Targets are `bundle`, `repository_version` and `file_version`.
The last requires a matching `path` and `sha256` in the same upload.
Queries recheck the pinned values and match only searchable fields.
This is a CLI convention. These fields cannot grant permissions or
replace system verification and license review.

### Scoped tokens

Open **My tokens → New scoped token** or run the following with a full
login session. Use a different secret for each integration. Review the
effective scope first, then omit `--preview` to issue the token. The secret
is displayed once. Keep it in the consuming application's secret store.

```sh
pkgpod token delegate --name nightly --repo builds --prefix reports/daily \
  --preset new-publisher --ttl-seconds 3600 --preview
pkgpod token delegate --name assistant --type mcp --team engineering \
  --repo builds --repo docs --preset analyst --preview
pkgpod token delegate --name apt-publisher --repo ubuntu --prefix pool/main \
  --allow artifact.create --publish-package deb:demo:amd64 --preview
```

Every grant includes metadata access. Whole-repository grants require
whole-repository rights. Repeat `--prefix` or `--package` to select a union
of directories within each named repository. The team option requires
membership and limits access to that team's own grants. Leaving the team
retires personal delegations made through it. Administrators can add
`--service NAME` for an existing automation principal. Supply its owning
team if applicable. Both service and team permissions apply. Account and
membership checks run against the current catalog. A grant cannot grow
past the selected actions, repositories and directories. A group cannot
be selected as a delegation target.

| Audience | How to use it |
| --- | --- |
| `api` (default) | Files API and corresponding CLI operations. Start with metadata and add `artifact.download`, `artifact.create`, `artifact.overwrite` or `artifact.delete` separately. |
| `package` | Authenticated WebDAV, private npm and Maven reads, and OCI. Reads require download access. OCI uploads also need create or overwrite. |
| `mcp` | Set `PKGPOD_TOKEN` in the agent process and run `pkgpod --server URL mcp --stdio`. The adapter forwards only to the server's `/mcp/local` endpoint. A direct client can POST JSON-RPC there with a bearer credential and no browser Origin. |

Use `--package oci:tools/base`, `--package npm:@org/pkg` or
`--package maven:org.example` for the same directory boundaries as repository
path grants. For new uploads through the API, `--publish-package` checks
the actual package metadata (Debian or RPM name and optional architecture,
normalized PyPI project, Cargo crate or Helm chart). This additional
condition only filters new files. Set a read prefix separately. It cannot be
combined with replacement, deletion or version actions. The compressed
input limit for PyPI, Cargo and Helm identity checks is 64 MiB per file.

Select MCP tools explicitly with repeatable `--tool`, or use the
`observer`, `analyst`, `operator-assistant` or `approved-rollback` preset.
For stdio, add `--plan-repo NAME` or `--apply-repo NAME` to the adapter
as a second opt-in. A delegated rollback requires another eligible user
to approve the saved plan. Credentials cannot approve, administer users,
delegate further or change server configuration. Local delegated MCP has
no resource endpoints. The existing OAuth transport is configured separately.

```sh
pkgpod token delegated
pkgpod token permissions ID
pkgpod auth can-i artifact.create --repo builds --path reports/daily/out --token-id ID --explain
pkgpod token history ID
pkgpod token restrict ID --remove-action artifact.create
pkgpod token rotate ID --grace-seconds 300
pkgpod token retire ID
```

Use `token restrict` to immediately remove actions, tools or repositories.
Removing an action also removes dependent tools. Issue a fresh credential
to expand scope. Retire the token to remove its last repository or tool.

Permission checks explain the current action and directory grants. Network,
request limits, actual file content, repository state and approval are
evaluated at request time. History shows the newest 100 events, including
admission, tool selection and successful publications. An admission alone
does not establish that the operation completed. Rotation issues a new ID
and fresh counters, with up to one hour of overlap. Use `token retire ID --family` to retire all linked predecessors and replacements of the same owner. Older rotations without recorded links require separate revocation. HTTP events report response status, not successful transfer of an entire response body. For MCP, HTTP 200 can carry a JSON-RPC error.

Choose a lifetime of 60 seconds to 30 days, limited by the service expiry
and to one hour for CI. Optional `--idle-seconds`, `--requests-per-minute`
(fixed UTC minute) and `--upload-bytes` (cumulative logical bytes published,
excluding uncommitted staging) default to zero for no limit. A repeatable
`--network CIDR` checks the direct socket peer. Behind a reverse proxy
that peer is the proxy. Apply end-client network rules at the proxy.
The original `token create`, `token list` and `token revoke` commands retain
their single-repository role workflow.

### WebDAV and MCP

The read-only WebDAV endpoints `/dav/REPO/latest/` and
`/dav/REPO/versions/NUMBER/` work with rclone using a pkgpod token as the
Basic password. For local MCP clients run `pkgpod --server URL mcp --stdio`
with `PKGPOD_TOKEN` in the environment. The default tool set is read-only.
Pass `--plan-repo NAME` to create rollback plans or `--apply-repo NAME` to
apply saved plans. Approval remains a separate human operation.

Use `capabilities_get` to inspect the current tool list and write scopes.
Administrators can also inspect templates, bundles, channels, mirror status,
installation guides and volume space. Resources include paged file metadata
for a specific version. Package bodies and upstream key material stay out of
these responses.

| Administrative tools | Save scope | Apply scope |
| --- | --- | --- |
| `template_*` | `--plan-template-repo NAME` | `--apply-template-repo NAME` |
| `mirror_*` | `--plan-mirror NAME` | `--apply-mirror NAME` |
| `channel_*` | `--plan-channel NAME` | `--apply-channel NAME` |

Each option is repeatable and names the exact destination. For example,
use `channel_preview` with action `channel.promote` or `channel.rollback`,
a channel, its current generation as `base`, a frozen bundle name and a
unique `request_id`. Save those inputs with `channel_plan_create` and review
with `plan_get` or `pkgpod plan show ID`. Apply with `channel_plan_apply`
or `pkgpod plan apply ID`. A rollback requires a previously used bundle.
Protected bundle members block application. A mirror plan fixes the source
configuration and local version. The server contacts its origin only at
apply time, so upstream changes remain unknown during preview.

Administrative plans expire after one hour. Reuse the request ID only for
retries by the same administrator. Read a committed receipt through
`operation_get` with its `plan_id`, including after reconnecting.

#### Optional remote MCP

Remote access is disabled by default. On an initialized instance, add
`--mcp-config /path/to/mcp.toml` to `pkgpod serve`. Use management HTTPS
or an HTTPS reverse proxy with `--public-https`. The management listener
serves `/mcp` and `/.well-known/oauth-protected-resource/mcp`. A separate
distribution listener serves neither. Numeric loopback HTTP is available
for local integration tests.

```toml
resource = "https://console.example.org/mcp"
issuer = "https://login.example.org"
introspection_endpoint = "https://login.example.org/oauth/introspect"
client_id = "pkgpod-resource"

[[accounts]]
subject = "operator-subject"
user = "release-operator"

[accounts.tools]
plan_repo = ["builds"]
apply_repo = ["builds"]
```

Preconfigure an OAuth authorization server with an RFC 7662 introspection
endpoint on the issuer's origin. Provision the introspection client's
Basic authentication secret as `PKGPOD_MCP_INTROSPECTION_SECRET` in the
server environment. Register MCP clients with the authorization server
and configure authorization code with PKCE and the exact resource URL.
The authorization server handles login, consent, discovery and issuance.
It must return `active`, `iss`, `sub`, `aud`, `exp` and a space-separated
`scope` for active access tokens. Include the complete MCP resource URL
in the audience. The server introspects each request, maps the configured
subject to an enabled local account and rechecks local permissions.
It uses in-process management routes without forwarding the OAuth token.

All calls require `mcp:read`. Saving or applying plans additionally needs
`mcp:plan` or `mcp:apply` respectively and an exact target in that
account's tools table. Omit this table for read-only access. The lists
use the stdio scope names with underscores, e.g. `plan_template_repo`,
`apply_mirror` and `plan_channel`. Approvals stay in the console or CLI.

This transport supports MCP 2025-11-25 stateless Streamable HTTP.
POST JSON-RPC with `Accept: application/json, text/event-stream` and
a bearer access token. Responses are JSON or an empty 202 for accepted
notifications. There is no session ID, SSE stream or event replay.
Browser origins must match the resource origin. The stdio command and
its local credentials are independent.

#### GitHub automation

See the [GitHub composite action](../.github/actions/pkgpod-publish/README.md)
for publishing build outputs with the existing CLI in a runner.
The repository's **CI/CD integration** tab generates a pinned Action step or
a manual GitHub Release backup workflow. [Release transfer commands](../.github/actions/pkgpod-publish/README.md#release)
also support offline import and recovery from a pinned Files version.
The optional [GitHub Checks action](../.github/actions/pkgpod-checks/README.md)
compares existing Releases with pinned archives, updates PR previews and
records channel changes separately from GitHub deployment results.
Administrators can open **GitHub App** to review installation inventories,
choose repositories, workflows and features, export the selection and
import runner status reports. Set `managed` for live selection checks and
explicit status reporting from a runner. The [offline exchange](../.github/actions/pkgpod-checks/README.md#review-an-installation-in-pkgpod)
uses JSON files and needs no GitHub connection from pkgpod.

#### Publish signed Debian packages from this workflow

The optional `publish-apt` job in [verify.yml](../.github/workflows/verify.yml)
uses the tested server and CLI artifacts for amd64 and arm64. It runs after
verification on pushes to `dev` and after a successful tag release. Stable
tags publish to suite `main`. RC tags and `dev` builds publish to suite
`dev`. Both use component `main`. Pull requests, other branches and manual
builds cannot publish. The workflow never receives a signing key.

After step 1, administrators can automate steps 2–4 from a trusted checkout
using Python 3, an authenticated GitHub CLI with repository administration
rights, and the updated pkgpod CLI. Run the following in a private terminal.

```sh
python3 tools/apt_setup.py --github OWNER/PROJECT --server https://packages.example.org \
  --repo packages --admin ADMIN_NAME --cli /usr/bin/pkgpod
```

The helper asks for the pkgpod password locally. It previews both grants,
creates missing environments, requires custom deployment rules, and registers
the current GitHub user as a reviewer for a new stable environment. The
expected tag patterns are `v*.*.*` for stable and `v*-rc*` for development.
Review the stable tag and commit before approval. The helper sends tokens
through standard input to `gh secret set` and signs out of pkgpod at the end.
Running it again replaces environment secrets. Verify the next build before
retiring previous grants. Check for partial updates if setup is interrupted.

1. Upgrade the server and CLI to a build with `apt.refresh`. As administrator,
   publish a signed hosted APT repository with both suites, component `main`,
   and both architectures. Keep its public URL separate from the management URL.
   Packages use `pool/main/SUITE/FILENAME.deb`. An empty stable suite is valid.
   Before retiring an old suite, move clients off its source entry.
2. Configure two GitHub environments. Restrict `pkgpod-apt-main` to protected
   stable release tags and require review. Restrict `pkgpod-apt-dev` to the
   trusted `dev` branch and RC tags. In each environment set variables
   `PKGPOD_APT_SERVER` (canonical HTTPS management URL) and `PKGPOD_APT_REPO`
   (repository name). Protect workflow changes and environment settings.
3. Give each environment its own `PKGPOD_APT_TOKEN` secret. In **My tokens**,
   choose a personal API token with one repository, new file creation, APT
   refresh, one directory (`pool/main/dev` or `pool/main/main`) and publication
   selectors `deb:pkgpod` and `deb:pkgpod-cli`. Use separate credentials and
   rotate before expiry (maximum 30 days). Keep administrator credentials out
   of Actions. To preview the policy from an authenticated admin CLI, run

   ```sh
   pkgpod --server "$PKGPOD_APT_SERVER" token delegate --preview \
     --name "GitHub Actions dev" --repo "$PKGPOD_APT_REPO" \
     --prefix pool/main/dev --allow artifact.create --allow apt.refresh \
     --publish-package deb:pkgpod --publish-package deb:pkgpod-cli --ttl-seconds 2592000
   ```

4. Set the repository variable `PKGPOD_APT_ENABLED` to `true` after both
   environments are ready. Set it to `false` to pause future publications.
   Confirm the expected version using `apt-cache policy pkgpod` after updating
   an isolated client with just the selected suite.

The refresh endpoint accepts only an exact repository version. It can advance
a live signed distribution by one new version created by the same token.
It preserves the configuration, signing fingerprint and public route. Retry
an interrupted publication with the same credential. If a different writer
has pending changes, publication history was pruned, signing failed or there
is a version gap, inspect the unpublished files as administrator before
manually publishing or recovering. No old builds are deleted automatically.

### Check a release before moving a channel

Administrators configure checks per channel. A channel without a policy
continues to accept ordinary promotions. Inspect its current revision with
`pkgpod gate show stable`. To create the first policy, save this as
`checks.toml` and run `pkgpod gate configure checks.toml`.

```toml
channel = "stable"
revision = 0
[[tools]]
name = "install"
kind = "local"
revision = 1
ttl = 3600
```

`pkgpod gate status stable release-1` lists the immutable bundle digest,
policy revision and previous sequence for each tool. A rejection blocks
promotion. Missing, expired, failed and held checks put it on hold. A
warning allows promotion. Policy changes invalidate earlier results.
Both direct channel writes and saved operations enforce this policy.

On a Linux runner the operator selects the checker. For example, use a
local executable owned by the operator.

```sh
python3 tools/release_check.py --server http://127.0.0.1:9090 \
    stable release-1 install --revision 1 --request-id build-42 \
    --local /opt/checks/install --receipt build-42.json
```

The driver sends a JSON object on stdin, or by POST for a tool registered
as `http` and selected with `--http https://checks.example.org/install`.
The checker echoes the input fields and adds `outcome` and `detail`.
For a `ci` tool use `--ci result.json` with an existing JSON result.
Required fields are channel, bundle, digest, policy, tool, revision,
request_id, previous, outcome and detail. Outcomes are pass, warn, hold,
reject and error. Keep details within 4096 bytes. Each new result requires
the last observed sequence in previous, initially zero. A delayed result
cannot replace a newer one. After an interrupted submission use
`pkgpod gate record build-42.json` to replay the saved receipt.

Results are administrator submissions. The server does not execute a
program supplied by a repository or authenticate a build independently.
Keep the adapter and the checker on a trusted runner.
