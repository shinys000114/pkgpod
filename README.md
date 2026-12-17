# pkgpod

Host files and package registries in one Rust binary with an embedded
console, CLI and SQLite catalog. A publication creates a repository version.
Pin a version for repeatable downloads, compare changes, or restore earlier
content as a new version.

- Publish files, OS packages, language packages and OCI images. See the
  [23 supported formats](tests/clients.md) for client and upstream constraints.
- Mirror a selected upstream, fetch through a proxy on demand, or fork a
  version for independent changes. Combine compatible repositories in a group.
- Grant access to users and teams. [Limit tokens by task, repository, path and client](docs/automation.md#scoped-tokens).
- Use multiple storage volumes and an optional SSD cache without a separate
  database or cache service.

**Development branch for 1.0.0-rc2.** Use a fresh catalog. Keep anonymous development servers
isolated. Never open a legacy installation's database with this build.
Review the [deployment guide](deploy/README.md) before exposing an endpoint.
A successful build does not grant release approval.

## Try it

Build with a current stable Rust toolchain, a C compiler, CMake,
Node.js 24 and pnpm 11.25.0. Node and pnpm are build tools only.
The server embeds the console and assets. From Bash,
initialize a disposable directory with a local administrator. Choose a unique
password of 12–1024 UTF-8 bytes. Open the printed URL to sign in.

```sh
cargo xtask web-install
cargo xtask build
data=$(mktemp -d)
read -rs -p 'Initial password: ' pw
printf '%s\n' "$pw" | target/debug/pkgpod init --admin owner --data-dir "$data" --password-stdin
unset pw
target/debug/pkgpod serve --listen 127.0.0.1:9090 --data-dir "$data"
```

In another shell, from the repository root, publish two files in one version,
delete one, and restore the initial publication. The read of version 1
continues to work even after the deletion.

```sh
bin=target/debug/pkgpod
read -rs -p 'Password: ' pw
PKGPOD_TOKEN=$(printf '%s\n' "$pw" | "$bin" login --name owner --password-stdin)
unset pw
export PKGPOD_TOKEN
"$bin" repo create demo
"$bin" file publish demo --put README.md=README.md --put LICENSE=LICENSE \
  --expected-version 0 --request-id initial
"$bin" file publish demo --delete LICENSE --expected-version 1 --request-id second
"$bin" version diff demo --from 1 --to 2
"$bin" file download demo LICENSE --repo-version 1 --range 0-49
"$bin" version rollback demo --to-version 1 --expected-version 2 --request-id restore
"$bin" --json operation show demo restore
```

Set `--server` or `PKGPOD_SERVER` to use another local port. Use `--json` for
scripts. To build the CLI alone run `cargo build --locked -p pkgpod --no-default-features`.
Both variants produce a binary named `pkgpod`.

Use `pkgpod version list demo --limit 50` to browse the newest versions.
Pass the last version as `--before N` for the next page. Pages default to
50 entries and accept up to 200. The same cursor works for file history.

For a large inventory run `pkgpod --json file list demo --limit 100`.
Read `version` and the last returned `path`, then run
`pkgpod --json file list demo --repo-version N --limit 100 --after PATH`.
Repeat an optional literal `--prefix` on every page. The server orders
paths by UTF-8 bytes and checks visibility before counting rows. Stop at
a short or empty page. A version pin freezes content, while access rights
are checked again on every request.

The equivalent `GET /api/v1/repos/{name}/files` request accepts `version`,
`limit` (1–1000), `after`, `q` and `mode`. Use `mode=prefix` for fast
directory browsing and `mode=exact` for a known file. Substring filtering
may scan many paths. Omitting the limit returns all matches. The console
shows 100 rows per page and selects the current page in large listings.
Full-inventory actions such as folder comparison still fetch the complete
pinned version on demand. MCP file searches use an opaque path cursor.
Start a new search when upgrading a session that used numeric file cursors.

To compare the first and last 100 rows of a synthetic inventory locally,
run `python3 -B tools/file_scale.py --bin target/release/pkgpod`.
Add `--full` for a full-list baseline. The fixture uses two small objects,
a disposable SQLite catalog, and an unauthenticated loopback listener.
The reported memory peak includes setup. This measures metadata handling.
Run transfer and native package tests separately.

Administrators can use `pkgpod operation list demo --kind scan` or the
repository's Jobs tab to browse job summaries. Select `publish` (default),
`rollback`, `sync` (queued syncs), or `scan` (submitted release checks).
Use the last sequence as `--before N` within one kind. For scans run
`pkgpod gate result N` to read the original submission, even after a
policy change. A missing result has no sequence. A checker can report
`error` with details. An unreadable document returns HTTP 500 with
`invalid_check_evidence`, its sequence and a reason in the API and log.

## Console language

The console, file submission form and download center follow the browser
language. Korean browsers start in Korean. Other browsers start in English.
Use the language selector to switch. The page reloads and remembers your
choice on that origin. Finish any active transfer or edit before switching.
Repository names, files, user content, API values and command examples
keep their original spelling. The CLI and server diagnostics use English
by default.

## Guides

| Task | Guide |
|---|---|
| Set up listeners, storage, accounts and permissions | [Configuration and access](docs/configuration.md) |
| Publish files, manage history, branches, groups and projects | [Repository workflows](docs/repositories.md) |
| Sign packages, configure domains and paths, mirror, proxy or fork | [Distribution](docs/distribution.md) |
| Share files, promote bundles, connect GitHub or use MCP and WebDAV | [Releases and integrations](docs/automation.md) |
| Monitor, move data, back up and restore | [Storage and recovery](docs/operations.md) |
| Rehearse migration and rollback | [Cutover checklist](tests/cutover.md) |
| Integrate a client | [OpenAPI](api/openapi.json) · [GitHub Actions](.github/actions/pkgpod-publish/README.md) |
| Build and test | [Verification](docs/verification.md) · [Regression catalog](tests/regressions.md) |
| Review rights and dependencies | [Contributing](CONTRIBUTING.md) · [Third-party notices](THIRD-PARTY.md) |

Licensed under [AGPL-3.0-only](LICENSE).
