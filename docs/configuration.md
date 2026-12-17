# Configuration and access

[Documentation](../README.md)

## Startup configuration

`pkgpod init` and `pkgpod serve` take an optional `--config PATH`. Otherwise
they use `PKGPOD_CONFIG`, then `/etc/pkgpod/pkgpod.toml`. Only the implicit
default may be missing. For example, save this as `local.toml` and point
`data_dir` at a disposable directory.

```toml
version = 1
data_dir = "./local-data"
listen = "127.0.0.1:8090"
distribution_listen = "127.0.0.1:8080"
log = "info"
```

Explicit flags override environment variables, which override TOML, then
built-in defaults. Supply `data_dir` in one of those places. Paths are
relative to the process working directory. Startup keys use underscores
and their flags use hyphens. For instance, `--reserve-bytes 0` overrides
`PKGPOD_RESERVE_BYTES` and `reserve_bytes`. Boolean options accept
`--external-worker=false` and `--public-https=false`. Set `volume` and
`allow_upstream` as arrays in TOML, JSON arrays in the environment or
repeated flags. The winning list replaces the entire lower-priority list.
Omit a setting to inherit it. Empty strings and unknown keys are errors.
Development mode and webhook options remain explicit server flags.

- `pkgpod config check --config local.toml` validates settings without
  opening the catalog. Add `--host` before starting to check existing
  directories, volume identities, port availability and TLS files locally.
- `pkgpod --json config show --config local.toml` lists supported keys,
  environment names, formats, selected sources and overridden values.
- `pkgpod startup` and **Operations → Startup settings** let an administrator
  compare the running settings with a preview using the saved file and
  current process overrides. These settings take effect on server restart.
  A configuration preview never changes repository policies.

The default single listener remains `127.0.0.1:9090`. With
`distribution_listen` set, the first printed URL serves management,
the console and metrics. The second serves published packages, shares,
WebDAV and OCI. Both use the same TLS settings. Set `distribution_origin`
to a canonical origin such as `https://packages.example.test` to use a
different client-facing address for share links and console examples.
Use separate hostnames for cookie isolation. Ports alone do not isolate
cookies. Keep `PKGPOD_SERVER` pointed at management.

Set `dual_stack = true` or pass `--dual-stack` to serve each role on
both `127.0.0.1` and `[::1]` at the same port. Configure either address
as primary. Port zero selects one port per role. The server prints the
primary URL for each role. Both families must bind before the catalog
opens. A dual-stack listener still requires a reverse proxy for remote
clients.

On Ctrl+C or Unix SIGTERM the server stops background scheduling and
drains active HTTP requests on all listeners for up to `shutdown_seconds`
(default 30, range 1–3600). An expired HTTP deadline reports a failure.
Pending blocking filesystem or database calls may still need time to
finish. Use request IDs to check uncertain commits on restart.

For multiple HTTPS names on one port and live certificate replacement,
see [Direct HTTPS](../tests/tls.md). Both listener roles share one set of
certificates and reload it together.

### Transfer bandwidth

Set `bandwidth = "./traffic.toml"` in the server configuration, use
`PKGPOD_BANDWIDTH` or pass `--bandwidth ./traffic.toml` to `serve`.
By default, the process paces mirror fetches at up to 64 MiB/s while idle.
Proxy misses have no adaptive cap while idle. During transfers and for
five seconds afterward, with four concurrent requests, or after a busy
sample, mirror and proxy ceilings are 16 and 64 MiB/s respectively.
Under sustained pressure or a concurrency peak they drop to 8 and
32 MiB/s. The two classes have separate shared clocks. A small burst
of up to two milliseconds allows batching HTTP frames. Explicit rules
also apply. To use only fixed rules, set `adaptive = false` before the
first `[[rule]]` or as the only setting. Restart after editing the file.
Diagnostics report the adaptive ceilings in bytes/s as `mirror_bps` and
`proxy_bps` (zero means no adaptive cap).
The separate file can contain up to 128 uniquely named rules.

```toml
[[rule]]
name = "workday-mirror"
kind = "mirror"
bytes_per_second = 31457280
days = [1, 2, 3, 4, 5]
start = "09:00"
end = "18:00"
offset_minutes = 540

[[rule]]
name = "nightly-downloads"
kind = "download"
repo = "nightly"
team = "builders"
bytes_per_second = 8388608
```

Kinds are `upload`, `download`, `proxy` (on-demand upstream reads),
`mirror` (sync fetches including manifests), and `all` (shared across
these classes). Matching transfers in a process share the cap of every
applicable rule. Filters `user`, `team`, and `repo` combine. Account
filters apply to authenticated requests. Background refreshes have no
interactive account. A proxy miss counts incoming bytes and outgoing
download bytes separately. Limits pace application payloads and exclude
administration, protocol overhead and local disk copies.

Time windows start inclusively and end exclusively at HH:MM in a fixed
UTC offset (minutes, default zero). Monday is 1 and Sunday is 7.
An overnight window uses its starting weekday. Omit days for every day
and both times for the full day. Use another rule for a different
overnight rate. **Operations → Sync** shows the active windows,
cumulative charged bytes and pacing delay since startup. A standalone
`worker` accepts its own `--bandwidth FILE` and keeps separate counters
and limits. Use the integrated scheduler for a single aggregate cap.

For local placement, add a rule with `kind = "copy"` and pass the file to
`pkgpod storage --bandwidth ./traffic.toml`. Time windows and day filters
work the same way. Repository, team and user filters are unavailable for
shared objects. This independent budget paces verified destination writes
during replication, moves, drains and maintenance. The storage command
serializes these operations per catalog. Integrity scans, cache fills
and the server's foreground writes are outside this budget.

## Accounts and repository roles

The first administrator can create users, assign users to teams and grant
repository roles to either. Changes take effect for subsequent operations.
All repositories start private. Use `repo access NAME` to inspect your own
effective rights. Reader, publisher, maintainer, release manager, approver and
repository administrator roles are available. A scoped token is limited to
one repository and cannot exceed the current rights of its owner.

Use `pkgpod whoami --details` or `GET /api/v1/auth/context` to separate
the account role from the current request role. A scoped request also
shows the token ceiling, repository and effective rights. A request role
of `path_reader`, `path_publisher` or `path_maintainer` describes the highest
Files permission limited to directories. Use `repo paths NAME` to see
which prefixes it covers. The `rights` flags apply repository-wide.
Existing login responses and plain `whoami` keep their original JSON fields.

Server administrators can inspect `pkgpod people`, `people --user NAME`
and `people --team NAME`. The console and CLI use `GET /api/v1/people`
to show the same assignments and upload restrictions. Compare assignments
with `repo grants NAME --details` to see the permissions contributed by each
role, including team grants. Plain `repo grants NAME` lists the original
subject, name and role fields for use with `repo set-grants`.

Groups combine member versions. They always have `direct_upload=false`.
For a group with a configured `write_target`, check `group_upload` before
running `pkgpod group upload` as a server administrator. A `ready` route
can forward files to the pinned target, subject to publication rules and
conflicts. Other states indicate a missing target, an archived target,
a member requiring approval or a target that needs repinning.

For hosted repositories, grant `unprotect` and `permanent_delete` separately
to a user or team. All roles include read access. A repository administrator
receives neither extra permission by default. Server administrators retain
policy control, including `unprotect`. Scoped tokens never carry either
permission. The `permanent_delete` grant is reserved for future use.
Permanent history deletion is unavailable.

Use `repo grants NAME` before `repo set-grants NAME`, which replaces the
entire list. Include each assignment to keep alongside any new assignments
such as `--grant team:release:unprotect`. A user with `unprotect` can run
`repo set-policy NAME --approval-required false`. Enabling approval still
requires server administration. Lifting the ban on file replacement and
deletion requires both settings management and `unprotect`.

Before disabling an account, review its teams and direct roles and hand
over pending duties. Run `pkgpod user set-enabled NAME false` to end its
sessions and revoke issued tokens. Memberships, grants, account role and
passkeys remain. Review those separately before reactivating with
`pkgpod user set-enabled NAME true`. The user signs in again. Previous
sessions and tokens stay revoked. Disabling and reactivating both retain
directory links and synced memberships. Before reactivation, review any
links that should end with `directory unlink`. The preview changes nothing.
Running `directory apply` removes the reviewed link and its memberships.
Manual assignments and memberships from other providers remain in force.

Local sign-in creates a 12-hour session. Browser login uses a cookie. CLI
login writes the new credential once to standard output. Keep it out of logs.
Run `pkgpod logout` and `unset PKGPOD_TOKEN` after the examples. The optional
`serve --dev` mode is for disposable test catalogs with no accounts. It has
no authentication and cannot be used on an initialized catalog.

### Files directory grants

Server administrators can share specific directories of hosted Files
repositories with a user or team. These grants add to repository roles.
A reader of the whole repository still sees every directory. Use a
directory name without a trailing slash. A grant on `reports` includes
`reports/daily/a.csv` and excludes `reports-old/a.csv`.

```sh
pkgpod repo paths builds
pkgpod repo set-paths builds --revision 0 \
  --grant team:reporters:reader:reports \
  --grant user:alex:publisher:reports/daily
```

Replace the rules at the last reviewed revision. Use `--clear` with the
current revision to remove them. Administrators see the saved rules.
Other users see their effective directory grants. Scoped tokens also
apply the current owner's grants within their repository and role ceiling.
A token is not pinned to the grants that existed at issuance.

Directory access covers Files listings, search, history, diffs, downloads
and direct publication. Publisher permits puts and maintainer also permits
deletions. Whole-repository operations such as rollback, branching and
publishing package indexes still require separate repository roles.
Public distributions are unaffected.

```sh
# Review the entire rule set. This example replaces revision 1.
pkgpod repo paths builds
pkgpod repo set-paths builds --revision 1 \
  --grant team:reporters:reader:reports \
  --grant user:alex:publisher:reports/daily \
  --package-grant team:reporters:reader:oci:tools/base \
  --package-grant team:reporters:reader:npm:@acme \
  --package-grant user:alex:publisher:npm:@acme/widget \
  --package-grant user:alex:reader:npm:widget \
  --package-grant team:reporters:reader:maven:com.example
# Review the stored package prefixes in the JSON output.
# oci/tools/base/@, private/npm/@acme, private/npm/@acme/widget,
# private/npm/widget, private/maven/com/example/@
pkgpod repo paths builds
```

### Private packages on a hosted repository

The distribution listener serves the latest visible Files snapshot. Configure
TLS and pass a scoped token as a Bearer credential or a Basic password with
a nonempty username. Development mode skips authentication. A public
distribution remains public even when you also configure directory grants.

| Grant | Publish | Client address |
|---|---|---|
| `npm:@acme` or `npm:@acme/widget` | Files path `private/npm/@acme/widget/widget-1.0.0.tgz` | `https://pkg.example.org/_packages/builds/npm/` |
| `npm:widget` | Files path `private/npm/widget/widget-1.0.0.tgz` | Same npm registry |
| `maven:com.example` | Files path `private/maven/com/example/@/widget/1.0/widget-1.0.jar` and its POM | `https://pkg.example.org/_packages/builds/maven/` |
| `oci:tools/base` | Native push to `pkg.example.org/builds/tools/base:1.0` | Native pull from the same address |

For npm, the package name inside each archive must match the directory.
To use a token from the environment, add these lines to the project .npmrc.

```ini
@acme:registry=https://pkg.example.org/_packages/builds/npm/
//pkg.example.org/_packages/builds/npm/:_authToken=${PKGPOD_TOKEN}
```

Use the Maven repository URL with a matching server ID in settings.xml.
Maven groupIds and OCI images match exactly. A nested groupId or image
needs its own grant. OCI publishers can push and maintainers can delete.
The npm and Maven endpoints support reads only. Upload with Files, then
check the result with the native client. The server builds each index
from at most 10,000 visible input files and 128 MiB. An npm search spans
all visible npm packages. A package lookup selects only its own directory.

### Import external team memberships

A server administrator can link one existing local account to one subject
per provider. Use the console's team page or save a complete snapshot as
`snapshot.json`. Group names match exactly. Create the local team first.

```json
{"action":"sync","provider":"staff","subject":"employee-42","user":"builder",
 "groups":["build"],"rules":[{"group":"build","team":"engineering"}]}
```

```sh
pkgpod --json directory preview snapshot.json > review.json
# Inspect review.json before applying it.
pkgpod directory apply review.json
pkgpod directory list
pkgpod --json directory unlink --provider staff --subject employee-42 --user builder > unlink.json
# Inspect unlink.json before running pkgpod directory apply unlink.json.
```

The plan compares team membership and assigned repository roles for an
enabled account. It records administrator and enabled status separately.
It lists any service accounts that would lose their last active team
member and be suspended. Applying rechecks the plan in one transaction.
Preview again if stale.
Each sync replaces only that link's rules and team assignments. An empty
`groups` array clears its assignments while preserving the link.
`team list` and `team set-members` manage manual memberships. `people` shows
the union across manual assignments and providers.

Alternatively, `pkgpod --json directory oidc --issuer URL --user builder
--subject ID --rules rules.json --token-stdin` previews the subject's groups.
Supply the rules array as a file and the subject's provider access token
on standard input. The CLI uses OIDC discovery and same-origin JSON
UserInfo over HTTPS (HTTP allowed on numeric loopback). It checks issuer
and subject and requires a complete string array in the provider's
`groups` claim. The URL identifies the provider. Missing claims and failed
requests return no plan. The CLI sends the provider token only to the
UserInfo endpoint. Imports are manual. LDAP and automatic refresh are
unavailable.

### Optional OIDC browser login

Start the initialized server with `--oidc-config PATH` to enable one
issuer. The same setting is available as `oidc_config` in the startup
file or `PKGPOD_OIDC_CONFIG` in the environment. The referenced TOML
file contains the public client registration and console origin.

```toml
issuer = "https://login.example.org/tenant"
origin = "http://127.0.0.1:9090"
client_id = "pkgpod"
# For client_secret_basic authentication only
# client_secret_file = "/etc/pkgpod/oidc-client-secret"
```

Register the exact redirect URI
`http://127.0.0.1:9090/api/v1/auth/oidc/callback` for this example.
The browser origin must match the configured scheme. Use HTTPS except
for local tests. The provider must support discovery, same-origin
authorization, token and JWKS endpoints, the authorization code flow
with PKCE S256 and RS256 ID tokens with a key ID.

Before enabling login, review the directory links for this issuer.
The provider string must match `issuer` exactly and the subject must match
the ID token's `sub`. An administrator can create a login-only connection
using a directory snapshot with empty `groups` and `rules` for a new link.
Signing in uses the existing enabled account and leaves memberships
unchanged. Local login remains available if discovery fails.

The account dialog shows your linked subject and last successful login.
Resyncing memberships preserves the connection. Unlinking ends the
sessions opened through that connection. Local sessions remain valid.
Removing the provider configuration stops new external logins. To end
existing OIDC sessions as well, unlink the accounts before retiring it.

Run `python3 tests/oidc.py --bin target/debug/pkgpod` with OpenSSL,
Python Playwright and Chromium for a disposable loopback test.

## Service accounts and CI jobs

An instance administrator can assign one repository and one scoped
role to each automation principal. Choose an active administrator or a
team with active users as the owner. Ownership grants no access to the
team. Automation names share the user namespace, appear separately in
the console and cannot be used for interactive login or team membership.

```sh
deadline=$(( $(date +%s) + 86400 ))
pkgpod service set builder --kind ci --owner-type admin --owner owner \
  --repo builds --role publisher --expires-at "$deadline" --expected-revision 0
pkgpod service list --admin owner
pkgpod service tokens builder
```

Review the repository, role, expiry and revision before issuing a token
with `pkgpod service issue builder --expected-revision 1 --ttl-seconds 600`.
The token is printed once. Keep it out of logs. CI tokens last up to one
hour, and service tokens up to 30 days. Both must expire by the account
deadline. `whoami --details` identifies the account kind and live role.
Publication receipts record the automation name as requester.

Use `service revoke NAME TOKEN_ID` to retire one token, or `service disable
NAME --expected-revision REVISION` to stop the account. Disabling the
responsible administrator or losing the last active team member suspends
the account and revokes all its tokens. Use `service set` with the latest
revision to transfer ownership, renew or reactivate. Each change revokes
existing tokens. CI credentials are issued locally by an administrator.
There is no external CI federation.
