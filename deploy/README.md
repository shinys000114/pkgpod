# Running an authenticated instance

Use a dedicated unprivileged service account and an empty private state
directory. The DEB and RPM server packages install `/usr/bin/pkgpod`. For
manual installations, set both `ExecStartPre` and `ExecStart` to the actual
binary path, for example `/usr/local/bin/pkgpod`. Adapt
[pkgpod.toml](pkgpod.toml) and [pkgpod.service](pkgpod.service). Add each
external mount to RequiresMountsFor and grant its object or cache directory
with ReadWritePaths. Keep the configuration and signing material private.

1. Choose separate DNS names for management and distribution. Restrict the
   management host to operators. Use the management origin for Passkey and
   OIDC callbacks. For TLS termination use [Caddyfile](Caddyfile) on the
   same host, preserve Host, and list additional package hosts explicitly.
   Only use this mode on a trusted host. Forwarded headers do not grant access.
2. For native HTTPS remove public_https, set tls_cert, tls_key and tls_name,
   and configure tls_sni for additional names. Only this production mode
   allows non-loopback binds. Use explicit single-stack addresses for these.
   Match each origin to the client-facing HTTPS port.
3. Run the commands below as the service account with a new data directory.
   Supply a unique administrator password through standard input.
   Keep the old instance and its verified backup separate.

```sh
pkgpod config check --host --config /etc/pkgpod/pkgpod.toml
pkgpod init --config /etc/pkgpod/pkgpod.toml --admin owner --password-stdin
```

Start the unit after provisioning. Verify HTTPS on both hosts, admin login,
token permissions, the management /api/v1/health and public downloads.
Keep /metrics private. Inspect logs with `journalctl -u pkgpod`. Test a
restart and restore into an isolated directory before enabling publishers.
SIGTERM drains active requests. Set TimeoutStopSec above shutdown_seconds.
On a volume mismatch stop writers, check the mount and its identity, and
run `pkgpod check` with all extra volumes before returning traffic.
Do not recreate missing object directories on the underlying filesystem.

## Server package upgrades

Install and enable `pkgpod.service` yourself after provisioning. Upgrading
the server package requests a systemd restart only when that unit is running
the packaged binary. Expect a brief interruption. A fresh installation,
a stopped service and the CLI package leave services alone. Debian upgrades
respect `policy-rc.d`. No unit files or settings are overwritten.

After upgrading, check `systemctl status pkgpod.service` and the health
endpoint. A restart failure prints a warning without blocking the package
transaction. Check `journalctl -u pkgpod.service`, fix the cause and run
`systemctl restart pkgpod.service`. Restart other units, external workers
and manually managed processes separately.

## Optional rsync mirrors

Install a current patched rsync client only on hosts that use this feature.
Choose a trusted read-only rsync daemon. The daemon protocol does not provide
transport encryption. Approve its exact module or subdirectory URL in
`allow_upstream` and set `upstream_config` to the absolute path of a separate
operator-owned TOML file. Pass both options to an external worker too.

```toml
[[rsync]]
url = "rsync://mirror.example.org/images/"
staging = "/srv/pkgpod-stage/images"
executable = "/usr/bin/rsync"
bandwidth_kib = 16384
include = ["*/", "*.iso", "*.sha256"]
exclude = ["*"]
```

Pre-create a separate private scratch directory per URL, writable only
by the service account. Use a filesystem quota and reserve enough space
for both staging and stored versions. Files selection uses rsync include
rules first, then excludes. Only regular files are published. Transfers
use checksums and a partial directory, and retain the working copy for
the next sync. The generated staging tree is disposable and deletions
there do not delete prior published versions. Archive size and file count
checks occur after transfer. The HTTP bandwidth policy does not limit
this subprocess. Use bandwidth_kib for its transfer rate.

```sh
pkgpod source create images --format files --mode mirror --public \
  --url rsync://mirror.example.org/images/ --host packages.example.org --prefix images
```

For signed APT mirrors omit both filters. Use the usual APT key and
suite selections. The server stages the selected dists trees, validates
the signed Release and indexes, and requests missing pool paths in batches.
Use actual suite directories, as symbolic links are skipped. HTTP(S)
remains available for a new source. Existing sources retain their URL.

## OCI pull-through

Use a separate proxy for each trusted registry namespace. Choose either
explicit `--image` references or `--pull-through`. The latter allows readers
to trigger imports under the entire base, including everything accessible
to the upstream credential. Use only public content or a credential scoped
to a namespace you intend to publish. Do not supply broad private credentials.

Approve the registry API base with `--allow-upstream`. For registries with a
token service, pin its URL and audience in the operator policy file specified
by `--upstream-config`. This example uses a public Docker Hub namespace.
Configure each actual HTTPS storage redirect base explicitly when required.

```toml
[[registry]]
url = "https://registry-1.docker.io/v2/"
token_url = "https://auth.docker.io/token"
service = "registry.docker.io"
tag_ttl = 300
max_bytes = 68719476736
redirects = ["https://production.cloudflare.docker.com/"]
```

```sh
pkgpod source create hub --format oci --mode proxy --pull-through --public \
  --url https://registry-1.docker.io/v2/ --host packages.example.org
docker pull packages.example.org/hub/library/alpine:latest
```

For GHCR, Quay or a private registry use its own API base, service and token
endpoint. Credentials are optional. Set `authorization_file` to an absolute,
owner-only file containing one Basic or Bearer authorization value.
With a token service, that credential goes only to the token endpoint.
Without one, it goes to the configured registry. Redirects receive neither.
The server requests pull scope for the requested repository only. Use HTTPS
except for isolated loopback fixtures. Provision valid system CA roots.

The API selector is `"images":["*"]` with interval zero. Only manifest
GET and HEAD requests populate the cache. The first request validates
the descriptor graph and publishes a snapshot. Child manifests and
referrers are checked as in selected mode. Layers are loaded on demand
and verified by size and SHA-256. Tags refresh on the first request after
their TTL (0–86400 seconds, default 300), or after restart. A local sync
checkpoints the known inventory. A transient outage may serve the last
verified tag. Missing layers still need the upstream. Unknown tags return
404. Tag listing shows previously fetched tags only.

One proxy can hold 10,000 links and by default 64 GiB of distinct referenced
content, including declared layers not yet fetched. These are admission
limits, not disk reservations or eviction policies. Prior generations,
other repositories, and staging also consume space. Use storage reserves
and monitor physical usage. Split large catalogs into bounded namespaces.
