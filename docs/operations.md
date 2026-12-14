# Running pkgpod

How to install, configure, back up, upgrade and watch a pkgpod server.
Commands that talk to the server (`pkgpod repo`, `pkgpod listener`, ...)
need a login (`pkgpod login`; an admin's commands, of the server or of a
repository, `pkgpod login -u <user> --admin`); those under `pkgpod
admin` open the database directly. `pkgpod <command> --help` lists every
command and flag.

## Installing

### The Debian package

One package per architecture (amd64, arm64) for every Debian and Ubuntu
release: the binary is static. It installs:

- `/usr/bin/pkgpod`
- `/usr/lib/pkgpod/cli/pkgpod-linux-x86_64` and `pkgpod-linux-aarch64`:
  the client alone (no `serve`, no `admin`), static, for both
  architectures whatever the package's; the server hands them out at
  `/cli/` (`cli_dir`)
- `/etc/pkgpod/pkgpod.toml`, mode 0640, group `pkgpod` (it may name TLS
  key files)
- the systemd unit `pkgpod.service`

Its postinst makes the system user and group `pkgpod` (home
`/var/lib/pkgpod`) and the data directory `/var/lib/pkgpod`
(`pkgpod:pkgpod`, mode 0750). It depends on `adduser` and
`ca-certificates` (the HTTP client reads the system trust store) and
recommends `rsync` (mirrors from rsync sources). Signing is done in
process: no gpg is needed.

The unit runs `pkgpod serve --config /etc/pkgpod/pkgpod.toml` as
`pkgpod`, and:

- restarts it 10 seconds after a failure;
- gives it 60 seconds to stop (the server answers the requests in flight
  for up to 30, and gives the jobs it cancels 10 to end), sending
  SIGTERM to the server alone and killing what is left of the unit once
  it is gone (`KillMode=mixed`);
- allows 65536 open files: every connection takes one;
- lets it listen on ports below 1024 (`CAP_NET_BIND_SERVICE`), so a
  serving listener can take 80 or 443 without root;
- makes `/usr`, `/boot` and `/etc` read-only to it (`ProtectSystem=full`)
  and gives it its own `/tmp` (`PrivateTmp`);
- sets the umask to 0027.

`debian/rules` leaves the unit to debhelper's defaults, which enable and
start it on install and restart it when the package is upgraded.

### The bare binary

A release also has the static binaries (`pkgpod_<version>_linux_x86_64`,
`pkgpod_<version>_linux_aarch64`), the client alone for each
(`pkgpod-cli_<version>_linux_x86_64`, `pkgpod-cli_<version>_linux_aarch64`),
`THIRD-PARTY-NOTICES` (the licences of the crates they link, which go
with a copy of the binary) and `checksums.txt`. Set up what the package
would:

```sh
install -m 0755 pkgpod_<version>_linux_x86_64 /usr/local/bin/pkgpod
install -D -m 0755 pkgpod-cli_<version>_linux_x86_64 /usr/lib/pkgpod/cli/pkgpod-linux-x86_64
install -D -m 0755 pkgpod-cli_<version>_linux_aarch64 /usr/lib/pkgpod/cli/pkgpod-linux-aarch64
adduser --system --group --home /var/lib/pkgpod --no-create-home pkgpod
install -d -o pkgpod -g pkgpod -m 0750 /var/lib/pkgpod
install -D -m 0640 -g pkgpod debian/pkgpod.toml /etc/pkgpod/pkgpod.toml
```

and a unit like `debian/pkgpod.service`, with `ExecStart` naming
`/usr/local/bin/pkgpod`. The clients may be elsewhere, named by
`cli_dir` in the configuration; without them, `/cli/` hands out the
server's own binary for its own platform alone.

### Checking a download

Every file of a release (the `.deb` files, the source package, the
bare binaries, `THIRD-PARTY-NOTICES` and `checksums.txt`) has a build
provenance attestation: a statement of its SHA256 and of the commit and
workflow run it came from, signed for the release workflow's run and
kept by GitHub. Check a downloaded file with the GitHub CLI before
installing it:

```sh
gh attestation verify pkgpod_<version>_linux_x86_64 \
  --repo <owner>/pkgpod \
  --signer-workflow <owner>/pkgpod/.github/workflows/release.yml
```

It fails for a file no run of that workflow attested (a file changed
after the release, or one built elsewhere). `sha256sum -c checksums.txt`
checks the other files against a `checksums.txt` verified that way.

## The configuration file and the database

The configuration file holds only what is needed to start. Everything
else (serving listeners, storages, signing keys, users, teams, rights,
tokens, repositories and server settings) is in the database and is
changed while the server runs, in the console, with the API (`/api/v1`,
described at `/api/v1/openapi.json`) or with `pkgpod`.

The file is `/etc/pkgpod/pkgpod.toml`, or the one `-c`/`--config` (or
`PKGPOD_CONFIG`) names. A missing file at the default path gives the
defaults; a missing file elsewhere is an error, and so is an unknown key.

| Key | Default | |
|---|---|---|
| `data_dir` | `/var/lib/pkgpod` | The database, keys, job logs and the default storage. |
| `listen` | `127.0.0.1:8090` | The management listener: console, API and `/metrics`. |
| `tls_cert`, `tls_key` | none | PEM files: the management listener speaks TLS. Set both or neither; the server refuses to start with one alone. |
| `log` | `info` | A tracing filter (`info`, `pkgpod=debug`, ...). `PKGPOD_LOG` in the environment takes its place. |
| `cli_dir` | `/usr/lib/pkgpod/cli` | The client builds `/cli/` hands out, a file per platform (`pkgpod-linux-x86_64`, `pkgpod-linux-aarch64`), read as they are asked for. Without the server's own platform's, its own binary is handed out for it. |

```toml
data_dir = "/var/lib/pkgpod"
listen = "127.0.0.1:8090"
log = "info"
```

In `data_dir`:

- `pkgpod.db`: the database (SQLite);
- `pkgpod.lock`: held by the server running on the data (its pid in
  it): a second `pkgpod serve` on the same data directory refuses to
  start;
- `admin-password`: the first admin's password, on a new database,
  until it changes;
- `keys/`: the OpenPGP secret keys (mode 0700, files 0600);
- `rsa/`: the server's RSA key (apk indexes) and usign key (ipk feeds),
  made on first use;
- `secrets.key`: the key proxies' and mirrors' upstream secrets, users'
  authenticator seeds and sign-in integrations' secrets are sealed with
  (mode 0600), made when the first one is set;
- `jobs/<id>.log`: the jobs' logs;
- `storages/main/`: the storage `main`.

What is in the database, and the commands that change it:

| What | Command | Console |
|---|---|---|
| Serving listeners | `pkgpod listener list\|set\|delete` | Server |
| Storages | `pkgpod storage list\|set\|adopt\|delete` (see [A storage offline](#a-storage-offline)) | Server |
| Signing keys | `pkgpod key list\|generate\|import\|default\|public\|delete\|rotate` (see [deb](usage/deb.md#rotating-a-key)) | Server |
| Download statistics kept | `pkgpod settings set --downloads-days <n>` | Server |
| Syncs at once per storage | `pkgpod settings set --syncs-per-storage <n>` | Server, Storages |
| Jobs and logs kept | `pkgpod settings set --jobs-days <n>` | Server, Garbage collection |
| Audit rows kept | `pkgpod settings set --audit-days <n>` (see [The audit log](#the-audit-log)) | - |
| How full a disk may get | `pkgpod settings set --disk-warn-percent <n> --disk-refuse-percent <n>` (see [Disk space](#disk-space)) | - |
| Requests served at once | `pkgpod settings set --max-requests <n>` (see [Requests at once](#requests-at-once)) | - |
| Days the scrub takes to read every file | `pkgpod settings set --scrub-days <n>` (see [Scrub](#scrub)) | - |
| What fetches from elsewhere may reach, the proxy they go through | `pkgpod settings set --upstream-allow <list> --egress-proxy <url>` (see [Fetches from elsewhere](#fetches-from-elsewhere)) | - |
| Users, teams, rights | `pkgpod user`, `pkgpod team`, `pkgpod grant` | People; a repository's members |
| Tokens | `pkgpod token list\|create\|delete` | My account, Tokens; People |
| Who is asked a second step, sign-in integrations and their group rules, device login, unused tokens, trusted proxies | `pkgpod settings set --two-factor <who> --device-login <bool> --token-idle-days <n> --trusted-proxies <list>`, `pkgpod signin` (see [Sign-in](#sign-in)) | Server, Sign-in |
| Quotas | `pkgpod repo set <repo> quota_mib=<n> quota_refuse=<bool>`, `pkgpod settings set --quota-default-mib <n>` (see [Quotas](#quotas)) | A repository's Settings, Quota |
| Repositories | `pkgpod repo create\|set\|show\|delete` | Repositories |

`pkgpod settings show` shows every server setting, and `pkgpod settings set
--help` says what each means, its default and its bounds (the API's
description of `Settings` says the same). Those flags are the server's:
`pkgpod settings set` asks the server it talks to which settings it
has (`GET /api/v1/settings/schema`), so a CLI older or newer than the
server offers that server's settings, and a setting may be given as
`NAME=VALUE` too (`pkgpod settings set jobs_days=30`). A server before
that route has the flags made from its settings' names and values,
without help. `pkgpod repo formats` lists every format's settings with
what they mean.

`pkgpod admin` (`reset-password`, `unlock`, `reset-2fa`, `token`,
`backup`, `restore`, `export`, `import`, `check`, `doctor`) works on the
database itself and reads the same configuration file (`-c`). Run it as
the server's user, so that what it writes stays the server's:

```sh
sudo -u pkgpod pkgpod admin check
```

The other commands are clients of the API: `--url` (or `PKGPOD_URL`;
default: the saved login, else `http://127.0.0.1:8090`) and `--token`
(or `PKGPOD_TOKEN`; default: the saved login's, sent only to the
server it was saved for). `pkgpod login` saves the URL and a token in
`~/.config/pkgpod/client.json` (under `$XDG_CONFIG_HOME` when it is
set): one that writes at most, or with `--admin` one of role admin,
as an admin's commands need (a server admin's acts as one, a
repository admin's changes its repositories' settings and grants);
either lasts 90 days. `pkgpod admin reset-password <user>` sets a
password on the database, lifts the user's login locks and deletes its
tokens unless `--keep-tokens`; `pkgpod admin unlock <user>` lifts its
login locks (see Security notes); `pkgpod admin reset-2fa <user>` turns
off its two-step sign-in, whatever `two_factor` says. Each is audited,
its actor `host` ([Emergency exits](#emergency-exits)).

`pkgpod admin token --user <user>` makes a token for a user there is,
the server stopped or running, for whoever has the host but not the
user's password (after an import, say), and prints it alone on stdout,
once:

```sh
sudo -u pkgpod pkgpod admin token --user admin --admin --expires 1d > admin.token
PKGPOD_TOKEN=$(cat admin.token) pkgpod doctor
```

It is made as the user would make it with the API: it writes at most,
or with `--admin` (a server admin's only) is of role admin, a server
admin's without `--repos`; `--repos` (entries as `token create` takes
them, `<repo>:<prefix>/` too), `--expires <duration>` (whole days, `30d`,
1 to 36500; left out, never) and `--name` (default `host`) as there. With `--destroy`
it may also delete for good, as the user may (with `--repos`, only
there), and lasts a day unless `--expires` says otherwise. Its audit
row, `token create`, names `host` as who made it. It needs the data
directory; it makes none.

### API errors

Every error the API answers, and every JSON error of the console, is
one envelope, whatever refused the request (a handler, or a body, query
or content type that does not parse, a method the path does not take):

```json
{"error": "unknown field `visibility`, ...", "code": "unknown_field",
 "class": "validation", "id": "3f9a0c21b7d4", "field": "visibility"}
```

- `error`: what went wrong, as a sentence. The server's own failures
  (a 5xx) are told in fixed words that name none of its files:
  "internal error" (500), "insufficient storage" (507: a disk or a
  quota is full), "the repository's storage is offline: try again
  later" (503), and for an upload's body it could not keep, "the
  server could not store the upload" (500) or "the server has no room
  for the upload" (507) (see Troubleshooting). A disk past
  `disk_refuse_percent` is told how full it is and the threshold
  (507, code `disk_full`; see [Disk space](#disk-space)).
- `code`: a short word to tell the error by (`not_found`, `conflict`,
  `precondition_failed` for a conditional upload whose condition does
  not hold (412),
  `unknown_field`, `missing_field`, `invalid_value`, `invalid_json`,
  `unauthorized`, `forbidden`, `timeout` for a body not sent whole in
  time (408), `internal`, `storage_full` for a write
  that found its disk full, `disk_full`, `unavailable` for a 503: the
  server busy, past its [requests at once](#requests-at-once), with
  `Retry-After: 1`, or a storage offline, ...).
- `class`: `validation` (fix the request), `auth` (credentials or
  rights), `rate` (too many requests), `transient` (the server's
  failure, which may pass: ask again later) or `permanent` (asking
  again changes nothing: not found, a conflict, a condition that does
  not hold).
- `id`: this answer's. The server logs one line with it, `answered
  <status> <code>, id <id>: <what>` (a 4xx at info, a 5xx at error),
  so the id a user gives finds the line: `pkgpod job log --grep <id>`, or
  the console's server log (info lines are there when `log` lets them
  through, as its default does). `<what>` is `error`'s words, but for
  a 5xx what failed in full, as the server met it (a path it names
  too). An upload's body the server could not keep is the exception:
  its line has `error`'s words, and what failed, with its path, is an
  error line of its own, `storing an upload: ...`, logged as it
  failed and without the id.
- `field`: the request's field at fault, where there is one
  (`settings.x` for one inside another).

A body the API takes refuses top-level fields it does not know (422,
`unknown_field`, the field named), so a misspelt one is never ignored.
`pkgpod` prints an error with its id: `pkgpod: no repository acme
(error id 3f9a0c21b7d4)`. What the serving listeners answer in a
format's own words (npm's JSON, OCI's codes, plain text) stays as the
format has it; the server's own answers there (a tree's) are the
envelope too.

## The first start

On a new database the server makes the user `admin`, writes its password
to `<data_dir>/admin-password` (mode 0600) and says so in its log. It
also makes one serving listener, `default`, on `127.0.0.1:8080`.

```sh
sudo cat /var/lib/pkgpod/admin-password | pkgpod login -u admin --admin --password-stdin
pkgpod user passwd
```

The file goes away once that password changes, whichever way (the
console, the API, the CLI, `pkgpod admin reset-password`).

A forgotten password is set again on the server's machine (this makes
the user, as a server admin, if it is not there):

```sh
sudo -u pkgpod pkgpod admin reset-password admin
sudo -u pkgpod pkgpod admin reset-2fa admin    # a lost authenticator app
```

## Listeners and addresses

The **management listener** (`listen` in the configuration file) serves
the console, the API, `/metrics`, `/healthz` and `/readyz` (see
[Health and readiness](#health-and-readiness)). It serves no
repository. Changing it needs a restart.

**Serving listeners** serve the repositories. They are in the database
and are started, changed and stopped while the server runs:

```sh
pkgpod listener set default 127.0.0.1:8080
pkgpod listener set public 0.0.0.0:443 --cert /etc/pkgpod/tls/cert.pem --key /etc/pkgpod/tls/key.pem
pkgpod listener set public 0.0.0.0:443 --disabled
pkgpod listener list                 # running, starting, disabled, or failed: why
```

`listener set` gives the listener all its values: without `--cert` and
`--key` it serves plain HTTP. It refuses (409) an address that would
clash with the management listener's or another enabled listener's, as
binding them would: a host name (`localhost:8090`) counts as the
addresses it resolves to, `[::]:443` takes IPv4 too (as Linux binds
it by default), and `0.0.0.0:443` beside `[::1]:443` is allowed. A
listener is `starting` until it listens on its address (it tries for
five seconds while the address is in use) and `running` only then.

Every serving listener serves every repository; the request's host and
path choose which. A repository's addresses are its `urls` setting:

```sh
pkgpod repo create ppa -s urls=https://apt.example.org/ppa/
pkgpod repo set ppa urls=https://apt.example.org/ppa/,https://ppa.example.org/
```

- A request goes to the repository with an address on its host and the
  longest path prefix of the request's path. An address that names a
  port matches that port only; one that names none matches any.
- A repository without addresses is served at `/<name>/` on every
  serving listener.
- The root of a host lists the repositories there that the reader may
  read: those with an address on the host, else those without one.
- OCI registries (`/v2/`), Terraform's service discovery
  (`/.well-known/terraform.json`), the badges
  (`/.well-known/pkgpod/badges/`) and the health paths
  (`/.well-known/pkgpod/healthz` and `readyz`) are at the root of a
  host.
- A repository's first address is the one the console's How to install
  and the badges card show; registries (npm, Cargo, ...) give their clients
  URLs under the address the request matched.

The addresses are what clients use: the reverse proxy's, when there is
one.

### Requests at once

The serving listeners take at most `max_requests` requests at once
between them (default 256; 0: no limit):

```sh
pkgpod settings set --max-requests 512
```

A request counts from its arrival until its answer's headers go out:
an upload while its body is read, a download not while its body is
sent. A refused request (a 401, a 404) gives its place back before
what is left of its body is read off (for five seconds at most, so
that the client gets the refusal on a connection it may keep); while
more than half the places are taken, the server's own refusals read
none of it and close the connection. One past the limit is answered
at once, 503 with `Retry-After: 1` and none of its body read (apt,
pip, cargo, docker and `pkgpod` ask again). The management listener
has a limit of its own, 64, so that the console, the API and
`/metrics` stay open while the repositories are swamped; an API path
past it is answered in the envelope, code `unavailable`. The health
paths are outside both ([Health and
readiness](#health-and-readiness)). A change of `max_requests` holds
within a second. While the serving listeners use more than half of
it, the server counts as busy: the [scrub](#scrub) rests meanwhile.
The server logs a warning at most once a minute while it refuses
requests, with how many; `/readyz` and `/metrics`
(`pkgpod_requests_rejected_total`, see [Monitoring](#monitoring))
tell a server admin the requests in flight, the limits and how many
were refused since the start.

On every listener, a request's body whose client sends nothing for 60
seconds is cut (the upload fails), so that a stalled upload does
not hold its connection and its place for ever.
A body read before anyone is known, the console's login form (at most
16 KiB) or an OIDC token's exchange (64 KiB), must come whole within
10 seconds or is answered 408 (413 if larger), and a change sent to
the API without credentials is refused 401 before its body is read,
so that a client dribbling a body holds a place for seconds at most.

Within the management listener's 64, one client address takes at most
8 at once (an IPv6 one by its /64), so that a few clients dribbling
login forms and dialling again cannot keep the console, the API and
`/metrics` at 503: one more from that address is answered 503 at once
alike (`too many requests at once from this client address`), while
other addresses go on. An upload through the API holds its place while
its body is read, so more than 8 of them at once from one host (a CI
behind one NAT) are asked to try again; the serving listeners have no
such cap. These refusals are counted apart
(`pkgpod_requests_rejected_total{reason="per_address"}`) and logged
once a minute at most too. The address is the one failed logins are
counted by: the peer's, or, from a proxy `trusted_proxies` lists, the
client it passes in `X-Forwarded-For` ([Behind a reverse
proxy](#behind-a-reverse-proxy)). With `trusted_proxies` unset the cap
is off, since behind a proxy every request would be the proxy's one
address: the server says so in its log once, at the first request with
`X-Forwarded-For`, and so does `pkgpod doctor`'s `trusted_proxies`
warning. A server reached with no proxy in front turns the cap on by
listing its loopback:

```sh
pkgpod settings set --trusted-proxies '127.0.0.1, ::1'
```

`pkgpod` itself asks again after a 503 with `Retry-After`, up to three
times and 30 seconds in all; a wait longer than what is left of them
(a proxy in front may ask for minutes) is not waited for.

## Behind a reverse proxy

A reverse proxy in front only provides certificates; pkgpod chooses the
repository itself.

- Proxy the repositories' host names to a serving listener (by default
  `127.0.0.1:8080`), and the console's host name, if it is reached from
  outside at all, to the management listener (`127.0.0.1:8090`).
- Pass the `Host` header unchanged: routing reads it, and so does the
  check that refuses writes a browser sends from another site.
- Pass `X-Forwarded-Proto`: when it is `https` the console's session
  cookie is `__Host-pkgpod_session`, marked `Secure` (a browser then
  takes it only from this host over https, and no other host or plain
  http page can set one in its place), and so is the cookie a sign-in
  through an integration is bound by (`__Host-pkgpod_sso`), and URLs of
  repositories without an address take their scheme from it. Over plain
  http the cookies are `pkgpod_session` and `pkgpod_sso`.
- Pass `X-Forwarded-For` and list the proxy in the server setting
  `trusted_proxies`: failed password logins are then counted, and
  locked, by the client's address. Without it every request comes from
  the proxy, so pkgpod counts a user's failures from every address at
  once, and one client guessing wrong ten times locks that user out for
  everyone for 15 minutes (see Security notes). The management
  listener's limit per client address ([Requests at
  once](#requests-at-once)) takes the same address, and is off without
  it. So do the caps on sign-ins through an integration (50 under way
  per address) and device logins (20 per address) under way: without
  it they are counted only per integration and for the whole server.
  Tokens and sessions keep the client's address as where they were
  last used from; without the setting, they keep none. The console's
  Server, Sign-in, Reverse proxies sets it, and says which address the
  page came through and whom pkgpod takes you for: look there after a
  change.
- Pass the path unchanged (no prefix stripped), and the whole host when
  OCI, Terraform or badges are used: those are at the host's root.
- A cache in the proxy (nginx's `proxy_cache`, a CDN) keeps what each
  answer's `Cache-Control` lets it and asks again with its validators.
  pkgpod answers `If-None-Match`, `If-Modified-Since`, `If-Match` and
  `If-Unmodified-Since` by the validators it gave, a `Range` of one
  span 206 (416 past the end) and any other `Range` (several spans,
  another unit) with the whole file. A range is of the file as it is
  now only: `If-Range` takes a stored file's ETag (a date gets the whole
  file, as two contents may share a second) and a mirror's file's ETag
  or Last-Modified, and anything else gets the whole file, so a resumed
  download never splices two. A mirror's file whose time no HTTP date
  can say (rsync keeps an upstream's) is served with the nearest one,
  but with no ETag, never a 304, and a range only without `If-Range`
  ([Two kinds of listeners](usage/README.md#two-kinds-of-listeners)).
- Uploads may be up to 8 GiB; raise the proxy's limit on request bodies.
  A CDN in front has limits of its own: see
  [Behind Cloudflare](#behind-cloudflare).
- pkgpod closes a connection that has been idle for 3 minutes; keep the
  proxy's idle connections to it shorter than that (Caddy keeps them 2
  minutes and nginx 1 by default), or an upload sent on one being closed
  is answered 502.
- A job's log in the console streams (Server-Sent Events,
  `/jobs/<id>/stream`): do not buffer the console's responses.
- To take the server out while it starts or stops, have the proxy
  check `/.well-known/pkgpod/readyz` on a serving listener (and
  `/healthz` on the management listener): see [Health and
  readiness](#health-and-readiness), which has Caddy's.

Caddy (it passes `Host`, and sets `X-Forwarded-Proto` and
`X-Forwarded-For` by default, has no limit on bodies and flushes event
streams):

```
apt.example.org, npm.example.org {
	reverse_proxy 127.0.0.1:8080
}

pkgpod.example.org {
	reverse_proxy 127.0.0.1:8090
}
```

```sh
pkgpod settings set --trusted-proxies 127.0.0.1   # Caddy on the same machine
```

`trusted_proxies` takes addresses and networks (`127.0.0.1`,
`10.0.0.0/8`, `::1`), comma-separated; `''` clears it. From a peer it
lists, the client is the last address of `X-Forwarded-For` that it does
not list (the first ones are the client's to write), so list every
proxy between the clients and pkgpod: with a CDN in front of Caddy, its
networks too. A peer it does not list is the client itself, whatever
it sends.

nginx:

```nginx
server {
    listen 443 ssl;
    server_name apt.example.org npm.example.org;
    ssl_certificate     /etc/ssl/example.org.pem;
    ssl_certificate_key /etc/ssl/private/example.org.key;
    client_max_body_size 8g;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_request_buffering off;
    }
}
```

For the console, the same with `proxy_pass http://127.0.0.1:8090;` and
`proxy_buffering off;`. When an address names a port, pass
`$http_host` (which keeps the port) instead of `$host`.

Without a proxy, a serving listener speaks TLS itself (`--cert`,
`--key`), and the management listener with `tls_cert` and `tls_key`.
The files must be readable by the server's user. They are read when the
listener starts: after renewing them, restart the server (a `listener
set` with the same values leaves a running listener as it is).

What the server hands out names the console's address: the CLI's
install script and its download (`/cli/install.sh`, `/api/v1/cli`) and
the CI examples in the console. By default that is the address each
request names (its `Host`, and the scheme a proxy reports in
`X-Forwarded-Proto`), which is right for whoever asks but is only
what the request says. Set the public address once (a server setting, kept with the others
in the database: the console's Server page, Addresses, or the
CLI) and it is named whatever a request says; these answers are never
kept by caches (`no-store`):

```sh
pkgpod settings set --console-url https://pkg.example.org
pkgpod settings set --ci-action org/pkgpod@master   # the GitHub action's place, for the examples
pkgpod settings set --console-url ''                # back to each request's
```

### Behind Cloudflare

A CDN in front of the reverse proxy brings limits and a cache of its
own. With Cloudflare:

- Its lower plans take at most 100 MB per request and wait 100 s for an
  answer, and do not let you raise either. A larger upload is refused
  (`pkgpod upload` sends all its files in one request, docker a layer
  in one), and a longer call (`gc`, deleting a repository with its
  tree, a large promote) is answered 524 while it still finishes on the
  server; the CLI says which. Send big uploads and such calls to a name
  that does not go through it (DNS only, or the management listener
  over the LAN or an SSH tunnel).
- Set Browser Cache TTL to respect the existing headers. Otherwise it
  puts its own lifetime in place of pkgpod's `no-cache` on indexes and
  badges, and browsers and the caches between clients and Cloudflare
  keep old ones.
- Do not cache the hosts of private or internal repositories: no
  cache-everything rule and no edge lifetime that overrides the
  origin's. pkgpod marks what only some may read `Cache-Control:
  private` (or `private, no-cache`) with `Vary: Authorization`, but
  Cloudflare's cache key leaves Authorization out, so a rule that
  caches it anyway hands a reader's file to anyone.
- Leave bot challenges off for these hosts: apt, pip, the CLI and CI
  jobs cannot answer them.
- What it serves from its cache does not reach pkgpod and is not
  counted as a download.
- Every request comes to Caddy from Cloudflare's addresses, and
  Cloudflare names the client in `CF-Connecting-IP`. Have Caddy find
  the client there and send pkgpod that address alone; pkgpod then
  trusts Caddy only, and counts failed logins, and keeps tokens' last
  addresses, by the real client.

  ```
  {
  	servers {
  		trusted_proxies cloudflare
  		client_ip_headers CF-Connecting-IP X-Forwarded-For
  	}
  }

  apt.example.org, npm.example.org {
  	reverse_proxy 127.0.0.1:8080 {
  		header_up X-Forwarded-For {client_ip}
  	}
  }

  pkgpod.example.org {
  	reverse_proxy 127.0.0.1:8090 {
  		header_up X-Forwarded-For {client_ip}
  	}
  }
  ```

  ```sh
  pkgpod settings set --trusted-proxies '127.0.0.1, ::1'   # Caddy alone
  ```

  Caddy believes `CF-Connecting-IP` only from the networks its
  `trusted_proxies` lists; from any other peer, `{client_ip}` is that
  peer, so a client that reaches Caddy directly cannot name another.
  `trusted_proxies cloudflare` is not in a plain Caddy: it comes with a
  Caddy module (caddy-cloudflare-ip) that fetches Cloudflare's list of
  networks and keeps it fresh. Without the module, write the networks
  out (`trusted_proxies static <Cloudflare's networks>`, as published
  at `https://www.cloudflare.com/ips/`), and update them when
  Cloudflare does. pkgpod's own `trusted_proxies` takes addresses and
  networks only, never `cloudflare`.

  Or let Caddy pass on Cloudflare's `X-Forwarded-For` as it is
  (`trusted_proxies static <Cloudflare's networks>`, no
  `client_ip_headers` and no `header_up`), and list Cloudflare's
  networks in pkgpod's `trusted_proxies` beside Caddy's address
  (`'127.0.0.1, <Cloudflare's networks>'`): pkgpod then takes the
  last address that is not one of them.

## Sign-in

Server admins choose how people sign in: who is asked a second step
after the password, which other services people may sign in with, how
those services' groups fill teams, whether devices log in by a code, and
when unused tokens go. All of it is in the console under Server,
Sign-in, and with `pkgpod settings show` and `pkgpod signin`. What people
then see and do is in [Signing in and tokens](usage/sign-in.md), and
which way in works where in its
[table](usage/sign-in.md#what-works-where).

Most of it needs the console's public address, `console_url` ([Behind
a reverse proxy](#behind-a-reverse-proxy)): a provider sends people
back to it, a security key is bound to its host name, and a device is
sent to its `/device`. pkgpod makes these addresses of that setting
alone, never of what a request says.

```sh
pkgpod settings set --console-url https://pkg.example.org
```

### Asking for a second step

The server setting `two_factor` says who must give a second step
after their password (a code from an authenticator app, or a security
key):

| Value | Who |
| --- | --- |
| `off` (the default) | Nobody is asked. Each person may turn it on under My account, and those who have keep it. |
| `admins` | Server admins: they can do everything, so a stolen password does the most harm. |
| `everyone` | Everyone who signs in with a password, a directory's (LDAP) included. |

Sign-ins through a linked account are never asked: that service asks
its own. Nobody is locked out by it. One it names who has no second
step yet is sent, at their next sign-in, to turn one on before
anything else; until then their password works for nothing else: the
API and package clients refuse it with Basic (401 `token_required`)
and `POST /api/v1/login` answers 403 `second_factor_setup`. Tokens
pass by the setting. While it names someone, they cannot remove their
last second step.

Roll it out in three steps, off, then a preview, then on:

1. **See who it would ask.** Server, Sign-in shows, for each choice
   before you save it, who has not set one up yet; so does `GET
   /api/v1/settings/two-factor-preview?value=admins` (or `everyone`),
   and the access review flags each admin without one (`no_two_step`).
2. **Tell them, and move their programs to tokens first.** The moment
   the setting is saved, the password of everyone it names stops
   working with Basic: apt, docker, npm, pip and scripts that send a
   password break at once, not at their next sign-in. Give those
   tokens beforehand ([Tokens](usage/sign-in.md#tokens)).
3. **Turn it on.** `pkgpod settings set --two-factor admins` prints who
   must turn it on, then sets it. People's Signs in with column marks
   those who have not yet.

```sh
pkgpod settings set --two-factor admins
pkgpod settings set --two-factor off        # back: those who have it keep it
```

The codes of an authenticator app follow the clock: keep the server's
synchronised ([Doctor](#doctor) and Health warn when it is not).
Security keys need `console_url` at an https address (browsers offer
keys to plain http on localhost alone). A portable dump carries the
apps' secrets only with `admin export --secrets`; without it, everyone
sets their app up again after the import ([Portable
dumps](#portable-dumps)). Someone who lost their second step is helped
by a server admin (People, Turn off…; `pkgpod user reset-2fa <user>`),
or on the server ([Emergency exits](#emergency-exits)).

### Sign-in integrations

An integration lets people sign in through another service: a
"Continue with <name>" button on the login page for each one that is
on, or, for an LDAP directory, its passwords at the login form. In the
console, Server, Sign-in, Add a service; from a terminal, `pkgpod
signin add`:

| Kind | For | It needs | Groups for group rules |
| --- | --- | --- | --- |
| `github` | github.com, or a GitHub Enterprise Server (`--enterprise-url`) | the client id and secret of an OAuth app | organizations and teams, `org` and `org:team` |
| `google` | Google accounts | the client id and secret | none |
| `gitea` | Gitea and Forgejo | its address (`--issuer`), the client id and secret | `org` and `org:team` (the `groups` claim) |
| `oidc` | any OpenID Connect provider: Keycloak, GitLab, Authentik, ... | its issuer, the client id, and the secret if it gave one | the claim `--groups-claim` names (GitLab: `groups_direct`) |
| `ldap` | an LDAP directory | its address and how to find a person (`--config ldap.KEY=VALUE`) | `memberOf`, or a group search |

Register pkgpod with the provider first, as an OAuth or OpenID client
whose redirect (callback) address is
`<console_url>/login/sso/<name>/callback`, `<name>` the integration's:
Add a service shows it to copy, and `pkgpod signin show <name>` says
it. The provider gives the client id and the secret.

```sh
pkgpod signin create github --kind github --client-id <client id>     # asks for the secret
pkgpod signin create corp --kind gitea --client-id pkgpod --issuer https://git.example.org
pkgpod signin create corp-sso --kind oidc --client-id pkgpod \
  --issuer https://sso.example.org/realms/acme --groups-claim groups
pkgpod signin create gitlab --kind oidc --client-id <client id> \
  --issuer https://gitlab.example.org --groups-claim groups_direct
pkgpod signin list
pkgpod signin show corp
```

The secret is asked for (or read with `--secret-stdin`), kept sealed
with the server's key and never shown again: `show` says only whether
it is set. A provider's addresses must be https, or http on the
loopback; plain http elsewhere is refused unless the integration has
`--allow-http true`, which is warned of, as its client secret and the
codes it trades then cross the network unencrypted. Nothing is fetched
from the provider as an integration is set. A change of where the
provider is (`--issuer`, `--enterprise-url`, an LDAP directory's
`--config ldap.url=`) takes the secret again with it (`--secret` or
`--secret-stdin`): the one kept is not sent to a new address. Its linked accounts stay linked, which the change warns of:
that is right only when the same provider moved; for another one,
remove the integration and add it again, so that nobody there signs in
as someone here. Its changes are in the audit log (kind `signin`); the
API is `/api/v1/signin` (server admins).

**New people.** By default nobody gets an account through an
integration: a server admin makes it (People, Invite a person; `pkgpod
user add`) and the person links their account there under My account,
then signs in with it. With `--auto-signup true` ("Let new people in"),
someone with no account here gets one at their first sign-in, named as
the provider names them, with no password and no rights until given
some or put in a team by a group rule; a name taken here already is
refused. An e-mail address never links accounts.

```sh
pkgpod signin set corp --auto-signup true
pkgpod signin set corp --enabled false   # Turn off: links and team places stay
pkgpod signin delete corp                # Delete: asks first, see below
```

**Turning off and removing.** Turned off, an integration is not
offered and nobody signs in with it until it is on again; its links and
the team places its rules gave stay. Removing one unlinks its accounts
and takes away the team places its rules gave, for good: adding it
again links nobody back, and a user left with no password and no other
linked account can no longer sign in. When it has either, it is asked
for first, with who would be cut off ([Delete for
good](usage/sign-in.md#delete-for-good)), and the console offers "Turn
off instead".

### LDAP directories

An LDAP integration checks passwords at a directory: its people sign
in with the directory's user name and password at the console's login
form and with `pkgpod login -u` (`POST /api/v1/login`), and the
server's `two_factor` asks them a second step as it asks anyone. A
password sent with Basic to the API or a package client's address
never reaches the directory: it is refused, and their programs use
tokens. pkgpod binds as the person, by a DN template, or first searches
for them as a service account, whose password is the integration's
secret. It speaks `ldaps://`, or `ldap://` with StartTLS, trusting the
system's root certificates (or `SSL_CERT_FILE`); plain LDAP only to a
directory on the loopback (`ldap.plain=true`).

```sh
pkgpod signin create corp-ldap --kind ldap --auto-signup true \
  --config ldap.url=ldaps://ldap.example.org \
  --config 'ldap.user_dn=uid={user},ou=people,dc=example,dc=org'
pkgpod signin create corp-dir --kind ldap --auto-signup true \
  --config ldap.url=ldaps://ldap.example.org \
  --config ldap.bind_dn=cn=pkgpod,ou=system,dc=example,dc=org \
  --config ldap.base=ou=people,dc=example,dc=org   # asks for the service password
```

| `ldap.` key | Default | |
| --- | --- | --- |
| `url` | | `ldaps://host[:port]`, or `ldap://host[:port]` with StartTLS |
| `plain` | false | `ldap://` without StartTLS, to a directory on the loopback alone |
| `user_dn` | | The person's DN, `{user}` their name: bound to directly |
| `bind_dn`, `base`, `filter` | `filter` `(uid={user})` | A service account's DN, where it searches, and with what |
| `username_attr`, `email_attr`, `subject_attr` | `uid`, `mail`, the entry's DN | The attributes of the user name, the address and the id that does not change |
| `group_attr` | `memberOf` | The person's groups, by DN |
| `group_base`, `group_filter`, `group_name_attr` | `base`, none, `cn` | A group search instead: where, with what (`{dn}` the person's DN, `{user}` their name), and a group's name |
| `timeout` | 10 | Seconds to connect and for each request, at most 300 |

With `--auto-signup true`, a person the directory takes the password of
gets an account at their first sign-in, named by `uid`, linked to their
entry, with no password here; their groups go through the group rules
below. A user made here with a password of their own signs in with it,
not at the directory. With auto sign-up off, a person made here links
their entry under My account, Linked accounts ("Link NAME…", their
user name and password at the directory, counted as a sign-in with that
name is; an entry linked to someone else is refused). They then sign
in with their name here and the directory's password: linking drops
their password here, after asking it (or one of their second steps, if
they sign in in two), and ends their console sessions. A name
typed in another case or with spaces around it, which the directory
takes for the same person, is
counted and locked as that user's ([Passwords](usage/sign-in.md#passwords)),
and a name no user may have is not sent to the directory. Their password stays the directory's:
changing it here is refused. A server admin may give one a password
here (People), and they then sign in without the directory.

Turning the integration off or removing a person from the directory
stops their sign-ins, not the sessions and tokens they have: lock out
someone who leaves ([Taking care of
tokens](usage/sign-in.md#taking-care-of-tokens)).

### Group rules

Group rules put the people who sign in through an integration in
teams, by the groups the service says they are in. In the console,
Server, Sign-in, Teams from groups (with who each rule put in now);
from a terminal:

```sh
pkgpod signin group set corp 'acme:devs=devs' 'acme:leads=devs:admin'
pkgpod signin group list corp        # the rules
pkgpod signin group delete corp      # every rule
```

At each sign-in through it, a person in a group a pattern matches (`*`
any run of characters) is added to the rule's team, with the higher
role of the rules that match, and taken out of the teams its rules put
them in that no rule gives any more. Members added by hand are never
changed, even when a rule matches them; a rule's member whose role an
admin changes is then one added by hand. A provider that gives no list
of groups (Google, an OpenID provider without the claim, or a claim
that holds no list of names) leaves the teams as they are; an empty
list takes the person out of the teams the rules gave. So does any list
once the integration has no rule left: removing the last rule takes
people out of its teams at their next sign-in, as removing one rule of
several does. Until then the console lists them under the rules, as
put in by rules removed since. Each change is in the audit log, by
`signin:<name>`.
The teams' rights are given as any team's, by the repositories'
admins.

### Devices and unused tokens

**Device login** (`pkgpod login --device`) lets a host with no browser
log in by a code that someone signed in approves at
`<console_url>/device` ([Device login](usage/sign-in.md#device-login)).
It is off by default; turn it on under Server, Sign-in, Devices, or:

```sh
pkgpod settings set --device-login true
```

An approved device gets a login token of the approver's that uploads
to every repository they can, for 90 days.

**Unused tokens.** `token_idle_days` (0, the default: off) has the
nightly cleanup delete the tokens of users, masters and hosts that
nobody used for that many days (one never used counts from when it was
made; a master counts its hosts' use); trust rules' and repositories'
tokens are left alone. Each is audited and named in `pkgpod cleanup`'s
`(tokens)` line. See what it would delete first: Server, Sign-in,
Unused tokens, lists what would go tonight for the number typed; so
does `GET /api/v1/settings/token-idle-preview?days=N`, and `pkgpod
settings --token-idle-days 90` prints them, then sets it.

### Emergency exits

On the server's machine, as the server's user, these work with no
login and whatever the settings say, so `two_factor` can never lock
every server admin out. Each is audited, its actor `host`:

```sh
sudo -u pkgpod pkgpod admin reset-2fa alice        # lost phone and key: two-step sign-in off
sudo -u pkgpod pkgpod admin reset-password alice   # a new password; locks lifted, tokens deleted
sudo -u pkgpod pkgpod admin unlock alice           # locked by wrong passwords or codes
sudo -u pkgpod pkgpod admin token --user alice --admin --expires 1d > alice.token
sudo -u pkgpod pkgpod admin token --user alice --admin --destroy > alice.token
```

- `admin reset-2fa` turns off the user's authenticator app, security
  keys and recovery codes; they sign in with the password alone, then
  set one up again.
- `admin reset-password` asks for the new password (or reads it with
  `--password-stdin`), lifts the user's login locks and deletes its
  tokens unless `--keep-tokens`; it makes the user, as a server admin,
  if there is none of that name.
- `admin unlock` lifts the locks of more than ten wrong passwords, or
  of second-step codes, in the running server too ([Security
  notes](#security-notes)).
- `admin token` makes a token of the user's for an operator who has
  the host but not the password ([The configuration file and the
  database](#the-configuration-file-and-the-database)); with
  `--destroy` it may also delete for good, as the user may (with
  `--repos`, only there), and lasts a day unless `--expires` says
  otherwise.

Signed in, a server admin does the same for others: People (Turn
off…, Reset…, Log out everywhere), `pkgpod user reset-2fa <user>`,
`pkgpod user set <user> --password`, and `DELETE
/api/v1/users/<user>/locks`. When a sign-in service or a directory is
down, its people cannot sign in through it. A server admin may give one
a password here; a directory's user then signs in with it, without the
directory, from then on.

## Fetches from elsewhere

Proxies, mirrors and imports fetch from addresses people set. Two
server settings say where those fetches may go, and how:

- `upstream_allow`: host names (`mirror.lan`, or `*.corp.example` for
  every name under it), networks (`10.20.0.0/16`) and addresses
  (`10.20.0.5`) every fetch may reach, whoever set the address. A
  listed name may resolve to internal addresses (the loopback, private
  networks), and a listed network is reached, a reserved range too. A
  cloud metadata service (`169.254.169.254`, ...) is reached only when
  its own address is listed, never through a network around it.
- `egress_proxy`: an http(s) proxy every HTTP fetch goes through
  (`http://proxy.lan:3128`). `HTTP_PROXY`, `HTTPS_PROXY` and
  `ALL_PROXY` in the server's environment are never used: through a
  proxy the server does not see the addresses a name resolves to. With
  `egress_proxy` set that is so for every fetch, and what a fetch may
  reach is checked by its host name alone (a name neither trusted nor
  listed counts as internal when it is of one label, or under
  `localhost`, `local`, `internal` or `arpa`; a host written as an
  address is still checked by its address), which is weaker: set it
  only where fetches must go through a proxy. rsync does not use it.

```sh
pkgpod settings set --upstream-allow 'mirror.lan, *.corp.example, 10.20.0.0/16'
pkgpod settings set --egress-proxy http://proxy.lan:3128
pkgpod settings set --upstream-allow '' --egress-proxy ''   # neither
```

Both are kept in their normal form, and the fetches that start after a
change go by it. An HTTP fetch follows at most five redirects, and
none from https to http.

Mirrors, webhooks and OIDC issuers go by these rules, and so do imports
over http(s) and rsync:

- A mirror's sync reaches internal addresses (the loopback, private
  networks) only from the host of a source a server admin set, and
  what `upstream_allow` lists. A source a repository admin set reaches
  global addresses only: when its host is, or resolves only to, other
  ones, the sync fails before anything is fetched. Other hosts, which
  a redirect may name, are held to global addresses (and what
  `upstream_allow` lists) either way.
- rsync is run against the address the source's host resolved to (of
  several, the first that takes a connection, tried in order as rsync
  tries them), with no environment but `PATH`: no `RSYNC_PROXY`, `RSYNC_RSH` or
  `RSYNC_PASSWORD` of the server's reaches it, so a daemon that asks
  for a password is not given one.
- Webhooks and OIDC issuers are a server admin's: they reach internal
  addresses, a cloud metadata service only where it is listed. The key
  set an issuer's document names (`jwks_uri`) is fetched so only on
  the issuer's own origin (scheme, host and port); elsewhere it reaches
  global addresses and what `upstream_allow` lists.
- An import reaches as who started it: a server admin's reaches
  internal addresses from its source's host (and may read a directory
  on the server); anyone else's reaches global addresses and what
  `upstream_allow` lists, and fails before anything is fetched when its
  source's host (an OCI import's registry too) is, or resolves only to,
  other ones.

So do proxies. A proxy's upstream is reached as a mirror's source is,
by who set it; the URLs its documents name (an npm tarball's, cargo's
`dl`, pypi's file links) and its upstream's redirects reach internal
addresses only on the upstream's own host, and only where a server
admin set it. An OCI proxy's registry is reached the same way, the
token realm it names as a URL its documents name is, and an OCI
import's registry as the import's source is.

Who set an address decides what else it may reach. A proxy's upstream
or a mirror's source that a server admin set (making the repository,
or changing the address after) is trusted: its host may be on an
internal network. One a repository admin set is not: it may reach
public addresses and what `upstream_allow` lists, and is refused as it
is set when its host is, or resolves only to, another address (a name
that does not resolve then is taken). The trust follows the address:
saving a repository with the address as it was keeps it, whoever
saves; changing the address makes it that of who changed it. To trust
an address a repository admin set, as it is:

```sh
pkgpod repo set <name> --trust-address
```

`repo show --json` gives `address_trusted`; the audit log records each
change of it.

## Storages

A storage is a directory on a disk. Each repository is on one, chosen
when it is made (`pkgpod repo create <name> --storage <storage>`; by
default `main`, in `<data_dir>/storages/main`). In a storage:

- `store/`: the content store (the files of hosted repositories'
  versions, of the versions of mirrors that keep them, proxies'
  caches);
- `trees/<repo>/`: a mirror's received tree, served as it is;
- `state/`: mirrors' state between syncs (`state/<repo>/`) and
  imports' staging (`state/.<id>.import/` and
  `state/.<id>.import-cache/`, by the repository's id, with a '.' that
  no repository name starts with);
- `.pkgpod-storage`: its mark, with its name and its id (`pkgpod
  storage list` shows the id). Leave it there.

```sh
install -d -o pkgpod -g pkgpod -m 0750 /srv/pkgpod
pkgpod storage set big /srv/pkgpod
pkgpod storage list
pkgpod repo create debian -k mirror --storage big ...
```

`storage set` checks that the server can write there (`<path>: the
server cannot write there: ...` when it cannot), making the directory
when the server's user may. The path must be absolute. It takes an
empty directory (or one not there yet) and writes the storage's mark
into it; it refuses one that holds other files and not this storage's
mark (409, `holds files and no mark of storage <name>`): another
server's storage, a disk mounted at the wrong path, someone's files.
For a storage that holds repositories it also refuses an empty
directory or one not there, its own path or another (409, `... is not
there or empty (its disk not mounted?)`), and makes nothing: that is
a disk not mounted, and its mark would bring the storage online
without its files. `--empty` takes it anyway (API: `"empty": true`),
and the repositories start without their files.
`storage delete` refuses a storage that holds repositories; `main`
cannot be removed. The console's Server page, Storage, counts what
each repository takes (Disk use by repository).

Changing a storage's path does not move its files. To move one: stop the
server, move the directory with its mark, start the server and run
`pkgpod storage set <name> <new path>` (its repositories answer 503
until then).

### Disk space

The server keeps its disks from filling up: it reads how full each
one it writes to is, warns from one threshold, and from a second takes
no new bytes there while everything else goes on.

It reads each filesystem that holds an online storage, and the data
directory's (the database, keys, job logs), once however many of them
it holds (statvfs's `f_fsid`): as it starts, every 30 seconds, at once
(at most once a second) after it answers 507, and when the disk
settings or the storages change. Used is `1 - f_bavail/f_blocks` in
whole percent, rounded down, so the blocks a filesystem keeps for root
count as used (`df` shows a little less). A storage offline is not
read: its directory is not its disk.

A filesystem is `ok`, `warn` (used at or past `disk_warn_percent`,
default 85) or `refuse` (at or past `disk_refuse_percent`, default
95); 0 turns either off:

```sh
pkgpod settings set --disk-warn-percent 80 --disk-refuse-percent 95
```

While a filesystem is in `refuse`, no new bytes go to it, refused
before the request's body is read:

- a write to a repository's address that sends a body (an upload, a
  publish: `twine`, `npm publish`, `cargo publish`, a `PUT` of a file,
  npm's dist-tag and deprecation changes too), and a registry's push
  (`POST`, `PUT`, `PATCH` under `/v2/`) by a caller who may write the
  repository (another is answered as ever);
- `pkgpod upload` (`POST /api/v1/repos/{repo}/upload`) and the
  console's upload;
- the start of a sync or an import, asked for (`pkgpod sync`, `pkgpod
  import`) or by the server after a stop; a scheduled sync is skipped,
  with a line in the log (`m: scheduled sync skipped: ...`).

Each is answered 507, code `disk_full` (the API's envelope; plain text
at a repository's address, the registry's error body under `/v2/`),
but the console's upload, whose form is answered as every console
form, 200 with the message in place; all in words that say how full
and the threshold: `the disk of storage main is 96% full: the server
takes no new bytes from 95%`. So CI publishes and uploads fail until
there is room.

Everything else goes on: reads, deletes and yanks and unyanks (a write
without a body, as `cargo yank` and `cargo yank --undo` send, or whose
body only names what goes: `npm unpublish`, `gem yank`), labels,
promotions, plans and rollbacks, garbage collection and the cleanup,
logins, audit rows, a sync already running, and proxies, which still
cache what they fetch: bound a proxy's cache with `max_mib`, as
nothing else does. To make room, let versions go sooner
(`keep_versions`, `keep_days`, [cleanup rules](#cleanup-rules)), evict
from proxies' caches (`pkgpod cache evict <repo> <path>...`) or delete
what is not needed, then collect it (`pkgpod gc`, see [Garbage
collection and checks](#garbage-collection-and-checks)). Once the disk
is below the threshold, the next reading (30 seconds at most) takes
bytes again; a change of either setting reads at once.

A storage's filesystem in `refuse` stops new bytes to the repositories
on the storages it holds; the others take them as ever. The data
directory's stops them to every repository, whatever its storage, and
every sync and import: the database is there, and grows with each
version. Keep the data directory on a filesystem that other programs
do not fill (on the root filesystem, a full `/var/log` stops every
upload), and give what grows (mirrors, proxies' caches, large hosted
repositories) storages of their own (`pkgpod storage set`, see
[Storages](#storages)). What goes on in `refuse` still writes to the
data directory (the database, job logs), in the room the threshold
leaves.

A storage on a pool of disks (mergerfs) is read as the pool: statvfs
gives the sums of its branches. One branch may be full while the pool
is at 60%: the write of a file mergerfs put there fails once the
branch is full, and the server answers it 507 in its fixed words
("insufficient storage", or for an upload "the server has no room for
the upload"), not `disk_full`, as the thresholds see the pool. Have
mergerfs keep new files off a branch short of room with `minfreespace`
(more than the largest file one write brings: an upload takes up to
8 GiB, an image's layer up to 16 GiB), and move a file whose write
finds its branch full to another with `moveonenospc`. Watch each
branch's own use outside pkgpod (`df` of each branch, or a node
exporter): the server's readings, `admin doctor`'s and `/metrics`' are
the pool's.

`pkgpod storage list` shows each storage's use, free bytes and state
(`-` for one not read; `--json`, as the API's `GET /api/v1/storages`,
gives `used`, `free` (bytes free to the server) and `state`, null
there), and the console's Server page, Status, a check of each, marked
from `warn` on. `/readyz` is `degraded` while one is past a
threshold, doctor warns at `warn` and fails at `refuse`, and
`/metrics` has each filesystem's figures ([Monitoring](#monitoring)).
Each time a filesystem's state changes (and as the server starts, for
one found past a threshold), the server tells it once: a line in the
log (a warning, an error at `refuse`), an audit row of the server
(`disk`, by `server`: `disk of storage main and the data directory:
96% used, at or past disk_refuse_percent (95%)`, or `... ok again`)
and the webhook event `server` (subject `disk`; the same state again
once a day at most; see [Webhooks](usage/README.md#webhooks)). A disk
at the edge of a threshold is told each time it crosses it.

### Quotas

A disk's thresholds keep the server from filling up; a quota keeps one
hosted repository from taking more than its share. Server admins set
both: a repository's admins see its quota but cannot raise it. How a
quota is measured and what clients are told is in
[Quotas](usage/README.md#quotas).

```sh
pkgpod settings set --quota-default-mib 2048         # each new hosted repository's (0: none)
pkgpod repo set acme quota_mib=500               # warns from 90%, never refuses
pkgpod repo usage acme --measure                 # what it holds now
pkgpod repo set acme quota_refuse=true           # then refuses what would go past it
```

Start a quota as a warning, then refuse: with `quota_refuse` off (the
default) an upload past 90% or past the quota goes through, its answer
and the server's log warn, and the repository's admins and the server
admins see it on their home page under what needs them. Watch it
there, in the webhook event `quota` (each crossing once: `warn`,
`over`, `under`), in the audit log and in the metric
`pkgpod_repo_bytes{repo}`. Turning refusing on (in the console,
Settings, Quota) for a repository that holds more already says first
what would be refused, "Start refusing uploads to acme?", and is asked
for ([Delete for good](usage/sign-in.md#delete-for-good) has how);
nothing is deleted.

Refused, an upload is answered 507, code `quota_exceeded`, with what
to do. Package clients stop at it, some after trying again a few
times (npm, docker, helm); conan, ansible-galaxy and dart pub, which
would not show a 507's words or would ask again, are answered in their
own shapes and show them once. Removing, cleaning up and going back to an
older version always work, and free room once the versions that held
the files are let go. What a repository holds is measured (after its
commits, at most every 10 minutes, and nightly), not counted at each
upload, so it may go past its quota by about one upload before it
refuses.

### Versioned mirrors

A mirror with `versions=true` ([Versions of a
mirror](usage/deb.md#versions-of-a-mirror)) keeps each sync's files in
its storage's `store/` as hard links of its tree's: a file the tree
still holds takes its space once, in both. What a sync deletes or
replaces stays in the store while a kept version names it, so the disk
holds the mirror's tree plus what it changed within `keep_days` (30 by
default; labelled versions for as long as they are labelled): for a
Debian archive, a few GiB a day. `du` counts a linked file once per
filesystem; `du -s trees/<repo> store` gives the two together.

Hard links need the tree and the store on one filesystem. Before it
reads the tree, a sync tries one link from the tree into the store; on
two filesystems (a storage whose `trees/` is another mount), or a union
filesystem (mergerfs) whose branches refuse the link, that link or any
later one fails the sync's version: the sync itself is kept, and the
job fails with `no version made: <file> cannot be hard-linked into the
store (...)`. Put `trees/` and `store/` on one filesystem, or set
`versions_copy=true`: each file that cannot be linked is then copied,
taking its space twice (the job's log says so once per sync), and only
while the storage takes new bytes: past `disk_refuse_percent` ([Disk
space](#disk-space)) a copy fails the version, as an upload is
refused. Try a sync of a small mirror on that storage first.

What it costs, at the first version and at each sync after:

- The first version reads every file once (on disks, hours for a
  Debian archive); the job's log says how far it got every half
  minute. What it hashed is kept in `state/<mirror>/versions/` (a line
  per file, about 150 bytes): what was hashed since the last save is
  appended to `hashes.log` a minute after the reading starts, then at
  intervals that double up to five minutes, each after a flush of the
  mirror's filesystem, and the log is folded into `hashes.tsv` (written
  whole) once it holds more lines than that, so a first version writes
  each line a few times at most. A sync stopped meanwhile (a restart)
  goes on from the last save. The job holds the cache's entry of every
  file it read: a few hundred bytes per file, hundreds of MiB for a
  million files; the commit reads the version's change as it goes,
  holding none of it. Turn versions on for a large mirror as for its
  first sync: alone, and [measured](#measuring-a-large-sync).
- Each sync after looks at every file of the tree (a `stat` each, as
  rsync does) and hashes only those whose size or time (to the
  nanosecond) is not their entry's in the current version; it reads
  `hashes.tsv` and `hashes.log` whole, and appends a line for each
  file that changed or went.
  The tree objects of its versions go into the database, a row per
  directory a sync changed (a first version writes the whole tree's,
  some tens of thousands for a Debian archive).
- In the database, each version records only its files named by their
  content (deb's by-hash indexes, rpm's repodata), which a snapshot
  address may ask of an earlier version: some thousands of rows a sync
  for a Debian archive, written in batches before the version, so a
  first version holds the database's writer briefly at a time. The
  garbage collection forgets the rows of the files it removes.
- The cache keeps every file of the current version: a mirror whose
  versions are gone while its tree and `state/` stay (an export and
  import, which carry no mirror's versions, with its storage taken over
  in place) makes its next version without hashing a file again.

The files of versioned mirrors are in the garbage collection's marks
and the daily [scrub](#scrub), whose reads grow with them; `admin check
--deep` reads them only with `--mirrors`, and a backup holds them and
the mirrors' versions only with `--mirrors` ([Backups and
restore](#backups-and-restore)). The
collection takes only the store's name of a linked file, never the
tree's. A linked file keeps its tree's time (the upstream's, which the
sync compares); when an upload, an import or a promotion finds the
same bytes in the store, the file's mark beside it, `<sha256>.kept`,
gives it the grace period from then.

Set back to `versions=false`, a mirror has no current version: its
versions go as retention lets them (`keep_versions`, `keep_days`), the
last one too, and the collection then frees what only they hold; a
labelled one stays while it is labelled (`pkgpod label delete` lets it go).
Until they go, `pkgpod admin check` and the daily scrub read their
blobs as a versioned mirror's.
Set on again before they went, they are served again; the next sync
makes a version of the whole tree (from the cache, hashing nothing
again), numbered on from the last one made.

### A storage offline

As it starts, the server reads each storage's mark. A storage whose
directory does not hold its own (a disk not mounted, so the mount point
is empty; another server's storage; a disk at the wrong path) is
offline; the server starts anyway, and the other storages serve as
ever. Until the storage is back:

- its repositories answer 503, "the repository's storage is offline:
  try again later" (`Retry-After: 300`), and so does a group that lists
  one (a member skipped would let another answer for its names; take it
  out of the group's members to serve the rest); the management API
  refuses writes to them alike, a change of settings or a delete too;
- nothing is written there: no upload, version, republish, sync or new
  repository; garbage collection and the cleanup at start leave its
  directory alone (so an empty mount point is never taken for an empty
  storage, nor filled);
- `pkgpod admin check` skips it and says so, and `admin backup` and
  `admin export` are refused (they read the marks first, as the server
  does);
- `pkgpod storage list` says why (`offline: its directory is empty,
  without its mark (not mounted?)`), a repository's status has
  `"offline": true` (and `ok` false), `/metrics` has
  `pkgpod_repository_offline` and, for server admins,
  `pkgpod_storage_offline`, `/readyz` is `degraded`
  (`storage_offline`), doctor fails it with what to do, and the log
  has an error line at start naming the storage, its directory and
  why.

A disk that was not mounted: mount it, then restart the server. Files
that are the storage's but have no mark of its own (a storage taken
over in place by an [import](#portable-dumps), whose mark is the old
server's; a mark removed by hand) are taken for its own by

```sh
pkgpod storage adopt <name>
```

which writes the storage's mark there, in place of none or of another's
(it says whose), and brings it online at once. It refuses a directory
that is not there or empty, a disk not mounted: mount it first (a
storage to start empty again, without its files, is set again with
`pkgpod storage set <name> <path> --empty`). Adopt only what is this
storage's:
two servers sharing one storage collect each other's blobs.

### Read cache

A storage on slow disks (a pool of HDDs) can have a read cache on a
faster one (an SSD): the files read often are copied there and read
from there. One item per storage, `<storage>=<directory>:<GiB>`:

```sh
install -d -o pkgpod -g pkgpod -m 0700 /var/cache/pkgpod
pkgpod settings set --storage-cache hdd=/var/cache/pkgpod:500
pkgpod settings set --storage-cache ""    # no cache
```

The directory is to be there, the server's to write and on another
filesystem than the storage's (one on the same disk would read the same
disk); the server makes `blobs/`, `tree/` and `tmp/` in it, closed to
others (private repositories' files are copied there too). A storage
named once, each its own directory. A cache named, changed or taken
out is used, or not, from then on, without a restart: at once when the
setting is changed through the server (the console's Server › Storage,
`pkgpod settings set`, `PATCH /api/v1/settings`), else within 2
seconds, as the server reads the setting and the storages again every
2 seconds (a storage gone offline or back). When the setting
or the storages do not read (the database failing), each cache stays
as it was, and the log says so once (`read cache: ... does not read`)
and again when they read.

What it copies:

- the storage's blobs: the files of hosted repositories' versions
  (a files repository's images among them) and of proxies' caches,
  and an OCI registry's layers. A blob is named by its sha256, so its
  copy is good as long as anything names it, and it is checked against
  its sha256 as it is copied;
- the files of mirrors' received trees, by their path, size and
  modification time: a sync that changes a file changes what its copy
  is known by, so the old copy is never served for the new file (it
  goes when it is the least used).

A file is copied on its second read (a GET) within 10 minutes, at once
when it is smaller than 1 MiB, and never when it is larger than a
tenth of the cache. The copy is made in the background, after the read
that asked for it (which the storage answered, as every read before),
two at a time for the whole server, one per file, at most 256 waiting
(past that a read asks for none). A copy lands in `tmp/` and is
renamed into place once whole, checked (a blob by its sha256, a tree
file by its size and time before and after the copy) and synced.

A read of a file the cache holds is answered from its copy exactly as
from the storage: the same ETag and Last-Modified (a tree file's are
the storage file's), ranges, `HEAD`, `If-None-Match`,
`If-Modified-Since` and `If-Range`. A copy that does not open is
dropped and the storage answers; one that fails while it is read is
dropped (that answer is cut, as a storage's failing disk would cut
it, and logged: [a download ends early](#troubleshooting)). A blob is
answered from its copy only while its file is in the store (the server
looks for it first): the copy of a blob lost from the store is
dropped, and the read answered as without a cache, a 500 with
`<path>: <file> is missing from the store` in the log, as soon as it
is asked rather than at the next scrub. A mirror's file gone from its
tree is a 404 as ever: its copy is known by the file's size and time.

The cache stays under its size and leaves 5% of its filesystem free
(besides its size: other files there may grow), dropping the least
recently used copies first, before a copy and every 2 seconds. What it
holds is kept in memory and read from the directory again as the
server starts, the least recently used first by the copies'
modification times: a read the cache answers sets its copy's time to
now, at most once an hour for each copy, and writes nothing else, so
the order of use outlives a restart (to within an hour). Leftovers of
copies a stop cut are removed then. A storage
offline or removed has its cache not used (its copies stay); a cache
taken out of the setting keeps its directory as it is: remove it by
hand.

`/metrics` has each cache's figures (`pkgpod_storage_cache_*`, see
[Metrics](#metrics)) and doctor says whether each is used, or why not
(a warning: its storage is read as ever), with its size and its share
of reads answered.

## Signing keys

pkgpod keeps its OpenPGP keys itself (no gpg). Debian, RPM, Arch and
Terraform repositories sign with them: with the default key, or with the
one a repository's `key` setting names, which server admins choose (a
repository's admin may send it back unchanged, not name another key).

```sh
pkgpod key generate main "Team packages <packages@example.org>"   # Ed25519, no passphrase
gpg --export-secret-keys --armor <fingerprint> | pkgpod key import old -
pkgpod key import old old-key.asc --passphrase-file old-key.pass
pkgpod key default main
pkgpod key public main > key.asc
```

The first key made or imported becomes the default. `key generate` and
`key import` answer 409 for a name that is taken (unless its secret
key file is gone, to be imported again); `--replace` replaces that key.
The server keeps which key each repository was last signed with
(`signed_with:<id>` in its own state). As it starts, every hour, and
after `key default`, `key generate` or `key import`, it publishes again
each repository whose key is another now (a job of kind `republish`,
by `server`, one at a time on each storage): what signed with the default signs with the new default
at once, and what a replaced key signed, with its new one. A key
imported again under its own fingerprint (its expiry extended, its
self-signatures made anew) counts as another: the marker is the
fingerprints and a digest of the public keys, so the `key.asc` beside
what it signs is the new one too. A deb
repository with `valid_days` is published again the same way in the
last day of its validity, so its current Release files never lapse; a
version at a snapshot address (a label's, a number's, a time's) is
served without `Valid-Until` and signed by the repository's key as it
is now, when first asked for ([deb](usage/deb.md#snapshots)).
`key delete` of a key that repositories sign with (by name, or as the
default) answers 409 with their names; `--force` deletes it anyway. A
secret key is kept in `<data_dir>/keys/<name>.asc` (mode 0600); the
passphrase it was imported with, if any, beside it in `<name>.pass`,
so that the server can use it. The passphrase therefore protects
nothing on the server's disk: protect the data directory and the
backups. `key import` sends the secret key over the API; use it on the
server's machine or over TLS. A key whose secret key file is gone, or
does not read, fails what signs with it and a read of its public key as
the server's own failure: 500 in fixed words, the log line naming the
file and how to import it again (`pkgpod admin doctor` names it too).

A key is replaced without a day when clients refuse what it signs by
rotating it to the new one:

```sh
pkgpod key generate next "Team packages <packages@example.org>"
pkgpod key rotate main --to next --days 30   # 1 to 365 days, 30 when not given
pkgpod key rotate main --cancel              # taken back
pkgpod key rotate main --end                 # ended now: next signs alone
```

For those days (the console's Server page, Signing keys, shows the
rotation, with Cancel rotation) what main signs is published again,
signed by both keys where the format's clients take two signatures
(deb, terraform; rpm and arch stay signed by main), and every
`key.asc` holds both: [deb](usage/deb.md#rotating-a-key) says what
clients see. At the end the republish check (as the server starts,
and hourly) makes next the default where main was and the key of each
repository whose `key` named main, writes the audit row `key rotation
end` and publishes what they sign again; `--end` (`POST
/api/v1/keys/<name>/rotate/end`, the console's End now…) does it at
once, the audit row under the server admin's name. Neither key is deleted, or
replaced by another key, while the rotation runs; a key is in one
rotation at a time. Doctor checks every key by apt's signature policy
([Doctor](#doctor)): a key apt is to refuse is left by a rotation.

The RSA key (apk) and the usign key (ipk) are made on first use in
`<data_dir>/rsa/` and are backed up with the data. To replace one, move
its file aside and start the server again: it makes a new one and
publishes those repositories again ([apk](usage/apk.md#a-new-key),
[ipk](usage/ipk.md#a-new-key)).

## Backups and restore

```sh
install -d -o pkgpod -g pkgpod -m 0700 /srv/backups
sudo -u pkgpod pkgpod admin backup /srv/backups/pkgpod-$(date +%F)
sudo -u pkgpod pkgpod admin backup /srv/backups/pkgpod-$(date +%F) --mirrors
```

A backup is safe while the server runs, and refused while a storage is
offline, or its mark is gone since the server started (a copy without
its files would be restored as that storage, every file missing): it
names the storage and what to do. It goes into
a directory that is not there or is empty (made with mode 0700), and
holds:

- `pkgpod.db`: a consistent copy of the database, taken first;
- `keys/` and `rsa/`: the signing keys;
- `secrets.key`: the key proxies' and mirrors' upstream secrets, users'
  authenticator seeds and sign-in integrations' secrets are sealed with
  (mode 0600; without it they do not open, and a backup with secrets
  and no key says so);
- `storages/<name>/store/`: every storage's content store;
- with `--mirrors`, `storages/<name>/trees/`: the mirrors' received
  trees, which can otherwise be synced again, and the versions of
  [versioned mirrors](#versioned-mirrors).

Without `--mirrors`, a mirror that keeps its syncs as versions is in
the backup as a dump has it: its versions and their labels are left
out of the copied database, and the files only they name out of the
stores (a large archive's every file; one a hosted repository holds
too stays). After a restore its next sync makes a version again,
numbered on from the last one it made. The backup says how many it
left out, names the protected labels left out, and each group that
pins one (`<group>: its member <mirror>@<label> is pinned at a
mirror's label the backup does not hold`): restored, that group reads
without the member, as after a dump's import, until the label is set
again.

Store files never change once written, so they are hard-linked when the
backup is on the same filesystem and copied otherwise, with their
times; a file of two names (a versioned mirror's tree file and its file
in the store) is copied once and linked under the other. A backup on the
same filesystem costs little space but is not a second copy of the data:
keep one on another disk too. The backup then checks that every file its
database names is in its stores (a garbage collection running meanwhile
could have removed some) and prints warnings: those files, keys without
a secret key file, that mirrors' trees are left out, and the versioned
mirrors' versions left out.

The job logs (`jobs/`) are in it, copied. Not in a backup: the
configuration file, TLS files, `admin-password` and mirrors' `state/`
(a sync makes it again).

To restore, stop the server and restore into an empty data directory:

```sh
systemctl stop pkgpod
mv /var/lib/pkgpod /var/lib/pkgpod.old
install -d -o pkgpod -g pkgpod -m 0750 /var/lib/pkgpod
sudo -u pkgpod pkgpod admin restore /srv/backups/pkgpod-2026-11-01
systemctl start pkgpod
```

The restore checks the result and prints what is missing. Every storage
comes back under `<data_dir>/storages/<name>`, its mark written there
from the database; move the ones that were on other disks as under
[Storages](#storages). Mirrors backed up without
`--mirrors` are synced again (`pkgpod sync <mirror>`).

A restore hard-links store files (and mirrors' trees) where it can, as a
backup does; the database and the keys are always copied, so what the
restored server writes never reaches the backup.

### Portable dumps

A backup only goes back into a pkgpod with the same database schema. To
carry the data across a schema change, write a dump:

```sh
sudo -u pkgpod pkgpod admin export /srv/backups/dump-$(date +%F)
```

It is safe while the server runs (it reads one copy of the database,
taken first), refused while a storage is offline (as a backup is), and
goes into a directory that is not there or is empty (mode 0700, its
files 0600). Rows are written by name, not by id:

- `server.json`: users with their password hashes, their recovery
  codes' hashes, security keys and accounts at sign-in integrations,
  whether each turned an authenticator app on (its seed with
  `--secrets`), teams and members (each a member or an admin of the
  team, and the sign-in integration whose group rules added it, if
  one did), grants (an admin one with whether it may destroy), sign-in
  integrations with their group rules (their secrets with
  `--secrets`), trust rules, webhooks with their secrets and
  templates, host pages, settings, listeners, badge tokens, keys; API
  tokens with `--tokens` (their hashes, which an import takes in: each
  works with its secret as before; a host token with its master
  token), but not those trust rules gave (a CI job exchanges its OIDC
  token again once its rule is made again);
- `keys/` and `rsa/`: the signing keys' files;
- `storages.json`, and per repository `repos/<name>/repo.json` (its
  settings, its `visibility` among them, its upstream generation,
  a mirror's last good sync (`synced`: its time and summary, as its
  jobs are not in a dump),
  current version, the labels on it, protected or not, the origins and
  kinds of its upstream secrets (and their values with `--secrets`),
  the highest version number given at
  each path whose newest file version was deleted, which is not given
  again; not whether its address is trusted:
  every address an import takes in is), `tree.jsonl`
  (each entry of its current tree, with when it came in, which cleanup
  rules go by), for a proxy, `cache.jsonl` (each row with the fetch
  it came from) and, when it holds any, `names.jsonl`: the package
  names it has held, which keep a group's proxies from them (each by
  its format's key, with when it was first held; a group's, those it
  kept of members that left it, with the member's name) and, when a
  files repository keeps any, `history.jsonl`: the versions of its
  files ([File versions](usage/files.md#file-versions)), whose blobs
  the dump names too;
- with `--downloads` and `--audit`, the download counts and the audit
  log (each row with its id, kind, repository id and hash: see [The
  audit log](#the-audit-log)); `DUMP.json`, written last, says what
  the dump holds.

The server keeps some secrets sealed with its key, `secrets.key` in
the data directory: users' authenticator seeds, sign-in integrations'
secrets and proxies' upstream secrets. A dump leaves the key out, and
the secrets too unless made with `--secrets`, which writes them
unsealed (in hex) for the import to seal with the new server's key:
keep such a dump as you keep the key, and remove it once the import is
checked. One that does not open (the key gone, or another's) stops an
export with `--secrets`. Without it, the import leaves each
authenticator app out (its user turns two-step sign-in on again; the
recovery codes and security keys come all the same) and takes each
sign-in integration in without its secret, and says so (below).

Left out on purpose: sessions, sign-ins and device logins under way,
jobs and their logs, versions before the
current one and labels on them (listed as warnings; a protected one
stops the export, below), a mirror's versions and labels (of one that
keeps its syncs: its tree is served again where it is, and its next
sync makes a version), uploads under way
and what formats keep of their repositories outside their versions
(OCI's record of blobs uploaded before a manifest names them; what one
keeps of a change held for review, as the galaxy import task that
tells how it ended, goes with the change), webhook
deliveries, the key secrets are sealed with (and the secrets, without
`--secrets`), and the server's own markers (that it made its default
listener, that someone logged in to the console, the day it began
counting downloads, how far its webhooks have read): the new data
makes its own, and the download counts taken in are whole from the
first day they hold. A mirror's received tree stays in its storage.

A protected label on a version before the current one, or on a
mirror's, would be lost too: the export refuses it, before it writes
anything, and names each (`protected labels on versions before the
current one or a mirror's ...: <repo>:
label <name> on version <n>`). Unprotect them (`pkgpod label unprotect
<repo> <name>`), or let them go with `--drop-protected-labels`,
which lists each as a warning (`<repo>: protected label <name> is on
version <n>, not the current one`). A protected label on the current
version comes along, protected.

`--blobs none` (the default) writes no blob: they stay in the stores,
and the import needs them (`--blobs-from` each store, as below; a
repository whose blobs it finds nowhere is not taken in, and says
`this dump holds no blobs ...`).
`--blobs link` hard-links them in (refused across filesystems, never a
silent copy) and `--blobs copy` copies them. Either way every blob the
dump names is checked to be in its storage, whole; the missing ones,
and those a check or the [scrub](#scrub) marked damaged (`marked
damaged by a check`: neither linked nor copied), are listed in
`DUMP.json` and the export exits 1.

A dump goes into a new data directory, with no database yet and no
server on it (the import holds the server's lock):

```sh
systemctl stop pkgpod
sudo -u pkgpod pkgpod admin export /srv/backups/dump
mv /var/lib/pkgpod /var/lib/pkgpod.old
install -d -o pkgpod -g pkgpod -m 0750 /var/lib/pkgpod
sudo -u pkgpod pkgpod admin import /srv/backups/dump \
    --blobs-from /var/lib/pkgpod.old/storages/main/store
sudo -u pkgpod pkgpod admin doctor
systemctl start pkgpod
```

and check the new server before clients are sent to it (the [Cutover
checklist](#cutover-checklist)).

It first reads every address of the dump again, as this pkgpod reads
addresses: each repository's address settings (a mirror's `source`, a
proxy's `upstream`, `urls`) and each webhook's URL. If it refuses one,
nothing is taken in, and the import names each it refuses
(`<repo>: setting <name>: why`, `webhook <name>: why`, quoting no
address that may hold a password): correct them in
`repos/<name>/repo.json` or `server.json` and import again into a new
data directory. The addresses taken in are a server admin's, who
imports them: each is trusted, whoever set it on the old server, and
the import prints the repositories whose source or upstream is, or
resolves only to, an address on an internal network that
`upstream_allow` does not list (`on an internal network, trusted as
imported: <repo>: <setting> <address>`). Check those before the server
serves the data.

Then it sets the storages, takes the keys in (each loaded with its
passphrase, its fingerprint checked), then the server's rows in one
transaction (each setting read again as this pkgpod reads it, as
`pkgpod settings set` would set it: a value it refuses is left out, and so
is a setting it does not know, each with a warning), then each
repository, whole or not at all, then the grants on them (one on a
repository not taken in is left out, with a warning), then the API
tokens of a dump made with `--tokens` (`<n> API token(s) taken in`):
each as it was kept, its user, name, role, entries, expiry and times,
and its hash, so that it works with its secret as before (an expired
one stays expired). An entry is read as `token create` reads it: one
it refuses, or of a repository not taken in, is dropped (`API token
<name> of <user> drops entry <entry>: why`), and a token left with
none of its entries is left out (it would name every repository of its
user), as is one of a user not in the dump and one of a kind it does
not take (a dump carries no token a trust rule gave), each with a
warning. A repository's
`"public": true` or `false`, which the development builds before the
schema baseline wrote in place of `visibility`, is taken as
`visibility` `public` or `private`, with a warning (`<repo>: setting
public false taken as visibility private`): set `internal` after the
import where everyone who logs in is to read it. The storage
`main` is the new data directory's; the others keep the dump's paths
(`--storage NAME=PATH` puts one elsewhere; one that was inside the old
data directory must be given its place), so a mirror's received tree
there is served again as it is. Such a storage is a new one of the new
server's, with an id of its own: a directory that is empty or not there
gets its mark, one that holds the old server's files keeps the old
server's mark (or none), and the new server finds it offline until
`pkgpod storage adopt <name>` (see [A storage offline](#a-storage-offline);
stop the old server first). The import ends by naming each such
storage as the server will find it, with the command
(`storage <name> (<path>) is offline: its directory holds another
storage's mark; if the files are this storage's, adopt them (pkgpod
storage adopt <name>); else set it where its files are`); it checks
what it took in there all the same. A hosted repository's blobs are kept
when its storage has them whole and not marked damaged, else taken
from the dump's `blobs/` or the `--blobs-from` stores (a copy marked
damaged there is passed by), hard-linked where they can be, otherwise
copied and hashed; one its storage has cut short or marked damaged is
written over with the good copy, and its mark dropped. Its tree becomes one new version (its summary says which
version it was), with the times its files came in; the labels on it
come along, a protected one protected, and the versions of its files
(`history.jsonl`) as they were, numbers, names and times, and the
number a deleted newest version had is not given again. Each
repository holds again
the names the old server held, from when it first held them: those of
`names.jsonl`, and those its tree has. A dump an older build made has
no `names.jsonl`: a hosted repository taken from it holds the names
its tree has, from the import on, and a name it held before and no
longer had, and those a group kept of a member that left it, are lost
(reserve the ones that matter with the group's `reserve`). The import
prints, per repository, whether its tree is the one exported, then
runs the check `admin check` runs. What it does not take in is
printed to make again: trust rules, as the `pkgpod trust create` commands
that make them, how many API tokens to make anew (of a dump made
without `--tokens`), and, of a dump made without `--secrets`, the users
who turn two-step sign-in on again, each sign-in integration whose
secret to set again, and each proxy's upstream secret as the `pkgpod
repo secret ... set` command that sets it. The audit row of the import
counts the authenticator apps and secrets taken in and those left out.

The dump's listeners replace the new data's (`--keep-listeners` keeps
the new one, on 127.0.0.1:8080). The first admin the new data made is
replaced by the old server's users, and `admin-password` removed. A
repository that cannot be taken in (a setting other than an address
this pkgpod refuses, a blob in none of the places) is left out whole
and named, and the import exits 1; edit `repos/<name>/repo.json` or
give the store, and import again into a new data directory.

Keep the old data directory until the new server is checked (the
[Cutover checklist](#cutover-checklist)): its stores still hold the
blobs of versions the dump left out, and a storage taken over in place
is collected by the new server like any other (blobs no version names,
after a day). So do not serve data an
import left repositories out of when they were on such a storage: their
blobs there would go. Fix the cause and import again into a new data
directory first. An import that stops on an error (a key whose
fingerprint is not the dump's, a row it cannot write) leaves its data
directory half made; it says so, and that directory is removed before
the next try.

## Garbage collection and checks

Every day (the first time an hour after the server starts) the server
removes old jobs, checks the audit log's hash chain and removes its
rows past `audit_days` ([The audit log](#the-audit-log)), runs the
repositories' cleanup rules, then a garbage collection: versions
that retention no longer keeps go, then the files nothing kept names;
then a [scrub](#scrub).
Retention, per hosted repository: `keep_versions` (50) versions besides
the labelled ones and the current one, and those younger than
`keep_days` (30); per mirror that keeps versions, the same settings,
`keep_versions` 0 by default (by age alone). A mirror's received tree
is never collected: only the store is ([Versioned
mirrors](#versioned-mirrors)). Files younger than a day stay, as a plan shown but not
yet applied may name them. What a format keeps of a repository for a
while (an OCI repository's record of a blob uploaded to it) goes once
its time is past.

```sh
pkgpod gc --dry-run              # what would go
pkgpod gc --grace-hours 1
sudo -u pkgpod pkgpod admin check          # every version readable, every file there,
                                           # the audit log's hash chain whole
sudo -u pkgpod pkgpod admin check --deep   # and every file's sha256
sudo -u pkgpod pkgpod admin check --deep --mirrors   # versioned mirrors' too (--mirrors only with --deep)
```

`pkgpod gc` is for server admins; the console's Server page has it
too (Storage). One collection runs at a time: one asked for while
another runs (the daily one, or another admin's) waits for it to end,
then runs; a dry run does not wait. Commits go on meanwhile.

`admin check` is safe while the server runs and exits 1 when it finds
problems. It checks the files proxies' caches name too, and names each
file damaged or missing with what it affects: the versions that name it
(the current one and the labelled ones said so) and where in them, and
the proxies' caches. Without `--deep` it reads no file through: it
finds those missing or of another size, and those a check or the
[scrub](#scrub) before it marked damaged (`is marked damaged by an
earlier check`), not others of other bytes. `--deep` reads through the
files only [versioned mirrors](#versioned-mirrors)' versions name (a
large archive's every file, which its upstream still has) only with
`--mirrors`, checking their size otherwise, and says how many it did
not read (`N of versioned mirrors by their size alone`); a file a
hosted repository names too is read either way. The daily scrub reads
its share of them all. Like
the server as it starts, it reads the storages' marks first: a storage
offline (its disk not mounted) is skipped and named (`not checked:
storage hdd (...) is offline: ...`), not every file of it missing, and
is no problem of the check's.

The server keeps the last run of each of its own tasks, however it went:
the garbage collection (daily or asked for; a dry run is none), the
[scrub](#scrub) and the audit log's check (daily, or `pkgpod cleanup`).
Each has when it ended and how long it took, its outcome (`ok`;
`problems`: the audit chain broken, files the scrub found damaged or
missing; `failed`: not run to its end), what it counted (versions, tree
objects, blobs and bytes removed; audit rows read, the first broken one,
rows pruned; the scrub's below), who ran it, and when one last went well
and last failed. The console's Server page, Status, and doctor show
each (a failure when it failed or found problems; the console's
band under its top bar says it to server admins), and `/metrics` the
collection's and the scrub's ([Monitoring](#monitoring)). A version that
cannot be read whole (a tree object gone) stops a collection before it
removes any file: it is kept `failed` with why, logged as an error and
sent to the webhooks that take `server` (once a day at most; see
[Webhooks](usage/README.md#webhooks)), and shown failed until a
collection goes well. `pkgpod admin check` names what is broken.

A proxy's cache is kept until it is evicted, by hand or for its size
limit (`max_mib`): `pkgpod cache list <repo>` lists it; `pin`, `unpin`,
`evict` and `prefetch` take paths.

### Scrub

A disk that loses a file, or gives other bytes back for it, says
nothing until a client asks for that file. The scrub looks first:
every day, after the garbage collection, it checks the stores of the
storages online.

- Every file a version or a proxy's cache names must be there, of its
  size, and not marked damaged by a check before.
- A share of them is read through for its sha256, by the sha256's
  first byte, so that in `scrub_days` days (default 30, at most 365;
  `pkgpod settings set --scrub-days <n>`) every file is read once: 1 reads
  every file every day, 0 none (presence and size are still checked).
- It reads at most 50 MiB a second, and rests while the server is busy
  (more than half of `max_requests` taken; see [Requests at
  once](#requests-at-once)). On 600 GiB of files that is some 20 GiB,
  about 7 minutes, a day.
- A storage offline is skipped, and its run says so. One whose
  directory lost its mark since the server started (a disk gone while
  it runs) is skipped and told as a problem, and nothing is done there:
  every file of it would seem missing.

A file found damaged (other bytes, another size, or marked so before)
or missing:

- that only proxies' caches name: its rows are forgotten (a pin goes
  with them); the next request fetches it again from the upstream,
  which writes the file anew. The file, marked damaged, is left to the
  next garbage collection (removed at once, it could be the good copy
  an upload of the same file put in its place meanwhile). Logged as a
  warning, with an audit row on each proxy (one a run, the first three
  paths). Nothing is left to do.
- that a version names: never moved or removed, but told. An error in
  the log (for the first twenty files), and an audit row on each
  repository (one a run, the first three files), name the file and
  every version that names it (the current one, the labelled ones and
  the twenty newest others), its labels and paths; the scrub's run is
  `problems` and a `server` event goes to webhooks (once a day).
  Proxies' cache rows that name it too are forgotten, as above.
- that nothing names any more (a version pruned meanwhile): left to
  the next garbage collection.

A file that could not be read (an I/O error, read twice) is told in
the same way, "could not be read: why", and nothing is done of it: it
is not marked, and its cache rows are kept. A read error may pass (a
disk's moment, too many files open) and says nothing of the bytes.
Look at the disk (`dmesg`, SMART), then read it again with `pkgpod
admin check --deep`. A version that retention let go while the scrub
ran, and a garbage collection removed the trees of, is skipped, not
told as one that does not read.

A file a version names is mended by giving its storage the file's
bytes again: upload the file again, or copy it back from a backup into
`store/<first two hex digits>/<sha256>` of its storage. A file found
with other bytes, or of another size, is marked so beside it
(`<sha256>.damaged`; `admin check` marks what it finds so too): the
next write of its content (an upload of the same file, a proxy's fetch
of it) replaces it though it has the right length (one stored again is
otherwise taken as there, unread) and drops the mark; so does a
promotion to a repository on another storage, copying the good one
over it. A copy put back by hand keeps the mark until a check reads it
through: after copying it back, run `pkgpod admin check --deep`, which
reads it and drops the mark, or remove the `<sha256>.damaged` beside
it. Until then every check and scrub tells it damaged, and an image's
layer marked so is not there to the registry (a HEAD or GET of it
answers `BLOB_UNKNOWN`, so `docker push` sends it again).

The scrub reads a file through once in `scrub_days` days, and finds
one of other bytes on that day; marked, it is told every day after
until it is mended. To see all that is still wrong, run `pkgpod admin
check`, which lists the files missing, of another size or marked
damaged, or `--deep`, which reads every file, or look for the marks in
each storage's store (`find /srv/pkgpod/store -name '*.damaged'`).

The last scrub is kept as its run (`runs.scrub`): files checked,
read through and their bytes, problems found (`found`) and those left
after it settled what it could (`problems`: forgetting proxies' cache
rows settles theirs), files damaged or missing and how many of them
versions name, those that could not be read (`unreadable`), cache rows
forgotten, storages offline and storages whose mark went, and seconds
rested. `/metrics` gives a server admin
how it went and the problems left ([Monitoring](#monitoring)), and
`doctor` how many are left.

## Cleanup rules

Debian, npm, Cargo, Helm and Go repositories may remove package versions
they no longer need. The settings (0: off):

- `cleanup_keep_last`: keep this many newest versions of each package;
- `cleanup_prerelease_days`: remove pre-releases added more than this
  many days ago;
- `cleanup_unused_days`: remove versions added, and last downloaded if
  ever, more than this many days ago (only once download counts have
  been kept that long);
- `cleanup_max` (50): when the daily run would remove more versions
  than this, it removes none; preview and apply such a cleanup by hand
  (`pkgpod cleanup <repo>`, then `-y`).

The newest version of each package always stays. What goes is removed
as one new version, so earlier versions keep it, and a rollback brings
it back, until retention lets them go.

```sh
pkgpod repo set ppa cleanup_keep_last=5
pkgpod cleanup ppa --plan        # the plan: what goes and why
pkgpod cleanup ppa -y            # apply it
pkgpod cleanup                   # the daily run, now (server admins): old jobs,
                                 #   the audit log checked and pruned, the rules
```

Files repositories remove old build directories instead, a whole
directory at a time: `cleanup_dirs` names the directories whose
subdirectories are builds (`master`, `nightly`), and
`cleanup_keep_last`, `cleanup_older_days` and `cleanup_max` apply to
those subdirectories. The newest build of each always stays, and so
does one a link points into, unless the link is in a build that goes
too (its own, say). See [files](usage/files.md#cleanup).

## Scheduled mirror syncs

A mirror's `schedule` setting says when it syncs, as cron: five fields
(minute, hour, day of month, month, day of week) with lists, ranges,
steps and names (`jan`, `mon`; 0 or 7 is Sunday), or `@hourly`,
`@daily` (`@midnight`), `@weekly`, `@monthly`, `@yearly`
(`@annually`). The day fields are read as Vixie cron reads them: when
both are restricted a day matches if either does, and one that starts
with `*` (`*/2` too) is not restricted, so `0 0 */2 * mon` runs on odd
days that are Mondays. A step counts from its range's start in each
month, day or hour (`*/2` in the day of month is the 1st, 3rd, ...,
31st, then the 1st). A schedule that matches no day of any year (`0 0
30 2 *`) is refused. Empty: only when asked.

```sh
pkgpod repo set debian 'schedule=0 */6 * * *'
pkgpod sync debian -w            # now, waiting and printing the log
```

Schedules are read in the server's time zone, every minute, as Vixie
cron reads them where the clock jumps. A time summer time skips runs
at the first minute after (`30 2 * * *` at 03:00), once; a schedule on
an interval (its minute or hour field starts with `*`) runs there only
if that minute matches. A time the clock goes through twice, where
summer time ends, runs the first time alone, but on an interval both
times. A minute the scheduler came late for (a stalled machine, up to
three hours) runs then, and a clock set back runs nothing again until
it is past where it was; one set more than three hours either way runs
from the minute it is set to. A mirror already syncing is not started
again, and a time that passes while the server is down is not made up
for. A mirror's status says when it syncs next, by the same rules.

All mirrors' schedules are on one page, the console's **Schedules**:
each mirror's schedule (edited in place, the next runs shown as it is
typed), its next run, its last sync and how long the last good one
took, and Sync now. Below, the syncs the schedules start in the next 24
hours, each with when it ends if it takes as long as last time, and
what it meets: a storage whose `syncs_per_storage` syncs are all
running (it waits), or its own mirror's sync before still running (it
is skipped). Staggering schedules there keeps mirrors on the same disks
from queueing behind one another. Readers see the mirrors they may
read; a mirror's admins change its schedule.

```sh
pkgpod schedule list             # every mirror: schedule, next, last sync
pkgpod schedule list --plan      # the next 24 hours, and what waits
pkgpod schedule set debian '0 3 * * *'
pkgpod schedule set debian ''    # only when asked
pkgpod schedule pause            # no scheduled sync starts (server admins)
pkgpod schedule resume
```

Pausing keeps every mirror's schedule: nothing scheduled starts until
the schedules are resumed, and syncs asked for still run. The console
shows it at the top of the Schedules page, where server admins pause
and resume (`schedules_paused` in the server settings).

At most `syncs_per_storage` syncs (default 2) run at once on one
storage; others wait, queued, and their log says so, and start in the
order they were asked (a scheduled one as the schedule asked it): a
slot freed goes to the one that has waited longest. Mirrors on the
same disks slow one another: five syncs at once on one HDD array move
less than two do. `pkgpod settings set --syncs-per-storage 0` lifts the
limit; a change applies to syncs already waiting. A queued sync can be
cancelled like a running one.

A deb mirror with an address (`urls`) writes Debian's trace files after
each sync that went well: `project/trace/<host of its first address>`,
in ftpsync's fields (the upstream's archive serial, its host name
alone), and `project/trace/_hierarchy`; mirror checkers and mirrors
that sync from this one read them, and a failed sync leaves the last
good one's ([Debian](usage/deb.md#traces)). An rsync deb mirror is
checked after its passes (the upstream's signature with a `keyring`,
the indexes, the pool files received) and runs its index pass again
at most twice while a check fails or the upstream changed meanwhile;
then it ends failed. An upstream that is updating as the sync runs
can so fail a sync now and then: the next one takes it. With `prune`
off, a dist the upstream dropped, or an index it no longer ships, is
kept and left out of the checks, with a warning in the sync's report;
such an index costs one more index pass once, then is kept without it
while unchanged (`state/<mirror>/unshipped.tsv` remembers it). Files
rsync makes hard links of others it sent count as received, and are
checked. An upstream that has none of the tree's Release files (its
`dists/` gone or emptied) fails the sync with `prune` off, the last
good trace kept, and the lag watch tells it as late (unless the
upstream still has the very trace the tree has).
The first checked sync of a large rsync mirror reads its whole index
tree once (after that, the hash cache in `state/<mirror>/` knows it).

## Jobs and their logs

Syncs, imports and the server's republishes ([signing
keys](#signing-keys)) are jobs: one at a time per repository, each with
a log.

```sh
pkgpod job list                      # recent jobs of every repository
pkgpod job list debian
pkgpod job list --state failed       # server admins: by state (active: queued
pkgpod job list --kind import        #   or running) or kind, any repository
pkgpod job show 42                    # its state, summary and log's end
pkgpod job cancel 42
```

A job ends `ok`, `failed`, `cancelled` or `stopped` (the server stopped
under it; a sync waiting for a slot on its storage is `queued`, and
so is a republish: one runs at a time on a storage). The console's job page streams its log while
it runs, and its state as it changes (a queued job starting). Server
admins have every repository's jobs on the Server page, Jobs: filtered
by repository, kind and state, a hundred a page, following those that
run; the setting below is there too. A job's start and end are also in
the server's log. Logs are kept in `<data_dir>/jobs/<id>.log`, and are
in backups. A log can be large, so the job's page, `pkgpod job` and
`GET /api/v1/jobs/<id>` show its end (`?from=` reads on from a byte);
`GET /api/v1/jobs/<id>/log` (the page links it) downloads all of it.

Ended jobs older than `jobs_days` (default 90) go with their logs in
the daily run, except each repository's newest ten; a log whose job is
gone goes too. A repository's jobs and their logs go when it is
deleted: one made again under its name starts with none (the audit log
keeps that they ran). A job's id is never given again, a removed
job's neither. A full rsync mirror's log lists every file it
moved and can be large: fewer days keep the data directory small.

```sh
pkgpod settings set --jobs-days 30   # 0: keep all
pkgpod cleanup                   # the daily run now: old jobs, the audit log
                                 #   checked and pruned, cleanup rules
```

When the server stops, it stops the running jobs and waits up to 10
seconds for them to end (a sync's rsync stops with it): they end
`stopped`, "the server stopped". A job that did not end by then is
recorded so too. One cancelled by hand (`pkgpod job cancel <id>`)
ends `cancelled` though the server stops before it ends, and is not
run again. On the next start, a job still recorded as running (the
server was killed) is marked `stopped` ("the server stopped during the
job"), and what imports and uploads left half done is removed.

Then the server runs each stopped sync (or republish) again, as a new
job by `server` whose `retry_of` names the stopped one (`pkgpod job`
says so), when it is still its repository's newest of its kind. A sync
that keeps stopping the server (it runs it out of memory, say) is not
started forever: once three runs of it have started, the stopped one
is marked failed ("the server stopped during it 3 times: not started
again"). A run that stopped as it waited for a slot never started and
does not count. A republish failed so holds its repository's: the
server's checks (as it starts, hourly, after a key change) publish it
again no more, and its log says so at each, until a republish by hand
(`pkgpod repo republish <name>`) publishes it and lets them again. An import is not run again: what it imports, and a
registry's password, are not kept; start it again by hand. The
repository's status (`ok`) and `pkgpod_mirror_sync_ok` count a stopped
sync as running, as good as the sync before it, and the status names
the job a sync runs again (`retry_of`); the console shows a stopped
sync as stopped, and its Jobs filter has stopped jobs and republishes.
`/metrics` has each repository's stopped jobs and the jobs that ran
them again (`pkgpod_jobs_stopped`, `pkgpod_jobs_retried`).

### Measuring a large sync

A sync measures what it takes, for sizing the machine before a large
mirror's first sync, or a mirror's versions turned on: its report
(`pkgpod job show <id> --json`, `GET /api/v1/jobs/<id>`) has `measure`, and
its log a `measured:` line (and a `the tree:` line after a good sync):

- `seconds` it ran, and `samples`: memory is read every five seconds;
- `rss_peak`: the most resident memory of the server's process,
  `cgroup_anon_peak` and `cgroup_file_peak`: of its cgroup's (the
  unit's, cgroup v2) anonymous memory and page cache. These are the
  whole server's while the sync ran: other jobs and requests count
  too, so measure a first sync alone;
- `children_rss_peak`: the most its own processes held together
  (rsync and the receiver it forks), read from
  `/proc/<pid>/task/<tid>/children`;
- `tree_files` and `tree_bytes`: the mirror's tree after a good sync,
  its regular files and their bytes, a file under several names (hard
  links) once, and `tree_walked`, when the tree was walked for them.
  The walk remembers 262 144 files of several names at most (about 8
  MiB); past that, the log says so, and such a file counts at each of
  its names in the tree. A [versioned mirror](#versioned-mirrors)'s
  files are linked into its store, so every one has two names: one of
  two names on the store's filesystem is taken as the tree's and the
  store's and not remembered (a rare file the tree names twice and the
  store not counts twice; with `versions_copy=true` none is so taken).
  A walk reads every directory and file's metadata, so it is done at
  most once a day, after the sync's job has ended (the job is not held
  by it: its figures are added to its report, and to the mirror's
  last good sync, when the walk ends), one at a time in the server; the
  syncs between carry the last walk's figures (the log says how old).
  The mirror status's `size` is the last good sync's.

A value that cannot be read (not Linux, cgroup v1, no
`CONFIG_PROC_CHILDREN`) is left out. For a first sync of a large
mirror: pause the schedules, let nothing else run, sync it with
`pkgpod sync <name> -w`, then read the job's `measure` and `df` for the
disk; `/metrics` shows the process and cgroup memory as it goes.

## The audit log

Every change is a row of the audit log: when, who, what and to what.
Server admins have the newest on the console's Server page and from
`GET /api/v1/audit`; a repository's writers have its own rows in its
Activity tab, and its admins from `GET /api/v1/repos/<repo>/audit`.
Rows are kept for `audit_days` (default 0: every row is kept):

```sh
pkgpod settings set --audit-days 400   # 0: keep all
```

Both API readers take the same filters and answer a page of rows,
newest first, with `next`, the `before` of the next page (null after
the last):

| Parameter | Rows |
|---|---|
| `who` | of this actor, as written (`ann`, `trust:ci`, `web (repo token)`) |
| `kind` | done to this kind of thing (`repo`, `user`, `team`, `key`, `server`, ...) |
| `repo` | of this repository (the server's reader alone) |
| `target` | whose target holds this text |
| `since`, `until` | written from, and before, a time (RFC 3339) or a day (`2026-12-14`, in UTC; `until` takes the day whole; the console's From and To are days of the server's time zone) |
| `before` | older than this row id |
| `limit` | at most this many (default 100, at most 500) |

```sh
curl -H "Authorization: Bearer $TOKEN" \
  "https://pkgpod.example.com/api/v1/audit?who=ann&since=2026-12-01&limit=500"
```

A row written for a request keeps its client address (`addr`), taken
as failed logins are counted: from `X-Forwarded-For` behind the
proxies `trusted_proxies` lists, and none while it lists none. A job's
row, a scheduled run's and a failed login's (which counts every
client's failures) have none. Only server admins see it, in
`GET /api/v1/audit`; the hash chain covers it.

The daily run then removes the older rows, oldest first up to the
first row young enough (a failed login's row has the time of its
first failure), never the newest, and adds an `audit pruned` row.

Each row's hash is chained to the row before it: the sha256 of that
row's hash and this row's fields (id, time, actor, action, kind,
target, repository id, detail), written in the transaction that adds
the row. A row changed afterwards, or one removed from between
others, no longer follows from the row before it. Rows removed from
the end leave the chain whole: the daily run keeps the newest row it
found whole (its id and hash, in the server's own state), and a later
check finds that row gone, or another in its place, unless it was
pruned since. `pkgpod admin check` checks the whole chain and names
the first row that does not hold (and exits 1); the daily run checks
it too, logs a break as an error, and prunes nothing while the chain
is broken; `/metrics` gives server admins `pkgpod_audit_chain_broken`
(1 when the last check found a break) and
`pkgpod_audit_chain_checked_timestamp_seconds`. A prune
keeps the last removed row's id and hash as where the chain starts,
so the rows kept still check; the first row ever follows 32 zero
bytes. A failed-login row counts its hour's failures as they come, so
its detail changes: its hash covers its other fields.

The chain is no signature: who may write the database may write a
whole new chain. It shows rows changed by hand (with `sqlite3`, say).
To keep the log beyond the server's reach, export it now and then
(`pkgpod admin export --audit` writes each row with its kind,
repository id and hash) and keep the copies elsewhere.

## Monitoring

What tells you how the server is doing:

- `/readyz` and `/healthz`: whether it serves, for a reverse proxy,
  systemd and scripts ([Health and readiness](#health-and-readiness));
- doctor: what is wrong, each finding with what fixes it
  ([Doctor](#doctor));
- `/metrics`: figures for Prometheus ([Metrics](#metrics));
- the webhook event `server`: the server's own alerts (a disk past a
  threshold or below them again, a scrub's problems, a failed garbage
  collection), each change at once, the same state again once a day
  at most, to a chat or push hook without Prometheus
  ([Webhooks](usage/README.md#webhooks));
- the console's Server page and the server's log ([Logs and
  Health](#logs-and-health)), the audit log ([The audit
  log](#the-audit-log)), a repository's status and its badges ([Status
  and badges](#status-and-badges)).

What the server guards by itself is under [Disk space](#disk-space),
[Requests at once](#requests-at-once) and [Scrub](#scrub).

### Metrics

`/metrics` on the management listener, in Prometheus' text format:

- `pkgpod_info{version}`, `pkgpod_start_time_seconds`;
- `pkgpod_repository_info{repo,format,kind,visibility}` (`public`,
  `internal` or `private`, a group's as it is read),
  `pkgpod_repository_packages` (packages by name, as the status API
  counts them: one package in several files is one; none of a mirror
  or a group), `pkgpod_repository_files` (its files; a mirror's, those
  its last good sync counted, where it counts them),
  `pkgpod_repository_version`,
  `pkgpod_repository_updated_timestamp_seconds`,
  `pkgpod_repository_offline` (1 while its storage, or a group's a
  member's, is offline: it answers 503);
- `pkgpod_mirror_sync_ok` (1 if the last finished sync went well),
  `pkgpod_mirror_last_success_timestamp_seconds`,
  `pkgpod_mirror_behind_seconds` (how long a deb mirror's upstream has
  been ahead of it, 0 when it is not, as the [lag
  watch](#mirror-status-and-lag) last found; a mirror it could not
  compare has none);
- `pkgpod_jobs_stopped` and `pkgpod_jobs_retried` (a repository's jobs
  kept that the server stopped under, and that ran one again);
- `pkgpod_proxy_cache_bytes`; a proxy's upstream as the server saw it
  since it started: `pkgpod_proxy_upstream_failures_total` (requests
  it failed), `pkgpod_proxy_upstream_failing_since_timestamp_seconds`
  (while it has not answered since) and
  `pkgpod_proxy_upstream_last_success_timestamp_seconds`;
- `pkgpod_served_files_total`, `pkgpod_downloads_total` (counters since
  the process started);
- to server admins, the server's own:
  - `pkgpod_storage_offline{storage}`;
  - each storage's [read cache](#read-cache) that `storage_cache`
    names, labelled `{storage}`: `pkgpod_storage_cache_up` (1 while it
    is used), `pkgpod_storage_cache_limit_bytes` (its size),
    `pkgpod_storage_cache_size_bytes`, `pkgpod_storage_cache_entries`,
    and the counters `pkgpod_storage_cache_hits_total` and
    `pkgpod_storage_cache_misses_total` (GETs of the storage's files
    answered from it, and from the storage while it was used) and
    `pkgpod_storage_cache_served_bytes_total`;
  - each filesystem that holds online storages or the data directory,
    as last read ([Disk space](#disk-space)), labelled
    `{storages,data_dir}` (the storages' names, comma-separated, and
    `true` or `false`): `pkgpod_disk_size_bytes`,
    `pkgpod_disk_free_bytes` (free to the server),
    `pkgpod_disk_used_ratio` (the whole percent the thresholds compare,
    as a ratio) and `pkgpod_disk_state{state}` (1 for `ok`, `warn` or
    `refuse`);
  - for each `listener` (`serving`, the limit the serving listeners
    share, and `management`; see [Requests at
    once](#requests-at-once)): `pkgpod_requests_in_flight`,
    `pkgpod_requests_limit` (0: none) and the counter
    `pkgpod_requests_rejected_total{reason}` (answered 503 at once:
    `limit` past the listener's limit, and on `management` also
    `per_address` past one client address's);
  - for each `task` (`gc`, `scrub`) once a run is kept: when its last
    run ended, however it went, `pkgpod_run_last_timestamp_seconds`;
    how, `pkgpod_run_outcome{outcome}` (1 for `ok`, `problems` or
    `failed`); when one last went `ok` and last `failed`,
    `pkgpod_run_last_success_timestamp_seconds` and
    `pkgpod_run_last_failure_timestamp_seconds`; and what its last run
    left wrong, `pkgpod_run_problems` (a scrub's problems left after it
    settled what it could, such as a proxy's cache rows forgotten; see
    [Scrub](#scrub); a collection finds none, it fails);
  - `pkgpod_audit_chain_broken` and
    `pkgpod_audit_chain_checked_timestamp_seconds` (once the daily run
    checked the audit log);
  - `pkgpod_config_deprecated{reason}`: settings rows going away,
    `unknown_setting` (a row this build does not know: another build's,
    not read) and `deprecated_setting` (a setting set that a later
    build drops);
  - `pkgpod_webhooks_failing`: active webhooks whose last delivery
    tried did not go;
  - `process_resident_memory_bytes`, `process_open_fds`,
    `process_max_fds`, `process_threads`, and the server's cgroup's
    memory from its `memory.stat` (cgroup v2 only):
    `pkgpod_cgroup_memory_anon_bytes` (the server's heap and its
    children's, rsync's) and `pkgpod_cgroup_memory_file_bytes` (the page
    cache charged to it).

A repository's series are there for callers who may read it: anonymous
callers see the public ones, every user the internal ones too; the
server's own only a server admin. Scrape with a token of a user who may
read the rest, for the server's own a server admin's of role admin
(`pkgpod token create prometheus --admin`):

```yaml
scrape_configs:
  - job_name: pkgpod
    authorization:
      credentials_file: /etc/prometheus/pkgpod-token
    static_configs:
      - targets: ["127.0.0.1:8090"]
```

Worth an alert: `pkgpod_disk_state{state="warn"}` or `"refuse"` at 1,
`pkgpod_storage_offline` at 1, `pkgpod_run_outcome{outcome="ok"}` at 0
or `pkgpod_run_last_success_timestamp_seconds` more than two days old,
`pkgpod_audit_chain_broken` at 1, `pkgpod_mirror_sync_ok` at 0,
`pkgpod_mirror_behind_seconds` past a day,
`pkgpod_storage_cache_up` at 0, and a rising
`pkgpod_requests_rejected_total`.

### Health and readiness

Without a login, outside the [limit of requests at
once](#requests-at-once) and kept by no cache (`no-store`):

- `/healthz` on the management listener, `/.well-known/pkgpod/healthz`
  on every serving listener (any host): 200 `{"status": "ok"}` while
  the process answers;
- `/readyz`, `/.well-known/pkgpod/readyz`: whether the server is ready
  to serve on that listener, `{"status": ..., "reasons": [...]}`.

readyz is 503, `unavailable`, while the listener it is asked on is
not ready, with one or more of these reasons: `stopping` (the server
answers the requests in flight before it stops) and `database` (its
database cannot be read, or the check took over five seconds), on
every listener; `listener_starting` (an enabled serving listener does
not listen yet) and `listener_failed` (one could not), on that serving
listener's own readyz alone, which then mostly answers no connection
at all. It is 200 otherwise: `ok`, or `degraded` while the server
serves all but some, for `listener_starting` and `listener_failed` of
another serving listener (on the management listener, of any),
`storage_offline` (a storage is offline: its repositories answer 503,
the others serve) or `disk_warn` and `disk_refuse` (a disk past
`disk_warn_percent` or `disk_refuse_percent`; see [Disk
space](#disk-space)). `read_only` is kept for a maintenance mode,
which nothing sets yet. On the
management listener a server admin (a token, or a console session)
is also told `details`, what each reason is about (the listener, the
storage and why, the disk's figures), and `requests`, the requests in
flight on each listener's limit; a token refused is answered 401,
`no-store` too. readyz never checks a password, which is slow on
purpose: Basic credentials are as none, and the serving listeners
answer every caller alike. What readyz finds (a read of the
database) is kept a second on every listener, however often it is
asked (the details too; the requests in flight are told as they
are); the server stopping is told at once. readyz says whether the
server serves, not whether all is well: what is wrong is
[doctor](#doctor)'s to say.

As it starts, the server reads the storages' marks and the disks,
recovers its jobs and starts the serving listeners, then opens the
management listener; a serving listener is `starting` until it listens
(five seconds at most while its address is in use). The management
listener's readyz is then 200, `degraded` while a serving listener
starts or could not listen; a serving listener's own readyz is 200
once it listens. A script that starts the server waits for readyz, a
refused connection meaning not yet:

```sh
systemctl start pkgpod
curl -fsS --retry 60 --retry-delay 1 --retry-connrefused http://127.0.0.1:8090/readyz
```

curl asks again after a refused connection and after a 503, a second
apart, for a minute; it prints the answer and exits 0 once the server
is ready, and fails if it still is not (`https://` when the
management listener has `tls_cert`).

The unit's start ends as the server's process starts (it has no
`Type=`). For units that are to start once pkgpod serves (ordered
`After=pkgpod.service`), make the start wait for readyz with a drop-in
(`systemctl edit pkgpod`; curl must be installed):

```ini
[Service]
ExecStartPost=-/usr/bin/curl -fsS -o /dev/null --retry 60 --retry-delay 1 --retry-connrefused http://127.0.0.1:8090/readyz
```

`systemctl start pkgpod` then returns once readyz is 200, or after the
minute. Keep the `-`: a database that does not answer keeps readyz at
503, and without it systemd takes such a start for a failure, stops
the server and, by `Restart=on-failure`, starts it again 10 seconds
later, over and over. A serving listener that cannot listen leaves
this readyz 200, `degraded`, the server running for `pkgpod listener
set`, which mends it.

A reverse proxy takes a listener out while it is not ready. Caddy
checks an upstream itself:

```
apt.example.org, npm.example.org {
	reverse_proxy 127.0.0.1:8080 {
		health_uri /.well-known/pkgpod/readyz
		health_interval 10s
	}
}

pkgpod.example.org {
	reverse_proxy 127.0.0.1:8090 {
		health_uri /healthz
		health_interval 10s
	}
}
```

While an upstream's readyz is 503 or does not answer (the server
starting or stopping, that listener not listening, the database not
answering), Caddy answers in its place, 503, and sends requests on
again once it is 200. Another serving listener not listening, a
storage offline or a disk past a threshold keeps it 200, `degraded`:
it serves, the other repositories too, and those of the storage
answer their own 503. The console's host is checked with `/healthz`
here; its `/readyz` would also take it out while the server stops or
the database does not answer, never for a serving listener, which is
mended there.

### Doctor

Doctor says what is wrong and, for each finding, the command or step
that fixes it. It fixes nothing. A finding is `ok`, `warn` (works, but
not as it should) or `fail` (broken). The command exits 1 on a failure
and 0 when there are only warnings; with `--strict`, warnings exit 1
too. `--json` prints the report: `status` (the worst level) and
`items`, each with `id` (what was checked), `of` (which one, where
there are several), `level`, `said` and `remedy`.

`pkgpod admin doctor` runs on the server's host, as the data
directory's owner (`sudo -u pkgpod pkgpod admin doctor`; `-c` names
the configuration file). The server may be stopped or running. It
checks:

- the configuration file reads;
- the data directory: there, the user's, writable, closed to others. As
  another user (root) it stops here: a database opened as root would
  leave files the server cannot write;
- whether a server runs on it (the pid in `pkgpod.lock`, read without
  taking the lock), and the limit of open files: the running server's,
  else this command's, under 65536 a warning
  (`LimitNOFILE=65536` in the unit);
- whether the kernel's clock is synchronized (adjtimex), and whether
  the first start's `admin-password` file is still there;
- the database: it opens read-only, its schema is this build's (the
  digests match; steps of this build not applied yet are a warning,
  which the start applies; another build's is moved with `admin
  export` and `admin import`), and SQLite's `quick_check`;
- each storage's mark, as a start now would find it, with
  [what to do](#a-storage-offline) of one offline (`pkgpod storage adopt`
  where the files are its own);
- each disk, by `disk_warn_percent` and `disk_refuse_percent`. On a
  pool (mergerfs) that is the pool's figure: one full branch under it
  is not seen ([Disk space](#disk-space));
- the listeners' addresses: none taking another's port, and, while the
  server is stopped, each tried (one in use by another program fails;
  below 1024 it is not tried, the unit gives the right to bind it);
- the TLS files of the management listener and of each serving
  listener load as a certificate and its key (their expiry is not
  read), the key closed to others;
- each signing key: its secret key file there and closed to others,
  and its expiry (a failure once expired, a warning within 30 days);
- each signing key, and the `keyring` of each deb mirror that does not
  sign again (apt on the clients reads it; of a re-signed mirror it
  reads the server's key), by apt's signature policy (apt 3.0 checks
  signatures with Sequoia and these cut-off dates): a version 3 key or
  signature, a self-signature made with SHA-1 or SHA-224 (from
  2026-02-01), DSA (2024-02-01) and RSA under 2048 bits fail; ECDSA on
  a Brainpool curve (refused from 2028-02-01) and RSA under 3072 bits
  (2030-02-01) are warnings until their date. Only the key's own
  signatures count, as apt reads them: it takes the newest
  self-signature of a user ID, or binding a subkey, that it accepts and
  that has not expired (an older SHA-256 one after a newer SHA-1 one),
  a key while any of its user IDs or its direct self-signatures is
  bound so, and, for a primary key that does not sign, a signing
  subkey. Which key a mirror's upstream signs with is not known, so a
  key of a mirror's keyring is told only once apt refuses all it signs
  with, and as a warning even then: the key is the upstream's, the
  server cannot mend it, and each client's apt applies its own policy
  (an older release's apt none). The server's own keys are judged by
  the key pkgpod signs with
  (the first signing subkey, else the primary key), revoked or expired
  included. Other keys'
  certifications, revocations, subkeys that do not sign, and keys
  revoked or expired are none of apt's concern. A self-signature is
  mended by new ones (`gpg --quick-set-expire <fingerprint> 1y`, and
  again with `'*'` for the subkeys, then `pkgpod key import <name> FILE
  --replace`); an algorithm only by another key ([`pkgpod key
  rotate`](#signing-keys)). A mirror's keyring is the upstream's key:
  add its new one, keeping the old only while the upstream still signs
  with it (a re-signed mirror's kept syncs were checked against the
  keyring as they were made, and stay served after a key of it goes;
  one whose Release files did not check then is checked as it is
  asked for, and answers 503 while no key of it signed them);
- each mirror's `schedule` reads (one kept from before this build's
  reading, or an import's, fails: it never syncs by it, and the server
  warns of it once as it starts);
- each hosted deb repository with `urls` where a dist's Release has
  neither an Origin nor a Label (the dist's own, else the
  repository's): a warning naming the dists, as apt ignores the
  `Snapshots:` line of their Release files (see
  [deb](usage/deb.md#snapshots)); and each re-signed
  deb mirror that keeps its syncs, with `urls`, whose upstream Release
  of a dist has neither an Origin nor a Label: a warning, as that
  dist's Release files have no `Snapshots:` line
  (see [deb](usage/deb.md#versions-of-a-mirror));
- the last garbage collection, scrub and audit check: a failure when
  the last one failed or left problems (the scrub's: how many), a
  warning when the last went more than three days ago;
- settings rows going away, or that no setting of this build names,
  and `console_url` not set (a warning).

`pkgpod doctor` runs on any host, against the server `--url` (or the
saved login) names; one it cannot reach is a failure:

- the server answers, and over https its certificate is trusted here
  (plain http to another host is a warning: passwords and tokens cross
  the network as they are);
- the CLI's version and the server's (a hand build, 0.0.0, is not
  compared: a warning);
- the token's expiry (a warning within 7 days; a token refused fails,
  and the rest is checked without it);
- the two clocks' difference, from the server's `Date`: past 30 seconds
  either way a warning, as one-time codes and tokens' times are read by
  the server's clock. Keep both synchronized with NTP
  (`timedatectl set-ntp true`, or chrony).

To a server admin, logged in with `--admin` (a token of role admin),
it adds `GET /api/v1/doctor`, the running server's checks, which
answers the same report: the same of its host and data (but the
configuration file and whether its addresses are free), and what only
it knows:

- each serving listener listening, or why it is not;
- storages offline since it started, and one online whose mark is gone
  since (a disk unmounted under it: what is written goes to the mount
  point);
- each storage's [read cache](#read-cache): used (its directory, how
  much it holds and its share of reads), or why not (a warning: the
  directory not there, on the storage's own filesystem, not writable,
  its storage not there or offline);
- jobs running for more than six hours;
- each proxy's upstream and each mirror's http(s) source asked a `HEAD`
  as their fetches would ask it, five seconds at most: one not reached
  is a warning;
- a password login that came with `X-Forwarded-For` from a peer
  `trusted_proxies` does not list (or with it unset), since the server
  started: failed logins are then counted by the proxy's address, or
  by user alone, and the management listener's places per client
  address are the proxy's, or off. Set the proxy in `trusted_proxies`;
- webhooks whose last delivery failed.

The console's Server page, Health, shows doctor's quick checks (the
disks, the storages offline, the last runs and the clock) and the
read caches, each with what fixes it, and its Run every check runs
`GET /api/v1/doctor` ([Logs and Health](#logs-and-health)).

### Cutover checklist

Before clients are sent to a server on data new to it (a move by
[dump](#portable-dumps), a [restore](#backups-and-restore)), check it
in this order, and hand the reverse proxy over (or the DNS names) only
at the end:

1. With the server stopped, take the data in: `admin import` (the old
   server stopped first) or `admin restore`. The import names each
   storage it leaves offline, with the command.
2. `sudo -u pkgpod pkgpod admin doctor`: no failure but those storages
   (`storage <name>: offline: ...`, fixed by `pkgpod storage adopt
   <name>`, which needs the server running). Mend the rest first: a
   schema of another build, `quick_check`, a key, a TLS file, a
   listener's address in use.
3. Start the server and wait for readyz:

   ```sh
   systemctl start pkgpod
   curl -fsS --retry 60 --retry-delay 1 --retry-connrefused http://127.0.0.1:8090/readyz
   ```

   It is 200: `ok`, or `degraded` with `storage_offline` for the
   storages still to adopt, or `listener_failed` for a serving
   listener that could not listen (`pkgpod listener list` says why).
   A 503 is the database: see the server's log.
4. Act as a server admin: with a token of role admin a dump made with
   `--tokens` brought (it works as before), or else, as an import of a
   dump without them takes no token in, make one on the host for a
   server admin there is, short-lived, and use it for the steps below
   (or log in with the user's password: `pkgpod login -u <user>
   --admin`; the old server's users log in with theirs):

   ```sh
   export PKGPOD_TOKEN=$(sudo -u pkgpod pkgpod admin token --user <user> --admin --expires 1d)
   ```
5. Adopt each storage taken over in place: `pkgpod storage adopt
   <name>`. readyz is then `ok`, or `degraded` for a disk past a
   threshold.
6. `pkgpod doctor`, as that admin, so that it adds the running
   server's checks: no failure. Read the warnings: an upstream not
   reached, `console_url` not set, a hand build's version.
7. Hand the reverse proxy over, then run `pkgpod doctor --url
   https://pkg.example.org` from a client: the certificate, the
   versions and the clocks as clients meet them.

An [upgrade](#upgrading) keeps the data: after it, wait for readyz and
run `pkgpod doctor` (steps 3 and 6).

### Status and badges

The status API, on the management listener:

- `GET /api/v1/status`: the version and who the caller is (anonymous
  callers too), and when the token sent stops working (`expires`): for
  checking that the server answers;
- `GET /api/v1/repos/<repo>/status` (`?package=<name>`): the current
  version, packages (by name) and files, downloads in 30 days and, for
  a mirror, its syncs; `ok` is false when a mirror's last sync failed
  or it serves no tree yet; `sync.last_ok` is its last good sync, kept
  with it (its jobs are pruned after `jobs_days`), else its tree's
  time, and `sync` is that one where no sync is listed. The metrics'
  mirror gauges and `pkgpod schedule list` say the same. `pkgpod
  status <repo> [--package <name>]` prints it.

Badges, SVG, on every serving listener:
`/.well-known/pkgpod/badges/<repo>/<kind>.svg`, kinds `status`,
`version` (`?package=`), `downloads` (in 30 days, `?package=` for one)
and `packages` (by name; a files repository's and a mirror's files,
labelled so). A public repository's are open. An internal or private
one's need its badge token (`?token=`), which grants nothing else:
`pkgpod badge show <repo>` shows it (repository admins), `pkgpod badge
create <repo>` makes one (an old one stops working), `pkgpod badge
delete <repo>` deletes it. Without it or a
right to read the repository a badge is not found (404), answered as
one of a repository that is not there and kept by no shared cache
(`private, no-cache`, `Vary: Authorization`). A repository's Badges
card in the console gives each badge's Markdown.

### Mirror status and lag

Every serving listener answers `/.well-known/pkgpod/mirrors.json` on
any host: the host's mirrors, in the fields of tunasync's status JSON
(mirror sites build their status pages from it), an array of:

| Field | What |
| --- | --- |
| `name`, `format`, `path` | The mirror, and its address on the host (`/debian/`). |
| `status` | Its last sync: `success`, `failed` (or cancelled), `syncing`, `pre-syncing` (queued, or to run again as the server starts), `none` (never synced: it serves no tree). With no sync listed (jobs are pruned after `jobs_days` and are not in a dump), `success` where it serves a tree. |
| `last_update`, `last_update_ts` | When its last good sync ended (kept with the mirror, and in a dump; for a tree adopted or taken in from an older dump, the tree's time): `2026-12-04 09:00:00 +0000`, and Unix seconds. |
| `last_started`, `last_ended` (`_ts`) | When its last sync started, and when one last ended, well or not. |
| `next_schedule` (`_ts`) | When its schedule syncs it next (null: no schedule, or schedules paused). |
| `size`, `size_bytes` | Its tree as its last good sync [measured](#measuring-a-large-sync) it: `1.2 TiB`. |
| `upstream` | Its source's host name (no path, port or user); the whole address to who may write the mirror. |
| `behind` | Seconds its upstream has been ahead of it (0: it is not), as the lag watch last found; null where not known. |
| `offline`, `is_master` | Its storage is offline (it answers 503); always true. |

Times without a value are null. It lists the mirrors with an address on
that host, or, where the caller may read none of those, the mirrors
without an address, as the host's page lists repositories; of those,
the ones the caller may read (anonymous callers: the public ones). An
anonymous answer may be kept by a shared cache but is revalidated
(`Vary: Authorization`); one with credentials is private. The host's
page shows the same mirrors in a table (see [host
pages](usage/README.md#host-pages)), and the console's Mirrors page
every mirror its viewer may read.

The lag watch asks, every hour (the first time a minute after the
start), each deb mirror with a `schedule` where its upstream stands,
as a sync fetches from it: the `Archive serial` of the upstream's
trace (`project/trace/master`, else the one its host wrote), one file
read over rsync or with a GET, compared with the trace in the mirror's
tree; without traces, each dist's Release `Date`. A mirror whose
upstream has a newer state is behind since that state was made (as it
says; else since the watch found it). Once that is longer than the
mirror's `lag_alert_hours` (default 24; 0: never told), a `mirror-lag`
webhook event (`behind`) goes to the webhooks that take it, once, and
another (`caught-up`) once it is not behind any more. While no webhook
takes it, it is not told: a webhook added later gets `behind` at the
next round. An upstream that has neither a trace nor Release files
where the mirror's tree has them (its `dists/` gone or emptied) is
ahead of it since the watch found it so, and told the same way. An
upstream that does not answer, or a mirror's tree without its trace
and Release files for a while, leaves what was found before (and
`behind` told stays told). The upstream's file is read over rsync up
to 16 MiB; a larger one is an error of the watch, as an unreadable one
is. A mirror without a schedule, synced only when asked, is not asked
about.

### Logs and Health

The server logs to standard output (the journal: `journalctl -u
pkgpod`), at the configuration's `log` level (`PKGPOD_LOG` overrides
it), in colour only on a terminal and without its own time stamps when
that output is the journal, which stamps each line. It also keeps its
newest events since it started in memory (5000 at most) for server
admins: the console's Server page, Logs (by level and text, following
new ones), `pkgpod job log` (`--level warn`, `--grep debian`, `-f` to
follow) and `GET /api/v1/logs`. A restart empties it; the journal keeps
everything. It has the server's own events (listeners, jobs started and
ended, cleanups, garbage collection, scrubs, disks past a threshold,
requests refused past the limit, errors, failed logins), not a line per
request: turn on the access log of the reverse proxy in front (Caddy
keeps none without a `log` directive).

The console's Server page (Server in its top bar) opens on Health,
drawn again every 15 seconds: how many checks need you, then every
check it tells without asking anything outside, the worst first (the
listeners, the signing keys,
syncs and imports running and failed in the last day, the errors and
warnings logged since the start, and doctor's quick checks: the free
space of each disk as last read, the storages offline, the last
garbage collection, scrub and audit check, whether the kernel's clock
is synchronized; then each read cache), each in red when broken, in
amber when it is to be looked at, with what fixes it and where; the
jobs queued, running and ended are in Activity. Its Audit log lists
the newest 200
changes (who did what); `GET /api/v1/audit` finds rows by who, kind,
repository, target and time (server admins; see The audit log).

## Download statistics

A file served whole to a GET is counted, by repository, day, package and
version (indexes are not counted). Counts are kept 365 days unless set
otherwise; 0 counts nothing.

```sh
pkgpod downloads ppa             # the last 30 days, by day and by package
pkgpod downloads ppa --days 90 --name hello
pkgpod settings set --downloads-days 730   # server admins
```

## Upgrading

The database is brought forward when the server starts. An older pkgpod
refuses data a newer one has written ("it was made by a newer pkgpod"),
so make a backup before upgrading to be able to go back. Data of a build
with another schema (a development build before the first release) is
refused too ("made by a pkgpod with another database schema"): move it
with `pkgpod admin export`, run by the build that made it, and `pkgpod
admin import` into a new data directory, as under [Portable
dumps](#portable-dumps). Upgrade when no job runs (`pkgpod job list`): a
restart interrupts them.

With the package, install the new one (`apt install
./pkgpod_<version>-1_amd64.deb`, `~` in place of a pre-release's `-`:
`pkgpod_0.1.0~rc1-1_amd64.deb`); debhelper's defaults restart the
unit.

With the bare binary, put the new one beside the old under a temporary
name and rename it over the old (a rename is atomic: the path always
holds a whole binary), then restart. Copy the client builds of the same
version the same way, or `/cli/` goes on handing out the old ones (it
reads them as they are asked for, and says their new SHA-256 at once):

```sh
install -m 0755 pkgpod_<version>_linux_x86_64 /usr/local/bin/.pkgpod.new
mv /usr/local/bin/.pkgpod.new /usr/local/bin/pkgpod
for a in x86_64 aarch64; do
  install -m 0755 pkgpod-cli_<version>_linux_$a /usr/lib/pkgpod/cli/.new
  mv /usr/lib/pkgpod/cli/.new /usr/lib/pkgpod/cli/pkgpod-linux-$a
done
systemctl restart pkgpod
```

The running server goes on with the old binary until the restart. Do not
run `pkgpod admin` in between: the new binary would bring the database
forward under the old server (`admin doctor` only reads, and says
whether the new build takes the data).

Then wait for readyz and run `pkgpod doctor`, as steps 3 and 6 of the
[Cutover checklist](#cutover-checklist) do.

## Moving existing repositories in

An import takes a repository in as one version of a hosted repository.

```sh
pkgpod repo create ppa
pkgpod import ppa https://old.example.org/debian/ --dists bookworm,trixie \
  --keyring old-archive.asc -w
```

- Debian: the archive root and the dists (`--dists`); `--components`,
  `--architectures`; `--keyring` checks the upstream's signature;
  `--no-sources` leaves out source packages; `--replace` replaces
  package files of the same name with other content.
- Files: `rsync://`, `host::module` or an HTTP(S) directory listing;
  `--path` (where the tree goes), `--exclude` (rsync-like patterns).
- OCI: a registry and `--image name[:tag]` or `name@sha256:...`;
  `--platform`; `--username` (the password on standard input).

A Debian dist the repository does not have yet is made as the
source's Release has it: its Suite, Codename, Description, Origin and
Label (the job's summary names the Origin and Label it took); a dist
it has keeps its own. On a cutover keep the Origin, Label, Suite and
Codename the clients saw: apt refuses a Release whose Origin or Label
changed, from none to one too, so every client set up before would
need `apt-get update --allow-releaseinfo-change` once.

An http(s) source, or an OCI import's registry, takes no user or
password in its address: the source is shown in the job's log and
summary and in the version's, which every reader of the repository
sees. One that holds them is refused before any job is made, without
echoing it.

From a directory on the server (`/srv/apt/` or `file:///srv/apt/`), for
server admins only, Debian and files repositories:

```sh
pkgpod import ppa /srv/apt/ --dists bookworm --keyring old-archive.asc -w
pkgpod repo create downloads --format files
pkgpod import downloads /srv/downloads/ -w
```

A Debian archive is read through the mirror engine, which checks the
signature and every file against its index; a files tree is read where
it is, with the excludes, symbolic links left out and times kept. The
directory is not changed. The server's user must be able to read it, and
under the unit's `PrivateTmp` the server's `/tmp` is not the shell's.

A mirror can take over a tree that is already on the server instead of
fetching it all again. A mirror's tree is `<storage>/trees/<repo>`,
laid out as its source is at the top (a Debian archive's `dists/` and
`pool/`). Move the tree there (a rename, on the same filesystem), give
it to the server's user, then make the mirror and sync it:

```sh
install -d -o pkgpod -g pkgpod -m 0750 /srv/pkgpod
pkgpod storage set big /srv/pkgpod      # empty: its mark is written
install -d -o pkgpod -g pkgpod -m 0750 /srv/pkgpod/trees
mv /srv/mirror/debian /srv/pkgpod/trees/debian
chown -R pkgpod:pkgpod /srv/pkgpod/trees/debian
pkgpod repo create debian -k mirror --storage big \
  -s source=https://deb.example.org/debian/ -s dists=bookworm,trixie \
  -s "keyring=$(cat archive-keyring.asc)"
pkgpod sync debian -w
```

A Debian mirror over HTTP keeps the files that are there with the size
and hash the indexes give, and fetches the rest; rsync and files mirrors
compare what is there with the upstream. With `prune` off (the default),
files the indexes no longer list are reported, not deleted. Deleting a
mirror keeps its tree unless `pkgpod repo delete --remove-tree` is
given.

## Troubleshooting

**A listener's address is in use.** A serving listener that cannot
listen shows as `failed: listening on <addr>: ...; another program has
that address` in `pkgpod listener list` and the console; the server
tries for five seconds first, and shows it as `starting` meanwhile.
Choose another address with `pkgpod listener set`, or stop the other
program (`ss -ltnp` shows which). When the management
listener cannot listen, the server exits with the same message and says
to change `listen` in the configuration file.

**A storage cannot be written.** `storage set` says `<path>: the server
cannot write there: Permission denied`, and jobs fail with the path and
the same error. The directory must belong to the server's user.
Under the unit, `/usr`, `/boot` and `/etc` are read-only and `/tmp` is
private: put storages elsewhere (`/srv`, `/var/lib`). Files made by a
`pkgpod admin` command run as root are root's: run those commands as the
server's user.

**A repository answers 503, "the repository's storage is offline".**
Its storage's directory did not hold the storage's mark as the server
started: a disk not mounted, or mounted elsewhere. `pkgpod storage
list` says why; mount the disk and restart the server, or, for files
that are the storage's, `pkgpod storage adopt <name>` ([A storage
offline](#a-storage-offline)).

**Uploads are answered 507, "the disk of ... is N% full".** That
storage's disk, or the data directory's, is at or past
`disk_refuse_percent`: it takes no new bytes until it is below again
([Disk space](#disk-space)); `pkgpod storage list` shows how full each
is. A 507 in the server's fixed words instead ("insufficient storage",
"the server has no room for the upload") is a disk that filled before
a reading saw it, or a full branch of a pool (mergerfs).

**Requests are answered 503, "the server is busy".** More came at once
than `max_requests` takes ([Requests at once](#requests-at-once)), and
`Retry-After: 1` asks the client to try again. `/metrics` shows how
many are in flight and how many were refused; raise the limit if the
machine has room (`pkgpod settings set --max-requests 512`), or find the
clients that ask that much at once. The console and the API have their
own limit, and stay open meanwhile.

**readyz answers 503.** Its `reasons` say why, and a server admin is
told `details` on the management listener ([Health and
readiness](#health-and-readiness)): `database`, the server's log
(`pkgpod job log --level error`, or the journal); `listener_starting` or
`listener_failed`, on that serving listener's own readyz (`degraded`
on the others and the management listener), `pkgpod listener list`
(as above).

**A Debian mirror's sync fails with files gone upstream.** An upstream
whose indexes list pool files it answers 404 or 410 for makes the sync
fail: "N file(s) gone upstream: the job's page can allow them". The
job's page in the console lists them and, for the repository's admins,
offers to allow them: they are added to the mirror's Missing files
allowed (`ignore_missing`) and the mirror syncs again. With the CLI,
`pkgpod repo set <mirror> ignore_missing=<path>,<path>` sets the whole
list: name the files allowed before too.

**A pull through an OCI proxy fails with EOF, or a download through a
files proxy ends early.** A blob (or a file) the proxy does not keep
yet is sent to the client as it comes from the upstream. When the
upstream's answer breaks off (or a blob turns out not of its digest),
the client's answer is cut too, nothing is kept, and the next request
fetches it again; the server logs a warning each time, `<proxy>: GET
<path> from <upstream>: the answer ended after N of M bytes: <why>`
(an OCI proxy's path is `<image>/blobs/<digest>`; a range's reads `GET
<path> (bytes A-B)`), where `why` names where the bytes came from (a
registry's CDN, after its redirect) and the error. `... the client left
after N of M bytes` (info) is the client, or a proxy between it and
the server (Caddy, Cloudflare), closing the connection: look there.
That line is logged at most once a minute for each proxy; the next one
says how many clients left meanwhile (`(N more not logged since the
last)`). So with neither line, the server sent that answer whole, or
its client left less than a minute after another client of that proxy
whose leaving was logged. A blob is sent whole once it is all there and
of its digest, before it is stored, so a slow disk or database does not
keep the client waiting for its last bytes; where it then cannot be
stored, an error names the proxy and the path, and the next pull
fetches it again.

**A download ends early.** An answer of a file the server keeps (a
hosted repository's file, a proxy's kept file, a registry's blob) or of
a mirror's file, from its storage or from the [read
cache](#read-cache), that ends before its end is logged. `GET <path>:
the answer ended after N of M bytes: reading <file>: <error>`, or `...
<file> ended short of it`, is a warning, each time: the disk failing,
or a file changed under the server (a kept file's copy in the read
cache is dropped then: `; the copy is dropped`, and the next read is
the storage's; a mirror's copy that fails or no longer has its size is
dropped as well). `GET <path>: the client left after N of M bytes`
(info, at most one a minute for each storage, or each mirror for a
mirror's files, with how many more were not logged) is the client, or
a proxy between it and the server, closing the connection. With
neither line, the server sent the answer whole.

**Badges do not load.** The badges card shows the images from the
repository's first address, or, without one, from the host the console
was reached at with the first serving listener's port. When that does
not reach a serving listener from the reader's browser, the card says
so. Give the repository an address that does (Settings, Addresses), or
make the proxy pass `/.well-known/pkgpod/badges/` at the host's root.
The same address is in How to install.

**A request is answered "internal error".** What failed on the server
(a file it could not write, the database, a task that panicked) may
name its files, so a client is told only "internal error" (500), or
"insufficient storage" (507) when a disk or a quota is full, in a
format's answer, a badge's or a console form's alike; the server's log
has what failed, with its path. An upload's body it could not keep is
told "the server could not store the upload" (500) or "the server has
no room for the upload" (507), and logged as `storing an upload: ...`.
An API error's `id` is in its log line ([API errors](#api-errors)).

**A login is answered 429.** More than ten wrong passwords in a row
locked the user's password logins for 15 minutes: from that client
where `trusted_proxies` is set, else from every address ([Behind a
reverse proxy](#behind-a-reverse-proxy)). The answer's `Retry-After`
says how long is left, and the log has `logins locked for 15 minutes:
user "<user>" from <address>`. More than ten wrong second-step codes
lock the user's code step the same way, from every address (the log
names the user `<user>#2fa`). Tokens still work. `sudo -u pkgpod
pkgpod admin unlock <user>` lifts it at once, the running server
too.

**A server admin's command says `server admins only` (403).** The token
a plain `pkgpod login -u` saves writes at most, a server admin's too, and
so does a repository admin's for its settings and grants: log in with
`pkgpod login -u <user> --admin`. A token from before a move to new data
is refused (401) when the dump was made without `--tokens` (`admin
import` takes in only the tokens a dump carries), or the entries it had
were all dropped, or it is of an older shape (it fails its checksum).
Log in again, or make it anew (on the host without the password: `pkgpod
admin token`).

**More detail.** `PKGPOD_LOG=pkgpod=debug` in the unit's environment
(`systemctl edit pkgpod`) logs more.

## Security notes

- The management listener serves the console's login and takes tokens:
  keep it on loopback (the default) or an internal network, or behind a
  proxy with TLS.
- Repositories are private unless their `visibility` says `public` or
  `internal`. Reading a private one needs a user's password or a token
  (HTTP Basic, or `Authorization: Bearer`) and a grant; an internal one
  is read by every user who logs in, a token only if it names the
  repository or none. Set it with `pkgpod repo set <repo>
  visibility=internal` (or the console's Settings tab); `pkgpod repo
  show <repo>` says it, a group's as it is read too.
- Server admins may do everything: users and teams, listeners, storages,
  keys, server settings, making and deleting repositories, garbage
  collection, and reading directories on the server's disk (imports, a
  mirror's source). They do it with a console session, a password, or a
  token of role admin (`pkgpod login -u <user> --admin`, `pkgpod token
  create --admin`); a server admin's write token writes, as anyone's
  does. Others get a role per repository from grants to them or their
  teams: `read`, `write` (upload, sync, import, cleanup) or `admin` (its
  settings, grants and badge token), which they use the same ways. A
  grant on `*` covers every repository and is given by server admins.

  ```sh
  pkgpod grant set ppa team:build write
  pkgpod user set <user> --admin true
  ```

- A team's admins manage its members: they add users there are, take
  members out and make them admins of the team or members again (`pkgpod
  team add|remove [--admin]`, the console's Teams), with a password,
  a session or a token of role admin naming no repository. Server admins
  make and delete teams, name a new team's first admin (`pkgpod team
  create <team> --admin <user>`) and alone take a team's last admin away. A team
  admin makes no user and gives the team no right; it reads what the
  team reaches (`pkgpod team show <team>`). Each change is an audit row
  (`team member`: `+dev`, `-dev`, `+dev admin`, `dev admin`, `dev
  member`).

- A token acts for its user, limited to the repositories it names (all
  if none) and to its role: read (the default), write, or admin, which
  any user may ask for (`--admin`). On a repository it does the least of
  its role and its user's: a repository's admin changes its settings and
  grants with a token of role admin, not with one that writes, and only
  a server admin's of role admin naming no repository acts as a server
  admin. Made a server admin, a user loses its tokens of role admin that
  name no repository (made as a repository admin's, they would act as a
  server admin's, which nobody chose): `pkgpod user set --admin true`
  says how many went, and the user makes a new one (`pkgpod login -u
  <user> --admin`). No longer a server admin, its tokens stay and act as
  it now may. A token is printed once. Give CI and clients tokens
  limited to what they need:

  ```sh
  pkgpod token create ci-ppa --repos ppa --write --expires 90d
  pkgpod token create apt --repos ppa,tools
  ```

  `--expires` takes whole days, 1 to 36500 (left out, the token never
  expires), and `--repos` only repositories the user may read: another
  name is answered 404, as one that is not there. A login token
  (`pkgpod login`) lasts 90 days.
- A `--repos` entry may name a repository by a path prefix,
  `<repo>:<prefix>/`, for a job that writes one part of a files
  repository only:

  ```sh
  pkgpod token create images --repos 'storage:monthly/,storage:status/' --write
  ```

  The token reads all of `storage` (as its role and its user allow)
  and writes it only under `monthly/` and `status/`: an upload or a
  PUT whose path, or the link it asks for (`link=`), is there; an
  operation (`move`, `link`, and the like), `pkgpod rm` or a plan
  applied with it that changes only paths there. Anywhere else it is
  refused, 403 `this token may write only under storage:monthly/,
  storage:status/, not at <path>`, a PUT and a raw upload before their
  body is read; so is a change that is not of paths (a rollback, a
  label, a setting). `monthly2/` is not under `monthly/`. A
  repository of another format named by a prefix is read, never
  written. Named whole as well (`storage,storage:monthly/`), the
  repository is written anywhere. A token makes tokens of its own
  entries or narrower ones (`storage:monthly/acme/`), never wider;
  `pkgpod repo show storage --json` says where it writes
  (`writes_under`). The prefix is kept with one `/` at its end
  (`storage:/monthly` is `storage:monthly/`).
- A password change ends the user's console sessions; set by a server
  admin (`pkgpod user set --password`, `pkgpod admin reset-password`) it
  deletes the user's tokens too unless `--keep-tokens`, changed by the
  user only when asked (`pkgpod user passwd --revoke-tokens`).
- A password works with Basic on the API and the serving listeners only
  for an account that has no second step and is not a directory's:
  everyone else's programs use tokens ([What works
  where](usage/sign-in.md#what-works-where)). Who must have a second
  step (`two_factor`), the services people sign in with, and the ways
  back in from the server's machine are in [Sign-in](#sign-in). What
  cannot be undone needs, through a token, one made for it
  ([Delete for good](usage/sign-in.md#delete-for-good)).

- A token (an API token, a login's, a trust rule's) is `pkgpod_`
  followed by 36 letters and digits: 30 random ones (base62, about 178
  bits), then the CRC32 of those 30 in 6 base62 characters
  (`0-9A-Za-z`, most significant first, `0` filled). A secret scanner
  recognises one by the pattern `pkgpod_[0-9A-Za-z]{36}` and checks its
  last six characters offline; the server refuses a token that fails
  the check (a typo) before it reads the database, as a failed login.
- Password logins (the console's, and a password in HTTP Basic on the
  API and the serving listeners) are counted when they fail, by user
  and client address: from the third wrong one in a row the answer
  waits a second, doubling up to 8; after more than ten that user's
  password logins from that address are locked for 15 minutes, answered
  429 with `Retry-After`, the right password too. A name that is no
  user's gets the same answers; names no user may have (with `#`, a
  space, ...) share one count. A success clears the count; tokens are
  never counted or locked, so a user's CI and clients with tokens go on
  working. The client address is the peer's, or behind a proxy that
  `trusted_proxies` lists the one it passes in `X-Forwarded-For` (see
  Behind a reverse proxy), an IPv6 one by its /64 (one host is often
  given a /64 whole); without that setting the count and the lock are
  the user's from every address, and one client locks the user out for
  everyone. The counts are kept in memory, at most 16384: past that,
  those of names that are no user's go first, so a flood of made up
  names does not wipe a user's count. A lock is in the audit log
  (`login lock`) and kept across a restart; `pkgpod admin unlock
  <user>` on the server's machine, or a server admin's `DELETE
  /api/v1/users/<user>/locks`, lifts it.
- Wrong second-step codes (an authenticator app's or a recovery code)
  are counted the same way, apart from passwords, and also for the user
  from every address: more than ten in a row lock that user's code
  step for 15 minutes, from wherever it is asked, the right code too.
  A code has a million values, so a budget per client address would
  let a guesser with many addresses (an IPv6 /48 has 65,536 /64s) try
  enough of them; only someone who has the password reaches the step,
  so only they can lock it. The user's count is kept apart from the
  others and never pushed out by them; the lock is a `login_locks` row
  (`<user>#2fa`, every address), lifted as a password's.
- A badge token shows an internal or private repository's badges and
  nothing else.
- On the API and the serving listeners, writes a browser sends from
  another site (an `Origin` that is not the host, or `Sec-Fetch-Site:
  cross-site`) are refused.
- The data directory is closed to others (0750; the server and
  `pkgpod admin` write with umask 0027; keys and `admin-password` are
  0600). Backups hold the secret keys and their passphrases: keep them as
  closed.
