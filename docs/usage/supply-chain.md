# Supply chain

What stands between an upload and the clients that install it: the
checks an upload goes through before it is published, what a
repository's admins do after (hide, quarantine, redact), how long a
proxy waits before it serves a new upstream version, who may publish a
package name, who may replace a file, and the tools to find out why a
version is not served, to hand one file to someone without an account,
and to give a machine a token that reads one repository.

Repositories, versions, tokens and rights are the same for every
format: see [the common part](README.md). On this page `js` is a hosted
npm repository, `npm-proxy` an npm proxy, `ppa` a hosted Debian
repository and `docs` a hosted files repository, served at
`https://pkg.example.org/<name>/`; the console and the API are at
`https://pkg.example.org:8090`. Which format does what is in
[Formats](#formats) at the end.

## Checks before publishing

An upload to a hosted repository (a client's push, `pkgpod upload`, a
`PUT`, the API's upload, a hotfix of uploaded files) is checked before
it is published when the repository has checks: `scan_secrets` on, or
hooks named in `hooks_before`. Each check gives a verdict, and of
several the heaviest holds:

| Verdict | What happens |
| --- | --- |
| `pass` | Published. |
| `warn` | Published; the warning is kept with the version's checks (under `gate`), shown to the repository's admins (`GET /api/v1/repos/<repo>/versions`). |
| `quarantine` | Held for review: not published until a repository admin releases it ([Held uploads](#held-uploads)). |
| `reject` | Refused, the client told `rejected by the checks: <hook> refused it: <reason>` (the reason the hook gave, where it gave one) or `<hook> failed` (409 for a plain upload; a client's protocol answers it as it answers a refusal). |

The checks run with no lock held, so a slow hook keeps nothing else of
the repository waiting; an upload whose checks pass while another is
published is put on the repository as it is then, and moves its tags
as an upload made then would.

The settings are the repository's admins' to see and change:

| Setting | Default | Meaning |
| --- | --- | --- |
| `scan_secrets` | true | Look through the upload's files, and the packages and archives in them, for credentials. |
| `scan_verdict` | `quarantine` | What a credential found does: `warn`, `quarantine` or `reject`. |
| `hooks_before` | none | Server hooks (`pkgpod hook list`) that check each upload, all at once. |
| `hooks_on_failure` | `reject` | What a hook that fails (runs past its time, crashes, answers nothing it can read) counts as: `pass` or `reject`. |
| `held_days` | 14 | Days a held upload waits for a release (1 to 365); then it is rejected. |

```sh
pkgpod repo set js scan_verdict=reject hooks_before=lint
```

### The secret scanner

The built-in scanner opens deb, RPM, Alpine, tar, zip, wheel, gem,
crate and conda packages and the layers of OCI images (the files of one
upload together within 1 GiB unpacked, 100 000 entries and 32 MiB a
file, each image layer within those on its own, and all within 600
seconds; past any of them it warns rather than reading on) and looks
for pkgpod tokens, the tokens of common code hosts, package
registries, chat and cloud services by their shapes (checking their
checksums where they have one), private keys, and the secrets in
`.npmrc`, `.pypirc` and `.netrc` files. What it finds is named by the
file, the line, the rule and the first 4 characters of the value,
never the whole value. A zip is found by its first bytes or by the end
of its central directory (a jar with a launch script in front, the
script read too); one whose content it cannot read (a damaged one, an
encrypted member, a compression method it does not read) counts as a
finding does, `scan_verdict`, and is named.

### Hooks

Server admins keep the hooks; a repository names those it runs.

```sh
pkgpod hook create lint --timeout 30 --command /usr/local/bin/lint --strict
pkgpod hook create scan --http https://scan.example.org/hook --secret-file scan.key
pkgpod hook test lint
pkgpod hook list
```

A hook is given the upload as JSON: `event` (`upload`), `repo`,
`format`, `actor`, and `files`, each with its `path`, the package
`name` and `version` it is of (empty where the format tells none),
`sha256`, `size`, `read_path` (where a command on the server reads it)
and, for an HTTP hook, `url` (a signed address that downloads it while
the hook may run). A command runs with no shell, from a new empty
directory, with `PATH` and `LANG` alone in its environment, the JSON
on its standard input; an HTTP hook gets it in a POST signed as a
webhook is (`X-Pkgpod-Signature-256` with the hook's secret). Its time
is 1 to 600 seconds (60 unless set). The signed addresses are the
server's `console_url` (`pkgpod settings set --console-url`): without one
an HTTP hook is not added or tested, and one run fails, saying so.

It answers with JSON, `{"result": "warn", "message": "...",
"findings": [...], "notes": [...]}`, `result` being one of the
verdicts above: all a command writes to stdout or, exiting with 0, its
last line. A command may answer by its exit code instead (0 passes, 1
rejects); exiting with 1 it rejects whatever its JSON says, which
gives only the reason, findings and notes. Anything else is a failure,
counted as `hooks_on_failure` says. A client whose upload a hook
refused is told which hook, and the first line of the `message` it
gave, or that it failed; what a command wrote, an HTTP hook's answer
and why a hook failed are for admins (the held change, the audit log).
`pkgpod hook test` runs one on a made-up upload and prints all it
said.

An OCI push by tag is checked as the image the tag names: its
manifest, an index's children, and their configs and layers. A
manifest pushed by its digest alone (an index's child, a signature or
an SBOM) is checked as itself, with its config and layers; the push of
its index, a day at most later, does not read that child again, and
one held for review holds the index with it.

### Held uploads

A quarantined upload becomes a held change with an id. The client is
answered as its protocol allows (below): where the answer has room
for a text, with the line

```
held for review: <why>; id <n>; /r/<repo>/held/<n>
```

and, where an answer has headers, the id in `X-Pkgpod-Held`. The
console path in it is where a repository admin reviews the change.

Repository admins list held changes, look at one (what it brings, who
uploaded it, what each check said and found, its files, which they may
download), and release or reject it:

```sh
pkgpod held list js
pkgpod held show js 7
pkgpod held release js 7
pkgpod held reject js 8 --reason "holds a deploy key"
```

The API has the same at `/api/v1/repos/<repo>/held`, `/held/<id>`,
`/held/<id>/files/<path>`, and `POST /held/<id>/release` and
`/held/<id>/reject` (`{"reason": "..."}` or no body). A release
publishes the change as it was uploaded, its checks not run again (one
written through a group is guarded by the group again); a tag moved
meanwhile stays where it is. A reject drops it, its reason kept in the
audit log. A change neither released nor rejected within `held_days`
is rejected by `pkgpod`, the reason `expired after N days`. Webhooks
are told `held`, `released` and `rejected`
([Webhooks](README.md#webhooks)).

Client by client:

| Client | A held upload |
| --- | --- |
| `npm publish` | 202, npm's JSON with `held` and the line in `message`; npm takes it as published, and `npm install` does not find the version until it is released. |
| `twine upload` | 202, the line as text; pip does not find the version until it is released. |
| `cargo publish` | 202, the line among the warnings cargo prints; cargo then waits for the crate in the index, which comes once it is released (a rejected one never does). |
| `docker push`, `helm push` (OCI) | 201 as for any push, the id in `X-Pkgpod-Held`, so the push ends well. The tag does not move until the release: a pull by the tag gets what it named before (404 for a new tag), and a pull by the digest of a manifest only held changes name is refused (403) to whoever may not write the repository. |
| `ansible-galaxy collection publish` | 202 with an import task, which ends at once with the line as a warning. After a release the task says `completed`; after a reject `failed`, with `error.code` `rejected` and, to the uploader and the repository's admins, who rejected it and why (to anyone else that it was rejected); one past `held_days` fails as rejected, `expired after N days`. |
| `dart pub publish` | The upload goes on as the protocol has it; the line is the message at its end. |
| `swift package-registry publish` | 202 with the line, and `Location` naming the review page. |
| `gem push`, `dotnet nuget push`, `conan upload`, helm's ChartMuseum API | 202, the line as text. |
| `pkgpod upload`, a `PUT`, the API's upload (deb, RPM, Maven, files and the rest) | 202, the line as text (the API's JSON has `held` and `message`); `pkgpod upload` prints it. |

## After publishing

A hosted repository's `hooks_after` names hooks told of each new
version once it is published, retried when they fail; what they note
is kept with the version's checks under `hooks`, beside what the
checks before publishing said (`gate`), for the repository's admins
([Hooks after publish](README.md#hooks-after-publish)).

## States and redaction

A repository's admins take a package version, or a file, out of what
a hosted repository or a proxy serves, without deleting anything.

A package version's **state** is one of:

| State | What clients see |
| --- | --- |
| `available` | Everything (the default). |
| `hidden` | Left out of the indexes clients pick versions from; its files are downloaded still by their addresses, as a yanked version's are. |
| `quarantined` | Left out of the indexes, and its files refused (403, with the reason in the body and in `X-Pkgpod-Why`) in every version kept (`@<n>/`, labels, share links, exports), with the files served beside them (a wheel's `.metadata`, a NuGet `.nuspec`, a source package's tarballs, a Maven artifact's jar, its checksums and its `.asc` signature, a Terraform provider version's `SHA256SUMS` and its signature). |

```sh
pkgpod state set js hello@1.0.0 quarantined --reason "a bad build"
pkgpod state list js
pkgpod state set js hello@1.0.0 available
```

`pkgpod state list` lists the versions not available. A hosted repository is published again at each change, its
indexes made without the versions not available; the formats whose
indexes are made per request read the states as they answer. Which
formats leave versions out of their indexes, and which only refuse a
quarantined version's files, is in [Formats](#formats). A proxy's
states name a package as its format's clients do (a PyPI project by
its normalized name).

A **redacted** file (a package that holds a secret, say) answers 410
Gone, with why, at every address of the repository: the current
version, older ones (`@<n>/`), labels and groups that read it, and so
do the files served beside it that hold what it holds or are made from
it (a wheel's `.metadata`; a Maven file's checksums and its `.asc`
signature, with the signature's own checksums). Its admins still
download it to look at it, and serve it again, with those, when it is
fixed or was a false alarm; a file beside it that was redacted on its
own stays redacted until it is served again itself:

```sh
pkgpod redaction create ppa pool/main/h/hello/hello_1.0_amd64.deb --reason "holds a key"
pkgpod redaction list ppa
pkgpod redaction delete ppa pool/main/h/hello/hello_1.0_amd64.deb
```

A file is named by its path in the current version (or a proxy's
cache) or by `sha256:<hex>`, of a file any version kept holds (an OCI
layer only an older manifest names, as `pkgpod repo scan` gives it).
The list of redactions (`pkgpod --json redactions`) says with each
the file it was redacted with (`with`; null: on its own). The API has
`/api/v1/repos/<repo>/states` (`GET`, `PUT`) and
`/api/v1/repos/<repo>/redactions` (`GET`, `POST`; `DELETE
/redactions/<sha256>`; `GET /redactions/<sha256>/file` for the
admins' download). Each change is audited and told to webhooks
(`state`, `redacted`, `unredacted`), and a dump carries them.

## Cooldown on proxies

A proxy can hold back what its upstream published recently, so a
malicious release caught within days is never installed:

| Setting | Default | Meaning |
| --- | --- | --- |
| `cooldown_days` | 0 (none) | A version is served only this many days after it was published upstream: indexes leave it out, and its files are refused (403, saying when it opens). |
| `cooldown_exempt` | none | Names it does not hold back (a `*` at the end matches the rest): your own packages, published upstream. |

```sh
pkgpod repo set npm-proxy cooldown_days=7 cooldown_exempt=@acme/*
```

It applies to npm, PyPI, Cargo, Go and Maven proxies. A version's time
is the upstream's publish time where its metadata gives one, else
when the proxy first saw the version; the versions of a name the proxy
saw in its first answer for it count as old. Go's times are its
authors', so they count in that first answer alone: a Go version seen
later is held from when the proxy first saw it, whatever its `.info`
says. A PyPI file is held by its own upload time too: one added to an
old release is left out of the project's page and refused while it is
new. Where the proxy cannot read or record what it saw (a database
error), what the cooldown might hold back is answered 503, never
served. A repository admin opens one early by making it available
(audited):

```sh
pkgpod state set npm-proxy left-pad@1.3.0 available
```

## Package names

Package names are kept by npm, PyPI, Cargo, Go, Maven and OCI
repositories. A hosted repository's names are guarded against a
public package of the same name coming in through a proxy of its
format:

- `protect_names` (on by default): a name uploaded here, or claimed,
  is not fetched by proxies of the format (404, `X-Pkgpod-Why:
  published here`) unless a proxy's `include` names it exactly; and a
  first upload of a name such a proxy already fetched upstream is
  refused until the name is claimed (a package is fetched once a
  proxy served one of its files: a version a lock file pins too, its
  index read or not, as a Maven jar, a Go module's `.mod` or `.zip`,
  or an OCI manifest pulled by its digest).
- `pkgpod name claim REPO NAME` claims a name before its first
  upload; `pkgpod name release REPO NAME` lets one with no version
  left go, for proxies to fetch again, once no version the repository
  keeps (`keep_versions`, `keep_days`, a label) has it either (`POST
  /api/v1/repos/<repo>/names/claim` with `{"name": ...}`, `DELETE
  /api/v1/repos/<repo>/names/<name>`; a package named `claim` is
  released at the same path).
- `publish_rules` give the first publish of a new name to the
  repository's admins: `[{"pattern": "acme-*", "role": "admin"}]` (a
  `*` at the end matches the rest). Once a name has a version, whoever
  may write publishes the next ones. The setting is a JSON list, set in
  the console's settings, with `pkgpod repo set` (a value that is a
  JSON list or object is sent as one: `publish_rules=[]` clears it) or
  through the API:

```sh
curl -u alice -X PATCH https://pkg.example.org:8090/api/v1/repos/js \
  -H 'Content-Type: application/json' \
  -d '{"settings": {"publish_rules": [{"pattern": "acme-*", "role": "admin"}]}}'
```

A repository of a format without package names refuses `publish_rules`
set to anything but an empty list; rules it has from before (an
import) are left as they are, a change of its other settings saved,
and `pkgpod repo show` and `repo set` warn that they do nothing until
they are cleared, in the console, with `pkgpod repo set <repo>
publish_rules=[]` or with `{"settings": {"publish_rules": []}}`
through the API. A group keeps the names its
hosted members hold from its proxies too ([Names a group
keeps](README.md#names-a-group-keeps)).

## Replacing a file

Where a format lets an upload put other content at a package
version's file (a Debian package rebuilt with the same version, a
Maven release file), the hosted repository's `replace` says who may:
`never`, `admin` (an admin of the repository) or `write` (whoever may
write to it). A refused replacement is answered 409, saying who may.
Where the format's uploads ask for a replacement (deb's upload
parameter `replace`), they still have to. The formats that have it
are in [Formats](#formats). An import (`pkgpod import`) is judged as
the one who started it, as an upload is, by `replace` and
`publish_rules` alike; an `admin import` of a dump puts back what was
and is not.

## Immutable tags

An OCI repository's `immutable_tags` (`v*`, `1.*`, or `team/app:1.*`
for one image's) are not moved or deleted once pushed, by an admin
either: a push, a delete or a promote that would is refused (409). A
cleanup keeps them and says so; a rollback or an import by an admin of
the repository may move them, and its summary names the tags moved (a
writer's rollback that would is refused, a writer's import fails,
naming them). An `admin import` of a dump puts back what was.

## Why a version is not served

`pkgpod explain` says in one place why a repository does not serve a
package's versions, or serves them in part, with the words a client
refused would be told:

```sh
pkgpod explain npm-proxy left-pad@1.3.0
pkgpod explain js acme-tool
```

For each version (or the one asked): its state, a proxy's cooldown, its
redacted files, the held changes that would add it. Of the name: a
proxy's refusal of a name published here, a name its `include` or
`exclude` leaves out (404: the proxy never asks its upstream for it),
a hosted repository's claim, `publish_rules`, and a name a proxy
fetched upstream first. Through a group: which member answers for the
name, as the group would pick it, and that member's reasons. Who set a
state and when, a cooldown's times and the held changes are told to
the repository's admins only. Nothing is written and no upstream is
asked. The API is `GET
/api/v1/repos/<repo>/explain?name=<name>&version=<version>`; each
reason has a `kind` and a sentence (`says`).

## Share links

A repository's writers make a link that downloads one file without a
login, until it expires (an hour to 30 days, 7 days unless told) and,
if given, at most so many times:

```sh
pkgpod share create docs manual/install.pdf --expires 2d --uses 5 --note "for acme"
pkgpod share list docs
pkgpod share delete docs 3
```

`share create` prints the link's address once; only its hash is kept.
The file is a path of the current version, read when the link is
used (whatever file is there then), or `@<n>/<path>` of version n, of a
hosted repository or a mirror that keeps its syncs as versions. Where
a format serves a file at a client's path other than its own, that
path is taken too and kept as the file's: npm's
`hello/-/hello-1.0.0.tgz`, Cargo's
`api/v1/crates/<name>/<version>/download`, NuGet's
`v3-flatcontainer/<id>/<version>/<id>.<version>.nupkg`, Composer's
`files/<vendor>/<package>/<file>`, Pub's
`packages/<name>/versions/<version>.tar.gz`, Galaxy's
`download/<namespace>-<name>-<version>.tar.gz`. For the others, give
the path `pkgpod ls --served` shows.

The link (`https://pkg.example.org:8090/share/<token>`, on the
management listener beside the console; for a repository with an
address of its own, `https://<its host>/.well-known/pkgpod/share/<token>`,
which the serving listener answers for that host, a path no file of a
repository at the host's root is at) answers the whole file as an
attachment kept by no cache, under the name the format's clients
download it by (npm's `hello-1.0.0.tgz`, Cargo's
`<name>-<version>.crate`, NuGet's `<id>.<version>.nupkg`, Swift's
`<name>-<version>.zip`, a files repository's download name), and
404 once it expired, was used up or revoked, or the path holds no
file. What the repository withholds is withheld there too: 410 for a
redacted file, 403 for a quarantined version's. A use is counted only
for a download answered. Making and revoking a link are audited (kind
`share`) and shown in the repository's Activity. The API is
`/api/v1/repos/<repo>/share` (`POST`, `GET`) and `/share/<id>`
(`DELETE`).

## Repository tokens

A repository token belongs to no user and reads one repository alone:
for a machine that only downloads from it, such as a build farm. Its
admins make, list and revoke them:

```sh
pkgpod repo token create docs build-farm --expires 30d
pkgpod repo token list docs
pkgpod repo token delete docs 2
```

The token is printed once. It reads that repository and nothing more:
not a group the repository is a member of (make one for each member),
never a write, and no grant counts for it. It acts as `<name> (repo
token)` in the audit log, lasts no longer than the token that made it,
and is revoked when the repository is deleted; `admin export --tokens`
carries it. The API is `/api/v1/repos/<repo>/tokens` (`POST`, `GET`)
and `/tokens/<id>` (`DELETE`).

## Scanning what is already there

The checks before publishing see new uploads only. `pkgpod repo scan
REPO` reads every file of every version a hosted repository keeps for
secrets, as the scanner reads an upload (an OCI image's configs and
layers too, each named by its sha256 in the commands), changes nothing,
and ends its log with the `pkgpod redaction create` commands for what it found,
for a repository admin to run after a look
([Jobs: syncs and imports](README.md#jobs-syncs-and-imports)):

```sh
pkgpod repo scan ppa --wait
```

## Formats

The format pages have no table of what each format does here; this is
it. Every hosted repository has the checks before publishing, held
uploads, states, redaction, `explain`, share links and repository
tokens; the columns are what differs.

| Format | Hidden and quarantined versions | Proxy cooldown | Package names | `replace` (default) |
| --- | --- | --- | --- | --- |
| `deb` | left out of the indexes | - | - | `admin` |
| `rpm` | left out of the indexes | - | - | `admin` |
| `apk` | left out of the indexes | - | - | `admin` |
| `arch` | left out of the indexes | - | - | `admin` |
| `ipk` | files refused only | - | - | - |
| `files` | files refused only | - | - | `write` |
| `oci` | files refused only | - | yes; `immutable_tags` | - |
| `helm` | left out of the indexes | - | - | `admin` |
| `conda` | files refused only | - | - | - |
| `cran` | files refused only | - | - | - |
| `pypi` | left out of the indexes | yes | yes | - |
| `npm` | left out of the indexes | yes | yes | - |
| `cargo` | left out of the indexes | yes | yes | - |
| `go` | left out of the indexes | yes | yes | - |
| `maven` | left out of the indexes | yes | yes | `admin` |
| `gems` | left out of the indexes | - | - | - |
| `nuget` | left out of the indexes | - | - | - |
| `composer` | files refused only | - | - | - |
| `pub` | files refused only | - | - | - |
| `terraform` | files refused only | - | - | - |
| `galaxy` | files refused only | - | - | - |
| `conan` | files refused only | - | - | - |
| `swift` | files refused only | - | - | - |

"Files refused only": the indexes list a hidden or quarantined version
still, and a quarantined version's files are refused (403). An OCI
tag's quarantine refuses its whole image, by tag and by digest: its
platform manifests, config and layers, in a hosted repository and in a
proxy that keeps them, except a blob a tag not quarantined reaches too.
A redaction applies to every hosted repository and proxy.
Package names are what `protect_names`, `pkgpod name` and
`publish_rules` work on.
