# OCI registries (`oci`)

Container images and other OCI artifacts, served as a registry speaking
the distribution spec (`/v2/`: push, pull, tags, referrers) for docker,
podman, oras, helm and the like. Format id `oci`; kinds **hosted**,
**group** and **proxy**. Imports copy chosen images from another
registry into a hosted repository.

See [Using pkgpod](README.md) for what is common to every format.

Every manifest pushed is a version of the repository, so labels,
`pkgpod diff` and `pkgpod rollback` work on images as on packages.
There are no snapshot addresses (`@<label>/`): image names cannot carry
them. A repository serves a blob only when one of its manifests
references it or it was uploaded (or mounted) to it in the last day,
as long as garbage collection keeps a blob nothing names: push the
manifest within the day, or upload its blobs again. A blob uploaded
that no manifest names yet is served only to who may write the
repository (a reader gets 404): it is not published, nor checked. An upload the
server could not record is answered 500 (`UNKNOWN`; 507 when its disk
is full), not 201, and the blob is not served. An upload in progress is kept in the server's
memory for a day, for the repository it began in: a restart, or the
repository's deletion (one made again under its name does not know
it), loses it, and the client starts it again.

Caches in front (a CDN) may keep what is named by its content for a
year: blobs and manifests asked for by digest are sent `Cache-Control:
public, max-age=31536000, immutable`. What a tag names is asked again
each time (`no-cache`), with the manifest's digest as its ETag: an
`If-None-Match` that names it is answered 304, by a hosted repository,
a proxy and a group alike, and a HEAD has the GET's headers. A
repository that is not public, a group with such a member, and every
request with credentials get them `private` with `Vary: Authorization`
(see [Repositories](README.md#repositories)). A manifest deleted, or a
repository made private, may still be handed out by a cache that kept
its blobs: purge them there too.

## Addresses

Registries are reached at `/v2/` of a host. An image name is split
from the right, and the repository is the one whose address is the
longest prefix of the name:

- Without `urls`, a repository is named by the first part of the image
  name: the repository `img` at `pkg.example.org` holds
  `pkg.example.org/img/app:1.0`.
- `urls=https://registry.example.org/` gives it a host of its own: the
  whole name is the image's (`registry.example.org/app:1.0`).
- `urls=https://registry.example.org/team/` gives it a path that starts
  the image names (`registry.example.org/team/app:1.0`); the path must
  be image name components (lowercase).

Where `/v2/` is the registry's and no other address covers the path, a
name no repository holds is answered as a private repository is to
who may not read it, so that the two are not told apart: an anonymous
client is asked to log in (401), one that logged in is told
`NAME_UNKNOWN` (404). On a host whose root is another format's
repository, such a name goes to that repository instead.

Over plain http, docker needs the host in `insecure-registries`.

## Settings

Hosted repositories have the [common
settings](README.md#common-settings) and `immutable_tags`: tags that
are not moved or deleted once pushed, changed or promoted, by an admin
either (409; `v*` matches every tag starting with `v`, `team/app:1.*`
one image's). A cleanup keeps them, saying so in its summary; a
rollback or an import by an admin of the repository may move them,
its summary naming the tags moved (a writer's rollback that would is
refused, 409; a writer's import fails, naming them).
Groups have `members`, `reserve`,
`block` and `release` (no `deploy`: see [Groups](#groups)); proxies
`upstream` (default `docker.io`), `fallbacks`, `metadata_minutes`,
`max_mib`, `include` and `exclude`, whose names are image names
(`library/*`, `team/app`).

## Creating a repository

In the console (server admins): New repository, OCI images. With the
CLI:

```sh
pkgpod repo create img --format oci
pkgpod repo create registry --format oci -s urls=https://registry.example.org/ -s visibility=public
```

## Pushing

Images are pushed with an OCI client; `pkgpod upload` takes none. As
How to install gives it for `img` at `pkg.example.org`:

```sh
echo <token> | docker login pkg.example.org -u token --password-stdin
docker tag app:1.0 pkg.example.org/img/app:1.0
docker push pkg.example.org/img/app:1.0
docker pull pkg.example.org/img/app:1.0
```

A private repository needs the login to pull as well; a public one
needs it only to push. The token must be a write token to push.

Helm charts go into an OCI repository with helm's own commands:

```sh
helm registry login pkg.example.org -u token -p <token>
helm push web-0.1.0.tgz oci://pkg.example.org/img
helm pull oci://pkg.example.org/img/web --version 0.1.0
```

Where the repository checks uploads (`hooks_before`, `scan_secrets`),
a push by tag is checked as the image the tag names: its manifest, an
index's children, and their configs and layers, each a file of the
first manifest that names it (`app/_manifests/sha256:<hex>!sha256:<hex>`,
as findings name them, followed by the file in the layer). The secret
scanner reads each layer within the limits of a file uploaded alone;
one it does not read whole, a foreign layer (kept elsewhere) and an
encrypted one are warned of. A manifest pushed by its digest alone (as
docker pushes an index's children before the index, or oras and cosign
a signature or an SBOM of an image) is checked the same way, as itself
with its config and layers, since it is pulled by its digest (or
listed as a referrer) once it is taken. Under an index's push, a
child the checks let through (or warned of) at its own push by its
digest, within a day, is not read again with its config and layers;
one pushed while the repository checked nothing is. A push the checks
hold for review is answered
as a push is (201, the held change's id in `X-Pkgpod-Held`), so docker
and helm end well, and again if pushed again meanwhile. Each push is
held on its own: a child held by its digest is taken into the push of
its index, which is held with it, for what was found in it. Its tag does
not move until a repository admin releases it: a pull by the tag gets
what the tag named before (or 404 for a new tag), and one by the digest
of a manifest only held changes name is refused (403, `held for
review` and the id; a HEAD answers 404) to whoever may not write the
repository; a writer gets it (helm reads back by its digest what it
pushed, to tag it). The referrers list is the same: a signature or an
SBOM held for review is listed to a writer alone. Rejected, or past
its `held_days`, what it alone brought
(its manifests, a child pushed by its digest before it, their configs
and layers) is answered 404 by its digest to everyone, as if it was
never pushed, until it is pushed again; a config or a layer that an
image a tag names shares is served. Nor are its manifests listed as
referrers, nor the referrers of one of them. The manifests are left to
`prune` and garbage collection.

## Operations

| Operation | Parameters | What |
| --- | --- | --- |
| `untag` | `image`, `tag` | Remove a tag (the manifest stays until pruned). |
| `prune` | `image` | Remove manifests no tag reaches (through indexes, or as their subject's referrers); empty `image`: all. |

```sh
pkgpod op img untag image=app tag=1.0-rc1 -y
pkgpod op img prune image=app -y
pkgpod rollback img 12 -y                 # the tags as they were in version 12
pkgpod promote img released app -y        # an image, with its tags, into another repository
```

## Imports

An import copies chosen images of another registry into a hosted
repository, as one version: an image index as it was with its
children, or with `--platform` only those platforms (one platform: its
manifest is the image).

```sh
pkgpod import img https://registry.example.org --image team/app:1.0 --wait
pkgpod import img https://registry.example.org --image team/app@sha256:<digest> \
  --platform linux/amd64,linux/arm64/v8 --path mirrored --wait
echo <password> | pkgpod import img https://registry.example.org --image team/app:1.0 --username ci --wait
```

The source is a registry (`https://host`, or `docker.io`), whose path
is put before the image names there and not here
(`https://registry.example.org/team` and `--image app:1.0`: `team/app`
there, `app` here; on Docker Hub a single name is under `library/`
there and here); `--image` takes `name[:tag]` or `name@sha256:...`
(several, comma-separated; a digest of another algorithm is refused);
`--path` is put before the image names here (`mirrored/team/app`);
`--username` asks for the password on standard input (not kept). In
the console: Upload & change, Import. A manifest is read up to 4 MiB
and a blob up to 16 GiB, as a push takes them: an image with a larger
one fails. A cancelled import stops at once, in the middle of a layer
too.

## Proxies

A proxy fetches images from an upstream registry when they are first
pulled and keeps them. `upstream` is a registry's base URL, or a host
as docker names it (`docker.io`, the default); a path after the host
is put before the image names (`https://registry.example.org/team`:
`team/<image>` there).

```sh
pkgpod repo create hub --format oci -k proxy -s upstream=docker.io -s visibility=public
docker pull pkg.example.org/hub/library/alpine:3.20
pkgpod cache list hub                          # what is kept
pkgpod cache pin hub library/alpine/manifests/3.20
pkgpod repo set hub max_mib=20480
```

Tags are asked for again when older than `metadata_minutes`; while
the upstream is not there, what a tag named is served (an upstream
that does not answer is waited for 5 seconds, and then not asked again
for what is kept for a minute). A pinned tag keeps its manifests and
layers over the size limit (those it names when it is pinned); an
unpin lets go only what no other pinned tag reaches, so a config or a
layer that images share stays while one of them is pinned. A pinned
tag the upstream no longer has stays, and is served as it was. Nothing
is pushed to a proxy.

A proxy reads each answer of its registry as one of three: what was
asked is there (served), it is not there (a 404), or the registry
could not be asked (a 502, unless what a tag named is kept). Groups go
by the same three ([Groups](#groups)).

What the upstream does not have is not there: a 404 (`MANIFEST_UNKNOWN`
or `BLOB_UNKNOWN`). The upstream says so with a 404 or 410, an error
code that says the name, manifest or blob is unknown, or, to a proxy
that holds no credentials, a 401 or 403 that says `DENIED` or
`UNAUTHORIZED` (as anonymous Docker Hub answers for a repository it
does not have). That a tag is not there is kept like what a tag names,
and is still a 404 while the upstream cannot be asked (docker asks
such tags as it pulls). An upstream that could not be asked (not
there, not in time, a server error, 429, a refusal of credentials) is
the proxy's 502, `UNKNOWN` for a manifest and `BLOB_UNKNOWN` for a
blob, `the proxy's upstream could not be asked`, unless a tag's
manifest is kept; it names no registry address (the server's log has
it and why). What the proxy fetched but could not store is the
server's failure: 500, or 507 when its disk is full. A reference that
is neither a tag nor a `sha256:` digest is answered 400 and never sent
upstream. A manifest is read up to 4 MiB, a blob (a layer) up to
16 GiB, as a push takes them, and the token a registry hands out (an
import's too) from a reply of up to 64 KiB: what is larger is read no
further, and is a failure (502).

Requests for the same manifest or blob share one fetch, which goes on
when they leave. A layer not kept yet is sent to the client as it
arrives, while it is kept; a HEAD of one asks the upstream for its
HEAD alone, and keeps nothing.

A proxy of a private registry logs in with its upstream secret, for
the registry's origin (see [Repositories](README.md#repositories)):

```sh
pkgpod repo secret set ghcr basic --user ci       # asks for the password or token
```

A Bearer secret is sent to the registry. A Basic one is sent to the
registry where it asks for Basic, and to the token realm its 401 names
only where that realm is of the registry's own registrable domain, by
the public suffix list (Docker Hub's `auth.docker.io` for
`registry-1.docker.io`, ghcr.io's own), and never from an https
registry to an http realm. A realm elsewhere (nvcr.io's
`authn.nvidia.com`) is asked for an anonymous token: public images
pull, private ones do not. A proxy's tokens are kept for its upstream
and secret as they are: a new upstream or a new secret starts with
none. They are kept for the 256 image names asked last; another is
asked for a token again. To a proxy that holds a secret, a 401 or 403
is a refusal of its credentials (502), not that the image is not
there.

## Groups

A group reads its hosted members first, then its proxies, each in the
order it lists them (a list with a proxy first is refused): for each
image, the first member that has it answers. A proxy as the last member
gives one address for your own images and the upstream's. A proxy whose
upstream does not have the image goes on to the next member. One whose
upstream could not be asked ends the search for a tag with its 502, as a
later member's image of the same name is not served instead. A digest (a
manifest by digest, a blob) is the same wherever it is found: the next
member is asked where a proxy failed or a member does not have it, and
the group answers 502 only when no member has it and a proxy failed.
An image a hosted member has, or has had, is the group's own: a digest
of it that the hosted members lack is their 404, and no proxy is asked
for it, nor for an image the group reserves (`reserve`, `team/*`),
unless it releases it (`release`); one it blocks (`block`) no member
answers, `NAME_UNKNOWN` (see [Names a group keeps](README.md#names-a-group-keeps)).
A proxy member is asked only for the images its `include` takes and its
`exclude` leaves. An OCI group pins no member at a label (`img@stable`
is refused, 400): the registry reads each member's current version.

```sh
pkgpod repo create all --format oci -k group -s members=img,hub -s visibility=public
docker pull pkg.example.org/all/app:1.0                 # from img
docker pull pkg.example.org/all/library/alpine:3.20     # through hub
```

The group is as open as its least open member (see
[Repositories](README.md#repositories)): with `img` private, docker
logs in to pull through `all` (401 otherwise), with a token for the
group, which reads every member; with `img` internal, any user's
login pulls through it.

Nothing is pushed to a group: push to a member. An OCI group has no
deploy member: docker skips a layer the registry says it has, and
through a group another member may answer for it, which the push to
the deploy member would then lack.

## Example

```sh
pkgpod repo create img --format oci
pkgpod token create ci --repos img --write
echo <token> | docker login pkg.example.org -u token --password-stdin
docker push pkg.example.org/img/app:1.0
pkgpod label set img app-1.0
docker push pkg.example.org/img/app:1.0          # pushed again, other content
pkgpod rollback img app-1.0 -y                   # app:1.0 as it was
docker pull pkg.example.org/img/app:1.0
```
