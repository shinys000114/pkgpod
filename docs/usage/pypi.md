# PyPI

A PyPI repository is a package index for pip: the simple API (PEP 503),
as HTML or as JSON by the `Accept` header (PEP 691), with each wheel's
metadata beside it (PEP 658), `Requires-Python` and yanked releases
(PEP 592). Packages are uploaded as twine sends them. Project names are
normalized (`Foo.Bar_baz` is `foo-bar-baz`); a page asked for by
another spelling redirects to the normalized one, at a proxy too
(before its upstream is asked), and a name that is nothing normalized
(`-`) is not found. A page has an ETag, a proxy's project page too:
an `If-None-Match` that names it (pip's revalidation) is answered 304,
through a group too.

`Accept` chooses the form of a page, a hosted one, a proxy's project
page and a group's alike. A page is JSON
(`application/vnd.pypi.simple.v1+json`) when `Accept` gives JSON a
q-value above 0 and above the HTML's (`text/html`; PEP 691's
`application/vnd.pypi.simple.v1+html` too, by a range other than
`*/*`), or the same by a range at least as specific that is not `*/*`;
else it is HTML, as for a request without `Accept`. The HTML is sent
as `text/html`, or as `application/vnd.pypi.simple.v1+html` to a
client that asks for that name; PEP 691's `latest` names get the v1
forms. Every line of `Accept` is read, and its media ranges and
q-values as RFC 9110 has them: types and `q` case-insensitive, each
form weighed by the most specific range that matches it, and a range
whose `q` is not a q-value (0 to 1, three decimals at most) left out.
Parameters after a range's `q` are not the range's: they are read as
RFC 7231's `accept-ext` (which RFC 9110 dropped), and ignored.

Repositories, versions, labels, tokens and rights are the same for every
format: see [the common part](README.md). On this page the repository
is `py`, served at `https://pkg.example.org/py/`, and `<token>` is a
pkgpod token (`pkgpod token create`).

## Kinds

| Kind | What it is |
|------|------------|
| `hosted` | Wheels and source distributions you upload; every change is a version. |
| `proxy` | A cache of another index (pypi.org unless told otherwise): files fetched when first asked for, then kept. |
| `group` | One index reading other PyPI repositories in order. |

## Settings

Hosted repositories have the common settings only:

| Setting | Default | |
|---------|---------|-|
| `description` | empty | What the repository is for. |
| `urls` | none | Addresses it is served at (`https://host/path/`); without one, `/<name>/` on every serving listener. |
| `visibility` | `private` | Who may read it without a grant: `public` (anyone), `internal` (every user who logs in), `private`. |
| `keep_versions` | `50` | Versions kept besides labelled ones and the current one. |
| `keep_days` | `30` | Versions younger than this many days are kept too. |

Proxies and groups: see [Proxy of PyPI](#proxy-of-pypi) and
[Groups](#groups).

## Creating a repository

In the console: **New repository**, then **Python (PyPI)**, a name, and
under **More settings** the addresses and its visibility.

With the CLI:

```sh
pkgpod repo create py --format pypi -s urls=https://pkg.example.org/py/
pkgpod token create ci --repos py --write      # for uploads
pkgpod token create pip --repos py             # read only, for installs
```

## Publishing

### twine

twine uploads to the repository's address (its `legacy/` below it is
taken too), with `__token__` as the user name and a token with write
rights as the password:

```sh
python3 -m build
twine upload --repository-url https://pkg.example.org/py/ -u __token__ -p <token> dist/*
```

Or in `~/.pypirc`:

```ini
[distutils]
index-servers = team

[team]
repository = https://pkg.example.org/py/
username = __token__
password = <token>
```

```sh
twine upload -r team dist/*
```

A file name is published once: the same file again changes nothing,
another file of the same name is refused ("already exists").

### pkgpod upload

```sh
pkgpod upload py dist/*
```

Several files in one command make one version.

### The API

The upload API is on the management listener (where the console is, here
`https://pkg.example.org:8090`), not on the repository's address. The
file goes as the body, its name in `filename`:

```sh
curl -H "Authorization: Bearer <token>" --data-binary @dist/hello-1.0-py3-none-any.whl \
  "https://pkg.example.org:8090/api/v1/repos/py/upload?filename=hello-1.0-py3-none-any.whl"
```

## Operations

| Operation | Parameters | What it does |
|-----------|------------|--------------|
| `yank` | `project`, `version`, `reason` | Yanks a release: pip skips it unless it is asked for exactly (`==`). The reason is what pip shows. |
| `unyank` | `project`, `version` | Takes a yank back. |
| `remove` | `project`, `version` | Removes a release's files; an empty `version` removes the whole project. |

```sh
pkgpod op py yank project=foo-bar-baz version=1.1 "reason=broken on Windows"
pkgpod op py unyank project=foo-bar-baz version=1.1 -y
pkgpod op py remove project=foo-bar-baz version=1.0 -y
```

`pkgpod op` shows the plan and asks; `-y` applies it at once. Through
the API, the parameters go as a JSON object, and `?apply=1` applies:

```sh
curl -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"project": "foo-bar-baz", "version": "1.1", "reason": "broken"}' \
  "https://pkg.example.org:8090/api/v1/repos/py/ops/yank?apply=1"
```

In the console, the repository's **Upload & change** tab has the same
operations.

## Installing

The index is at `<address>simple/`. A private repository wants the
token in the URL, with `__token__` as the user name:

```sh
pip install --index-url https://__token__:<token>@pkg.example.org/py/simple/ <project>
```

A public one needs none:

```sh
pip install --index-url https://pkg.example.org/py/simple/ <project>
```

`pip.conf` (`~/.config/pip/pip.conf`, or `/etc/pip.conf`):

```ini
[global]
index-url = https://__token__:<token>@pkg.example.org/py/simple/
```

With `--index-url` pip reads this index only. For packages from pypi.org
as well, add `--extra-index-url https://pypi.org/simple/`, or better,
put the repository and a proxy of pypi.org in a group (below) and use
the group's index alone: with two indexes pip takes a name from
whichever has the newest version.

A labelled version is an index of its own:

```sh
pip install --index-url https://__token__:<token>@pkg.example.org/py/@release-1/simple/ <project>
```

## Proxy of PyPI

A proxy fetches a project's page and files from its upstream when they
are first asked for, and keeps them. Pages are asked for again when
older than `metadata_minutes`; while the upstream cannot be reached, the
page kept is served. Files are checked against the hashes the page
gives.

| Setting | Default | |
|---------|---------|-|
| `upstream` | `https://pypi.org/simple/` | The index it fetches from: its simple API's URL. |
| `description`, `urls`, `visibility` | | As for hosted repositories. |
| `metadata_minutes` | `30` | How long a project's page is used before it is asked for again. |
| `fallbacks` | none | Indexes a file whose sha256 is known comes from, in order, where the upstream fails (see [Proxies](README.md#proxies)). |
| `max_mib` | `0` | Files kept at most, in MiB (0: no limit); the least recently used unpinned ones go first. |
| `include` | none | Names only asked for upstream, where it has any (a `*` at the end matches the rest): an index asked for a vendor's projects alone, `acme-*`. |
| `exclude` | none | Names never asked for upstream (a `*` at the end matches the rest): your own projects' names. It wins over `include`. Both read a name as PEP 503 does, so `Acme_Tools` and `acme-tools` are one. |

```sh
pkgpod repo create pypi-public --format pypi -k proxy -s urls=https://pkg.example.org/pypi-public/
pip install --index-url https://__token__:<token>@pkg.example.org/pypi-public/simple/ <project>
```

Another index works as upstream too (`-s
upstream=https://other.example.invalid/simple/`). A proxy takes no
uploads and has no versions or labels. Its **Cache** tab in the console,
or `pkgpod cache`, lists what it keeps, and pins, unpins, evicts or
fetches ahead of time; paths are as the proxy serves them:

```sh
pkgpod cache list pypi-public files/<project>/
pkgpod cache pin pypi-public files/<project>/<file>
pkgpod cache prefetch pypi-public simple/<project>/
```

## Groups

A group reads its hosted members first, then its proxies, each in the
order it lists them (a list with a proxy first is refused). For each
project, the first member that has it answers alone: a later member's
versions of the same name are not added, so a hosted repository before a
proxy of pypi.org keeps your names from being taken by public ones. A
project a hosted member has held, or the group reserves, never comes
from the proxy unless the group releases it, and one it blocks from no
member, each read by its PEP 503 name ([Groups](README.md#groups) has
the rule). The project list at `simple/` names each project once, less
what the group blocks, and its page is the first member's that has it.
The list is the group's own, HTML or JSON as
`Accept` weighs them, as a hosted index's (it says `Vary: Accept`), with
an ETag of what it sends: an `If-None-Match` that names it (pip's
revalidation) is answered 304.

| Setting | Default | |
|---------|---------|-|
| `members` | none | PyPI repositories it reads, hosted ones before proxies; `<name>@<label>` reads a hosted one as of its label (see [Pinning a member at a label](README.md#pinning-a-member-at-a-label)). |
| `deploy` | none | Its first member, hosted, that `twine upload` through the group goes to. |
| `reserve`, `block`, `release` | none | Names kept from its proxies (`acme-*`), answered by none, and given back to them (see [Names a group keeps](README.md#names-a-group-keeps)). |
| `description`, `urls`, `visibility` | | As for hosted repositories. |

```sh
pkgpod repo create pypi-all --format pypi -k group -s members=py,pypi-public \
  -s urls=https://pkg.example.org/pypi-all/
pkgpod token create pip --repos pypi-all
pip install --index-url https://__token__:<token>@pkg.example.org/pypi-all/simple/ <project>
```

The group is the one index: pip is given no `--extra-index-url`, so it
takes no name from anywhere else. A token for the group reads its
members through it. Uploads go to a member, or through the group to
its deploy member, with your own rights on it (a token that names
both):

```sh
pkgpod repo set pypi-all deploy=py
pkgpod token create ci --repos pypi-all,py --write
twine upload --repository-url https://pkg.example.org/pypi-all/ -u __token__ -p <token> dist/*
```

An upload there takes no project name the group has from another
member (one pypi.org has, kept by its proxy) unless the group reserves
or releases it: twine shows the 400 and its reason. Without a deploy
member the group refuses uploads (405).

## Example

```sh
# The repository and its tokens.
pkgpod repo create py --format pypi -s urls=https://pkg.example.org/py/
W=$(pkgpod token create ci --repos py --write)
R=$(pkgpod token create pip --repos py)

# Build and upload.
python3 -m build
twine upload --repository-url https://pkg.example.org/py/ -u __token__ -p "$W" dist/*

# A snapshot, then a bad release yanked.
pkgpod label set py release-1
twine upload --repository-url https://pkg.example.org/py/ -u __token__ -p "$W" dist/hello-1.1*
pkgpod op py yank project=hello version=1.1 reason=broken -y

# Install: the newest that is not yanked, and the snapshot.
pip install --index-url "https://__token__:$R@pkg.example.org/py/simple/" hello
pip install --index-url "https://__token__:$R@pkg.example.org/py/@release-1/simple/" hello
```
