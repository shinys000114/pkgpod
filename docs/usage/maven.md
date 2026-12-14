# Maven

A Maven repository holds artifacts in Maven's layout
(`<group path>/<artifact>/<version>/<file>`) for `mvn deploy` and the
builds that depend on them, Gradle's too. Releases and SNAPSHOTs are
kept; `maven-metadata.xml` (the artifact's, a SNAPSHOT's, and a group's
plugin prefixes) and the `.md5`, `.sha1`, `.sha256` and `.sha512` files
are made here.

Repositories, versions, labels, tokens and rights are the same for every
format: see [the common part](README.md). On this page the repository
is `mvn`, served at `https://pkg.example.org/mvn/`, and `<token>` is a
pkgpod token (`pkgpod token create`).

## Kinds

| Kind | What it is |
|------|------------|
| `hosted` | Artifacts you deploy; every change is a version. |
| `proxy` | A cache of another Maven repository (Maven Central unless told otherwise): artifacts fetched when first asked for, then kept. |
| `group` | One repository reading other Maven repositories in order. |

## Settings

Hosted repositories:

| Setting | Default | |
|---------|---------|-|
| `description` | empty | What the repository is for. |
| `urls` | none | Addresses it is served at (`https://host/path/`); without one, `/<name>/` on every serving listener. |
| `visibility` | `private` | Who may read it without a grant: `public` (anyone), `internal` (every user who logs in), `private`. |
| `keep_versions` | `50` | Versions kept besides labelled ones and the current one. |
| `keep_days` | `30` | Versions younger than this many days are kept too. |
| `replace` | `admin` | Who may deploy a release version's files again with other content (SNAPSHOT builds always may): `admin`, the repository's admins; `write`, whoever may deploy; `never`, none. |

Proxies and groups: see [Proxy of Maven Central](#proxy-of-maven-central)
and [Groups](#groups).

## Creating a repository

In the console: **New repository**, then **Maven**, a name, and under
**More settings** the addresses, its visibility and `replace`.

With the CLI:

```sh
pkgpod repo create mvn --format maven -s urls=https://pkg.example.org/mvn/
pkgpod token create ci --repos mvn --write      # for deploys
pkgpod token create build --repos mvn           # read only, for builds
```

## Credentials

Maven takes the user name and password for a repository by its id, from
`~/.m2/settings.xml`. The user name is `token`, the password a pkgpod
token (`&lt;` and `&gt;` stand for `<` and `>` in XML):

```xml
<settings>
  <servers>
    <server>
      <id>mvn</id>
      <username>token</username>
      <password>&lt;token&gt;</password>
    </server>
  </servers>
</settings>
```

## Deploying

### mvn deploy

In the project's `pom.xml`, with the same id as in `settings.xml`:

```xml
<distributionManagement>
  <repository><id>mvn</id><url>https://pkg.example.org/mvn/</url></repository>
  <snapshotRepository><id>mvn</id><url>https://pkg.example.org/mvn/</url></snapshotRepository>
</distributionManagement>
```

```sh
mvn deploy
```

A release is deployed once: its files again with other content are
refused (409) but to those the `replace` setting names (the
repository's admins, by default). A SNAPSHOT may be deployed again;
its metadata names the latest build. Checksum files that are sent are
checked against the file they belong to; `maven-metadata.xml` sent by
the client is not taken (it is made here).

Maven plugins deploy the same way; their goal prefixes go into the
group's `maven-metadata.xml`, so `mvn <prefix>:<goal>` finds them when
the group is in `<pluginGroups>` and the repository among the
`<pluginRepositories>`.

### curl and pkgpod upload

A file's address is where it goes:

```sh
curl -u token:<token> -T greet-1.0.0.jar \
  https://pkg.example.org/mvn/org/example/greet/1.0.0/greet-1.0.0.jar
```

With the CLI, the path is a parameter:

```sh
pkgpod upload mvn greet-1.0.0.pom -s path=org/example/greet/1.0.0/greet-1.0.0.pom
```

Through the API, on the management listener (here
`https://pkg.example.org:8090`):

```sh
curl -H "Authorization: Bearer <token>" --data-binary @greet-1.0.0.jar \
  "https://pkg.example.org:8090/api/v1/repos/mvn/upload?path=org/example/greet/1.0.0/greet-1.0.0.jar"
```

## Operations

Maven repositories have no operations. Remove files or whole versions
by path (`pkgpod ls mvn org/example/greet/` shows them):

```sh
pkgpod rm mvn org/example/greet/1.0.0
```

`pkgpod rm` shows the plan and asks; `-y` applies it at once.

## Depending on it

In `pom.xml`:

```xml
<repositories>
  <repository>
    <id>mvn</id>
    <url>https://pkg.example.org/mvn/</url>
    <snapshots><enabled>true</enabled></snapshots>
  </repository>
</repositories>
```

A private repository needs the `<server>` in `settings.xml` above with
the same id. Gradle:

```kotlin
repositories {
    maven {
        url = uri("https://pkg.example.org/mvn/")
        credentials { username = "token"; password = "<token>" }
    }
}
```

A labelled version is a read-only repository of its own. Give it an id
of its own. Maven's local repository does not tell by default which
repository an artifact came from; with
`-Daether.enhancedLocalRepository.split=true
-Daether.enhancedLocalRepository.splitRemoteRepository=true` it keeps
them apart, so a label's artifacts and the current ones do not stand in
for each other.

```xml
<repository>
  <id>mvn-release-1</id>
  <url>https://pkg.example.org/mvn/@release-1/</url>
</repository>
```

## Proxy of Maven Central

A proxy fetches artifacts from its upstream when they are first asked
for, and keeps them. A release's files are kept for good (until
evicted); `maven-metadata.xml` and a SNAPSHOT's files are asked for
again when older than `metadata_minutes`, and while the upstream cannot
be reached, what was kept is served. A file is checked against the
`.sha1` beside it upstream: the one a request for it kept, else read
from the upstream and kept nowhere (a request for it asks again); a
checksum is read up to 4 KiB, and a `.sha1` larger than that checks
nothing.

| Setting | Default | |
|---------|---------|-|
| `upstream` | `https://repo1.maven.org/maven2/` | The repository it fetches from (its base URL). |
| `description`, `urls`, `visibility` | | As for hosted repositories. |
| `metadata_minutes` | `30` | How long metadata is used before it is asked for again. |
| `fallbacks` | none | Repositories a release file with a `.sha1` upstream comes from, in order, where the upstream fails (see [Proxies](README.md#proxies)). |
| `max_mib` | `0` | Files kept at most, in MiB (0: no limit); the least recently used unpinned ones go first. |
| `include` | none | Names (`groupId:artifactId`) only asked for upstream, where it has any (a `*` at the end matches the rest): a vendor's repository asked for its own, `com.vendor:*`. |
| `exclude` | none | Names (`groupId:artifactId`) never asked for upstream (a `*` at the end matches the rest): your own, such as `org.example:*`. It wins over `include`. |

```sh
pkgpod repo create central --format maven -k proxy -s 'exclude=org.example:*' \
  -s urls=https://pkg.example.org/central/
```

To have every build fetch through it, a mirror in `settings.xml`:

```xml
<mirrors>
  <mirror>
    <id>central-proxy</id>
    <mirrorOf>central</mirrorOf>
    <url>https://pkg.example.org/central/</url>
  </mirror>
</mirrors>
```

with a `<server>` of the same id when the proxy is private.

A proxy takes no deploys and has no versions or labels. Its **Cache**
tab in the console, or `pkgpod cache`, lists what it keeps, and pins,
unpins, evicts or fetches ahead of time:

```sh
pkgpod cache list central <group path>/
pkgpod cache pin central <group path>/<artifact>/<version>/<artifact>-<version>.jar
```

## Groups

A group reads its hosted members first, then its proxies, each in the
order it lists them (a list with a proxy first is refused). For each
artifact, the first member that has it answers alone: a later member's
versions of the same artifact are not added, so a hosted repository
before a proxy of Maven Central keeps your coordinates from being
answered by public ones. A `groupId:artifactId` a hosted member has
held, or the group reserves, never comes from the proxy unless the
group releases it, and one it blocks from no member
([Groups](README.md#groups) has the rule). A directory listing names
each entry once, the first member's that has it (what the group blocks
is not left out of it, but answers nothing).

| Setting | Default | |
|---------|---------|-|
| `members` | none | Maven repositories it reads, hosted ones before proxies; `<name>@<label>` reads a hosted one as of its label (see [Pinning a member at a label](README.md#pinning-a-member-at-a-label)). |
| `deploy` | none | Its first member, hosted, that `mvn deploy` through the group goes to. |
| `reserve`, `block`, `release` | none | Names kept from its proxies (`com.acme:*`), answered by none, and given back to them (see [Names a group keeps](README.md#names-a-group-keeps)). |
| `description`, `urls`, `visibility` | | As for hosted repositories. |

```sh
pkgpod repo create maven-all --format maven -k group -s members=mvn,central \
  -s urls=https://pkg.example.org/maven-all/
pkgpod token create build --repos maven-all
```

Builds use it as the mirror of every repository (`mirrorOf *`, Central
too), so Maven asks for nothing but through the group; the `<server>`
of the same id carries the token:

```xml
<settings>
  <servers>
    <server>
      <id>maven-all</id>
      <username>token</username>
      <password>&lt;token&gt;</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>maven-all</id>
      <mirrorOf>*</mirrorOf>
      <url>https://pkg.example.org/maven-all/</url>
    </mirror>
  </mirrors>
</settings>
```

A token for the group reads its members through it. Deploys go to a
member, or through the group to its deploy member, with your own
rights on it (a token that names both,
`pkgpod token create ci --repos maven-all,mvn --write`): the group's
address in `<distributionManagement>`, the `<server>` of its id with
that token. A deploy there takes no `groupId:artifactId` the group has
from another member (one Central has, kept by its proxy) unless the
group reserves or releases it (`reserve=com.acme:*`), refused with
409. Reserve your own before the first deploy: `mvn deploy` reads the
artifact's `maven-metadata.xml` first, which a proxy member may then
fetch and keep. Without a deploy member the group refuses deploys
(405).

## Example

```sh
# The repository and a token that may deploy.
pkgpod repo create mvn --format maven -s urls=https://pkg.example.org/mvn/
T=$(pkgpod token create ci --repos mvn --write)
cat > ~/.m2/settings.xml <<EOF
<settings><servers><server>
  <id>mvn</id><username>token</username><password>$T</password>
</server></servers></settings>
EOF

# Deploy 1.0.0 (distributionManagement as above), label it, then a SNAPSHOT.
mvn deploy
pkgpod label set mvn release-1
mvn deploy        # after setting <version>1.1.0-SNAPSHOT</version> in pom.xml

# A project that depends on it (repositories as above).
mvn compile
```
