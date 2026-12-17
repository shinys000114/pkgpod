# Client coverage

Hosted repositories accept publications. A group combines repositories of the same format. Group uploads require an explicit supported target. A team grants access to users. A mirror fetches its configured scope during sync. A proxy fetches content on demand.

A selected fork copies the chosen snapshot into an editable repository. A cached fork contains only paths pinned at sync time and can retain upstream URLs. Verify offline installation separately. Conditional proxy support depends on upstream layout and protocol. These rows describe tested paths, not every client version.

| Format | Hosted | Group | Proxy | Mirror | Fork | Scope | Test |
|---|---|---|---|---|---|---|---|
| files | yes | yes | yes | yes | selected | Manifest, hashes and pinned paths | sources.py |
| deb | yes | yes | yes | yes | selected | Signed by-hash, all and source packages, multiple suites. Groups use a single suite | apt_source.py |
| rpm | yes | yes | yes | yes | selected | Signed repomd.xml and primary with DNF | rpm_source.py |
| apk | yes | yes | conditional | yes | selected | Unsigned v2. Proxy requires a per-architecture hash sidecar | registry_apk_source.py |
| arch | yes | yes | yes | yes | selected | pacman DB and files with signature rotation | registry_arch_source.py |
| ipk | yes | yes | yes | yes | selected | Packages and Packages.gz. opkg verifies upstream signatures | feeds.py |
| oci | yes | yes | yes | yes | selected | Tags, digests, nested manifests and referrers. Groups read only | oci.py |
| helm | yes | yes | conditional | yes | selected | Selected charts and provenance. Proxy requires HEAD with size | chart_import.py |
| conda | yes | yes | yes | yes | selected | Selected platforms and noarch | feeds.py |
| cran | yes | yes | conditional | yes | selected / cached | Selected current sources. No Archive discovery | chart_import.py |
| pypi | yes | yes | conditional | no | cached | pip and PEP 691, configured file origin | registry_pypi.py |
| npm | yes | yes | conditional | no | cached | Metadata and tarballs. Live search excluded from cache | registry_npm.py |
| cargo | yes | yes | conditional | no | cached | Sparse index and downloads. Separate search | registry_cargo.py |
| go | yes | yes | conditional | no | cached | Version list, info, mod and zip | registry_go.py |
| maven | yes | yes | conditional | no | cached | POM and JAR paths with optional live group fallback | registry_maven.py |
| pub | yes | yes | conditional | no | cached | Dart pub v2 metadata and archives | registry_dart.py |
| nuget | yes | yes | conditional | no | cached | v3 service index and flat container. Search for newly published hosted repositories and groups | registry_nuget.py |
| gems | yes | yes | conditional | no | cached | Bundler compact index and gems | registry_gems.py |
| composer | yes | yes | conditional | no | cached | Full p2 documents and same-origin ZIPs. No minified metadata | registry_composer.py |
| galaxy | yes | yes | conditional | no | cached | Ansible Galaxy v3 listing, paging and dependencies | registry_galaxy.py |
| swift | yes | yes | conditional | no | cached | SwiftPM versions and archives. No upstream signature or alternate link headers | registry_swift.py |
| conan | yes | yes | conditional | no | cached | Dedicated Conan 2 prefix, anonymous reads and revisions | registry_conan.py |
| terraform | yes | yes | conditional | no | cached | Modules and providers with same-origin downloads | registry_terraform.py |

Run the listed scripts under tests with `--bin` and a local server binary. Check each script's help for group, proxy and native client requirements. The OpenAPI check verifies the format list against this table. Use tests/private_packages.py for scoped npm and Maven access, tests/oci_clients.py for Docker and Helm, and tools/package_matrix.py for APT and DNF.
