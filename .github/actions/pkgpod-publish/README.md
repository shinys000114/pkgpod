# Publish to pkgpod from GitHub Actions

Use a Linux runner with Bash, Python 3.9 or later, a matching pkgpod CLI
and access to the management endpoint. Create the destination first and
store a scoped publish token in the PKGPOD_TOKEN secret. Review and pin
the Action to a full commit SHA. The Action uses the installed CLI.

## Publish files

```yaml
- name: Publish Linux builds
  id: publish
  uses: shinys000114/pkgpod/.github/actions/pkgpod-publish@<commit-sha>
  env:
    PKGPOD_TOKEN: ${{ secrets.PKGPOD_TOKEN }}
  with:
    url: https://console.example.org
    repository: linux-builds
    expected-version: '0'
    required-files: |
      dist/linux amd64/*.deb
      dist/linux arm64/*.deb
      dist/checksums.txt
    optional-files: |
      dist/**/*.debug

- name: Record published version
  env:
    VERSION: ${{ steps.publish.outputs.version }}
  run: echo "pkgpod version $VERSION"
```

The root Action also accepts these file inputs. Each required workspace
glob must match at least one file. Optional misses are reported. Overlapping
patterns are deduplicated and relative paths are preserved. Check the
current version before publishing. Use zero for a new empty repository.
Set cli for a custom executable and url to override PKGPOD_SERVER.
Enable detailed-summary only if paths and links can be shown in the job log.

Save version, request-id and file-count outputs. Replay an interrupted
publication with identical inputs and request ID. A reused ID with different
files or base version is rejected. For a new publication use a new ID.

<a id="release"></a>
## GitHub Releases

Use the [root Action](../../../action.yml) in release mode with release-tag
and a published GitHub release. Provide GH_TOKEN for gh. Verify the expected
asset digests and optionally pin release-digest. Retain manifest-sha256 and
version separately. The file count includes the release manifest.

For offline transfer, use one directory per release and carry the reviewed
manifest digest separately. Fetch needs GitHub access. Import and restore
need pkgpod access. Use backup when both are reachable.

```bash
python3 tools/github_release.py fetch --source owner/project --tag v1.2.3 --directory transfer
python3 tools/github_release.py verify --source owner/project --tag v1.2.3 --directory transfer --digest "$DIGEST"
python3 tools/github_release.py import --source owner/project --tag v1.2.3 --directory transfer --digest "$DIGEST" --repository builds --expected-version 0
python3 tools/github_release.py restore --source owner/project --tag v1.2.3 --directory recovered --digest "$DIGEST" --repository builds --version 1
```

Select release-format deb or rpm to place packages under pool/main/ or
Packages/ respectively. Sign and publish the repository separately.

## GHCR images

Use ghcr mode with a tagless ghcr-image, an immutable image-digest and
target-image. Give ORAS read access to the source. Preserve the digest
and verify every layer before making the manifest available.

```bash
python3 tools/github_oci.py fetch --source ghcr.io/owner/app --digest "$ROOT_DIGEST" --directory layout
python3 tools/github_oci.py verify --digest "$ROOT_DIGEST" --directory layout
python3 tools/github_oci.py import --target images/demo/app --digest "$ROOT_DIGEST" --directory layout
python3 tools/github_oci.py restore --target images/demo/app --digest "$ROOT_DIGEST" --directory recovered
```

## Publish several jobs as one version

Use prepare with expected-version and build-parts. Keep plan, plan-sha256
and request-id. Each stage receives build-plan and one build-part and returns
a receipt. Supply one receipt per line to finalize in build-receipts together
with the plan. Inspect a committed request by request-id with read access.

```json
{
  "amd64": {"required": ["dist/tool amd64", "checksums.txt"]},
  "arm64": {"required": ["dist/tool arm64", "checksums.txt"], "optional": ["dist/notes.txt"]}
}
```

Run tests/github_action.py, tests/github_release.py, tests/github_oci.py
and tests/github_session.py with --bin and a local test binary.
