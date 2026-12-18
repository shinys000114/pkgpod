# Build and verification

## Download a development build

Open **Actions → Verify pkgpod**, select the successful run for your commit
and download the artifact for your architecture. Extract the ZIP and run
`sha256sum -c SHA256SUMS`. The server includes the CLI. Use the CLI package
alone on client machines. The DEB and RPM files are unsigned. Each download
includes the source, SPDX inventories, build inputs and installation results.

| Event | Linux artifacts | Retention |
|---|---|---|
| Push to dev | amd64 and arm64 | 14 days |
| Push to master | amd64 and arm64 | 30 days |
| Other branch push | amd64 | 7 days |
| Manual run | selected architectures | 14 days |
| Pull request into master or dev | regression checks only | — |

One push builds its tip. A newer push supersedes an unfinished branch run.
To request a build of a specific commit containing this workflow, push a
temporary branch, e.g. `git push origin HEAD:refs/heads/build/arm64/my-test`.
Replace arm64 with amd64 or both if needed. Delete the temporary branch
after the run. This creates no tag or release.

Once the default branch includes the manual trigger, **Run workflow** can
also select a branch and architecture. Use the optional full commit SHA to
build an ancestor of that ref with compatible packaging tools.

Only a new matching `vX.Y.Z` or `vX.Y.Z-rcN` tag on master history triggers
GitHub Release publication after regression and both native jobs pass.
RC tags create prereleases. Manual builds never publish releases.

[Documentation](../README.md)

## Checks

The [cutover rehearsal](../tests/cutover.md) tests a restored service, return to the original catalog, and reactivation on loopback.
The [local release candidate check](../tests/rc.md) ties both binaries and the source archive to the regression results and native Linux notice inventories.

The [numbered regression catalog](../tests/regressions.md) links each expected
outcome to a test. Run `python3 -B tools/regressions.py --list` to check
the catalog, or supply `--bin` and a new `--output` directory to record
the results. Select individual cases with repeated `--case` options.
Missing evidence or failed suites return a nonzero exit status. Use
`--strict` to also stop on pending manual checks.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 tools/check.py
python3 tools/check.py Files.test_restart_and_pinned_files
python3 tests/openapi.py --bin target/debug/pkgpod
python3 tests/audit.py --bin target/debug/pkgpod
python3 tests/apt.py --bin target/debug/pkgpod
python3 tests/sources.py --bin target/debug/pkgpod
python3 tests/oci.py --bin target/debug/pkgpod
# Local Docker daemon and a preloaded Debian image
python3 tests/oci_clients.py --bin target/debug/pkgpod
python3 tests/apt_source.py --bin target/debug/pkgpod
python3 -B tests/rehearsal.py --bin target/debug/pkgpod
python3 tests/apt_dsc.py --bin target/debug/pkgpod
python3 tests/apt_policy.py --bin target/debug/pkgpod
python3 tests/file_tools.py --bin target/debug/pkgpod
# Full native test needs GnuPG and a local archlinux:base Docker image.
# Append test_rotation to check updates without Docker.
python3 tests/registry_arch_source.py --bin target/debug/pkgpod
# Inside a disposable container as root with rpm, rpmbuild, rpmsign, GnuPG and DNF 4
python3 tests/rpm.py --bin target/debug/pkgpod
python3 tests/rpm_source.py --bin target/debug/pkgpod
```

To test real APT installs and reinstalls in disposable containers, preload
the Ubuntu and Debian images listed in `tests/apt_matrix.py` and run
`python3 tests/apt_matrix.py --bin target/debug/pkgpod`. The test uses only
the server container's loopback and a temporary catalog. The client selects
its distribution codename and checks the installed payload even when every
suite has the same package name and version. For RPM, use
`python3 tests/rpm_matrix.py --bin target/debug/pkgpod --server-container NAME`
with the isolated RPM fixture container described in that script.

The integration harness starts temporary servers on ephemeral ports and runs
against both binary variants.

### Vue console

Install Python Playwright and Chromium. Set `CHROMIUM` to select a system
browser. Build the server and its matching UI from the same checkout.

```sh
cargo xtask web-install
cargo xtask build
python3 -B web/tests/smoke.py --bin target/debug/pkgpod
python3 -B web/tests/appearance.py --bin target/debug/pkgpod
python3 -B web/tests/usability.py --bin target/debug/pkgpod --screenshots /tmp/pkgpod-review
```

The smoke test uses the embedded app and a separate local build in
`web/fixtures` for rare dialog states. Only `web/dist` is packaged.
The usability check runs axe on English and Korean pages, checks viewport
widths from 320 to 1366 pixels and optionally saves desktop and mobile captures.
It uses synthetic file names to test package hints. Use the smoke test's
`--signing` option to exercise a signed APT publication and a real APT client.

### Local Files regression checks

```sh
python3 -B tests/qualification.py
python3 -B tools/qualification.py plan --size M --layout hot --history growth
python3 -B tools/qualification.py smoke --bin target/release/pkgpod
python3 -B tools/qualification.py judge observations.json
```

CI runs synthetic cases only. `plan` computes counts without starting a
server. `smoke` makes one empty-catalog request and records no timings.
The optional `run` command launches both executables in turn with fresh
temporary catalogs on loopback. It accepts no server address. Use it
only on a dedicated local test machine with sufficient temporary space.
Review the fixture and `run --help` before opting in with `--run-local`.
Provide both executable paths and full commit IDs, common build options,
CPU and allocation, storage and runtime details, a wall-clock budget
(1–3600 seconds) and a new output file. Setup failures and exhausted
budgets invalidate the comparison. The tool never submits a result
externally.

| Size | Repositories | Total live paths | Versions in r000 | Planned installer processes |
| --- | ---: | ---: | ---: | ---: |
| S | 10 | 10,000 | 10 | 2 |
| M | 100 | 100,000 | 100 | 10 |
| L | 500 | 1,000,000 | 1,000 | 30 |

Use `--repositories`, `--paths`, `--versions` or `--installers` in
`plan` or `run` to change one quantity at a time. For a minimal plan,
try `plan --size S --repositories 1 --paths 51 --versions 1`. The first
repository needs at least 51 paths and enough versions to publish them.
`even` divides paths across repositories. `hot` assigns half to r000
when there are multiple repositories.
The generator fills versions in batches of up to 1,000 paths, then
replaces a single file. `reuse` alternates two blobs and `growth` adds
unique bytes at each update. Installer counts describe future scenarios.
This harness runs no installers. It uses 1–10 independent HTTP sessions
(default 1), one outstanding request each. The local development server
uses plain HTTP without authentication. OS and server caches overlap.

Each pair reverses the previous order. Each scenario warms up once per
session, then records 20–100 requests. Cases cover the full repository
list, file path search using exact and prefix terms, and a pinned 1 MiB
download. The result retains individual samples, response fingerprints,
fixture counts and executable hashes. The judge checks pairing, completeness
and expected responses before computing nearest-rank percentiles of
successful requests and on-time rates over all attempts. Warmup timings
remain separate. Use `--interval-ms N` to replay batches at the same
offsets after warmup for both builds. The deadline includes client lag.
The tool counts missed slots as unsent and never retries them. The
default interval of zero waits for each batch to complete.

Exit 4 indicates a content mismatch. Exit 3 requests investigation of
failed or late requests, a median run p95 increase of at least 15%, or
a single-session goodput decline of at least 10%. A nonzero run range
covering the observed difference gives an inconclusive result (5).
Invalid reports return 2. Exit 0 indicates no detected local regression.
Authenticated LAN latency, package search, large transfers against a
matching HTTPS reference, mixed installs and idle RSS are independent
of the local Files comparison.

#### Additional measurements

On Linux, `idle --run-local --bin PATH --commit SHA --environment TEXT
--output idle.json` starts an empty development server on loopback.
Describe the S machine, OS, storage and build options in TEXT. The
sampler waits ten minutes after startup, then reads process VmRSS once
per second for five minutes. It checks the peak against 128 MiB and
rejects incomplete windows. Use `judge idle.json` to review the result.

For offline comparisons, `judge` also reads `pkgpod-paired-target-v1`
reports. See the synthetic examples in `tests/qualification.py` for the
JSON structure. Supply `origin` as `imported`, the executable SHA-256,
full Git commit, environment and one of these scenarios.

* `latency` checks one warmed, authenticated M scenario across ten
  HTTPS sessions on wired LAN. The first repository and path pages
  use 200 ms p95. Exact and prefix package search use 300 ms p95.
  These requests use a limit of 50. For a pinned hot 1 MiB download,
  the 100 ms target applies to the first body byte. The explicit
  completion deadline still applies to the whole transfer.
* `https` compares one cold 1 or 10 GiB transfer with a simple HTTPS
  reference. Record the same body hash and byte count for both and
  hash the shared device, network path, TLS and client settings as
  `conditions_sha256`. The target is 80% of reference throughput.
  A missing reference or a smaller fixture yields raw rates only.
  The local Files upload limit is 10 GiB. Allow for both the resumable staging file and the verified copy during finalization.
* `mixed_install` pairs ten M installation processes by slot, input
  hash and scheduled start, first alone and then with one scheduled
  sync. Record all attempts, including errors and unsent starts.
  The target permits a 30% increase in installation p95. Any failure
  suspends the ratio and requires investigation.

These offline checks rely on the supplied observations. They launch no
installers or HTTPS connections. Synthetic results retain their origin,
and no local verdict constitutes a release qualification.
