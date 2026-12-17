# Third-party software

pkgpod is distributed under [AGPL-3.0-only](LICENSE). Each dependency
retains its own terms. Include the notices matching the exact binary,
target, features and locked sources. This guide accompanies the generated
texts and records the supplemental sources used to assemble them.

## Generate and compare notices

Use Python 3.11 or newer with the Rust build toolchain.

```sh
set -eu
target=x86_64-unknown-linux-gnu
cargo fetch --locked --target "$target"
mkdir -p dist
python3 -B tools/notices.py --target "$target" > "dist/THIRD-PARTY-NOTICES-server-$target"
python3 -B tools/notices.py --target "$target" --client-only > "dist/THIRD-PARTY-NOTICES-cli-$target"
python3 -B tools/supply.py --target "$target" --output dist/server
python3 -B tools/supply.py --target "$target" --client-only --output dist/cli
```

The CLI build omits default features. Inspect the normal Cargo dependency
tree separately from test and build tools. Compare declarations, file
headers, nested licenses and source checksums to the inventoried files.
Check the bundled SQLite public domain statement, MIT wrapper, AWS-LC
and any static runtime separately. Include required notices for generated
code and embedded web assets. Verify the texts extracted from each package.

For updates, pass the previous REVIEW.json for the same target and variant
with --baseline. Include --exceptions only for reviewed, documented cases
with a reason, review date and exit condition. Recheck changed inputs.

## Source records

- [yaml-rust2 0.13.2](https://github.com/Ethiraric/yaml-rust2/tree/9e837cf162ea7869608b27eaf82ecbb656baebe8) supplies MIT and Apache-2.0 texts.
  Retain both with the copyright notices of Chen Yuheng and Ethiraric.
- Where published archives omit separate texts, use only the reviewed
  [supplements](notices) for matching sources, versions and declarations.
  This includes bitfields, crc24, cx448, WebAuthn and the
  [qrcodegen source notice](https://github.com/nayuki/QR-Code-generator/blob/720f62bddb7226106071d4728c292cb1df519ceb/rust/src/lib.rs#L1-L22). Recheck each version change.
- The server links cx448 through pkgpod-sign and pgp. See the
  [source](https://github.com/dignifiedquire/cx448/tree/58785c9ea154f646d03ccec4185f0a1ffa1c67e5), [manifest](https://github.com/dignifiedquire/cx448/blob/58785c9ea154f646d03ccec4185f0a1ffa1c67e5/Cargo.toml) and
  [BSD-3-Clause text](https://github.com/spdx/license-list-data/blob/v3.26.0/text/BSD-3-Clause.txt). The upstream review records
  [crate-crypto x448](https://github.com/crate-crypto/x448/tree/b134ae68d1181adc1b0f05eba6ccfdcc9c9905a4), [RustCrypto ed448](https://github.com/RustCrypto/elliptic-curves/tree/363ed9dc5a8d2184d6e96927755c958ed7480e6b/ed448),
  [CRRL](https://github.com/pornin/crrl/blob/4cc7cbbe8796ee8d459b815d81318603279879e4/LICENSE) and [Dalek](https://github.com/dalek-cryptography/curve25519-dalek/tree/fbf1fb5339b22eaf9925e520c90f1821f79ef5db) source references.
  Keep the supplemental copyright and license texts together. Source
  references identify inspected revisions. The original copy dates
  may differ. Test-only libdecaf vectors are outside product builds.
  REVIEW.json records upstream source and notice digests. The SPDX
  licenseConcluded field remains NOASSERTION.
- Parts of Debian comparison, index generation, compression, RPM, OpenPGP
  and registry naming and path rules draw on the
  [earlier implementation](https://github.com/shinys000114/pkgpod/tree/fa6741e5b22b46783d94a1524a26038a9c009871/crates/formats). The archive reader adapts
  [the ZIP implementation](https://github.com/shinys000114/pkgpod/blob/fa6741e5b22b46783d94a1524a26038a9c009871/crates/core/base/src/zip.rs). Include the
  [aptly MIT notice](notices/aptly.txt) in the server distribution.

## Distribution review

Keep corresponding source, build instructions and license texts with
the release. Review the AGPL network source offer. A possible change
to GPL-3.0-only requires contributor authorization, compatible combination
terms and corresponding source review. Apache-2.0 also requires review of
patents, marks, NOTICE, MPL file-level source obligations and nested terms.
Keep future license scenarios separate from the current release decision.
Generated inventories do not establish distribution rights.

The candidate tool packages SPDX 2.3, REVIEW.json and BUILD.json for each
binary. Binary checksums cover the supplied executable. Package checksums
identify locked crates. The timestamp comes from the source commit.
Check build provenance separately. Static Linux packages and scratch
images install product evidence under /usr/share/licenses/pkgpod or
/usr/share/licenses/pkgpod-cli. Compare these files and the image and
package digests against the candidate. Host and test images are outside
the product SBOM.

```sh
python3 -B tools/build_inputs.py --before inputs.json
PKGPOD_BUILD_INPUTS="$PWD/inputs.json" python3 tools/check.py
```

Pin Action and test image revisions. Record the actual compiler, linker,
build utilities, target and variant. For a repeated build use --require
with the earlier input file. Compare native installation records for
both architectures as described in the [regression catalog](tests/regressions.md).
