# Verify a local candidate

Use a clean checkout, a fresh work directory and the matching JSON from
the trusted native Linux notices job. See the [regression catalog](regressions.md).
Substitute the actual target and record the actual CPU and memory allocation.

```bash
set -eu
work=$(mktemp -d)
target=x86_64-unknown-linux-gnu
environment="$(nproc) logical CPUs, $(uname -srmo), $(stat -f -c %T "$work"), $(rustc -V), release, loopback"
cargo build --locked -p pkgpod --release --target "$target"
cp "${CARGO_TARGET_DIR:-target}/$target/release/pkgpod" "$work/server"
cargo build --locked -p pkgpod --release --target "$target" --no-default-features
cp "${CARGO_TARGET_DIR:-target}/$target/release/pkgpod" "$work/client"
inputs=(--bin "$work/server" --client-bin "$work/client" --target "$target" --linux-notices ./linux.json)
python3 -B tools/regressions.py "${inputs[@]}" --maintenance-load "$environment" --output "$work/results"
python3 -B tools/rc.py "${inputs[@]}" --results "$work/results" --output "$work/rc"
python3 -B tools/rc.py "${inputs[@]}" --results "$work/results" --output "$work/rc" --verify
```

Keep the test logs, source archive, notice bundles and both binaries together.
Verify again before moving a candidate. Physical media verification can be
deferred explicitly for a rehearsal. A partial check still blocks strict
qualification. Candidate generation does not publish a release or authorize
production changes.
