# Rehearse a migration

Run the candidate separately with a new catalog. Keep production listeners,
schedulers, credentials and writable paths isolated. Do not open a legacy
database in place. Before any change agree on the maintenance window,
responsible operator, rollback triggers and treatment of new writes.

## Rehearse with synthetic data

```sh
python3 -B tests/rehearsal.py --bin target/release/pkgpod
```

This exercises a local source, an isolated restore, a return to the source
and a second switch. Also test a real backup in isolation before cutover.
A metadata export alone is insufficient. A hard link shares the original
failure domain. Keep an independent copy of objects, configuration, keys,
the original executable and routing rules. Use a consistent SQLite snapshot.

## Check scope

Use complete, stationary copies. Check missing objects, disk headroom,
path counts, fingerprints and signed index limits. Partial inventories
cannot certify capacity. Verify the actual upstream scheme, allowed hosts,
OCI selection and on-demand namespace. Record fixed version URLs and test
their mappings after republishing.

```sh
python3 -B tools/mirror_inventory.py \
    --legacy-backup /backup/engine.sqlite \
    --apt-tree /copy/ubuntu --apt-tree /copy/debian \
    --files-tree /copy/images > inventory.json
```

```sh
pkgpod --json inspect-apt --tree /copy/ubuntu --key-armor /copy/ubuntu.asc \
  --prefix ubuntu --apt-selection noble:main,universe:amd64 \
  --apt-selection noble-updates:main,universe:amd64
```

```sh
python3 -B tests/apt_replay.py --bin target/release/pkgpod \
  --tree /copy/ubuntu --key-armor /copy/ubuntu.asc \
  --arch amd64 --components main,universe noble noble-updates
```

Run large synthetic tests only with adequate temporary space.

```sh
python3 -B tests/apt_large.py --bin target/release/pkgpod --records 100000 --suites 60 --padding 1250
python3 -B tests/http_files.py --bin target/release/pkgpod --image-mib 320
```

## Restore and compare

Prefer a full verified backup. Excluding proxy bytes requires a verified
refetch plan. Metadata-only restore needs separately preserved objects.
Selective recovery is for extraction into a new location. Check the plan
digest before applying.

```sh
pkgpod --json backup --data-dir "$data" --output "$point" --mode exclude-proxy
pkgpod --json verify-backup --input "$point"
pkgpod restore --input "$point" --data-dir "$copy" --allow-proxy-refetch
pkgpod --json check --data-dir "$copy" --allow-proxy-refetch
```

```sh
pkgpod backup --data-dir "$data" --output "$meta" --mode metadata
pkgpod restore --input "$meta" --data-dir "$new" --object-root "$cold/objects"
pkgpod check --data-dir "$new"

pkgpod backup --data-dir "$data" --output "$selected" --repo tools --repo builds
pkgpod --json recovery extract --input "$selected" --repo tools --output "$export" --plan
pkgpod recovery extract --input "$selected" --repo tools --output "$export" --apply "$digest"
```

Compare exports under the same administrative scope, switching the CLI
connection between exports. Keep exports private.

```sh
export_catalog() (
    set -eu
    umask 077
    mkdir "$1"
    pkgpod --json distribution list > "$1/distributions.json"
    pkgpod --json source list > "$1/sources.json"
    pkgpod --json group list > "$1/groups.json"
)
export_catalog before
# Switch the management connection to the restored server before this step.
export_catalog after
python3 -B tools/cutover.py before after
```

## Switch and return

1. Freeze writes and scheduled jobs. Take and verify a final independent backup.
2. Restore on an isolated listener. Check data, domain and path routing,
   key fingerprints, aliases, user and team access, tokens and CI rules.
   Test real package clients, pinned downloads and hashes.
3. Switch read traffic first. Keep the old service isolated and read only.
   Check logs, authentication, package signatures and content.
4. Enable one writer and scheduler only after acceptance. Record the last
   shared version and any changes issued after it.
5. If verification fails, freeze writes again. Preserve new objects and
   catalog state, reconcile issued versions and isolate conflicting paths
   before restoring the former routing. Do not silently discard new writes.

## Optional software media check

Use a new empty scratch directory on a test volume with the intended
service identity. The path simulation does not unplug physical media.

```sh
findmnt -T /mnt/pkgpod-test/scratch -o TARGET,SOURCE,FSTYPE,MAJ:MIN
python3 -B tests/volumes.py --bin ./pkgpod --cutover-dir /mnt/pkgpod-test/scratch
```
