# Storage and recovery

[Documentation](../README.md)

## Operations dashboard

Instance administrators can open `/#/@/operations` to review sync errors,
webhook delivery states, storage capacity and the optional read cache.
Refresh to take a new snapshot. Widget order and visibility are local to
the current account and browser. Hiding a widget leaves its alerts visible.

`GET /api/v1/diagnostics` and `GET /metrics` use the same administrator
check and observations. Volume numbers follow configuration order with
the primary at zero. Volumes with a shared filesystem index draw on the
same free space. A missing mount has `attached=false`. A capacity query
can fail separately, returning `attached=true` and `online=false`. In both
cases ignore byte samples. The last `reserve_blocked` status is retained
in memory until another valid sample shows whether at least one allocation
block fits above the configured floor. Cache counts
start at server startup and exclude empty and oversized reads. A cache I/O
fallback can also count as a miss. Known bytes count distinct logical
objects including unfetched proxy bodies, independent of physical usage.

Use **Job queue** to inspect source refreshes, pinned inputs, prerequisites,
approval decisions and resulting versions. Click refresh for a current
view. A pending job has no promised start time.

The **Storage** tab previews a move or copy between volumes using the
live file sizes, current free space and existing locations. The preview
is read-only. It covers up to 10,000 objects and 50,000 locations and
only one preview can run at once. Verify the actual objects with the
local `storage move --plan` or `storage replicate --plan` before applying.

### Publication audit

Administrators can inspect repository publication receipts in
`/#/@/operations/audit`. Each completed request, including an unchanged
upload, records the previous and resulting version, requester when known,
rollback plan and approvers, and the corresponding outbox event number
when a version was created. Migration links older receipts in sequence and
includes the approvals on file. The server checks the SHA256 chain at
startup and every 24 hours. Backup verification checks it as well.

```sh
pkgpod audit verify
pkgpod audit export --output audit.jsonl
pkgpod audit verify --file audit.jsonl
pkgpod --json audit retention --keep-days 90 --dry-run > preview.json
```

Review the preview before running `pkgpod audit retention --apply preview.json`.
Applying removes the eligible prefix immediately and sets the daily policy.
If the prefix or policy has changed, preview again. The default of zero
days retains all records indefinitely. Pruning saves the last removed
sequence and digest as the anchor for the remaining history. It leaves
repository versions and job receipts intact.

The JSON Lines export starts with the anchor and verified head, then lists
records in ascending order. Keep a separate copy of the head digest for
comparison. The chain checks consistency and carries no digital signature.
API clients can pin the verified head from `GET /api/v1/audit/verify` as
`through` and advance `after` on `GET /api/v1/audit` (up to 256 per page).

### Alert rules

Administrators can open **Operations → Alerts** or use `pkgpod alert`.
For example, save the following as `usage.toml` for an existing repository.

```toml
id = "usage"
revision = 0
enabled = true
event = "repository.bytes"
target = "builds"
threshold = 1000000
recover = 800000
delay = 60
repeat = 3600
severity = "warning"
action = "review"
owner = "ops"
```

```sh
pkgpod alert trial usage.toml --samples 700000,1200000 --elapsed 60
pkgpod alert save usage.toml
pkgpod alert list
pkgpod alert control usage ack --revision 1 --incident 1 --note "Investigating"
pkgpod alert control usage reviewed --revision 1 --incident 1 --note "Checked"
```

Trials evaluate samples in order and advance the clock once at the end.
They write nothing and queue no deliveries. The server evaluates committed
observations every five seconds, up to 100 per rule. Use `pkgpod alert process`
to run a batch immediately. The list includes the latest 100 actions and
the oldest 100 pending reviews.

| Event | Measurement |
| --- | --- |
| `repository.bytes` | Logical bytes at the working head, including the initial value |
| `sync.failed` | Consecutive failed checks after enabling. Use 1 or 0 in trials and recover at 0 |
| `sync.overdue` | Seconds since the last check. Set the threshold to the expected interval plus grace |
| `repository.version` | Committed version number, with the request ID as reference |
| `channel.changed` | Generation of an existing channel, with the bundle as reference |
| `file.submitted` | One completed receipt on the target repository. Use threshold 1. The reference is request ID / receipt ID |
| `gate.passed` | Policy revision when all required checks for a bundle on the target channel first pass. The reference is bundle name / digest |

For the first three events a value at or above the threshold starts the
delay in seconds. Critical severity requires zero delay. An open incident
repeats at the configured interval until acknowledged (zero disables repeats).
Only a sample at or below the recovery value resolves the incident. The
remaining events fire once per qualifying change. Set their delay, repeat
and recovery to zero. Renewing a valid pass does not open another review.
A warning, missing result or expired check prevents a strict pass. Always
recheck current evidence before promotion.

Choose `inbox` for local history, `review` to add a review request, or
`webhook` to enqueue `alert.changed` for the server receiver configured at
save time. A review records an operator decision without approving or
deploying content. The owner is a label. The inbox is administrator-only.
Use `control` with `assign --owner NAME`, `note --note TEXT`, `mute --until
UNIX_SECONDS --note REASON`, or `unmute` and the current revision and incident.
Saving an updated rule requires its last revision. Replacing or disabling it
stops consumption of old pending observations. Existing reviews, history
and queued deliveries survive.

### Webhook delivery

Configure one receiver with `serve --webhook-url URL --webhook-key-file PATH`.
The default subscription records `repository.version`. Add `--webhook-all-events`
to record completed jobs (including unchanged uploads), applied operation plans,
channel generations and reference changes. These are distinct events. Replaying
a publication with the same request ID or reapplying a completed plan creates
no new event. The event selection applies to new commits. Pending events
survive restarts and pause while their original URL is inactive.

For a narrower subscription pass `--webhook-config hooks.json` with the
receiver and key file. This option is mutually exclusive with
`--webhook-all-events`. For example, to select events from one repository:

```json
{
  "events": ["repository.version", "job.completed"],
  "repositories": ["builds"],
  "template": {"id":"{{delivery_id}}","text":"{{summary}}","version":"{{version}}"}
}
```

Use `pkgpod webhook-preview --config hooks.json --sample event.json` to
inspect a local sample without sending it. A repository or channel match
qualifies when either filter is set. Choose one template or one preset
(`json`, `messenger`, `github`). The GitHub preset formats a payload only.
Placeholders in JSON values preserve their type when used alone. Files
are limited to 64 KiB and templates to 64 substitutions. The configuration
digest is sent in `X-Pkgpod-Template`. The server pins the body at commit
or at first pickup for events from a separate worker. Alert delivery
rules are independent of these filters.

Verify `X-Pkgpod-Signature-256` as `sha256=` followed by the HMAC-SHA256 hex
digest over the raw body. Deduplicate by the signed `delivery_id`. Retries reuse
that ID and body and increment `X-Pkgpod-Attempt`. Allow out-of-order arrival
and use `ref_seq` for labels and `generation` for channels. The server retries
transport errors, HTTP 408, 425, 429 and 5xx up to five times.

Administrators can inspect **Operations → Webhooks** or run
`pkgpod webhook list --after 0 --limit 50`. Pass the last sequence as
`--after` to continue. Use `pkgpod webhook show ID` to review the exact body
and attempts. After checking the receiver for prior processing, run
`pkgpod webhook retry ID --expected-attempt N` for a failed event at the
active destination. Manual retries retain the attempts and do not reset the
automatic retry budget.

## Move or replicate local objects

On Unix, use the current server and CLI together. Pass all registered
object roots, excluding the cache. Index 0 is the primary object root.
Further indices follow canonical path order. Verify the paths first.

```sh
pkgpod storage locate --data-dir "$data" --volume "$extra" --sha256 "$hash"
pkgpod storage replicate --data-dir "$data" --volume "$extra" \
  --from 0 --to 1 --sha256 "$hash" --plan
pkgpod storage move --data-dir "$data" --volume "$extra" \
  --from 1 --to 0 --all --reserve-bytes 1048576 --plan
```

Review the paths, object count and payload bytes. Use the server's free
space floor with `--reserve-bytes`. Replace `--plan` with `--apply DIGEST`
to confirm one preview. Add `--max-objects N` to pause after a batch.
Repeat the same apply command to resume after a pause or interruption.
Only one transfer may be pending. To forget its remaining work, run
`pkgpod storage cancel --data-dir "$data" --digest DIGEST`. Completed
changes remain in place.

A move retires a source only after verifying and syncing its replacement.
Both commands skip objects already present on both roots at preview.
Directories sharing a filesystem do not provide independent redundancy.
The manifest covers objects found at preview time. New uploads may still
land on the original volume. Keep every registered volume mounted.

### Automatic copies, cold storage and replacement

Use `storage status` to check indices first. Include `--data-dir` and all
registered `--volume` paths on every command. For example, with three
roots on distinct filesystems, keep two verified copies and reserve the
third root for cold objects.

```sh
pkgpod storage status --data-dir "$data" --volume "$a" --volume "$b"
pkgpod storage policy --data-dir "$data" --volume "$a" --volume "$b" \
  --copies 2 --archive 2 --idle-seconds 2592000 --auto-tier --plan
pkgpod storage maintain --data-dir "$data" --volume "$a" --volume "$b" --plan
```

Review the source paths and copy bytes. Repeat the command with
`--apply DIGEST` in place of `--plan`. Setting a policy verifies existing
objects and fills missing copies before activating it. It applies to the
whole pool. A failed write can leave an unreferenced, complete copy.
Publication requires the configured number of distinct filesystems.
Hard links, temporary files and the read cache do not count. Check the
physical failure domains separately, especially for network filesystems.

Policy reads verify copies, fall back to a healthy one and attempt to
repopulate missing copies. Maintenance also quarantines damaged bytes
under `.pkgpod-damaged-*` before replacing them from a healthy copy.
Restore from backup if no good copy remains. Run `storage maintain --run`
from a timer for repairs. This also moves eligible cold objects only if
`--auto-tier` is enabled. Eligibility uses the newer of copy modification
time and the last recorded read. Reads are recorded while an archive is
configured. Use the server's free-space floor with `--reserve-bytes` on
each maintenance command. Applying a policy or maintenance plan holds
the placement lock while verifying and installing copies.

To replace an extra volume, register its replacement alongside the old
root, then use `storage drain --from OLD --to NEW --all --plan`. Confirm
as above. The new target must have room for all selected objects and
must not already contain any of them. New writes avoid the draining root.
Use `--max-objects` for batches. To abandon a pending drain, cancel its
digest and review `storage resume --from OLD --plan` to allow writes again.

After a completed drain stop the server and worker. While both roots are
still present, review and confirm `storage replace --from OLD --plan`.
This checks the recorded destination hashes and rejects remaining files
on the source. It retires the old identity without reusing the directory.
Restart with the remaining volumes and recheck the indices.

## File history and local recovery

`pkgpod file fold-dates builds --expected-version 4 --request-id reports --plan`
previews the dated files to combine. Restrict the scan with `--directory DIR`.
Review the skipped destinations, then replace `--plan` with `--apply`.
The server checks publication rules and commits every move together. Each
move creates its own version, even for identical bytes.

Set `serve --passkey-origin http://localhost:9090` for local passkey testing.
Use the configured origin in the browser, with an initialized catalog.
You can register or remove a passkey after signing in with a local account.

For recovery tests, use fresh private paths for the backup and restored
catalog. Supply every configured `--volume PATH` when creating a backup
or running check or cleanup. The check command snapshots the database and
keys in a temporary private directory and hashes referenced objects in place.
Backups contain the database and private signing keys
in plaintext. Restrict access and encrypt the destination independently.
Fetch any uncached proxy bodies before creating a self-contained backup.

```sh
workdir=$(mktemp -d)
pkgpod check --data-dir "$data"
pkgpod backup --data-dir "$data" --output "$workdir/backup"
pkgpod verify-backup --input "$workdir/backup"
pkgpod restore --input "$workdir/backup" --data-dir "$workdir/restored"
```

The default full backup keeps format 1. Scoped backups use format 2.
**Every scope includes the complete catalog and all private signing keys.**
Keep the entire backup private, including a repository selection.

- `backup --mode exclude-proxy` omits only pinned payloads that the proxy
  resolver can request again. Generated indexes, signing material and
  bodies also used by hosted repositories, mirrors or forks stay in the
  backup. An upstream can retire a pinned file at any time.
- `backup --mode metadata` omits all object bodies. Preserve a matching
  object store independently before cleanup can retire historical data.
- Repeat `--repo NAME` with full or exclude-proxy mode to select repository
  bodies across history. Use `recovery extract` for selective file recovery.

`verify-backup` verifies included content and recomputes omitted counts
from the snapshot. Check JSON `coverage` for external and refetchable
objects and bytes. Restore requires the omitted data by default. Repeat
`restore --object-root PATH` for preserved object roots containing hash
shards. The command copies only verified bodies into the new store.
`restore --allow-proxy-refetch` leaves only eligible proxy objects for
later requests. No network access occurs during restoration. Startup
still needs the upstream allowlist. Use `check --allow-proxy-refetch`
to count missing proxy objects and verify any locally cached copies.

`recovery configure` accepts the same scope flags. Supply the restore
options to `recovery drill`. A verified scoped point covers only the
selected data. See the [cutover guide](../tests/cutover.md) for
examples and the checks required before reusing a public address.

To reclaim unreferenced objects at least 24 hours old, stop the local server
and any external worker. Inspect `pkgpod cleanup --data-dir "$data" --plan`.
Only after checking the count and bytes, pass `--apply DIGEST` instead of
`--plan`. Cleanup builds a private on-disk list one hash directory at a
time. It leaves disposable cache copies to normal cache eviction. Allow
temporary space for the catalog copy and candidate list.

An inventory failure returns exit 1 and `inventory_failed`. A changed
preview returns 3 and `plan_changed`. Partial removal returns 9 and
`partial_cleanup`. Inspect `removed` and `planned` in JSON and preview
again before retrying. Cleanup runs independently of publication.
Retrying a committed publish with its original request ID and contents
returns the same version.

### Reconcile issued versions before reusing an address

The plain restore above copies the original catalog for isolated drills.
It leaves sessions, schedules and the version allocator unchanged. Keep
that copy isolated. To reuse existing version addresses, stop all writers
and workers and capture a final record while the original catalog is
still available. Keep this file independently of the server and backup.

```sh
pkgpod recovery evidence --input "$backup" --data-dir "$original" --output "$ledger"
pkgpod --json recovery reconcile --input "$backup" --evidence "$ledger"
pkgpod restore --input "$backup" --data-dir "$new" --evidence "$ledger" --apply "$digest"
```

Review the comparison and use its exact digest. The record is tied to the
verified backup. It compares the version history and bundle generations,
reports changes to account and repository access, and lists external
jobs and delivery IDs to review. Confirm that no writes occurred after
capture. A checksum alone cannot establish the provenance or freshness
of a file. With incomplete evidence, retain the original history offline
and extract selected files to a separate identity and address.

If the backup ends at v142 and any branch issued v145 before shutdown,
the next publication starts at v146. Missing versions return 404. The
same reservation applies to channel generations. A repository created
after the backup, or a newer group or managed source, blocks this form
of restore. Choose a newer backup in that case.

The checked restore writes `reconciliation.json` alongside the new
catalog. It ends sessions, revokes shares, expires open plans and
suspends automatic expiry, alerts and sync. Unfinished sync jobs are
cancelled, and pending webhook deliveries are held for manual review.
When present, service accounts are suspended and download centers and
file requests are closed. Review permissions and external receipts
offline before restarting. Delivery receipts alone cannot establish
whether downstream work completed. Confirm each result before retrying.
The original catalog, backup and evidence file stay unchanged.

### Recovery targets and calendar retention

Create a schedule in an explicit **new** private directory outside the
catalog and object volumes. Treat the entire destination as sensitive.
Supply every additional object volume with `--volume PATH`.

```sh
pkgpod recovery configure --destination "$points" --data-dir "$data" \
  --rpo-seconds 86400 --rto-seconds 1800
pkgpod recovery run --destination "$points"
pkgpod --json recovery status --destination "$points"
pkgpod recovery protect --destination "$points" --point 1
pkgpod recovery retention --destination "$points" --plan
pkgpod recovery drill --destination "$points" --point 1 --output "$new_drill"
```

Invoke `run` periodically from a local timer. Each invocation checks the
stored schedule once, merges missed intervals and locks the destination
against concurrent runs. `--force` creates an extra point. By default the
first backup is due immediately and the interval is one day. Configure
`--start-at` in Unix seconds and `--interval-seconds` for another cadence.
The optional `--budget-bytes` checks existing files plus the staged backup
before publication. Allow space for a full temporary copy.

Status rechecks active points and compares the latest verified SQLite
snapshot time with the RPO. It reports completion separately. A drill
measures local restore and catalog read time against the RTO. Service
startup and external integrations remain outside that measurement.

Calendar retention keeps the newest valid point, protected points, and
the newest point in each of the last 7 daily, 4 weekly and 3 monthly
buckets containing backups. Set `--daily`, `--weekly`, `--monthly` and
`--utc-offset-minutes` when configuring. Weeks begin on Monday. Review
the point IDs and sizes, then replace `--plan` with `--apply DIGEST`.
Expired points move to `retired/`. They remain restorable and consume
space until separately archived. Use `protect --release` to unpin a point.

### Selective extraction and rescue

```sh
pkgpod recovery inspect --input "$backup"
pkgpod recovery extract --input "$backup" --repo builds --version 2 \
  --path reports/ --output "$new_export" --plan
```

Use a trailing slash for a subtree or omit the path for a whole snapshot.
Use `--repo NAME --release GENERATION` for a distribution or `--bundle NAME`
for all pinned repositories. Replace `--plan` with `--apply DIGEST` to
publish verified files under `files/` alongside `recovery.json` in a new
directory. The report records the source catalog, repository IDs, versions,
paths and hashes. Extraction never publishes to a server.

Normal extraction verifies the complete backup. If some bodies are
damaged, use `rescue` with its own preview and digest. It still requires a
valid completed manifest and catalog. It lists missing or corrupt selected
files in `missing` and exits 9 after a partial extraction. Review the report
before using recovered files.
