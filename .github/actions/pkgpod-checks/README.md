# Match GitHub projects to pkgpod artifacts

The action runs on a trusted Linux runner with Python 3.9+, GitHub CLI
and a private persistent directory. It polls GitHub. It does not install
an App, accept incoming webhooks, mint tokens, upload assets or deploy a
service. The tests use a simulated GitHub API and a real local pkgpod.

Use a reviewed copy of the action and configuration. Keep the request,
credentials and journal outside a PR checkout. Pass an existing installation
token as `GH_TOKEN`. Grant read access to the selected repositories, Actions,
pull requests, releases and deployments as needed. Updating Checks requires
Checks write access. Updating a comment requires issue or PR write access.
The independent `PKGPOD_TOKEN` must have access to the requested operation.
Use a separate authorized job for channel changes. No GitHub identity grants
pkgpod privileges.

## Select an installation and repositories

The keys under `installations` are installation IDs. Each selected repository
must match both its lower-case full name and numeric ID in the token's live
repository list. The action checks the event installation ID when present.
An explicitly enabled feature is required for each kind of request.

```json
{
  "version": 1,
  "installations": {
    "22": {
      "enabled": true, "app_id": 355, "bot_id": 77,
      "repositories": {
        "example/build": {
          "id": 34, "pkgpod": "builds", "workflow_id": 45,
          "features": ["checks", "comment", "branch", "release", "candidate", "environment", "deployment"],
          "publisher": "github-actions",
          "required": ["linux/amd64.deb", "linux/arm64.deb"],
          "private_links": false, "preview_seconds": 86400,
          "preview_branch": true, "close_grace_seconds": 3600,
          "branches": {"refs/heads/main": {"label_prefix": "ci-"}},
          "candidate": {"tag_prefix": "v", "bundle_prefix": "candidate-", "members": ["rpm"]},
          "environments": {
            "production": {"id": 4, "channel": "stable", "minimum_approvals": 1, "tag_prefix": "v"}
          }
        }
      }
    }
  }
}
```

## Review an installation in pkgpod

This optional path lets an administrator manage repository selection on an
isolated server. Use a saved installation record with `id`, `app_id`,
`account.login` and `suspended_at`. Provide every page of the corresponding
`installation/repositories` response, including `total_count`. Supply the
bot's numeric user ID. The converter reads local files only.

```sh
python3 -I tools/github_app.py --installation installation.json --bot-id 77 \
  --page page1.json --page page2.json > inventory.json
```

Use `--events` only when a separate event relay is in service. Without it
the console shows that events are unavailable. For an uninstalled App use
`--removed` in place of all pages. Removal is permanent for that ID.

1. Under **GitHub App** import the reviewed inventory JSON. Each connection
   starts disabled. A refresh replaces the full list (up to 1,000 projects).
   Missing projects, renamed repositories and visibility changes withdraw
   their selections. Restoring a suspended installation needs manual
   re-enablement.
2. Choose the source projects, hosted destinations, workflow IDs and
   features. Enable the connection and export its JSON to the trusted
   runner. Set the action's `selection` input or pass `--selection FILE`.
   The local config still applies. The action uses only features allowed
   by both policies and checks the repository's live ID and visibility.
3. In `status` mode, use `report` with a fresh output path and `sequence`
   with an increasing integer. Import the report in **GitHub App**.
   The report only contains IDs, revision, feature, state and sequence.
   Stale revisions are refused and earlier reports cannot replace newer
   results. Receipt details remain in the runner journal.

```sh
python3 -I tools/github_checks.py status --config /etc/pkgpod/github.json \
  --installation 22 --repository example/build --state /var/lib/pkgpod-actions/links \
  --selection reviewed.json --report result-51.json --sequence 51
```

A runner with access to pkgpod can instead use `managed: 'true'` or
`--managed`. The action fetches the current selection for this project on
each invocation. This endpoint requires publish rights on the bound
repository. Other projects in the installation stay hidden. In managed
`status` mode, add `--apply --sequence 51` to report directly to pkgpod.
The status operation reads the local journal without contacting GitHub.

A selection file is a point-in-time copy. Replace the trusted runner copy
after every change, including pauses and removals. A disconnected runner
cannot observe server-side changes to an older file. Protect these files
like the underlying config. They can contain private repository names.
The connection grants no login rights and does not install an App.

## Run a step

This example expects trusted files on the runner and a reviewed checkout of
pkgpod. If you reference the action from another project, pin its full commit
SHA. The default `inspect` mode previews a request. Set `apply: 'true'` only
in the job authorized for that operation. The action records a short status
in the job summary and exposes `status`, plus `bundle` and `digest` for a frozen
candidate. A pending or failed outcome exits nonzero.

```yaml
- uses: ./.github/actions/pkgpod-checks
  with:
    config: /etc/pkgpod/github.json
    installation: '22'
    state: /var/lib/pkgpod-actions/links
    request: /run/pkgpod-actions/reviewed.json
  env:
    GH_TOKEN: ${{ steps.app.outputs.token }}
    PKGPOD_SERVER: ${{ vars.PKGPOD_SERVER }}
    PKGPOD_TOKEN: ${{ secrets.PKGPOD_TOKEN }}
```

Run the same tool from a trusted runner shell. Omit `--request` for modes
other than `inspect`. The `selection` mode checks live access. The `status`
mode reads the local journal and includes pinned details and review receipts.

```sh
python3 -I tools/github_checks.py inspect --config /etc/pkgpod/github.json \
  --installation 22 --repository example/build --state /var/lib/pkgpod-actions/links \
  --request /run/pkgpod-actions/reviewed.json
```

## Request JSON

Each file is a single object with a `kind` and the listed fields. Use positive
integer IDs, full commit SHAs and unprefixed 64-digit SHA-256 digests.

| Kind | Fields and checks |
| --- | --- |
| `checks` | `pr`, `sha` (head), `tested_sha` (head or merge), `run_id`, `attempt`, `request_id` from the root Action's parallel build, `passed` boolean from CI. The tool verifies recorded files against the pinned snapshot. Only the current PR head gets an update. |
| `branch` | `sha`, `run_id`, `attempt`, `request_id`. A push on a mapped branch can create a fixed label with the configured prefix and run ID. |
| `release` | `tag`, `sha`, `version` of the Files archive, `manifest_sha256` from the [release backup](../pkgpod-publish/README.md#release). Compare the live published Release, tag commit, asset digests and archived files. GitHub Actions remains the only Release publisher. |
| `candidate` | Release fields plus `members` mapping each additional configured repository to its pinned version. Freezes one bundle per project and tag. A changed set of pins needs a new tag. |
| `environment` | Release fields plus `run_id`, `attempt`, `environment`, `bundle`, `digest`, `base` (current channel generation), `action` (`channel.promote` or `channel.rollback`) and `plan_id`. Requires the configured tag, approved GitHub Environment reviews and a matching, current saved pkgpod operation plan. |
| `deployment` | Environment fields plus `deployment_id`. The existing GitHub deployment payload must contain the matching `plan_id`, `bundle` and `digest`. Its reported result is recorded separately from the channel receipt. |

Create the operation plan as the applying administrator through
`POST /api/v1/operations/plans`, after reviewing the candidate. A sample
input is `{"action":"channel.promote","target":"stable","base":1,"subject":"candidate-name","request_id":"promotion-42"}`.
Inspect the returned plan and its digest before approval. A rollback uses a
new plan for a bundle from an earlier generation. External deployments and
their rollbacks stay under the control of the deployment workflow.

## Recovery and expiry

Keep all jobs for a project on the same private journal and filesystem with
working local file locks. The SQLite journal contains request metadata and
receipts. Do not include credentials in requests. Run `sync --apply` to
retry unconfirmed Checks, Release comparisons and deployment observations.
Rate limits, transport errors and HTTP 202 are pending. No retry rebuilds
or republishes files. Re-submit the same reviewed request explicitly for a
candidate, fixed label or environment change.

Run `sweep --apply` periodically on that runner and after PR closure. It
expires notices and removes only unchanged, journal-owned preview branches
after their deadline. A fixed label, bundle pin, default branch or moved
head preserves the branch. Published versions remain intact. The deadline
is based on publication time and also applies without a close event.
Only explicitly opted-in private repositories get private preview links.
Public notices omit internal names, paths and hosts. No share link is issued.
