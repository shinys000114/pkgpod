# Contributing to pkgpod

Use English for pull requests, commits and documentation. Use a short
subsystem prefix and an imperative subject. Include the reason for the
change, relevant tests, coauthors and any work submitted for others.
Run the [checks](docs/verification.md) relevant to your change.
Keep local work logs and private deployment details out of commits.

The current license is [AGPL-3.0-only](LICENSE).
The [relicensing agreement](CONTRIBUTOR-AGREEMENT-0.1.md) is an inactive
draft. No consent is being collected. It would preserve contributor ownership
and permit later GPL-3.0-only or Apache-2.0 releases. The latter may allow
closed modifications. Existing grants remain in force.

Document the origin, terms, changes and required notices of third-party
material. Review dependency changes [per build](THIRD-PARTY.md). Keep
personal and employer records private.

## Maintainer review

Before activation, obtain legal review of the recipient, effective date,
jurisdiction, patent scope and termination, individual and corporate assent,
and access and retention rules for evidence. Freeze the final version and
update the form, document links, tool and hash together. A DCO sign-off
alone does not establish permission to relicense.

After activation, verify each owner's authority and explicit consent for
every affected commit. Include coauthors, delegated patches and imported
changes. Review added commits again. Hold ambiguous changes and retain
a mapping to the merged commits. Recheck the rights, third-party exceptions
and notices for the exact target tag. Never infer retroactive consent.

## Offline format check

Use synthetic examples in a private directory. Draft 0.1 SHA-256 is
`0c2208fbb702433b3332a2f800350780db80cfcf220c86f646b872c4cf5fbedd`. Prepare the scope independently of the contributor records.
Include all original owners for each commit. Git authorship alone is insufficient.

```json
{
  "pr": "https://github.com/shinys000114/pkgpod/pull/123",
  "contributors": [{
    "account": "sample", "version": "0.1",
    "sha256": "0c2208fbb702433b3332a2f800350780db80cfcf220c86f646b872c4cf5fbedd",
    "commits": ["FULL_ORIGINAL_SHA"],
    "time": "2026-01-01T00:00:00Z", "explicit_consent": true,
    "evidence": "private evidence URL", "authority": "authority record",
    "third_party_review": "third-party review"
  }]
}
```

```json
{
  "pr": "https://github.com/shinys000114/pkgpod/pull/123",
  "base": "FULL_BASE_SHA",
  "head": "FULL_HEAD_SHA",
  "commits": {"FULL_ORIGINAL_SHA": ["sample", "coauthor"]}
}
```

```sh
python3 -B tools/contributions.py /path/to/sample.json --scope /path/to/scope.json \
  --base "$BASE_SHA" --head "$HEAD_SHA" --json
```

Run from a full checkout. The tool checks records without executing PR code
or posting on GitHub. Missing records or mismatches return hold and exit 1.
A match returns ready_for_review. Without a scope it reports record_only.
The draft never authorizes a merge.
