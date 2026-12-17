# SPDX-License-Identifier: AGPL-3.0-only
"""Merge pinned fork snapshots through a real CLI and a temporary server."""
import files
import registry


PARENT = "builds"
FORK = "candidate"
SHARED = "bin/tool for linux"


def merge(branch_version, base, request):
    return ["repo", "merge", PARENT, "--branch", FORK, "--version", str(branch_version),
            "--expected-version", str(base), "--request-id", request]


class Merge(registry.Fixture):
    def setUp(self):
        super().setUp()
        self.cli("repo", "create", PARENT)
        self.edit(PARENT, 0, {SHARED: b"old tool", "manual": b"old manual",
                              "discard": b"obsolete", "common": b"old"})
        fork = self.cli("repo", "fork", PARENT, "--to", FORK, "--version", "1")
        self.assertEqual((fork["version"], fork["source_version"]), (1, 1))

    def edit(self, repo, base, changes):
        args = ["file", "publish", repo, "--expected-version", str(base),
                "--request-id", f"edit-{base}"]
        for pos, (path, value) in enumerate(changes.items()):
            if value is None:
                args.extend(["--delete", path])
            else:
                local = self.root / f"input {pos}"
                local.write_bytes(value)
                args.extend(["--put", f"{path}={local}"])
        self.assertEqual(self.cli(*args)["version"], base + 1)

    def test_conflicts_delete_resolution_and_exact_replay(self):
        self.edit(PARENT, 1, {SHARED: b"parent", "manual": b"updated",
                              "parent": b"local", "common": b"same"})
        self.edit(FORK, 1, {SHARED: b"branch", "manual": None, "discard": None,
                            "added": b"from fork", "common": b"same"})
        command = merge(2, 2, "reviewed")
        preview = self.cli(*command, "--dry-run")
        self.assertEqual((preview["ancestor"], preview["conflicts"]), (1, 2))
        choices = {entry["path"]: entry for entry in preview["entries"]}
        self.assertEqual(choices[SHARED]["ancestor"], files.entry(SHARED, b"old tool"))
        self.assertEqual(choices[SHARED]["side"], "conflict")
        self.assertEqual(choices["manual"]["side"], "conflict")
        self.assertIsNone(choices["manual"]["incoming"])
        self.assertEqual(choices["parent"]["side"], "current")
        self.assertEqual(choices["added"]["side"], "incoming")
        plain = self.run_tool(files.options.bin, "--server", self.url, *command, "--dry-run")
        self.assertIn("2 unresolved conflicts", plain)
        self.assertIn(SHARED, plain)
        self.cli(*command, status=3)
        self.assertEqual(self.cli("file", "list", PARENT)["version"], 2)

        keep = ["--resolve", "manual=current"]
        accept = ["--resolve", f"{SHARED}=incoming"]
        self.cli(*command, *keep, *keep, status=2)
        self.assertEqual(self.cli(*command, *accept, "--dry-run")["conflicts"], 1)
        self.assertEqual(self.cli(*command, *accept, *keep, "--dry-run")["conflicts"], 0)
        # The candidate can move while the reviewed version stays pinned.
        self.edit(FORK, 2, {"added": b"later"})
        merged = self.cli(*command, *accept, *keep)
        self.assertEqual(merged["version"], 3)
        self.restart()
        self.assertEqual(self.cli(*command, *keep, *accept), merged)
        self.cli(*command, *keep, "--resolve", f"{SHARED}=current", status=3)
        self.check_snapshot(3, {SHARED: b"branch", "manual": b"updated", "parent": b"local",
                                "common": b"same", "added": b"from fork"})
        self.assertEqual(self.cli(*merge(2, 3, "again"))["version"], 3)

        followup = merge(3, 3, "next")
        self.assertEqual(self.cli(*followup, "--dry-run")["conflicts"], 0)
        self.assertEqual(self.cli(*followup)["version"], 4)
        self.assertEqual(self.download("added", 4)[0], b"later")
        self.assertEqual(self.download("manual", 4)[0], b"updated")

    def test_stale_review_and_unrelated_repository(self):
        self.edit(FORK, 1, {"manual": None})
        command = merge(2, 1, "delete-manual")
        self.assertEqual(self.cli(*command, "--dry-run")["conflicts"], 0)
        self.edit(PARENT, 1, {"manual": b"parent update"})
        self.cli(*command, status=3)
        self.assertEqual(self.download("manual", 2)[0], b"parent update")
        self.cli("repo", "create", "unrelated")
        self.cli("repo", "merge", "unrelated", "--branch", FORK, "--version", "2",
                 "--expected-version", "0", "--request-id", "wrong", "--dry-run", status=2)
        fresh = merge(2, 2, "delete-reviewed")
        self.assertEqual(self.cli(*fresh, "--dry-run")["conflicts"], 1)
        self.assertEqual(self.cli(*fresh, "--resolve", "manual=incoming")["version"], 3)
        self.download("manual", 3, expected_status=404)


if __name__ == "__main__":
    registry.main(Merge)
