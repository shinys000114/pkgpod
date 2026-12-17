#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Reconcile selected GitHub projects with pinned pkgpod artifacts on a trusted runner."""

import argparse
from contextlib import closing
import fcntl
from hashlib import sha256
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
import github_app
import github_release as release
from github_session import API, encode, inspect_build, parse, require


class Retry(Exception):
    """No confirmed external result. Re-read the destination before writing."""


def number(n):
    require(type(n) is int and 0 < n < 2**63, "expected a positive ID")
    return n


def commit(value):
    require(re.fullmatch("[a-f0-9]{40}", value), "expected a commit SHA")
    return value


def name(value):
    require(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value), "invalid pkgpod name")
    return value


def github(route, method="GET", data=None):
    cmd = ["gh", "api", "--hostname", "github.com", "--method", method, route, "--include"]
    if data is not None:
        cmd += ["--input", "-"]
    # Never forward the pkgpod principal to the GitHub client.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PKGPOD_")}
    result = subprocess.run(cmd, input=encode(data) if data is not None else None,
                            capture_output=True, env=env, timeout=90)
    header, _, body = result.stdout.replace(b"\r\n", b"\n").partition(b"\n\n")
    match = re.match(rb"HTTP/\S+ (\d+)", header)
    if not match:
        raise Retry("github-unavailable")
    status = int(match[1])
    if status == 429 or (status == 403 and re.search(
            rb"(?im)^(?:x-ratelimit-remaining:\s*0|retry-after:)", header)):
        raise Retry("rate-limited")
    if status == 202:
        raise Retry("accepted-unconfirmed")
    if status >= 500 or status == 408:
        raise Retry("github-unavailable")
    require(not result.returncode and status in (200, 201), f"GitHub HTTP {status}")
    return parse(body)


def pages(route, field=None):
    separator = "&" if "?" in route else "?"
    for page in range(1, 101):
        result = github(f"{route}{separator}per_page=100&page={page}")
        rows = result[field] if field else result
        require(isinstance(rows, list) and len(rows) <= 100, "invalid GitHub page")
        yield from rows
        if len(rows) < 100:
            return
    raise ValueError("too many pages to determine a unique match")


def one(rows):
    matches = list(rows)
    require(len(matches) <= 1, "ambiguous GitHub record, review the duplicates")
    return matches[0] if matches else None


class Project:
    def __init__(self, args, db):
        self.args, self.db = args, db
        self.source = args.repository.lower()
        release.identity(self.source, "selection")
        self.root = "repos/" + self.source
        doc = parse(args.config.read_bytes())
        require(doc["version"] == 1, "unsupported integration version")
        self.install = doc["installations"].get(str(number(args.installation)))
        require(self.install and self.install.get("enabled") is True, "installation is disabled")
        self.project = self.install["repositories"].get(self.source)
        require(self.project, "repository is not selected for this installation")
        self.repo_id = number(self.project["id"])
        os.environ["PUBLISH_REPOSITORY"] = self.project["pkgpod"]
        os.environ["PUBLISH_URL"] = os.environ.get("PKGPOD_SERVER", "")
        self.api = API()
        self.project_path = f"{self.api.repo_path}/github/{args.installation}/{self.repo_id}"
        self.selection = parse(args.selection.read_bytes()) if args.selection else None
        if args.managed:
            self.selection = self.api.request(self.project_path)
        if self.selection is not None:
            self.project, self.expected_private = github_app.restrict(
                self.selection, args.installation, self.source, self.install, self.project)
        self.features = self.project["features"]
        require(isinstance(self.features, list) and
                set(self.features) <= {"checks", "comment", "branch", "release", "candidate", "environment", "deployment"},
                "unknown integration feature")
        if os.getenv("GITHUB_REPOSITORY_ID"):
            require(str(self.repo_id) == os.environ["GITHUB_REPOSITORY_ID"], "workflow repository changed")
        if os.getenv("GITHUB_EVENT_PATH"):
            event = parse(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
            if event.get("installation"):
                require(event["installation"]["id"] == args.installation, "event installation mismatch")
        self.scope = sha256(encode([args.installation, self.repo_id, self.api.repo, self.api.url])).hexdigest()
        self.policy = sha256(encode([self.install["app_id"], self.install["bot_id"],
                                     self.project, self.api.url])).hexdigest()

    def connect(self):
        match = one(item for item in pages("installation/repositories", "repositories")
                    if item["id"] == self.repo_id)
        require(match and match["full_name"].lower() == self.source, "installation selection changed")
        self.private = match["private"] is True
        if self.selection is not None:
            require(self.private == self.expected_private, "repository visibility changed")

    def release(self, request):
        require(self.project["publisher"] == "github-actions", "choose one GitHub release owner")
        tag, version = request["tag"], number(request["version"])
        prefix = release.identity(self.source, tag)
        remote = release.describe(self.source, tag, read=github)
        data = release.encoded(remote)
        digest = sha256(data).hexdigest()
        require(digest == request["manifest_sha256"] and remote["commit"] == commit(request["sha"]),
                "published Release differs from the reviewed manifest")
        snapshot = self.api.request(self.api.repo_path + f"/files?version={version}")
        found = {item["path"]: (item["size"], item["sha256"]) for item in snapshot["files"]
                 if item["path"].startswith(prefix + "/")}
        expected = {prefix + "/assets/" + a["name"]: (a["size"], a["digest"][7:])
                    for a in remote["assets"]}
        expected[prefix + "/release.json"] = (len(data), digest)
        missing = len(expected.keys() - found.keys())
        unexpected = len(found.keys() - expected.keys())
        different = sum(found[k] != expected[k] for k in found.keys() & expected.keys())
        return dict(status="mismatch" if missing + unexpected + different else "matched",
                    missing=missing, unexpected=unexpected, different=different, version=version,
                    release_id=remote["release_id"], commit=remote["commit"],
                    manifest_sha256=digest, assets=len(remote["assets"]))

    def candidate(self, request):
        archive = self.release(request)
        require(archive["status"] == "matched", "candidate archive is incomplete")
        rule = self.project["candidate"]
        require(rule["tag_prefix"] and request["tag"].startswith(rule["tag_prefix"]),
                "tag is not mapped to release candidates")
        key = sha256(encode([self.scope, request["tag"]])).hexdigest()[:24]
        bundle = name(rule["bundle_prefix"] + key)
        pins = [{"repo": self.api.repo, "version": request["version"]}]
        for repo, version in sorted(request.get("members", {}).items()):
            require(repo in rule["members"] and repo != self.api.repo, "member is not mapped")
            pins.append({"repo": name(repo), "version": number(version)})
        require(set(rule["members"]) == set(request.get("members", {})), "missing candidate members")
        route = self.api.root + "/bundles"
        existing = self.api.request(route + "/" + bundle, missing=True)
        if not existing and self.args.apply:
            existing = self.api.request(route, encode({"name": bundle, "pins": pins}))
        if existing:
            require(sorted(existing["pins"], key=lambda p: p["repo"]) ==
                    sorted(pins, key=lambda p: p["repo"]), "tag already names a different candidate")
        return dict(status="frozen" if existing else "ready", bundle=bundle,
                    digest=existing["digest"] if existing else None,
                    release_id=archive["release_id"], commit=request["sha"], version=request["version"])

    def preview(self, pr, version, expires):
        # Only references created and acknowledged by this journal can be retired.
        suffix = sha256(encode([self.scope, pr, version])).hexdigest()[:20]
        ref = f"pr-{pr}-{suffix}"
        match = self.db.execute("SELECT 1 FROM previews WHERE scope=? AND ref=? AND policy=?",
                                (self.scope, ref, self.policy)).fetchone()
        if not match:
            self.api.request(self.api.repo_path + "/refs", encode(
                dict(action="branch", name=ref, expected=0, version=version)))
            self.db.execute("INSERT INTO previews VALUES (?,?,?,?,?,?)",
                            (self.scope, ref, self.policy, pr, version, expires))
            self.db.commit()
        return ref

    def expire(self):
        expired = self.db.execute("""SELECT ref,version FROM previews
            WHERE scope=? AND policy=? AND expires<=unixepoch()""", (self.scope, self.policy)).fetchall()
        retired = 0
        for ref, version in expired:
            refs = self.api.request(self.api.repo_path + "/refs")
            current = one(row for row in refs["refs"] if row["name"] == ref)
            if current:
                if (current["kind"] != "branch" or current["version"] != version or
                        refs["default_branch"] == ref or any(row["kind"] == "fixed" and
                        row["version"] == version for row in refs["refs"])):
                    continue
                pin = {"repo": self.api.repo, "version": version}
                if any(pin in b["pins"] for b in self.api.request(self.api.root + "/bundles")):
                    continue
                self.api.request(self.api.repo_path + "/refs", encode(
                    dict(action="delete", name=ref, expected=version, version=0)))
                retired += 1
            self.db.execute("DELETE FROM previews WHERE scope=? AND ref=?", (self.scope, ref))
            self.db.commit()
        return retired

    def run(self, request):
        run_id, attempt = number(request["run_id"]), number(request["attempt"])
        run = github(f"{self.root}/actions/runs/{run_id}")
        require(run["id"] == run_id and run["workflow_id"] == number(self.project["workflow_id"])
                and run["repository"]["id"] == self.repo_id, "workflow does not match policy")
        if request["kind"] == "checks" and run["run_attempt"] > attempt:
            return None
        require(run["run_attempt"] == attempt and run["head_sha"] == commit(request["sha"]),
                "superseded workflow attempt or commit")
        return run

    def build(self, request, run, tested):
        job = request["request_id"]
        require(re.fullmatch("ghb-[a-f0-9]{64}", job), "expected a build request ID")
        receipt = self.api.job(job)
        meta, files, digest = inspect_build(self.api, job, receipt)
        source = meta["plan"]["source"]
        require(source["repository"].lower() == self.source and source["sha"] == tested
                and source["run_id"] == str(run["id"]), "build is for another run or commit")
        return source, receipt, files, digest

    def branch(self, request):
        run = self.run(request)
        source, receipt, _, digest = self.build(request, run, request["sha"])
        ref = source["ref"]
        rule = self.project["branches"].get(ref)
        require(rule and source["event_name"] == run["event"] == "push"
                and ref == "refs/heads/" + run["head_branch"], "branch is not mapped")
        label = name(rule["label_prefix"] + str(run["id"]))
        path = self.api.repo_path + "/refs"
        existing = one(r for r in self.api.request(path)["refs"] if r["name"] == label)
        if existing:
            require(existing["kind"] == "fixed" and existing["version"] == receipt["version"],
                    "branch build already identifies another version")
        elif self.args.apply:
            self.api.request(path, encode(dict(action="fixed", name=label, expected=0,
                                               version=receipt["version"])))
        return dict(status="pinned" if existing or self.args.apply else "ready", label=label,
                    version=receipt["version"], commit=source["sha"], manifest_sha256=digest)

    def checks(self, request):
        pr = number(request["pr"])
        pull = f"{self.root}/pulls/{pr}"
        latest = github(pull)
        sha = commit(request["sha"])
        if latest["head"]["sha"] != sha:
            return {"status": "superseded"}
        closed = latest["state"] == "closed"
        run = self.run(request)
        if run is None:
            return {"status": "superseded"}
        require(any(item.get("number") == pr for item in run["pull_requests"]),
                "workflow does not identify this PR")
        tested = commit(request["tested_sha"])
        require(tested in (sha, latest.get("merge_commit_sha")), "unexpected tested commit")
        source, receipt, files, digest = self.build(request, run, tested)
        require(source["event_name"] == "pull_request" and run["event"] == "pull_request" and
                source["ref"] in (f"refs/pull/{pr}/merge", f"refs/pull/{pr}/head"), "unexpected PR ref")
        version = receipt["version"]
        ttl = number(self.project["preview_seconds"])
        require(ttl <= 90 * 86400, "preview period exceeds 90 days")
        expires = receipt["created_at"] + ttl
        expiry = closed or expires <= time.time()
        required = self.project["required"]
        require(isinstance(required, list) and required and len(set(required)) == len(required),
                "expected unique required paths")
        matched = sum(item in files for item in required)
        passed = matched == len(required) and request["passed"] is True
        result = dict(status="expired" if expiry else "passed" if passed else "failed",
                      version=version, manifest_sha256=digest, expires_at=expires,
                      head_sha=sha, tested_sha=tested, matched=matched, required=len(required))
        run_url = f"https://github.com/{self.source}/actions/runs/{run['id']}/attempts/{run['run_attempt']}"
        summary = (f"Artifacts verified: {matched}/{len(required)}. "
                   f"Head `{sha}` · tested `{tested}`. [Actions run]({run_url})")
        if self.private and self.project.get("private_links") is True and not expiry:
            summary += f"\n\n[Pinned preview v{version}]({self.api.url.rstrip('/')}/#/{self.api.repo}/files/{version})"
        scope = f"pkgpod:{self.scope[:20]}:pr:{pr}"
        rank = (number(run["run_number"]), request["attempt"])
        external = f"{scope}:{rank[0]}:{rank[1]}"
        # A newer attempt supersedes this one even when the head SHA is unchanged.
        checks = list(pages(f"{self.root}/commits/{sha}/check-runs?filter=all", "check_runs"))
        own = [c for c in checks if c["app"]["id"] == self.install["app_id"] and
               (c.get("external_id") or "").startswith(scope + ":")]
        for item in own:
            if tuple(map(int, item["external_id"].split(":")[-2:])) > rank:
                return {"status": "superseded"}
        existing = one(c for c in own if c["external_id"] == external)
        if not self.args.apply:
            return result
        if self.project.get("preview_branch") is True:
            if closed:
                grace = number(self.project["close_grace_seconds"])
                self.db.execute("""UPDATE previews SET expires=min(expires,unixepoch()+?)
                                   WHERE scope=? AND policy=? AND pr=?""",
                                (grace, self.scope, self.policy, pr))
                self.db.commit()
            elif not expiry and passed:
                result["branch"] = self.preview(pr, version, expires)
        output = {"title": f"pkgpod · PR #{pr} · {result['status']}", "summary": summary}
        conclusion = "success" if passed else "failure"
        if (existing or not expiry) and not (existing and existing.get("conclusion") == conclusion
                and existing.get("output", {}).get("summary") == summary
                and existing.get("output", {}).get("title") == output["title"]):
            data = dict(name="pkgpod / artifacts", details_url=run_url, external_id=external,
                        status="completed", conclusion=conclusion, output=output)
            route = self.root + "/check-runs"
            if existing:
                github(f"{route}/{number(existing['id'])}", "PATCH", data)
            else:
                github(route, "POST", dict(data, head_sha=sha))
        if "comment" in self.features:
            marker = f"<!-- {scope} -->"
            thread = f"{self.root}/issues/{pr}/comments"
            prior = one(c for c in pages(thread) if c["user"]["id"] == self.install["bot_id"]
                        and c["body"].startswith(marker + "\n"))
            current = github(pull)
            if current["head"]["sha"] != sha or current["state"] != latest["state"]:
                return {"status": "superseded"}
            body = f"{marker}\n**{output['title']}**\n\n{summary}"
            if prior and body != prior["body"]:
                github(f"{self.root}/issues/comments/{number(prior['id'])}", "PATCH", {"body": body})
            elif not prior and not expiry:
                github(thread, "POST", {"body": body})
        return result

    def plan(self, request):
        plan_id = request["plan_id"]
        require(re.fullmatch("op-[a-f0-9]{32}", plan_id), "expected a saved operation plan")
        env = request["environment"]
        rule = self.project["environments"].get(env)
        require(rule, "environment is not mapped")
        route = self.api.root + "/operations/plans/" + plan_id
        plan = self.api.request(route)
        change = plan["preview"]["input"]
        require(change["action"] in ("channel.promote", "channel.rollback")
                and change["action"] == request["action"] and rule["channel"] == change["target"]
                and change["subject"] == name(request["bundle"]) and change["base"] == request["base"]
                and plan["preview"]["digest"] == request["digest"], "changed plan or bundle")
        bundle = self.api.request(self.api.root + "/bundles/" + change["subject"])
        require(bundle["digest"] == request["digest"] and
                {"repo": self.api.repo, "version": number(request["version"])} in bundle["pins"],
                "unexpected bundle digest or missing repository pin")
        return plan, route, rule

    def environment(self, request):
        plan, route, rule = self.plan(request)
        change = plan["preview"]["input"]
        preview = dict(action=change["action"], previous=plan["preview"]["previous"],
                       bundle=change["subject"], digest=request["digest"], channel=change["target"],
                       plan_id=plan["plan_id"], environment=request["environment"])
        key = sha256(encode(request)).hexdigest()
        if plan["result"] is None:
            run = self.run(request)
            tag = request["tag"]
            release.identity(self.source, tag)
            require(rule["tag_prefix"] and tag.startswith(rule["tag_prefix"]) and
                    run["head_branch"] == tag and run["event"] in ("push", "workflow_dispatch"),
                    "tag is not mapped to this environment")
            ref = quote("refs/tags/" + tag, safe="")
            require(github(self.root + "/commits/" + ref)["sha"] == request["sha"],
                    "tag no longer points to the reviewed commit")
            require(self.release(request)["status"] == "matched", "release does not match the pinned archive")
            # The environment review and the server's own saved plan are
            # independent conditions. Never promote by directly setting a channel.
            reviews = github(f"{self.root}/actions/runs/{run['id']}/approvals")
            relevant = [r for r in reviews if any(e["id"] == number(rule["id"])
                        and e["name"] == request["environment"] for e in r["environments"])]
            approved = {number(r["user"]["id"]) for r in relevant if r["state"] == "approved"}
            require(len(approved) >= number(rule["minimum_approvals"]) and
                    not any(r["state"] == "rejected" for r in relevant), "environment approval required")
            preview["reviewers"] = sorted(approved)
            current = self.api.request(self.api.root + "/channels/" + change["target"], missing=True)
            require((current["generation"] if current else 0) == change["base"] and
                    (current["bundle"]["name"] if current else "") == preview["previous"],
                    "channel advanced, review a fresh plan")
            require(plan["expires_at"] > time.time(), "pkgpod plan expired")
            if not self.args.apply:
                return dict(preview, status="ready")
            # Save the reviewed identity before the call. A crash may hide a
            # successful reply, but cannot turn a different plan into ours.
            self.db.execute("INSERT OR REPLACE INTO grants VALUES (?,?,?,?)",
                            (self.scope, key, self.policy, encode(preview)))
            self.db.commit()
            plan = self.api.request(route + "/apply", b"{}")
        else:
            granted = self.db.execute("SELECT preview FROM grants WHERE scope=? AND id=? AND policy=?",
                                      (self.scope, key, self.policy)).fetchone()
            require(granted, "plan was applied outside this integration")
            preview = parse(granted[0])
        result = plan["result"]
        require(result and result["version"] == change["base"] + 1, "unconfirmed channel receipt")
        if "deployment" in self.features:
            preview["deployment"] = "pending"
        return dict(preview, status="applied", generation=result["version"], actor=result["actor"],
                    applied_at=result["applied_at"])

    def deployment(self, request):
        plan, _, _ = self.plan(request)
        require(plan["result"], "the channel has not moved")
        require(any(kind == "environment" and result["status"] == "applied" and
                    all(original.get(key) == request[key] for key in ("plan_id", "sha", "environment", "digest"))
                    for kind, original, result, _ in self.history()), "no matching approved deployment")
        route = self.root + "/deployments/" + str(number(request["deployment_id"]))
        deployment = github(route)
        link = deployment["payload"]
        if isinstance(link, str):
            link = parse(link)
        require(deployment["id"] == request["deployment_id"]
                and deployment["environment"] == request["environment"]
                and deployment["sha"] == commit(request["sha"])
                and all(link.get(key) == request[key] for key in ("bundle", "digest", "plan_id")),
                "deployment does not identify this approved bundle")
        statuses = github(route + "/statuses?per_page=1")
        status = statuses[0] if statuses else {}
        state = status.get("state", "pending")
        require(state in ("pending", "queued", "in_progress", "success", "error", "failure", "inactive"),
                "unexpected deployment state")
        return dict(status=state, deployment_id=request["deployment_id"], status_id=status.get("id"),
                    reported_at=status.get("created_at"), generation=plan["result"]["version"],
                    applied_at=plan["result"]["applied_at"], plan_id=plan["plan_id"],
                    action=request["action"], bundle=request["bundle"])

    def record(self, key, request, result):
        self.db.execute("""INSERT INTO records VALUES (?, ?, ?, ?, ?, ?, unixepoch())
                        ON CONFLICT(scope,id) DO UPDATE SET receipt=excluded.receipt,
                          updated=excluded.updated""",
                        (self.scope, key, self.policy, request["kind"], encode(request), encode(result)))
        self.db.commit()

    def execute(self, request):
        kind = request["kind"]
        require(kind in ("checks", "branch", "release", "candidate", "environment", "deployment") and kind in self.features,
                "feature is disabled")
        key = sha256(encode(request)).hexdigest()
        prior = self.db.execute("SELECT policy, receipt FROM records WHERE scope=? AND id=?",
                                (self.scope, key)).fetchone()
        if prior:
            require(prior[0] == self.policy, "selection changed, review the request")
            previous = parse(prior[1])
            if kind == "environment" and previous["status"] == "applied":
                return previous
        if self.args.apply:
            self.record(key, request, {"status": "queued"})
        try:
            self.connect()
            result = getattr(self, kind)(request)
        except Retry as error:
            result = {"status": str(error)}
        except (OSError, HTTPException, subprocess.TimeoutExpired):
            result = {"status": "transport-error"}
        except (KeyError, ValueError, TypeError):
            if self.args.apply:
                self.record(key, request, {"status": "blocked"})
            raise
        if self.args.apply:
            self.record(key, request, result)
        return result

    def history(self, current_policy=False):
        for kind, data, receipt, updated in self.db.execute(
                "SELECT kind,request,receipt,updated FROM records "
                "WHERE scope=? AND (?=0 OR policy=?) ORDER BY updated,rowid",
                [self.scope, current_policy, self.policy]).fetchall():
            yield kind, parse(data), parse(receipt), updated

    def run_command(self):
        if self.args.mode == "status":
            records = [dict(kind=k, updated=ts, **result) for k, _, result, ts in self.history()]
            deployments = {}
            for entry in records:
                if entry["kind"] == "deployment" and "plan_id" in entry:
                    deployments[entry["plan_id"]] = entry["status"]
            for entry in records:
                if entry["kind"] == "environment" and entry.get("plan_id") in deployments:
                    entry["deployment"] = deployments[entry["plan_id"]]
            return dict(status="local", enabled=self.features, records=records)
        if self.args.mode == "selection":
            self.connect()
            return dict(status="selected", enabled=self.features, private=self.private,
                        repository_id=self.repo_id, installation_id=self.args.installation)
        if self.args.mode in ("sync", "sweep"):
            require(self.args.apply, "sync and sweep require --apply")
            results = []
            retired = self.expire() if self.args.mode == "sweep" else 0
            for kind, request, old, _ in self.history():
                # Never replay an administrative decision or a completed publication.
                if kind in ("environment", "candidate", "branch"):
                    continue
                if self.args.mode == "sweep":
                    if kind != "checks" or old["status"] not in ("passed", "failed"):
                        continue
                elif old["status"] not in RETRY:
                    continue
                try:
                    results.append(self.execute(request))
                except (ValueError, KeyError, TypeError):
                    results.append({"status": "blocked"})
            outcomes = {result["status"] for result in results}
            status = "blocked" if outcomes & {"blocked", "mismatch", "error", "failure"} else (
                "pending" if outcomes & RETRY else "synced")
            return {"status": status, "count": len(results), "retired": retired}
        require(self.args.request, "provide a trusted request file")
        return self.execute(parse(self.args.request.read_bytes()))


RETRY = {"queued", "accepted-unconfirmed", "github-unavailable", "rate-limited",
         "transport-error", "pending", "in_progress"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["selection", "inspect", "status", "sync", "sweep"])
    parser.add_argument("--config", type=Path, required=True)
    policy = parser.add_mutually_exclusive_group()
    policy.add_argument("--selection", type=Path, help="Reviewed installation selection exported by pkgpod")
    policy.add_argument("--managed", action="store_true", help="Read current target selection from pkgpod")
    parser.add_argument("--report", type=Path, help="Write a compact installation status report")
    parser.add_argument("--sequence", type=int, help="Monotonic report sequence for this installation")
    parser.add_argument("--installation", type=int, required=True)
    parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--request", type=Path)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.report:
        require((args.selection or args.managed) and args.mode == "status" and args.sequence and args.sequence > 0,
                "reports require status mode, a managed selection and a positive --sequence")
    if args.managed and args.mode == "status" and args.apply:
        require(args.sequence and args.sequence > 0, "provide a positive --sequence for managed reporting")
    args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    # One private journal per runner group. A lost write response is reconciled
    # by stable GitHub identities, even after this process is interrupted.
    with (args.state / "lock").open("a") as lock, closing(sqlite3.connect(args.state / "links.sqlite")) as db:
        fcntl.flock(lock, fcntl.LOCK_EX)
        db.execute("""CREATE TABLE IF NOT EXISTS records(
                      scope TEXT,id TEXT,policy TEXT,kind TEXT,request BLOB,receipt BLOB,updated INTEGER,
                      PRIMARY KEY(scope,id))""")
        db.execute("""CREATE TABLE IF NOT EXISTS grants(
                      scope TEXT,id TEXT,policy TEXT,preview BLOB,PRIMARY KEY(scope,id))""")
        db.execute("""CREATE TABLE IF NOT EXISTS previews(
                      scope TEXT,ref TEXT,policy TEXT,pr INTEGER,version INTEGER,expires INTEGER,
                      PRIMARY KEY(scope,ref))""")
        project = Project(args, db)
        result = project.run_command()
        post_report = args.managed and args.mode == "status" and args.apply
        if args.report or post_report:
            payload = github_app.report(project, args.sequence)
            if args.report:
                with args.report.open("x", encoding="utf-8") as report:
                    json.dump(payload, report, sort_keys=True)
            if post_report:
                project.api.request(project.project_path, encode(payload))
    public = {"status": result["status"]} if os.getenv("GITHUB_ACTIONS") == "true" else result
    print(json.dumps(public, sort_keys=True))
    if os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            print("status=" + result["status"], file=out)
            if result["status"] == "frozen":
                print("bundle=" + result["bundle"], file=out)
                print("digest=" + result["digest"], file=out)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            print("### pkgpod synchronization\n\nResult: `" + result["status"] + "`", file=out)
    if result["status"] in RETRY | {"blocked", "mismatch", "failed", "error", "failure"}:
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error, HTTPException) as error:
        sys.exit(f"github integration: {error}")
