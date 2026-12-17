#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Configure protected GitHub environments from a trusted administrator workstation."""
import argparse
from datetime import datetime, timezone
from getpass import getpass
import json
import os
import re
import subprocess
import sys
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def gh(*args, data=None):
    result = subprocess.run(["gh", *args], input=data, text=True, check=True,
                            stdout=subprocess.PIPE, timeout=60)
    return result.stdout


def api(path, method="GET", **fields):
    command = ["api", path, "--method", method]
    if fields:
        command.extend(["--input", "-"])
    return json.loads(gh(*command, data=json.dumps(fields) if fields else None))


def environment(project, suite, reviewer, existing):
    name = "pkgpod-apt-" + suite
    url = f"repos/{project}/environments/{name}"
    policies = {("tag", "v*.*.*")} if suite == "main" else {("branch", "dev"), ("tag", "v*-rc*")}
    if name not in existing:
        fields = {"deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}}
        if suite == "main":
            fields["reviewers"] = [{"type": "User", "id": reviewer}]
        api(url, "PUT", **fields)
        for kind, pattern in sorted(policies):
            api(url + "/deployment-branch-policies", "POST", type=kind, name=pattern)
    # Never relax an existing environment's policy or insert credentials into
    # an environment which is accessible to other branches.
    info = api(url)
    if not (info.get("deployment_branch_policy") or {}).get("custom_branch_policies"):
        raise ValueError(f"Review the deployment restrictions for {name}")
    rules = api(url + "/deployment-branch-policies?per_page=100")
    if (rules["total_count"] != len(policies) or
            {(r["type"], r["name"]) for r in rules["branch_policies"]} != policies):
        raise ValueError(f"Expected {name} restrictions {sorted(policies)}")
    if suite == "main" and not any(rule["type"] == "required_reviewers" for rule in info["protection_rules"]):
        raise ValueError("Require deployment review for pkgpod-apt-main")
    return name


def preflight(cli, server, env):
    """Check both ends before prompting for credentials or changing GitHub."""
    issues = []
    help_text = subprocess.run([cli, "token", "delegate", "--help"], env=env,
                               capture_output=True, text=True, timeout=15)
    if help_text.returncode or "apt.refresh" not in help_text.stdout:
        issues.append(f"The CLI at {cli} lacks apt.refresh. Upgrade it or select the new binary with --cli.")
    url = server.rstrip("/") + "/api/v1/openapi.json"
    request = Request(url, headers={"User-Agent": "pkgpod-apt-setup/1", "Cache-Control": "no-cache"})
    try:
        with urlopen(request, timeout=15) as response:
            routes = json.loads(response.read(4 << 20))["paths"]
        if "post" not in routes.get("/api/v1/repos/{name}/distribution/refresh", {}):
            issues.append(f"The server at {server} lacks apt.refresh. Upgrade and restart the service "
                          "behind this URL. Check its executable and reverse proxy target.")
    except (KeyError, ValueError, AttributeError, TypeError, OSError) as error:
        # A gateway may hide the spec while still forwarding authenticated API calls.
        print(f"Cannot verify {url} ({type(error).__name__}). The token preview will check permissions.",
              file=sys.stderr)
    if issues:
        raise RuntimeError("\n".join(issues))


def cli_error(params, result):
    operation = "token preview" if "--preview" in params else params[0]
    scope = " for " + params[params.index("--prefix") + 1] if "--prefix" in params else ""
    # Never echo CLI streams. A login or issuance response may contain credentials.
    try:
        problem = json.loads(result.stderr)
    except ValueError:
        problem = {}
    status = problem.get("status") if isinstance(problem, dict) else None
    if not isinstance(status, int):
        status = None
    hint = {401: "Check the credentials and session lifetime.",
            403: "Verify the account is an active server administrator.",
            404: "Check the repository name and management URL.",
            400: "Check apt.refresh support and the delegation policy.",
            422: "Check the server version and delegation fields."}.get(
                status, "Check CLI and server compatibility.")
    reason = f"HTTP {status}" if isinstance(status, int) else f"exit {result.returncode}"
    return RuntimeError(f"pkgpod {operation}{scope} failed ({reason}). {hint}")


def configure(args):
    parsed = urlsplit(args.server)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or
            parsed.query or parsed.fragment or not re.fullmatch(r"[\w.-]+/[\w.-]+", args.github)):
        raise ValueError("Use an HTTPS management URL and GitHub owner/repository")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PKGPOD_", "GH_", "GITHUB_"))}
    preflight(args.cli, args.server, env)
    if not sys.stdin.isatty():
        raise ValueError("Use an interactive terminal")
    if os.getenv("GH_DEBUG") or os.getenv("GH_HOST", "github.com") != "github.com":
        raise ValueError("Disable GH_DEBUG and use github.com")
    project = args.github
    info = api("repos/" + project)
    if not info["permissions"]["admin"]:
        raise ValueError("Sign in to gh with repository administration rights")
    reviewer = api("user")["id"]
    existing = {item["name"] for item in api(f"repos/{project}/environments?per_page=100")["environments"]}
    if len(existing) >= 100:
        raise ValueError("Check the existing deployment environments manually")

    def cli(*params, password=None):
        result = subprocess.run([args.cli, "--server", args.server, "--json", *params], env=env,
                                input=password, capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise cli_error(params, result)
        return json.loads(result.stdout)

    print(f"Target {project}, management {args.server}, APT repository {args.repo}")
    if input("Set both environment secrets and enable future APT publications? [y/N] ").lower() != "y":
        return
    env["PKGPOD_TOKEN"] = cli("login", "--name", args.admin, "--password-stdin",
                              password=getpass("pkgpod password: ") + "\n")["token"]
    try:
        policies = {}
        for suite in ("dev", "main"):
            cmd = ["token", "delegate", "--name", f"GitHub {project} {suite}", "--repo", args.repo,
                   "--prefix", f"pool/main/{suite}", "--allow", "artifact.create", "--allow", "apt.refresh",
                   "--publish-package", "deb:pkgpod", "--publish-package", "deb:pkgpod-cli",
                   "--ttl-seconds", "2592000"]
            decisions = cli(*cmd, "--preview")
            if {r["action"] for r in decisions if r["allowed"]} != {"artifact.read", "artifact.create", "apt.refresh"}:
                raise ValueError(f"Check the {suite} delegation preview")
            policies[suite] = cmd
        environments = {s: environment(project, s, reviewer, existing) for s in policies}
        for suite, name in environments.items():
            target = ["--repo", project, "--env", name]
            for var, value in (("PKGPOD_APT_SERVER", args.server), ("PKGPOD_APT_REPO", args.repo)):
                gh("variable", "set", var, *target, "--body", value)
            issued = cli(*policies[suite])
            try:
                gh("secret", "set", "PKGPOD_APT_TOKEN", *target, data=issued["token"])
            except Exception:
                print(f"Review and retire the newly issued {suite} token in My tokens.", file=sys.stderr)
                raise
            print(name, "expires", datetime.fromtimestamp(issued["expires_at"], timezone.utc))
        gh("variable", "set", "PKGPOD_APT_ENABLED", "--repo", project, "--body", "true")
        print("Enabled. Check the next dev push. Retire superseded credentials after verification.")
    finally:
        cli("logout")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--github", required=True)
    parser.add_argument("--admin", required=True)
    parser.add_argument("--cli", default="pkgpod")
    try:
        configure(parser.parse_args())
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"APT setup failed. {error}")
