"""One local operator command for registered staging Identity onboarding.

No CI SSH, new credentials, delegated sudo or production. Reuses all
existing guarded custody and activation operators, with exact receipts.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import uuid

import oci_a1_ssh as ssh
from project_registered_identity import ConsumerPolicy
from identity_staging_registered_reader_policy import REGISTERED_SOURCES, ROOT_ONLY_SOURCES

ROOT = Path(__file__).resolve().parents[1]
REPO = "evilsysadmin/shadowops-infra"
WORKFLOW = "project-registered-custody.yml"
SHA = r"[a-f0-9]{40}"
DIGEST = r"sha256:[a-f0-9]{64}"
COUNT = len(REGISTERED_SOURCES) + len(ROOT_ONLY_SOURCES)
READER = re.compile(r"REGISTERED_READERS_LOCAL_VERIFIED project=(\S+) reader_sha=(" + SHA +
                    r") files=([0-9]+) source_sha=(" + SHA + r") digest=(" + DIGEST +
                    r") custody=(present|absent) active=(true|false)")
ACTIVATE = re.compile(r"REGISTERED_RECONCILE_OK project=(\S+) status=(activated|already-configured-callbacks-verified) source_sha=("
                      + SHA + r") digest=(" + DIGEST + r")")


class Blocked(ValueError):
    pass


def output(args, *, data=None, timeout=60, interactive_stderr=False):
    # No raw output or provider errors on failure.
    result = subprocess.run(args, input=data, text=True, stdout=subprocess.PIPE,
                            stderr=None if interactive_stderr else subprocess.PIPE, timeout=timeout, check=False)
    if result.returncode or len(result.stdout) > 2_000_000:
        if interactive_stderr:
            print("REGISTERED_ONBOARD_SSH_EXIT code=" + str(result.returncode), file=sys.stderr)
        raise Blocked("Subprocess failed; inspect before retry")
    return result.stdout.strip()


def one_receipt(raw, pattern):
    hits = [pattern.fullmatch(row.strip()) for row in raw.splitlines()]
    hits = [hit.groups() for hit in hits if hit]
    if len(hits) != 1:
        raise Blocked("Missing or ambiguous exact receipt")
    return hits[0]


def read_proof(raw, project, revision):
    name, reader, count, source, digest, custody, active = one_receipt(raw, READER)
    if (name, reader, count) != (project, revision, str(COUNT)) or (active == "true" and custody != "present"):
        raise Blocked("Root reader receipt differs")
    return source, digest, custody, active


def verify_activation(raw, project, source, digest):
    name, status, observed_source, observed_digest = one_receipt(raw, ACTIVATE)
    if (name, observed_source, observed_digest) != (project, source, digest):
        raise Blocked("Activation changed release")
    return status


def require_green_main(rows, revision):
    if not isinstance(rows, list) or not rows:
        raise Blocked("Exact main contracts not observed")
    if len(rows) != 1:
        raise Blocked("Ambiguous exact main contracts")
    run = rows[0]
    if (not isinstance(run, dict) or run.get("head_sha") != revision
            or run.get("head_branch") != "main" or run.get("event") != "push"
            or run.get("status") != "completed" or run.get("conclusion") != "success"):
        raise Blocked("Exact main contracts not green")


def matching_run(rows, title, revision):
    if not isinstance(rows, list):
        raise Blocked("Invalid workflow inventory")
    found = [r for r in rows if isinstance(r, dict) and r.get("displayTitle") == title]
    if len(found) > 1:
        raise Blocked("Ambiguous workflow run; inspect before retry")
    if not found:
        return None
    r = found[0]
    if (r.get("headSha"), r.get("headBranch"), r.get("event")) != (revision, "main", "workflow_dispatch"):
        raise Blocked("Wrong workflow revision")
    if type(r.get("databaseId")) is not int or r["databaseId"] <= 0:
        raise Blocked("Invalid workflow run")
    return r


def custody_receipt(raw, project, revision):
    matches = []
    for line in raw.splitlines():
        if "REGISTERED_CUSTODY_VERIFIED " in line:
            data = line.split("REGISTERED_CUSTODY_VERIFIED ", 1)[1]
            try:
                matches.append(json.loads(data))
            except ValueError:
                raise Blocked("Invalid custody receipt") from None
    if len(matches) != 1:
        raise Blocked("Missing or ambiguous custody receipt")
    item = matches[0]
    if (not isinstance(item, dict) or item.get("project") != project
            or item.get("reader_sha") != revision or item.get("status") != "present"
            or item.get("activation") != "not-verified"
            or type(item.get("version")) is not int or item["version"] < 1
            or type(item.get("changed")) is not bool):
        raise Blocked("Custody receipt differs")


def recoverable_custody_failure(raw):
    # Only the known AFTER-write ambiguous result can be reconciled, never a
    # failed contract, agent failure, wrong secret identity or mismatched bytes.
    matches = [line.split("REGISTERED_CUSTODY_BLOCKED ", 1)[1].strip()
               for line in raw.splitlines() if "REGISTERED_CUSTODY_BLOCKED " in line]
    return matches == ["type=CustodyBlocked reason=vault-update-unverified-inspect"]


def reconcile(project, revision, *, fence, host, dispatch, wait, log, report=print):
    fence()
    report("REGISTERED_ONBOARD_PREPARING")
    source, digest, custody, active = read_proof(host("prepare"), project, revision)
    report("REGISTERED_ONBOARD_READERS_OK")
    if active == "true":
        report("REGISTERED_ONBOARD_ALREADY_ACTIVE")
        return "already-configured-callbacks-verified"
    request = uuid.uuid4().hex
    fence()
    report("REGISTERED_ONBOARD_CUSTODY_REQUEST " + request)
    dispatch(request, source)
    run, conclusion = wait(request)
    raw = log(run)
    if conclusion == "success":
        custody_receipt(raw, project, revision)
        report("REGISTERED_ONBOARD_CUSTODY_OK run=" + str(run))
    elif conclusion == "failure" and recoverable_custody_failure(raw):
        # The provider mutation is never repeated. The root-host read-only
        # prospective proof verifies exact reviewed readers, existing consumer
        # custody and unchanged live image before the existing locked operator.
        fence()
        after_source, after_digest, after_custody, after_active = read_proof(host("prepare"), project, revision)
        if (after_source, after_digest, after_custody, after_active) != (source, digest, "present", "false"):
            raise Blocked("Post-write custody not independently verified")
        report("REGISTERED_ONBOARD_CUSTODY_RECOVERED run=" + str(run))
    else:
        raise Blocked("Custody workflow failed; inspect before retry")
    fence()
    report("REGISTERED_ONBOARD_ACTIVATING")
    status = verify_activation(host("activate"), project, source, digest)
    report("REGISTERED_ONBOARD_OK status=" + status)
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project")
    cli = parser.parse_args()
    phase = "preflight"
    try:
        if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS") or not sys.stdin.isatty():
            raise Blocked("Local authorized operator terminal required")
        policy = ConsumerPolicy(cli.project, root=ROOT)
        if policy.project != cli.project or cli.project == "universe-portal":
            raise Blocked("Only registered project names")
        if output(["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no"]):
            raise Blocked("Clean local Infra checkout required")
        revision = output(["git", "-C", str(ROOT), "rev-parse", "HEAD"])
        if not re.fullmatch(SHA, revision):
            raise Blocked("Invalid local revision")
        def gh(*args, timeout=60):
            return output(["gh", *args], timeout=timeout)
        def fence():
            if gh("api", "repos/" + REPO + "/commits/main", "--jq", ".sha") != revision:
                raise Blocked("Infra main advanced; do not retry an uncertain operation")
        fence()
        runs = json.loads(gh("api", "repos/" + REPO + "/actions/workflows/ci.yml/runs?head_sha="
                             + revision + "&branch=main&event=push&per_page=20"))
        require_green_main(runs.get("workflow_runs"), revision)
        if not all(shutil.which(x) for x in ("ssh", "cloudflared", "gh")):
            raise Blocked("Existing SSH, cloudflared and gh required")
        hostname, username, key = ssh.operator_settings(os.environ)
        ssh.check_edge_tls(hostname)
        base = ssh.command(shutil.which("cloudflared"), shutil.which("ssh"), hostname, username, key)
        payload = (ROOT / "host/identity-registered-onboard-over-ssh.sh").read_text()
        # The command is fixed via validated project/revision and never includes a Vault reference.
        def host(mode):
            nonlocal phase
            phase = mode
            return output(base + ["sudo --non-interactive bash -se -- " + mode + " " + cli.project + " " + revision],
                          data=payload, timeout=900, interactive_stderr=True)
        def dispatch(request, source):
            nonlocal phase
            phase = "custody-dispatch"
            gh("workflow", "run", WORKFLOW, "--repo", REPO, "--ref", "main",
               "-f", "request_id=" + request, "-f", "project=" + cli.project,
               "-f", "reader_sha=" + revision, "-f", "reader_files=" + str(COUNT),
               "-f", "identity_sha=" + source, "-f", "confirm=CREATE_REGISTERED_STAGING_PROOF")
        def wait(request):
            nonlocal phase
            phase = "custody-observation"
            end = time.monotonic() + 1800
            while time.monotonic() < end:
                rows = json.loads(gh("run", "list", "--repo", REPO, "--workflow", WORKFLOW,
                                    "--commit", revision, "--event", "workflow_dispatch", "--limit", "50",
                                    "--json", "databaseId,displayTitle,status,conclusion,headSha,headBranch,event"))
                run = matching_run(rows, "Registered custody " + request, revision)
                if run and run.get("status") == "completed":
                    return run["databaseId"], run.get("conclusion")
                time.sleep(10)
            raise Blocked("Custody observation timed out; inspect before retry")
        def log(run):
            return gh("run", "view", str(run), "--repo", REPO, "--log", timeout=90)
        reconcile(cli.project, revision, fence=fence, host=host, dispatch=dispatch, wait=wait, log=log,
                  report=lambda message: print(message, flush=True))
        return 0
    except Exception:
        print("REGISTERED_ONBOARD_BLOCKED phase=" + phase + "; inspect before retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
