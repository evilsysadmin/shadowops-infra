#!/usr/bin/env python3
"""One staging onboarding entrypoint; dispatch only existing reviewed workflows."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid

import project_onboarding as onboarding
import project_staging_events as staging_events
import project_onboarding_journal as journal
import project_release_admission as releases
import project_registered_holding as holding
import pawn_action_bootstrap_evidence as bootstrap_evidence
import pawn_action_source_admission as source_admission
import oci_a1_ssh as access

REPO = "github.com/evilsysadmin/shadowops-infra"
OWNER = "evilsysadmin"
REPO_PATH = "evilsysadmin/shadowops-infra"
COMMON = "project-onboarding.yml"
DNS = "pawn-action-domain-reconcile.yml"
IDENTITY = "pawn-action-protected-pages.yml"
RELEASE = "pawn-action-private-release.yml"
BOOTSTRAP = "pawn-action-locked-pages-deploy.yml"
CUSTODY = "identity-staging-operations.yml"
TACTICAL = "tactical-staging.yml"
FOOTBALL = "football-pages-staging.yml"
VAULT_LOCATOR = "staging-vault-locator.yml"
RELEASE_MODES = {"release-prepare": "prepare", "release-activate": "activate", "release-audit": "audit"}


def workflow(project, mode, confirm="", *, source_sha="", root=onboarding.ROOT):
    item = onboarding.catalog(root).get(project)
    onboarding.require(item is not None, "Unknown staging project; use MODE=scaffold")
    onboarding.require(not source_sha or mode in RELEASE_MODES, "SOURCE_SHA only accepted for release modes")
    if mode == "inspect":
        onboarding.require(not confirm, "Confirmation only accepted for MODE=dns")
        return COMMON, {"project": project, "mode": "inspect"}
    if mode in ("dns", "dns-audit"):
        # The existing Pawn Action operator pins the first deny-only shell.
        # Do not silently route other projects through it.
        onboarding.require(project == "pawn-action"
                           and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org"
                           and item["frontend"]["project"] == "pawn-action-staging",
                           "No reviewed DNS adapter for this project")
        if mode == "dns":
            onboarding.require(confirm == item["frontend"]["hostname"],
                               "MODE=dns requires CONFIRM=exact-staging-hostname")
            return DNS, {"action": "attach", "confirm": confirm}
        onboarding.require(not confirm, "Confirmation only accepted for MODE=dns")
        return DNS, {"action": "audit"}
    if mode == "identity-check" or mode in RELEASE_MODES:
        onboarding.require(project == "pawn-action"
                           and item["identity"]["audience"] == "pawn-action"
                           and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org"
                           and item["frontend"]["project"] == "pawn-action-staging",
                           "No reviewed private release adapter for this project")
        if mode == "identity-check":
            onboarding.require(not confirm, "Unexpected confirmation")
            return IDENTITY, {}
        onboarding.require(re.fullmatch(r"[a-f0-9]{40}", source_sha) is not None,
                           "Release requires exact SOURCE_SHA from reviewed current main")
        operation = RELEASE_MODES[mode]
        fields = {"operation": operation, "source_sha": source_sha}
        if operation == "prepare":
            onboarding.require(not confirm, "Prepare must not include confirmation")
        else:
            onboarding.require(re.fullmatch(r"pawn-action/releases/[a-f0-9]{16}", confirm) is not None,
                               "Use exact CONFIRM from successful release-prepare receipt")
            fields["confirm_release"] = confirm
        return RELEASE, fields
    raise onboarding.OnboardingError("Unsupported remote operation")


def dispatch(name, fields, *, runner=subprocess.run):
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    args = ["gh", "workflow", "run", name, "--ref", "main", "--repo", REPO]
    for key, value in fields.items():
        args.extend(["-f", key + "=" + value])
    runner(args, capture_output=True, text=True, timeout=30, check=True)
    return {"status": "dispatch-submitted", "workflow": name, "inputs": fields,
            "deployment": "not-verified", "game_ready": "not-verified",
            "runs_url": "https://github.com/evilsysadmin/shadowops-infra/actions/workflows/" + name}


def reconcile_identity(project, env, *, root=onboarding.ROOT, runner=subprocess.run, before_execute=None,
                       verify_only=False):
    item = onboarding.catalog(root).get(project)
    onboarding.require(project == "pawn-action" and item is not None
                       and item["identity"]["audience"] == "pawn-action"
                       and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org",
                       "No reviewed config-only reconciliation for this project")
    vault = env.get("VAULT_OCID", "")
    onboarding.require(not vault or re.fullmatch(r"ocid1\.vault\.[A-Za-z0-9._-]{10,200}", vault) is not None,
                       "Invalid explicit staging VAULT_OCID")
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS")
                       and os.geteuid() != 0 and sys.stdin.isatty(),
                       "Interactive workstation operator required")
    host, user, key = access.operator_settings(env)
    cloudflared, ssh = shutil.which("cloudflared"), shutil.which("ssh")
    onboarding.require(bool(cloudflared and ssh), "Cloudflared and SSH required")
    access.check_edge_tls(host)
    if not vault:
        vault = locate_staging_vault(runner=runner)
    args = access.command(cloudflared, ssh, host, user, key)
    args[args.index("StrictHostKeyChecking=ask")] = "StrictHostKeyChecking=yes"
    args[-1:-1] = ["-t", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no"]
    remote = ["sudo", "--", "/usr/local/sbin/shadowops-identity-atlas-project",
              "verify-project" if verify_only else "reconcile-project", project]
    remote.append(vault)
    args.append(shlex.join(remote))
    # Preserve the live remote operator's sanitized diagnostics. Never retry
    # an ambiguous SSH outcome or bypass root authorization.
    if before_execute is not None:
        before_execute()
    runner(args, timeout=900, check=True)
    return {"status": "identity-reconcile-completed", "project": project,
            "deployment": "not-verified", "game_ready": "not-verified",
            "authenticated_gameplay": "not-verified"}


def github_json(path, runner):
    try:
        result = runner(["gh", "api", "--hostname", "github.com", path],
                        capture_output=True, text=True, timeout=30, check=True)
        return json.loads(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise onboarding.OnboardingError(
            "Cannot read workflow evidence; inspect the correlated run before retrying") from None


def admit_source(sha, *, runner=subprocess.run):
    """Use the same exact-main CI and artifact admission before any apply write."""
    class SourceReader:
        def get(self, path):
            if not isinstance(path, str) or not path.startswith("/repos/evilsysadmin/pawn-action/") \
                    or ".." in path or "//" in path:
                raise source_admission.AdmissionError("Invalid source evidence path")
            try:
                return github_json(path[1:], runner)
            except onboarding.OnboardingError:
                raise source_admission.AdmissionError("Source evidence unavailable") from None
    try:
        return source_admission.admit(SourceReader(), sha)
    except source_admission.AdmissionError:
        raise onboarding.OnboardingError(
            "Pawn Action source main lacks the required CI and visual artifact evidence") from None


def wait_workflow(request_id, *, workflow, operation, job_names, evidence_job, required_steps,
                  runner=subprocess.run, clock=time.monotonic, sleep=time.sleep,
                  discovery_seconds=180, completion_seconds=2700, title_prefix="Pawn Action",
                  expected_head=None):
    """Observe exactly one request; never dispatch or retry a provider write."""
    onboarding.require(re.fullmatch(r"[a-f0-9]{32}", request_id) is not None,
                       "Invalid reconciliation request ID")
    title = title_prefix + " " + operation + " " + request_id
    workflow_path = ".github/workflows/" + workflow
    base = "repos/" + REPO_PATH + "/actions"
    endpoint = base + "/workflows/" + workflow + "/runs?event=workflow_dispatch&branch=main&per_page=100"
    deadline = clock() + discovery_seconds
    while True:
        response = github_json(endpoint, runner)
        rows = response.get("workflow_runs") if isinstance(response, dict) else None
        onboarding.require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
                           "Invalid workflow run inventory")
        matches = [row for row in rows if row.get("display_title") == title]
        onboarding.require(len(matches) <= 1, "Ambiguous reconciliation request; do not redispatch")
        if matches:
            initial = matches[0]
            break
        onboarding.require(clock() < deadline,
                           "Request not visible yet; inspect Actions using the printed request ID before retrying")
        sleep(5)
    rid = initial.get("id")
    head = initial.get("head_sha")
    onboarding.require(type(rid) is int and rid > 0
                       and isinstance(head, str) and re.fullmatch(r"[a-f0-9]{40}", head) is not None,
                       "Invalid correlated workflow identity")
    onboarding.require(expected_head is None or head == expected_head,
                       "Workflow revision differs from reviewed main")
    url = "https://github.com/" + REPO_PATH + "/actions/runs/" + str(rid)

    def verify_identity(row):
        return (isinstance(row, dict) and row.get("id") == rid
                and row.get("display_title") == title and row.get("head_sha") == head
                and row.get("event") == "workflow_dispatch" and row.get("head_branch") == "main"
                and row.get("path") in (workflow_path, workflow_path + "@refs/heads/main")
                and row.get("run_attempt") == 1
                and isinstance(row.get("actor"), dict) and row["actor"].get("login") == OWNER
                and isinstance(row.get("head_repository"), dict)
                and row["head_repository"].get("full_name") == REPO_PATH)

    onboarding.require(verify_identity(initial), "Correlated workflow identity differs; do not redispatch")
    print("ONBOARD_GAME_RUN " + url, file=sys.stderr, flush=True)
    deadline = clock() + completion_seconds
    row = initial
    while True:
        onboarding.require(verify_identity(row), "Workflow identity changed; inspect " + url)
        status = row.get("status")
        if status == "completed":
            onboarding.require(row.get("conclusion") == "success",
                               "Workflow did not succeed; inspect " + url)
            break
        onboarding.require(status in ("queued", "in_progress", "waiting", "pending", "requested"),
                           "Unexpected workflow status; inspect " + url)
        onboarding.require(clock() < deadline, "Workflow outcome still pending; inspect " + url)
        print("ONBOARD_GAME_WAITING status=" + status, file=sys.stderr, flush=True)
        sleep(15)
        row = github_json(base + "/runs/" + str(rid), runner)

    # Success of a skipped job or unrelated contract suite is not deployment proof.
    response = github_json(base + "/runs/" + str(rid) + "/attempts/1/jobs?per_page=100", runner)
    jobs = response.get("jobs") if isinstance(response, dict) else None
    onboarding.require(isinstance(jobs, list) and all(isinstance(job, dict) for job in jobs),
                       "Invalid workflow job evidence; inspect " + url)
    for name in job_names:
        found = [job for job in jobs if job.get("name") == name]
        onboarding.require(len(found) == 1 and found[0].get("status") == "completed"
                           and found[0].get("conclusion") == "success",
                           "Required workflow job not verified; inspect " + url)
    release = next(job for job in jobs if job["name"] == evidence_job)
    steps = release.get("steps")
    onboarding.require(isinstance(steps, list) and all(isinstance(step, dict) for step in steps),
                       "Invalid release step evidence; inspect " + url)
    for name in required_steps:
        found = [step for step in steps if step.get("name") == name]
        onboarding.require(len(found) == 1 and found[0].get("status") == "completed"
                           and found[0].get("conclusion") == "success",
                           "Required release verification step missing; inspect " + url)
    return {"run_id": rid, "run_url": url, "request_id": request_id}


def wait_reconcile(request_id, **kwargs):
    result = wait_workflow(request_id, workflow=RELEASE, operation="reconcile",
        job_names=("contracts", "release"), evidence_job="release",
        required_steps=("Admit exact source main and download its authenticated CI ZIP",
                        "Classify live release and derive confirmation from admitted artifact",
                        "Verify dedicated R2 bucket privacy", "Record verified reconciliation outcome"), **kwargs)
    return {**result, "deployment": "verified-protected-release", "game_ready": "not-verified"}


def wait_verify(request_id, **kwargs):
    return wait_workflow(request_id, workflow=RELEASE, operation="verify",
        job_names=("contracts", "audit"), evidence_job="audit",
        required_steps=("Admit source and derive immutable verification target",
                        "Verify private R2 bucket without writes",
                        "Verify canonical protected release without writes"), **kwargs)


def wait_registered_pages(project, request_id, infra_sha, **kwargs):
    return wait_workflow(request_id, workflow=COMMON, operation="reconcile",
        title_prefix="Project Pages " + project, expected_head=infra_sha,
        job_names=("plan-contract", "registered-pages-reconcile-empty"),
        evidence_job="registered-pages-reconcile-empty",
        required_steps=("Require current reviewed Infra main",
                        "Reconcile only an absent or empty registered Pages project"), **kwargs)


def wait_registered_holding(project, request_id, infra_sha, **kwargs):
    return wait_workflow(request_id, workflow=COMMON, operation="deploy",
        title_prefix="Project Holding " + project, expected_head=infra_sha,
        job_names=("plan-contract", "registered-holding-shell"), evidence_job="registered-holding-shell",
        required_steps=("Validate exact request and select per-project deploy credential",
                        "Build exact deny-all holding shell",
                        "Admit exact empty project and independent deploy credential",
                        "Deploy only the deny-all holding Worker",
                        "Verify canonical holding release and deny all aliases"), **kwargs)


def wait_registered_domain(project, request_id, infra_sha, **kwargs):
    return wait_workflow(request_id, workflow=COMMON, operation="reconcile",
        title_prefix="Project Domain " + project, expected_head=infra_sha,
        job_names=("plan-contract", "registered-domain"), evidence_job="registered-domain",
        required_steps=("Validate domain request and project-scoped credential",
                        "Reconcile exact domain behind verified holding shell",
                        "Verify exact locked HTTPS and DNS"), **kwargs)


def wait_tactical(request_id, infra_sha, **kwargs):
    return wait_workflow(request_id, workflow=TACTICAL, operation="reconcile",
        title_prefix="Tactical", expected_head=infra_sha,
        job_names=("contracts", "publish"), evidence_job="publish",
        required_steps=("Validate optional operator correlation ID",
                        "Resolve current private Tactical main (read-only)",
                        "Reconcile current staging or dedicated first activation",
                        "Verify reconciled protected Tactical release"), **kwargs)


def wait_tactical_verify(request_id, infra_sha, **kwargs):
    return wait_workflow(request_id, workflow=TACTICAL, operation="verify",
        title_prefix="Tactical", expected_head=infra_sha,
        job_names=("contracts", "publish"), evidence_job="publish",
        required_steps=("Validate optional operator correlation ID",
                        "Resolve current private Tactical main (read-only)",
                        "Verify existing protected deployment without writes"), **kwargs)


def wait_football(request_id, infra_sha, *, verify_only=False, **kwargs):
    return wait_workflow(request_id, workflow=FOOTBALL,
        operation="verify" if verify_only else "reconcile", title_prefix="Football",
        expected_head=infra_sha, job_names=("contracts", "candidate", "Football · public ShadowOps ID gate"),
        evidence_job="Football · public ShadowOps ID gate",
        required_steps=("Exercise the public frontend and immutable Godot runtime",), **kwargs)


def wait_bootstrap(request_id, **kwargs):
    return wait_workflow(request_id, workflow=BOOTSTRAP, operation="bootstrap",
        job_names=(bootstrap_evidence.CONTRACTS, bootstrap_evidence.JOB),
        evidence_job=bootstrap_evidence.JOB,
        required_steps=("Validate optional operator correlation ID", *bootstrap_evidence.STEPS), **kwargs)


def wait_custody(request_id, **kwargs):
    return wait_workflow(request_id, workflow=CUSTODY, operation="custody",
        job_names=("contracts", "pawn-action-custody"), evidence_job="pawn-action-custody",
        required_steps=("Validate optional operator correlation ID", "Require current reviewed Infra main",
                        "Reconcile only Pawn Action staging Vault credential"), **kwargs)


def locate_staging_vault(*, runner=subprocess.run):
    """Use the existing read-only protected locator; never log the reference."""
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    main = runner(["gh", "api", "--hostname", "github.com", "repos/" + REPO_PATH + "/commits/main", "--jq", ".sha"],
                  capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    onboarding.require(re.fullmatch(r"[a-f0-9]{40}", main) is not None, "Exact Infra main unavailable")
    with tempfile.TemporaryDirectory(prefix="shadowops-vault-locator-") as temporary:
        root = Path(temporary)
        private, public = root / "private.pem", root / "public.pem"
        runner(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096", "-out", str(private)],
               capture_output=True, timeout=90, check=True)
        info = private.lstat()
        onboarding.require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077,
                           "Unsafe ephemeral locator key")
        runner(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)],
               capture_output=True, timeout=10, check=True)
        pem = public.read_bytes()
        onboarding.require(len(pem) <= 2048 and pem.startswith(b"-----BEGIN PUBLIC KEY-----\n")
                           and pem.endswith(b"-----END PUBLIC KEY-----\n"), "Invalid locator public key")
        request = hashlib.sha256(pem).hexdigest()[:32]
        dispatch(VAULT_LOCATOR, {"request_id": request, "public_key": base64.b64encode(pem).decode("ascii")},
                 runner=runner)
        evidence = wait_workflow(request, workflow=VAULT_LOCATOR, operation="locator", title_prefix="Staging Vault",
            expected_head=main, job_names=("locate",), evidence_job="locate",
            required_steps=("Resolve existing staging Vault and encrypt identifier",
                            "Upload encrypted staging Vault reference"), runner=runner)
        destination = root / "artifact"
        destination.mkdir(mode=0o700)
        runner(["gh", "run", "download", str(evidence["run_id"]), "--repo", REPO,
                "--name", "vault-locator-" + request, "--dir", str(destination)],
               capture_output=True, text=True, timeout=60, check=True)
        artifact = destination / "vault-locator.enc"
        onboarding.require({p.name for p in destination.iterdir()} == {artifact.name},
                           "Unexpected locator artifact")
        info = artifact.lstat()
        onboarding.require(stat.S_ISREG(info.st_mode) and info.st_size == 512,
                           "Invalid locator artifact")
        result = runner(["openssl", "pkeyutl", "-decrypt", "-inkey", str(private),
                         "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256"],
                        input=artifact.read_bytes(), capture_output=True, timeout=10, check=True)
        try:
            vault = result.stdout.decode("ascii")
        except (UnicodeError, AttributeError):
            raise onboarding.OnboardingError("Invalid locator result") from None
        onboarding.require(re.fullmatch(r"ocid1\.vault\.[A-Za-z0-9._-]{10,200}", vault) is not None,
                           "Invalid locator result")
        return vault


def apply_pilot(project, env, *, root=onboarding.ROOT, runner=subprocess.run):
    """First release on the existing provisioned staging infrastructure only."""
    item = onboarding.catalog(root).get(project)
    onboarding.require(project == "pawn-action" and item is not None
                       and item["identity"]["audience"] == "pawn-action"
                       and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org"
                       and item["frontend"]["project"] == "pawn-action-staging",
                       "No reviewed apply adapter for this project")
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS")
                       and os.geteuid() != 0 and sys.stdin.isatty(),
                       "Interactive workstation operator required")
    with journal.session(project) as state:
        pending = state.read()
        if pending is not None:
            if pending["phase"] == "custody-unknown":
                account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                                 capture_output=True, text=True, timeout=30, check=True)
                onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
                return _continue_after_custody(project, env, state, pending, root=root, runner=runner)
            if pending["phase"] == "bootstrap-unknown":
                account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                                 capture_output=True, text=True, timeout=30, check=True)
                onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
                return _continue_after_bootstrap(project, env, state, pending, root=root, runner=runner)
            if pending["phase"] == "identity-unknown":
                # This command can only prove the already-active state under
                # the host lock; it cannot start an Identity transition.
                account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                                 capture_output=True, text=True, timeout=30, check=True)
                onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
                reconcile_identity(project, env, root=root, runner=runner, verify_only=True)
                return _dispatch_pilot_release(project, state, pending, root=root, runner=runner)
            print("ONBOARD_GAME_RESUMING " + pending["request_id"], file=sys.stderr, flush=True)
            result = resume_pilot(project, pending["request_id"], root=root, runner=runner)
            if result["status"] == "observed":
                state.clear()
            return result
        return _apply_pilot_new(project, env, state, root=root, runner=runner)


def _apply_pilot_new(project, env, state, *, root, runner):
    # Validate credentials and source identity before contacting the A1.
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    source = runner(["gh", "api", "--hostname", "github.com",
                     "repos/evilsysadmin/pawn-action/commits/main", "--jq", ".sha"],
                    capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    onboarding.require(re.fullmatch(r"[a-f0-9]{40}", source) is not None,
                       "Exact source main unavailable")
    admit_source(source, runner=runner)
    public = onboarding.public_reachability(project, root=root)
    request_id = uuid.uuid4().hex
    entry = {"version": 1, "project": project, "phase": "identity-unknown",
             "source_sha": source, "request_id": request_id}
    if public.get("status") == "blocked" and public.get("reason") in ("dns-unavailable", "https-unavailable"):
        # The workflow itself inventories and admits only an absent/empty
        # dedicated project. An ambiguous dispatch must never be repeated.
        entry["phase"] = "bootstrap-unknown"
        state.write(entry)
        print("ONBOARD_GAME_BOOTSTRAP_REQUEST " + request_id, file=sys.stderr, flush=True)
        dispatch(BOOTSTRAP, {"operation": "bootstrap", "confirm": "pawn-action-staging:bootstrap",
                             "request_id": request_id}, runner=runner)
        return _continue_after_bootstrap(project, env, state, entry, root=root, runner=runner)
    onboarding.require(public.get("status") == "observed"
                       and public.get("http_status") in (401, 503),
                       "Expected protected staging or holding response unavailable")
    return _start_custody(project, env, state, entry, root=root, runner=runner)


def _continue_after_bootstrap(project, env, state, entry, *, root, runner):
    wait_bootstrap(entry["request_id"], runner=runner)
    current = runner(["gh", "api", "--hostname", "github.com",
                      "repos/evilsysadmin/pawn-action/commits/main", "--jq", ".sha"],
                     capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    onboarding.require(re.fullmatch(r"[a-f0-9]{40}", current) is not None, "Exact source main unavailable")
    if current != entry["source_sha"]:
        # Pages bootstrap does not depend on game source. Before Identity or
        # release writes, durably adopt the latest source for later admission.
        entry["source_sha"] = current
        state.write(entry)
    admit_source(current, runner=runner)
    public = onboarding.public_reachability(project, root=root)
    onboarding.require(public.get("status") == "observed" and public.get("http_status") in (401, 503),
                       "Bootstrap completed but local protected HTTPS unavailable")
    return _start_custody(project, env, state, entry, root=root, runner=runner)


def _start_custody(project, env, state, entry, *, root, runner):
    entry["phase"] = "custody-unknown"
    state.write(entry)
    print("ONBOARD_GAME_CUSTODY_REQUEST " + entry["request_id"], file=sys.stderr, flush=True)
    dispatch(CUSTODY, {"action": "pawn-action-custody", "request_id": entry["request_id"]}, runner=runner)
    return _continue_after_custody(project, env, state, entry, root=root, runner=runner)


def _continue_after_custody(project, env, state, entry, *, root, runner):
    wait_custody(entry["request_id"], runner=runner)
    return _continue_identity(project, env, state, entry, root=root, runner=runner)


def _continue_identity(project, env, state, entry, *, root, runner):
    entry["phase"] = "identity-unknown"
    reconcile_identity(project, env, root=root, runner=runner,
                       before_execute=lambda: state.write(entry))
    return _dispatch_pilot_release(project, state, entry, root=root, runner=runner)


def _dispatch_pilot_release(project, state, entry, *, root, runner):
    # Identity may take long enough for source main to advance. Re-admit the
    # current revision before committing the release request to the journal.
    # On a failed read or admission the journal remains identity-unknown, so
    # a retry verifies Identity read-only rather than repeating its activation.
    source = runner(["gh", "api", "--hostname", "github.com",
                     "repos/evilsysadmin/pawn-action/commits/main", "--jq", ".sha"],
                    capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    onboarding.require(re.fullmatch(r"[a-f0-9]{40}", source) is not None,
                       "Exact source main unavailable")
    admit_source(source, runner=runner)
    # The protected workflow independently admits the exact main push/artifact,
    # derives its immutable receipt and checks DNS/Pages before publishing.
    entry = {**entry, "source_sha": source, "phase": "release-unknown"}
    state.write(entry)
    print("ONBOARD_GAME_REQUEST " + entry["request_id"], file=sys.stderr, flush=True)
    dispatch(RELEASE, {"operation": "reconcile", "source_sha": entry["source_sha"], "request_id": entry["request_id"]},
             runner=runner)
    return _finish_pilot(project, entry["source_sha"], entry["request_id"], state, root=root, runner=runner)


def _finish_pilot(project, source, request_id, state, *, root, runner):
    evidence = wait_reconcile(request_id, runner=runner)
    public = onboarding.public_reachability(project, root=root)
    local_verified = public.get("status") == "observed" and public.get("http_status") == 401
    if local_verified:
        state.clear()
    return {**evidence, "status": "verified" if local_verified else "blocked",
            "project": project, "scope": "existing-provisioned-staging",
            "identity": "reconcile-completed", "source_sha": source,
            "local_https": "protected-login-observed" if local_verified else "not-verified",
            "authenticated_gameplay": "not-verified"}


def failed_pilot_before_deploy(request_id, *, runner):
    """Admit only the exact terminal first-attempt failure before Worker upload."""
    onboarding.require(isinstance(request_id, str) and re.fullmatch(r"[a-f0-9]{32}", request_id),
                       "Recovery requires exact failed REQUEST_ID")
    title = "Pawn Action reconcile " + request_id
    base = "repos/" + REPO_PATH + "/actions"
    endpoint = base + "/workflows/" + RELEASE + "/runs?event=workflow_dispatch&branch=main&per_page=100"
    response = github_json(endpoint, runner)
    rows = response.get("workflow_runs") if isinstance(response, dict) else None
    onboarding.require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
                       "Invalid recovery workflow inventory")
    matches = [row for row in rows if row.get("display_title") == title]
    onboarding.require(len(matches) == 1, "Exact failed request not uniquely visible")
    initial = matches[0]
    rid, head = initial.get("id"), initial.get("head_sha")
    onboarding.require(type(rid) is int and rid > 0 and isinstance(head, str)
                       and re.fullmatch(r"[a-f0-9]{40}", head), "Invalid failed workflow identity")
    url = "https://github.com/" + REPO_PATH + "/actions/runs/" + str(rid)

    def exact_failure(row):
        return (isinstance(row, dict) and row.get("id") == rid
                and row.get("display_title") == title and row.get("head_sha") == head
                and row.get("event") == "workflow_dispatch" and row.get("head_branch") == "main"
                and row.get("path") in (".github/workflows/" + RELEASE,
                                        ".github/workflows/" + RELEASE + "@refs/heads/main")
                and row.get("run_attempt") == 1 and row.get("status") == "completed"
                and row.get("conclusion") == "failure"
                and isinstance(row.get("actor"), dict) and row["actor"].get("login") == OWNER
                and isinstance(row.get("head_repository"), dict)
                and row["head_repository"].get("full_name") == REPO_PATH)

    onboarding.require(exact_failure(initial), "Recovery requires terminal failed first attempt; inspect " + url)
    onboarding.require(exact_failure(github_json(base + "/runs/" + str(rid), runner)),
                       "Failed workflow identity changed; inspect " + url)
    response = github_json(base + "/runs/" + str(rid) + "/attempts/1/jobs?per_page=100", runner)
    jobs = response.get("jobs") if isinstance(response, dict) else None
    onboarding.require(isinstance(jobs, list) and all(isinstance(job, dict) for job in jobs),
                       "Invalid failed workflow job evidence")
    def exact(items, name, conclusion):
        found = [item for item in items if item.get("name") == name]
        onboarding.require(len(found) == 1 and found[0].get("status") == "completed"
                           and found[0].get("conclusion") == conclusion,
                           "Recovery boundary not proven; inspect " + url)
        return found[0]
    exact(jobs, "contracts", "success")
    release = exact(jobs, "release", "failure")
    steps = release.get("steps")
    onboarding.require(isinstance(steps, list) and all(isinstance(step, dict) for step in steps),
                       "Invalid failed release step evidence")
    for name in ("Admit exact source main and download its authenticated CI ZIP",
                 "Classify live release and derive confirmation from admitted artifact",
                 "Verify live Identity and build protected Worker before any release write",
                 "Verify dedicated R2 bucket privacy",
                 "Upload only exact private immutable objects and verify SHA256 readback"):
        exact(steps, name, "success")
    exact(steps, "Verify all private release bytes and bind only Pawn Action staging", "failure")
    for name in ("Deploy only the protected Worker, never Godot assets",
                 "Audit live canonical HTTPS, login shell and immutable aliases",
                 "Record verified reconciliation outcome"):
        exact(steps, name, "skipped")
    return url


def recover_pilot(project, request_id, env, *, root=onboarding.ROOT, runner=subprocess.run):
    """Explicit fresh reconcile after a proven failed pre-deployment request.

    No automatic retry, custody write, journal deletion, or old-run rerun.
    The new protected workflow re-admits the exact source, reclassifies the
    live canonical holding release, revalidates existing bindings and all
    immutable R2 bytes before any deployment.
    """
    item = onboarding.catalog(root).get(project)
    onboarding.require(project == "pawn-action" and item is not None
                       and item["identity"]["audience"] == "pawn-action"
                       and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org"
                       and item["frontend"]["project"] == "pawn-action-staging",
                       "No reviewed recovery adapter for this project")
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS")
                       and os.geteuid() != 0 and sys.stdin.isatty(),
                       "Interactive workstation operator required")
    with journal.session(project) as state:
        pending = state.read()
        onboarding.require(pending is not None and pending["phase"] == "release-unknown"
                           and pending["request_id"] == request_id,
                           "Recovery requires exact pending release request")
        account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                         capture_output=True, text=True, timeout=30, check=True)
        onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
        old_url = failed_pilot_before_deploy(request_id, runner=runner)
        public = onboarding.public_reachability(project, root=root)
        onboarding.require(public.get("status") == "observed" and public.get("http_status") == 503,
                           "Recovery requires observed holding response")
        replacement = uuid.uuid4().hex
        onboarding.require(replacement != request_id, "New recovery request required")
        # Existing dispatch helper re-admits source before replacing the
        # journal. If dispatch becomes uncertain the new request remains
        # authoritative and normal apply/resume only observe it.
        print("ONBOARD_GAME_RECOVERY previous=" + old_url + " request=" + replacement,
              file=sys.stderr, flush=True)
        return _dispatch_pilot_release(project, state, {**pending, "request_id": replacement},
                                       root=root, runner=runner)


def resume_pilot(project, request_id, *, root=onboarding.ROOT, runner=subprocess.run):
    """Observe an existing release request without repeating any operation."""
    item = onboarding.catalog(root).get(project)
    onboarding.require(project == "pawn-action" and item is not None
                       and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org",
                       "No reviewed resume adapter for this project")
    onboarding.require(re.fullmatch(r"[a-f0-9]{32}", request_id) is not None,
                       "Resume requires the exact printed REQUEST_ID")
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    evidence = wait_reconcile(request_id, runner=runner)
    public = onboarding.public_reachability(project, root=root)
    protected = public.get("status") == "observed" and public.get("http_status") == 401
    # A previous successful run plus today's HTTP response does not prove that
    # the same release is still deployed, or that its bytes are accessible.
    return {**evidence, "status": "observed" if protected else "blocked",
            "project": project, "deployment": "current-release-not-verified",
            "historical_run": "verified-protected-release",
            "local_https": "protected-login-observed" if protected else "not-verified",
            "identity": "not-rechecked", "authenticated_gameplay": "not-verified"}


def verify_pilot(project, env, *, root=onboarding.ROOT, runner=subprocess.run):
    """Verify the current source and protected staging perimeter without writes."""
    item = onboarding.catalog(root).get(project)
    onboarding.require(project == "pawn-action" and item is not None
                       and item["identity"]["audience"] == "pawn-action"
                       and item["frontend"]["hostname"] == "staging.pawnaction.shadowops.dpdns.org"
                       and item["frontend"]["project"] == "pawn-action-staging",
                       "No reviewed verify adapter for this project")
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS"),
                       "Remote dispatch is operator-only, not CI")
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    source = runner(["gh", "api", "--hostname", "github.com",
                     "repos/evilsysadmin/pawn-action/commits/main", "--jq", ".sha"],
                    capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    onboarding.require(re.fullmatch(r"[a-f0-9]{40}", source) is not None,
                       "Exact source main unavailable")
    # Fail locally before starting an audit when current source cannot pass the
    # same evidence gate; the protected workflow independently repeats it.
    admit_source(source, runner=runner)
    request_id = uuid.uuid4().hex
    print("ONBOARD_GAME_VERIFY_REQUEST " + request_id, file=sys.stderr, flush=True)
    dispatch(RELEASE, {"operation": "verify", "source_sha": source, "request_id": request_id},
             runner=runner)
    evidence = wait_verify(request_id, runner=runner)
    public = onboarding.public_reachability(project, root=root)
    protected = public.get("status") == "observed" and public.get("http_status") == 401
    return {**evidence, "project": project, "source_sha": source,
            "status": "observed" if protected else "blocked",
            "deployment": "canonical-protected-release-observed",
            "r2_privacy": "verified", "private_asset_access": "not-verified",
            "local_https": "protected-login-observed" if protected else "not-verified",
            "identity": "not-verified", "authenticated_gameplay": "not-verified"}


def registered_source(project, *, root, runner):
    """Admit exact source metadata using only the selected account's GH CLI."""
    policy = onboarding.release_policy(project, root=root)
    allowed = releases.GithubEvidenceReader(policy, token="metadata-only")._allowed_route()
    class Reader:
        def get(self, path):
            if not isinstance(path, str) or not re.fullmatch(allowed, path):
                raise releases.AdmissionError("Invalid source evidence path")
            try:
                return github_json(path[1:], runner)
            except onboarding.OnboardingError:
                raise releases.AdmissionError("Source evidence unavailable") from None
    try:
        reader = Reader()
        sha = releases.current_sha(reader, policy)
        releases.admit(reader, sha, policy)
        return sha
    except releases.AdmissionError:
        raise onboarding.OnboardingError("Registered source CI and artifact evidence unavailable") from None


def locked_source(item, *, runner):
    """Exact source main only, for the locked-domain phases.

    No CI or artifact admission is claimed: nothing is published from it.
    Pages-published profiles must use admission; private R2 Godot releases
    are admitted by their own release step, from an explicit export.
    """
    onboarding.require(not pages_published(item), "Release profile requires source admission")
    sha = runner(["gh", "api", "--hostname", "github.com",
                  "repos/" + item["source"]["repository"] + "/commits/main", "--jq", ".sha"],
                 capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    onboarding.require(re.fullmatch(r"[a-f0-9]{40}", sha) is not None, "Exact source main unavailable")
    return sha


def pages_published(item):
    return item.get("release", {}).get("profile") == "protected-web-v1"


def admitted_or_locked_source(project, item, *, root, runner):
    if pages_published(item):
        return registered_source(project, root=root, runner=runner), "metadata-admitted"
    return locked_source(item, runner=runner), "main-observed-not-admitted"


def project_credential_present(project, purpose, *, runner):
    """Read only credential metadata; never retrieve or print secret values."""
    onboarding.require(onboarding.matches(onboarding.SLUG, project) and len(project) <= 45,
                       "Invalid project credential identity")
    onboarding.require(purpose in ("DEPLOY", "PROVISION"), "Invalid project credential purpose")
    name = onboarding.project_pages_credentials(project)[purpose.lower()]
    return credential_present(name, runner=runner)


def credential_present(name, *, runner):
    """Read only one exact allowlisted secret metadata name."""
    onboarding.require(name == onboarding.SHARED_ONBOARDING_SECRET or re.fullmatch(
        r"SHADOWOPS_[A-Z][A-Z0-9_]{0,44}_PAGES_(DEPLOY|PROVISION)_TOKEN", name),
        "Invalid project credential name")
    paths = ["repos/" + REPO_PATH + "/environments/staging/secrets/" + name]
    if name != onboarding.SHARED_ONBOARDING_SECRET:
        paths.append("repos/" + REPO_PATH + "/actions/secrets/" + name)
    for path in paths:
        try:
            result = runner(["gh", "api", "--hostname", "github.com", "--silent", path],
                            capture_output=True, text=True, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError):
            raise onboarding.OnboardingError("Project credential metadata unavailable") from None
        if result.returncode == 0:
            return True
        if not isinstance(result.stderr, str) or "HTTP 404" not in result.stderr:
            raise onboarding.OnboardingError("Project credential metadata unavailable")
    return False


def project_deploy_credential_present(project, *, runner):
    return project_credential_present(project, "DEPLOY", runner=runner)


def registered_project(project, *, root):
    item = onboarding.catalog(root).get(project)
    onboarding.require(item is not None and project not in ("pawn-action", "tactical-shadowops")
                       and len(project) <= 45
                       and onboarding.locked_domain_eligible(item),
                       "No reviewed registered adapter for this project")
    return item


def registered_credentials(project, *, root, runner):
    """Report both dedicated token metadata records in one read-only operation."""
    item = registered_project(project, root=root)
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    shared = item.get("staging_domain") == onboarding.LOCKED_DOMAIN
    names = onboarding.project_pages_credentials(project, shared=shared)
    result = {purpose: {"name": name, "present": (
                credential_present(name, runner=runner) if shared else
                project_credential_present(project, purpose.upper(), runner=runner))}
              for purpose, name in names.items()}
    return {"project": project, "environment": "staging", "mode": "read-only",
            "credentials": result, "missing": [entry["name"] for entry in result.values() if not entry["present"]],
            "permission_scopes": "not-verified", "publication_authorized": False,
            "next_command": onboarding.locked_operator_commands(project)["apply"]}


def observe_registered_holding(item):
    """Observe only the deny-only HTTP contract, not provider ownership."""
    hostname = item["frontend"]["hostname"]
    for path in ("/", "/index.html", "/release.json", "/assets/probe.js"):
        for method in ("GET", "HEAD"):
            holding.probe(hostname, path, method)


def verify_registered(project, env, *, root=onboarding.ROOT, runner=subprocess.run):
    """Read-only current-source and holding observation, no deploy or journal writes."""
    item = registered_project(project, root=root)
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS"),
                       "Verification is workstation-only, not CI")
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    source, admission = admitted_or_locked_source(project, item, root=root, runner=runner)
    pending = journal.observe(project)
    report = {"project": project, "environment": "staging", "status": "blocked",
              "mode": "read-only", "source_sha": source, "source": admission,
              "local_onboarding": pending if pending is not None else {"status": "no-pending-journal-observed"},
              "provider_ownership": "not-verified", "identity": "not-verified",
              "deployment": "not-verified", "authenticated_gameplay": "not-verified"}
    try:
        observe_registered_holding(item)
    except holding.HoldingBlocked:
        return {**report, "reason": "local-locked-https-unverified", "local_https": "not-verified"}
    if item.get("staging_domain") == onboarding.LOCKED_DOMAIN:
        return {**report, "status": "locked-domain-observed", "scope": "locked-domain-only",
                "reason": "deny-only-https-observed", "local_https": "locked-shell-observed",
                "game_ready": False, "publication_authorized": False,
                "remaining": ["identity", "game-publication", "authenticated-gameplay"]}
    return {**report, "reason": "identity-and-game-publication-not-verified",
            "local_https": "locked-shell-observed"}


def observe_registered_request(project, entry, state, *, runner):
    """Advance exactly one journal phase after correlated workflow evidence."""
    phases = {"pages-unknown": ("pages-ready", wait_registered_pages),
              "holding-unknown": ("holding-ready", wait_registered_holding),
              "domain-unknown": ("domain-ready", wait_registered_domain)}
    onboarding.require(entry["phase"] in phases, "No uncertain registered request to observe")
    ready, wait = phases[entry["phase"]]
    evidence = wait(project, entry["request_id"], entry["infra_sha"], runner=runner)
    entry = {**entry, "phase": ready}
    state.write(entry)
    return entry, evidence


def resume_registered(project, request_id, env, *, root=onboarding.ROOT, runner=subprocess.run):
    """Observe the selected journal request; never dispatch or advance another phase."""
    registered_project(project, root=root)
    onboarding.require(re.fullmatch(r"[a-f0-9]{32}", request_id) is not None,
                       "Resume requires the exact printed REQUEST_ID")
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS")
                       and os.geteuid() != 0 and sys.stdin.isatty(),
                       "Interactive workstation operator required")
    with journal.session(project) as state:
        entry = state.read()
        onboarding.require(entry is not None and entry["request_id"] == request_id,
                           "Resume requires the matching local onboarding journal")
        account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                         capture_output=True, text=True, timeout=30, check=True)
        onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
        evidence = {}
        if entry["phase"] in ("pages-unknown", "holding-unknown", "domain-unknown"):
            entry, evidence = observe_registered_request(project, entry, state, runner=runner)
        else:
            onboarding.require(entry["phase"] in ("pages-ready", "holding-ready", "domain-ready"),
                               "Unexpected registered journal")
        return {**evidence, "project": project, "status": "observed",
                "phase": entry["phase"], "request_id": request_id,
                "historical_run": "verified-phase-not-current-state",
                "provider_ownership": "not-verified", "identity": "not-verified",
                "deployment": "not-verified", "authenticated_gameplay": "not-verified"}


def apply_registered(project, env, *, root=onboarding.ROOT, runner=subprocess.run):
    """Reconcile Pages, deny-only holding and staging domain phases for a registered game."""
    item = registered_project(project, root=root)
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS")
                       and os.geteuid() != 0 and sys.stdin.isatty(),
                       "Interactive workstation operator required")
    with journal.session(project) as state:
        entry = state.read()
        account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                         capture_output=True, text=True, timeout=30, check=True)
        onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
        shared = item.get("staging_domain") == onboarding.LOCKED_DOMAIN
        if shared and (entry is None or entry["phase"] in ("pages-ready", "holding-ready")):
            if not credential_present(onboarding.SHARED_ONBOARDING_SECRET, runner=runner):
                return {"project": project, "status": "blocked",
                        "reason": "shared-onboarding-credential-not-provisioned",
                        "required_project_credentials": onboarding.project_pages_credentials(project, shared=True),
                        "next_command": onboarding.locked_operator_commands(project)["credentials"],
                        "deployment": "not-verified", "authenticated_gameplay": "not-verified"}
        if entry is None:
            source, _ = admitted_or_locked_source(project, item, root=root, runner=runner)
            infra = runner(["gh", "api", "--hostname", "github.com",
                            "repos/evilsysadmin/shadowops-infra/commits/main", "--jq", ".sha"],
                           capture_output=True, text=True, timeout=30, check=True).stdout.strip()
            onboarding.require(re.fullmatch(r"[a-f0-9]{40}", infra) is not None,
                               "Exact Infra main unavailable")
            entry = {"version": 2, "project": project, "phase": "pages-unknown", "source_sha": source,
                     "infra_sha": infra, "request_id": uuid.uuid4().hex}
            state.write(entry)
            print("ONBOARD_GAME_PAGES_REQUEST " + entry["request_id"], file=sys.stderr, flush=True)
            dispatch(COMMON, {"project": project, "mode": "reconcile-empty", "infra_sha": infra,
                              "request_id": entry["request_id"],
                              "confirm": "RECONCILE_REGISTERED_STAGING_PAGES"}, runner=runner)
        else:
            print("ONBOARD_GAME_RESUMING " + entry["request_id"], file=sys.stderr, flush=True)
        if entry["phase"] == "pages-unknown":
            entry, _ = observe_registered_request(project, entry, state, runner=runner)
        if entry["phase"] == "pages-ready":
            if not shared and not project_deploy_credential_present(project, runner=runner):
                return {"project": project, "status": "blocked", "pages": "project-policy-reconciled",
                        "reason": "project-deploy-credential-not-provisioned",
                        "required_project_credentials": onboarding.project_pages_credentials(project),
                        "next_command": onboarding.locked_operator_commands(project)["credentials"],
                        "holding": "not-deployed",
                        "dns": "not-reconciled", "identity": "not-reconciled", "deployment": "not-verified",
                        "authenticated_gameplay": "not-verified"}
            infra = runner(["gh", "api", "--hostname", "github.com",
                            "repos/evilsysadmin/shadowops-infra/commits/main", "--jq", ".sha"],
                           capture_output=True, text=True, timeout=30, check=True).stdout.strip()
            onboarding.require(re.fullmatch(r"[a-f0-9]{40}", infra) is not None, "Exact Infra main unavailable")
            entry = {**entry, "phase": "holding-unknown", "infra_sha": infra, "request_id": uuid.uuid4().hex}
            state.write(entry)
            print("ONBOARD_GAME_HOLDING_REQUEST " + entry["request_id"], file=sys.stderr, flush=True)
            dispatch(COMMON, {"project": project, "mode": "holding-shell", "infra_sha": infra,
                              "request_id": entry["request_id"],
                              "confirm": "RECONCILE_REGISTERED_STAGING_PAGES"}, runner=runner)
        if entry["phase"] == "holding-unknown":
            entry, _ = observe_registered_request(project, entry, state, runner=runner)
        if entry["phase"] == "holding-ready":
            if not shared and not project_credential_present(project, "PROVISION", runner=runner):
                return {"project": project, "status": "blocked", "pages": "project-policy-reconciled",
                        "holding": "historical-run-verified-current-not-rechecked",
                        "reason": "project-provision-credential-not-provisioned",
                        "required_project_credentials": onboarding.project_pages_credentials(project),
                        "next_command": onboarding.locked_operator_commands(project)["credentials"],
                        "dns": "not-reconciled",
                        "identity": "not-reconciled", "deployment": "not-verified",
                        "authenticated_gameplay": "not-verified"}
            infra = runner(["gh", "api", "--hostname", "github.com",
                            "repos/evilsysadmin/shadowops-infra/commits/main", "--jq", ".sha"],
                           capture_output=True, text=True, timeout=30, check=True).stdout.strip()
            onboarding.require(re.fullmatch(r"[a-f0-9]{40}", infra) is not None, "Exact Infra main unavailable")
            entry = {**entry, "version": 3, "phase": "domain-unknown", "holding_sha": entry["infra_sha"],
                     "holding_request_id": entry["request_id"], "infra_sha": infra, "request_id": uuid.uuid4().hex}
            state.write(entry)
            print("ONBOARD_GAME_DOMAIN_REQUEST " + entry["request_id"], file=sys.stderr, flush=True)
            dispatch(COMMON, {"project": project, "mode": "domain", "infra_sha": infra,
                              "request_id": entry["request_id"], "holding_sha": entry["holding_sha"],
                              "holding_request_id": entry["holding_request_id"],
                              "confirm": "RECONCILE_REGISTERED_STAGING_PAGES"}, runner=runner)
        if entry["phase"] == "domain-unknown":
            entry, _ = observe_registered_request(project, entry, state, runner=runner)
        try:
            observe_registered_holding(item)
        except holding.HoldingBlocked:
            return {"project": project, "status": "blocked", "reason": "local-locked-https-unverified",
                    "domain": "historical-run-verified-current-not-rechecked", "local_https": "not-verified",
                    "identity": "not-reconciled", "deployment": "not-verified", "authenticated_gameplay": "not-verified"}
        report = {"project": project, "status": "blocked", "pages": "project-policy-reconciled",
                  "holding": "historical-run-verified-current-not-rechecked", "local_https": "locked-shell-observed",
                  "domain": "historical-run-verified-current-not-rechecked",
                  "reason": "remaining-onboarding-adapters-not-available", "source_sha": entry["source_sha"],
                  "identity": "not-reconciled", "deployment": "not-verified",
                  "authenticated_gameplay": "not-verified"}
        if item.get("staging_domain") == onboarding.LOCKED_DOMAIN:
            # Successful completion of the explicitly locked scope is not a game release.
            return {**report, "status": "locked-domain-ready", "scope": "locked-domain-only",
                    "reason": "locked-domain-complete", "game_ready": False,
                    "publication_authorized": False, "provider_ownership": "not-rechecked",
                    "remaining": ["identity", "game-publication", "authenticated-gameplay"]}
        return report


def apply_tactical(project, env, *, root=onboarding.ROOT, runner=subprocess.run, resume_request=None):
    """Use the existing protected Tactical reconciler and observe its exact run."""
    item = onboarding.catalog(root).get(project)
    onboarding.require(project == "tactical-shadowops" and item is not None
                       and item["identity"]["audience"] == "tactical"
                       and item["frontend"]["project"] == "tactical-staging"
                       and item["frontend"]["hostname"] == "staging.tactical.shadowops.dpdns.org",
                       "No reviewed Tactical adapter")
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS")
                       and os.geteuid() != 0 and sys.stdin.isatty(),
                       "Interactive workstation operator required")
    if resume_request is not None:
        onboarding.require(re.fullmatch(r"[a-f0-9]{32}", resume_request) is not None,
                           "Resume requires the exact printed REQUEST_ID")
    with journal.session(project) as state:
        entry = state.read()
        if resume_request is not None:
            onboarding.require(entry is not None and entry["request_id"] == resume_request,
                               "Resume requires the matching local onboarding journal")
        account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                         capture_output=True, text=True, timeout=30, check=True)
        onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
        if entry is None:
            infra = runner(["gh", "api", "--hostname", "github.com",
                            "repos/evilsysadmin/shadowops-infra/commits/main", "--jq", ".sha"],
                           capture_output=True, text=True, timeout=30, check=True).stdout.strip()
            onboarding.require(re.fullmatch(r"[a-f0-9]{40}", infra) is not None,
                               "Exact Infra main required")
            entry = {"version": 4, "project": project, "phase": "reconcile-unknown",
                     "infra_sha": infra, "request_id": uuid.uuid4().hex}
            state.write(entry)
            print("ONBOARD_GAME_TACTICAL_REQUEST " + entry["request_id"], file=sys.stderr, flush=True)
            dispatch(TACTICAL, {"mode": "reconcile", "request_id": entry["request_id"]}, runner=runner)
        else:
            onboarding.require(entry.get("version") == 4 and entry.get("phase") == "reconcile-unknown",
                               "Unexpected Tactical journal; inspect before retry")
            print("ONBOARD_GAME_RESUMING " + entry["request_id"], file=sys.stderr, flush=True)
        evidence = wait_tactical(entry["request_id"], entry["infra_sha"], runner=runner)
        state.clear()
        return {**evidence, "project": project, "status": "observed",
                "deployment": "verified-at-run", "authenticated_gameplay": "not-verified"}


def verify_tactical(project, env, *, root=onboarding.ROOT, runner=subprocess.run):
    """Use the existing read-only protected Tactical audit; never publish."""
    item = onboarding.catalog(root).get(project)
    onboarding.require(project == "tactical-shadowops" and item is not None
                       and item["identity"]["audience"] == "tactical"
                       and item["frontend"]["project"] == "tactical-staging"
                       and item["frontend"]["hostname"] == "staging.tactical.shadowops.dpdns.org",
                       "No reviewed Tactical adapter")
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS"),
                       "Remote dispatch is operator-only, not CI")
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    infra = runner(["gh", "api", "--hostname", "github.com",
                    "repos/evilsysadmin/shadowops-infra/commits/main", "--jq", ".sha"],
                   capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    onboarding.require(re.fullmatch(r"[a-f0-9]{40}", infra) is not None, "Exact Infra main required")
    request_id = uuid.uuid4().hex
    print("ONBOARD_GAME_TACTICAL_VERIFY_REQUEST " + request_id, file=sys.stderr, flush=True)
    dispatch(TACTICAL, {"mode": "verify", "request_id": request_id}, runner=runner)
    evidence = wait_tactical_verify(request_id, infra, runner=runner)
    return {**evidence, "project": project, "status": "observed",
            "deployment": "verified-at-run", "authenticated_gameplay": "not-verified"}


def football_item(project, root):
    item = onboarding.catalog(root).get(project)
    onboarding.require(project == "football-of-matthias" and item is not None
                       and item["identity"]["audience"] == "football"
                       and item["source"]["repository"] == "evilsysadmin/football-of-matthias"
                       and item["frontend"]["project"] == "football-staging"
                       and item["frontend"]["hostname"] == "staging.football.shadowops.dpdns.org",
                       "No reviewed Football adapter")
    return item


def football_operation(project, env, *, root=onboarding.ROOT, runner=subprocess.run,
                       verify_only=False, resume_request=None):
    football_item(project, root)
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS"),
                       "Remote dispatch is operator-only, not CI")
    if not verify_only:
        onboarding.require(os.geteuid() != 0 and sys.stdin.isatty(),
                           "Interactive workstation operator required")
    if resume_request is not None:
        onboarding.require(not verify_only and re.fullmatch(r"[a-f0-9]{32}", resume_request),
                           "Resume requires the exact printed REQUEST_ID")
    account = runner(["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"],
                     capture_output=True, text=True, timeout=30, check=True)
    onboarding.require(account.stdout.strip() == OWNER, "Select the evilsysadmin GitHub account")
    def main_sha():
        sha = runner(["gh", "api", "--hostname", "github.com",
                      "repos/evilsysadmin/shadowops-infra/commits/main", "--jq", ".sha"],
                     capture_output=True, text=True, timeout=30, check=True).stdout.strip()
        onboarding.require(re.fullmatch(r"[a-f0-9]{40}", sha) is not None, "Exact Infra main required")
        return sha
    if verify_only:
        infra, request_id = main_sha(), uuid.uuid4().hex
        print("ONBOARD_GAME_FOOTBALL_VERIFY_REQUEST " + request_id, file=sys.stderr, flush=True)
        dispatch(FOOTBALL, {"verify_only": "true", "request_id": request_id}, runner=runner)
        evidence = wait_football(request_id, infra, verify_only=True, runner=runner)
    else:
        with journal.session(project) as state:
            entry = state.read()
            if resume_request is not None:
                onboarding.require(entry is not None and entry["request_id"] == resume_request,
                                   "Resume requires the matching local onboarding journal")
            if entry is None:
                entry = {"version": 5, "project": project, "phase": "reconcile-unknown",
                         "infra_sha": main_sha(), "request_id": uuid.uuid4().hex}
                state.write(entry)
                print("ONBOARD_GAME_FOOTBALL_REQUEST " + entry["request_id"], file=sys.stderr, flush=True)
                dispatch(FOOTBALL, {"request_id": entry["request_id"]}, runner=runner)
            else:
                onboarding.require(entry.get("version") == 5 and entry.get("phase") == "reconcile-unknown",
                                   "Unexpected Football journal; inspect before retry")
                print("ONBOARD_GAME_RESUMING " + entry["request_id"], file=sys.stderr, flush=True)
            evidence = wait_football(entry["request_id"], entry["infra_sha"], runner=runner)
            state.clear()
    return {**evidence, "project": project, "status": "observed",
            "deployment": "release-metadata-observed", "authenticated_gameplay": "not-verified"}


def run(env, *, root=onboarding.ROOT, runner=subprocess.run):
    project, mode = env.get("PROJECT", ""), env.get("MODE", "plan")
    confirm = env.get("CONFIRM", "")
    source_sha = env.get("SOURCE_SHA", "")
    request_id = env.get("REQUEST_ID", "")
    onboarding.require(not request_id or mode in ("resume", "recover"), "REQUEST_ID only accepted for MODE=resume or recover")
    onboarding.require(not source_sha or mode in RELEASE_MODES, "SOURCE_SHA only accepted for release modes")
    onboarding.require(onboarding.matches(onboarding.SLUG, project),
                       "Set PROJECT to a valid project slug")
    if mode in ("events-status", "events-enable", "events-disable"):
        onboarding.require(not confirm, "Unexpected confirmation")
        return staging_events.operate(project, mode, env, runner=runner)
    if mode == "scaffold":
        onboarding.require(not confirm, "Unexpected confirmation")
        return onboarding.scaffold(project, access=env.get("SOURCE_ACCESS", "private"),
                                   profile=env.get("PROFILE", "protected-web-v1"),
                                   host_slug=env.get("HOST_SLUG") or None, root=root)
    if mode == "credentials":
        onboarding.require(not confirm, "Unexpected confirmation")
        return registered_credentials(project, root=root, runner=runner)
    if mode == "plan":
        onboarding.require(not confirm, "Unexpected confirmation")
        report = onboarding.plan(project, root=root)
        report["operator_commands"] = {
            "public": "make onboard-game PROJECT=" + project + " MODE=public",
            "inspect": "make onboard-game PROJECT=" + project + " MODE=inspect",
            "status": "make onboard-game PROJECT=" + project + " MODE=status",
        }
        if project == "pawn-action":
            hostname = report["frontend"]["hostname"]
            report["operator_commands"]["dns"] = (
                "make onboard-game PROJECT=pawn-action MODE=dns CONFIRM=" + hostname)
            report["operator_commands"]["dns-audit"] = "make onboard-game PROJECT=pawn-action MODE=dns-audit"
            report["operator_commands"].update({
                "apply": "make onboard-game PROJECT=pawn-action MODE=apply",
                "verify": "make onboard-game PROJECT=pawn-action MODE=verify",
                "resume": "make onboard-game PROJECT=pawn-action MODE=resume REQUEST_ID=PRINTED_REQUEST_ID",
                "recover": "make onboard-game PROJECT=pawn-action MODE=recover REQUEST_ID=FAILED_REQUEST_ID",
                "identity-reconcile": "make onboard-game PROJECT=pawn-action MODE=identity-reconcile",
                "identity-check": "make onboard-game PROJECT=pawn-action MODE=identity-check",
                "release-prepare": "make onboard-game PROJECT=pawn-action MODE=release-prepare SOURCE_SHA=EXACT_MAIN_SHA",
                "release-activate": "make onboard-game PROJECT=pawn-action MODE=release-activate SOURCE_SHA=EXACT_MAIN_SHA CONFIRM=EXACT_PREPARE_RECEIPT",
                "release-audit": "make onboard-game PROJECT=pawn-action MODE=release-audit SOURCE_SHA=EXACT_MAIN_SHA CONFIRM=EXACT_PREPARE_RECEIPT",
            })
            report["delivery_runbook"] = "docs/pawn-action-staging.md"
        elif project == "tactical-shadowops":
            report["operator_commands"].update({
                "apply": "make onboard-game PROJECT=tactical-shadowops MODE=apply",
                "verify": "make onboard-game PROJECT=tactical-shadowops MODE=verify",
                "resume": "make onboard-game PROJECT=tactical-shadowops MODE=resume REQUEST_ID=PRINTED_REQUEST_ID"})
            report["delivery_runbook"] = "docs/tactical-staging.md"
        elif project == "football-of-matthias":
            report["operator_commands"].update({
                "apply": "make onboard-game PROJECT=football-of-matthias MODE=apply",
                "verify": "make onboard-game PROJECT=football-of-matthias MODE=verify",
                "resume": "make onboard-game PROJECT=football-of-matthias MODE=resume REQUEST_ID=PRINTED_REQUEST_ID"})
            report["delivery_runbook"] = "docs/football-staging.md"
            for phase in report["phases"]:
                if phase["id"] == "publish-frontend":
                    phase["status"] = "existing-football-reconciler"
        elif onboarding.locked_domain_eligible(report) and len(project) <= 45:
            report["operator_commands"].update(onboarding.locked_operator_commands(project))
            report["required_project_credentials"] = onboarding.project_pages_credentials(project, shared=report.get("staging_domain") == onboarding.LOCKED_DOMAIN)
        report["publication_authorized"] = False
        return report
    if mode == "public":
        onboarding.require(not confirm, "Unexpected confirmation")
        return onboarding.public_reachability(project, root=root)
    if mode == "status":
        onboarding.require(not confirm, "Unexpected confirmation")
        onboarding.require(project in onboarding.catalog(root), "Unknown staging project")
        pending = journal.observe(project)
        return {"project": project, "environment": "staging", "mode": "read-only",
                "public": onboarding.public_reachability(project, root=root),
                "local_onboarding": pending if pending is not None else {"status": "no-pending-journal-observed"},
                "source": "not-verified", "identity": "not-verified",
                "deployment": "not-verified", "authenticated_gameplay": "not-verified"}
    if mode == "apply":
        onboarding.require(not confirm, "Unexpected confirmation")
        if project == "pawn-action":
            return apply_pilot(project, env, root=root, runner=runner)
        if project == "tactical-shadowops":
            return apply_tactical(project, env, root=root, runner=runner)
        if project == "football-of-matthias":
            return football_operation(project, env, root=root, runner=runner)
        return apply_registered(project, env, root=root, runner=runner)
    if mode == "verify":
        onboarding.require(not confirm, "Unexpected confirmation")
        if project == "tactical-shadowops":
            return verify_tactical(project, env, root=root, runner=runner)
        if project == "football-of-matthias":
            return football_operation(project, env, root=root, runner=runner, verify_only=True)
        if project == "pawn-action":
            return verify_pilot(project, env, root=root, runner=runner)
        return verify_registered(project, env, root=root, runner=runner)
    if mode == "recover":
        onboarding.require(not confirm, "Unexpected confirmation")
        return recover_pilot(project, request_id, env, root=root, runner=runner)
    if mode == "resume":
        onboarding.require(not confirm, "Unexpected confirmation")
        if project == "pawn-action":
            return resume_pilot(project, request_id, root=root, runner=runner)
        if project == "tactical-shadowops":
            return apply_tactical(project, env, root=root, runner=runner, resume_request=request_id)
        if project == "football-of-matthias":
            return football_operation(project, env, root=root, runner=runner, resume_request=request_id)
        return resume_registered(project, request_id, env, root=root, runner=runner)
    if mode == "identity-reconcile":
        onboarding.require(not confirm, "Unexpected confirmation")
        return reconcile_identity(project, env, root=root, runner=runner)
    name, fields = workflow(project, mode, confirm, source_sha=source_sha, root=root)
    onboarding.require(not env.get("CI") and not env.get("GITHUB_ACTIONS"),
                       "Remote dispatch is operator-only, not CI")
    return dispatch(name, fields, runner=runner)


def main():
    if len(sys.argv) != 1:
        print("ONBOARD_GAME_BLOCKED: use PROJECT and MODE", file=sys.stderr)
        return 2
    try:
        result = run(os.environ)
    except onboarding.OnboardingError as exc:
        print("ONBOARD_GAME_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    except journal.JournalError as exc:
        print("ONBOARD_GAME_BLOCKED: " + str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print("ONBOARD_GAME_BLOCKED: operator request unavailable or outcome unknown; inspect runs before retry",
              file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result.get("status") == "blocked" else 0


if __name__ == "__main__":
    sys.exit(main())
