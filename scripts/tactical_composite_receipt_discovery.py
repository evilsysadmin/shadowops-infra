"""Bounded read-only discovery of the current deployment's publisher receipt."""
import json
import os
import re
import resource
import subprocess
import sys
import tempfile

import project_release_admission as admission
import tactical_composite_receipt_consumer as consumer
import tactical_promotion_publish as adapter
import tactical_staging_publish as publisher
import tactical_worker_refresh as refresh

MAX_RUNS = 8
MAX_METADATA = 4_000_000
PREFIX = consumer.PREFIX
RUNS = PREFIX + "/actions/workflows/tactical-staging.yml/runs?branch=main&status=success&per_page=8"
ROUTES = re.compile(re.escape(PREFIX) + r"(?:/commits/main|/actions/workflows/tactical-staging\.yml/runs\?branch=main&status=success&per_page=8|/actions/runs/[1-9][0-9]{0,19}/attempts/[1-9][0-9]{0,19}(?:/jobs\?per_page=100)?|/actions/runs/[1-9][0-9]{0,19}/artifacts\?per_page=100|/contents/edge/tactical-identity-gate\.mjs\?ref=[a-f0-9]{40}|/compare/[a-f0-9]{40}\.\.\.[a-f0-9]{40})\Z")

class InfraReader:
    def __init__(self, token):
        if not token:
            raise admission.AdmissionError("Infra evidence token missing")
        self.token = token

    def _read(self, path, limit):
        # gh follows the GitHub artifact download redirect. Never log the
        # response, URL, signed redirect or stderr. Bound bytes on disk during
        # execution (Linux protected runner), not only after download.
        env = {key:os.environ[key] for key in ("PATH","HOME","SSL_CERT_FILE","SSL_CERT_DIR") if key in os.environ}
        env.update(GH_TOKEN=self.token, GH_HOST="github.com", GH_PROMPT_DISABLED="1")
        def cap():
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit + 1, limit + 1))
        with tempfile.TemporaryFile() as output:
            try:
                subprocess.run(["gh", "api", "--method", "GET", path],
                               env=env, stdout=output, stderr=subprocess.DEVNULL,
                               timeout=25, check=True, preexec_fn=cap)
                output.seek(0)
                data = output.read(limit + 1)
            except (OSError, subprocess.SubprocessError):
                raise admission.AdmissionError("Infra evidence read failed") from None
        if not 0 < len(data) <= limit:
            raise admission.AdmissionError("Infra evidence size invalid")
        return data

    def get(self, path):
        if not isinstance(path, str) or not ROUTES.fullmatch(path):
            raise admission.AdmissionError("Infra evidence route denied")
        try:
            return json.loads(self._read(path, MAX_METADATA))
        except (ValueError, UnicodeError):
            raise admission.AdmissionError("Invalid Infra evidence JSON") from None

    def download(self, artifact_id):
        if not consumer.valid_id(artifact_id):
            raise admission.AdmissionError("Invalid receipt artifact ID")
        return self._read(f"{PREFIX}/actions/artifacts/{artifact_id}/zip", consumer.MAX_ZIP)

def audit_lineage(source, policy, sha):
    if not policy.require_head_repository or not policy.require_artifact_run:
        raise admission.AdmissionError("Strict canonical audit provenance required")
    head = admission.current_sha(source, policy)
    if consumer.promotion.distance(source, policy, sha, head) is None:
        raise admission.AdmissionError("Canonical source outside main lineage")

def discover(infra, source, policy, observe_project, sha, *, canonical_audit=False):
    # Historical canonical verification is read-only. Exact-main admission
    # remains mandatory in the normal observation and refresh paths.
    if canonical_audit:
        audit_lineage(source, policy, sha)
        proof = admission._admit_evidence(source, sha, policy)
    else:
        proof = admission.admit(source, sha, policy)
    if proof.get("source_sha") != sha:
        raise admission.AdmissionError("Source proof mismatch")
    canonical = refresh.snapshot(observe_project(), sha)
    head = infra.get(PREFIX + "/commits/main")
    trusted_head = consumer.promotion.require_sha(head.get("sha") if isinstance(head, dict) else None)
    data = infra.get(RUNS)
    rows = data.get("workflow_runs") if isinstance(data, dict) else None
    if not isinstance(rows, list) or len(rows) > MAX_RUNS:
        raise admission.AdmissionError("Invalid bounded publisher inventory")
    checked = 0
    for row in rows:
        if not isinstance(row, dict):
            raise admission.AdmissionError("Invalid publisher inventory row")
        run_id, attempt = row.get("id"), row.get("run_attempt")
        if not consumer.valid_id(run_id) or not consumer.valid_id(attempt):
            continue
        if (row.get("path") != consumer.WORKFLOW or row.get("head_branch") != "main"
                or row.get("status") != "completed" or row.get("conclusion") != "success"
                or row.get("event") not in {"push", "schedule", "workflow_dispatch"}):
            continue
        checked += 1
        try:
            worker = consumer.validate_receipt(infra, infra.download,
                run_id=run_id, attempt=attempt, source_proof=proof,
                canonical=canonical, trusted_head=trusted_head)
        except admission.AdmissionError:
            continue
        if canonical_audit:
            audit_lineage(source, policy, sha)
        elif admission.current_sha(source, policy) != sha:
            raise admission.AdmissionError("Source changed during receipt discovery")
        if refresh.snapshot(observe_project(), sha) != canonical:
            raise admission.AdmissionError("Canonical changed during receipt discovery")
        latest = infra.get(PREFIX + "/commits/main")
        if not isinstance(latest, dict) or latest.get("sha") != trusted_head:
            raise admission.AdmissionError("Infra advanced during receipt discovery")
        return {"status":"receipt-validated", "run_id":run_id, "attempt":attempt,
                "previous_worker":worker, "checked":checked, "publish_authorized":False}
    return {"status":"receipt-not-found", "checked":checked, "publish_authorized":False}

def main(argv):
    try:
        audit = len(argv) == 3 and argv[2] == "--canonical-audit"
        if (not (len(argv) == 2 or audit)
                or os.environ.get("GITHUB_REPOSITORY") != consumer.REPO
                or os.environ.get("GITHUB_REF") != "refs/heads/main"
                or (audit and os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch")):
            raise admission.AdmissionError("Trusted main observation required")
        policy, source = adapter.policy_and_reader(os.environ.get("TACTICAL_SOURCE_TOKEN", ""))
        infra = InfraReader(os.environ.get("GH_TOKEN", ""))
        client = publisher.Client(os.environ)
        report = discover(infra, source, policy, lambda:publisher.require_private(client),
                          argv[1], canonical_audit=audit)
        print("TACTICAL_COMPOSITE_RECEIPT_DISCOVERY " + json.dumps(report, sort_keys=True))
        return 0 if report["status"] == "receipt-validated" else 1
    except Exception as exc:
        print("TACTICAL_COMPOSITE_RECEIPT_DISCOVERY_BLOCKED type=" + type(exc).__name__, file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
