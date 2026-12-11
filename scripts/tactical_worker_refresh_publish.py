"""Same-source Worker refresh adapter for the existing serialized publisher.

No upload, provider mutation or independent publication route. The workflow
owns the verified package, live Infra fence and postflight.
"""
import json
import os
from pathlib import Path
import sys
import time

import project_release_admission as admission
import tactical_composite_receipt_discovery as discovery
import tactical_composite_receipt_consumer as consumer
import tactical_composite_release as composite
import tactical_promotion_publish as adapter
import tactical_release_package as package
import tactical_staging_publish as publisher
import tactical_worker_refresh as refresh

MAX_PIN = 16384

def owned_project(client, sha):
    identity = adapter.canonical_identity(client)
    project = publisher.require_private(client)
    canonical = refresh.snapshot(project, sha)
    if identity != (sha, canonical["deployment_id"]):
        raise admission.AdmissionError("Owned canonical deployment changed")
    configs = project.get("deployment_configs") or {}
    production = (configs.get("production") or {}).get("env_vars") or {}
    preview = (configs.get("preview") or {}).get("env_vars") or {}
    if (not isinstance(production, dict) or set(production) != {publisher.KEY}
            or not isinstance(production[publisher.KEY], dict)
            or production[publisher.KEY].get("type") != "secret_text"
            or not isinstance(preview, dict) or preview):
        raise admission.AdmissionError("Existing protected binding metadata invalid")
    return project

def select(infra, reader, policy, observe, pin, sha, worker):
    proof = admission.admit(reader, sha, policy)
    canonical = refresh.snapshot(observe(), sha)
    if canonical["tag"] == composite.composite(sha, proof["artifact_digest"], worker):
        return {"admitted":"false"}
    report = discovery.discover(infra, reader, policy, observe, sha)
    if report.get("status") != "receipt-validated":
        return {"admitted":"false"}
    plan = refresh.plan_refresh(reader, policy, observe, sha, report["previous_worker"], worker)
    if plan["canonical"] != canonical or plan["proof"] != proof:
        raise admission.AdmissionError("Refresh selection evidence changed")
    # Bind the independently verified receipt to this exact plan, not just
    # to the same hash on a potentially replaced canonical deployment.
    head = infra.get(consumer.PREFIX + "/commits/main")
    trusted_head = consumer.promotion.require_sha(head.get("sha") if isinstance(head, dict) else None)
    previous = consumer.validate_receipt(infra, infra.download,
        run_id=report["run_id"], attempt=report["attempt"], source_proof=proof,
        canonical=canonical, trusted_head=trusted_head)
    if previous != plan["previous_worker"]:
        raise admission.AdmissionError("Refresh receipt changed")
    refresh.revalidate_refresh(reader, policy, observe, plan, worker)
    if infra.get(consumer.PREFIX + "/commits/main").get("sha") != trusted_head:
        raise admission.AdmissionError("Infra changed during refresh selection")
    with pin.open("x", encoding="utf-8") as file:
        json.dump(plan, file, sort_keys=True, separators=(",",":"))
    return {"admitted":"true", "promotion":"refresh",
            **{key:proof[key] for key in ("source_sha","run_id","artifact_id","artifact_digest")}}

def load_pin(pin, sha, digest, worker):
    try:
        if pin.is_symlink() or not pin.is_file():
            raise ValueError()
        with pin.open("rb") as file:
            raw = file.read(MAX_PIN + 1)
        if not 0 < len(raw) <= MAX_PIN:
            raise ValueError()
        plan = json.loads(raw, object_pairs_hook=consumer.strict_object)
    except (OSError, ValueError):
        raise admission.AdmissionError("Invalid pinned refresh evidence") from None
    if (not isinstance(plan, dict) or plan.get("status") != "worker-refresh-eligible"
            or plan.get("publish_authorized") is not False
            or plan.get("archive") != "not-verified"
            or plan.get("source_sha") != sha or plan.get("reviewed_worker") != worker
            or not isinstance(plan.get("proof"), dict)
            or plan["proof"].get("source_sha") != sha or plan["proof"].get("artifact_digest") != digest
            or plan.get("target_tag") != composite.composite(sha,digest,worker)):
        raise admission.AdmissionError("Pinned refresh package mismatch")
    return plan

def fence(reader, policy, observe, pin, sha, digest, worker):
    plan = load_pin(pin, sha, digest, worker)
    return refresh.revalidate_refresh(reader, policy, observe, plan, worker)

def confirm(observe, pin, sha, digest, worker, *, sleep=time.sleep):
    plan = load_pin(pin, sha, digest, worker)
    previous_id = plan["canonical"]["deployment_id"]
    for index in range(4):
        canonical = refresh.snapshot(observe(), sha)
        if canonical["tag"] == plan["target_tag"] and canonical["deployment_id"] != previous_id:
            return
        if index < 3:
            sleep(3)
    raise admission.AdmissionError("New canonical refresh receipt not observed")

def main(argv):
    try:
        if (os.environ.get("GITHUB_REPOSITORY") != consumer.REPO
                or os.environ.get("GITHUB_REF") != "refs/heads/main"
                or os.environ.get("GITHUB_EVENT_NAME") not in {"push","schedule","workflow_dispatch"}):
            raise admission.AdmissionError("Trusted main publisher required")
        sha = consumer.promotion.require_sha(os.environ.get("SOURCE_SHA"))
        client = publisher.Client(os.environ)
        observe = lambda:owned_project(client, sha)
        worker = package.digest(package.EDGE.read_bytes())
        pin = Path(os.environ["RUNNER_TEMP"])/"tactical-worker-refresh-pin.json"
        if argv == ["select"]:
            if os.environ.get("PLAN_REASON") != "current" or os.environ.get("MODE") == "verify":
                raise admission.AdmissionError("Refresh requires current-source reconciliation")
            policy, reader = adapter.policy_and_reader(os.environ.get("GH_TOKEN",""))
            infra = discovery.InfraReader(os.environ.get("INFRA_GH_TOKEN",""))
            try:
                output = select(infra, reader, policy, observe, pin, sha, worker)
            except (admission.AdmissionDeferred, admission.AdmissionError) as exc:
                print("TACTICAL_WORKER_REFRESH_DEFERRED type="+type(exc).__name__)
                output = {"admitted":"false"}
            with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as file:
                for key,value in output.items():
                    file.write(f"{key}={value}\n")
            print("TACTICAL_WORKER_REFRESH_SELECTION "+json.dumps(output,sort_keys=True))
        elif argv == ["fence"]:
            policy, reader = adapter.policy_and_reader(os.environ.get("GH_TOKEN",""))
            fence(reader, policy, observe, pin, sha, os.environ["DIGEST"], worker)
            print("TACTICAL_WORKER_REFRESH_REVALIDATED")
        elif argv == ["confirm"]:
            confirm(observe, pin, sha, os.environ["DIGEST"], worker)
            print("TACTICAL_WORKER_REFRESH_CANONICAL_VERIFIED source="+sha[:12])
        else:
            raise admission.AdmissionError("Invalid refresh command")
        return 0
    except Exception as exc:
        print("TACTICAL_WORKER_REFRESH_BLOCKED type="+type(exc).__name__,file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
