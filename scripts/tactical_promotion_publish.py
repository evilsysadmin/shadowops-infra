"""Trusted Tactical staging promotion adapter; no provider mutations here."""
import json
import os
import sys
from pathlib import Path
import project_onboarding as onboarding
import project_pages_inventory as pages
import project_release_admission as admission
import project_release_promotion as promotion
import tactical_staging_publish as publisher

def policy_and_reader(token):
    policy, required = onboarding.release_registration("tactical-shadowops")
    if (policy.repository != "evilsysadmin/tactical-shadowops"
            or policy.artifact_prefix != "tactical-staging-" or not required
            or not policy.require_head_repository or not policy.require_artifact_run):
        raise admission.AdmissionError("Unexpected Tactical promotion policy")
    return policy, promotion.PromotionReader(policy, token)

def canonical_sha(client):
    observed = pages.observe_canonical(client, project_name="tactical-staging",
                                       hostname="staging.tactical.shadowops.dpdns.org")
    if observed["status"] != "canonical-observed":
        raise admission.AdmissionError("Canonical Tactical staging unavailable")
    return publisher.audit_canonical_release(client, observed["canonical_sha"])

def select(reader, policy, observe, pin):
    canonical = observe()
    plan = promotion.plan_promotion(reader, policy, canonical)
    if plan["status"] == "no-forward-green-candidate":
        return {"admitted": "false"}
    if plan["status"] != "candidate-admitted":
        raise admission.AdmissionError("Unexpected promotion plan")
    promotion.revalidate_promotion(reader, policy, plan, observe)
    pin.write_text(json.dumps(plan), encoding="utf-8")
    proof = plan["proof"]
    return {"admitted": "true", "promotion": "true", **{
        key: proof[key] for key in ("source_sha", "run_id", "artifact_id", "artifact_digest")}}

def fence(reader, policy, observe, pin, source_sha, digest):
    plan = json.loads(pin.read_text(encoding="utf-8"))
    if (plan.get("source_sha") != source_sha
            or plan.get("proof", {}).get("artifact_digest") != digest):
        raise admission.AdmissionError("Pinned promotion does not match package inputs")
    return promotion.revalidate_promotion(reader, policy, plan, observe)

def main():
    try:
        policy, reader = policy_and_reader(os.environ.get("GH_TOKEN", ""))
        client = publisher.Client(os.environ)
        observe = lambda: canonical_sha(client)
        pin = Path(os.environ["RUNNER_TEMP"]) / "tactical-promotion-pin.json"
        if sys.argv[1:] == ["select"]:
            outputs = select(reader, policy, observe, pin)
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                for key, value in outputs.items():
                    out.write(f"{key}={value}\n")
            print("TACTICAL_PROMOTION_SELECTION " + json.dumps(outputs, sort_keys=True))
        elif sys.argv[1:] == ["fence"]:
            receipt = fence(reader, policy, observe, pin,
                            os.environ["SOURCE_SHA"], os.environ["DIGEST"])
            print("TACTICAL_PROMOTION_REVALIDATED " + json.dumps(receipt, sort_keys=True))
        else:
            raise admission.AdmissionError("Unexpected promotion command")
        return 0
    except Exception as exc:
        # Never emit provider payloads or credentials from protected runner.
        print("TACTICAL_PROMOTION_BLOCKED type=" + type(exc).__name__, file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
