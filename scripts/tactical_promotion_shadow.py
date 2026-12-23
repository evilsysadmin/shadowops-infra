"""Advisory observation of Tactical immutable promotion; never performs writes."""
import json
import os
import sys
import project_onboarding as onboarding
import project_pages_inventory as pages
import project_release_admission as admission
import project_release_promotion as promotion

def observe(*, client, reader_factory):
    policy, required = onboarding.release_registration("tactical-shadowops")
    if (policy.repository != "evilsysadmin/tactical-shadowops"
            or policy.artifact_prefix != "tactical-staging-" or not required
            or not policy.require_head_repository or not policy.require_artifact_run):
        raise admission.AdmissionError("Unexpected Tactical policy")
    canonical = pages.observe_canonical(client, project_name="tactical-staging",
                                       hostname="staging.tactical.shadowops.dpdns.org")
    if canonical["status"] != "canonical-observed":
        return {"status": "canonical-not-observed", "publish_authorized": False}
    return promotion.plan_promotion(reader_factory(policy), policy, canonical["canonical_sha"])

def main():
    try:
        report = observe(client=pages.CloudflareClient(os.environ),
                         reader_factory=lambda policy: promotion.PromotionReader(policy, os.environ.get("GH_TOKEN", "")))
    except (admission.AdmissionError, pages.InventoryError, onboarding.OnboardingError, OSError):
        # Advisory failures cannot substitute for or alter the authoritative gate.
        print("TACTICAL_PROMOTION_SHADOW status=blocked publish_authorized=false")
        return 0
    print("TACTICAL_PROMOTION_SHADOW " + json.dumps(report, sort_keys=True))
    return 0

if __name__ == "__main__":
    sys.exit(main())
