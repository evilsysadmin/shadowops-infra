"""Verify Identity image provenance using GitHub's signed attestation verifier.

Read-only. Fetch signed bundles from the existing registry, not the GitHub API.
No deployment, personal GitHub login, token forwarding or unsigned fallback.
"""
import json
import subprocess
import sys
import tempfile

from radar_atlas_release_pair import _check_release
from radar_atlas_activation import ActivationBlocked
from identity_staging_atlas_bridgesquad_release import check_release as check_bridge

from identity_staging_atlas_pawn_action_release import check_release as check_pawn

REPO = "evilsysadmin/shadowops-infra"
# Independently reviewed immutable GitHub REST repository and owner IDs.
REPO_ID = "1421049151"
OWNER_ID = "12677236"
IMAGE = "ghcr.io/evilsysadmin/shadowops-identity"
SIGNER = REPO + "/.github/workflows/identity-service.yml"
PROVENANCE = "https://slsa.dev/provenance/v1"


def command(release, *, include_bridgesquad=False, include_pawn_action=False, registered_policy=None):
    if registered_policy is not None:
        from project_registered_identity_transition import ReleasePolicy
        if not isinstance(registered_policy, ReleasePolicy) or include_bridgesquad or include_pawn_action:
            raise ActivationBlocked("Untrusted registered release policy")
        registered_policy.check_release(release)
    else:
        (check_pawn if include_pawn_action else check_bridge if include_bridgesquad else _check_release)(release)
    return ["gh", "attestation", "verify", "oci://" + IMAGE + "@" + release["digest"],
            "--bundle-from-oci", "--repo", REPO, "--signer-workflow", SIGNER,
            "--source-ref", "refs/heads/main", "--source-digest", release["source_sha"],
            "--predicate-type", PROVENANCE, "--format", "json"]


def verify_image(release, *, runner=subprocess.run, include_bridgesquad=False, include_pawn_action=False,
                 registered_policy=None):
    args = (command(release, registered_policy=registered_policy, include_bridgesquad=include_bridgesquad,
                    include_pawn_action=include_pawn_action) if registered_policy is not None else
            command(release, include_pawn_action=True) if include_pawn_action else
            command(release, include_bridgesquad=True) if include_bridgesquad else command(release))
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "GH_HOST": "github.com",
           "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1"}
    try:
        with tempfile.TemporaryDirectory(prefix="identity-verify-") as config:
            env["GH_CONFIG_DIR"] = config
            env["DOCKER_CONFIG"] = config
            result = runner(args, capture_output=True, text=True, timeout=90, env=env)
        if result.returncode != 0 or not isinstance(result.stdout, str) or len(result.stdout) > 2*1024*1024:
            raise ActivationBlocked("Signed Identity image verification failed")
        records = json.loads(result.stdout)
        if not isinstance(records, list) or not records:
            raise ActivationBlocked("No verified Identity attestations")
        for record in records:
            if not isinstance(record, dict):
                continue
            verified = record.get("verificationResult")
            signature = verified.get("signature") if isinstance(verified, dict) else None
            certificate = signature.get("certificate") if isinstance(signature, dict) else None
            if (not isinstance(certificate, dict)
                    or certificate.get("sourceRepositoryIdentifier") != REPO_ID
                    or certificate.get("sourceRepositoryOwnerIdentifier") != OWNER_ID):
                continue
            statement = verified.get("statement") if isinstance(verified, dict) else None
            if not isinstance(statement, dict) or statement.get("predicateType") != PROVENANCE:
                continue
            subjects = statement.get("subject")
            if not isinstance(subjects, list):
                continue
            for subject in subjects:
                if (isinstance(subject, dict) and subject.get("name") == IMAGE
                        and isinstance(subject.get("digest"), dict)
                        and subject["digest"].get("sha256") == release["digest"][7:]):
                    return True
        raise ActivationBlocked("Verified Identity subject differs")
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        raise ActivationBlocked("Signed Identity image admission blocked") from None


def main():
    from radar_atlas_release_pair import RADAR_CONFIG
    if len(sys.argv) != 3:
        print("Usage: radar_identity_image_admission.py SHA sha256:DIGEST", file=sys.stderr)
        return 1
    try:
        release = {"source_sha": sys.argv[1], "digest": sys.argv[2], "config": RADAR_CONFIG}
        if verify_image(release) is not True:
            raise ActivationBlocked("Image admission blocked")
        print("RADAR_IDENTITY_IMAGE_VERIFIED source_sha=" + release["source_sha"] + " digest=" + release["digest"])
        return 0
    except Exception:
        print("RADAR_IDENTITY_IMAGE_BLOCKED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
