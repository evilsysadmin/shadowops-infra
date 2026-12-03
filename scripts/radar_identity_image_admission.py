"""Verify Identity image provenance using GitHub's signed attestation verifier.

Read-only. Requires a trusted gh executable and existing authorized registry/API
access. No deployment, token acquisition, credential output or unsigned fallback.
"""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from radar_atlas_release_pair import _check_release
from radar_atlas_activation import ActivationBlocked

REPO = "evilsysadmin/shadowops-infra"
IMAGE = "ghcr.io/evilsysadmin/shadowops-identity"
SIGNER = REPO + "/.github/workflows/identity-service.yml"
PROVENANCE = "https://slsa.dev/provenance/v1"
REPOSITORY_ID = "1421049151"
BUNDLE_DIR = Path("/etc/shadowops/identity-staging/attestations")


def local_bundle(release):
    """Only fixed, root-controlled signed evidence; never accept caller paths."""
    _check_release(release)
    path = BUNDLE_DIR / (release["digest"][7:] + ".jsonl")
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o077
            or meta.st_nlink != 1 or not 0 < meta.st_size <= 2*1024*1024):
        raise ActivationBlocked("Untrusted attestation bundle")
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ActivationBlocked("Untrusted attestation directory")
    return path


def command(release):
    _check_release(release)
    return ["gh", "attestation", "verify", "oci://" + IMAGE + "@" + release["digest"],
            "--repo", REPO, "--signer-workflow", SIGNER,
            "--source-ref", "refs/heads/main", "--source-digest", release["source_sha"],
            "--predicate-type", PROVENANCE, "--format", "json"]


def verify_image(release, *, runner=subprocess.run):
    args = command(release)
    bundle = local_bundle(release)
    if bundle is not None:
        # gh still obtains its normal trusted signing roots and verifies signatures.
        # A local bundle avoids the authenticated GitHub attestation API lookup.
        args += ["--bundle", str(bundle)]
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "GH_HOST": "github.com",
           "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1"}
    if bundle is None and os.environ.get("GH_TOKEN"):
        env["GH_TOKEN"] = os.environ["GH_TOKEN"]
    try:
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
            statement = verified.get("statement") if isinstance(verified, dict) else None
            if not isinstance(statement, dict) or statement.get("predicateType") != PROVENANCE:
                continue
            if bundle is not None:
                signature = verified.get("signature")
                certificate = signature.get("certificate") if isinstance(signature, dict) else None
                if (not isinstance(certificate, dict)
                        or certificate.get("sourceRepositoryIdentifier") != REPOSITORY_ID):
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
