"""Offline command contract for reviewed Pages bundles; never executes a deploy.

A registered source or a valid package is not publication authorization.
Protected workflows still own credentials, live fences and execution.
"""
from pathlib import Path
import project_release_admission as admission
import project_onboarding as onboarding
import tactical_release_package as tactical
import tactical_composite_release as composite
import bridgesquad_release_package as bridge

WRANGLER_VERSION = "4.127.1"


class PublishPlanError(ValueError):
    pass


def plan_upload(application, environment, bundle, source_sha, artifact_digest):
    """Return exact argv for an explicitly supported protected target.

    No caller-controlled Pages project, branch, version or extra arguments.
    The existing package validators remain authoritative for bundle bytes.
    """
    if (not isinstance(source_sha, str) or not admission.SHA.fullmatch(source_sha)
            or not isinstance(artifact_digest, str) or not admission.DIGEST.fullmatch(artifact_digest)):
        raise PublishPlanError("Invalid pinned package identity")
    if (application, environment) not in (
            ("tactical-shadowops", "staging"), ("matthias-bridge-squad", "production")):
        raise PublishPlanError("Unsupported protected publication target")
    root = Path(bundle)
    if root.is_symlink() or not root.is_dir():
        raise PublishPlanError("Invalid release bundle directory")
    root = root.absolute()
    tag = None
    if application == "tactical-shadowops":
        descriptor = onboarding.catalog().get(application)
        if (not isinstance(descriptor, dict)
                or descriptor.get("frontend") != {
                    "provider": "cloudflare-pages", "project": "tactical-staging",
                    "hostname": "staging.tactical.shadowops.dpdns.org"}
                or descriptor.get("identity") != {"audience": "tactical"}
                or descriptor.get("environment") != environment):
            raise PublishPlanError("Tactical publication target differs from registered staging")
        target = "tactical-staging"
        manifest = tactical.verify(root, source_sha, artifact_digest)
        tag = composite.composite(source_sha, artifact_digest, manifest["files"]["_worker.js"]["sha256"])
    else:
        # Legacy production is a fixed exception, not inferred from source-only
        # registration or enabled for any other game/environment.
        target = "bridgesquad-production"
        bridge.verify(root, artifact_digest, source_sha)
    argv = ["npx", "--yes", "wrangler@" + WRANGLER_VERSION, "pages", "deploy",
            str(root), "--project-name", target, "--branch", "main",
            "--commit-hash", source_sha, "--commit-dirty=false"]
    if tag is not None:
        argv.extend(("--commit-message", tag))
    return {"application": application, "environment": environment,
            "pages_project": target, "source_sha": source_sha,
            "artifact_digest": artifact_digest, "argv": argv,
            "publication_authorized": False, "deployment": "not-executed"}
