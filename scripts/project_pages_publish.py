"""Shared Pages upload contract with fixed staging and production adapters.

A registered source or valid package is not publication authorization.
The protected workflow owns credentials, live fences and postflight.
"""
import os
from pathlib import Path
import subprocess
import sys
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


# Only the provider credential and ordinary process environment needed by npx.
# No GitHub source token, OCI secret, Identity proof or arbitrary NODE_OPTIONS.
_CHILD_ENV = ("PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TMP", "TEMP",
              "LANG", "LC_ALL", "CI", "GITHUB_ACTIONS", "RUNNER_TEMP",
              "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN")


def plan_registered_upload(application, bundle, source_sha, artifact_digest, *, root=onboarding.ROOT):
    from project_registered_identity import ConsumerPolicy
    import project_registered_web_package as registered
    import project_registered_pages_provision as provision
    ConsumerPolicy(application, root=root)
    target, _ = provision._target(application, root)
    directory = Path(bundle)
    if directory.is_symlink() or not directory.is_dir():
        raise PublishPlanError("Invalid release bundle directory")
    manifest = registered.verify(application, directory, source_sha, artifact_digest, root=root)
    tag = composite.composite(source_sha, artifact_digest, manifest["files"]["_worker.js"]["sha256"])
    return {"application": application, "environment": "staging", "pages_project": target,
            "source_sha": source_sha, "artifact_digest": artifact_digest,
            "argv": ["npx", "--yes", "wrangler@" + WRANGLER_VERSION, "pages", "deploy",
                     str(directory.absolute()), "--project-name", target, "--branch", "main",
                     "--commit-hash", source_sha, "--commit-dirty=false", "--commit-message", tag],
            "publication_authorized": False, "deployment": "not-executed"}


def _execute_upload(application, environment, bundle, source_sha, artifact_digest, env):
    if not all(env.get(key) for key in ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN")):
        raise PublishPlanError("Missing Pages upload credentials")
    plan = plan_upload(application, environment, bundle, source_sha, artifact_digest)
    return _run_plan(plan, env)


def _run_plan(plan, env):
    if not all(env.get(key) for key in ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN")):
        raise PublishPlanError("Missing Pages upload credentials")
    child = {key: env[key] for key in _CHILD_ENV if key in env}
    child["WRANGLER_SEND_METRICS"] = "false"
    subprocess.run(plan["argv"], check=True, env=child)


def execute_tactical_upload(bundle, source_sha, artifact_digest, *, environ=None):
    """Fixed staging-only upload, called after the protected workflow's fences."""
    env = os.environ if environ is None else environ
    return _execute_upload("tactical-shadowops", "staging", bundle, source_sha, artifact_digest, env)


def execute_bridge_upload(bundle, source_sha, artifact_digest, *, environ=None):
    """Fixed production adapter; workflow approval and live fences remain mandatory."""
    env = os.environ if environ is None else environ
    expected = {"GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra",
                "GITHUB_REF": "refs/heads/main",
                "BRIDGESQUAD_RELEASE_CONFIRM": "RELEASE_BRIDGESQUAD_PRODUCTION"}
    if any(env.get(key) != value for key, value in expected.items()):
        raise PublishPlanError("Bridge production dispatch context required")
    # These context checks are defense in depth, not an authorization token.
    return _execute_upload("matthias-bridge-squad", "production", bundle,
                           source_sha, artifact_digest, env)


def main(argv):
    routes = {"tactical-staging": execute_tactical_upload,
              "bridgesquad-production": execute_bridge_upload}
    if len(argv) != 4 or argv[0] not in routes:
        print("Usage: project_pages_publish.py tactical-staging|bridgesquad-production BUNDLE SHA DIGEST",
              file=sys.stderr)
        return 2
    try:
        routes[argv[0]](Path(argv[1]), argv[2], argv[3])
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print("PAGES_UPLOAD_BLOCKED type=" + type(exc).__name__, file=sys.stderr)
        return 1
    print("PAGES_UPLOAD_COMMAND_COMPLETED deployment=not-verified")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
