#!/usr/bin/env python3
"""Stage one invite digest in the existing staging Vault, never activate it."""
import hashlib
import hmac
import json
import os
from functools import partial
import re
import subprocess
import sys
import time

from identity_staging_bundle import validate
from identity_staging_registered_reader_policy import REGISTERED_SOURCES, ROOT_ONLY_SOURCES
from portal_registered_custody import ROOT, REPO, PortalCustodyBlocked, reconcile_custody
from project_registered_custody import _read
from radar_identity_vault import commit_candidate, require

FIELD = "registration_invite_sha256"
SECRET = "SHADOWOPS_STAGING_INVITE_CODE"
CONFIRM = "CONFIGURE_STAGING_INVITATION"
SHA = re.compile(r"[a-f0-9]{40}\Z")
MIN_IMAGE = "9f7074dbb2893aa2428b517be090754ed24742f4"
PROJECT = "universe-portal"


def code_digest(code):
    # A printable ASCII code, not a URL or whitespace-trimmed password.
    if not isinstance(code, str) or not re.fullmatch(r"[!-~]{16,128}", code):
        raise PortalCustodyBlocked("Invalid private staging invitation")
    return hashlib.sha256(code.encode("ascii")).hexdigest()


def admitted(env):
    source, readers, identity = (env.get(k, "") for k in (
        "GITHUB_SHA", "INVITE_READER_SHA", "INVITE_IDENTITY_SHA"))
    if (env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("GITHUB_REPOSITORY") != REPO
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("INVITE_CONFIRM") != CONFIRM
            or not SHA.fullmatch(source) or readers != source or not SHA.fullmatch(identity)
            or env.get("INVITE_READER_FILES") != str(len(REGISTERED_SOURCES)+len(ROOT_ONLY_SOURCES))):
        raise PortalCustodyBlocked("Exact root reader proof and explicit invitation approval required")
    return source, identity


def image_supports_invitation(identity, *, runner=subprocess.run):
    # The full protected checkout must contain the reviewed gate revision.
    if not SHA.fullmatch(identity):
        raise PortalCustodyBlocked("Unreviewed staging invitation image")
    result = runner(["git", "merge-base", "--is-ancestor", MIN_IMAGE, identity],
                    cwd=ROOT, capture_output=True, timeout=20)
    if result.returncode:
        raise PortalCustodyBlocked("Unreviewed staging invitation image")
    return True


def write_invite(sdk, settings, vault, compartment, project, *, root, readers_compatible,
                 digest, sleep=time.sleep):
    require(project == PROJECT and re.fullmatch(r"[a-f0-9]{64}", digest) is not None,
            "Invalid staging invitation scope")
    client, reader, secret, old, version, etag = _read(sdk, settings, vault, compartment, root=root)
    require(callable(readers_compatible) and readers_compatible() is True,
            "Staging custody reader compatibility not verified")
    existing = old.get(FIELD)
    if existing is not None:
        # First activation only. A changed input is a rotation requiring a
        # separate reviewed transition. Same digest replay is idempotent.
        require(hmac.compare_digest(existing, digest), "Invitation rotation requires separate operation")
        changed = False
    else:
        new = {**old, FIELD: digest}
        version = commit_candidate(sdk, client, reader, secret, vault, compartment, new,
            version=version, etag=etag, validator=partial(validate, registered_root=root), sleep=sleep)
        changed = True
    return {"project": project, "status": "present", "version": version,
            "changed": changed, "activation": "not-verified"}


def inspect_invite(sdk, settings, vault, compartment, project, *, root, digest):
    _, _, _, bundle, version, _ = _read(sdk, settings, vault, compartment, root=root)
    return {"project": project, "version": version,
            "status": "present" if hmac.compare_digest(bundle.get(FIELD, ""), digest) else "absent"}


def execute(sdk, env, *, image_check=image_supports_invitation, reconcile=reconcile_custody, **deps):
    source, identity = admitted(env)
    digest = code_digest(env.get(SECRET))
    if image_check(identity) is not True:
        raise PortalCustodyBlocked("Unreviewed staging invitation image")
    # Reuse the same reader proof, exact main/live release fence, scope and
    # readback as the existing registered custody operator.
    settings = {key: value for key, value in env.items() if key != SECRET}
    result = reconcile(sdk, settings, PROJECT, source, identity, **deps,
                       write=partial(write_invite, digest=digest),
                       inspect=partial(inspect_invite, digest=digest))
    return {"status":"present","version":result["version"],"changed":result["changed"],
            "activation":"not-verified","reader_sha":source}


def main():
    try:
        private = dict(os.environ)
        admitted(private)
        code_digest(private.get(SECRET))
        os.environ.pop(SECRET, None)  # GH/OCI subprocesses do not inherit the invite.
        import oci
        print("STAGING_INVITATION_CUSTODY_VERIFIED " + json.dumps(execute(oci, private), sort_keys=True))
        return 0
    except Exception:
        # No raw input, digest, provider response or exception text.
        print("STAGING_INVITATION_CUSTODY_BLOCKED inspect-input-and-custody", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
