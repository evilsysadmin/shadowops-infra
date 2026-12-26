"""Offline-testable provenance admission for the installed root operator.

Uses the same signed OCI bundle verifier as Identity, and only the fixed
reviewed source and Infra main refs. No registry login or credentials needed.
"""
from __future__ import annotations

import json
import re
import subprocess
import tempfile

import project_registered_backend as backend
import project_registered_backend_snapshot as snapshot

OWNER_ID = "12677236"
PROVENANCE = "https://slsa.dev/provenance/v1"
REPOSITORY = re.compile(r"evilsysadmin/[a-z][a-z0-9-]{1,39}\Z")
ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/root",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
       "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https",
       "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1"}


def require(condition, reason):
    if not condition:
        raise snapshot.SnapshotBlocked(reason)


def source_main(repository, *, runner=subprocess.run):
    require(REPOSITORY.fullmatch(repository or ""), "invalid-source-repository")
    with tempfile.TemporaryDirectory(prefix="shadowops-backend-ref-", dir="/tmp") as directory:
        result = runner(["/usr/bin/git", "-c", "credential.helper=", "-c", "http.followRedirects=false",
                         "-c", "http.sslVerify=true", "-c", "protocol.allow=never",
                         "-c", "protocol.https.allow=always", "ls-remote", "--exit-code",
                         "https://github.com/" + repository + ".git", "refs/heads/main"],
                        cwd=directory, env=ENV, capture_output=True, text=True, timeout=60)
    require(result.returncode == 0 and isinstance(result.stdout, str), "source-main-unverified")
    match = re.fullmatch(r"([a-f0-9]{40})\trefs/heads/main\n", result.stdout)
    require(match, "source-main-unverified")
    return match.group(1)


def image_attested(spec, source_sha, digest, *, runner=subprocess.run):
    repo, image = spec["source_repository"], spec["image"]
    require(REPOSITORY.fullmatch(repo) and image == "ghcr.io/evilsysadmin/" + spec["audience"] + "-api"
            and backend.SHA.fullmatch(source_sha) and backend.DIGEST.fullmatch(digest)
            and type(spec["source_repository_id"]) is int and spec["source_repository_id"] > 0,
            "invalid-image-admission")
    with tempfile.TemporaryDirectory(prefix="shadowops-backend-attestation-", dir="/tmp") as config:
        # Force OCI bundle verification with no stored GH/Docker credentials.
        env = {**ENV, "GH_CONFIG_DIR": config, "DOCKER_CONFIG": config}
        result = runner(["gh", "attestation", "verify", "oci://" + image + "@" + digest,
                         "--bundle-from-oci", "--repo", repo,
                         "--signer-workflow", repo + "/.github/workflows/api.yml",
                         "--source-ref", "refs/heads/main", "--source-digest", source_sha,
                         "--predicate-type", PROVENANCE, "--format", "json"],
                        env=env, cwd=config, capture_output=True, text=True, timeout=120)
    require(result.returncode == 0 and isinstance(result.stdout, str)
            and len(result.stdout) <= 2 * 1024 * 1024, "image-attestation-unverified")
    try:
        records = json.loads(result.stdout)
        require(isinstance(records, list) and bool(records), "image-attestation-unverified")
        for record in records:
            verification = record["verificationResult"]
            cert = verification["signature"]["certificate"]
            statement = verification["statement"]
            if (cert.get("sourceRepositoryIdentifier") != str(spec["source_repository_id"])
                    or cert.get("sourceRepositoryOwnerIdentifier") != OWNER_ID
                    or statement.get("predicateType") != PROVENANCE):
                continue
            for subject in statement["subject"]:
                if subject.get("name") == image and subject.get("digest", {}).get("sha256") == digest[7:]:
                    return True
    except (ValueError, KeyError, TypeError, AttributeError):
        raise snapshot.SnapshotBlocked("image-attestation-unverified") from None
    raise snapshot.SnapshotBlocked("image-attestation-unverified")


def admit(spec, infra_sha, source_sha, digest, *, main=source_main, attest=image_attested):
    require(backend.SHA.fullmatch(infra_sha or "") and backend.SHA.fullmatch(source_sha or "")
            and backend.DIGEST.fullmatch(digest or ""), "invalid-release-pair")
    def current():
        require(main("evilsysadmin/shadowops-infra") == infra_sha, "infra-revision-changed")
        require(main(spec["source_repository"]) == source_sha, "source-revision-changed")
    current()
    require(attest(spec, source_sha, digest) is True, "image-attestation-unverified")
    current()
    return True
