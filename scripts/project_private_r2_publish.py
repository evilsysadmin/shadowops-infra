#!/usr/bin/env python3
"""Immutable upload of an admitted private-r2-godot-v1 candidate.

Writes only releases/<id>/<file> objects into the project's own private
bucket, with create-only PUTs and SHA-256 readback. Never overwrites or
deletes an object (see project_private_r2_retention for that), writes a
pointer, changes Pages, DNS or domains, or makes anything public. Serving the release is a separate, later step.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import urllib.error
import urllib.request

import project_onboarding as onboarding
import project_private_r2 as private_r2
import project_private_r2_package as package
import project_registered_web_package as registered
import project_release_admission as admission

MAX_BUCKET_BYTES = 1024 ** 3
MAX_PAGES = 100
RELEASE_KEY = re.compile(r"releases/([a-f0-9]{16})/(.+)\Z")


def valid_key(profile, key):
    """Object names are scoped to one registered engine profile, never a union."""
    match = RELEASE_KEY.fullmatch(key) if isinstance(key, str) else None
    return bool(match and package.content_type(profile, match.group(2)))


class PublishError(ValueError):
    pass


def entries_for(project, candidate, sha, *, root=onboarding.ROOT):
    manifest = package.validate(project, candidate, sha, root=root)
    entries = {}
    for name, data in sorted(manifest["files"].items()):
        if not valid_key(manifest["profile"], data["key"]) or data["key"] != "releases/" + manifest["release"] + "/" + name:
            raise PublishError("Candidate object key outside the profile")
        entries[data["key"]] = (Path(candidate) / "runtime" / name, data)
    return manifest, entries


def require_receipt(manifest, proof):
    origin = manifest["sourceArtifact"]
    if (not isinstance(proof, dict) or proof.get("source_sha") != manifest["sourceSha"]
            or proof.get("run_id") != origin["runId"]
            or proof.get("artifact_id") != origin["artifactId"]
            or proof.get("artifact_digest") != origin["digest"]
            or proof.get("artifact_name") != origin["name"]):
        raise PublishError("Candidate does not match the admitted source receipt")


def require_private(bucket_client):
    state = private_r2.inspect(bucket_client)
    if state["bucket"] != "owned" or state["private"] is not True:
        raise PublishError("Bucket privacy not proven; no object write allowed")


def _sha_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _provider_error(exc):
    """Fixed categories only, never provider text or identifiers."""
    response = getattr(exc, "response", None)
    error = response.get("Error") if isinstance(response, dict) else None
    code = error.get("Code") if isinstance(error, dict) else None
    if code in ("AccessDenied", "InvalidAccessKeyId", "SignatureDoesNotMatch", "NoSuchBucket",
                "Unauthorized", "PreconditionFailed"):
        return code
    return "provider-or-transport-error"


def inventory(s3, bucket, profile=private_r2.PROFILE, *, uploaded=None):
    package.limits(profile)
    keys, cursor, seen = {}, None, set()
    for _ in range(MAX_PAGES):
        args = {"Bucket": bucket, "MaxKeys": 1000, **({"ContinuationToken": cursor} if cursor else {})}
        try:
            response = s3.list_objects_v2(**args)
        except Exception as exc:
            raise PublishError("Private bucket inventory unavailable: " + _provider_error(exc)) from None
        if not isinstance(response, dict) or type(response.get("IsTruncated")) is not bool:
            raise PublishError("Incomplete private bucket inventory")
        for row in response.get("Contents", []) or []:
            key = row.get("Key") if isinstance(row, dict) else None
            size = row.get("Size") if isinstance(row, dict) else None
            if not valid_key(profile, key) or key in keys \
                    or type(size) is not int or size <= 0:
                raise PublishError("Private bucket holds a foreign or malformed object")
            keys[key] = size
            if uploaded is not None and row.get("LastModified") is not None:
                uploaded[key] = row["LastModified"]
        if not response["IsTruncated"]:
            return keys
        cursor = response.get("NextContinuationToken")
        if not isinstance(cursor, str) or not cursor or cursor in seen:
            raise PublishError("Private bucket inventory cursor is ambiguous")
        seen.add(cursor)
    raise PublishError("Private bucket inventory exceeded its page bound")


def projection(existing, entries):
    new_bytes = 0
    for key, (_, data) in entries.items():
        if key in existing:
            if existing[key] != data["bytes"]:
                raise PublishError("Existing object differs in size; never overwritten")
        else:
            new_bytes += data["bytes"]
    total = sum(existing.values()) + new_bytes
    if total > MAX_BUCKET_BYTES:
        raise PublishError("Private bucket storage budget exceeded")
    return {"existingBytes": sum(existing.values()), "newBytes": new_bytes,
            "projectedBytes": total, "limitBytes": MAX_BUCKET_BYTES}


def verify_remote(s3, bucket, key, data):
    try:
        result = s3.get_object(Bucket=bucket, Key=key)
        body = result["Body"]
        digest, remaining = hashlib.sha256(), data["bytes"]
        try:
            while remaining:
                chunk = body.read(min(1 << 20, remaining))
                if not chunk:
                    raise PublishError("Private object truncated")
                digest.update(chunk)
                remaining -= len(chunk)
            if body.read(1):
                raise PublishError("Private object longer than expected")
        finally:
            body.close()
    except PublishError:
        raise
    except Exception as exc:
        raise PublishError("Private object readback unavailable: " + _provider_error(exc)) from None
    if digest.hexdigest() != data["sha256"]:
        raise PublishError("Private object SHA-256 mismatch")


def publish(s3, bucket_client, manifest, entries):
    bucket = bucket_client.bucket
    if manifest["bucket"] != bucket:
        raise PublishError("Candidate belongs to another bucket")
    for key, (path, data) in entries.items():
        if not valid_key(manifest["profile"], key) or key != data["key"]:
            raise PublishError("Candidate object key outside the profile")
        if _sha_file(path) != data["sha256"]:
            raise PublishError("Local candidate changed after validation")
    require_private(bucket_client)
    existing = inventory(s3, bucket, manifest["profile"])
    budget = projection(existing, entries)
    for key, (_, data) in entries.items():
        if key in existing:
            verify_remote(s3, bucket, key, data)
    created = 0
    for key, (path, data) in entries.items():
        if key in existing:
            continue
        if _sha_file(path) != data["sha256"]:
            raise PublishError("Local candidate changed immediately before upload")
        try:
            with open(path, "rb") as stream:
                s3.put_object(Bucket=bucket, Key=key, Body=stream, ContentLength=data["bytes"],
                              ContentType=data["contentType"], IfNoneMatch="*")
        except Exception as exc:
            if _provider_error(exc) != "PreconditionFailed":
                # Unknown outcome of an in-flight write: never retry blindly.
                raise PublishError("Create-only upload uncertain; stop and re-inventory") from None
            # A concurrent identical create is accepted only after readback below.
        verify_remote(s3, bucket, key, data)
        created += 1
    require_private(bucket_client)
    return {"bucket": bucket, "release": manifest["release"], "sourceSha": manifest["sourceSha"],
            "created": created, "reused": len(entries) - created, **budget}


def derived_credentials(env, *, opener=None):
    """R2 S3 keys from the project provisioning token: token ID and SHA-256 of its value."""
    token = env.get(private_r2.TOKEN_ENV, "").strip()
    account = env.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
    if not token or len(token) > 1024 or not private_r2.ACCOUNT.fullmatch(account):
        raise PublishError("Project provisioning credential and account required")
    opener = opener or urllib.request.build_opener(private_r2._NoRedirect())
    # User-owned tokens verify on /user, account-owned ones on /accounts/<id>.
    for path in ("/user/tokens/verify", "/accounts/" + account + "/tokens/verify"):
        request = urllib.request.Request(private_r2.API + path, headers={
            "Authorization": "Bearer " + token, "Accept": "application/json"})
        try:
            with opener.open(request, timeout=20) as response:
                data = json.loads(response.read(16385))
        except urllib.error.HTTPError:
            continue
        except (OSError, ValueError, UnicodeError):
            raise PublishError("Credential verification unavailable") from None
        result = data.get("result") if isinstance(data, dict) and data.get("success") is True else None
        if (isinstance(result, dict) and result.get("status") == "active"
                and isinstance(result.get("id"), str) and re.fullmatch(r"[a-f0-9]{32}", result["id"])):
            return result["id"], hashlib.sha256(token.encode("utf-8")).hexdigest()
        raise PublishError("Provisioning credential is not an active token")
    raise PublishError("Provisioning credential verification rejected")


def s3_client(env):
    access_key, secret_key = derived_credentials(env)
    try:
        import boto3
        from botocore.config import Config
    except ImportError:
        raise PublishError("boto3 is required for the upload") from None
    return boto3.client(
        "s3", endpoint_url="https://" + env["CLOUDFLARE_ACCOUNT_ID"].strip() + ".r2.cloudflarestorage.com",
        region_name="auto", aws_access_key_id=access_key, aws_secret_access_key=secret_key,
        config=Config(retries={"mode": "standard", "total_max_attempts": 1}))


def admitted_candidate(project, sha, destination, *, token, root=onboarding.ROOT,
                       reader_factory=admission.GithubEvidenceReader,
                       download=registered.download_artifact):
    """Admit the explicit export (an ancestor of main is allowed), download it, prepare."""
    ctx = package.context(project, root)
    policy = ctx["policy"]
    _, private = onboarding.release_registration(project, root)
    reader = reader_factory(policy, token, private=private)
    try:
        proof = admission.admit(reader, sha, policy, allow_ancestor=ctx["profile"] == private_r2.PROFILE)
    except admission.AdmissionError as exc:
        raise PublishError("Source admission refused: " + str(exc)) from None
    with tempfile.TemporaryDirectory(prefix=".private-r2-source-") as tmp:
        archive = Path(tmp) / "source.zip"
        try:
            download(policy, proof, archive, token=token, directory=Path(tmp))
        except registered.PackageError as exc:
            raise PublishError(str(exc)) from None
        artifact = {"runId": proof["run_id"], "artifactId": proof["artifact_id"],
                    "digest": proof["artifact_digest"], "name": proof["artifact_name"]}
        manifest = package.prepare(project, archive, sha, artifact, destination, root=root)
    require_receipt(manifest, proof)
    return manifest, proof


def main(argv=None, env=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("project")
    parser.add_argument("operation", choices=("plan", "upload"))
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--confirm-release", default="")
    args = parser.parse_args(argv)
    env = os.environ if env is None else env
    try:
        def fence():
            if args.project == "tactics-of-matthias":
                import datetime as dt
                from staging_dispatch import admit_registered_r2_release
                if not admit_registered_r2_release(env, dt.datetime.now(dt.timezone.utc)):
                    raise PublishError("Registered release fence unverified")
        fence()
        spec = private_r2.target(args.project)
        manifest, proof = admitted_candidate(args.project, args.source_sha, args.candidate,
                                             token=env.get("SOURCE_READ_TOKEN", ""))
        manifest, entries = entries_for(args.project, args.candidate, args.source_sha)
        require_receipt(manifest, proof)
        bucket_client = private_r2.Client(env, spec["bucket"])
        require_private(bucket_client)
        s3 = s3_client(env)
        if args.operation == "plan":
            existing = inventory(s3, spec["bucket"], manifest["profile"])
            result = {"bucket": spec["bucket"], "release": manifest["release"],
                      "sourceSha": args.source_sha, "files": len(entries),
                      "confirm": "releases/" + manifest["release"], "writes": 0,
                      "alreadyPresent": sum(key in existing for key in entries),
                      **projection(existing, entries)}
        else:
            if args.confirm_release != "releases/" + manifest["release"]:
                raise PublishError("Upload requires --confirm-release releases/" + manifest["release"])
            fence()
            result = publish(s3, bucket_client, manifest, entries)
            fence()
    except (PublishError, package.PackageError, private_r2.BucketError,
            onboarding.OnboardingError) as exc:
        print("PRIVATE_R2_RELEASE_BLOCKED: " + str(exc), file=sys.stderr, flush=True)
        return 1
    except Exception as exc:
        print("PRIVATE_R2_RELEASE_BLOCKED: " + type(exc).__name__, file=sys.stderr, flush=True)
        return 1
    print("PRIVATE_R2_RELEASE_" + args.operation.upper() + " " + json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
