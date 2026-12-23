#!/usr/bin/env python3
"""Read-only evidence for a previously published protected portal.

The caller supplies the exact canonical Pages source SHA and its recorded
PORTAL_PROTECTED manifest commit message, then fences the provider deployment
identity before and after this observation. Do not rebuild an old release or
treat a locally generated manifest as evidence of what was published.
"""
import hashlib
import hmac
import json
import re

from portal_release import ASSET_RE, EXPECTED
from portal_protected_release import ASSET, AUTHENTICATION, MAX_FILE, MAX_TOTAL
import portal_staging_receipt as receipt

SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
MESSAGE = re.compile(r"PORTAL_PROTECTED sha256:([a-f0-9]{64})\Z")
MAX_MANIFEST = 65536


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise receipt.ReceiptBlocked("Duplicate predecessor manifest key")
        result[key] = value
    return result


def validated_manifest(raw, sha, commit_message):
    match = MESSAGE.fullmatch(commit_message) if isinstance(commit_message, str) else None
    if (not isinstance(sha, str) or not SHA.fullmatch(sha) or not match
            or not isinstance(raw,bytes) or not 0 < len(raw) <= MAX_MANIFEST
            or not hmac.compare_digest(digest(raw), match.group(1))):
        raise receipt.ReceiptBlocked("Protected predecessor bytes not anchored to canonical metadata")
    try:
        manifest = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError):
        raise receipt.ReceiptBlocked("Invalid predecessor manifest") from None
    if (not isinstance(manifest,dict) or set(manifest)!={"build","environment","glb_assets","authentication","files"}
            or manifest["build"]!=sha or manifest["environment"]!="staging"
            or manifest["authentication"]!=AUTHENTICATION):
        raise receipt.ReceiptBlocked("Unexpected protected predecessor manifest")
    art, files = manifest["glb_assets"], manifest["files"]
    if not isinstance(art,dict) or not isinstance(files,dict) or len(art)!=6:
        raise receipt.ReceiptBlocked("Unexpected predecessor asset inventory")
    kinds = set()
    for path, value in art.items():
        match = ASSET_RE.fullmatch(path[5:]) if path.startswith("/art/") else None
        if (not match or not isinstance(value,str) or not DIGEST.fullmatch(value)
                or not path.endswith("-"+value[:12]+".glb") or files.get(path[1:])!=value):
            raise receipt.ReceiptBlocked("Unexpected predecessor GLB inventory")
        kinds.add(match.group(1))
    if kinds!=EXPECTED:
        raise receipt.ReceiptBlocked("Unexpected predecessor GLB inventory")
    required={"index.html","_headers","_worker.js"}
    allowed=required | {path[1:] for path in art}
    if not required<=files.keys() or not any(name.startswith("assets/") and name.endswith(".js") for name in files):
        raise receipt.ReceiptBlocked("Incomplete protected predecessor manifest")
    for name,value in files.items():
        if ((name not in allowed and not ASSET.fullmatch(name))
                or not isinstance(value,str) or not DIGEST.fullmatch(value)):
            raise receipt.ReceiptBlocked("Unexpected predecessor asset path or digest")
    receipt.asset_paths(manifest)  # same bounded matrix as new releases
    return manifest


def observe(sha, commit_message, token, subject, get=receipt.request, guest_verify=receipt.guest):
    # Reject unprotected/holding metadata before using a synthetic session.
    if not isinstance(commit_message,str) or not MESSAGE.fullmatch(commit_message) or not isinstance(sha,str) or not SHA.fullmatch(sha):
        raise receipt.ReceiptBlocked("No exact protected predecessor metadata")
    receipt.prove_session(token,subject,get)
    response = get(receipt.HOST,"/release.json","GET",limit=MAX_MANIFEST,token=token)
    receipt.require(response,200)
    manifest = validated_manifest(response.body,sha,commit_message)
    paths = {"/":manifest["files"]["index.html"]}
    paths.update({path:manifest["files"][path[1:]] for path in receipt.asset_paths(manifest)})
    remaining=MAX_TOTAL
    for path, expected in paths.items():
        limit=min(MAX_FILE,remaining)
        if limit<=0:
            raise receipt.ReceiptBlocked("Predecessor asset byte budget exceeded")
        data=get(receipt.HOST,path,"GET",limit=limit,token=token)
        receipt.require(data,200)
        if (not 0<len(data.body)<=limit or not hmac.compare_digest(digest(data.body),expected)):
            raise receipt.ReceiptBlocked("Protected predecessor asset differs")
        remaining-=len(data.body)
    # Guest probes must use no credential, including aliases. Run after the
    # authenticated checks so convergence cannot consume the session TTL.
    guest_checks=guest_verify(manifest,get)
    return {"sha":sha,"manifest_sha256":digest(response.body),
            "authenticated_checks":len(paths)+3,"guest_checks":guest_checks,
            "index_sha256":manifest["files"]["index.html"]}
