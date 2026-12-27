#!/usr/bin/env python3
"""Protected Pages activation building blocks. Never publish game bytes to Pages.

Bind only the exact existing Pawn Action staging project. No DNS writes,
no deployment, no other app secrets. Called after immutable R2 verification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

from cloudflare_control_plane import API, InventoryError
from pawn_action_art_r2 import require_private as require_private_art, AdmissionError as ArtAdmissionError
from pawn_action_pages import HOST, PROJECT
from pawn_action_pages_shell import FALLBACK, HEADERS
from pawn_action_domain_reconcile import inventory, safe_write_error
from pawn_action_locked_pages_deploy import NoRedirect
from pawn_action_private_r2_publish import private
import pawn_action_web_package as pkg
import project_player_release_notes as notes

ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / "workers/pawn-action-staging"
ISSUER = "https://id-staging.shadowops.dpdns.org"
PROOF_KEY = "SHADOWOPS_PAWN_ACTION_SERVICE_CREDENTIAL"
REVISION_KEY = "PAWN_ACTION_PRIVATE_RELEASE"
BUCKET_KEY = "PAWN_ACTION_PRIVATE_R2"
BUCKET = "pawn-action-staging-private"
ART_BUCKET_KEY = "PAWN_ACTION_ART_R2"
ART_BUCKET = "pawn-action"
STRICT = "global_fetch_strictly_public"
PROOF = re.compile(r"soc1_[A-Za-z0-9_-]{43}\Z")
REVISION = re.compile(r"[a-f0-9]{16}\Z")
SOURCES = ("private-delivery.mjs", "identity-gate.mjs", "session-exchange.mjs", "browser-auth.mjs")


class ActivationError(ValueError):
    pass


def package(destination, candidate=None, source_sha=None):
    """Prepare a Wrangler advanced-mode module directory, with no game assets."""
    if destination.exists() or destination.is_symlink() or not destination.parent.is_dir():
        raise ActivationError("Pages package must be a new directory")
    sources = {}
    for name in SOURCES:
        path = MODULES / name
        if not path.is_file() or path.is_symlink():
            raise ActivationError("Missing reviewed Worker module")
        data = path.read_bytes()
        if not data or re.search(
                rb"soc1_[A-Za-z0-9_-]{43}", data):
            raise ActivationError("Unexpected literal credential or empty Worker module")
        sources[name] = data
    if (candidate is None) != (source_sha is None):
        raise ActivationError("Exact candidate and source SHA required together")
    if candidate is not None:
        manifest = pkg.validate(candidate, source_sha)
        if notes.PATH in manifest["files"]:
            item = manifest["files"][notes.PATH]
            receipt = {"release": manifest["release"], "source_sha": source_sha,
                       "bytes": item["bytes"], "sha256": item["sha256"]}
            marker = b"const PLAYER_NOTES = null;"
            if sources["private-delivery.mjs"].count(marker) != 1:
                raise ActivationError("Unexpected player notes Worker contract")
            sources["private-delivery.mjs"] = sources["private-delivery.mjs"].replace(
                marker, b"const PLAYER_NOTES = Object.freeze(" +
                json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode() + b");")
    destination.mkdir()
    worker = destination / "_worker.js"
    worker.mkdir()
    (worker / "index.js").write_bytes(b"export { default } from './private-delivery.mjs';\n")
    for name, data in sources.items():
        (worker / name).write_bytes(data)
    (destination / "index.html").write_bytes(FALLBACK)
    (destination / "_headers").write_bytes(HEADERS)
    return {"project": PROJECT, "modules": len(sources) + 1, "gameFiles": 0,
            "workerDigest": hashlib.sha256(b"".join(sources.values())).hexdigest()}


def identity_login():
    """Check that the LIVE staging issuer knows this exact consumer."""
    url = ISSUER + "/login?app=pawn-action"
    req = urllib.request.Request(url, headers={"User-Agent": "ShadowOps-PawnAction-Readiness/1.0"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=12) as res:
            status, body = res.status, res.read(65537)
    except OSError:
        raise ActivationError("Live Identity Pawn Action login is not available") from None
    if status != 200 or len(body) > 65536 or (
            "https://" + HOST + "/?shadowops=central").encode() not in body:
        raise ActivationError("Identity login callback not verified for Pawn Action")


def vault_proof(sdk, env):
    from identity_staging_provision import read_consumer_proof
    value = read_consumer_proof(sdk, env, "pawn-action")
    if not isinstance(value, str) or not PROOF.fullmatch(value):
        raise ActivationError("Dedicated Pawn Action proof missing or malformed")
    return value


def expected_buckets(art_enabled=False):
    result = {BUCKET_KEY: {"name": BUCKET}}
    if art_enabled:
        result[ART_BUCKET_KEY] = {"name": ART_BUCKET}
    return result


def configs(project, revision, proof, *, art_enabled=False):
    if (not isinstance(project, dict) or project.get("name") != PROJECT
            or project.get("source") or project.get("production_branch") != "main"):
        raise ActivationError("Foreign Pages project")
    if not REVISION.fullmatch(revision) or not PROOF.fullmatch(proof):
        raise ActivationError("Exact release and dedicated Identity proof required")
    old = project.get("deployment_configs")
    if not isinstance(old, dict):
        raise ActivationError("Missing Pages configuration")
    result = {}
    for mode in ("production", "preview"):
        cfg = old.get(mode)
        if not isinstance(cfg, dict):
            raise ActivationError("Missing Pages deployment mode")
        flags = cfg.get("compatibility_flags") or []
        if not isinstance(flags, list) or not all(isinstance(f, str) for f in flags) or "global_fetch_private_origin" in flags:
            raise ActivationError("Unsafe Pages fetch configuration")
        # No unrelated credentials, or bindings in preview. Avoid overwriting
        # an unexpected existing production binding to a different resource.
        env = cfg.get("env_vars") or {}
        buckets = cfg.get("r2_buckets") or {}
        if not isinstance(env, dict) or not isinstance(buckets, dict):
            raise ActivationError("Malformed binding inventory")
        if mode == "preview" and (env or buckets):
            raise ActivationError("Preview carries unexpected bindings")
        if set(env) - {PROOF_KEY, REVISION_KEY} or set(buckets) - {BUCKET_KEY, ART_BUCKET_KEY}:
            raise ActivationError("Foreign Pages bindings")
        if PROOF_KEY in env and env[PROOF_KEY].get("type") != "secret_text":
            raise ActivationError("Foreign proof binding type")
        if REVISION_KEY in env and env[REVISION_KEY].get("type") != "plain_text":
            raise ActivationError("Foreign revision binding type")
        if BUCKET_KEY in buckets and buckets[BUCKET_KEY].get("name") != BUCKET:
            raise ActivationError("Foreign R2 bucket binding")
        if ART_BUCKET_KEY in buckets and buckets[ART_BUCKET_KEY].get("name") != ART_BUCKET:
            raise ActivationError("Foreign art R2 bucket binding")
        for key in ("kv_namespaces", "d1_databases", "durable_object_namespaces",
                    "services", "ai_bindings", "analytics_engine_datasets", "queues"):
            if cfg.get(key):
                raise ActivationError("Unexpected existing Pages resource binding")
        result[mode] = {"fail_open": False, "compatibility_flags": sorted(set(flags) | {STRICT})}
    result["production"].update({
        "env_vars": {PROOF_KEY: {"type": "secret_text", "value": proof},
                     REVISION_KEY: {"type": "plain_text", "value": revision}},
        "r2_buckets": expected_buckets(art_enabled),
    })
    return {"deployment_configs": result}


def verify_bindings(project, revision, *, art_enabled=None):
    settings = project.get("deployment_configs", {})
    for mode in ("production", "preview"):
        cfg = settings.get(mode, {})
        flags = cfg.get("compatibility_flags") or []
        if cfg.get("fail_open") is not False or STRICT not in flags or "global_fetch_private_origin" in flags:
            raise ActivationError("Pages policy readback not fail-closed")
        env, buckets = cfg.get("env_vars") or {}, cfg.get("r2_buckets") or {}
        if mode == "preview":
            if env or buckets:
                raise ActivationError("Preview binding readback is not empty")
        else:
            # Previously admitted release-only configuration remains a valid
            # predecessor. A new binding write checks the exact desired variant.
            allowed = (expected_buckets(False), expected_buckets(True)) if art_enabled is None else (expected_buckets(art_enabled),)
            if (set(env) != {PROOF_KEY, REVISION_KEY} or buckets not in allowed
                    or env[PROOF_KEY].get("type") != "secret_text"
                    or env[REVISION_KEY].get("type") != "plain_text"
                    or env[REVISION_KEY].get("value") != revision):
                raise ActivationError("Exact production bindings not verified")


def patch_project(account, token, body):
    # This function has exactly one fixed write destination and method.
    if not re.fullmatch(r"[a-f0-9]{32}", account) or not token:
        raise ActivationError("Missing exact Cloudflare provisioning credentials")
    # Independently validate the exact outgoing payload before network I/O.
    try:
        if set(body) != {"deployment_configs"}:
            raise ValueError()
        modes = body["deployment_configs"]
        if set(modes) != {"production", "preview"}:
            raise ValueError()
        production, preview = modes["production"], modes["preview"]
        if set(production) != {"fail_open", "compatibility_flags", "env_vars", "r2_buckets"} or set(preview) != {"fail_open", "compatibility_flags"}:
            raise ValueError()
        for cfg in modes.values():
            flags = cfg["compatibility_flags"]
            if cfg["fail_open"] is not False or not isinstance(flags, list) or not all(isinstance(f, str) for f in flags) or STRICT not in flags or "global_fetch_private_origin" in flags:
                raise ValueError()
        env = production["env_vars"]
        if set(env) != {PROOF_KEY, REVISION_KEY} or set(env[PROOF_KEY]) != {"type", "value"} or set(env[REVISION_KEY]) != {"type", "value"}:
            raise ValueError()
        if env[PROOF_KEY]["type"] != "secret_text" or not PROOF.fullmatch(env[PROOF_KEY]["value"]) or env[REVISION_KEY]["type"] != "plain_text" or not REVISION.fullmatch(env[REVISION_KEY]["value"]):
            raise ValueError()
        if production["r2_buckets"] not in (expected_buckets(False), expected_buckets(True)):
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        raise ActivationError("Noncanonical binding mutation denied") from None
    path = f"/accounts/{account}/pages/projects/{PROJECT}"
    request = urllib.request.Request(API + path, method="PATCH",
        data=json.dumps(body).encode(), headers={"Authorization": "Bearer " + token,
        "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=20) as res:
            code, raw = res.status, res.read(2_000_001)
    except urllib.error.HTTPError as error:
        raise ActivationError(safe_write_error("pawn_action_bindings", error)) from None
    except OSError:
        raise ActivationError("Binding outcome unknown; inspect before retry") from None
    if code != 200 or len(raw) > 2_000_000 or json.loads(raw).get("success") is not True:
        raise ActivationError("Pages binding update not confirmed")


def bind(reader, bucket_reader, creator, revision, proof, *, check_identity=identity_login,
         domain_inventory=inventory, writer=patch_project, previous_check=None):
    """Bind after proven holding or explicit existing-release admission."""
    if reader.account != creator.account or bucket_reader.account != creator.account:
        raise ActivationError("Cloudflare account mismatch")
    state, path, _, _ = domain_inventory(reader)
    if state.get("dns") != "owned" or state.get("custom_domain") == "absent":
        raise ActivationError("Canonical domain ownership not verified")
    private(bucket_reader)
    check_identity()
    _, project = reader.get(path)
    if previous_check is not None:
        previous_check(project)
    try:
        require_private_art(reader)
        art_enabled = True
    except (ArtAdmissionError, InventoryError, OSError):
        # Art is optional; do not bind an unverified bucket or block a valid
        # executable release merely because this optional source is absent.
        art_enabled = False
    body = configs(project, revision, proof, art_enabled=art_enabled)
    writer(creator.account, creator.token, body)
    _, after = reader.get(path)
    verify_bindings(after, revision, art_enabled=art_enabled)
    return {"project": PROJECT, "revision": revision, "bindings": "verified",
            "artBinding": art_enabled, "previewBindings": 0, "deployed": False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("package", "identity"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--source-sha")
    args = parser.parse_args()
    try:
        if args.action == "package":
            if args.out is None:
                raise ActivationError("Package path required")
            result = package(args.out, args.candidate, args.source_sha)
        else:
            identity_login()
            result = {"identity": "login_callback_verified", "gameReady": False}
        print("PAWN_ACTION_ACTIVATION_PREPARED " + json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        # Never print provider bodies or secret-bearing exception arguments.
        print("PAWN_ACTION_ACTIVATION_BLOCKED " + (str(exc) if isinstance(exc, ActivationError)
              else type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
