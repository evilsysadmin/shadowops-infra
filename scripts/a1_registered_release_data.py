"""Canonical, inert desired-release data for the future fixed staging operator.

This module never executes or downloads manifest content. Only the two
registered lanes are admitted; the existing journal remains the authority for
lineage/replay. The separate signer attests tracked desired bytes only; no live entrypoint.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone

import a1_component_consumer as component
import a1_component_package as pkg
import a1_release_gate as gate
import a1_registered_release_adapter as registered

MAX_DATA = 4096
MAX_AGE = timedelta(hours=24)
MIN_RETENTION = timedelta(days=7)
SIGNER = "evilsysadmin/shadowops-infra/.github/workflows/a1-registered-release-data.yml"


def require(ok, reason):
    pkg.require(ok, reason)


def encode(tx):
    tx = gate.checked_transaction(tx)
    require(tx["lane"] in registered.LANES, "registered-lane-not-admitted")
    require(tx["candidate"]["contract_digest"] == tx["predecessor"]["contract_digest"],
            "registered-contract-change-blocked")
    return component.canonical({"schema": 1, "transaction": tx})


def decode(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_DATA, "release-data-size-invalid")
    try:
        row = json.loads(raw, object_pairs_hook=pkg.unique)
        require(gate.keys(row, ("schema", "transaction")) and type(row["schema"]) is int
                and row["schema"] == 1, "release-data-schema-invalid")
        require(encode(row["transaction"]) == raw, "release-data-not-canonical")
        return gate.checked_transaction(row["transaction"])
    except (TypeError, KeyError, UnicodeError, RecursionError, json.JSONDecodeError):
        raise pkg.Blocked("release-data-invalid") from None


def verify_signed(raw, bundle, infra_sha, signer):
    require(signer == SIGNER, "release-data-signer-not-admitted")
    decode(raw)
    return component._verify_blob_provenance(raw, bundle, infra_sha, SIGNER)


def protected_main(get=component.read_public):
    row = json.loads(get("https://api.github.com/repos/" + component.REPO +
                         "/git/ref/heads/main", 32768), object_pairs_hook=pkg.unique)
    head = row.get("object", {})
    require(row.get("ref") == "refs/heads/main" and head.get("type") == "commit"
            and isinstance(head.get("sha"), str) and pkg.SHA.fullmatch(head["sha"]),
            "release-data-main-unverified")
    return head["sha"]


def admit_signed(raw, bundle, infra_sha, lane, *, current_main=protected_main, verify=verify_signed):
    """Signatures must use the fixed Infra main workflow, not a game signer.

    The verifier is supplied by the future owner-installed adapter, not by
    the manifest. A valid signature alone confers no runtime authority.
    """
    tx = decode(raw)
    require(lane in registered.LANES and tx["lane"] == lane, "release-data-lane-mismatch")
    require(isinstance(infra_sha, str) and pkg.SHA.fullmatch(infra_sha)
            and current_main() == infra_sha, "release-data-main-unverified")
    require(isinstance(bundle, bytes) and 0 < len(bundle) <= component.BUNDLE_LIMIT,
            "release-data-bundle-invalid")
    require(verify(raw, bundle, infra_sha, SIGNER) is True, "release-data-signature-unverified")
    require(current_main() == infra_sha, "release-data-main-changed")
    return tx


def desired_path(lane):
    require(lane in registered.LANES, "registered-lane-not-admitted")
    return "config/a1-releases/" + lane + ".json"


def fetch_signed_revision(lane, *, get=component.read_public, verify=verify_signed):
    """Fetch only the fixed Git path and public digest-addressed evidence.

    No release asset, GitHub token, host data or supplied URL is required.
    Missing/ambiguous evidence blocks without changing the running service.
    """
    path = desired_path(lane)
    main = lambda: protected_main(get)
    sha = main()
    raw = get("https://raw.githubusercontent.com/" + component.REPO + "/" + sha + "/" + path,
              MAX_DATA)
    tx = decode(raw)
    require(tx["lane"] == lane, "release-data-lane-mismatch")
    result = json.loads(get("https://api.github.com/repos/" + component.REPO +
                            "/attestations/" + pkg.digest(raw) + "?per_page=5",
                            5 * component.BUNDLE_LIMIT), object_pairs_hook=pkg.unique)
    require(isinstance(result, dict) and isinstance(result.get("attestations"), list)
            and 0 < len(result["attestations"]) <= 5, "release-data-attestations-unavailable")
    bundles = []
    for row in result["attestations"]:
        require(isinstance(row, dict) and isinstance(row.get("bundle"), dict),
                "release-data-attestation-invalid")
        bundles.append(component.canonical(row["bundle"]))
    bundle = b"".join(bundles)
    require(len(bundle) <= component.BUNDLE_LIMIT, "release-data-bundle-invalid")
    return sha, admit_signed(raw, bundle, sha, lane, current_main=main, verify=verify)


def fetch_signed(lane, *, get=component.read_public, verify=verify_signed):
    return fetch_signed_revision(lane, get=get, verify=verify)[1]


def backup_matches(row, tx, now):
    """Receipt from private trusted backup/restore reader, not public manifest.

    The receipt contains no data, credentials, database URI, or object path.
    Custody, authenticated restore and unrelated-scope denial must be proven
    by the actual private reader; no fixture evidence may be admitted here.
    """
    if not gate.keys(row, ("transaction", "release", "scope", "backup_sha256",
                           "created_at", "retained_until", "restored_sha256", "ciphertext_sha256",
                           "custody_verified", "restore_verified", "scope_isolated",
                           "remote_readback_verified", "retention_rule_observed")):
        return False
    if not (row["transaction"] == tx["id"] and row["release"] == tx["predecessor"]
            and row["scope"] == registered.LANES[tx["lane"]]
            and isinstance(row["backup_sha256"], str) and pkg.HASH.fullmatch(row["backup_sha256"])
            and row["restored_sha256"] == row["backup_sha256"]
            and isinstance(row["ciphertext_sha256"], str) and pkg.HASH.fullmatch(row["ciphertext_sha256"])
            and all(row[k] is True for k in ("custody_verified", "restore_verified", "scope_isolated",
                                               "remote_readback_verified", "retention_rule_observed"))
            and isinstance(now, datetime) and now.tzinfo == timezone.utc):
        return False
    try:
        if not all(isinstance(row[k], str) and row[k].endswith("Z") for k in ("created_at", "retained_until")):
            return False
        created, retained = (datetime.fromisoformat(row[k].replace("Z", "+00:00"))
                             for k in ("created_at", "retained_until"))
        return now-MAX_AGE <= created <= now and retained >= now+MIN_RETENTION
    except (ValueError, TypeError, OverflowError):
        return False


def admission(tx, *, verify_image, read_backup, verify_capacity, verify_custody, now):
    """Compose the gate receipt from independent private observations.

    These callbacks are the trusted installed boundary's responsibility.
    They must execute independently of signed desired state and under the
    gate's existing host guard. This is not a live reader or proof producer.
    """
    tx = gate.checked_transaction(tx)
    require(tx["lane"] in registered.LANES, "registered-lane-not-admitted")
    project = registered.LANES[tx["lane"]]
    require(tx["candidate"]["contract_digest"] == tx["predecessor"]["contract_digest"],
            "registered-contract-change-blocked")
    require(all(verify_image(project, copy.deepcopy(tx[k])) is True for k in ("predecessor", "candidate")),
            "release-image-signature-unverified")
    require(backup_matches(read_backup(copy.deepcopy(tx)), tx, now), "release-backup-unverified")
    require(verify_capacity(project, copy.deepcopy(tx)) is True and verify_custody(project, copy.deepcopy(tx)) is True,
            "release-capacity-or-custody-unverified")
    return gate.admission_receipt(tx)
