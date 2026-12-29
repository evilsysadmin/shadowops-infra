"""Fixed private OCI object custody for encrypted registered staging backups.

The installed operator supplies an instance-principal SDK client and reviewed
compartment/budget admission. No bucket/rule creation, policy changes, deletion,
arbitrary object name or plaintext upload. No live entrypoint yet.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import re

import a1_component_package as pkg
import a1_registered_backup as backup
import a1_registered_release_data as data
import a1_release_gate as gate

BUCKET = "shadowops-staging-registered-backups"
TAGS = {"application": "shadowops", "environment": "staging", "purpose": "registered-backup",
        "managed-by": "shadowops-infra"}
RULE = "registered-staging-seven-day-restore"
# Eight days allows a one-day-old snapshot still to retain at least seven.
RULE_DAYS = 8
BUCKET_CAP = 256 * 1024 * 1024
MAX_OBJECTS = 256
NAME = re.compile(r"(registered-tactics|registered-tactical)/[a-f0-9]{64}\.backup\Z")
COMPARTMENT = re.compile(r"ocid1\.(?:compartment|tenancy)\.oc1\.[A-Za-z0-9._-]{10,200}\Z")
NAMESPACE = re.compile(r"[a-z0-9][a-z0-9-]{2,62}\Z")


def require(ok, reason="registered-remote-custody-unverified"):
    pkg.require(ok, reason)


def object_name(tx):
    tx = gate.checked_transaction(tx)
    backup.target(tx)
    return tx["lane"] + "/" + tx["id"] + ".backup"


def no_more(response):
    require(not response.headers.get("opc-next-page"), "registered-remote-inventory-incomplete")


def check_utc(now):
    require(isinstance(now, datetime) and now.tzinfo == timezone.utc)


def policy(client, compartment):
    """Bounded read-only inspection; no secrets, object listing or IDs leave caller."""
    require(isinstance(compartment, str) and COMPARTMENT.fullmatch(compartment))
    namespace = client.get_namespace().data
    require(isinstance(namespace, str) and NAMESPACE.fullmatch(namespace))
    response = client.get_bucket(namespace, BUCKET)
    bucket = response.data
    require(bucket.name == BUCKET and bucket.namespace == namespace
            and bucket.compartment_id == compartment and bucket.public_access_type == "NoPublicAccess"
            and bucket.storage_tier == "Standard" and bucket.versioning == "Disabled"
            and bucket.freeform_tags == TAGS, "registered-remote-bucket-unverified")
    pars = client.list_preauthenticated_requests(namespace, BUCKET, limit=1)
    no_more(pars)
    require(pars.data == [], "registered-remote-public-link-unverified")
    # OCI SDK ListRetentionRules accepts page, not limit. Bound the complete
    # result locally and reject pagination and every unexpected rule below.
    rules = client.list_retention_rules(namespace, BUCKET)
    no_more(rules)
    require(isinstance(rules.data.items, list) and len(rules.data.items) == 1,
            "registered-remote-retention-unverified")
    rule = rules.data.items[0]
    require(rule.display_name == RULE and rule.duration is not None
            and type(rule.duration.time_amount) is int and rule.duration.time_amount == RULE_DAYS
            and rule.duration.time_unit == "DAYS"
            and isinstance(rule.id, str) and 0 < len(rule.id) <= 256
            and isinstance(rule.time_modified, datetime), "registered-remote-retention-unverified")
    return namespace, rule.id, rule.time_modified, rule.time_rule_locked


def inventory(client, namespace):
    # Reject incomplete pages, unrelated objects or ambiguous/oversized rows;
    # aggregate exact sizes from the complete bounded dedicated bucket list.
    response = client.list_objects(namespace, BUCKET, fields="name,size", limit=MAX_OBJECTS+1)
    no_more(response)
    rows = response.data.objects
    require(not response.data.next_start_with and isinstance(rows, list) and len(rows) <= MAX_OBJECTS,
            "registered-remote-inventory-incomplete")
    observed = {}
    for row in rows:
        require(isinstance(row.name, str) and NAME.fullmatch(row.name) and row.name not in observed
                and type(row.size) is int and 0 < row.size <= backup.MAX_CIPHER,
                "registered-remote-object-unverified")
        observed[row.name] = row.size
    require(sum(observed.values()) <= BUCKET_CAP, "registered-remote-bucket-limit")
    return observed


def get_exact(client, namespace, name, encrypted, now):
    check_utc(now)
    response = client.get_object(namespace, BUCKET, name)
    try:
        # The response is streamed from OCI; never read more than the fixed
        # encrypted maximum, and never write downloaded data to public output.
        require(response.status == 200 and int(response.headers.get("content-length", "-1")) == len(encrypted))
        observed = response.data.raw.read(backup.MAX_CIPHER+1)
        require(observed == encrypted, "registered-remote-ciphertext-mismatch")
        changed = parsedate_to_datetime(response.headers["last-modified"])
        require(changed.tzinfo is not None)
        changed = changed.astimezone(timezone.utc)
        require(changed <= now+timedelta(seconds=30))
        retained = changed+timedelta(days=RULE_DAYS)
        require(retained >= now+data.MIN_RETENTION, "registered-remote-retention-too-short")
        return retained
    finally:
        response.data.close()


def preserve(client, compartment, tx, encrypted, key, *, now, budget, no_retry, require_existing=False):
    """Create-only, then retrieve and compare exact authenticated ciphertext.

    `budget` is the installed account quota/cost admission, not a manifest
    assertion. In addition, the dedicated bucket has a conservative hard cap.
    `no_retry` must be OCI NoneRetryStrategy; the fixed SDK caller constructs
    it. Ambiguous writes stop; a later inspection may find the exact object.
    """
    check_utc(now)
    archive = backup.open_archive(tx, encrypted, key)
    created = backup.utc(archive["created_at"])
    claimed = backup.utc(archive["retained_until"])
    require(now-data.MAX_AGE <= created <= now and claimed >= now+data.MIN_RETENTION,
            "registered-remote-archive-stale")
    name = object_name(tx)
    before = policy(client, compartment)
    namespace = before[0]
    existing = inventory(client, namespace)
    if name not in existing:
        require(require_existing is False, "registered-remote-existing-copy-required")
        require(len(existing) < MAX_OBJECTS and sum(existing.values())+len(encrypted) <= BUCKET_CAP,
                "registered-remote-bucket-limit")
        require(budget(len(encrypted)) is True, "registered-remote-budget-unverified")
        require(policy(client, compartment) == before and inventory(client, namespace) == existing,
                "registered-remote-custody-changed")
        result = client.put_object(namespace, BUCKET, name, encrypted,
                                   content_length=len(encrypted), content_type="application/octet-stream",
                                   if_none_match="*", retry_strategy=no_retry)
        require(result.status == 200, "registered-remote-put-unverified")
    else:
        require(existing[name] == len(encrypted), "registered-remote-ciphertext-mismatch")
    # Not a metadata-only HEAD: compare the full encrypted archive and verify
    # actual provider object age against the observed bucket retention rule.
    retained = get_exact(client, namespace, name, encrypted, now)
    require(retained >= claimed, "registered-remote-retention-too-short")
    require(policy(client, compartment) == before, "registered-remote-custody-changed")
    final = inventory(client, namespace)
    require(final == {**existing, name: len(encrypted)}, "registered-remote-custody-changed")
    return {"ciphertext_sha256": pkg.digest(encrypted), "retained_until": backup.iso(retained),
            "remote_readback_verified": True, "retention_rule_observed": True,
            "retention_locked": before[3] is not None and before[3] <= now}


def instance_client(sdk):
    # Installed operator constructs this client using its existing instance
    # principal only. No configuration file, API key, caller endpoint or token.
    signer = sdk.auth.signers.InstancePrincipalsSecurityTokenSigner()
    return sdk.object_storage.ObjectStorageClient({}, signer=signer)


def combine_private_receipt(tx, local_restore, remote, *, isolated, now):
    """Common gate admission only after exact local restore and remote proof.

    The private operator must verify actual disposable restore isolation; no
    caller-provided manifest or public receipt can establish that flag.
    """
    tx = gate.checked_transaction(tx)
    project, _, _ = backup.target(tx)
    require(isolated is True and gate.keys(local_restore, ("logical_sha256", "ciphertext_sha256",
            "created_at", "retained_until")) and gate.keys(remote, ("ciphertext_sha256", "retained_until",
            "remote_readback_verified", "retention_rule_observed", "retention_locked")))
    require(remote["ciphertext_sha256"] == local_restore["ciphertext_sha256"]
            and remote["remote_readback_verified"] is True and remote["retention_rule_observed"] is True
            and type(remote["retention_locked"]) is bool)
    retained = min(backup.utc(remote["retained_until"]), backup.utc(local_restore["retained_until"]))
    receipt = {"transaction": tx["id"], "release": tx["predecessor"], "scope": project,
               "backup_sha256": local_restore["logical_sha256"], "restored_sha256": local_restore["logical_sha256"],
               "ciphertext_sha256": local_restore["ciphertext_sha256"],
               "created_at": local_restore["created_at"], "retained_until": backup.iso(retained),
               "custody_verified": True, "restore_verified": True, "scope_isolated": True,
               "remote_readback_verified": True, "retention_rule_observed": True}
    require(data.backup_matches(receipt, tx, now), "registered-remote-admission-unverified")
    return receipt
