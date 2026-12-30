"""Verify fixed, short-lived, signed account budget admission for a new backup.

No root billing/IAM scope, caller assertion, zero-usage inference or new
allocation is accepted. A separate protected Infra provider signer must prove
the bounded account observation and explicit owner storage admission.
"""
from __future__ import annotations
import base64
import datetime as dt
import json
import re
import sys

import a1_component_consumer as component
import a1_component_package as pkg
import a1_release_gate as gate
import a1_registered_auth_evidence as auth
import a1_registered_release_adapter as adapter

SIGNER="evilsysadmin/shadowops-infra/.github/workflows/a1-registered-backup-budget.yml"
BUCKET="shadowops-staging-registered-backups"
MAX_BUCKET=256*1024*1024
MAX_OBJECT=24*1024*1024
TTL=dt.timedelta(minutes=20)
TOKEN=re.compile(r"[A-Za-z0-9_-]{1,950}\Z")
FIELDS=("schema","environment","lane","transaction","infra_sha","bucket","issued_at","expires_at",
        "month","storage_bound","reported_request_bound","max_new_bytes","max_bucket_bytes",
        "owner_scope_verified","complete_usage_verified")


V2_FIELDS=FIELDS[:-1]+("free_tier_no_upgrade","reported_window_end")


def checked(row):
    # v1 retains its original complete-usage requirement. v2 is a DISTINCT
    # Free Tier-only receipt: no claim of realtime complete usage; billing
    # reports are bounded and dated, and the plan must be verified no-upgrade.
    pkg.require(isinstance(row,dict) and type(row.get("schema")) is int
                and row["schema"] in (1,2),"registered-storage-budget-unverified")
    schema=row["schema"]
    pkg.require(gate.keys(row,FIELDS if schema==1 else V2_FIELDS)
        and row["environment"]=="staging" and row["lane"] in adapter.LANES
        and isinstance(row["transaction"],str) and auth.HEX.fullmatch(row["transaction"])
        and isinstance(row["infra_sha"],str) and pkg.SHA.fullmatch(row["infra_sha"])
        and row["bucket"]==BUCKET and row["storage_bound"] in ("under-1GiB","under-10GiB")
        and type(row["reported_request_bound"]) is int and 0<row["reported_request_bound"]<=25_000
        and row["max_new_bytes"]==MAX_OBJECT and type(row["max_new_bytes"]) is int
        and row["max_bucket_bytes"]==MAX_BUCKET and type(row["max_bucket_bytes"]) is int
        and row["owner_scope_verified"] is True,"registered-storage-budget-unverified")
    issued=auth.utc(row["issued_at"]);expiry=auth.utc(row["expires_at"])
    pkg.require(expiry-issued==TTL and row["month"]==issued.strftime("%Y-%m")
        and expiry.strftime("%Y-%m")==row["month"],"registered-storage-budget-unverified")
    if schema==1:
        pkg.require(row["complete_usage_verified"] is True,"registered-storage-budget-unverified")
    else:
        cutoff=auth.utc(row["reported_window_end"])
        midnight=issued.replace(hour=0,minute=0,second=0,microsecond=0)
        pkg.require(row["free_tier_no_upgrade"] is True and row["storage_bound"]=="under-1GiB"
                    and cutoff==midnight and cutoff.day>1 and expiry.date()==issued.date(),
                    "registered-storage-budget-unverified")
    return row


def decode(token):
    pkg.require(isinstance(token,str) and TOKEN.fullmatch(token),"registered-storage-budget-unverified")
    raw=base64.b64decode(token+"="*((-len(token))%4),altchars=b"-_",validate=True)
    row=checked(json.loads(raw,object_pairs_hook=pkg.unique))
    pkg.require(component.canonical(row)==raw and base64.urlsafe_b64encode(raw).decode().rstrip("=")==token,
        "registered-storage-budget-unverified")
    return raw,row


def _admit(token,tx,infra,*,main,clock=lambda:dt.datetime.now(dt.timezone.utc),fetch=auth.bundles,
          verify=component._verify_blob_provenance):
    tx=gate.checked_transaction(tx)
    raw,row=decode(token)
    def fresh():
        now=clock()
        pkg.require(now.tzinfo==dt.timezone.utc and auth.utc(row["issued_at"])<=now<auth.utc(row["expires_at"])
            and row["transaction"]==tx["id"] and row["lane"]==tx["lane"] and row["infra_sha"]==infra
            and main()==infra,"registered-storage-budget-stale")
    fresh()
    pkg.require(verify(raw,fetch(raw),infra,SIGNER) is True,"registered-storage-budget-signature-unverified")
    fresh()
    def allow(size):
        fresh()
        return type(size) is int and 0<size<=MAX_OBJECT
    return allow


def admit(token,tx,infra,*,main,clock=lambda:dt.datetime.now(dt.timezone.utc),fetch=auth.bundles,
          verify=component._verify_blob_provenance):
    try:return _admit(token,tx,infra,main=main,clock=clock,fetch=fetch,verify=verify)
    except Exception:
        print("REGISTERED_CONTROL_STAGE budget-admission",file=sys.stderr)
        raise
