"""Private per-transaction backup/restore orchestration for the fixed operator.

Actual Mongo snapshot, encrypted root-only archive, isolated restore proof,
and remote verified ciphertext are one admission path. The eventual installed
service supplies the fixed disposable Mongo restorer and account budget proof.
No caller input/CLI, retention deletion or live restoration.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from pymongo import MongoClient

import a1_component_consumer as component
import a1_component_package as pkg
import a1_release_gate as gate
import a1_registered_backup as backup
import a1_registered_backup_host as host
import a1_registered_backup_remote as remote

STATE = Path("/var/lib/shadowops/a1-components/registered-backups")


def require(ok, reason="registered-backup-operation-unverified"):
    pkg.require(ok, reason)


class BackupOperation:
    def __init__(self, *, restore_isolated, object_client, compartment, budget, no_retry,
                 now=lambda:datetime.now(timezone.utc), read_private=host.read_private,
                 mongo=MongoClient, state=STATE, uid=0):
        self.restore, self.client, self.compartment = restore_isolated, object_client, compartment
        self.budget, self.retry, self.now = budget, no_retry, now
        self.private, self.mongo, self.state, self.uid = read_private, mongo, state, uid

    def _run(self, project, root, tx, *, existing_only):
        tx = gate.checked_transaction(tx)
        expected,database,_ = backup.target(tx)
        require(project==expected)
        directory = self.state/tx["lane"]
        uri,key = self.private(project,root)
        store = backup.Custody(directory,key,self.uid)
        location = directory/(tx["id"]+".backup")
        proof_path = directory/(tx["id"]+".restore.json")
        exists=lambda p:p.exists() or p.is_symlink()
        # A previous exact transaction archive is reused after interruption.
        # Rollback must never snapshot the failed candidate's current state.
        with self.mongo(uri,serverSelectionTimeoutMS=5000,connectTimeoutMS=5000,
                        socketTimeoutMS=15000,retryWrites=False,tls=True) as db:
            if not exists(location):
                require(not existing_only,"registered-backup-existing-archive-required")
                instant=self.now()
                encoded=backup.capture(db,tx)
                # Retention claim leaves room for provider timestamp rounding.
                store.archive(tx,encoded,instant,instant+timedelta(days=7,hours=1))
            else:
                backup.exact_reader(db,database)
        row,cipher_hash=store.read(tx)
        encrypted=component.read_file(location,self.uid,backup.MAX_CIPHER)
        require(pkg.digest(encrypted)==cipher_hash,"registered-backup-archive-changed")
        now=self.now()
        require(now-backup.data.MAX_AGE<=backup.utc(row["created_at"])<=now
                and backup.utc(row["retained_until"])>=now+backup.data.MIN_RETENTION,
                "registered-backup-stale")
        if not exists(proof_path):
            require(not existing_only,"registered-backup-existing-restore-required")
            # Trusted installed restorer accepts data in memory only, and
            # returns actual BSON rows from a separate disposable instance.
            restored=self.restore(tx,backup.decoded_rows(row["rows"]))
            require(gate.keys(restored,("rows","isolated")) and restored["isolated"] is True,
                    "registered-backup-restore-isolation-unverified")
            actual=store.verify_restore(tx,restored["rows"],now=self.now())
            proof={"transaction":tx["id"],"scope":project,"isolated":True,"local":actual}
            component.atomic(proof_path,component.canonical(proof),0o400)
        raw=component.read_file(proof_path,self.uid,4096)
        proof=json.loads(raw,object_pairs_hook=pkg.unique)
        require(gate.keys(proof,("transaction","scope","isolated","local")) and proof["transaction"]==tx["id"]
                and proof["scope"]==project and proof["isolated"] is True
                and proof["local"]=={"logical_sha256":backup.logical_digest(row["rows"]),
                    "ciphertext_sha256":cipher_hash,"created_at":row["created_at"],"retained_until":row["retained_until"]}
                and component.canonical(proof)==raw,"registered-backup-restore-proof-unverified")
        observed=remote.preserve(self.client(),self.compartment(),tx,encrypted,key,
                                 now=self.now(),budget=self.budget,no_retry=self.retry(),
                                 require_existing=existing_only)
        require(store.read(tx)==(row,cipher_hash) and component.read_file(proof_path,self.uid,4096)==raw,
                "registered-backup-local-custody-changed")
        return remote.combine_private_receipt(tx,proof["local"],observed,isolated=True,now=self.now())

    def prepare(self,project,root,tx):
        try:return self._run(project,root,tx,existing_only=False)
        except Exception:raise pkg.Blocked("registered-backup-preparation-unverified") from None

    def existing(self,project,root,tx):
        try:return self._run(project,root,tx,existing_only=True)
        except Exception:raise pkg.Blocked("registered-backup-existing-unverified") from None
