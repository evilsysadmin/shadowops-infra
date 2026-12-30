"""Private per-transaction backup/restore orchestration for the fixed operator.

Actual Mongo snapshot, encrypted root-only archive, isolated restore proof,
and remote verified ciphertext are one admission path. The eventual installed
service supplies the fixed disposable Mongo restorer and account budget proof.
No caller input/CLI, retention deletion or live restoration.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import stat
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


def local_checkpoint(tx, *, state=STATE, uid=0):
    """Exact transaction file presence only; never open/decrypt a backup."""
    tx=gate.checked_transaction(tx)
    root=Path(state)
    folder=root/tx["lane"]
    def present(path,limit):
        try:info=path.lstat()
        except FileNotFoundError:return False
        require(stat.S_ISREG(info.st_mode) and info.st_uid==uid
                and stat.S_IMODE(info.st_mode)==0o400 and info.st_nlink==1
                and 0<info.st_size<=limit,"registered-backup-local-file-unverified")
        return True
    try:
        component.trusted_path(root,uid,0o700,directory=True)
        component.trusted_path(folder,uid,0o700,directory=True)
        archive=present(folder/(tx["id"]+".backup"),backup.MAX_CIPHER)
        proof=present(folder/(tx["id"]+".restore.json"),4096)
        require(not proof or archive)
        return "archive-and-proof" if proof else "archive-only" if archive else "absent"
    except Exception:return "unverified"


# Finite read-only evidence, never authority or an exception string.
READER_PHASES=host.READER_PHASES


def observe(project,root,tx,*,read_private=host.read_private,mongo=MongoClient,
            state=STATE,uid=0,cache=None):
    """No capture, archive, pull, remote write or player data read."""
    expected,database,_=backup.target(tx)
    require(expected==project)
    if cache is None:
        from a1_registered_backup_restore import a1_cache_state
        cache=a1_cache_state
    reader="unverified"
    phase="unverified"
    try:
        uri,_=read_private(project,root)
        phase="mongo-connect-or-role"
        with mongo(uri,serverSelectionTimeoutMS=5000,connectTimeoutMS=5000,
                   socketTimeoutMS=5000,retryWrites=False,tls=True) as db:
            backup.exact_reader(db,database)
        reader="verified"
        phase="verified"
    except host.ReadBlocked as exc:phase=exc.phase if exc.phase in host.PHASES else "unverified"
    except Exception as exc:
        if phase=="mongo-connect-or-role":
            if getattr(exc,"code",None)==18:phase="mongo-authentication"
            elif isinstance(exc,pkg.Blocked):
                if isinstance(exc,backup.ScopeDenialBlocked):phase=exc.phase if exc.phase in READER_PHASES else "mongo-scope-denial-unverified"
                elif str(exc)=="backup-reader-role-unverified":phase="mongo-role"
                elif str(exc)=="backup-principal-too-broad":phase="mongo-scope-broad"
                elif str(exc)=="backup-scope-denial-unverified":phase="mongo-scope-denial-unverified"
                elif str(exc)=="backup-effective-privileges-unverified":phase="mongo-effective-privileges-unverified"
                elif str(exc)=="backup-effective-privileges-broad":phase="mongo-effective-privileges-broad"
    image=cache()
    require(image in ("cached","absent","unverified"))
    return {"local_checkpoint":local_checkpoint(tx,state=state,uid=uid),
            "effective_reader":reader,"restore_image":image,"reader_phase":phase}


class BackupOperation:
    def __init__(self, *, restore_isolated, object_client, compartment=None, budget, no_retry, compartment_reader=None,
                 now=lambda:datetime.now(timezone.utc), read_private=host.read_private,
                 mongo=MongoClient, state=STATE, uid=0):
        # The installed launcher's legacy compartment callback is retained
        # only for ABI compatibility. Always use the same verified scalar
        # metadata contract as the custody preflight; no fallback to it.
        self.restore, self.client = restore_isolated, object_client
        self.compartment = host.imds_compartment if compartment_reader is None else compartment_reader
        self.budget, self.retry, self.now = budget, no_retry, now
        self.private, self.mongo, self.state, self.uid = read_private, mongo, state, uid

    def _run(self, project, root, tx, *, existing_only):
        tx = gate.checked_transaction(tx)
        expected,database,_ = backup.target(tx)
        require(project==expected)
        directory = self.state/tx["lane"]
        self.stage="backup-custody"
        uri,key = self.private(project,root)
        store = backup.Custody(directory,key,self.uid)
        location = directory/(tx["id"]+".backup")
        proof_path = directory/(tx["id"]+".restore.json")
        exists=lambda p:p.exists() or p.is_symlink()
        # A previous exact transaction archive is reused after interruption.
        # Rollback must never snapshot the failed candidate's current state.
        self.stage="backup-capture"
        with self.mongo(uri,serverSelectionTimeoutMS=5000,connectTimeoutMS=5000,
                        socketTimeoutMS=15000,retryWrites=False,tls=True) as db:
            if not exists(location):
                require(not existing_only,"registered-backup-existing-archive-required")
                instant=self.now()
                encoded=backup.capture(db,tx)
                # Retention claim leaves room for provider timestamp rounding.
                self.stage="backup-local-archive"
                store.archive(tx,encoded,instant,instant+timedelta(days=7,hours=1))
            else:
                backup.exact_reader(db,database)
        self.stage="backup-archive-readback"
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
            self.stage="backup-isolated-restore"
            restored=self.restore(tx,backup.decoded_rows(row["rows"]))
            require(gate.keys(restored,("rows","isolated")) and restored["isolated"] is True,
                    "registered-backup-restore-isolation-unverified")
            self.stage="backup-local-proof"
            actual=store.verify_restore(tx,restored["rows"],now=self.now())
            proof={"transaction":tx["id"],"scope":project,"isolated":True,"local":actual}
            component.atomic(proof_path,component.canonical(proof),0o400)
        self.stage="backup-local-proof"
        raw=component.read_file(proof_path,self.uid,4096)
        proof=json.loads(raw,object_pairs_hook=pkg.unique)
        require(gate.keys(proof,("transaction","scope","isolated","local")) and proof["transaction"]==tx["id"]
                and proof["scope"]==project and proof["isolated"] is True
                and proof["local"]=={"logical_sha256":backup.logical_digest(row["rows"]),
                    "ciphertext_sha256":cipher_hash,"created_at":row["created_at"],"retained_until":row["retained_until"]}
                and component.canonical(proof)==raw,"registered-backup-restore-proof-unverified")
        self.stage="backup-remote-custody"
        observed=remote.preserve(self.client(),self.compartment(),tx,encrypted,key,
                                 now=self.now(),budget=self.budget,no_retry=self.retry(),
                                 require_existing=existing_only)
        self.stage="backup-final-receipt"
        require(store.read(tx)==(row,cipher_hash) and component.read_file(proof_path,self.uid,4096)==raw,
                "registered-backup-local-custody-changed")
        return remote.combine_private_receipt(tx,proof["local"],observed,isolated=True,now=self.now())

    def prepare(self,project,root,tx):
        self.stage="backup-admission"
        try:return self._run(project,root,tx,existing_only=False)
        except Exception:
            # Stage always comes from a fixed literal above, not an exception.
            raise pkg.Blocked(self.stage) from None

    def existing(self,project,root,tx):
        try:return self._run(project,root,tx,existing_only=True)
        except Exception:raise pkg.Blocked("registered-backup-existing-unverified") from None
