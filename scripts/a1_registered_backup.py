"""Private, bounded, authenticated registered-game backup custody.

No live entry point, credentials, provider operations, uploads or automatic
restore. A future owner-installed operator supplies already configured Mongo
clients and a dedicated backup key. The only capture is a read-only snapshot
of the reviewed collection. Restore is explicitly a disposable, separate
Mongo target; the active database is never a restore target.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path

from bson import BSON
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from pymongo.errors import OperationFailure

import a1_component_consumer as component
import a1_component_package as pkg
import a1_release_gate as gate
import a1_registered_release_data as data

TARGETS = {
    "registered-tactics": ("tactics-of-matthias", "shadowops_tactics_staging", "tactics_runs"),
    "registered-tactical": ("tactical-shadowops", "shadowops_tactical_staging", "saves"),
}
MAX_BYTES = 16 * 1024 * 1024
MAX_ROWS = 4096
MAX_CIPHER = 24 * 1024 * 1024
MAGIC = b"shadowops-registered-backup-v1\0"
RESTORE_DB = "shadowops_registered_restore_rehearsal"
# Atlas Free limits database names to 38 bytes; an overlong synthetic
# database can return a generic AtlasError before the authorization check.
FOREIGN_DB = "shadowops_backup_scope_probe"


def require(ok, reason):
    pkg.require(ok, reason)


def target(tx):
    tx = gate.checked_transaction(tx)
    require(tx["lane"] in TARGETS, "registered-backup-lane-unverified")
    return TARGETS[tx["lane"]]


def iso(now):
    require(isinstance(now, datetime) and now.tzinfo == timezone.utc, "backup-time-unverified")
    return now.isoformat().replace("+00:00", "Z")


def utc(text):
    require(isinstance(text, str) and text.endswith("Z"), "backup-time-unverified")
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def exact_rows(rows):
    """Deterministic raw BSON, preserving dates, Int64, binary and ordering."""
    encoded = []
    size = 0
    previous = None
    for doc in rows:
        require(isinstance(doc, dict) and isinstance(doc.get("_id"), str)
                and 0 < len(doc["_id"]) <= 256, "backup-record-invalid")
        ident = doc["_id"]
        require(previous is None or previous < ident, "backup-record-order-or-duplicate")
        previous = ident
        raw = BSON.encode(doc)
        size += len(raw)
        require(len(encoded) < MAX_ROWS and size <= MAX_BYTES, "backup-limit-exceeded")
        encoded.append(base64.b64encode(raw).decode("ascii"))
    return encoded


def decoded_rows(encoded):
    require(isinstance(encoded, list) and len(encoded) <= MAX_ROWS, "backup-records-invalid")
    rows = []
    size = 0
    for item in encoded:
        require(isinstance(item, str) and len(item) <= MAX_CIPHER, "backup-record-invalid")
        raw = base64.b64decode(item, validate=True)
        size += len(raw)
        require(size <= MAX_BYTES and 0 < len(raw), "backup-record-invalid")
        rows.append(BSON(raw).decode())
    require(exact_rows(rows) == encoded, "backup-record-roundtrip-unverified")
    return rows


# MongoDB 8 built-in read actions, also used to verify Atlas effective privileges.
# See mongodb/mongo r8.0.0 src/mongo/db/auth/builtin_roles.yml.
READ_ACTIONS=frozenset({"changeStream","collStats","dbHash","dbStats","find","killCursors",
                        "listCollections","listIndexes","listSearchIndexes","planCacheRead"})
DENIAL_CODES=("2","18","26","50","59","73","8000","other","missing")
DENIAL_NAMES=("atlas","unauthorized","other","missing")
DENIAL_SHAPES=("namespace","command","auth-other","other","missing")
DENIAL_PHASES=frozenset(f"mongo-denial-{c}-{n}-{s}" for c in DENIAL_CODES
                        for n in DENIAL_NAMES for s in DENIAL_SHAPES)


class ScopeDenialBlocked(pkg.Blocked):
    def __init__(self,phase):
        super().__init__("backup-scope-denial-unverified")
        self.phase=phase if phase in DENIAL_PHASES else "mongo-scope-denial-unverified"


def denial_shape(exc,database,collection):
    # Only a finite projection can leave the host; never emit the error text,
    # namespace, user, command payload, or arbitrary error code/codename.
    details=exc.details if isinstance(exc.details,dict) else {}
    code=exc.code
    code_class=str(code) if type(code) is int and str(code) in DENIAL_CODES else ("missing" if code is None else "other")
    name=details.get("codeName")
    name_class={"AtlasError":"atlas","Unauthorized":"unauthorized"}.get(name,"other") if isinstance(name,str) else "missing"
    msg=details.get("errmsg")
    namespace=f"user is not allowed to do action [find] on [{database}.{collection}]"
    command=f'(Unauthorized) not authorized on {database} to execute command {{ find: "{collection}",'
    if not isinstance(msg,str):shape="missing"
    elif msg==namespace:shape="namespace"
    elif msg.startswith(command):shape="command"
    elif msg.startswith(("(Unauthorized)", "not authorized on ", "user is not allowed to do action [")):shape="auth-other"
    else:shape="other"
    return code_class,name_class,shape


def denied(client, database, collection):
    try:
        client[database][collection].find_one({}, projection={"_id": 1})
    except OperationFailure as exc:
        # Atlas also reports the exact denied action and namespace, rather than
        # the MongoDB command string. Both are explicit denials of this request.
        code,name,shape=denial_shape(exc,database,collection)
        details=exc.details if isinstance(exc.details,dict) else {}
        atlas_denied=(exc.code==8000 and details.get("code")==8000
                      and name=="atlas" and shape in ("namespace","command"))
        if exc.code!=13 and not atlas_denied:
            # Successful reads, unrelated namespaces, and generic provider
            # failures remain blocked even when the effective role is correct.
            raise ScopeDenialBlocked(f"mongo-denial-{code}-{name}-{shape}") from None
        return
    raise pkg.Blocked("backup-principal-too-broad")


def effective_read_privileges(auth,database):
    privileges=auth.get("authenticatedUserPrivileges")
    require(isinstance(privileges,list) and bool(privileges),"backup-effective-privileges-unverified")
    find=False
    for privilege in privileges:
        require(isinstance(privilege,dict),"backup-effective-privileges-unverified")
        resource,actions=privilege.get("resource"),privilege.get("actions")
        require(isinstance(resource,dict) and isinstance(actions,list) and bool(actions)
                and all(isinstance(a,str) for a in actions),"backup-effective-privileges-unverified")
        require(resource.get("db")==database and isinstance(resource.get("collection"),str)
                and not resource.get("anyResource") and not resource.get("cluster")
                and set(resource)<={"db","collection","anyResource","cluster"} and set(actions)<=READ_ACTIONS,
                "backup-effective-privileges-broad")
        find=find or (resource["collection"]=="" and "find" in actions)
    require(find,"backup-effective-privileges-unverified")


def exact_reader(client, database):
    """Require a dedicated, database-bound read principal, not runtime readWrite."""
    auth=client.admin.command("connectionStatus",showPrivileges=True).get("authInfo",{})
    users,roles=auth.get("authenticatedUsers"),auth.get("authenticatedUserRoles")
    require(isinstance(users,list) and len(users)==1
            and isinstance(users[0],dict) and users[0].get("db")=="admin"
            and roles==[{"role":"read","db":database}],"backup-reader-role-unverified")
    # Same effective-resource scope check as the staging Identity role verifier,
    # strengthened with the built-in read action allowlist and positive find.
    effective_read_privileges(auth,database)
    require(0<len(FOREIGN_DB.encode("utf-8"))<=38 and FOREIGN_DB!=database,
            "backup-foreign-probe-namespace-unverified")
    denied(client,FOREIGN_DB,"probe")


def capture(client, tx):
    """Mongo snapshot session; never a weak read fallback or partial export."""
    _, database, collection = target(tx)
    exact_reader(client, database)
    # Snapshot reads on replica sets (Mongo >=5). A standalone server or
    # unavailable/read concern fails closed, never falls back to ordinary find.
    with client.start_session(snapshot=True) as session:
        cursor = client[database][collection].find({}, session=session).sort("_id", 1).batch_size(64)
        try:
            rows = exact_rows(cursor)
        finally:
            cursor.close()
    exact_reader(client, database)
    return rows


def plaintext(tx, encoded, now, retained_until):
    project, database, collection = target(tx)
    require(retained_until >= now + data.MIN_RETENTION, "backup-retention-too-short")
    decoded_rows(encoded)
    row = {"schema": 1, "environment": "staging", "transaction": tx["id"],
           "release": tx["predecessor"], "project": project,
           "database": database, "collection": collection,
           "created_at": iso(now), "retained_until": iso(retained_until),
           "rows": encoded}
    raw = component.canonical(row)
    require(len(raw) <= MAX_CIPHER-64, "backup-envelope-oversize")
    return raw


def seal(tx, encoded, key, now, retained_until):
    require(isinstance(key, bytes) and len(key) == 32, "backup-key-invalid")
    raw = plaintext(tx, encoded, now, retained_until)
    nonce = os.urandom(12)
    return MAGIC + nonce + AESGCM(key).encrypt(nonce, raw, MAGIC)


def open_archive(tx, blob, key):
    require(isinstance(key, bytes) and len(key) == 32
            and isinstance(blob, bytes) and len(MAGIC)+28 < len(blob) <= MAX_CIPHER
            and blob.startswith(MAGIC), "backup-envelope-invalid")
    try:
        nonce = blob[len(MAGIC):len(MAGIC)+12]
        raw = AESGCM(key).decrypt(nonce, blob[len(MAGIC)+12:], MAGIC)
        row = json.loads(raw, object_pairs_hook=pkg.unique)
        require(raw == plaintext(tx, row["rows"], utc(row["created_at"]), utc(row["retained_until"])),
                "backup-envelope-binding-unverified")
        return row
    except (InvalidTag, ValueError, UnicodeError, KeyError, TypeError, RecursionError):
        raise pkg.Blocked("backup-authentication-or-binding-unverified") from None


def logical_digest(encoded):
    return pkg.digest(component.canonical(encoded))


class Custody:
    """Private root-owned directory, create-only transaction archive/receipt.

    No retention deletion or backup transfer. Explicit uid for CI fixtures
    only; the eventual installed operator will always use uid=0.
    """
    def __init__(self, path, key, uid=0):
        self.path, self.key, self.uid = Path(path), key, uid
        component.trusted_path(self.path, uid, 0o700, directory=True)
        require(isinstance(key, bytes) and len(key) == 32, "backup-key-invalid")

    def archive(self, tx, encoded, now, retained_until):
        location = self.path / (gate.checked_transaction(tx)["id"] + ".backup")
        encrypted = seal(tx, encoded, self.key, now, retained_until)
        component.atomic(location, encrypted, 0o400)
        require(component.read_file(location, self.uid, MAX_CIPHER) == encrypted,
                "backup-custody-write-unverified")
        return self.read(tx)

    def read(self, tx):
        path = self.path / (gate.checked_transaction(tx)["id"] + ".backup")
        encrypted = component.read_file(path, self.uid, MAX_CIPHER)
        row = open_archive(tx, encrypted, self.key)
        return row, pkg.digest(encrypted)

    def verify_restore(self, tx, restored_rows, *, now):
        """Compare an isolated restore's actual rows with authenticated archive.

        The trusted caller must independently verify a separate disposable
        restore target and denied foreign scope. This function does not infer
        isolation from caller data, nor make any Mongo writes.
        """
        row, ciphertext = self.read(tx)
        observed = exact_rows(restored_rows)
        require(observed == row["rows"], "backup-restore-mismatch")
        iso(now)
        require(now-data.MAX_AGE <= utc(row["created_at"]) <= now
                and utc(row["retained_until"]) >= now+data.MIN_RETENTION,
                "backup-age-or-retention-unverified")
        # No public receipt or claim of cluster isolation: only hashes and
        # exact restore comparison for the trusted private adapter.
        return {"logical_sha256": logical_digest(observed), "ciphertext_sha256": ciphertext,
                "created_at": row["created_at"], "retained_until": row["retained_until"]}
