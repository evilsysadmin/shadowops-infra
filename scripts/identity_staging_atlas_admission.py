"""Fail-closed verification of the Atlas backup required before cutover."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import stat
import os
import tempfile

from identity_staging_atlas_backup import validate_backup_config
from identity_staging_backup import BackupError, MAX_BYTES, decrypt_snapshot


LIFECYCLE_EXPOSURE_MARKER="lifecycle-v3-exposed"
LIFECYCLE_EXPOSURE_BYTES=b"SHADOWOPS_IDENTITY_LIFECYCLE_EXPOSED_V1\n"


def lifecycle_exposed(state,*,expected_uid=0):
    """The one-way marker permanently excludes legacy backup/restore gates."""
    path=Path(state)/LIFECYCLE_EXPOSURE_MARKER
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    except FileNotFoundError:
        return False
    except OSError:
        raise BackupError("Unsafe lifecycle exposure marker") from None
    try:
        meta=os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid!=expected_uid or meta.st_nlink!=1
                or stat.S_IMODE(meta.st_mode)!=0o600 or meta.st_size!=len(LIFECYCLE_EXPOSURE_BYTES)):
            raise BackupError("Unsafe lifecycle exposure marker")
        raw=os.read(fd,len(LIFECYCLE_EXPOSURE_BYTES)+1)
        if raw!=LIFECYCLE_EXPOSURE_BYTES:
            raise BackupError("Unsafe lifecycle exposure marker")
        return True
    finally:os.close(fd)


def mark_lifecycle_exposed(state,*,expected_uid=0):
    """Create-only marker; future root caller holds common lock. Never remove."""
    state=Path(state)
    meta=state.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid!=expected_uid or meta.st_mode&0o077:
        raise BackupError("Unsafe lifecycle exposure directory")
    if lifecycle_exposed(state,expected_uid=expected_uid):return
    fd,temp=tempfile.mkstemp(dir=state,prefix=".lifecycle-exposed-")
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(LIFECYCLE_EXPOSURE_BYTES)
            stream.flush()
            os.fsync(stream.fileno())
        path=state/LIFECYCLE_EXPOSURE_MARKER
        os.link(temp,path,follow_symlinks=False)
        Path(temp).unlink()
        parent=os.open(state,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(parent)
        finally:os.close(parent)
    finally:Path(temp).unlink(missing_ok=True)
    if not lifecycle_exposed(state,expected_uid=expected_uid):
        raise BackupError("Lifecycle exposure marker unverified")


def require_no_lifecycle_exposure(state,*,expected_uid=0):
    if lifecycle_exposed(state,expected_uid=expected_uid):
        raise BackupError("Legacy snapshot forbidden after lifecycle exposure")


def require_recent_atlas_backup(config, state, now=None, expected_uid=0):
    """Verify private receipt and actual authenticated snapshot for this cluster.

    This only verifies existing files and never creates backups or changes the
    service. A separate live restore test and connection preflight are required.
    """
    require_no_lifecycle_exposure(state,expected_uid=expected_uid)
    try:
        validate_backup_config(config)
        state = Path(state)
        directory = state / 'atlas-backups'
        receipt_path = state / 'last-atlas-backup.json'
        for path in (state, directory, receipt_path):
            meta = path.lstat()
            if stat.S_ISLNK(meta.st_mode) or meta.st_uid != expected_uid or meta.st_mode & 0o077:
                raise BackupError('Private Atlas backup required')
        if not stat.S_ISDIR(state.stat().st_mode) or not stat.S_ISDIR(directory.stat().st_mode):
            raise BackupError('Private Atlas backup required')
        meta = receipt_path.stat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > 8192:
            raise BackupError('Private Atlas backup required')
        receipt = json.loads(receipt_path.read_text())
        instant = now or datetime.now(timezone.utc)
        created = datetime.fromisoformat(receipt['created_at'])
        cluster_hash = hashlib.sha256(config['host'].encode()).hexdigest()
        if (instant.tzinfo is None or created.tzinfo is None or created > instant + timedelta(minutes=5)
                or instant - created > timedelta(hours=24) or receipt.get('schema') != 1
                or receipt.get('environment') != 'staging' or receipt.get('backend') != 'atlas'
                or receipt.get('cluster_sha256') != cluster_hash
                or not re.fullmatch(r'[a-f0-9]{64}', receipt.get('sha256',''))
                or type(receipt.get('encrypted_bytes')) is not int
                or not 0 < receipt['encrypted_bytes'] <= 2*MAX_BYTES):
            raise BackupError('Recent Atlas backup required')
        files = list(directory.glob('*.fernet'))
        if len(files) > 10000:
            raise BackupError('Atlas backup inventory exceeds bound')
        for path in files:
            meta = path.lstat()
            if (stat.S_ISLNK(meta.st_mode) or not stat.S_ISREG(meta.st_mode) or meta.st_uid != expected_uid
                    or meta.st_mode & 0o077 or meta.st_size != receipt['encrypted_bytes']):
                continue
            encrypted = path.read_bytes()
            if hashlib.sha256(encrypted).hexdigest() != receipt['sha256']:
                continue
            snapshot=decrypt_snapshot(encrypted, config['backup_key'])
            if snapshot['schema'] != 2:
                raise BackupError('Atlas schema 2 backup required')
            return {'snapshot':snapshot,'sha256':receipt['sha256'],'cluster_sha256':cluster_hash}
        raise BackupError('Authenticated Atlas backup not found')
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        raise BackupError('Recent authenticated Atlas backup required') from None


def require_atlas_restore_evidence(config, state, now=None, expected_uid=0):
    """Require a successful rehearsal of the exact currently admitted backup.

    This does not prove account reactivation or a live Atlas restore.
    """
    admitted = require_recent_atlas_backup(config, state, now=now, expected_uid=expected_uid)
    try:
        path = Path(state) / 'last-atlas-restore.json'
        meta = path.lstat()
        if (stat.S_ISLNK(meta.st_mode) or not stat.S_ISREG(meta.st_mode)
                or meta.st_uid != expected_uid or meta.st_mode & 0o077 or meta.st_size > 8192):
            raise BackupError('Private restore evidence required')
        receipt = json.loads(path.read_text())
        instant = now or datetime.now(timezone.utc)
        created = datetime.fromisoformat(receipt['created_at'])
        if (instant.tzinfo is None or created.tzinfo is None
                or created > instant + timedelta(minutes=5)
                or instant - created > timedelta(hours=24)
                or receipt.get('schema') != 1 or receipt.get('environment') != 'staging'
                or receipt.get('backend') != 'atlas'
                or receipt.get('result') != 'quarantine-restore-verified'
                or receipt.get('backup_sha256') != admitted['sha256']
                or receipt.get('cluster_sha256') != admitted['cluster_sha256']):
            raise BackupError('Matching restore evidence required')
        return admitted
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        raise BackupError('Recent matching Atlas restore evidence required') from None
