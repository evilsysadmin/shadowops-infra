#!/opt/shadowops/oci-venv/bin/python -I
"""Fixed, separately provisioned Atlas staging backup; never reads local Mongo custody."""
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, '/usr/local/lib/shadowops')
from identity_staging_atlas_backup import snapshot, validate_backup_config
from identity_staging_backup import BackupError, decrypt_snapshot
from identity_staging_atlas_lock import exclusive as atlas_lock

STATE = Path('/var/lib/shadowops/identity-staging')
DIRECTORY = STATE / 'atlas-backups'
CONFIG = Path('/etc/shadowops/identity-staging/atlas-backup.json')


def trusted(path, directory=False):
    meta = path.lstat()
    if (stat.S_ISLNK(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o077 or
            (directory and not stat.S_ISDIR(meta.st_mode)) or
            (not directory and (not stat.S_ISREG(meta.st_mode) or meta.st_size > 8192))):
        raise BackupError('Unsafe private Atlas backup path')


def private_config(path=CONFIG):
    # Every parent is root-owned and not group/world writable; config itself
    # remains private. Do not follow a symlink anywhere in its path.
    trusted(path)
    for parent in path.parents:
        meta = parent.lstat()
        if stat.S_ISLNK(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise BackupError('Unsafe Atlas backup configuration')
    def no_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise BackupError('Ambiguous Atlas backup configuration')
            result[key] = value
        return result
    value = json.loads(path.read_text(), object_pairs_hook=no_duplicates)
    validate_backup_config(value)
    return value


def network_command(args):
    result = subprocess.run(['docker', 'network', *args], text=True, capture_output=True,
                            timeout=30, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
    if result.returncode != 0:
        raise BackupError('Temporary Atlas backup network failed')


def capture_snapshot(config, command=network_command, capture=snapshot, nonce=None):
    suffix = nonce if nonce is not None else secrets.token_hex(12)
    if not re.fullmatch(r'[a-f0-9]{24}', suffix):
        raise BackupError('Invalid Atlas backup network')
    network = 'shadowops-identity-atlas-backup-' + suffix
    created = False
    try:
        command(['create', '--label', 'shadowops.identity.atlas-backup=staging', network])
        created = True
        return capture(config, network)
    finally:
        if created:
            command(['rm', network])


def write_private(path, data):
    if path.is_symlink():
        raise BackupError('Unsafe snapshot destination')
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.atlas-backup-')
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def rehearse_locked(config):
    """Existing quarantine rehearsal, called only with the Atlas lock held."""
    from identity_staging_atlas_admission import require_recent_atlas_backup
    from identity_staging_atlas_restore import rehearse, MARKER
    admitted = require_recent_atlas_backup(config, STATE)
    if rehearse(admitted['snapshot']) != MARKER:
        raise BackupError('Restore rehearsal receipt missing')
    receipt = {'schema': 1, 'environment': 'staging', 'backend': 'atlas',
               'created_at': datetime.now(timezone.utc).isoformat(),
               'backup_sha256': admitted['sha256'], 'cluster_sha256': admitted['cluster_sha256'],
               'result': 'quarantine-restore-verified'}
    write_private(STATE / 'last-atlas-restore.json', (json.dumps(receipt) + '\n').encode())
    return MARKER + ' backup_sha256=' + admitted['sha256']


def ensure_restore_locked():
    """Refresh only missing/stale restore evidence for a verified backup.

    Root-local caller MUST already hold the common Atlas lock. Do not call
    main() or acquire a second lock. Never create a backup, replace an unsafe
    receipt, or proceed past an unresolved transition.
    """
    from identity_staging_atlas_admission import (
        require_recent_atlas_backup, require_atlas_restore_evidence,
    )
    if os.geteuid() != 0:
        raise BackupError('Root required')
    trusted(STATE, directory=True)
    trusted(DIRECTORY, directory=True)
    pending = STATE / 'atlas-deploy-pending.json'
    if pending.exists() or pending.is_symlink():
        raise BackupError('Pending transition requires reconciliation')
    config = private_config()
    # Do not silently replace a missing/corrupt/expired authenticated backup.
    require_recent_atlas_backup(config, STATE)
    try:
        require_atlas_restore_evidence(config, STATE)
    except BackupError:
        path = STATE / 'last-atlas-restore.json'
        if path.exists() or path.is_symlink():
            trusted(path)
            if path.stat().st_nlink != 1:
                raise BackupError('Unsafe restore receipt')
        rehearse_locked(config)
        require_atlas_restore_evidence(config, STATE)
        return 'refreshed'
    return 'reused'


def main():
    try:
        if os.geteuid() != 0 or sys.argv[1:] not in (['backup'], ['rehearse'], ['verify']):
            raise BackupError('Invalid Atlas backup request')
        trusted(STATE, directory=True)
        # Verification is read-only; do not create a missing backup directory.
        if sys.argv[1] != 'verify':
            DIRECTORY.mkdir(mode=0o700, exist_ok=True)
        trusted(DIRECTORY, directory=True)
        with atlas_lock(STATE):
            from identity_staging_atlas_admission import require_no_lifecycle_exposure
            require_no_lifecycle_exposure(STATE)
            config = private_config()
            if sys.argv[1] == 'verify':
                from identity_staging_atlas_admission import require_recent_atlas_backup
                require_recent_atlas_backup(config, STATE)
                print('IDENTITY_ATLAS_STAGING_BACKUP_VERIFIED')
                return 0
            if sys.argv[1]=='rehearse':
                print(rehearse_locked(config))
                return 0
            encrypted = capture_snapshot(config)
            decrypt_snapshot(encrypted, config['backup_key'])
            filename = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + os.urandom(6).hex() + '.fernet'
            write_private(DIRECTORY / filename, encrypted)
            receipt = {'schema': 1, 'environment': 'staging', 'backend': 'atlas',
                       'created_at': datetime.now(timezone.utc).isoformat(),
                       'cluster_sha256': hashlib.sha256(config['host'].encode()).hexdigest(),
                       'encrypted_bytes': len(encrypted), 'sha256': hashlib.sha256(encrypted).hexdigest()}
            write_private(STATE / 'last-atlas-backup.json', (json.dumps(receipt) + '\n').encode())
        print('IDENTITY_ATLAS_STAGING_BACKUP_OK encrypted_bytes=' + str(len(encrypted)))
        return 0
    except Exception as exc:
        # Fixed categories only: never print exception text, Docker output or records.
        reasons = {
            'Invalid application access summary': 'access-summary',
            'Invalid application access timestamps': 'access-timestamps',
            'Invalid staging snapshot envelope': 'envelope',
            'Invalid staging snapshot collections': 'collections',
            'Invalid or oversized staging snapshot records': 'records',
            'Invalid staging account reference': 'account-reference',
            'Invalid inventory audit record': 'inventory-audit',
            'Invalid subject': 'subject',
            'Invalid snapshot timestamp': 'timestamp',
            'Invalid snapshot version': 'version',
            'Atlas snapshot transport failed': 'transport',
            'Atlas snapshot JSON invalid': 'json',
            'Snapshot exceeds bounded pilot size': 'size',
            'Invalid independent backup key': 'key',
            'Legacy snapshot forbidden after lifecycle exposure': 'lifecycle-exposed',
        }
        reason = reasons.get(str(exc), 'unclassified') if isinstance(exc, BackupError) else 'unclassified'
        print('IDENTITY_ATLAS_STAGING_BACKUP_BLOCKED type=' + type(exc).__name__ + ' reason=' + reason, file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
