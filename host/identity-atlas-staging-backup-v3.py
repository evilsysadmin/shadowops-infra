#!/opt/shadowops/oci-venv/bin/python -I
"""Candidate-only schema 3 Atlas operator; never activates lifecycle."""
from contextlib import contextmanager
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

sys.path.insert(0,'/usr/local/lib/shadowops')
from identity_staging_atlas_backup import snapshot
from identity_staging_atlas_backup_v3 import (BACKUP_RECEIPT, DIRECTORY, RESTORE_RECEIPT,
    private_directory, read_file, read_json, readers_digest, receipt_base,
    require_v3_backup, require_v3_restore, validate_v3_config)
from identity_staging_atlas_lock import exclusive
from identity_staging_atlas_restore import rehearse, MARKER
from identity_staging_backup import BackupError, MAX_BYTES, decrypt_snapshot

STATE=Path('/var/lib/shadowops/identity-staging')
CONFIG=Path('/etc/shadowops/identity-staging/atlas-backup-v3.json')
LIB=Path('/usr/local/lib/shadowops')
READERS={
    'host/identity-atlas-staging-backup-v3.py':Path('/usr/local/sbin/shadowops-identity-atlas-backup-v3'),
    'scripts/identity_staging_atlas_backup_v3.py':LIB/'identity_staging_atlas_backup_v3.py',
    'scripts/identity_staging_atlas_backup.py':LIB/'identity_staging_atlas_backup.py',
    'scripts/identity_staging_backup.py':LIB/'identity_staging_backup.py',
    'scripts/identity_staging_atlas_restore.py':LIB/'identity_staging_atlas_restore.py',
    'scripts/identity_staging_atlas_lock.py':LIB/'identity_staging_atlas_lock.py',
}


def trusted_parents(path):
    for parent in path.parents:
        meta=parent.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid!=0 or meta.st_mode & 0o022:
            raise BackupError('Unsafe lifecycle operator path')


def installed_readers_digest():
    observed={}
    for label,path in READERS.items():
        trusted_parents(path)
        observed[label]=read_file(path,maximum=1024*1024,private=False)
    return readers_digest(observed)


def private_config():
    trusted_parents(CONFIG)
    value=read_json(CONFIG)
    validate_v3_config(value)
    if installed_readers_digest()!=value['readers_sha256']:
        raise BackupError('Installed lifecycle reader fingerprint mismatch')
    return value


@contextmanager
def existing_read_lock(state):
    """Verification never creates, truncates or repairs the common lock."""
    fd=os.open(state/'deploy.lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        meta=os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or stat.S_IMODE(meta.st_mode)!=0o600
                or meta.st_uid!=0 or meta.st_gid!=0 or meta.st_nlink!=1 or meta.st_size!=0):
            raise BackupError('Unsafe lifecycle deploy lock')
        fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def network_command(args):
    result=subprocess.run(['docker','network',*args],text=True,capture_output=True,timeout=30,
                          env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'})
    if result.returncode:
        raise BackupError('Temporary lifecycle backup network failed')


def capture_v3(config, *, command=network_command, capture=snapshot, nonce=None):
    core=validate_v3_config(config)
    suffix=nonce if nonce is not None else secrets.token_hex(12)
    if not isinstance(suffix,str) or not re.fullmatch('[a-f0-9]{24}',suffix):
        raise BackupError('Invalid lifecycle backup network')
    network='shadowops-identity-atlas-backup-'+suffix
    created=False
    try:
        command(['create','--label','shadowops.identity.atlas-backup=staging','--label','shadowops.identity.snapshot-schema=3',network])
        created=True
        return capture(core,network,include_lifecycle=True)
    finally:
        if created:
            command(['rm',network])


def write_private(path,data,*,replace=False,expected_uid=0):
    """Atomic candidate-only write; never replace an unsafe existing inode."""
    try:
        meta=path.lstat()
    except FileNotFoundError:
        pass
    else:
        if (not replace or not stat.S_ISREG(meta.st_mode) or meta.st_uid!=expected_uid
                or meta.st_nlink!=1 or meta.st_mode & 0o077):
            raise BackupError('Unsafe lifecycle snapshot destination')
    fd,temp=tempfile.mkstemp(dir=path.parent,prefix='.atlas-lifecycle-v3-')
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # Encrypted snapshot names are immutable; the common lock serializes
        # reviewed operators. Link-new refuses a concurrent existing name.
        if replace:
            os.replace(temp,path)
        else:
            os.link(temp,path,follow_symlinks=False)
            Path(temp).unlink()
        parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(temp).unlink(missing_ok=True)


def backup_locked(config,state,*,capture=capture_v3,expected_uid=0,now=None):
    validate_v3_config(config)
    private_directory(state,uid=expected_uid)
    directory=state/DIRECTORY
    directory.mkdir(mode=0o700,exist_ok=True)
    private_directory(directory,uid=expected_uid)
    encrypted=capture(config)
    restored=decrypt_snapshot(encrypted,config['backup_key'])
    if restored['schema']!=3:
        raise BackupError('Lifecycle schema 3 backup required')
    timestamp=now or datetime.now(timezone.utc)
    filename=timestamp.strftime('%Y%m%dT%H%M%SZ')+'-'+secrets.token_hex(6)+'.fernet'
    receipt={**receipt_base(config,timestamp),'filename':filename,
             'encrypted_bytes':len(encrypted),'sha256':hashlib.sha256(encrypted).hexdigest()}
    write_private(directory/filename,encrypted,expected_uid=expected_uid)
    write_private(state/BACKUP_RECEIPT,(json.dumps(receipt)+'\n').encode(),replace=True,expected_uid=expected_uid)
    require_v3_backup(config,state,now=timestamp,expected_uid=expected_uid)
    return receipt['sha256']


def rehearse_locked(config,state,*,restore=rehearse,expected_uid=0,now=None):
    timestamp=now or datetime.now(timezone.utc)
    admitted=require_v3_backup(config,state,now=timestamp,expected_uid=expected_uid)
    if restore(admitted['snapshot'],require_lifecycle=True)!=MARKER:
        raise BackupError('Lifecycle restore rehearsal failed')
    finished=now or datetime.now(timezone.utc)
    current=require_v3_backup(config,state,now=finished,expected_uid=expected_uid)
    if current['receipt']!=admitted['receipt']:
        raise BackupError('Lifecycle backup changed during rehearsal')
    receipt={**receipt_base(config,finished),'result':'quarantine-restore-verified',
             'backup_filename':current['receipt']['filename'],'backup_sha256':current['receipt']['sha256']}
    write_private(state/RESTORE_RECEIPT,(json.dumps(receipt)+'\n').encode(),replace=True,expected_uid=expected_uid)
    require_v3_restore(config,state,now=finished,expected_uid=expected_uid)
    return receipt['backup_sha256']


# Finite diagnostic vocabulary. Never print raw exception text, process
# output, record content, filesystem paths or credentials.
DIAGNOSTICS={
    "Invalid application access summary":"application-history",
    "Invalid application access timestamps":"application-history-time",
    "Invalid inventory audit record":"inventory-audit",
    "Invalid staging account reference":"account-reference",
    "Invalid native lifecycle journal record":"lifecycle-journal",
    "Retirement journal and account tombstone disagree":"lifecycle-tombstone",
    "Atlas snapshot transport failed":"atlas-transport",
    "Atlas snapshot JSON invalid":"atlas-json",
    "Snapshot exceeds bounded pilot size":"snapshot-bound",
    "Previous restore container requires operator cleanup":"restore-leftover",
    "Isolated restore command failed":"restore-command",
    "Lifecycle restore rehearsal failed":"restore-rehearsal",
    "Installed lifecycle reader fingerprint mismatch":"reader-fingerprint",
    "Recent authenticated lifecycle schema 3 backup required":"backup-evidence",
    "Recent matching lifecycle schema 3 restore evidence required":"restore-evidence",
}

def main():
    phase='admission'
    try:
        if os.geteuid()!=0 or sys.argv[1:] not in (['backup'],['rehearse'],['verify'],['refresh'],['readers']):
            raise BackupError('Invalid lifecycle candidate command')
        operation=sys.argv[1]
        # Root-only bootstrap digest; no config, state, lock or credentials.
        if operation=='readers':
            print('IDENTITY_ATLAS_LIFECYCLE_V3_READERS readers_sha256='+installed_readers_digest())
            return 0
        phase='state-admission'
        trusted_parents(STATE)
        private_directory(STATE)
        lock=existing_read_lock if operation=='verify' else exclusive
        phase='lock'
        with lock(STATE):
            pending=STATE/'atlas-deploy-pending.json'
            if pending.exists() or pending.is_symlink():
                raise BackupError('Pending transition requires reconciliation')
            phase='custody'
            config=private_config()
            if operation=='refresh':
                # One exclusive lock covers the entire candidate journey.
                phase='backup'
                captured=backup_locked(config,STATE)
                phase='restore'
                restored=rehearse_locked(config,STATE)
                phase='verify'
                admitted=require_v3_restore(config,STATE)
                if captured!=restored or captured!=admitted['receipt']['sha256']:
                    raise BackupError('Lifecycle candidate journey digest changed')
                print('IDENTITY_ATLAS_LIFECYCLE_V3_REFRESHED reader_sha='+config['reader_sha']+' backup_sha256='+captured)
            elif operation=='backup':
                phase='backup'
                digest=backup_locked(config,STATE)
                print('IDENTITY_ATLAS_LIFECYCLE_V3_BACKUP_OK reader_sha='+config['reader_sha']+' backup_sha256='+digest)
            elif operation=='rehearse':
                phase='restore'
                digest=rehearse_locked(config,STATE)
                print('IDENTITY_ATLAS_LIFECYCLE_V3_RESTORE_OK reader_sha='+config['reader_sha']+' backup_sha256='+digest)
            else:
                phase='verify'
                admitted=require_v3_restore(config,STATE)
                print('IDENTITY_ATLAS_LIFECYCLE_V3_VERIFIED reader_sha='+config['reader_sha']+' backup_sha256='+admitted['receipt']['sha256'])
        return 0
    except Exception as exc:
        reason=DIAGNOSTICS.get(str(exc),'unverified') if isinstance(exc,BackupError) else 'unverified'
        print('IDENTITY_ATLAS_LIFECYCLE_V3_BLOCKED phase='+phase+' reason='+reason,file=sys.stderr)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
