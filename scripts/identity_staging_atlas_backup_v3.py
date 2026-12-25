"""Versioned staging lifecycle backup candidate admission; no live actions.

The schema 2 default reader is intentionally unchanged. These functions only
admit a separate, explicitly selected schema 3 configuration and receipts.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from identity_staging_atlas_backup import validate_backup_config
from identity_staging_backup import BackupError, MAX_BYTES, decrypt_snapshot

SNAPSHOT_SCHEMA = 3
RECEIPT_SCHEMA = 2
DIRECTORY = 'atlas-backups-v3'
BACKUP_RECEIPT = 'last-atlas-backup-v3.json'
RESTORE_RECEIPT = 'last-atlas-restore-v3.json'
INSTALLED_READERS={
    'host/identity-atlas-staging-backup-v3.py':Path('/usr/local/sbin/shadowops-identity-atlas-backup-v3'),
    **{'scripts/'+name+'.py':Path('/usr/local/lib/shadowops')/(name+'.py') for name in (
       'identity_staging_atlas_backup_v3','identity_staging_atlas_backup',
       'identity_staging_backup','identity_staging_atlas_restore','identity_staging_atlas_lock')},
}
BASE_FIELDS = {'environment','host','username','password','backup_key'}
CONFIG_FIELDS = BASE_FIELDS | {'snapshot_schema','reader_sha','readers_sha256'}
COMMON_FIELDS = {'schema','snapshot_schema','environment','backend','created_at','cluster_sha256','reader_sha','readers_sha256'}
BACKUP_FIELDS = COMMON_FIELDS | {'filename','sha256','encrypted_bytes'}
RESTORE_FIELDS = COMMON_FIELDS | {'backup_filename','backup_sha256','result'}


def validate_v3_config(value):
    if (not isinstance(value,dict) or set(value)!=CONFIG_FIELDS
            or type(value['snapshot_schema']) is not int or value['snapshot_schema']!=SNAPSHOT_SCHEMA
            or not isinstance(value['reader_sha'],str) or not re.fullmatch('[a-f0-9]{40}',value['reader_sha'])
            or not isinstance(value['readers_sha256'],str) or not re.fullmatch('[a-f0-9]{64}',value['readers_sha256'])):
        raise BackupError('Invalid lifecycle v3 configuration')
    core={key:value[key] for key in BASE_FIELDS}
    validate_backup_config(core)
    return core


def readers_digest(files):
    """Hash canonical source labels and immutable bytes, not installed paths."""
    if not isinstance(files,dict) or not files:
        raise BackupError('Lifecycle readers unavailable')
    digest=hashlib.sha256(b'shadowops-identity-lifecycle-v3-readers\0')
    for label,raw in sorted(files.items()):
        if not isinstance(label,str) or not label or not isinstance(raw,bytes):
            raise BackupError('Invalid lifecycle reader evidence')
        key=label.encode()
        digest.update(len(key).to_bytes(4,'big')+key+hashlib.sha256(raw).digest())
    return digest.hexdigest()


def read_file(path, *, uid=0, maximum=8192, private=True):
    """Bounded no-follow read of a singly-linked, approved-owner regular file."""
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        meta=os.fstat(fd)
        forbidden=0o077 if private else 0o022
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid!=uid or meta.st_nlink!=1
                or meta.st_mode & forbidden or not 0<meta.st_size<=maximum):
            raise BackupError('Unsafe lifecycle candidate file')
        with os.fdopen(fd,'rb',closefd=False) as stream:
            raw=stream.read(maximum+1)
        if len(raw)!=meta.st_size or os.fstat(fd).st_size!=meta.st_size:
            raise BackupError('Lifecycle candidate file changed')
        return raw
    finally:
        os.close(fd)


def read_json(path, *, uid=0):
    def no_duplicates(pairs):
        result={}
        for key,value in pairs:
            if key in result:
                raise BackupError('Ambiguous lifecycle candidate JSON')
            result[key]=value
        return result
    return json.loads(read_file(path,uid=uid),object_pairs_hook=no_duplicates)


def private_directory(path, *, uid=0):
    meta=Path(path).lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid!=uid or meta.st_mode & 0o077:
        raise BackupError('Unsafe lifecycle candidate directory')


def receipt_base(config, now):
    validate_v3_config(config)
    if now.tzinfo is None or now.utcoffset()!=timedelta(0):
        raise BackupError('Invalid lifecycle receipt time')
    return {'schema':RECEIPT_SCHEMA,'snapshot_schema':SNAPSHOT_SCHEMA,'environment':'staging','backend':'atlas',
            'created_at':now.isoformat(),'cluster_sha256':hashlib.sha256(config['host'].encode()).hexdigest(),
            'reader_sha':config['reader_sha'],'readers_sha256':config['readers_sha256']}


def _common(receipt, fields, config, now):
    if not isinstance(receipt,dict) or set(receipt)!=fields:
        raise BackupError('Invalid lifecycle receipt fields')
    if type(receipt['schema']) is not int or type(receipt['snapshot_schema']) is not int:
        raise BackupError('Invalid lifecycle receipt version')
    created=datetime.fromisoformat(receipt['created_at'])
    if (now.tzinfo is None or created.tzinfo is None or created.utcoffset()!=timedelta(0)
            or created>now+timedelta(minutes=5) or now-created>timedelta(hours=24)):
        raise BackupError('Lifecycle receipt expired or invalid')
    expected=receipt_base(config,created)
    if any(receipt[key]!=expected[key] for key in COMMON_FIELDS):
        raise BackupError('Lifecycle receipt binding mismatch')
    return created


def _filename(value):
    return isinstance(value,str) and re.fullmatch('[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}\\.fernet',value) is not None


def require_v3_backup(config, state, *, now=None, expected_uid=0):
    """Read-only exact candidate receipt + actual authenticated schema 3 bytes."""
    try:
        validate_v3_config(config)
        state=Path(state)
        directory=state/DIRECTORY
        private_directory(state,uid=expected_uid)
        private_directory(directory,uid=expected_uid)
        receipt=read_json(state/BACKUP_RECEIPT,uid=expected_uid)
        instant=now or datetime.now(timezone.utc)
        created=_common(receipt,BACKUP_FIELDS,config,instant)
        if (not _filename(receipt['filename']) or not isinstance(receipt['sha256'],str)
                or not re.fullmatch('[a-f0-9]{64}',receipt['sha256'])
                or type(receipt['encrypted_bytes']) is not int or not 0<receipt['encrypted_bytes']<=2*MAX_BYTES):
            raise BackupError('Invalid lifecycle backup receipt')
        encrypted=read_file(directory/receipt['filename'],uid=expected_uid,maximum=2*MAX_BYTES)
        if len(encrypted)!=receipt['encrypted_bytes'] or hashlib.sha256(encrypted).hexdigest()!=receipt['sha256']:
            raise BackupError('Lifecycle backup digest mismatch')
        snapshot=decrypt_snapshot(encrypted,config['backup_key'])
        if snapshot['schema']!=SNAPSHOT_SCHEMA:
            raise BackupError('Lifecycle schema 3 backup required')
        return {'snapshot':snapshot,'receipt':receipt,'created_at':created}
    except (OSError,ValueError,TypeError,KeyError,OverflowError):
        raise BackupError('Recent authenticated lifecycle schema 3 backup required') from None


def require_v3_restore(config, state, *, now=None, expected_uid=0):
    """Read-only exact rehearsal receipt bound to the current authenticated backup."""
    instant=now or datetime.now(timezone.utc)
    admitted=require_v3_backup(config,state,now=instant,expected_uid=expected_uid)
    try:
        receipt=read_json(Path(state)/RESTORE_RECEIPT,uid=expected_uid)
        created=_common(receipt,RESTORE_FIELDS,config,instant)
        backup=admitted['receipt']
        if (created<admitted['created_at'] or receipt['result']!='quarantine-restore-verified'
                or receipt['backup_filename']!=backup['filename'] or receipt['backup_sha256']!=backup['sha256']):
            raise BackupError('Lifecycle restore binding mismatch')
        return admitted
    except (OSError,ValueError,TypeError,KeyError,OverflowError):
        raise BackupError('Recent matching lifecycle schema 3 restore evidence required') from None


def installed_readers_digest(*,paths=INSTALLED_READERS):
    observed={}
    if set(paths)!=set(INSTALLED_READERS):
        raise BackupError("Unexpected lifecycle readers")
    for label,path in paths.items():
        path=Path(path)
        for parent in path.parents:
            meta=parent.lstat()
            if not stat.S_ISDIR(meta.st_mode) or meta.st_uid!=0 or meta.st_mode&0o022:
                raise BackupError("Unsafe lifecycle reader directory")
        observed[label]=read_file(path,maximum=1024*1024,private=False)
    return readers_digest(observed)


def require_installed_v3_restore(active,state,*,config_path=Path('/etc/shadowops/identity-staging/atlas-backup-v3.json'),
                                 verify_readers=installed_readers_digest):
    """Fixed private v3 gate for later registered delivery; never refresh v2."""
    from identity_staging_atlas import _connection
    config=read_json(config_path)
    validate_v3_config(config)
    if (active.get("admin_lifecycle_enabled") is not True or not active.get("admin_lifecycle_mongo_uri")
            or active.get("mongo_privilege_mode","")!="" or active.get("environment")!="staging"
            or _connection(active.get("mongo_uri"))[0]!=config["host"]
            or verify_readers()!=config["readers_sha256"]):
        raise BackupError("Active lifecycle backup custody differs")
    return require_v3_restore(config,state)
