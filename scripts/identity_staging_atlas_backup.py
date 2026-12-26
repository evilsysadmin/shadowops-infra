"""Fixed Atlas staging snapshot transport; never prints credentials or plaintext."""
import json
import re
import subprocess

from identity_staging_backup import BackupError, MAX_BYTES, atlas_export_script, encrypt_snapshot

IMAGE = 'mongo@sha256:8bb4442761a63a8dda452744082cdac9644b429807eb977b42324a63cef59ca4'
NETWORK = re.compile(r'shadowops-identity-atlas-backup-[a-f0-9]{24}')
DATABASE = 'shadowops_identity_staging'


def validate_backup_config(value):
    if (not isinstance(value, dict) or set(value) != {'environment', 'host', 'username', 'password', 'backup_key'}
            or value['environment'] != 'staging' or not isinstance(value['host'], str)
            or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\.mongodb\.net', value['host'])
            or '..' in value['host']):
        raise BackupError('Invalid Atlas backup configuration')
    # Validation also ensures a fixed, distinct operator username and bounded password.
    atlas_export_script(value['username'], value['password'])
    if not isinstance(value['backup_key'], str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}=', value['backup_key']):
        raise BackupError('Invalid Atlas backup configuration')


def snapshot(value, network, runner=subprocess.run, *, include_lifecycle=False):
    """Return an encrypted snapshot; Docker receives credentials only on stdin.

    Caller must hold the shared deployment lock and create an isolated,
    temporary network. Never log subprocess output or exceptions.
    """
    validate_backup_config(value)
    if type(include_lifecycle) is not bool:
        raise BackupError('Explicit snapshot schema required')
    if not isinstance(network, str) or not NETWORK.fullmatch(network):
        raise BackupError('Invalid Atlas backup network')
    uri = 'mongodb+srv://' + value['host'] + '/' + DATABASE + '?tls=true&authSource=admin'
    args = ['docker', 'run', '--rm', '-i', '--network', network,
            '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
            '--pids-limit', '64', '--memory', '256m', '--user', '999:999',
            '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m', '-e', 'HOME=/tmp',
            '--entrypoint', 'mongosh', IMAGE, '--quiet', '--norc', uri, '--file', '/dev/stdin']
    try:
        result = runner(args, input=atlas_export_script(value['username'], value['password'], include_lifecycle=include_lifecycle),
                        text=True, capture_output=True, timeout=90,
                        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
        if result.returncode != 0 or not isinstance(result.stdout, str) or len(result.stdout.encode()) > MAX_BYTES:
            raise BackupError('Atlas snapshot transport failed')
        try:
            value_json = json.loads(result.stdout)
        except (ValueError, TypeError):
            raise BackupError('Atlas snapshot JSON invalid') from None
        encrypted = encrypt_snapshot(value_json, value['backup_key'])
        if value_json['schema'] != (3 if include_lifecycle else 2):
            raise BackupError('Atlas snapshot schema mismatch')
        return encrypted
    except BackupError:
        raise
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        raise BackupError('Atlas snapshot transport failed') from None
