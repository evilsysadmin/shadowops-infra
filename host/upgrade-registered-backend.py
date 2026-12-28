#!/usr/bin/python3 -I
"""Local root-only upgrade of the complete registered backend policy.

Run by the owner on the A1 after a reviewed change of the reader library, the
wrapper or its sudoers file. It proves that every installed byte is the policy
of the revision named by the installed manifest, then replaces the three parts
under the host lock and restores them all if any check fails. It starts no
container and reads no credential. Never run it through OCI Run Command.
"""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SELF = 'host/upgrade-registered-backend.py'
HELPER = 'host/repair-registered-backend-snapshot.py'


def helper(path=HERE / 'repair-registered-backend-snapshot.py'):
    # Only path, Git and library primitives; that file runs nothing on import.
    info = path.lstat()
    if os.geteuid() == 0 and (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022):
        raise SystemExit('REGISTERED_BACKEND_UPGRADE_BLOCKED reason=unsafe-path')
    spec = importlib.util.spec_from_file_location('registered_backend_repair', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


r = helper()
require = r.require


def replace_file(path, data, mode):
    """Atomic same-directory replacement of one root-owned file."""
    fd, name = tempfile.mkstemp(prefix='.registered-backend-', dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def stage(library, source, files, wrapper):
    temporary = Path(tempfile.mkdtemp(prefix='.registered-backend-upgrade-', dir=library.parent))
    candidate = temporary / 'candidate'
    candidate.mkdir(mode=0o755)
    candidate.chmod(0o755)
    rows = {**files, 'manifest.json': (json.dumps(r.manifest(source, files, wrapper), sort_keys=True) + '\n').encode()}
    for name, data in rows.items():
        replace_file(candidate / name, data, 0o644)
    return temporary, candidate


def valid_sudoers(data):
    with tempfile.NamedTemporaryFile(prefix='shadowops-sudoers-') as stream:
        stream.write(data)
        stream.flush()
        return subprocess.run(['/usr/sbin/visudo', '-cf', stream.name], env=r.ENV, capture_output=True, timeout=30).returncode == 0


def upgrade(paths, old, new, *, check=r.trusted, swap=r.exchange, sudoers_ok=valid_sudoers):
    """`old`/`new` are (source, files, wrapper bytes, sudoers bytes)."""
    library, wrapper, sudoers = paths

    def installed():
        value, files = r.read_library(library, check=check)
        check(wrapper, 0o755)
        check(sudoers, 0o440)
        return value, files, wrapper.read_bytes(), sudoers.read_bytes()

    def exact(policy):
        source, files, program, rules = policy
        return (r.manifest(source, files, program), files, program, rules)

    require(set(old[1]) == set(new[1]) == r.MODULES, 'source-inventory-unverified')
    before = installed()
    if before == exact(new):
        return 'already-installed'
    require(before == exact(old), 'installed-predecessor-unverified')
    require(sudoers_ok(new[3]) is True, 'sudoers-unverified')
    temporary, candidate = stage(library, new[0], new[1], new[2])
    preserve = swapped = False
    try:
        observed, files = r.read_library(candidate, check=check)
        require(observed == r.manifest(new[0], new[1], new[2]) and files == new[1], 'candidate-unverified')
        try:
            # A half-replaced policy refuses to run: the wrapper checks both
            # its own hash and every module against the installed manifest.
            swap(candidate, library)
            swapped = True
            replace_file(wrapper, new[2], 0o755)
            replace_file(sudoers, new[3], 0o440)
            require(installed() == exact(new), 'installed-candidate-unverified')
        except Exception:
            try:
                if swapped:
                    swap(candidate, library)
                replace_file(wrapper, old[2], 0o755)
                replace_file(sudoers, old[3], 0o440)
                require(installed() == exact(old), 'rollback-unverified-stop')
            except Exception:
                preserve = True  # Keep the displaced last known good library.
                raise r.Blocked('rollback-unverified-stop') from None
            raise r.Blocked('upgrade-blocked-rollback-verified') from None
    finally:
        if not preserve:
            r.shutil.rmtree(temporary)
    return 'installed'


def policy(revision, *, read=r.blob):
    return (revision, {name: read(revision, 'scripts/' + name) for name in r.MODULES},
            read(revision, 'host/registered-backend-staging.py'), read(revision, 'host/registered-backend-staging.sudoers'))


def main(argv):
    require(os.geteuid() == 0 and len(argv) == 1 and bool(r.SHA.fullmatch(argv[0])), 'invalid-request')
    new = argv[0]
    head = f'{new}\trefs/heads/main\n'.encode()
    r.trusted(r.REPO, directory=True)
    r.trusted(r.REPO / '.git', directory=True)
    require(r.git('rev-parse', 'HEAD').decode().strip() == new, 'checkout-unverified')
    require(not r.git('status', '--porcelain', '--untracked-files=no'), 'checkout-dirty')
    require(r.git('ls-remote', '--exit-code', r.REMOTE, 'refs/heads/main') == head, 'main-revision-changed')
    for name in (SELF, HELPER):
        r.trusted(r.REPO / name, 0o644)
        require((r.REPO / name).read_bytes() == r.blob(new, name), 'checkout-unverified')
    r.trusted(r.LOCK.parent, directory=True)
    fd = os.open(r.LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe-lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        value, _ = r.read_library(r.LIB)
        old = value.get('source_sha', '') if isinstance(value, dict) else ''
        require(isinstance(old, str) and bool(r.SHA.fullmatch(old)), 'manifest-unverified')
        r.git('merge-base', '--is-ancestor', old, new)
        require(r.git('ls-remote', '--exit-code', r.REMOTE, 'refs/heads/main') == head, 'main-revision-changed')
        result = upgrade((r.LIB, r.WRAPPER, r.SUDOERS), policy(old), policy(new))
    finally:
        os.close(fd)
    print('REGISTERED_BACKEND_UPGRADED status=' + result + ' reader_sha=' + new)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except r.Blocked as error:
        print('REGISTERED_BACKEND_UPGRADE_BLOCKED reason=' + str(error), file=sys.stderr)
        raise SystemExit(1)
    except Exception:
        print('REGISTERED_BACKEND_UPGRADE_BLOCKED reason=unverified', file=sys.stderr)
        raise SystemExit(1)
