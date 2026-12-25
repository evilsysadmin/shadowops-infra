#!/usr/bin/python3 -I
"""Local root-only repair of the registered backend snapshot policy.

No OCI delegation, sudoers change, service mutation, credentials, or arbitrary
module upgrade. Prove the installed predecessor, then atomically exchange the
complete verified library; the existing root wrapper holds the same lock.
"""
from __future__ import annotations

import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

REPO = Path('/opt/shadowops-infra')
LIB = Path('/usr/local/lib/shadowops/registered-backend')
WRAPPER = Path('/usr/local/sbin/shadowops-registered-backend')
SUDOERS = Path('/etc/sudoers.d/106-shadowops-registered-backend')
LOCK = Path('/var/lib/shadowops/registered-backend.lock')
REMOTE = 'https://github.com/evilsysadmin/shadowops-infra.git'
SHA = re.compile(r'[a-f0-9]{40}\Z')
SNAPSHOT = 'project_registered_backend_snapshot.py'
MODULES = frozenset({SNAPSHOT, 'project_registered_backend.py',
    'project_registered_backend_host_plan.py', 'project_registered_backend_host_admission.py',
    'project_registered_backend_host_custody.py', 'project_registered_backend_first.py',
    'project_onboarding.py', 'project_staging_protection.py', 'project_pages_inventory.py',
    'project_pages_provision.py', 'project_release_admission.py', 'github_evidence_retry.py',
    'shared_a1_host_guard.py'})
ENV = {'PATH':'/usr/bin:/bin', 'HOME':'/root', 'GIT_CONFIG_NOSYSTEM':'1',
       'GIT_CONFIG_GLOBAL':'/dev/null', 'GIT_TERMINAL_PROMPT':'0', 'GIT_ALLOW_PROTOCOL':'https'}

class Blocked(ValueError):
    pass

def require(ok, reason):
    if not ok:
        raise Blocked(reason)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def trusted(path, mode=None, *, directory=False):
    for parent in path.parents:
        info=parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,'unsafe-path')
    info=path.lstat()
    require((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            and info.st_uid==0 and not info.st_mode&0o022
            and (directory or info.st_nlink==1)
            and (mode is None or stat.S_IMODE(info.st_mode)==mode),'unsafe-path')

def git(*args):
    result=subprocess.run(['/usr/bin/git','-C',str(REPO),'-c','credential.helper=',
        '-c','http.followRedirects=false','-c','http.sslVerify=true','-c','core.hooksPath=/dev/null',
        '-c','core.fsmonitor=false','-c','protocol.allow=never','-c','protocol.https.allow=always',*args],
        env=ENV,capture_output=True,timeout=60)
    require(result.returncode==0,'git-evidence-unverified')
    return result.stdout

def blob(commit,path,*,read=git):
    row=read('ls-tree',commit,'--',path)
    require(bool(re.fullmatch(rb'100644 blob [a-f0-9]{40}\t'+re.escape(path.encode())+rb'\n',row)), 'source-path-unverified')
    data=read('show',commit+':'+path)
    require(0<len(data)<=1024*1024,'source-bytes-unverified')
    return data

def manifest(source,files,wrapper):
    return {'source_sha':source,'files':{name:sha(content) for name,content in files.items()},'wrapper_sha256':sha(wrapper)}

def exchange(left,right):
    # Linux renameat2(RENAME_EXCHANGE) is atomic even for nonempty dirs.
    # No non-atomic fallback: unsupported filesystems fail without changes.
    libc=ctypes.CDLL(None,use_errno=True)
    fn=libc.renameat2
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    fn.restype=ctypes.c_int
    require(fn(-100,os.fsencode(left),-100,os.fsencode(right),2)==0,'atomic-exchange-unavailable')

def read_library(library,*,check=trusted):
    check(library,0o755,directory=True)
    require({p.name for p in library.iterdir()}==MODULES|{'manifest.json'},'library-inventory-unverified')
    manifest_path=library/'manifest.json';check(manifest_path,0o644)
    raw=manifest_path.read_bytes();require(len(raw)<=8192,'manifest-unverified')
    value=json.loads(raw)
    files={}
    for name in sorted(MODULES):
        path=library/name;check(path,0o644);files[name]=path.read_bytes()
    return value,files

def install(library,old,new,old_files,new_files,wrapper,*,check=trusted,swap=exchange):
    """Strictly repair one source module; other policy bytes must be unchanged."""
    require(set(old_files)==set(new_files)==MODULES,'source-inventory-unverified')
    require({k for k in MODULES if old_files[k]!=new_files[k]}=={SNAPSHOT},'unexpected-policy-change')
    before,contents=read_library(library,check=check)
    if before==manifest(new,new_files,wrapper) and contents==new_files:
        return 'already-installed'
    require(before==manifest(old,old_files,wrapper) and contents==old_files,'installed-predecessor-unverified')
    temp=Path(tempfile.mkdtemp(prefix='.registered-backend-repair-',dir=library.parent))
    preserve=False
    def sync_dir(path):
        fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    def write(path,data):
        with path.open('xb') as stream:
            stream.write(data);os.fchmod(stream.fileno(),0o644);stream.flush();os.fsync(stream.fileno())
    try:
        stage=temp/'candidate';stage.mkdir(mode=0o755);stage.chmod(0o755)
        for name,content in new_files.items():write(stage/name,content)
        write(stage/'manifest.json',(json.dumps(manifest(new,new_files,wrapper),sort_keys=True)+'\n').encode())
        # Temp parent defaults to 0700, valid trusted root parent. Verify all bytes before exchange.
        observed,staged=read_library(stage,check=check)
        require(observed==manifest(new,new_files,wrapper) and staged==new_files,'candidate-unverified')
        sync_dir(stage);sync_dir(temp);sync_dir(library.parent)
        swap(stage,library)
        try:
            observed,installed=read_library(library,check=check)
            require(observed==manifest(new,new_files,wrapper) and installed==new_files,'installed-candidate-unverified')
            sync_dir(temp);sync_dir(library.parent)
        except Exception:
            try:
                swap(stage,library);sync_dir(temp);sync_dir(library.parent)
            except Exception:
                # Preserve displaced last-known-good policy on ambiguous rollback.
                preserve=True
                raise Blocked('rollback-unverified-stop') from None
            raise
    finally:
        if not preserve:shutil.rmtree(temp)
    return 'installed'

def main(argv):
    require(os.geteuid()==0 and len(argv)==2 and all(SHA.fullmatch(x) for x in argv),'invalid-request')
    new,old=argv;require(new!=old,'invalid-request')
    trusted(REPO,directory=True);trusted(REPO/'.git',directory=True)
    require(git('rev-parse','HEAD').decode().strip()==new,'checkout-unverified')
    require(not git('status','--porcelain','--untracked-files=no'),'checkout-dirty')
    require(git('ls-remote','--exit-code',REMOTE,'refs/heads/main')==f'{new}\trefs/heads/main\n'.encode(),'main-revision-changed')
    git('merge-base','--is-ancestor',old,new)
    # Prove this script is the reviewed file, and never broaden root delegation.
    script='host/repair-registered-backend-snapshot.py';trusted(REPO/script,0o644)
    require((REPO/script).read_bytes()==blob(new,script),'checkout-unverified')
    trusted(WRAPPER,0o755);trusted(SUDOERS,0o440)
    wrapper=blob(new,'host/registered-backend-staging.py')
    require(wrapper==blob(old,'host/registered-backend-staging.py')==WRAPPER.read_bytes(),'wrapper-change-blocked')
    require(blob(new,'host/registered-backend-staging.sudoers')==blob(old,'host/registered-backend-staging.sudoers')==SUDOERS.read_bytes(),'sudoers-change-blocked')
    old_files={name:blob(old,'scripts/'+name) for name in MODULES}
    new_files={name:blob(new,'scripts/'+name) for name in MODULES}
    trusted(LOCK.parent,directory=True)
    fd=os.open(LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,'unsafe-lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(git('ls-remote','--exit-code',REMOTE,'refs/heads/main')==f'{new}\trefs/heads/main\n'.encode(),'main-revision-changed')
        result=install(LIB,old,new,old_files,new_files,wrapper)
    finally:os.close(fd)
    print('REGISTERED_BACKEND_SNAPSHOT_REPAIRED status='+result+' reader_sha='+new)

if __name__=='__main__':
    try:main(sys.argv[1:])
    except Blocked as error:
        print('REGISTERED_BACKEND_SNAPSHOT_REPAIR_BLOCKED reason='+str(error),file=sys.stderr);raise SystemExit(1)
    except Exception:
        print('REGISTERED_BACKEND_SNAPSHOT_REPAIR_BLOCKED reason=unverified',file=sys.stderr);raise SystemExit(1)
