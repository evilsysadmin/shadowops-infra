#!/usr/bin/python3 -I
"""One explicitly owner-run, root-only registered runtime bootstrap.

Install an isolated hash-pinned dependency environment and exact reviewed code
closure. Upgrade the existing first/read-only wrapper in the same local
transaction. No provider/OCI/Atlas/Cloudflare write, game deployment, backup
capture, removal of old state, or generic privileged installer delegation.
"""
from __future__ import annotations
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
REPO=HERE.parent
SELF="host/install-a1-registered-release-control.py"
CONTROL="host/a1-registered-release-control.py"
RULES="host/a1-registered-release-control.sudoers"
LOCKFILE="host/a1-registered-runtime-requirements.txt"
HELPER="host/repair-registered-backend-snapshot.py"
UPGRADE="host/upgrade-registered-backend.py"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root","LANG":"C.UTF-8",
     "PIP_CONFIG_FILE":"/dev/null","PIP_NO_INPUT":"1","PIP_DISABLE_PIP_VERSION_CHECK":"1",
     "PYTHONNOUSERSITE":"1"}


def load(name,path):
    if os.geteuid()==0:
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError("untrusted-bootstrap-file")
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


r=load("registered_bootstrap_repair",HERE/"repair-registered-backend-snapshot.py")
require=r.require


def verified_checkout(revision):
    require(os.geteuid()==0 and os.uname().machine=="aarch64" and sys.version_info[:2]==(3,12)
        and bool(r.SHA.fullmatch(revision)) and REPO==r.REPO,"invalid-bootstrap-host")
    r.trusted(REPO,directory=True);r.trusted(REPO/".git",directory=True)
    require(r.git("rev-parse","HEAD").decode().strip()==revision,"checkout-unverified")
    require(not r.git("status","--porcelain","--untracked-files=no"),"checkout-dirty")
    for path in (SELF,CONTROL,RULES,LOCKFILE,HELPER,UPGRADE):
        r.trusted(REPO/path,0o644)
        require((REPO/path).read_bytes()==r.blob(revision,path),"checkout-unverified")


def exact_main(read=r.git):
    row=read("ls-remote","--exit-code",r.REMOTE,"refs/heads/main")
    require(isinstance(row,bytes) and len(row)==57 and row.endswith(b"\trefs/heads/main\n"),
            "main-revision-unverified")
    revision=row[:40].decode("ascii")
    require(r.SHA.fullmatch(revision),"main-revision-unverified")
    return revision


def fence_policy(revision,modules,*,read=r.git,blob=r.blob):
    """Allow unrelated main advances, never a changed privileged byte.

    The owner installs only the exact reviewed detached checkout. A newer
    protected main is acceptable solely if the complete old/new privileged
    source closure, dependency lock, installer and helpers remain identical.
    """
    paths={SELF,CONTROL,RULES,LOCKFILE,HELPER,UPGRADE,
           "host/registered-backend-staging.py","host/registered-backend-staging.sudoers"}|{
               "scripts/"+name for name in set(modules)|set(r.MODULES)}
    for _ in range(2):
        current=exact_main(read)
        if current!=revision:
            read("fetch","--no-tags","--no-recurse-submodules",r.REMOTE,"refs/heads/main")
            if read("rev-parse","FETCH_HEAD").decode().strip()!=current:
                continue
        read("merge-base","--is-ancestor",revision,current)
        require(all(blob(revision,path)==blob(current,path) for path in sorted(paths)),
                "reviewed-root-policy-changed")
        if exact_main(read)==current:return current
    raise r.Blocked("main-revision-changed")


def write(path,raw,mode):
    fd,name=tempfile.mkstemp(prefix=".registered-install-",dir=path.parent)
    temp=Path(name)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw);os.fchmod(stream.fileno(),mode);stream.flush();os.fsync(stream.fileno())
        require(not path.exists() and not path.is_symlink(),"installation-target-exists")
        os.replace(temp,path)
        r.sync_dir(path.parent) if hasattr(r,"sync_dir") else sync(path.parent)
    finally:temp.unlink(missing_ok=True)


def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def run(args,timeout):
    result=subprocess.run(args,env=ENV,capture_output=True,timeout=timeout)
    require(result.returncode==0,"dependency-bootstrap-unverified")


def verify_dependencies(venv):
    python=str(venv/"bin"/"python")
    run([python,"-I","-B","-c","import sys,oci,pymongo,cryptography,OpenSSL; from cryptography.hazmat.primitives.ciphers.aead import AESGCM; assert sys.version_info[:2]==(3,12) and oci.__version__=='2.185.2' and pymongo.version=='4.16.0' and cryptography.__version__=='50.0.2'; x=AESGCM(bytes(32)); assert x.decrypt(bytes(12),x.encrypt(bytes(12),b'fixture',b''),b'')==b'fixture'"],60)
    run([python,"-I","-B","-m","pip","--isolated","check"],60)


def ensure_venv(control,lock):
    venv=control.VENV
    r.trusted(venv.parent,directory=True)
    expected=control.digest(lock)
    if venv.exists() or venv.is_symlink():
        control.trusted_venv(venv,expected)
        verify_dependencies(venv)
        return
    stage=Path(tempfile.mkdtemp(prefix=".registered-runtime-venv-",dir=venv.parent))
    try:
        run(["/usr/bin/python3","-I","-m","venv","--copies",str(stage)],90)
        requirements=stage/"requirements.txt"
        write(requirements,lock,0o444)
        run([str(stage/"bin"/"python"),"-I","-m","pip","--isolated","install","--disable-pip-version-check",
             "--no-input","--no-cache-dir","--only-binary=:all:","--require-hashes",
             "--index-url","https://pypi.org/simple","-r",str(requirements)],600)
        # Ensure root-safe permissions. Do not follow symlinks.
        stage.chmod(0o755)
        for directory,dirs,files in os.walk(stage,followlinks=False):
            for name in dirs+files:
                path=Path(directory)/name;info=path.lstat()
                require(info.st_uid==0,"dependency-ownership-unverified")
                if not stat.S_ISLNK(info.st_mode):path.chmod(info.st_mode&0o777&~0o022)
        write(stage/"shadowops-requirements.sha256",(expected+"\n").encode(),0o444)
        control.trusted_venv(stage,expected);verify_dependencies(stage)
        require(not venv.exists() and not venv.is_symlink(),"dependency-target-raced")
        os.rename(stage,venv);sync(venv.parent)
        # Virtual environment interpreter is relocation-safe; generated script
        # entrypoints are never invoked, only fixed bin/python -m commands.
        control.trusted_venv(venv,expected);verify_dependencies(venv)
    finally:
        if stage.exists():shutil.rmtree(stage)


def ensure_dir(path,mode=0o700):
    r.trusted(path.parent,directory=True)
    if not path.exists() and not path.is_symlink():
        path.mkdir(mode=mode);path.chmod(mode);sync(path.parent)
    r.trusted(path,mode,directory=True)


def prepare_state(control):
    # Existing base component store is already root-owned. The new journal
    # never overwrites an existing active/terminal state or backup directory.
    ensure_dir(control.STATE)
    ensure_dir(control.BACKUP_STATE)
    for lane in sorted(control.LANES):ensure_dir(control.BACKUP_STATE/lane)
    sys.path.insert(0,str(control.LIB))
    import a1_component_consumer as component
    import a1_release_gate as gate
    journal=gate.Journal(component.Store(control.STATE,0))
    if journal.path.exists() or journal.path.is_symlink():
        with journal.store.lock():journal.load()
    else:journal.initialize()


def expected_policy(control,revision):
    files={name:r.blob(revision,"scripts/"+name) for name in control.MODULES}
    program=r.blob(revision,CONTROL);rules=r.blob(revision,RULES);lock=r.blob(revision,LOCKFILE)
    manifest={"source_sha":revision,"files":{name:control.digest(raw) for name,raw in files.items()},
              "wrapper_sha256":control.digest(program),"sudoers_sha256":control.digest(rules),
              "dependency_sha256":control.digest(lock)}
    return files,program,rules,lock,manifest


def install_new(control,revision,expected,*,valid_sudoers):
    files,program,rules,lock,manifest=expected
    paths=(control.LIB,control.WRAPPER,control.SUDOERS)
    for path in paths:r.trusted(path.parent,directory=True)
    any_exists=any(p.exists() or p.is_symlink() for p in paths)
    if any_exists:
        require(control.verify_policy()==manifest,"existing-policy-different")
        prepare_state(control)
        return False
    require(valid_sudoers(rules) is True,"sudoers-unverified")
    stage=Path(tempfile.mkdtemp(prefix=".registered-release-policy-",dir=control.LIB.parent))
    made=[]
    try:
        stage.chmod(0o755)
        for name,raw in files.items():write(stage/name,raw,0o644)
        write(stage/control.LOCKFILE,lock,0o644)
        write(stage/"manifest.json",(json.dumps(manifest,sort_keys=True)+"\n").encode(),0o644)
        require(not any(p.exists() or p.is_symlink() for p in paths),"policy-target-raced")
        os.rename(stage,control.LIB);made.append(control.LIB);sync(control.LIB.parent)
        write(control.WRAPPER,program,0o755);made.append(control.WRAPPER)
        # Initialize state before publishing any sudo delegation.
        prepare_state(control)
        write(control.SUDOERS,rules,0o440);made.append(control.SUDOERS)
        require(control.verify_policy()==manifest,"installed-policy-unverified")
        return True
    except Exception:
        # Only exact files just installed by this transaction; do not remove
        # the root-owned journal, dependencies or backups on failure.
        for path in reversed(made):
            if path==control.LIB:shutil.rmtree(path)
            else:path.unlink()
            sync(path.parent)
        raise
    finally:
        if stage.exists():shutil.rmtree(stage)


def main(argv):
    require(len(argv)==1,"invalid-bootstrap-request")
    revision=argv[0];verified_checkout(revision)
    control=load("registered_release_control",HERE/"a1-registered-release-control.py")
    upgrade=load("registered_backend_upgrade",HERE/"upgrade-registered-backend.py")
    fence_policy(revision,control.MODULES)
    expected=expected_policy(control,revision)
    ensure_venv(control,expected[3])
    # Prove existing registered reader bytes under the same real host guard.
    r.trusted(r.LOCK.parent,directory=True)
    fd=os.open(r.LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,
                "unsafe-host-guard")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        verified_checkout(revision)
        fence_policy(revision,control.MODULES)
        old,_=r.read_library(r.LIB)
        old_sha=old.get("source_sha","")
        require(isinstance(old_sha,str) and r.SHA.fullmatch(old_sha),"registered-reader-predecessor-unverified")
        r.git("merge-base","--is-ancestor",old_sha,revision)
        old_policy=upgrade.policy(old_sha);new_policy=upgrade.policy(revision)
        installed=install_new(control,revision,expected,valid_sudoers=upgrade.valid_sudoers)
        try:
            verified_checkout(revision)
            current=fence_policy(revision,control.MODULES)
            result=upgrade.upgrade((r.LIB,r.WRAPPER,r.SUDOERS),old_policy,new_policy)
        except Exception:
            # Upgrade itself restores the verified predecessor if possible.
            # Remove only this new exact delegation and code, leave journal.
            if installed:
                require(control.verify_policy()==expected[4],"new-policy-rollback-unverified")
                for path in (control.SUDOERS,control.WRAPPER,control.LIB):
                    if path==control.LIB:shutil.rmtree(path)
                    else:path.unlink()
                    sync(path.parent)
            raise
    finally:os.close(fd)
    print("REGISTERED_RELEASE_BOOTSTRAP_INSTALLED source_sha="+revision+" current_main_sha="+current+" scope=registered-staging-only reader="+result)


if __name__=="__main__":
    try:main(sys.argv[1:])
    except Exception:
        print("REGISTERED_RELEASE_BOOTSTRAP_BLOCKED inspect-dedicated-state-before-retry",file=sys.stderr)
        raise SystemExit(1) from None
