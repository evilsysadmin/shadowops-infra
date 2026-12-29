#!/usr/bin/python3 -I
"""One explicitly owner-run, root-only registered runtime bootstrap.

Install an isolated hash-pinned dependency environment and exact reviewed code
closure. Upgrade the existing first/read-only wrapper in the same local
transaction. No provider/OCI/Atlas/Cloudflare write, game deployment, backup
capture, removal of old state, or generic privileged installer delegation.
"""
from __future__ import annotations
import fcntl
from contextlib import contextmanager, ExitStack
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
RUNTIME_INSTALLER="host/install-a1-runtime-control.py"
COMPONENT_INSTALLER="host/install-a1-component-control.py"
# Owner's actual component-control bootstrap receipt (not a caller choice).
COMPONENT_BASE="50df523d7839149d3915e3930d6b58a2c8860bbb"
COMPONENT_LIBRARY=Path("/usr/local/lib/shadowops/a1-component-control")
COMPONENT_LOCKS=(Path("/var/lib/shadowops/a1-component-bootstrap.lock"),
                 Path("/var/lib/shadowops/a1-components/chronicles-api-wrapper/lock"))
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
    for path in (SELF,CONTROL,RULES,LOCKFILE,HELPER,UPGRADE,RUNTIME_INSTALLER,COMPONENT_INSTALLER):
        r.trusted(REPO/path,0o644)
        require((REPO/path).read_bytes()==r.blob(revision,path),"checkout-unverified")


def exact_main(read=r.git):
    row=read("ls-remote","--exit-code",r.REMOTE,"refs/heads/main")
    require(isinstance(row,bytes) and len(row)==57 and row.endswith(b"\trefs/heads/main\n"),
            "main-revision-unverified")
    revision=row[:40].decode("ascii")
    require(r.SHA.fullmatch(revision),"main-revision-unverified")
    return revision


def fence_policy(revision,modules,*,legacy_paths=(),read=r.git,blob=r.blob):
    """Allow unrelated main advances, never a changed privileged byte.

    The owner installs only the exact reviewed detached checkout. A newer
    protected main is acceptable solely if the complete old/new privileged
    source closure, dependency lock, installer and helpers remain identical.
    """
    paths={SELF,CONTROL,RULES,LOCKFILE,HELPER,UPGRADE,
           "host/registered-backend-staging.py","host/registered-backend-staging.sudoers"}|{
               "scripts/"+name for name in set(modules)|set(r.MODULES)}|set(legacy_paths)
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
    present=tuple(p.exists() or p.is_symlink() for p in paths)
    require(not present[1] or present[0],"incomplete-policy-unverified")
    require(not present[2] or all(present),"incomplete-delegation-unverified")
    manifest_bytes=(json.dumps(manifest,sort_keys=True)+"\n").encode()
    def exact_library(library):
        r.trusted(library,0o755,directory=True)
        wanted={**files,control.LOCKFILE:lock,"manifest.json":manifest_bytes}
        require({p.name for p in library.iterdir()}==set(wanted),"policy-members-unverified")
        for name,raw in wanted.items():
            path=library/name;r.trusted(path,0o644)
            require(path.read_bytes()==raw,"existing-policy-different")
    if present[0]:exact_library(control.LIB)
    if present[1]:
        r.trusted(control.WRAPPER,0o755)
        require(control.WRAPPER.read_bytes()==program,"existing-wrapper-different")
    if present[2]:
        require(control.verify_policy()==manifest,"existing-policy-different")
        prepare_state(control)
        return []
    require(valid_sudoers(rules) is True,"sudoers-unverified")
    stage=Path(tempfile.mkdtemp(prefix=".registered-release-policy-",dir=control.LIB.parent))
    made=[]
    try:
        if not present[0]:
            stage.chmod(0o755)
            for name,raw in files.items():write(stage/name,raw,0o644)
            write(stage/control.LOCKFILE,lock,0o644)
            write(stage/"manifest.json",manifest_bytes,0o644)
            exact_library(stage)
            require(not control.LIB.exists() and not control.LIB.is_symlink(),"policy-target-raced")
            os.rename(stage,control.LIB);made.append(control.LIB);sync(control.LIB.parent)
        if not present[1]:
            write(control.WRAPPER,program,0o755);made.append(control.WRAPPER)
        # Exact byte-verified partial library/wrapper is resumable. Initialize
        # state before publishing any sudo delegation.
        prepare_state(control)
        write(control.SUDOERS,rules,0o440);made.append(control.SUDOERS)
        require(control.verify_policy()==manifest,"installed-policy-unverified")
        return made
    except Exception:
        # Only exact files just installed by this transaction; do not remove
        # any pre-existing partial policy, journal, dependencies or backups.
        for path in reversed(made):
            if path==control.LIB:shutil.rmtree(path)
            else:path.unlink()
            sync(path.parent)
        raise
    finally:
        if stage.exists():shutil.rmtree(stage)


def legacy_source_paths(helper,v1,v2):
    # Every byte used to reconcile the already-installed readers is reviewed.
    return set(v1.FILES)|set(v2.FILES)|{
        RUNTIME_INSTALLER,COMPONENT_INSTALLER,helper.WRAPPER,helper.RULE,helper.V2_WRAPPER,helper.V2_RULE,
        "host/a1-staging-component-deploy.py","host/a1-staging-component-deploy.sudoers",
        "host/a1-component-control.service","host/a1-component-control.timer",
        "scripts/a1_component_consumer.py","scripts/a1_component_package.py"}


def reader_replacement(helper,module,library,entry,rule,wrapper_source,rule_source,revision):
    r.trusted(library,0o755,directory=True)
    manifest_path=library/"manifest.json";r.trusted(manifest_path,0o644)
    raw=manifest_path.read_bytes();require(0<len(raw)<=16384,"legacy-reader-manifest-unverified")
    manifest=json.loads(raw)
    old=manifest.get("source_sha","")
    require(isinstance(old,str) and r.SHA.fullmatch(old),"legacy-reader-predecessor-unverified")
    r.git("merge-base","--is-ancestor",old,revision)
    before_wrapper=r.blob(old,wrapper_source);after_wrapper=r.blob(revision,wrapper_source)
    before_rule=r.blob(old,rule_source);after_rule=r.blob(revision,rule_source)
    # This coordinated upgrade is library-only for existing readers. No
    # expansion, replacement or removal of their entrypoints/sudo rules.
    require(before_wrapper==after_wrapper and before_rule==after_rule,"legacy-reader-scope-changed")
    helper.same_file(entry,before_wrapper,0o755,helper.trusted)
    helper.same_file(rule,before_rule,0o440,helper.trusted)
    before={name:r.blob(old,name) for name in module.FILES}
    after={name:r.blob(revision,name) for name in module.FILES}
    def entries(sha,files):
        return {**files,"manifest.json":(json.dumps(helper.manifest(sha,before_wrapper,files),sort_keys=True)+"\n").encode()}
    previous=entries(old,before);desired=entries(revision,after)
    helper.same_library(library,previous,helper.trusted)
    return library,previous,desired


def component_replacement(helper,revision):
    r.git("merge-base","--is-ancestor",COMPONENT_BASE,revision)
    files={"a1_component_consumer.py":"scripts/a1_component_consumer.py",
           "a1_component_package.py":"scripts/a1_component_package.py"}
    before={name:r.blob(COMPONENT_BASE,path) for name,path in files.items()}
    after={name:r.blob(revision,path) for name,path in files.items()}
    for path,source,mode in ((Path("/usr/local/sbin/shadowops-staging-component-deploy"),"host/a1-staging-component-deploy.py",0o755),
                             (Path("/etc/sudoers.d/109-shadowops-staging-component-deploy"),"host/a1-staging-component-deploy.sudoers",0o440),
                             (Path("/etc/systemd/system/shadowops-a1-components.service"),"host/a1-component-control.service",0o644),
                             (Path("/etc/systemd/system/shadowops-a1-components.timer"),"host/a1-component-control.timer",0o644)):
        old=r.blob(COMPONENT_BASE,source);new=r.blob(revision,source)
        require(old==new,"legacy-component-scope-changed")
        helper.same_file(path,old,mode,helper.trusted)
    # The component library has no manifest; only the owner's exact prior
    # source or the exact desired library is admitted. Unknown bytes stop.
    try:helper.same_library(COMPONENT_LIBRARY,before,helper.trusted)
    except Exception:
        helper.same_library(COMPONENT_LIBRARY,after,helper.trusted)
        before=after
    return COMPONENT_LIBRARY,before,after


@contextmanager
def exact_library_transition(helper,replacements,*,exchange=r.exchange):
    """Atomic directory exchanges; reverse all completed exchanges on failure.

    The caller holds existing registered and Chronicle store guards. No
    services, units, credentials, wrappers or existing sudoers are changed.
    """
    staged=[];swapped=[];preserve=False
    try:
        # Verify every predecessor and stage every candidate before moving any.
        for library,before,after in replacements:
            helper.same_library(library,before,helper.trusted)
            if before==after:continue
            temporary=Path(tempfile.mkdtemp(prefix=".registered-legacy-policy-",dir=library.parent))
            candidate=temporary/"candidate"
            staged.append((temporary,candidate,library,before,after))
            helper.build_library(candidate,after)
            helper.same_library(candidate,after,helper.trusted)
        try:
            for entry in staged:
                _,candidate,library,before,after=entry
                helper.same_library(library,before,helper.trusted)
                exchange(candidate,library);swapped.append(entry);sync(library.parent)
                helper.same_library(library,after,helper.trusted)
            yield
        except Exception:
            try:
                for _,candidate,library,before,after in reversed(swapped):
                    helper.same_library(library,after,helper.trusted)
                    helper.same_library(candidate,before,helper.trusted)
                    exchange(candidate,library);sync(library.parent)
                    helper.same_library(library,before,helper.trusted)
            except Exception:
                preserve=True
                raise r.Blocked("legacy-reader-rollback-unverified-stop") from None
            raise
    finally:
        if not preserve:
            for temporary,*_ in staged:shutil.rmtree(temporary)


@contextmanager
def component_guards(paths=COMPONENT_LOCKS):
    with ExitStack() as stack:
        for path in paths:
            r.trusted(path,0o600)
            fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
            stack.callback(os.close,fd)
            info=os.fstat(fd)
            require(info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,"legacy-guard-unverified")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield


def main(argv):
    require(len(argv)==1,"invalid-bootstrap-request")
    revision=argv[0];verified_checkout(revision)
    control=load("registered_release_control",HERE/"a1-registered-release-control.py")
    upgrade=load("registered_backend_upgrade",HERE/"upgrade-registered-backend.py")
    helper=load("registered_legacy_installer",HERE/"install-a1-runtime-control.py")
    for path in (helper.WRAPPER,helper.V2_WRAPPER):
        r.trusted(REPO/path,0o644)
        require((REPO/path).read_bytes()==r.blob(revision,path),"legacy-reader-source-unverified")
    v1=helper.load_wrapper(helper.WRAPPER);v2=helper.load_wrapper(helper.V2_WRAPPER)
    legacy_paths=legacy_source_paths(helper,v1,v2)
    fence_policy(revision,control.MODULES,legacy_paths=legacy_paths)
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
        fence_policy(revision,control.MODULES,legacy_paths=legacy_paths)
        old,_=r.read_library(r.LIB)
        old_sha=old.get("source_sha","")
        require(isinstance(old_sha,str) and r.SHA.fullmatch(old_sha),"registered-reader-predecessor-unverified")
        r.git("merge-base","--is-ancestor",old_sha,revision)
        old_policy=upgrade.policy(old_sha);new_policy=upgrade.policy(revision)
        installed=install_new(control,revision,expected,valid_sudoers=upgrade.valid_sudoers)
        try:
            verified_checkout(revision)
            current=fence_policy(revision,control.MODULES,legacy_paths=legacy_paths)
            with component_guards():
                replacements=[
                    reader_replacement(helper,v1,helper.LIB,helper.ENTRY,helper.SUDOERS,helper.WRAPPER,helper.RULE,revision),
                    reader_replacement(helper,v2,helper.V2_LIB,helper.V2_ENTRY,helper.V2_SUDOERS,helper.V2_WRAPPER,helper.V2_RULE,revision),
                    component_replacement(helper,revision),
                ]
                with exact_library_transition(helper,replacements):
                    require(helper.scope_verified_v2() is True,"legacy-sudo-scope-unverified")
                    result=upgrade.upgrade((r.LIB,r.WRAPPER,r.SUDOERS),old_policy,new_policy)
        except Exception:
            # Upgrade itself restores the verified predecessor if possible.
            # Remove only this new exact delegation and code, leave journal.
            if installed:
                require(control.verify_policy()==expected[4],"new-policy-rollback-unverified")
                for path in reversed(installed):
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
