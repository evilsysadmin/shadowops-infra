#!/usr/bin/python3 -I
"""Owner-only installation of the common read-only boundary, never OCI invoked.

Only exact reviewed protected-main source is used; no service, credentials,
existing publisher, sudoers file, or runtime is changed. The new specific
delegation is installed last. Existing identical partial installs are resumable.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode=True
REPO=Path("/opt/shadowops-infra")
LIB=Path("/usr/local/lib/shadowops/a1-runtime-control")
ENTRY=Path("/usr/local/sbin/shadowops-runtime-control")
SUDOERS=Path("/etc/sudoers.d/108-shadowops-runtime-control")
LOCK=Path("/var/lib/shadowops/registered-backend.lock")
SELF="host/install-a1-runtime-control.py"
WRAPPER="host/a1-runtime-control.py"
RULE="host/a1-runtime-control.sudoers"
REMOTE="https://github.com/evilsysadmin/shadowops-infra.git"
SHA=re.compile(r"[a-f0-9]{40}\Z")
ENV={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","HOME":"/root","LANG":"C.UTF-8",
     "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0",
     "GIT_ALLOW_PROTOCOL":"https"}


class Blocked(ValueError):pass


def require(ok,reason):
    if not ok:raise Blocked(reason)


def trusted(path,mode=None,*,directory=False):
    for parent in path.parents:
        item=parent.lstat()
        require(stat.S_ISDIR(item.st_mode) and item.st_uid==0 and not item.st_mode&0o022,"unsafe-parent")
    item=path.lstat()
    require(item.st_uid==0 and not item.st_mode&0o022 and
            (stat.S_ISDIR(item.st_mode) if directory else stat.S_ISREG(item.st_mode) and item.st_nlink==1) and
            (mode is None or stat.S_IMODE(item.st_mode)==mode),"unsafe-file")


def exists(path):
    return path.exists() or path.is_symlink()


def git(*args):
    r=subprocess.run(["/usr/bin/git","--no-optional-locks","-C",str(REPO),
                      "-c","core.hooksPath=/dev/null","-c","core.fsmonitor=false",
                      "-c","credential.helper=","-c","http.followRedirects=false","-c","http.sslVerify=true",
                      "-c","protocol.allow=never","-c","protocol.https.allow=always",*args],
                     env=ENV,capture_output=True,timeout=60)
    require(r.returncode==0,"trusted-git-unavailable")
    return r.stdout


def verify_head(source):
    trusted(REPO,directory=True);trusted(REPO/".git",directory=True)
    require(git("rev-parse","HEAD").strip()==source.encode() and
            not git("status","--porcelain","--untracked-files=no"),"checkout-not-exact")
    require(git("ls-remote","--exit-code",REMOTE,"refs/heads/main")==
            (source+"\trefs/heads/main\n").encode(),"main-superseded")


def verified_source(source,name):
    path=REPO/name
    trusted(path,0o644)
    record=git("ls-tree",source,"--",name)
    require(re.fullmatch(rb"100644 blob [a-f0-9]{40}\t"+re.escape(name.encode())+rb"\n",record),
            "source-not-ordinary-blob")
    data=git("show",source+":"+name)
    require(0<len(data)<=1024*1024 and path.read_bytes()==data,"source-bytes-unverified")
    return data


def load_wrapper():
    spec=importlib.util.spec_from_file_location("runtime_control",REPO/WRAPPER)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def manifest(source,wrapper,files):
    return {"schema":1,"source_sha":source,"entry_sha256":hashlib.sha256(wrapper).hexdigest(),
            "files":{name:hashlib.sha256(data).hexdigest() for name,data in sorted(files.items())}}


def atomic_file(path,data,mode):
    """No replacement or symlink following; target published by an exclusive link."""
    fd,name=tempfile.mkstemp(prefix=".runtime-control-",dir=path.parent)
    temporary=Path(name)
    try:
        with os.fdopen(fd,"wb") as stream:
            os.fchmod(stream.fileno(),mode);stream.write(data);stream.flush();os.fsync(stream.fileno())
        os.link(temporary,path,follow_symlinks=False)
        sync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)
        sync_directory(path.parent)


def sync_directory(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def same_file(path,data,mode,check):
    check(path,mode)
    require(path.read_bytes()==data,"existing-policy-different")


def same_library(library,files,check):
    check(library,0o755,directory=True)
    observed=set();directories=set()
    expected_dirs={str(p) for name in files for p in Path(name).parents if str(p)!="."}
    for path in library.rglob("*"):
        rel=str(path.relative_to(library))
        if path.is_dir() and not path.is_symlink():
            check(path,0o755,directory=True);directories.add(rel)
        else:
            require(rel in files,"existing-policy-different")
            same_file(path,files[rel],0o644,check);observed.add(rel)
    require(observed==set(files) and directories==expected_dirs,"existing-policy-incomplete")


def build_library(library,files):
    temporary=Path(tempfile.mkdtemp(prefix=".runtime-control-",dir=library.parent))
    try:
        for name,value in files.items():
            dest=temporary/name
            dest.parent.mkdir(parents=True,exist_ok=True)
            atomic_file(dest,value,0o644)
        for directory in sorted([p for p in temporary.rglob("*") if p.is_dir()],key=lambda p:-len(p.parts)):
            directory.chmod(0o755);sync_directory(directory)
        temporary.chmod(0o755);sync_directory(temporary)
        require(not exists(library),"existing-policy-different")
        os.rename(temporary,library);sync_directory(library.parent)
    finally:
        if temporary.exists():shutil.rmtree(temporary)


def sudoers_ok(data):
    with tempfile.NamedTemporaryFile(prefix="shadowops-runtime-control-",mode="wb") as stream:
        stream.write(data);stream.flush()
        return subprocess.run(["/usr/sbin/visudo","-cf",stream.name],env=ENV,capture_output=True,timeout=30).returncode==0


def scope_verified():
    def permitted(args):
        result=subprocess.run(["/usr/bin/sudo","-n","-l","-U","ocarun",str(ENTRY),*args],
                              env=ENV,capture_output=True,timeout=30)
        return result.returncode==0
    return (permitted(["observe-registered","tactics-of-matthias"]) and
            not any(permitted(args) for args in (["observe-registered","tactical-shadowops"],
                    ["observe-registered","tactics-of-matthias","extra"],["exec","id"])))


def install(paths,source,wrapper,rule,files,*,check=trusted,valid_rule=sudoers_ok,
            verify=lambda:True,scope=lambda:True):
    library,entry,sudoers=paths
    entries={**files,"manifest.json":(json.dumps(manifest(source,wrapper,files),sort_keys=True)+"\n").encode()}
    for path in paths:check(path.parent,directory=True)
    present=tuple(exists(path) for path in paths)
    require(not present[2] or all(present),"existing-delegation-incomplete")
    if present[0]:same_library(library,entries,check)
    if present[1]:same_file(entry,wrapper,0o755,check)
    if present[2]:same_file(sudoers,rule,0o440,check)
    require(valid_rule(rule),"sudoers-invalid")
    if not present[0]:build_library(library,entries)
    if not present[1]:atomic_file(entry,wrapper,0o755)
    same_library(library,entries,check);same_file(entry,wrapper,0o755,check)
    # Verify the exact installed boundary before granting any new capability.
    require(verify() is True,"installed-boundary-unverified")
    if not present[2]:atomic_file(sudoers,rule,0o440)
    try:
        same_file(sudoers,rule,0o440,check)
        require(scope() is True,"actual-sudo-scope-unverified")
    except Exception:
        if not present[2]:
            # Remove only the exact newly installed delegation; never edit
            # any other pre-existing policy. Valid code remains resumable.
            same_file(sudoers,rule,0o440,check)
            sudoers.unlink();sync_directory(sudoers.parent)
        raise
    return "already-installed" if all(present) else "installed"


@contextmanager
def locked():
    trusted(LOCK,0o600)
    fd=os.open(LOCK,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:os.close(fd)


def main(argv):
    require(os.geteuid()==0 and os.uname().machine=="aarch64" and len(argv)==1 and
            SHA.fullmatch(argv[0]),"invalid-owner-bootstrap")
    os.umask(0o077)
    source=argv[0]
    with locked():
        verify_head(source)
        verified_source(source,SELF)
        wrapper=verified_source(source,WRAPPER);rule=verified_source(source,RULE)
        module=load_wrapper()
        files={name:verified_source(source,name) for name in module.FILES}
        verify_head(source)
        expected=module.fingerprint(manifest(source,wrapper,files),module.contract_for(REPO))
        status=install((LIB,ENTRY,SUDOERS),source,wrapper,rule,files,
                       verify=lambda:module.verify_policy()==(source,expected),scope=scope_verified)
    print("SHADOWOPS_RUNTIME_CONTROL_INSTALLED status="+status+" policy_sha="+source+
          " policy_digest="+expected+" scope=read-only-tactics-predecessor")


if __name__=="__main__":
    try:main(sys.argv[1:])
    except Exception:
        print("SHADOWOPS_RUNTIME_CONTROL_INSTALL_BLOCKED inspect-dedicated-state-before-retry",file=sys.stderr)
        raise SystemExit(1) from None
