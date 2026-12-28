#!/usr/bin/python3 -I
"""One owner-reviewed bootstrap for common A1 staging component data.

No Docker, credentials, database, production, service deployment or existing
operator replacement. Installs only a bounded staging-only publication entry;
the data timer is the only activation.
"""
from __future__ import annotations

import importlib.util
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

REPO=Path("/opt/shadowops-infra")
LIB=Path("/usr/local/lib/shadowops/a1-component-control")
STATE=Path("/var/lib/shadowops/a1-components")
STATUS=Path("/var/lib/shadowops/a1-components-status")
LOCK=Path("/var/lib/shadowops/a1-component-bootstrap.lock")
SERVICE=Path("/etc/systemd/system/shadowops-a1-components.service")
TIMER=Path("/etc/systemd/system/shadowops-a1-components.timer")
ENTRY=Path("/usr/local/sbin/shadowops-staging-component-deploy")
RULE=Path("/etc/sudoers.d/109-shadowops-staging-component-deploy")
ENTRY_SOURCE="host/a1-staging-component-deploy.py"
RULE_SOURCE="host/a1-staging-component-deploy.sudoers"
SELF="host/install-a1-component-control.py"
COMMON="host/install-a1-runtime-control.py"
FILES={"a1_component_consumer.py":"scripts/a1_component_consumer.py",
       "a1_component_package.py":"scripts/a1_component_package.py"}
UNITS={SERVICE:"host/a1-component-control.service",TIMER:"host/a1-component-control.timer"}
SOURCES={SELF,COMMON,ENTRY_SOURCE,RULE_SOURCE,*FILES.values(),*UNITS.values()}
SHA=re.compile(r"[a-f0-9]{40}\Z")
sys.dont_write_bytecode=True


class Blocked(ValueError): pass


def require(ok,reason):
    if not ok: raise Blocked(reason)


def load_helper(sha):
    # The entry point itself is owner-selected from a reviewed checkout.
    # Refuse non-root or writable/symbolic source ancestors before import.
    for path in (REPO/COMMON,*(REPO/COMMON).parents):
        info=path.lstat()
        require(info.st_uid==0 and not info.st_mode&0o022 and not path.is_symlink(),
                "unsafe-bootstrap-source")
    env={"PATH":"/usr/bin:/bin","HOME":"/root","LANG":"C.UTF-8",
         "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0"}
    def git(*args):
        r=subprocess.run(["/usr/bin/git","-C",str(REPO),"-c","core.hooksPath=/dev/null",
                          "-c","core.fsmonitor=false",*args],env=env,capture_output=True,timeout=30)
        require(r.returncode==0,"bootstrap-source-unverified")
        return r.stdout
    require(git("rev-parse","HEAD").strip()==sha.encode() and
            git("show",sha+":"+COMMON)==(REPO/COMMON).read_bytes() and
            git("show",sha+":"+SELF)==(REPO/SELF).read_bytes(),"bootstrap-source-unverified")
    spec=importlib.util.spec_from_file_location("common_bootstrap",REPO/COMMON)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def approved(helper,sha):
    """Retain exact review even if an unrelated main merge happened later."""
    helper.trusted(REPO,directory=True);helper.trusted(REPO/".git",directory=True)
    require(helper.git("rev-parse","HEAD").strip()==sha.encode() and
            not helper.git("status","--porcelain","--untracked-files=no"),"checkout-not-exact")
    line=helper.git("ls-remote","--exit-code",helper.REMOTE,"refs/heads/main")
    match=re.fullmatch(rb"([a-f0-9]{40})\trefs/heads/main\n",line)
    require(match is not None,"protected-main-unverified")
    head=match.group(1).decode()
    helper.git("merge-base","--is-ancestor",sha,head)
    files={}
    for source in SOURCES:
        data=helper.verified_source(sha,source)
        require(helper.git("show",head+":"+source)==data,"bootstrap-source-superseded")
        files[source]=data
    return files


def ensure_directory(path,mode,helper):
    helper.trusted(path.parent,directory=True)
    if not helper.exists(path):
        with tempfile.TemporaryDirectory(prefix=".component-dir-",dir=path.parent) as tmp:
            candidate=Path(tmp)/"directory"
            candidate.mkdir(mode=0o700)
            candidate.chmod(mode)
            helper.sync_directory(candidate)
            require(not helper.exists(path),"bootstrap-directory-raced")
            os.rename(candidate,path)
            helper.sync_directory(path.parent)
    helper.trusted(path,mode,directory=True)


def publish_file(path,data,helper,mode=0o644):
    if helper.exists(path):
        helper.same_file(path,data,mode,helper.trusted)
    else:
        # Owner-controlled root path; exclusive creation, no replacement of
        # any pre-existing unit. The timer is enabled only after validation.
        fd,name=tempfile.mkstemp(prefix=".component-unit-",dir=path.parent)
        tmp=Path(name)
        try:
            with os.fdopen(fd,"wb") as stream:
                os.fchmod(stream.fileno(),mode)
                stream.write(data);stream.flush();os.fsync(stream.fileno())
            require(not helper.exists(path),"bootstrap-unit-raced")
            os.rename(tmp,path)
            helper.sync_directory(path.parent)
        finally:
            tmp.unlink(missing_ok=True)
            helper.sync_directory(path.parent)
    helper.same_file(path,data,mode,helper.trusted)


def command(*args):
    run=subprocess.run(args,env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"C.UTF-8"},
                       capture_output=True,timeout=60)
    require(run.returncode==0,"systemd-operation-failed")


@contextmanager
def locked(helper):
    helper.trusted(LOCK.parent,directory=True)
    fd=os.open(LOCK,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        helper.trusted(LOCK,0o600)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def install(sha,helper):
    files=approved(helper,sha)
    helper.trusted(Path("/usr/bin/gh"),directory=False)
    library={name:files[source] for name,source in FILES.items()}
    for path in (LIB.parent,STATE.parent,STATUS.parent,SERVICE.parent,ENTRY.parent,RULE.parent):
        helper.trusted(path,directory=True)
    # Reuse the common existing immutable library bootstrap.
    if not helper.exists(LIB):
        helper.build_library(LIB,library)
    helper.same_library(LIB,library,helper.trusted)
    ensure_directory(STATE,0o700,helper)
    ensure_directory(STATE/"chronicles-api-wrapper",0o700,helper)
    ensure_directory(STATUS,0o755,helper)
    with tempfile.TemporaryDirectory(prefix="a1-component-units-") as temp:
        for path,source in UNITS.items():
            (Path(temp)/path.name).write_bytes(files[source])
        command("/usr/bin/systemd-analyze","verify",str(Path(temp)/SERVICE.name),
                str(Path(temp)/TIMER.name))
    # No other service touched. Exact source check again before timer enable.
    for path,source in UNITS.items():
        publish_file(path,files[source],helper)
    publish_file(ENTRY,files[ENTRY_SOURCE],helper,0o755)
    require(helper.sudoers_ok(files[RULE_SOURCE]),"sudoers-invalid")
    require(approved(helper,sha)==files,"bootstrap-source-changed")
    # New delegation last, never replace pre-existing policy. If installed
    # authority exceeds the reviewed argument grammar, remove only our rule.
    fresh=not helper.exists(RULE)
    publish_file(RULE,files[RULE_SOURCE],helper,0o440)
    def permitted(parts):
        r=subprocess.run(["/usr/bin/sudo","-n","-l","-U","ocarun",str(ENTRY),*parts],
                         env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},
                         capture_output=True,timeout=30)
        return r.returncode==0
    sample=["chronicles-api-wrapper","sha256:"+"a"*64,"sha256:"+"b"*64,
            "ocid1.vault.oc1.eu-frankfurt-1.example"]
    try:
        require(permitted(sample) and not any(permitted(args) for args in
                ([],["id"],sample+["production"],["/bin/sh",*sample[1:]],sample[:-1])),
                "actual-sudo-scope-unverified")
    except Exception:
        if fresh:
            helper.same_file(RULE,files[RULE_SOURCE],0o440,helper.trusted)
            RULE.unlink();helper.sync_directory(RULE.parent)
        raise
    command("/usr/bin/systemctl","daemon-reload")
    command("/usr/bin/systemctl","enable","--now",TIMER.name)
    command("/usr/bin/systemctl","is-active","--quiet",TIMER.name)
    print("A1_COMPONENT_CONTROL_INSTALLED source_sha="+sha+" scope=staging-component-data-and-bounded-deploy-entry")


def main(argv):
    require(os.geteuid()==0 and os.uname().machine in {"aarch64","arm64"}
            and len(argv)==1 and SHA.fullmatch(argv[0]),"invalid-owner-bootstrap")
    os.umask(0o077)
    helper=load_helper(argv[0])
    with locked(helper):
        install(argv[0],helper)


if __name__=="__main__":
    try: main(sys.argv[1:])
    except Exception:
        print("A1_COMPONENT_CONTROL_INSTALL_BLOCKED inspect-dedicated-state-before-retry",file=sys.stderr)
        raise SystemExit(1) from None
