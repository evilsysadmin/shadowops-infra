#!/usr/bin/python3 -I
"""One-time OWNER-operated staging root maintenance bridge (candidate).

Not delegated. No service/provider/data/backup/credential writes. It replaces
only the exact previous registered release wrapper and code generation, then
installs a separate fixed, independently reviewed maintenance entry. Old code
is preserved. A suspended old entry fails closed during the brief bridge.
"""
from __future__ import annotations
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
REPO=HERE.parent
OLD="f86d238a4818357de6179ca162a99fa79ec8c08c"
OLD_WRAPPER="a1f98fe0cd41c2dd6a4d6cd215d1eda7c6b403a8573060713c9675c8c5710eb6"
OLD_RULE="34917f50afaeffb2c2ecd7f38f8053d38f263fc52a57d9fbe93cf4e00669f557"
ENTRY=Path("/usr/local/sbin/shadowops-registered-root-policy")
RULE=Path("/etc/sudoers.d/112-shadowops-registered-root-policy")
SELF="host/install-a1-registered-root-policy-control.py"
MAINT_ENTRY="host/a1-registered-root-policy-control.py"
MAINT_RULE="host/a1-registered-root-policy-control.sudoers"
SUPPORT=("scripts/a1_registered_policy_transition.py","scripts/a1_registered_policy_package.py")
HELPER="host/repair-registered-backend-snapshot.py"
UPGRADE="host/upgrade-registered-backend.py"
CONTROL="host/a1-registered-release-control.py"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root","LANG":"C.UTF-8"}


def require(ok,reason):
    if not ok:raise ValueError(reason)


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def parse(args):
    require(len(args)==3 and args[0] in ("plan","install","rollback") and re.fullmatch(r"[a-f0-9]{40}",args[1]) and
            re.fullmatch(r"[a-f0-9]{64}",args[2]),"invalid-bridge-request")
    return tuple(args)


def write(path,raw,mode,transition,*,replace=False):
    require(replace or not path.exists() and not path.is_symlink(),"bridge-target-exists")
    fd,name=tempfile.mkstemp(prefix=".registered-bridge-",dir=path.parent)
    temp=Path(name)
    try:
        with os.fdopen(fd,"wb") as stream:
            os.fchmod(stream.fileno(),mode);stream.write(raw);stream.flush();os.fsync(stream.fileno())
        os.replace(temp,path);transition.fsync_dir(path.parent)
    finally:temp.unlink(missing_ok=True)


def absent(path):return not path.exists() and not path.is_symlink()

def check_bytes(path,raw,mode,transition):
    transition.trusted(path,0,mode);require(path.read_bytes()==raw,"bridge-file-drift")


def quiet(wrapper):
    # The old executable has first been removed from the admitted fixed path.
    # Never stop/kill a process. Detect already-started sudo/python invocations
    # without logging command lines; the owner must retry in a quiet window.
    target=os.fsencode(wrapper)
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():continue
        try:
            args=(proc/"cmdline").read_bytes().split(b"\0")
        except FileNotFoundError:continue
        except PermissionError:raise ValueError("bridge-process-observation-unverified") from None
        if target in args:return False
    return True


def main(argv):
    action,source,expected=parse(argv)
    require(os.geteuid()==0 and os.uname().machine=="aarch64" and sys.version_info[:2]==(3,12) and
            REPO==Path("/opt/shadowops-infra"),"owner-root-arm64-checkout-required")
    # Trust checkout parents and exact files before importing any helper.
    for path in (REPO,*REPO.parents,REPO/".git",HERE,REPO/"scripts"):
        info=path.lstat();require(path.is_dir() and not path.is_symlink() and info.st_uid==0 and not info.st_mode&0o022,"bridge-checkout-untrusted")
    for name in (SELF,MAINT_ENTRY,MAINT_RULE,HELPER,UPGRADE,CONTROL,*SUPPORT):
        path=REPO/name;info=path.lstat();require(path.is_file() and not path.is_symlink() and info.st_uid==0 and not info.st_mode&0o022 and info.st_nlink==1,"bridge-source-untrusted")
    r=load("bridge_git",REPO/HELPER)
    require(r.git("rev-parse","HEAD").decode().strip()==source and not r.git("status","--porcelain","--untracked-files=no"),"bridge-checkout-drift")
    c=load("bridge_control",REPO/MAINT_ENTRY)
    # The separate immutable library must be identical to its reviewed source.
    sys.path.insert(0,str(REPO/"scripts"))
    import a1_registered_policy_transition as p
    import a1_registered_policy_package as pkg
    paths=pkg.SOURCE_PATHS|{SELF,MAINT_ENTRY,MAINT_RULE,HELPER,UPGRADE,*SUPPORT}
    for name in paths:r.trusted(REPO/name,0o644);require((REPO/name).read_bytes()==r.blob(source,name),"bridge-source-drift")
    def fence():
        row=r.git("ls-remote","--exit-code",r.REMOTE,"refs/heads/main")
        match=re.fullmatch(rb"([a-f0-9]{40})\trefs/heads/main\n",row);require(match is not None,"bridge-main-unverified")
        head=match.group(1).decode()
        if head!=source:
            r.git("fetch","--no-tags","--no-recurse-submodules",r.REMOTE,"refs/heads/main")
            require(r.git("rev-parse","FETCH_HEAD").decode().strip()==head,"bridge-main-changed")
        r.git("merge-base","--is-ancestor",source,head)
        require(all(r.blob(source,name)==r.blob(head,name) for name in paths),"bridge-source-superseded")
        require(r.git("ls-remote","--exit-code",r.REMOTE,"refs/heads/main")==row,"bridge-main-changed")
        return True
    previous=pkg.generation(OLD,lambda sha,name:r.blob(sha,name));candidate=pkg.generation(source,lambda sha,name:r.blob(sha,name))
    old=p.tree(previous);new=p.tree(candidate)
    old_wrapper=r.blob(OLD,CONTROL);new_wrapper=r.blob(source,CONTROL);old_rule=r.blob(OLD,pkg.BOUNDARY_PATHS["sudoers_sha256"])
    require(old["wrapper_sha256"]==OLD_WRAPPER and old["sudoers_sha256"]==OLD_RULE and
            new["sudoers_sha256"]==OLD_RULE and previous[p.LOCKFILE]==candidate[p.LOCKFILE] and
            p.digest(candidate["manifest.json"])==expected,"bridge-exact-generation-unverified")
    entry_raw=r.blob(source,MAINT_ENTRY);rule_raw=r.blob(source,MAINT_RULE)
    helpers={Path(name).name:r.blob(source,name) for name in SUPPORT}
    helpers["manifest.json"]=(json.dumps({n:p.digest(v) for n,v in helpers.items()},sort_keys=True)+"\n").encode()
    u=load("bridge_sudoers",REPO/UPGRADE);require(u.valid_sudoers(rule_raw),"bridge-sudoers-invalid")
    bridge_transaction(action,source,expected,p,c,previous,candidate,old_wrapper,new_wrapper,old_rule,
                       entry_raw,rule_raw,helpers,entry=ENTRY,rule=RULE,fence=fence,
                       observe_quiet=quiet,pause=lambda:time.sleep(1),
                       verify_sudoers=lambda:subprocess.run(["/usr/sbin/visudo","-c"],env=ENV,capture_output=True,timeout=30).returncode==0)


def bridge_transaction(action,source,expected,p,c,previous,candidate,old_wrapper,new_wrapper,old_rule,
                       entry_raw,rule_raw,helpers,*,entry,rule,fence,observe_quiet,pause,verify_sudoers):
    """Fixed-path transaction after owner/checkout/generation admission in main.
    Its internal parameters also allow the hosted disposable root fixture.
    No CLI argument controls paths or verification callbacks.
    """
    check_bytes(c.SUDOERS,old_rule,0o440,p)
    wrapper=c.WRAPPER;library=c.LIB;state=c.MAINT_STATE;maint=c.MAINT
    stage=library.parent/(".registered-release-bridge-"+expected)
    suspended=wrapper.parent/(".shadowops-registered-release-bridge-"+expected)
    def generation(which):return p.read_generation(library,0)==which
    def no_maint():return all(absent(path) for path in (maint,entry,rule,state,stage,suspended))
    def markers():
        return {"previous_manifest_sha256":p.digest(previous["manifest.json"]),"candidate_manifest_sha256":expected,"source_sha":source}
    if action=="plan":
        require(fence() and generation(previous) and no_maint() and observe_quiet(wrapper) and c.idle(p),"bridge-predecessor-not-ready")
        check_bytes(wrapper,old_wrapper,0o755,p);print("REGISTERED_ROOT_POLICY_BRIDGE_PLAN "+json.dumps(markers(),sort_keys=True));return
    # Explicit human root action, not an available sudo command. No writes
    # to the release journal, game databases, containers, or cloud providers.
    c.trusted(c.STATE,0o700,directory=True);c.trusted(library.parent,0o755,directory=True)
    c.trusted(wrapper.parent,0o755,directory=True);c.trusted(entry.parent,0o755,directory=True);c.trusted(rule.parent,0o755,directory=True)
    def undo():
        # Validate all live/recovery boundaries before subtracting delegation.
        # A later maintenance generation must never be damaged by bridge rollback.
        require({item.name for item in state.iterdir()}=={"bridge.json"},"bridge-later-maintenance")
        installed=p.read_generation(library,0)
        require(installed in (previous,candidate),"bridge-unknown-generation")
        if not absent(rule):check_bytes(rule,rule_raw,0o440,p)
        raw=None
        if not absent(wrapper):
            p.trusted(wrapper,0,0o755);raw=wrapper.read_bytes()
            require(raw in (old_wrapper,new_wrapper),"bridge-unknown-wrapper")
        if installed==candidate:
            require(raw in (None,new_wrapper) and p.read_generation(stage,0)==previous,"bridge-previous-generation-missing")
        if raw!=old_wrapper:check_bytes(suspended,old_wrapper,0o755,p)
        if not absent(rule):rule.unlink();p.fsync_dir(rule.parent)
        if raw==new_wrapper:wrapper.unlink();p.fsync_dir(wrapper.parent)
        if installed==candidate:
            require(observe_quiet(wrapper),"bridge-existing-invocation")
            p.exchange(library,stage)
        require(generation(previous),"bridge-predecessor-recovery-unverified")
        if absent(wrapper):
            os.rename(suspended,wrapper);p.fsync_dir(wrapper.parent)
        else:check_bytes(wrapper,old_wrapper,0o755,p)
        # Retain exact recovery material and new immutable helper out of sudo.
        return {**markers(),"status":"rolled-back"}
    with p.generation_guard(c.STATE/"policy-generation.lock",0,exclusive=True),c.exclusive_existing(c.STATE/"lock"),c.exclusive_existing(c.GUARD):
        require(c.idle(p),"bridge-journal-active")
        if action=="rollback":
            require(not absent(state),"bridge-recovery-state-absent");c.trusted(state,0o700,directory=True)
            check_bytes(state/"bridge.json",(json.dumps(markers(),sort_keys=True)+"\n").encode(),0o600,p)
            print("REGISTERED_ROOT_POLICY_BRIDGE "+json.dumps(undo(),sort_keys=True));return
        require(fence() and generation(previous) and no_maint() and observe_quiet(wrapper),"bridge-predecessor-not-ready")
        check_bytes(wrapper,old_wrapper,0o755,p)
        # Prepare exact next policy and durable owner-only rollback evidence.
        state.mkdir(mode=0o700);p.fsync_dir(state.parent)
        write(state/"bridge.json",(json.dumps(markers(),sort_keys=True)+"\n").encode(),0o600,p)
        p.write_generation(stage,candidate,0)
        maint.mkdir(mode=0o755);maint.chmod(0o755)
        for name,raw in helpers.items():write(maint/name,raw,0o644,p)
        p.fsync_dir(maint.parent);write(entry,entry_raw,0o755,p)
        # Remove the old entrypoint before any generation exchange. Already
        # started commands are observed, never killed; no new old invocation
        # can enter by the fixed sudo path while it is suspended.
        os.rename(wrapper,suspended);p.fsync_dir(wrapper.parent)
        try:
            require(observe_quiet(wrapper),"bridge-existing-invocation");pause()
            require(observe_quiet(wrapper) and fence() and c.idle(p),"bridge-predecessor-contested")
            p.exchange(library,stage)
            require(generation(candidate) and p.read_generation(stage,0)==previous,"bridge-exchange-unverified")
            write(wrapper,new_wrapper,0o755,p)
            check_bytes(wrapper,new_wrapper,0o755,p);require(c.idle(p),"bridge-journal-contested")
            # Exact narrow delegation last. No route accepts arbitrary code.
            require(fence(),"bridge-source-superseded");write(rule,rule_raw,0o440,p)
            require(verify_sudoers(),"bridge-sudoers-unverified")
        except Exception:
            undo();raise
        print("REGISTERED_ROOT_POLICY_BRIDGE "+json.dumps({**markers(),"status":"installed"},sort_keys=True))

if __name__=="__main__":
    try:main(sys.argv[1:])
    except Exception:
        print("REGISTERED_ROOT_POLICY_BRIDGE_BLOCKED inspect-owner-recovery-before-retry",file=sys.stderr)
        raise SystemExit(1) from None
