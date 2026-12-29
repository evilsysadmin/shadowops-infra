#!/usr/bin/python3 -I
"""REVIEW-ONLY candidate: fixed registered staging policy maintenance entry.

Requires separate owner-authorized installation, independent environment
protection, and generation-aware registered wrapper. No arbitrary commands,
paths, downloads, credentials, Docker/Podman, backups, or game mutations.
"""
from __future__ import annotations
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

sys.dont_write_bytecode=True
LIB=Path("/usr/local/lib/shadowops/registered-release")
MAINT=Path("/usr/local/lib/shadowops/registered-root-policy-maintenance")
WRAPPER=Path("/usr/local/sbin/shadowops-registered-release")
SUDOERS=Path("/etc/sudoers.d/111-shadowops-registered-release")
STATE=Path("/var/lib/shadowops/a1-components/registered-release-gate")
GUARD=Path("/var/lib/shadowops/registered-backend.lock")
MAINT_STATE=Path("/var/lib/shadowops/a1-components/registered-root-policy-maintenance")
SHA=re.compile(r"[a-f0-9]{40}\Z")
HASH=re.compile(r"[a-f0-9]{64}\Z")
MODULES={"a1_registered_policy_transition.py","a1_registered_policy_package.py"}
LANES={"chronicles-api","registered-tactics","registered-tactical","identity","chess"}


def require(ok,reason="root-policy-control-unverified"):
    if not ok:raise ValueError(reason)


def parse(args):
    require(isinstance(args,(list,tuple)) and 2<=len(args)<=4 and all(isinstance(a,str) for a in args),"bad-root-policy-command")
    if args[0] in ("status","recover"):require(len(args)==2 and HASH.fullmatch(args[1]),"bad-root-policy-command")
    else:require(args[0]=="apply" and len(args)==4 and SHA.fullmatch(args[1]) and HASH.fullmatch(args[2])
                 and HASH.fullmatch(args[3]) and args[2]!=args[3],"bad-root-policy-command")
    return tuple(args)


def trusted(path,mode,*,directory=False):
    for parent in path.parents:
        info=parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,"untrusted-root-policy-parent")
    info=path.lstat()
    require(info.st_uid==0 and stat.S_IMODE(info.st_mode)==mode and
            (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink==1),"untrusted-root-policy-file")


def load_maintenance():
    """Immutable installed verifier closure; never imported from live LIB."""
    import hashlib
    trusted(MAINT,0o755,directory=True)
    require({p.name for p in MAINT.iterdir()}==MODULES|{"manifest.json"},"maintenance-closure-drift")
    marker=MAINT/"manifest.json";trusted(marker,0o644)
    raw=marker.read_bytes();require(0<len(raw)<=4096,"maintenance-manifest-size")
    info=json.loads(raw);require(isinstance(info,dict) and set(info)==MODULES,"maintenance-manifest-invalid")
    for name in MODULES:
        path=MAINT/name;trusted(path,0o644)
        require(isinstance(info[name],str) and HASH.fullmatch(info[name]) and
                hashlib.sha256(path.read_bytes()).hexdigest()==info[name],"maintenance-module-drift")
    sys.path.insert(0,str(MAINT))
    import a1_registered_policy_transition as transition
    import a1_registered_policy_package as package
    return transition,package


@contextmanager
def exclusive_existing(path):
    # Fixed existing root-owned release locks; no arbitrary caller path.
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        trusted(path,0o600)
        info=os.fstat(fd)
        require(info.st_uid==0 and info.st_nlink==1 and stat.S_ISREG(info.st_mode)
                and stat.S_IMODE(info.st_mode)==0o600,"existing-guard-invalid")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:os.close(fd)


def idle(transition):
    journal=STATE/"release-gate.json";trusted(journal,0o400)
    data=journal.read_bytes();require(0<len(data)<=32768,"registered-journal-size")
    row=json.loads(data,object_pairs_hook=transition.pairs)
    # No mutation or reconstruction of unknown journal state.
    require(isinstance(row,dict) and set(row)=={"schema","active","terminal"} and type(row["schema"]) is int and
            row["schema"]==1 and isinstance(row["terminal"],dict) and set(row["terminal"])==LANES,
            "registered-journal-invalid")
    require(all(v is None or isinstance(v,dict) and set(v)=={"transaction","outcome"} and
                v["outcome"] in ("committed","rolled-back") for v in row["terminal"].values()),"registered-terminal-invalid")
    return row["active"] is None


def run(args,transition,package):
    action,*parts=parse(args)
    trusted(LIB.parent,0o755,directory=True);trusted(STATE,0o700,directory=True)
    trusted(MAINT_STATE,0o700,directory=True);trusted(WRAPPER,0o755);trusted(SUDOERS,0o440)
    new=parts[-1];stage=LIB.parent/(".registered-release-generation-"+new);intent=MAINT_STATE/(new+".json")
    lock=STATE/"policy-generation.lock"
    if action=="status":
        # Read-only recovery observation; no implicitly repeated switch.
        with transition.generation_guard(lock,0,exclusive=False),exclusive_existing(STATE/"lock"),exclusive_existing(GUARD):
            previous=transition.read_generation(LIB,0)
            if not intent.exists() and not intent.is_symlink():
                staged=stage.exists() or stage.is_symlink()
                if staged:
                    require(transition.digest(transition.read_generation(stage,0)["manifest.json"])==new,"unrecorded-generation-stage")
                return {"status":"candidate-staged" if staged else "not-started",
                        "installed_manifest_sha256":transition.digest(previous["manifest.json"])}
            return {"status":transition.recovery_state(LIB,stage,intent,0),
                    "installed_manifest_sha256":transition.digest(previous["manifest.json"])}
    if action=="recover":
        # Only root-created, previously admitted pending intent may be
        # recovered. Always roll back; a committed policy cannot be reverted
        # with this command. No signature or source fetch can promote here.
        with transition.generation_guard(lock,0,exclusive=True),exclusive_existing(STATE/"lock"),exclusive_existing(GUARD):
            result=transition.recover_prepared(LIB,stage,intent,0,idle=lambda:idle(transition))
            previous=transition.read_generation(LIB,0)
            return {"status":result,"installed_manifest_sha256":transition.digest(previous["manifest.json"])}
    source,old,new=parts
    # Expensive public read/signature checks before entering the narrow lease.
    # A second exact previous generation and source/review fence occur inside.
    previous=transition.read_generation(LIB,0)
    candidate=package.generation(source)
    transition.admit(previous,candidate,old_manifest_digest=old,new_manifest_digest=new,source=source,
                     verify_bundle=package.admitted,approved=True,wrapper=WRAPPER.read_bytes(),sudoers=SUDOERS.read_bytes())
    def fence():return package.source_fence(source) and package.owner_review_policy()
    with transition.generation_guard(lock,0,exclusive=True),exclusive_existing(STATE/"lock"),exclusive_existing(GUARD):
        require(idle(transition) and fence() and transition.read_generation(LIB,0)==previous,"policy-predecessor-changed")
        require(not intent.exists() and not intent.is_symlink(),"policy-recovery-required")
        # Bound local retained policy history, not game backups. No deletion.
        require(len(list(MAINT_STATE.iterdir()))<16,"policy-history-capacity")
        if stage.exists() or stage.is_symlink():
            require(transition.read_generation(stage,0)==candidate,"staged-candidate-drift")
        else:
            # Rename only after every staged byte is complete and fsynced.
            # A crash while writing scratch leaves live untouched and no named
            # candidate; a completed candidate can be reused with same proof.
            with tempfile.TemporaryDirectory(prefix=".registered-policy-scratch-",dir=LIB.parent) as temp:
                scratch=Path(temp)/"generation"
                transition.write_generation(scratch,candidate,0)
                require(not stage.exists() and not stage.is_symlink(),"unexpected-candidate-stage")
                os.rename(scratch,stage);transition.fsync_dir(LIB.parent)
        def verify():
            return (transition.read_generation(LIB,0)==candidate and
                    transition.digest(WRAPPER.read_bytes())==transition.tree(candidate)["wrapper_sha256"] and
                    transition.digest(SUDOERS.read_bytes())==transition.tree(candidate)["sudoers_sha256"] and idle(transition))
        result=transition.transition(LIB,stage,intent,0,previous=previous,candidate=candidate,old_digest=old,new_digest=new,
                                     idle=lambda:idle(transition),fence=fence,verify=verify)
        return {"status":result,"installed_manifest_sha256":new}


def main(argv):
    require(os.geteuid()==0 and os.uname().machine=="aarch64","root-arm64-required")
    args=parse(argv)
    transition,package=load_maintenance()
    result=run(args,transition,package)
    print("REGISTERED_ROOT_POLICY "+json.dumps(result,sort_keys=True,separators=(",",":")))


if __name__=="__main__":
    try:main(sys.argv[1:])
    except Exception:
        print("REGISTERED_ROOT_POLICY_BLOCKED inspect-durable-state-before-retry",file=sys.stderr)
        raise SystemExit(1) from None
