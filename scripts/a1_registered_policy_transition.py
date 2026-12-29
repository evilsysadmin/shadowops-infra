"""Offline candidate for exact registered-root policy generation maintenance.

No CLI, provider access, sudo delegation or installed entrypoint. A future
owner-installed launcher must verify a separate human-reviewed signed bundle
and fixed root paths before invoking this primitive. Reuse the current
registered release guard; never change the workload, journal or backup state.
"""
import ctypes
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

SHA=re.compile(r"[a-f0-9]{40}\Z")
HASH=re.compile(r"[a-f0-9]{64}\Z")
LOCKFILE="a1-registered-runtime-requirements.txt"
MODULES=frozenset({
    "a1_component_consumer.py","a1_component_manifest.py","a1_component_package.py",
    "a1_registered_auth_evidence.py","a1_registered_backup.py","a1_registered_backup_bundle.py",
    "a1_registered_backup_host.py","a1_registered_backup_operation.py","a1_registered_backup_remote.py",
    "a1_registered_backup_restore.py","a1_registered_budget.py","a1_registered_operator.py",
    "a1_registered_release_adapter.py","a1_registered_release_data.py","a1_release_gate.py",
    "github_evidence_retry.py","project_onboarding.py","project_pages_inventory.py",
    "project_pages_provision.py","project_registered_backend.py","project_registered_backend_first.py",
    "project_registered_backend_host_admission.py","project_registered_backend_host_custody.py",
    "project_registered_backend_host_plan.py","project_registered_backend_snapshot.py",
    "project_release_admission.py","project_staging_protection.py","shared_a1_host_guard.py",
})
NAMES=MODULES|{"manifest.json",LOCKFILE}
BOUNDARY=("wrapper_sha256","sudoers_sha256","dependency_sha256")
MAX_FILE=512*1024

class Blocked(ValueError): pass
def require(ok,reason="registered-policy-transition-blocked"):
    if not ok:raise Blocked(reason)
def digest(raw):return hashlib.sha256(raw).hexdigest()
def pairs(values):
    out={}
    for k,v in values:
        require(k not in out,"duplicate-manifest-key");out[k]=v
    return out
def manifest(raw):
    require(isinstance(raw,bytes) and 0<len(raw)<=16384,"manifest-size")
    value=json.loads(raw,object_pairs_hook=pairs)
    require(isinstance(value,dict) and set(value)=={"source_sha","files",*BOUNDARY}
            and isinstance(value["source_sha"],str) and SHA.fullmatch(value["source_sha"])
            and isinstance(value["files"],dict) and set(value["files"])==MODULES
            and all(isinstance(h,str) and HASH.fullmatch(h) for h in value["files"].values())
            and all(isinstance(value[k],str) and HASH.fullmatch(value[k]) for k in BOUNDARY),"manifest-schema")
    return value

def tree(files):
    require(isinstance(files,dict) and set(files)==NAMES and
            all(isinstance(v,bytes) and 0<len(v)<=MAX_FILE for v in files.values()),"generation-shape")
    m=manifest(files["manifest.json"])
    require(all(digest(files[n])==m["files"][n] for n in MODULES)
            and digest(files[LOCKFILE])==m["dependency_sha256"],"generation-digest")
    return m

def authorization(old,new,old_digest,new_digest):
    row={"schema":1,"environment":"staging","component":"a1-registered-release",
         "previous_source_sha":old["source_sha"],"source_sha":new["source_sha"],
         "previous_manifest_sha256":old_digest,"candidate_manifest_sha256":new_digest}
    return json.dumps(row,sort_keys=True,separators=(",",":")).encode()


def admit(previous,candidate,*,old_manifest_digest,new_manifest_digest,source,
          verify_bundle,approved,wrapper,sudoers):
    """Callers must supply the actual trusted installed bytes and a reviewed
    signer verifier. No arbitrary command or source fetch happens here.
    """
    old,new=tree(previous),tree(candidate)
    require(approved is True and isinstance(source,str) and SHA.fullmatch(source)
            and new["source_sha"]==source and old["source_sha"]!=source
            and digest(previous["manifest.json"])==old_manifest_digest
            and digest(candidate["manifest.json"])==new_manifest_digest,"generation-admission")
    require(all(old[k]==new[k] for k in BOUNDARY)
            and digest(wrapper)==old["wrapper_sha256"] and digest(sudoers)==old["sudoers_sha256"]
            and previous[LOCKFILE]==candidate[LOCKFILE],"privileged-boundary-changed")
    signed=authorization(old,new,old_manifest_digest,new_manifest_digest)
    require(verify_bundle(signed,source,digest(signed)) is True,"signed-generation-unverified")
    return old_manifest_digest,new_manifest_digest

def trusted(path,uid,mode,directory=False):
    st=path.lstat()
    require(st.st_uid==uid and stat.S_IMODE(st.st_mode)==mode and
            (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink==1),
            "unsafe-generation-path")

@contextmanager
def generation_guard(path,uid,*,exclusive):
    """Fixed lease also held shared by the independent root entrypoint.

    This is outside the release journal lock so no import crosses a swap.
    Caller must take it before the existing journal and host guards.
    """
    trusted(path.parent,uid,0o700,True)
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        trusted(path,uid,0o600)
        info=os.fstat(fd)
        require(info.st_uid==uid and info.st_nlink==1 and stat.S_ISREG(info.st_mode)
                and stat.S_IMODE(info.st_mode)==0o600,"unsafe-generation-lock")
        fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        yield
    finally:os.close(fd)


def read_generation(path,uid):
    trusted(path,uid,0o755,True)
    require({p.name for p in path.iterdir()}==NAMES,"generation-members")
    out={}
    for name in sorted(NAMES):
        p=path/name
        trusted(p,uid,0o644)
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            require(st.st_uid==uid and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and
                    stat.S_IMODE(st.st_mode)==0o644,"unsafe-open-generation-file")
            raw=f.read(MAX_FILE+1)
        require(len(raw)<=MAX_FILE,"generation-file-size")
        out[name]=raw
    tree(out)
    return out

def fsync_dir(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)

def write_generation(path,files,uid):
    tree(files);require(not path.exists() and not path.is_symlink(),"existing-generation")
    path.mkdir(mode=0o755);path.chmod(0o755)
    for name,raw in files.items():
        fd=os.open(path/name,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o644)
        with os.fdopen(fd,"wb") as stream:
            os.fchmod(stream.fileno(),0o644);stream.write(raw);stream.flush();os.fsync(stream.fileno())
    fsync_dir(path);fsync_dir(path.parent)
    require(read_generation(path,uid)==files,"staged-generation-drift")

def exchange(left,right):
    require(left.parent==right.parent,"generation-parent-mismatch")
    # Linux RENAME_EXCHANGE atomically swaps complete directories, not files.
    fn=ctypes.CDLL(None,use_errno=True).renameat2
    fn.argtypes=(ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint)
    fn.restype=ctypes.c_int
    if fn(-100,os.fsencode(left),-100,os.fsencode(right),2)!=0:
        raise Blocked("generation-exchange-failed")
    fsync_dir(left.parent)

def intent_bytes(old,new,phase):
    require(phase in ("prepared","committed","rolled-back") and HASH.fullmatch(old) and HASH.fullmatch(new) and old!=new)
    return (json.dumps({"old":old,"new":new,"phase":phase},sort_keys=True)+"\n").encode()

def save_intent(path,raw,uid,expected=None):
    trusted(path.parent,uid,0o700,True)
    if expected is None:require(not path.exists() and not path.is_symlink(),"intent-exists")
    else:
        trusted(path,uid,0o600);require(path.read_bytes()==expected,"intent-changed")
    fd,name=tempfile.mkstemp(prefix=".policy-intent-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchmod(f.fileno(),0o600);f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(name,path);fsync_dir(path.parent)
    finally:
        if os.path.exists(name):os.unlink(name)

def observed(live,stage,uid):
    return tuple(digest(read_generation(p,uid)["manifest.json"]) for p in (live,stage))

def transition(live,stage,intent,uid,*,previous,candidate,old_digest,new_digest,
               idle,fence,verify,checkpoint=lambda phase:None):
    """Offline generation transition. Caller owns the existing host guard.

    No implicit replay: a surviving intent is inspected with recovery_state.
    On an ordinary verification failure roll back exactly the known swap;
    if uncertain, leave both generations and durable evidence untouched.
    """
    require(live.parent==stage.parent and idle() is True and fence() is True,"active-or-stale")
    require(read_generation(live,uid)==previous and read_generation(stage,uid)==candidate
            and observed(live,stage,uid)==(old_digest,new_digest),"generation-predecessor-changed")
    prepared=intent_bytes(old_digest,new_digest,"prepared")
    save_intent(intent,prepared,uid);checkpoint("prepared")
    require(idle() is True and fence() is True and observed(live,stage,uid)==(old_digest,new_digest),"before-swap-changed")
    exchange(live,stage);checkpoint("exchanged")
    try:
        require(observed(live,stage,uid)==(new_digest,old_digest) and fence() is True and verify() is True,
                "candidate-verification-failed")
    except Exception:
        require(observed(live,stage,uid)==(new_digest,old_digest),"rollback-state-unverified")
        exchange(live,stage)
        require(observed(live,stage,uid)==(old_digest,new_digest),"rollback-unverified")
        save_intent(intent,intent_bytes(old_digest,new_digest,"rolled-back"),uid,expected=prepared)
        raise
    checkpoint("verified")
    save_intent(intent,intent_bytes(old_digest,new_digest,"committed"),uid,expected=prepared)
    return "committed"

def recovery_state(live,stage,intent,uid):
    """Only observe durable state after a crash. Never implicitly reswap."""
    trusted(intent,uid,0o600)
    raw=intent.read_bytes();require(len(raw)<=512,"intent-size")
    row=json.loads(raw,object_pairs_hook=pairs)
    require(isinstance(row,dict) and set(row)=={"old","new","phase"}
            and raw==intent_bytes(row["old"],row["new"],row["phase"]),"intent-unverified")
    before=(row["old"],row["new"]);after=before[::-1]
    actual=observed(live,stage,uid)
    phase=row["phase"]
    if phase=="prepared" and actual==before:return "prepared-before-swap"
    if phase=="prepared" and actual==after:return "swapped-awaiting-verification"
    if phase=="committed" and actual==after:return "committed"
    if phase=="rolled-back" and actual==before:return "rolled-back"
    raise Blocked("ambiguous-generation-state")


def recover_prepared(live,stage,intent,uid,*,idle):
    """Deterministic recovery of only a previously authorized pending intent.

    Never promote a candidate on recovery. If its exchange happened, restore
    the exact retained predecessor; otherwise simply settle the failed intent.
    Caller holds exclusive generation, journal and host guards. No new source,
    code, network, credential, or game state is admitted here.
    """
    require(idle() is True,"active-recovery-blocked")
    state=recovery_state(live,stage,intent,uid)
    if state=="rolled-back":return state
    require(state in ("prepared-before-swap","swapped-awaiting-verification"),"nonpending-recovery-blocked")
    raw=intent.read_bytes();row=json.loads(raw,object_pairs_hook=pairs)
    require(row["phase"]=="prepared" and raw==intent_bytes(row["old"],row["new"],"prepared"),"recovery-intent-drift")
    before=(row["old"],row["new"]);after=before[::-1]
    actual=observed(live,stage,uid)
    require(actual==(after if state=="swapped-awaiting-verification" else before) and idle() is True,"recovery-generation-drift")
    if actual==after:exchange(live,stage)
    require(observed(live,stage,uid)==before,"recovery-predecessor-unverified")
    save_intent(intent,intent_bytes(*before,"rolled-back"),uid,expected=raw)
    return "rolled-back"
