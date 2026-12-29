#!/usr/bin/python3 -I
"""Fixed root-owned registered staging release control, not a general shell.

System Python validates installed files and the isolated pinned dependency
tree before switching to the fixed dedicated interpreter. Only two staging
lanes and fixed data-only actions may cross the owner-installed sudo policy.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import urllib.request

sys.dont_write_bytecode=True
LIB=Path("/usr/local/lib/shadowops/registered-release")
WRAPPER=Path("/usr/local/sbin/shadowops-registered-release")
VENV=Path("/opt/shadowops/registered-runtime-venv")
SUDOERS=Path("/etc/sudoers.d/111-shadowops-registered-release")
STATE=Path("/var/lib/shadowops/a1-components/registered-release-gate")
BACKUP_STATE=Path("/var/lib/shadowops/a1-components/registered-backups")
LOCK=Path("/var/lib/shadowops/registered-backend.lock")
POLICY_LOCK=Path("/var/lib/shadowops/a1-components/registered-release-gate/policy-generation.lock")
LOCKFILE="a1-registered-runtime-requirements.txt"
SHA=re.compile(r"[a-f0-9]{40}\Z")
HASH=re.compile(r"[a-f0-9]{64}\Z")
TOKEN=re.compile(r"[A-Za-z0-9_-]{1,950}\Z")
LANES=frozenset({"registered-tactics","registered-tactical"})
PHASES=frozenset({"predecessor-verified","committed","rolled-back"})
# Exact transitive imported repo module closure, not a glob or dynamic plugin.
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
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root","LANG":"C.UTF-8",
     "PYTHONNOUSERSITE":"1","GH_PROMPT_DISABLED":"1"}


class Blocked(ValueError): pass


def require(ok,reason="registered-control-unverified"):
    if not ok: raise Blocked(reason)


def parse(args):
    require(isinstance(args,(list,tuple)) and 1<=len(args)<=5 and all(isinstance(a,str) for a in args),"invalid-request")
    action=args[0]
    if action=="status":
        require(len(args)==1,"invalid-request")
    else:
        require(len(args)>=2 and args[1] in LANES,"invalid-request")
        if action in ("plan","rollback"):
            require(len(args)==2,"invalid-request")
        elif action=="apply":
            require(len(args)==3 and TOKEN.fullmatch(args[2]),"invalid-request")
        elif action=="settle":
            require(len(args)==3 and args[2] in ("committed","rolled-back"),"invalid-request")
        elif action=="challenge":
            require(len(args)==5 and args[2] in PHASES and SHA.fullmatch(args[3])
                    and ((args[1]=="registered-tactical" and args[4]==args[3])
                         or (args[1]=="registered-tactics" and re.fullmatch(r"[a-f0-9]{16}",args[4]))),"invalid-request")
        else:raise Blocked("invalid-request")
    return tuple(args)


def trusted(path,mode=None,*,directory=False):
    for parent in path.parents:
        info=parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,"untrusted-policy")
    info=path.lstat()
    require((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            and info.st_uid==0 and not info.st_mode&0o022 and (directory or info.st_nlink==1)
            and (mode is None or stat.S_IMODE(info.st_mode)==mode),"untrusted-policy")


def digest(raw):return hashlib.sha256(raw).hexdigest()


def verify_policy(library=LIB,wrapper=WRAPPER,sudoers=SUDOERS,*,check=trusted):
    check(library,0o755,directory=True);check(wrapper,0o755);check(sudoers,0o440)
    require({p.name for p in library.iterdir()}==MODULES|{"manifest.json",LOCKFILE},"policy-members-unverified")
    manifest=library/"manifest.json";check(manifest,0o644)
    raw=manifest.read_bytes();require(0<len(raw)<=16384,"policy-manifest-unverified")
    value=json.loads(raw)
    require(isinstance(value,dict) and set(value)=={"source_sha","files","wrapper_sha256","sudoers_sha256","dependency_sha256"}
        and isinstance(value["source_sha"],str) and SHA.fullmatch(value["source_sha"])
        and isinstance(value["files"],dict) and set(value["files"])==MODULES,"policy-manifest-unverified")
    require(digest(wrapper.read_bytes())==value["wrapper_sha256"] and digest(sudoers.read_bytes())==value["sudoers_sha256"],
            "policy-wrapper-drift")
    for name in MODULES:
        path=library/name;check(path,0o644)
        require(digest(path.read_bytes())==value["files"][name],"policy-module-drift")
    lock=library/LOCKFILE;check(lock,0o644)
    require(digest(lock.read_bytes())==value["dependency_sha256"],"policy-dependency-drift")
    return value


def trusted_venv(venv=VENV,expected=None,*,check=trusted):
    check(venv,0o755,directory=True)
    check(venv/"bin"/"python",directory=False)
    check(venv/"pyvenv.cfg",directory=False)
    marker=venv/"shadowops-requirements.sha256";check(marker,0o444)
    require(isinstance(expected,str) and HASH.fullmatch(expected) and marker.read_bytes()==(expected+"\n").encode(),
            "dependency-receipt-unverified")
    # --copies prevents executable symlinks. The conventional venv lib64 -> lib
    # symlink is the sole reviewed internal exception, never a caller path.
    for directory,dirs,files in os.walk(venv,followlinks=False):
        for name in dirs+files:
            path=Path(directory)/name;info=path.lstat()
            require(info.st_uid==0,"dependency-ownership-unverified")
            if stat.S_ISLNK(info.st_mode):
                require(path==venv/"lib64" and os.readlink(path)=="lib","dependency-link-unverified")
            else:require(not info.st_mode&0o022 and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
                         "dependency-mode-unverified")
    return True


def hashes():
    value=verify_policy()
    return {**{"scripts/"+name:sha for name,sha in value["files"].items()},
            "host/a1-registered-release-control.py":value["wrapper_sha256"],
            "host/"+LOCKFILE:value["dependency_sha256"]}


def imds_compartment(opener=None):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):return None
    url="http://169.254.169.254/opc/v2/instance/"
    opener=opener or urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(urllib.request.Request(url,headers={"Authorization":"Bearer Oracle"}),timeout=3) as reply:
        raw=reply.read(8193)
        require(reply.status==200 and len(raw)<=8192 and reply.geturl()==url,"instance-metadata-unverified")
    value=json.loads(raw)
    compartment=value.get("compartmentId")
    require(value.get("displayName")=="chess-studio-staging" and value.get("shape")=="VM.Standard.A1.Flex"
        and isinstance(compartment,str) and re.fullmatch(r"ocid1\.compartment\.oc1\.[A-Za-z0-9._-]{10,200}",compartment),
        "instance-metadata-unverified")
    return compartment


def host_guard():
    # Match the currently installed registered first/read-only wrapper's
    # existing host serialization guard, no new operator-selected locks.
    from contextlib import contextmanager
    import fcntl
    @contextmanager
    def guard():
        trusted(LOCK.parent,directory=True)
        fd=os.open(LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            trusted(LOCK,0o600)
            info=os.fstat(fd)
            require(info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield
        finally:os.close(fd)
    return guard()


def generation_guard():
    """Shared generation lease before verification/import until command exit.

    This is not a game deploy lock: it only prevents an administrative policy
    swap while any reader is loading/executing the installed Python closure.
    The separate maintenance launcher must take the same lock exclusively.
    """
    from contextlib import contextmanager
    import fcntl
    @contextmanager
    def guard():
        trusted(POLICY_LOCK.parent,0o700,directory=True)
        fd=os.open(POLICY_LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            trusted(POLICY_LOCK,0o600)
            info=os.fstat(fd)
            require(info.st_uid==0 and info.st_nlink==1 and stat.S_ISREG(info.st_mode)
                    and stat.S_IMODE(info.st_mode)==0o600,"policy-generation-lock-unverified")
            fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
            yield
        finally:os.close(fd)
    return guard()


def run(args):
    action,*rest=parse(args)
    import a1_component_consumer as component
    import a1_release_gate as gate
    import a1_registered_operator as operator
    import a1_registered_backup_host as backup_host
    import a1_registered_backup_operation as backup_operation
    import a1_registered_backup_restore as restore
    import a1_registered_backup_remote as remote
    import a1_registered_budget as budget
    import project_registered_backend_host_admission as images
    journal=gate.Journal(component.Store(STATE,0))
    if action=="status":
        with journal.store.lock(),host_guard():
            state=journal.load()
            active=state["active"]
            return {"status":"installed","writes":0,
                    "active":None if active is None else {"lane":active["transaction"]["lane"],"phase":active["phase"]},
                    "terminal":{lane:None if state["terminal"][lane] is None else state["terminal"][lane]["outcome"]
                                for lane in sorted(LANES)}}
    lane=rest[0]
    budget_token=rest[1] if action=="apply" else None
    def current_main():return images.source_main(operator.INFRA)
    def client():
        import oci
        signer=oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
        require(signer.region=="eu-frankfurt-1","instance-region-unverified")
        return oci.object_storage.ObjectStorageClient({"region":"eu-frankfurt-1"},signer=signer,
            timeout=(5,20),retry_strategy=oci.retry.NoneRetryStrategy())
    def custody(project,root):
        backup_host.read_private(project,root)
        remote.policy(client(),imds_compartment())
        return True
    def operation(tx,existing):
        import oci
        # The credentialed provider callback is never instantiated for plan
        # or challenge. New ciphertext upload requires signed, fresh budget.
        allow=(lambda size:False) if existing else budget.admit(budget_token,tx,current_main(),main=current_main)
        return backup_operation.BackupOperation(restore_isolated=restore.a1_restore,
            object_client=client,compartment=imds_compartment,budget=allow,
            no_retry=oci.retry.NoneRetryStrategy)
    def prepare(project,root,tx):
        return operation(tx,False).prepare(project,root,tx)
    def existing(project,root,tx):
        return operation(tx,True).existing(project,root,tx)
    op=operator.Operator(journal,policy=hashes,host_guard=host_guard,read_backup=prepare,
        read_existing_backup=existing,verify_custody=custody,
        authenticated=operator.signed_authenticator(journal))
    if action=="plan":return op.plan(lane)
    if action=="challenge":return "REGISTERED_AUTH_CHALLENGE "+op.challenge(lane,*rest[1:])
    if action=="apply":
        # Verify budget before any candidate snapshot capture, not merely
        # before provider upload. Rechecked again at actual admission.
        infra,tx=op.fetch(lane)
        budget.admit(budget_token,tx,infra,main=current_main)
        return op.apply(lane)
    if action=="settle":return op.settle(lane,rest[1])
    if action=="rollback":return op.rollback(lane)
    raise Blocked("invalid-request")


def main(argv):
    args=parse(argv)
    require(os.geteuid()==0 and os.uname().machine=="aarch64","root-arm64-required")
    with generation_guard():
        manifest=verify_policy()
        trusted_venv(expected=manifest["dependency_sha256"])
        if Path(sys.prefix)!=VENV:
            os.execve(str(VENV/"bin"/"python"),[str(VENV/"bin"/"python"),"-I","-B",str(WRAPPER),*args],ENV)
        require(Path(sys.prefix)==VENV and sys.version_info[:2]==(3,12),"dependency-interpreter-unverified")
        sys.path.insert(0,str(LIB))
        import oci,pymongo,cryptography
        require(oci.__version__=="2.185.2" and pymongo.version=="4.16.0" and cryptography.__version__=="50.0.2",
                "dependency-version-unverified")
        result=run(args)
        if isinstance(result,dict):
            # Only fixed projected state receipts; never print exception, raw
            # provider data, private backup or credentials.
            print("REGISTERED_RELEASE_CONTROL "+json.dumps(result,sort_keys=True,separators=(",",":")))
        elif isinstance(result,str) and result.startswith("REGISTERED_AUTH_CHALLENGE "):
            require(len(result.encode())<=1023 and TOKEN.fullmatch(result.split(" ",1)[1]),"challenge-output-limit")
            print(result)
        else:
            require(result in ("awaiting-authenticated-verification","awaiting-authenticated-rollback-verification",
                               "committed","rolled-back","already-committed","already-rolled-back"),"operation-result-unverified")
            print("REGISTERED_RELEASE_CONTROL "+result)


if __name__=="__main__":
    try:main(sys.argv[1:])
    except Exception:
        print("REGISTERED_RELEASE_CONTROL_BLOCKED inspect-durable-state-before-retry",file=sys.stderr)
        raise SystemExit(1) from None
