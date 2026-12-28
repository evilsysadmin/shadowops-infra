#!/usr/bin/python3 -I
"""Fixed read-only staging runtime control boundary. No remote code execution."""
from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.dont_write_bytecode=True
LIB=Path("/usr/local/lib/shadowops/a1-runtime-control")
ENTRY=Path("/usr/local/sbin/shadowops-runtime-control")
LOCK=Path("/var/lib/shadowops/registered-backend.lock")
RECEIPT=Path("/var/lib/shadowops/shadowops-tactics-staging/first-release.json")
PROJECT="tactics-of-matthias"
SHA=re.compile(r"[a-f0-9]{40}\Z")
HASH=re.compile(r"[a-f0-9]{64}\Z")
DIGEST=re.compile(r"sha256:[a-f0-9]{64}\Z")
SCRIPTS=("a1_runtime_adoption_observer","a1_runtime_shadow","project_registered_backend",
         "project_registered_backend_host_plan","project_registered_backend_snapshot","shared_a1_host_guard",
         "project_onboarding","project_staging_protection","project_pages_inventory","project_pages_provision",
         "project_release_admission","github_evidence_retry")
PROJECTS=("football-of-matthias","pawn-action","shadowops-black-protocol","tactical-shadowops","tactics-of-matthias")
FILES=frozenset({"scripts/"+name+".py" for name in SCRIPTS} |
                {"config/projects/"+name+".json" for name in PROJECTS} |
                {"config/registered-backends/"+name+".json" for name in ("tactical-shadowops","tactics-of-matthias")} |
                {"config/identity/platform-contract.json"})


class Blocked(ValueError):
    pass


def require(ok,reason):
    if not ok:raise Blocked(reason)


def parse(argv):
    require(tuple(argv)==("observe-registered",PROJECT),"operation-not-admitted")
    return PROJECT


def trusted(path, mode=None, *, directory=False):
    for parent in path.parents:
        item=parent.lstat()
        require(stat.S_ISDIR(item.st_mode) and item.st_uid==0 and not item.st_mode&0o022,"unsafe-installed-parent")
    item=path.lstat()
    require(item.st_uid==0 and not item.st_mode&0o022 and
            (stat.S_ISDIR(item.st_mode) if directory else stat.S_ISREG(item.st_mode) and item.st_nlink==1) and
            (mode is None or stat.S_IMODE(item.st_mode)==mode),"unsafe-installed-file")


def read(path,mode,limit,*,check=trusted):
    check(path,mode)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        raw=stream.read(limit+1)
    require(0<len(raw)<=limit,"file-size-unverified")
    return raw


def unique(pairs):
    value={}
    for key,item in pairs:
        require(key not in value,"duplicate-json")
        value[key]=item
    return value


def contract_for(root):
    # Call only after installed bytes have been verified (or from the exact
    # trusted source checkout). The shared semantic contract excludes
    # presentation and unrelated projects, not the reviewed runtime bindings.
    spec=importlib.util.spec_from_file_location("runtime_control_contract",root/"scripts/a1_runtime_shadow.py")
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module.contract_digest(root)


def fingerprint(data,contract):
    require(isinstance(contract,str) and DIGEST.fullmatch(contract),"invalid-control-contract")
    contents={"entry_sha256":data["entry_sha256"],"scripts":{name:digest for name,digest in data["files"].items()
              if name.startswith("scripts/")},"contract_digest":contract}
    return "sha256:"+hashlib.sha256(json.dumps(contents,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def verify_policy(library=LIB,entry=ENTRY,*,check=trusted):
    check(library,0o755,directory=True)
    raw=read(library/"manifest.json",0o644,8192,check=check)
    data=json.loads(raw,object_pairs_hook=unique)
    require(isinstance(data,dict) and set(data)=={"schema","source_sha","entry_sha256","files"}
            and type(data["schema"]) is int and data["schema"]==1
            and isinstance(data["source_sha"],str) and SHA.fullmatch(data["source_sha"])
            and isinstance(data["entry_sha256"],str) and HASH.fullmatch(data["entry_sha256"])
            and isinstance(data["files"],dict) and set(data["files"])==FILES,"untrusted-policy-manifest")
    expected_dirs={str(parent) for name in FILES for parent in Path(name).parents if str(parent)!="."}
    observed_files=set();observed_dirs=set()
    for path in library.rglob("*"):
        rel=str(path.relative_to(library))
        if path.is_dir() and not path.is_symlink():
            check(path,0o755,directory=True);observed_dirs.add(rel)
        else:
            observed_files.add(rel)
    require(observed_files==FILES|{"manifest.json"} and observed_dirs==expected_dirs,"unexpected-installed-policy-files")
    require(hashlib.sha256(read(entry,0o755,65536,check=check)).hexdigest()==data["entry_sha256"],"entry-policy-drift")
    for name,digest in data["files"].items():
        require(isinstance(digest,str) and HASH.fullmatch(digest) and
                hashlib.sha256(read(library/name,0o644,1024*1024,check=check)).hexdigest()==digest,
                "installed-policy-drift")
    return data["source_sha"],fingerprint(data,contract_for(library))


def first_receipt(path=RECEIPT,*,check=trusted):
    raw=read(path,0o600,8192,check=check)
    data=json.loads(raw,object_pairs_hook=unique)
    keys={"schema_version","project","environment","infra_sha","source_sha","digest",
          "api_ready","tunnel_running","publication_verified"}
    require(isinstance(data,dict) and set(data)==keys and type(data["schema_version"]) is int and
            data["schema_version"]==1 and data["project"]==PROJECT and data["environment"]=="staging"
            and all(isinstance(data[k],str) and SHA.fullmatch(data[k]) for k in ("infra_sha","source_sha"))
            and isinstance(data["digest"],str) and DIGEST.fullmatch(data["digest"])
            and data["api_ready"] is True and data["tunnel_running"] is True
            and data["publication_verified"] is False,"first-release-receipt-unverified")
    return data


@contextmanager
def locked(path=LOCK):
    trusted(path,0o600)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        # Same lock as legacy registered backend writer; no file creation.
        fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def observe(installed,*,library=LIB,receipt=first_receipt,observer=None,contract=None,policy=verify_policy):
    before=receipt()
    if observer is None:
        sys.path.insert(0,str(library/"scripts"))
        from a1_runtime_adoption_observer import observe_predecessor
        from a1_runtime_shadow import contract_digest
        observer=observe_predecessor;contract=contract_digest
    result=observer(before["source_sha"],before["digest"],contract(library),root=library)
    require(receipt()==before and policy()==installed,"observation-predecessor-or-policy-changed")
    # Explicit bounded receipt, not arbitrary module output; nothing from Env, Vault or live accounts.
    expected={"schema":1,"project":PROJECT,"environment":"staging","source_sha":before["source_sha"],
              "digest":before["digest"],"contract_digest":contract(library),"runtime_projection":"matched",
              "ready":True,"publisher":"legacy-registered-backend","provenance":"not-verified",
              "custody":"not-verified","authenticated_gameplay":"not-verified","mutation_authorized":False,"writes":0}
    require(result==expected,"invalid-projection-receipt")
    return {**expected,"policy_sha":installed[0],"policy_digest":installed[1],"first_release_infra_sha":before["infra_sha"]}


def main(argv):
    parse(argv)
    require(os.geteuid()==0,"root-observer-required")
    with locked():
        policy=verify_policy()
        receipt=observe(policy)
    print("SHADOWOPS_RUNTIME_CONTROL_OBSERVED "+json.dumps(receipt,sort_keys=True,separators=(",",":")))


if __name__=="__main__":
    try:main(sys.argv[1:])
    except Exception:
        # Do not echo backend errors, raw Docker metadata or filesystem paths.
        print("SHADOWOPS_RUNTIME_CONTROL_BLOCKED",file=sys.stderr)
        raise SystemExit(1) from None
