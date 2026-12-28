#!/usr/bin/python3 -I
"""Versioned common read-only A1 boundary; expand beside v1 before contract.

Two fixed staging observations, no shell, arbitrary path, Vault, deployment,
or host writes. Explicit owner installation only; v1 remains untouched.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.dont_write_bytecode=True
LIB=Path("/usr/local/lib/shadowops/a1-runtime-control-v2")
ENTRY=Path("/usr/local/sbin/shadowops-runtime-control-v2")
SHA=re.compile(r"[a-f0-9]{40}\Z")
HASH=re.compile(r"[a-f0-9]{64}\Z")
DIGEST=re.compile(r"sha256:[a-f0-9]{64}\Z")
SCRIPTS=("a1_runtime_adoption_observer","a1_runtime_shadow","project_registered_backend",
         "project_registered_backend_host_plan","project_registered_backend_snapshot","shared_a1_host_guard",
         "project_onboarding","project_staging_protection","project_pages_inventory","project_pages_provision",
         "project_release_admission","github_evidence_retry","a1_chronicles_runtime_observer",
         "a1_release_gate","a1_component_consumer","a1_component_package")
PROJECTS=("football-of-matthias","pawn-action","shadowops-black-protocol","tactical-shadowops","tactics-of-matthias")
FILES=frozenset({"scripts/"+name+".py" for name in SCRIPTS} |
                {"config/projects/"+name+".json" for name in PROJECTS} |
                {"config/registered-backends/"+name+".json" for name in ("tactical-shadowops","tactics-of-matthias")} |
                {"config/identity/platform-contract.json","host/a1-runtime-control.py"})


class Blocked(ValueError):pass


def require(ok,reason):
    if not ok:raise Blocked(reason)


def parse(argv):
    if tuple(argv)==("observe-registered","tactics-of-matthias"):
        return "registered-tactics",None
    require(len(argv)==5 and argv[0]=="observe-chronicles","operation-not-admitted")
    gen,source,image,contract=argv[1:]
    require(re.fullmatch(r"[1-9][0-9]{0,15}",gen) and int(gen)<=2**53-1
            and SHA.fullmatch(source) and DIGEST.fullmatch(image) and DIGEST.fullmatch(contract),
            "invalid-chronicles-release")
    return "chronicles-api",{"generation":int(gen),"source_sha":source,
                              "image_digest":image,"contract_digest":contract}


def trusted(path,mode=None,*,directory=False):
    for parent in path.parents:
        item=parent.lstat()
        require(stat.S_ISDIR(item.st_mode) and item.st_uid==0 and not item.st_mode&0o022,"unsafe-installed-parent")
    item=path.lstat()
    require(item.st_uid==0 and not item.st_mode&0o022 and
            (stat.S_ISDIR(item.st_mode) if directory else stat.S_ISREG(item.st_mode) and item.st_nlink==1) and
            (mode is None or stat.S_IMODE(item.st_mode)==mode),"unsafe-installed-file")


def read(path,mode,limit,check=trusted):
    check(path,mode)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        raw=stream.read(limit+1)
    require(0<len(raw)<=limit,"file-size-unverified")
    return raw


def unique(pairs):
    data={}
    for key,value in pairs:
        require(key not in data,"duplicate-json")
        data[key]=value
    return data


def load_v1(root):
    # Caller must have verified the exact installed file set before importing.
    spec=importlib.util.spec_from_file_location("runtime_control_v1_core",root/"host/a1-runtime-control.py")
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def contract_for(root):
    return load_v1(root).contract_for(root)


def fingerprint(data,contract):
    require(isinstance(contract,str) and DIGEST.fullmatch(contract),"invalid-control-contract")
    # Independent existing Tactics semantic contract plus exact v2 code
    # closure; an unrelated game catalog change is not a new root capability.
    code={n:d for n,d in data["files"].items() if n.startswith(("scripts/","host/"))}
    proof={"entry_sha256":data["entry_sha256"],"code":code,"tactics_contract":contract,
           "scope":["registered-tactics","chronicles-api"]}
    return "sha256:"+hashlib.sha256(json.dumps(proof,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def verify_policy(library=LIB,entry=ENTRY,*,check=trusted):
    check(library,0o755,directory=True)
    data=json.loads(read(library/"manifest.json",0o644,16384,check),object_pairs_hook=unique)
    require(isinstance(data,dict) and set(data)=={"schema","source_sha","entry_sha256","files"}
            and type(data["schema"]) is int and data["schema"]==1
            and isinstance(data["source_sha"],str) and SHA.fullmatch(data["source_sha"])
            and isinstance(data["entry_sha256"],str) and HASH.fullmatch(data["entry_sha256"])
            and isinstance(data["files"],dict) and set(data["files"])==FILES,"untrusted-policy-manifest")
    expected_dirs={str(p) for name in FILES for p in Path(name).parents if str(p)!="."}
    observed_files=set();observed_dirs=set()
    for path in library.rglob("*"):
        rel=str(path.relative_to(library))
        if path.is_dir() and not path.is_symlink():
            check(path,0o755,directory=True);observed_dirs.add(rel)
        else:observed_files.add(rel)
    require(observed_files==FILES|{"manifest.json"} and observed_dirs==expected_dirs,"unexpected-installed-policy-files")
    require(hashlib.sha256(read(entry,0o755,65536,check)).hexdigest()==data["entry_sha256"],"entry-policy-drift")
    for name,digest in data["files"].items():
        require(isinstance(digest,str) and HASH.fullmatch(digest)
                and hashlib.sha256(read(library/name,0o644,1024*1024,check)).hexdigest()==digest,
                "installed-policy-drift")
    return data["source_sha"],fingerprint(data,contract_for(library))


def main(argv):
    scope,release=parse(argv)
    require(os.geteuid()==0,"root-observer-required")
    installed=verify_policy()
    sys.path.insert(0,str(LIB/"scripts"))
    if scope=="registered-tactics":
        v1=load_v1(LIB)
        with v1.locked():
            result=v1.observe(installed,library=LIB,policy=verify_policy)
        bounded={**result,"scope":scope}
    else:
        from a1_chronicles_runtime_observer import observe_locked
        require(observe_locked(release)==release,"unverified-chronicles-projection")
        bounded={"schema":1,"scope":scope,"project":"chronicles-of-matthias","environment":"staging",
                 "release":release,"runtime_projection":"matched","ready":True,
                 "provenance":"not-verified","authenticated_gameplay":"not-verified",
                 "policy_sha":installed[0],"policy_digest":installed[1],
                 "mutation_authorized":False,"writes":0}
    require(verify_policy()==installed,"policy-changed")
    print("SHADOWOPS_RUNTIME_CONTROL_V2_OBSERVED "+json.dumps(bounded,sort_keys=True,separators=(",",":")))


if __name__=="__main__":
    try:main(sys.argv[1:])
    except Exception:
        print("SHADOWOPS_RUNTIME_CONTROL_V2_BLOCKED",file=sys.stderr)
        raise SystemExit(1) from None
