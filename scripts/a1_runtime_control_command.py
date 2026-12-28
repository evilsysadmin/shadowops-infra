"""Fixed OCI path to the separately owner-installed read-only root observer."""
from __future__ import annotations
import hashlib
import importlib.util
import json
from pathlib import Path
import re

import a1_runtime_shadow as shadow
import project_registered_backend as backend

ROOT=Path(__file__).resolve().parents[1]
PREFIX="SHADOWOPS_RUNTIME_CONTROL_OBSERVED "
BLOCKED="SHADOWOPS_RUNTIME_CONTROL_BLOCKED"


def entry_bytes(root=ROOT):
    source=root/"host/a1-runtime-control.py"
    if not source.is_file() or source.is_symlink():raise ValueError("unverified-control-entry")
    return source.read_bytes()


def expected_policy(root=ROOT):
    # The current trusted checkout defines the exact installed data/code set.
    # No release SHA in the fingerprint, no secrets or provider credentials.
    source=root/"host/a1-runtime-control.py"
    spec=importlib.util.spec_from_file_location("control_policy",source)
    control=importlib.util.module_from_spec(spec);spec.loader.exec_module(control)
    files={}
    for name in control.FILES:
        path=root/name
        if not path.is_file() or path.is_symlink():raise ValueError("unverified-control-policy")
        files[name]=hashlib.sha256(path.read_bytes()).hexdigest()
    # Current canonical catalog must independently remain valid, even if an
    # unrelated project has changed since the root policy was installed.
    backend.target(shadow.desired(root)["project"],root)
    return control.fingerprint({"entry_sha256":hashlib.sha256(entry_bytes(root)).hexdigest(),"files":files},
                               shadow.contract_digest(root))


CONTROL_COMMAND="""set -eu
/usr/bin/python3 -I - <<'PYTHON'
import hashlib,os,platform,pwd,stat,subprocess
from pathlib import Path
entry=Path('/usr/local/sbin/shadowops-runtime-control')
digest=%r
prefix='SHADOWOPS_RUNTIME_CONTROL_OBSERVED '
blocked='SHADOWOPS_RUNTIME_CONTROL_BLOCKED'
def run():
 if os.geteuid()==0 or pwd.getpwuid(os.geteuid()).pw_name!='ocarun' or platform.machine() not in ('aarch64','arm64'):raise ValueError()
 for p in (entry,*entry.parents):
  info=p.lstat()
  if info.st_uid or info.st_mode&0o022 or stat.S_ISLNK(info.st_mode):raise ValueError()
  if p==entry:
   if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ValueError()
  elif not stat.S_ISDIR(info.st_mode):raise ValueError()
 if hashlib.sha256(entry.read_bytes()).hexdigest()!=digest:raise ValueError()
 result=subprocess.run(['/usr/bin/sudo','-n','--',str(entry),'observe-registered','tactics-of-matthias'],
  env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},capture_output=True,text=True,timeout=100)
 lines=result.stdout.splitlines()
 if result.returncode==0 and len(lines)==1 and lines[0].startswith(prefix) and len(lines[0])<2048:
  print(lines[0]);return 0
 raise ValueError()
try:code=run()
except Exception:
 print(blocked);code=1
raise SystemExit(code)
PYTHON
""" % hashlib.sha256(entry_bytes()).hexdigest()


def classify(output,state,code,*,root=ROOT):
    lines=output.splitlines()
    if type(code) is int and code==1 and state in ("FAILED","SUCCEEDED") and lines==[BLOCKED]:
        return BLOCKED,False
    if not (type(code) is int and code==0 and state=="SUCCEEDED" and len(lines)==1
            and lines[0].startswith(PREFIX) and len(lines[0])<2048):
        raise ValueError("untrusted-runtime-control-result")
    try:
        data=json.loads(lines[0][len(PREFIX):],object_pairs_hook=shadow.unique)
        spec=shadow.desired(root)
        expected={"schema":1,"project":spec["project"],"environment":"staging",
                  "source_sha":spec["source_sha"],"digest":spec["image_digest"],
                  "contract_digest":shadow.contract_digest(root),"runtime_projection":"matched","ready":True,
                  "publisher":"legacy-registered-backend","provenance":"not-verified","custody":"not-verified",
                  "authenticated_gameplay":"not-verified","mutation_authorized":False,"writes":0,
                  "policy_digest":expected_policy(root),"policy_sha":data["policy_sha"],
                  "first_release_infra_sha":data["first_release_infra_sha"]}
        if not (data==expected and type(data["schema"]) is int and type(data["writes"]) is int
                and data["ready"] is True and data["mutation_authorized"] is False
                and all(isinstance(data[k],str) and re.fullmatch(r"[a-f0-9]{40}",data[k])
                        for k in ("policy_sha","first_release_infra_sha"))):
            raise ValueError()
    except (ValueError,TypeError,KeyError,AttributeError,OSError):
        raise ValueError("untrusted-runtime-control-result") from None
    return PREFIX+json.dumps(expected,sort_keys=True,separators=(",",":")),True
