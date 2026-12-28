"""One fixed read-only V2 OCI observation, both staging games.

The runner independently verifies the existing authenticated Chronicle receipt;
only the exact release identity is sent to the fixed, hash-pinned V2 entry.
The nonroot OCI program never receives a token or arbitrary command.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import tempfile

import a1_release_gate as gate
import a1_runtime_shadow as shadow
import chronicles_a1_release_evidence as evidence
import chronicles_api_before_pages as public

ROOT=Path(__file__).resolve().parents[1]
PREFIX=evidence.PREFIX
MARKER="SHADOWOPS_RUNTIME_CONTROL_V2_FLEET "
ROUTES=re.compile(re.escape(PREFIX)+r"(?:/commits/main|/actions/artifacts\?name=chronicles-api-staging-[a-f0-9]{40}&per_page=100|/actions/runs/[1-9][0-9]{0,18}(?:/attempts/[1-9][0-9]{0,2}/jobs\?per_page=100|/artifacts\?per_page=100)?|/compare/[a-f0-9]{40}\.\.\.[a-f0-9]{40}\?per_page=1|/contents/host/chronicles-api-deploy\.py\?ref=[a-f0-9]{40})")


class Blocked(ValueError):pass


def require(ok,reason):
    if not ok:raise Blocked(reason)


class Reader:
    """Reuse the bounded gh API GET/ZIP transport pattern from source receipts."""
    def _read(self,path,limit):
        token=os.environ.get("GH_TOKEN","")
        require(bool(token),"actions-read-token-required")
        env={"PATH":"/usr/bin:/bin:/usr/local/bin","HOME":os.environ.get("HOME","/tmp"),
             "GH_TOKEN":token,"GH_HOST":"github.com","GH_PROMPT_DISABLED":"1","GH_NO_UPDATE_NOTIFIER":"1"}
        with tempfile.TemporaryFile() as output:
            def cap():resource.setrlimit(resource.RLIMIT_FSIZE,(limit+1,limit+1))
            try:
                subprocess.run(["gh","api","--method","GET",path],stdin=subprocess.DEVNULL,
                               stdout=output,stderr=subprocess.DEVNULL,timeout=35,check=True,preexec_fn=cap,env=env)
                output.seek(0);raw=output.read(limit+1)
            except (OSError,subprocess.SubprocessError):
                raise Blocked("receipt-evidence-unavailable") from None
        require(0<len(raw)<=limit,"receipt-evidence-size")
        return raw
    def get(self,path):
        require(isinstance(path,str) and ROUTES.fullmatch(path),"receipt-read-route-denied")
        return json.loads(self._read(path,2_000_000))
    def download(self,artifact_id):
        require(type(artifact_id) is int and 0<artifact_id<10**19,"invalid-artifact-id")
        return self._read(PREFIX+f"/actions/artifacts/{artifact_id}/zip",evidence.MAX_ZIP)


def discover(head,*,reader=None,live_build=public.read_public_build,healthy=public.public_api_healthy):
    reader=reader or Reader()
    source=live_build()
    require(isinstance(source,str) and shadow.SHA.fullmatch(source),"public-source-unverified")
    result=reader.get(PREFIX+"/actions/artifacts?name=chronicles-api-staging-"+source+"&per_page=100")
    items=[x for x in evidence.rows(result,"artifacts") if x.get("name")=="chronicles-api-staging-"+source
           and x.get("expired") is False]
    require(bool(items),"no-live-source-receipt")
    # Latest exact named receipt only, never fall back to an older generation
    # after a conflicting or unverifiable observation.
    items.sort(key=lambda x:evidence.timestamp(x.get("created_at")),reverse=True)
    require(len(items)==1 or items[0]["created_at"]!=items[1]["created_at"],"ambiguous-latest-receipt")
    item=items[0];origin=item.get("workflow_run",{})
    run_id=origin.get("id")
    require(evidence.positive(run_id) and evidence.positive(item.get("id")),"receipt-producer-missing")
    run=reader.get(PREFIX+f"/actions/runs/{run_id}")
    attempt=run.get("run_attempt")
    return evidence.read(reader,run_id=run_id,attempt=attempt,artifact_id=item["id"],
                         source=source,trusted_head=head,live_build=live_build,healthy=healthy)


def policy(root=ROOT):
    source=root/"host/a1-runtime-control-v2.py"
    spec=importlib.util.spec_from_file_location("runtime_control_v2_policy",source)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    files={}
    for name in module.FILES:
        path=root/name
        require(path.is_file() and not path.is_symlink(),"unverified-v2-policy")
        files[name]=hashlib.sha256(path.read_bytes()).hexdigest()
    entry=hashlib.sha256(source.read_bytes()).hexdigest()
    return entry,module.fingerprint({"entry_sha256":entry,"files":files},module.contract_for(root))


def expected(proof,root=ROOT):
    require(proof.get("mutation_authorized") is False and proof.get("rollback_verified") is False
            and proof.get("authenticated_journey")=="verified-producing-attempt"
            and proof.get("public_api")=="exact-healthy","unverified-chronicles-evidence")
    release=gate.release(proof["release"])
    require(evidence.generation(proof["run_id"],proof["attempt"])==release["generation"],
            "unverified-chronicles-generation")
    tactics=shadow.desired(root)
    return {"schema":2,"policy_digest":policy(root)[1],
            "tactics":{"source_sha":tactics["source_sha"],"image_digest":tactics["image_digest"],
                       "contract_digest":shadow.contract_digest(root)},
            "chronicles":release,"writes":0,"mutation_authorized":False}


BODY="""import hashlib,json,os,platform,pwd,re,stat,subprocess
from pathlib import Path
entry=Path('/usr/local/sbin/shadowops-runtime-control-v2')
def req(ok):
 if not ok:raise ValueError()
def call(args):
 r=subprocess.run(['/usr/bin/sudo','-n','--',str(entry),*args],env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},capture_output=True,text=True,timeout=100)
 lines=r.stdout.splitlines();prefix='SHADOWOPS_RUNTIME_CONTROL_V2_OBSERVED '
 req(r.returncode==0 and len(lines)==1 and len(lines[0])<2048 and lines[0].startswith(prefix))
 row=json.loads(lines[0][len(prefix):]);req(row['policy_digest']==WANT['policy_digest'] and re.fullmatch('[a-f0-9]{40}',row['policy_sha']) and row['environment']=='staging' and row['ready'] is True and row['runtime_projection']=='matched' and type(row['writes']) is int and row['writes']==0 and row['mutation_authorized'] is False)
 return row
def run():
 req(os.geteuid()!=0 and pwd.getpwuid(os.geteuid()).pw_name=='ocarun' and platform.machine() in ('aarch64','arm64'))
 for p in (entry,*entry.parents):
  s=p.lstat();req(s.st_uid==0 and not s.st_mode&0o022 and not stat.S_ISLNK(s.st_mode))
  req((stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=65536) if p==entry else stat.S_ISDIR(s.st_mode))
 req(hashlib.sha256(entry.read_bytes()).hexdigest()==ENTRY_HASH)
 t=call(['observe-registered','tactics-of-matthias']);x=WANT['tactics']
 req(t['scope']=='registered-tactics' and t['project']=='tactics-of-matthias' and t['source_sha']==x['source_sha'] and t['digest']==x['image_digest'] and t['contract_digest']==x['contract_digest'])
 c=WANT['chronicles'];r=call(['observe-chronicles',str(c['generation']),c['source_sha'],c['image_digest'],c['contract_digest']])
 req(r['scope']=='chronicles-api' and r['project']=='chronicles-of-matthias' and r['release']==c and r['policy_sha']==t['policy_sha'])
 print(json.dumps({**WANT,'policy_sha':t['policy_sha']},sort_keys=True,separators=(',',':')))
try:run()
except Exception:
 print('SHADOWOPS_RUNTIME_CONTROL_V2_FLEET_BLOCKED');raise SystemExit(1)
"""


def command(proof,root=ROOT):
    want=expected(proof,root);entry=policy(root)[0]
    value="set -eu\n/usr/bin/python3 -I - <<'PYHOST'\nENTRY_HASH="+repr(entry)+"\nWANT="+repr(want)+"\n"+BODY+"PYHOST\n"
    require(len(value.encode())<=4096,"v2-oci-command-size")
    return value


def classify(output,proof,root=ROOT):
    require(isinstance(output,str) and len(output.encode())<=1024 and len(output.splitlines())==1,"v2-observation-size")
    row=json.loads(output,object_pairs_hook=shadow.unique)
    require(isinstance(row,dict) and isinstance(row.get("policy_sha"),str)
            and shadow.SHA.fullmatch(row["policy_sha"]),"v2-policy-receipt")
    wanted={**expected(proof,root),"policy_sha":row["policy_sha"]}
    require(row==wanted and type(row["schema"]) is int and type(row["writes"]) is int
            and row["mutation_authorized"] is False,"v2-runtime-observation-mismatch")
    return MARKER+json.dumps(wanted,sort_keys=True,separators=(",",":"))
