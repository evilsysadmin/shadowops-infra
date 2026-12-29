"""Candidate immutable root-policy receipt verifier and exact generation builder.

This module is review-only until an owner explicitly installs a separate
maintenance boundary. It must not be loaded from the library it replaces.
No arbitrary URL/path, credentials, data, or application deployment.
"""
from __future__ import annotations
import json
from pathlib import Path
import subprocess
import tempfile
import urllib.request

import a1_registered_policy_transition as policy

REPO="evilsysadmin/shadowops-infra"
API="https://api.github.com/repos/"+REPO
RAW="https://raw.githubusercontent.com/"+REPO+"/"
WORKFLOW=".github/workflows/a1-registered-root-policy-sign.yml"
WORKFLOW_DIGEST="1bb93acd6e86d6b885bee0af1881823bd350e9431b039e1f9d3aa3718ee901f9"
SIGNER=REPO+"/"+WORKFLOW
ENVIRONMENT="staging-root-policy"
OWNER_ID=12677236
REPO_ID=1421049151
BOUNDARY_PATHS={"wrapper_sha256":"host/a1-registered-release-control.py",
                "sudoers_sha256":"host/a1-registered-release-control.sudoers",
                "dependency_sha256":"host/"+policy.LOCKFILE}
SOURCE_PATHS={"scripts/"+n for n in policy.MODULES}|set(BOUNDARY_PATHS.values())|{WORKFLOW}
GH=Path("/usr/bin/gh")
LIMIT=512*1024


def require(ok,reason):policy.require(ok,reason)
def decode(raw):return json.loads(raw,object_pairs_hook=policy.pairs)


def public_get(url,limit):
    # All callers below construct fixed endpoints from already-validated SHA,
    # digest, and the reviewed path closure. No redirects, proxy or auth.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):raise policy.Blocked("unexpected-public-redirect")
    require(url.startswith(API+"/") or url.startswith(RAW),"foreign-public-source")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    request=urllib.request.Request(url,headers={"User-Agent":"shadowops-root-policy/1",
        "Accept":"application/vnd.github+json" if url.startswith(API) else "application/octet-stream"})
    with opener.open(request,timeout=20) as response:
        require(response.status==200 and response.geturl()==url,"foreign-public-response")
        data=response.read(limit+1)
    require(0<len(data)<=limit,"public-response-size")
    return data


def source_file(revision,path,get=public_get):
    require(isinstance(revision,str) and policy.SHA.fullmatch(revision) and path in SOURCE_PATHS,
            "unreviewed-policy-source")
    return get(RAW+revision+"/"+path,policy.MAX_FILE)


def generation(revision,read=source_file):
    """Produce byte-identical manifest format used by the installed bootstrap."""
    require(isinstance(revision,str) and policy.SHA.fullmatch(revision),"invalid-policy-source")
    files={name:read(revision,"scripts/"+name) for name in sorted(policy.MODULES)}
    boundary={k:read(revision,path) for k,path in BOUNDARY_PATHS.items()}
    files[policy.LOCKFILE]=boundary["dependency_sha256"]
    manifest={"source_sha":revision,"files":{name:policy.digest(raw) for name,raw in files.items() if name in policy.MODULES},
              **{name:policy.digest(raw) for name,raw in boundary.items()}}
    files["manifest.json"]=(json.dumps(manifest,sort_keys=True)+"\n").encode()
    policy.tree(files)
    return files


def live_main(get=public_get):
    row=decode(get(API+"/git/ref/heads/main",32768))
    head=row.get("object",{})
    require(row.get("ref")=="refs/heads/main" and head.get("type")=="commit" and
            isinstance(head.get("sha"),str) and policy.SHA.fullmatch(head["sha"]),"protected-main-unverified")
    return head["sha"]


def source_fence(candidate,get=public_get):
    """Allow unrelated main advancement, not a policy or signer change."""
    require(isinstance(candidate,str) and policy.SHA.fullmatch(candidate),"invalid-policy-source")
    head=live_main(get)
    if head==candidate:return True
    row=decode(get(API+"/compare/"+candidate+"..."+head+"?per_page=1",2*1024*1024))
    files=row.get("files")
    require(row.get("status")=="ahead" and row.get("merge_base_commit",{}).get("sha")==candidate and
            row.get("base_commit",{}).get("sha")==candidate and type(row.get("total_commits")) is int and
            0<row["total_commits"]<=100 and isinstance(files,list) and len(files)<300,
            "policy-lineage-unverified")
    for item in files:
        require(isinstance(item,dict) and isinstance(item.get("filename"),str) and
                ("previous_filename" not in item or isinstance(item["previous_filename"],str)),"policy-lineage-malformed")
        require(not ({item["filename"],item.get("previous_filename","")}&SOURCE_PATHS),"policy-superseded")
    return True


def owner_review_policy(get=public_get):
    """Separate GitHub administrator-set environment, outside routine Git."""
    env=decode(get(API+"/environments/"+ENVIRONMENT,65536))
    require(env.get("name")==ENVIRONMENT and env.get("can_admins_bypass") is False and
            env.get("deployment_branch_policy")=={"protected_branches":False,"custom_branch_policies":True},
            "root-review-environment-unverified")
    rules=env.get("protection_rules")
    require(isinstance(rules,list) and all(isinstance(r,dict) for r in rules),"root-review-rules-unverified")
    reviewers=[r for r in rules if r.get("type")=="required_reviewers"]
    require(len(reviewers)==1 and reviewers[0].get("prevent_self_review") is True,"root-review-independent-unverified")
    people=reviewers[0].get("reviewers")
    require(isinstance(people,list) and len(people)==1 and isinstance(people[0],dict) and
            people[0].get("type")=="User" and isinstance(people[0].get("reviewer"),dict) and
            people[0]["reviewer"].get("id")==OWNER_ID,"root-review-owner-unverified")
    branches=decode(get(API+"/environments/"+ENVIRONMENT+"/deployment-branch-policies?per_page=10",65536))
    policies=branches.get("branch_policies")
    require(branches.get("total_count")==1 and isinstance(policies,list) and len(policies)==1 and
            isinstance(policies[0],dict) and policies[0].get("name")=="main" and policies[0].get("type")=="branch",
            "root-review-branch-unverified")
    return True


def bundles(raw,get=public_get):
    data=decode(get(API+"/attestations/sha256:"+policy.digest(raw)+"?per_page=5",5*LIMIT))
    rows=data.get("attestations")
    require(isinstance(rows,list) and 0<len(rows)<=5 and all(isinstance(row,dict) and isinstance(row.get("bundle"),dict) for row in rows),"root-review-proof-missing")
    result=b"".join((json.dumps(row["bundle"],sort_keys=True,separators=(",",":"))+"\n").encode() for row in rows)
    require(0<len(result)<=LIMIT,"root-review-proof-size")
    return result


def signature_result(raw,result):
    require(isinstance(result,list) and 0<len(result)<=5,"root-review-proof-invalid")
    for record in result:
        require(isinstance(record,dict),"root-review-proof-invalid")
        verification=record.get("verificationResult",{})
        cert=verification.get("signature",{}).get("certificate",{})
        statement=verification.get("statement",{})
        if (str(cert.get("sourceRepositoryIdentifier"))==str(REPO_ID) and
            str(cert.get("sourceRepositoryOwnerIdentifier"))==str(OWNER_ID) and
            statement.get("predicateType")=="https://slsa.dev/provenance/v1" and
            any(s.get("digest",{}).get("sha256")==policy.digest(raw) for s in statement.get("subject",[]))):
            return True
    raise policy.Blocked("root-review-proof-subject-unverified")


def verify_attested(raw,bundle,source):
    # Independent verifier: must be installed outside the replaced policy.
    # No stored GH token, caller environment, source script, or shell.
    require(policy.SHA.fullmatch(source) and 0<len(bundle)<=LIMIT,"root-review-proof-invalid")
    policy.trusted(GH,0,0o755)
    for parent in GH.parents:
        stat=parent.lstat()
        require(stat.st_uid==0 and parent.is_dir() and not parent.is_symlink() and not stat.st_mode&0o022,"untrusted-gh-parent")
    with tempfile.TemporaryDirectory(prefix="shadowops-root-policy-") as name:
        work=Path(name);subject=work/"authorization.json";proof=work/"bundle.jsonl";trust=work/"trusted-root.jsonl"
        subject.write_bytes(raw);proof.write_bytes(bundle)
        env={"PATH":"/usr/bin:/bin","HOME":name,"GH_CONFIG_DIR":name,"XDG_CACHE_HOME":name,
             "LANG":"C.UTF-8","GH_PROMPT_DISABLED":"1","GH_NO_UPDATE_NOTIFIER":"1"}
        def run(*args):
            result=subprocess.run([str(GH),*args],env=env,capture_output=True,timeout=60)
            require(result.returncode==0 and 0<len(result.stdout)<=2*1024*1024,"root-review-signature-failed")
            return result.stdout
        roots=run("attestation","trusted-root")
        require(len(roots)<=LIMIT,"root-review-trust-size");trust.write_bytes(roots)
        result=run("attestation","verify",str(subject),"--bundle",str(proof),"--custom-trusted-root",str(trust),
                   "--repo",REPO,"--signer-workflow",SIGNER,"--source-ref","refs/heads/main",
                   "--source-digest",source,"--predicate-type","https://slsa.dev/provenance/v1","--format","json")
        return signature_result(raw,decode(result))


def admitted(raw,source,expected,*,get=public_get,verify=verify_attested):
    require(policy.digest(raw)==expected,"root-review-receipt-drift")
    require(source_fence(source,get) and policy.digest(source_file(source,WORKFLOW,get))==WORKFLOW_DIGEST and
            owner_review_policy(get),"root-review-signer-unverified")
    require(verify(raw,bundles(raw,get),source) is True,"root-review-signature-unverified")
    require(source_fence(source,get) and owner_review_policy(get),"root-review-policy-changed")
    return True
