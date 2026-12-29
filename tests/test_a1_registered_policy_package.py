import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_policy_package as p
import a1_registered_policy_transition as policy

SHA="a"*40
LATER="b"*40
ROOT=Path(__file__).resolve().parents[1]

def raw(obj):return json.dumps(obj).encode()

def environment():return {"name":p.ENVIRONMENT,"can_admins_bypass":False,
    "deployment_branch_policy":{"protected_branches":False,"custom_branch_policies":True},
    "protection_rules":[{"type":"required_reviewers","prevent_self_review":True,
        "reviewers":[{"type":"User","reviewer":{"id":p.OWNER_ID}}]}, {"type":"branch_policy"}]}

def branches():return {"total_count":1,"branch_policies":[{"name":"main","type":"branch"}]}

def getter(*,head=SHA,files=None,env=None,branch=None,workflow=None):
    def get(url,limit):
        if url==p.API+"/git/ref/heads/main":return raw({"ref":"refs/heads/main","object":{"type":"commit","sha":head}})
        if url.startswith(p.API+"/compare/"):
            return raw({"status":"ahead","base_commit":{"sha":SHA},"merge_base_commit":{"sha":SHA},
                        "total_commits":1,"files":files if files is not None else [{"filename":"docs/unrelated.md"}]})
        if url==p.API+"/environments/"+p.ENVIRONMENT:return raw(environment() if env is None else env)
        if url==p.API+"/environments/"+p.ENVIRONMENT+"/deployment-branch-policies?per_page=10":return raw(branches() if branch is None else branch)
        if url==p.RAW+SHA+"/"+p.WORKFLOW:return (ROOT/p.WORKFLOW).read_bytes() if workflow is None else workflow
        if url.startswith(p.API+"/attestations/sha256:"):return raw({"attestations":[{"bundle":{"reviewed":True}}]})
        raise AssertionError(url)
    return get

class Package(unittest.TestCase):
    def test_pinned_workflow_and_exact_generation(self):
        self.assertEqual(p.WORKFLOW_DIGEST,policy.digest((ROOT/p.WORKFLOW).read_bytes()))
        calls=[]
        def read(sha,path):calls.append((sha,path));return (ROOT/path).read_bytes()
        result=p.generation(SHA,read)
        self.assertEqual(set(result),policy.NAMES)
        self.assertEqual({path for _,path in calls},p.SOURCE_PATHS-{p.WORKFLOW})
        self.assertEqual(policy.tree(result)["source_sha"],SHA)
        with self.assertRaises(policy.Blocked):p.source_file(SHA,"/etc/passwd",Mock())
    def test_only_exact_independent_owner_review_main_no_bypass(self):
        self.assertTrue(p.owner_review_policy(getter()))
        for change in ({"can_admins_bypass":True},{"deployment_branch_policy":None},
                       {"protection_rules":[{"type":"required_reviewers","prevent_self_review":False,"reviewers":[]}]}):
            with self.assertRaises(policy.Blocked):p.owner_review_policy(getter(env={**environment(),**change}))
        for rule in ({"total_count":2,"branch_policies":[]},{"total_count":1,"branch_policies":[{"name":"*","type":"branch"}]},
                     {"total_count":1,"branch_policies":[{"name":"main","type":"tag"}]}):
            with self.assertRaises(policy.Blocked):p.owner_review_policy(getter(branch=rule))
        for who in ({"type":"Team","reviewer":{"id":p.OWNER_ID}},{"type":"User","reviewer":{"id":1}}):
            env=environment();env["protection_rules"][0]["reviewers"]=[who]
            with self.assertRaises(policy.Blocked):p.owner_review_policy(getter(env=env))
    def test_unrelated_main_advancement_only(self):
        self.assertTrue(p.source_fence(SHA,getter(head=LATER)))
        for name in p.SOURCE_PATHS:
            with self.assertRaises(policy.Blocked):p.source_fence(SHA,getter(head=LATER,files=[{"filename":name}]))
            with self.assertRaises(policy.Blocked):p.source_fence(SHA,getter(head=LATER,files=[{"filename":"docs/renamed","previous_filename":name}]))
        with self.assertRaises(policy.Blocked):p.source_fence(SHA,getter(head=LATER,files=[{"filename":"docs/x"}]*300))
    def test_exact_signer_policy_and_attested_bytes(self):
        signed=b'canonical-review';digest=policy.digest(signed);verify=Mock(return_value=True)
        self.assertTrue(p.admitted(signed,SHA,digest,get=getter(),verify=verify));verify.assert_called_once()
        args=verify.call_args.args;self.assertEqual(args[0],signed);self.assertEqual(args[2],SHA)
        with self.assertRaises(policy.Blocked):p.admitted(signed,SHA,digest,get=getter(workflow=b"altered"),verify=verify)
        with self.assertRaises(policy.Blocked):p.admitted(signed,SHA,digest,get=getter(),verify=Mock(return_value=False))
    def test_signature_subject_and_repository_identifiers(self):
        signed=b'canonical-review';cert={"sourceRepositoryIdentifier":str(p.REPO_ID),"sourceRepositoryOwnerIdentifier":str(p.OWNER_ID)}
        def result(c=cert,d=policy.digest(signed)):
            return [{"verificationResult":{"signature":{"certificate":c},"statement":{
                "predicateType":"https://slsa.dev/provenance/v1","subject":[{"digest":{"sha256":d}}]}}}]
        self.assertTrue(p.signature_result(signed,result()))
        with self.assertRaises(policy.Blocked):p.signature_result(signed,result(d="0"*64))
        with self.assertRaises(policy.Blocked):p.signature_result(signed,result(c={**cert,"sourceRepositoryIdentifier":"1"}))

if __name__=="__main__":unittest.main()
