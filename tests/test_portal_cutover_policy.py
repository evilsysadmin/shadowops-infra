import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_cutover_policy as policy
import portal_cutover_preflight as preflight
from test_portal_cutover_preflight import Fake, SHA


class Writer:
    account = "a"*32
    def __init__(self, client, *, fail=False):
        self.client = client
        self.fail = fail
        self.calls = []
    def request(self, method, path, value):
        self.calls.append((method,path,value))
        if self.fail:
            raise OSError("uncertain response")
        for mode, settings in value["deployment_configs"].items():
            self.client.project["deployment_configs"][mode].update(settings)
        return 200, {"name":"shadowops-universe-staging"}


def env(client):
    return {"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REPOSITORY":"evilsysadmin/shadowops-infra",
            "GITHUB_REF":"refs/heads/main","GITHUB_RUN_ATTEMPT":"1",
            "PORTAL_POLICY_CONFIRM":policy.CONFIRM,
            "PORTAL_REVIEW_DIGEST":preflight.plan(client)["review_digest"],
            "REVIEWED_INFRA_SHA":SHA,"GITHUB_SHA":SHA,
            "CLOUDFLARE_INVENTORY_READ_TOKEN":"synthetic-read",
            "CLOUDFLARE_API_TOKEN":"synthetic-write","CLOUDFLARE_ACCOUNT_ID":client.account}


class ApplyTests(unittest.TestCase):
    def test_dispatch_digest_halves_reconstruct_full_review_without_truncation(self):
        full=env(Fake())["PORTAL_REVIEW_DIGEST"]
        digest=full.removeprefix("sha256:")
        self.assertEqual(len(digest),64)
        parts={"PORTAL_REVIEW_DIGEST_A":digest[:32],"PORTAL_REVIEW_DIGEST_B":digest[32:]}
        self.assertEqual(policy.review_from_parts(parts),full)
        # Truncation, prefix or concatenation in a single input may never pass.
        for value in (digest[:31],digest,"sha256:"+digest[:32],"A"*32,""):
            invalid={**parts,"PORTAL_REVIEW_DIGEST_A":value}
            with self.assertRaises(policy.ApplyBlocked):
                policy.review_from_parts(invalid)
        swapped={"PORTAL_REVIEW_DIGEST_A":digest[32:],"PORTAL_REVIEW_DIGEST_B":digest[:32]}
        client=Fake();writer=Writer(client)
        settings={**env(client),"PORTAL_REVIEW_DIGEST":policy.review_from_parts(swapped)}
        with self.assertRaises(policy.ApplyBlocked):
            policy.apply(client,writer,env=settings,fence=lambda:None)
        self.assertEqual(writer.calls,[])

    def test_exact_single_patch_preserves_predecessor_and_binding_absence(self):
        client = Fake()
        writer = Writer(client)
        result = policy.apply(client,writer,env=env(client),fence=lambda:None)
        self.assertEqual(result["status"],"policy-only-reconciled")
        self.assertFalse(result["publication_authorized"])
        self.assertFalse(result["policy_drift"])
        self.assertEqual(result["canonical_sha"],SHA)
        self.assertEqual(len(writer.calls),1)
        method,path,payload = writer.calls[0]
        self.assertEqual(method,"PATCH")
        self.assertEqual(path,"/accounts/"+client.account+"/pages/projects/shadowops-universe-staging")
        self.assertEqual(payload,{"deployment_configs":{
            "production":{"fail_open":False,"compatibility_flags":["global_fetch_strictly_public"]},
            "preview":{"fail_open":False,"compatibility_flags":["global_fetch_strictly_public"]}}})

    def test_dispatch_review_and_distinct_tokens_required(self):
        for key,value in (("GITHUB_EVENT_NAME","push"),("GITHUB_REF","refs/heads/other"),
                          ("PORTAL_POLICY_CONFIRM","no"),("PORTAL_REVIEW_DIGEST","sha256:"+"b"*64),
                          ("GITHUB_RUN_ATTEMPT","2"),("REVIEWED_INFRA_SHA","b"*40),
                          ("CLOUDFLARE_API_TOKEN","synthetic-read")):
            client = Fake()
            writer = Writer(client)
            settings = env(client);settings[key]=value
            with self.subTest(key=key),self.assertRaises(policy.ApplyBlocked):
                policy.apply(client,writer,env=settings,fence=lambda:None)
            self.assertEqual(writer.calls,[])

    def test_bound_portal_never_gets_policy_patch(self):
        client = Fake()
        client.project["deployment_configs"]["production"]["env_vars"] = {
            preflight.BINDING:{"type":"secret_text"}}
        writer = Writer(client)
        with self.assertRaises(policy.ApplyBlocked):
            policy.apply(client,writer,env=env(client),fence=lambda:None)
        self.assertEqual(writer.calls,[])

    def test_already_converged_no_mutation(self):
        client = Fake()
        for cfg in client.project["deployment_configs"].values():
            cfg.update(fail_open=False,compatibility_flags=["global_fetch_strictly_public"])
        writer = Writer(client)
        self.assertEqual(policy.apply(client,writer,env=env(client),fence=lambda:None)["status"],
                         "already-fail-closed")
        self.assertEqual(writer.calls,[])

    def test_uncertain_mutation_never_retried(self):
        client = Fake()
        writer = Writer(client,fail=True)
        with self.assertRaises(OSError):
            policy.apply(client,writer,env=env(client),fence=lambda:None)
        self.assertEqual(len(writer.calls),1)

    def test_changed_predecessor_before_write_blocks(self):
        client=Fake()
        writer=Writer(client)
        reviewed=env(client)
        original=client.get
        count=0
        def get(path):
            nonlocal count
            if path.endswith("/pages/projects/shadowops-universe-staging"):
                count+=1
                if count==2:
                    client.project["canonical_deployment"]["id"]="22345678-1234-4234-8123-123456789abc"
            return original(path)
        client.get=get
        with self.assertRaises(policy.ApplyBlocked):
            policy.apply(client,writer,env=reviewed,fence=lambda:None)
        self.assertEqual(writer.calls,[])


if __name__ == "__main__":
    unittest.main()
