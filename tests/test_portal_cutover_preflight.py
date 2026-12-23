import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_cutover_preflight as cutover
import project_pages_inventory as pages

SHA = "a"*40
DEPLOYMENT = "12345678-1234-4234-8123-123456789abc"
TARGET = "shadowops-universe-staging.pages.dev"
HOST = "staging.shadowops.dpdns.org"


class Fake:
    account = "a"*32

    def __init__(self):
        cfg = {"fail_open": True, "compatibility_flags": [], "env_vars": {}}
        self.project = {"name":"shadowops-universe-staging","production_branch":"main",
                        "source":None,"subdomain":TARGET,"domains":[HOST],
                        "deployment_configs":{"production":copy.deepcopy(cfg),
                                              "preview":copy.deepcopy(cfg)},
                        "canonical_deployment":{"id":DEPLOYMENT,"environment":"production",
                            "is_skipped":False,"latest_stage":{"status":"success"},
                            "deployment_trigger":{"type":"ad_hoc","metadata":{
                                "commit_hash":SHA,"branch":"main","commit_dirty":False}}}}
        self.dns = [{"name":HOST,"type":"CNAME","content":TARGET,"proxied":True}]
        self.calls = []

    def get(self, path):
        self.calls.append(path)
        if path.startswith("/zones?"):
            return [{"name":"shadowops.dpdns.org","id":"zone"}]
        if "/dns_records?" in path:
            return self.dns
        if path.endswith("/pages/projects/shadowops-universe-staging"):
            return self.project
        if path.endswith("/domains/"+HOST):
            return {"name":HOST,"status":"active"}
        raise AssertionError(path)


class CutoverTests(unittest.TestCase):
    def test_explicit_root_staging_preflight_and_policy_drift(self):
        client = Fake()
        result = cutover.plan(client)
        self.assertEqual(result["canonical_sha"], SHA)
        self.assertFalse(result["publication_authorized"])
        self.assertTrue(result["policy_drift"])
        self.assertEqual(result["binding"], "absent")
        self.assertIn("review-fail-closed-policy", result["prerequisites"])
        self.assertIn("prove-sealed-or-deny-only-rollback", result["prerequisites"])
        self.assertNotIn(DEPLOYMENT, str(result))
        self.assertEqual(len(client.calls),4)

    def test_production_and_other_staging_origins_not_admitted(self):
        client = Fake()
        self.assertRaises(pages.InventoryError, pages._inspect, client,
                          project_name="shadowops-universe-staging", hostname=HOST)
        client.project["domains"].append("shadowops.dpdns.org")
        self.assertRaises(pages.InventoryError, cutover.plan, client)
        client = Fake()
        client.dns[0]["content"] = "foreign.pages.dev"
        self.assertRaises(pages.InventoryError, cutover.plan, client)

    def test_converged_policy_and_own_binding_never_means_identity_proof(self):
        client = Fake()
        for cfg in client.project["deployment_configs"].values():
            cfg.update(fail_open=False,compatibility_flags=["global_fetch_strictly_public"])
        client.project["deployment_configs"]["production"]["env_vars"] = {
            cutover.BINDING:{"type":"secret_text","value":"synthetic-private-value"}}
        result = cutover.plan(client)
        self.assertFalse(result["policy_drift"])
        self.assertEqual(result["binding"], "configured-unverified")
        self.assertNotIn("synthetic-private-value",str(result))
        self.assertFalse(result["publication_authorized"])
        self.assertIn("prove-live-identity-session",result["prerequisites"])

    def test_pages_analytics_presence_never_outputs_provider_tokens(self):
        client=Fake()
        self.assertEqual(cutover.plan(client)["pages_web_analytics"],"not-observed")
        client.project["build_config"]={"web_analytics_tag":"fixture-private-tag",
                                        "web_analytics_token":"fixture-private-token"}
        result=cutover.plan(client)
        self.assertEqual(result["pages_web_analytics"],"configured")
        self.assertNotIn("fixture-private",str(result))

    def test_refuses_foreign_binding_or_unsafe_fetch(self):
        for mode, field, value in (
            ("preview","env_vars",{cutover.BINDING:{"type":"secret_text"}}),
            ("production","env_vars",{"OTHER":{"type":"secret_text"}}),
            ("production","env_vars",{cutover.BINDING:{"type":"plain_text"}}),
            ("production","services",[{}]),
            ("preview","compatibility_flags",["global_fetch_private_origin"]),
        ):
            client = Fake()
            client.project["deployment_configs"][mode][field] = value
            with self.subTest(field=field), self.assertRaises(cutover.CutoverBlocked):
                cutover.plan(client)

    def test_digest_changes_if_predecessor_or_observed_policy_changes(self):
        client = Fake()
        prior = cutover.plan(client)["review_digest"]
        client.project["canonical_deployment"]["id"] = "22345678-1234-4234-8123-123456789abc"
        self.assertNotEqual(cutover.plan(client)["review_digest"], prior)
        prior = cutover.plan(client)["review_digest"]
        client.project["deployment_configs"]["production"]["fail_open"] = False
        self.assertNotEqual(cutover.plan(client)["review_digest"], prior)

    def test_unverified_predecessor_blocks(self):
        client = Fake()
        client.project["canonical_deployment"]["latest_stage"]["status"] = "failure"
        with self.assertRaises(pages.InventoryError):
            cutover.plan(client)


if __name__ == "__main__":
    unittest.main()
