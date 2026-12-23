import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_registered_custody as portal
from identity_staging_registered_reader_policy import REGISTERED_SOURCES, ROOT_ONLY_SOURCES

A="a"*40
B="b"*40
ENV={"GITHUB_SHA":A,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REPOSITORY":portal.REPO,
     "GITHUB_REF":"refs/heads/main","PORTAL_CUSTODY_CONFIRM":portal.CONFIRM,
     "PORTAL_READER_SHA":A,"PORTAL_IDENTITY_SHA":B,
     "PORTAL_READER_FILES":str(len(REGISTERED_SOURCES)+len(ROOT_ONLY_SOURCES))}


class CustodyTests(unittest.TestCase):
    def fixture(self):
        calls=[]
        result={"project":"universe-portal","status":"present","version":8,"changed":True,
                "activation":"not-verified"}
        def write(sdk,settings,vault,compartment,project,*,root,readers_compatible):
            self.assertEqual((vault,compartment,project),("fixture-vault","fixture-compartment","universe-portal"))
            self.assertTrue(readers_compatible())
            calls.append("cas")
            return result
        deps=dict(main_sha=lambda:A,public_read=lambda url,body:(200,json.dumps({
            "environment":"staging","service":"shadowops-identity","source_sha":B}).encode()),
            config=lambda *_:{"region":"eu-frankfurt-1"},
            host=lambda *_:("fixture-compartment","fixture-host"),
            vault_find=lambda *_:("fixture-vault","fixture-key","fixture-compartment"),
            expected_digests=lambda _:("fixture",),
            probe=lambda *_:calls.append("fresh-probe") or "PORTAL_REGISTERED_READERS_CURRENT",
            write=write,inspect=lambda *_args,**_kwargs:{**result,"changed":False})
        return calls,deps

    def test_workflow_no_privilege_on_pr_or_push(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/portal-registered-custody.yml").read_text()
        offline,live=workflow.split("\n  custody:\n",1)
        self.assertNotIn("secrets.",offline)
        self.assertNotIn("\n  push:",offline)
        for required in ("github.event_name == 'workflow_dispatch'", "github.ref == 'refs/heads/main'",
                         "github.repository == 'evilsysadmin/shadowops-infra'",
                         "inputs.confirm == 'CREATE_PORTAL_STAGING_PROOF'",
                         "group: shadowops-oci-host-operations","cancel-in-progress: false",
                         "environment: staging"):
            self.assertIn(required,live)
        self.assertLess(live.index("Validate explicit root proof"),live.index("setup-oci-sdk"))
        self.assertNotIn("CLOUDFLARE",live)

    def test_explicit_scope_and_readers_before_single_cas(self):
        calls,deps=self.fixture()
        result=portal.execute(object(),ENV,**deps)
        self.assertEqual(calls,["fresh-probe","cas"])
        self.assertEqual(result["reader_sha"],A)
        self.assertEqual(result["activation"],"not-verified")
        self.assertNotIn("fixture",str(result))

    def test_other_event_ref_repo_or_stale_root_block_before_cloud(self):
        for key,bad in (("GITHUB_EVENT_NAME","push"),("GITHUB_REF","refs/heads/feature"),
                        ("GITHUB_REPOSITORY","another/repo"),("PORTAL_READER_SHA",B),
                        ("PORTAL_READER_FILES","2"),("PORTAL_CUSTODY_CONFIRM","REVIEW_ONLY")):
            calls,deps=self.fixture()
            with self.subTest(key=key),self.assertRaises(portal.PortalCustodyBlocked):
                portal.execute(object(),{**ENV,key:bad},**deps)
            self.assertEqual(calls,[])

    def test_readers_and_source_fence_block_cas(self):
        for outcome in ("PORTAL_REGISTERED_READERS_OUTDATED","PORTAL_REGISTERED_READERS_MISSING",
                        "PORTAL_REGISTERED_READERS_UNSAFE"):
            calls,deps=self.fixture()
            deps["probe"]=lambda *_:outcome
            with self.assertRaises(portal.PortalCustodyBlocked):
                portal.execute(object(),ENV,**deps)
            self.assertNotIn("cas",calls)
        calls,deps=self.fixture()
        seq=iter((A,A,B))
        deps["main_sha"]=lambda:next(seq)
        with self.assertRaises(portal.PortalCustodyBlocked):
            portal.execute(object(),ENV,**deps)
        self.assertEqual(calls,["fresh-probe"])

    def test_wrong_live_identity_or_vault_scope_blocks_cas(self):
        calls,deps=self.fixture()
        deps["public_read"]=lambda *args,**kwargs:(503,b"")
        with self.assertRaises(ValueError):
            portal.execute(object(),ENV,**deps)
        self.assertEqual(calls,[])
        calls,deps=self.fixture()
        deps["vault_find"]=lambda *_:("fixture-vault","fixture-key","other")
        with self.assertRaises(portal.PortalCustodyBlocked):
            portal.execute(object(),ENV,**deps)
        self.assertEqual(calls,[])

    def test_post_cas_discrepancy_no_retry(self):
        calls,deps=self.fixture()
        deps["inspect"]=lambda *args,**kwargs:{"project":"universe-portal","status":"present","version":9}
        with self.assertRaises(portal.PortalCustodyBlocked):
            portal.execute(object(),ENV,**deps)
        self.assertEqual(calls,["fresh-probe","cas"])


if __name__=="__main__":
    unittest.main()
