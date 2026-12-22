from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_holding_release as rollback
import project_registered_holding as holding
from test_portal_cutover_preflight import Fake, SHA, DEPLOYMENT, HOST, TARGET


class HoldingTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dest=Path(tmp.name)/"holding"
        self.package=rollback.prepare(self.dest,SHA)

    def fake_holding(self):
        client=Fake()
        for cfg in client.project["deployment_configs"].values():
            cfg.update(fail_open=False,compatibility_flags=["global_fetch_strictly_public"])
        client.project["canonical_deployment"]["deployment_trigger"]["metadata"]["commit_message"]=self.package["commit_message"]
        return client

    def test_exact_common_deny_only_bytes_and_deterministic_receipt(self):
        self.assertEqual(self.package,rollback.verify(self.dest,SHA))
        self.assertEqual({p.name:p.read_bytes() for p in self.dest.iterdir()},holding.FILES)
        self.assertFalse(self.package["game_ready"])
        self.assertFalse(self.package["publication_authorized"])
        self.assertNotEqual(rollback.verify(self.dest,"b"*40)["commit_message"],self.package["commit_message"])

    def test_refuses_any_extra_static_files_or_worker_tampering(self):
        extra=self.dest/"catalog.json"
        extra.write_text("{}")
        with self.assertRaises(rollback.RollbackBlocked):rollback.verify(self.dest,SHA)
        extra.unlink()
        (self.dest/"_worker.js").write_bytes(b"bad")
        with self.assertRaises(rollback.RollbackBlocked):rollback.verify(self.dest,SHA)

    def test_observe_pins_exact_predecessor_and_checks_canonical_and_alias(self):
        client=self.fake_holding()
        checks=[]
        result=rollback.observe(self.dest,SHA,client,check=lambda *a: checks.append(a))
        self.assertEqual({a[0] for a in checks},{HOST,TARGET})
        self.assertIn((HOST,"/release.json","GET"),checks)
        self.assertIn((TARGET,"/api/universe-portal/session","POST"),checks)
        self.assertEqual(len(checks),len(rollback.PATHS)*6)
        self.assertEqual(result["deployment_id"],DEPLOYMENT)
        self.assertEqual(result["guest_checks"],len(checks))
        self.assertFalse(result["publication_authorized"])

    def test_same_git_sha_old_static_metadata_not_a_rollback(self):
        client=self.fake_holding()
        client.project["canonical_deployment"]["deployment_trigger"]["metadata"]["commit_message"]="old public release"
        with self.assertRaises(rollback.RollbackBlocked):
            rollback.observe(self.dest,SHA,client,check=lambda *a:self.fail("must not probe old release"))

    def test_fail_open_or_failed_guest_check_blocks_receipt(self):
        client=self.fake_holding()
        client.project["deployment_configs"]["preview"]["fail_open"]=True
        with self.assertRaises(rollback.RollbackBlocked):
            rollback.observe(self.dest,SHA,client,check=lambda *a:self.fail("must not probe fail-open"))
        def denied(*a):
            raise holding.HoldingBlocked("guest denial not verified")
        with self.assertRaises(holding.HoldingBlocked):
            rollback.observe(self.dest,SHA,self.fake_holding(),check=denied)

    def test_only_complete_successful_matrix_is_accepted_after_transient_denial(self):
        calls=[]
        failed=False
        def probe(*target):
            nonlocal failed
            calls.append(target)
            if not failed and target[1:]==("/release.json","HEAD"):
                failed=True
                raise holding.HoldingBlocked("transient guest response")
        count=rollback.denial_matrix(probe,pause=lambda _:None)
        self.assertTrue(failed)
        self.assertEqual(count,len(rollback.PATHS)*6)
        self.assertEqual(len(calls),count*2)

    def test_changed_canonical_after_guest_denial_blocks_receipt(self):
        client=self.fake_holding()
        def move(*a):
            client.project["canonical_deployment"]["id"]="22345678-1234-4234-8123-123456789abc"
        with self.assertRaises(rollback.RollbackBlocked):
            rollback.observe(self.dest,SHA,client,check=move)


if __name__ == "__main__":
    unittest.main()
