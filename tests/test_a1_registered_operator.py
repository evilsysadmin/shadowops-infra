"""Orchestrator with real durable journal, synthetic private evidence only."""
from contextlib import contextmanager
from datetime import datetime,timedelta,timezone
from pathlib import Path
import copy
import os
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_registered_operator as o
import a1_component_consumer as component
import a1_component_package as pkg
import a1_release_gate as gate
import a1_registered_release_adapter as adapter

NOW=datetime(2026,12,29,tzinfo=timezone.utc)
SHA="a"*40
LANE="registered-tactical"
PROJECT=adapter.LANES[LANE]

class OperatorTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.journal=gate.Journal(component.Store(Path(self.temp.name),os.geteuid()))
        self.journal.initialize()
        contract=adapter.contract_digest(PROJECT,ROOT)
        def release(n,letter):
            return {"generation":n,"source_sha":letter*40,"image_digest":"sha256:"+letter*64,
                    "contract_digest":contract}
        self.tx=gate.transaction(LANE,release(2,"b"),release(1,"c"))
        self.live=self.tx["predecessor"]
        self.head=SHA;self.game=self.tx["candidate"]["source_sha"]
        self.policy={"fixture":"hash"}
        self.held=False
        self.backup=Mock(side_effect=self.receipt)
        self.existing=Mock(side_effect=self.receipt)
        self.auth=Mock(side_effect=self.authenticate)
        self.attest=Mock(return_value=True)
        self.pull=Mock()
        self.cached=Mock()
        self.custody=Mock(return_value=True)
        self.capacity=Mock(return_value=True)
        self.equivalent=Mock(return_value=False)
        self.op=o.Operator(self.journal,policy=lambda:self.policy.copy(),host_guard=self.guard,
            read_backup=self.backup,read_existing_backup=self.existing,custody_check=self.custody,
            authenticated=self.auth,now=lambda:NOW,fetch=lambda lane:(SHA,copy.deepcopy(self.tx)),
            main=lambda repo:self.head if repo==o.INFRA else self.game,attest=self.attest,
            read_snapshot=self.snapshot,initial=self.initial,projection=self.project,
            capacity=self.capacity,cached=self.cached,pull=self.pull,identity=lambda *a:True,equivalent=self.equivalent,
            observe_backup=Mock(return_value={"local_checkpoint":"absent","effective_reader":"verified","restore_image":"absent","reader_phase":"verified"}))
        self.switch=Mock(side_effect=self.switcher)
        self.patcher=patch.object(adapter,"switch",self.switch)
        self.patcher.start();self.addCleanup(self.patcher.stop)
    def test_installed_legacy_launcher_uses_complete_package_custody(self):
        import a1_registered_backup_host as host
        legacy=Mock(side_effect=AssertionError("legacy full metadata forbidden"))
        with patch.object(host,"verify_custody",return_value=True) as fixed:
            actual=o.Operator(self.journal,policy=lambda:self.policy.copy(),host_guard=self.guard,
                read_backup=self.backup,read_existing_backup=self.existing,
                verify_custody=legacy,authenticated=self.auth)
            self.assertTrue(actual.custody(PROJECT,ROOT))
            fixed.assert_called_once_with(PROJECT,ROOT)
        legacy.assert_not_called()

    @contextmanager
    def guard(self):
        self.assertFalse(self.held)
        self.held=True
        try:yield
        finally:self.held=False
    @contextmanager
    def snapshot(self,project,sha,installed_hashes):
        self.assertEqual(project,PROJECT)
        self.assertEqual(sha,self.head)
        self.assertEqual(installed_hashes,self.policy)
        yield ROOT
    def initial(self,project,source,digest,root):
        self.project(project,source,digest,root)
        return {"project":project,"first_receipt_verified":True,"image_digest_verified":True,
                "ready":True,"writes":0}
    def project(self,project,source,digest,root):
        self.assertTrue(self.held)
        self.assertEqual((project,source,digest),(PROJECT,self.live["source_sha"],self.live["image_digest"]))
    def receipt(self,project,root,tx):
        self.assertTrue(self.held)
        self.assertEqual(tx,self.tx)
        h="sha256:"+"d"*64
        return {"transaction":tx["id"],"release":tx["predecessor"],"scope":project,
                "backup_sha256":h,"restored_sha256":h,"ciphertext_sha256":"sha256:"+"e"*64,
                "created_at":NOW.isoformat().replace("+00:00","Z"),
                "retained_until":(NOW+timedelta(days=8)).isoformat().replace("+00:00","Z"),
                "custody_verified":True,"restore_verified":True,"scope_isolated":True,
                "remote_readback_verified":True,"retention_rule_observed":True}
    def authenticate(self,project,root,tx,outcome):
        self.assertTrue(self.held)
        if outcome=="candidate-failed":
            return {"transaction":tx["id"],"release":tx["candidate"],"outcome":outcome,
                    "authenticated_journey":False,"health":True}
        return gate.expected_receipt(tx,outcome)
    def switcher(self,lane,old,new,root):
        self.assertTrue(self.held)
        self.assertEqual(old,self.live)
        active=self.journal.load()["active"]
        self.assertIn(active["phase"],("applying","rolling-back"))
        self.live=new
        return "registered-api-ready"
    def test_plan_is_read_only_and_exact_both_images(self):
        result=self.op.plan(LANE)
        self.assertEqual(result["phase"],"predecessor-exact")
        self.assertFalse(result["deployment_authorized"])
        self.assertEqual(self.attest.call_count,2)
        self.assertEqual(result["backup_preflight"],{"custody":"verified","local_checkpoint":"absent",
                         "effective_reader":"verified","restore_image":"absent","reader_phase":"verified"})
        self.backup.assert_not_called();self.auth.assert_not_called()
        self.pull.assert_not_called();self.switch.assert_not_called()
        self.assertIsNone(self.journal.load()["active"])
    def test_plan_reports_unverified_preflight_without_turning_it_into_authority(self):
        self.custody.side_effect=ValueError("private fixture")
        self.op.observe_backup.side_effect=ValueError("private fixture")
        row=self.op.plan(LANE)
        self.assertEqual(row["backup_preflight"],dict.fromkeys(("custody","local_checkpoint","effective_reader","restore_image","reader_phase"),"unverified"))
        self.assertFalse(row["backup_verified"])
        self.assertFalse(row["deployment_authorized"])
        self.assertEqual(row["writes"],0)
        self.backup.assert_not_called();self.pull.assert_not_called();self.switch.assert_not_called()

    def test_apply_failure_emits_only_stage_not_exception(self):
        import contextlib,io
        self.backup.side_effect=pkg.Blocked("backup-isolated-restore")
        out=io.StringIO()
        with contextlib.redirect_stderr(out),self.assertRaises(pkg.Blocked):self.op.apply(LANE)
        self.assertEqual(out.getvalue(),"REGISTERED_CONTROL_STAGE backup-isolated-restore\n")
        self.assertIsNone(self.journal.load()["active"])
        self.switch.assert_not_called()

    def test_plan_reuses_only_proven_tactical_component_after_frontend_change(self):
        self.game="e"*40
        self.equivalent.return_value=True
        result=self.op.plan(LANE)
        self.assertEqual(result["candidate_sha"],self.tx["candidate"]["source_sha"])
        self.assertEqual(result["writes"],0)
        self.equivalent.assert_called_once()
        self.assertEqual(self.equivalent.call_args.args[1:],(self.tx["candidate"]["source_sha"],self.game))
        self.pull.assert_not_called();self.switch.assert_not_called();self.backup.assert_not_called()
        self.game="f"*40
        self.equivalent.return_value=False
        with self.assertRaisesRegex(pkg.Blocked,"registered-candidate-source-changed"):
            self.op.plan(LANE)
        self.assertIsNone(self.journal.load()["active"])

    def test_component_proof_never_authorizes_a_moving_ref_or_other_lane(self):
        self.game="e"*40
        def move(*_):
            self.game="f"*40
            return True
        self.equivalent.side_effect=move
        with self.assertRaisesRegex(pkg.Blocked,"registered-candidate-source-changed"):
            self.op.plan(LANE)
        self.assertIsNone(self.journal.load()["active"])
        self.equivalent.reset_mock()
        other=copy.deepcopy(self.tx);other["lane"]="registered-tactics"
        with self.assertRaisesRegex(pkg.Blocked,"registered-candidate-source-changed"):
            self.op._fence(SHA,self.policy,{"source_repository":"evilsysadmin/tactics-of-matthias"},other)
        self.equivalent.assert_not_called()
        self.switch.assert_not_called();self.backup.assert_not_called()

    def test_root_challenge_precedes_browser_and_attested_success_is_exact(self):
        import a1_registered_auth_evidence as proof
        front="f"*40
        encoded=self.op.challenge(LANE,"predecessor-verified",front,front)
        challenge=proof.from_token(encoded)
        self.assertEqual(challenge["transaction"],self.tx["id"])
        self.assertEqual(challenge["release"],proof.public_release(self.tx["predecessor"]))
        self.backup.assert_not_called();self.pull.assert_not_called();self.switch.assert_not_called()
        fetch=Mock(return_value=b"bundle");signature=Mock(return_value=True)
        self.op.auth=o.signed_authenticator(self.journal,main=self.op.main,projection=self.project,
                                            clock=lambda:NOW,fetch=fetch,verify_signed=signature,local_failure=Mock(side_effect=pkg.Blocked("no definite failure")))
        self.assertEqual(self.op.apply(LANE),"awaiting-authenticated-verification")
        fetch.assert_called_once_with(proof.receipt(challenge))
        self.game="e"*40
        self.head="9"*40
        next_challenge=proof.from_token(self.op.challenge(LANE,"committed",front,front))
        self.assertEqual(next_challenge["infra_sha"],self.head)
        self.assertEqual(next_challenge["release"],proof.public_release(self.tx["candidate"]))
        with self.assertRaises(pkg.Blocked):self.op.rollback(LANE)
        self.assertEqual(self.op.settle(LANE,"committed"),"committed")
        self.assertEqual(self.switch.call_count,1)

    def test_apply_settle_and_no_replay_after_terminal(self):
        self.assertEqual(self.op.apply(LANE),"awaiting-authenticated-verification")
        self.assertEqual(self.live,self.tx["candidate"])
        self.assertEqual(self.op.plan(LANE)["phase"],"recover-active-intent-first")
        with self.assertRaises(pkg.Blocked):self.op.apply(LANE)
        # Main may advance while a durable transaction is verified.
        self.head="f"*40;self.game="e"*40
        self.assertEqual(self.op.settle(LANE,"committed"),"committed")
        self.head=SHA;self.game=self.tx["candidate"]["source_sha"]
        self.assertEqual(self.op.apply(LANE),"already-committed")
        self.assertEqual(self.op.plan(LANE)["phase"],"already-committed")
        self.assertEqual(self.switch.call_count,1)
        self.assertEqual(self.backup.call_count,1)
    def test_backup_auth_and_main_fences_before_switch(self):
        self.backup.side_effect=lambda *a:{}
        with self.assertRaises(pkg.Blocked):self.op.apply(LANE)
        self.backup.side_effect=self.receipt
        self.auth.side_effect=lambda *a:{}
        with self.assertRaises(pkg.Blocked):self.op.apply(LANE)
        self.auth.side_effect=self.authenticate
        def drift(*a):
            self.game="f"*40
            return self.receipt(*a)
        self.backup.side_effect=drift
        with self.assertRaises(pkg.Blocked):self.op.apply(LANE)
        self.assertIsNone(self.journal.load()["active"])
        self.pull.assert_not_called();self.switch.assert_not_called()
    def test_rollback_uses_existing_backup_not_candidate_snapshot(self):
        self.op.apply(LANE);self.head="f"*40;self.game="e"*40
        self.assertEqual(self.op.rollback(LANE),"awaiting-authenticated-rollback-verification")
        self.assertEqual(self.live,self.tx["predecessor"])
        self.assertEqual(self.op.settle(LANE,"rolled-back"),"rolled-back")
        self.assertEqual(self.switch.call_count,2)
        self.assertEqual(self.backup.call_count,1)
        self.assertEqual(self.existing.call_count,1)
        self.head=SHA;self.game=self.tx["candidate"]["source_sha"]
        self.assertEqual(self.op.apply(LANE),"already-rolled-back")
        self.assertEqual(self.switch.call_count,2)
    def test_unknown_failure_or_wrong_lane_never_rollback(self):
        self.op.apply(LANE)
        self.auth.side_effect=lambda *a:{}
        with self.assertRaises(pkg.Blocked):self.op.rollback(LANE)
        with self.assertRaises(pkg.Blocked):self.op.settle("registered-tactics","committed")
        self.assertEqual(self.switch.call_count,1)

if __name__=="__main__":unittest.main()
