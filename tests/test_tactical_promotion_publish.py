import json
import io
from contextlib import redirect_stderr
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import tactical_promotion_publish as adapter
import project_release_admission as admission

A, B = "a"*40, "b"*40
DIGEST = "sha256:" + "f"*64
ID = "55555555-5555-4555-8555-555555555555"
OTHER_ID = "66666666-6666-4666-8666-666666666666"
LIVE = (A, ID)
POLICY = admission.ReleasePolicy("evilsysadmin/tactical-shadowops", "ci.yml",
    (("validate", frozenset({"Build"})),), "tactical-staging-", 31457280)
PLAN = {"status":"candidate-admitted","canonical_sha":A,"source_sha":B,
        "observed_head_sha":B,"latest_head_sha":B,"archive":"not-verified",
        "publish_authorized":False,"proof":{"source_sha":B,"run_id":12,
        "artifact_id":34,"artifact_digest":DIGEST,"artifact_name":"tactical-staging-"+B}}
WORKFLOW = Path(__file__).resolve().parents[1]/".github/workflows/tactical-staging.yml"

class PromotionPublisherTests(unittest.TestCase):
    def test_blocked_reason_uses_fixed_codes_and_never_logs_unknown_exception_text(self):
        for exc, reason in (
            (admission.AdmissionError("Source API response too large"), "github-response-budget"),
            (admission.AdmissionError("Required source CI step skipped"), "source-ci-steps"),
            (admission.AdmissionError("Pinned canonical deployment changed"), "canonical-changed"),
            (admission.SourceGithubUnavailable("private-provider-payload"), "github-unavailable"),
            (admission.AdmissionError("private-provider-payload"), "unclassified-admission"),
            (ValueError("private-provider-payload"), "unclassified"),
        ):
            with self.subTest(reason=reason):
                stderr = io.StringIO()
                with patch.object(adapter, "policy_and_reader", side_effect=exc), redirect_stderr(stderr):
                    self.assertEqual(adapter.main(), 1)
                self.assertEqual(stderr.getvalue(), "TACTICAL_PROMOTION_BLOCKED type="
                                 + type(exc).__name__ + " reason=" + reason + "\n")
                self.assertNotIn("private-provider-payload", stderr.getvalue())

    def test_adapter_delegates_to_shared_engine_and_preserves_output_contract(self):
        observe = Mock(return_value=LIVE)
        pin = Path("unused-pin.json")
        with patch.object(adapter.promotion, "select_pinned_candidate",
                          return_value={"plan": PLAN}) as select:
            result = adapter.select("reader", POLICY, observe, pin)
            select.assert_called_once_with("reader", POLICY, observe, pin, candidate=None)
            self.assertEqual(result, {"admitted": "true", "promotion": "true",
                                     "source_sha": B, "run_id": 12,
                                     "artifact_id": 34, "artifact_digest": DIGEST})
            select.return_value = None
            self.assertEqual(adapter.select("reader", POLICY, observe, pin), {"admitted": "false"})
        receipt = {"status": "candidate-revalidated", "publish_authorized": False}
        with patch.object(adapter.promotion, "revalidate_pinned_candidate",
                          return_value=receipt) as fence:
            self.assertIs(adapter.fence("reader", POLICY, observe, pin, B, DIGEST), receipt)
            fence.assert_called_once_with("reader", POLICY, observe, pin, B, DIGEST)
        observe.assert_not_called()

    def test_select_pins_exact_artifact_after_revalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            observe = Mock(return_value=LIVE)
            with patch.object(adapter.promotion,"plan_promotion",return_value=PLAN), \
                 patch.object(adapter.promotion,"revalidate_promotion") as verify:
                output = adapter.select("reader",POLICY,observe,pin)
            stored = adapter.promotion.load_pin(pin, POLICY, B, DIGEST)
            self.assertEqual(stored["plan"], PLAN)
            self.assertEqual(stored["canonical_deployment_id"], ID)
            self.assertEqual(stored["repository"], POLICY.repository)
            self.assertEqual(stored["workflow"], POLICY.workflow)
            verify.assert_called_once()
            self.assertEqual(verify.call_args.args[:3], ("reader", POLICY, PLAN))
            self.assertEqual(verify.call_args.args[3](), A)
            self.assertEqual(output,{"admitted":"true","promotion":"true","source_sha":B,
                                    "run_id":12,"artifact_id":34,"artifact_digest":DIGEST})

    def test_no_candidate_is_noop_without_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            with patch.object(adapter.promotion,"plan_promotion",return_value={
                "status":"no-forward-green-candidate"}), \
                 patch.object(adapter.promotion,"revalidate_promotion") as verify:
                self.assertEqual(adapter.select(None,POLICY,lambda:LIVE,pin),{"admitted":"false"})
            verify.assert_not_called()
            self.assertFalse(pin.exists())

    def test_failed_revalidation_never_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            with patch.object(adapter.promotion,"plan_promotion",return_value=PLAN), \
                 patch.object(adapter.promotion,"revalidate_promotion",
                             side_effect=admission.AdmissionError("changed canonical")):
                with self.assertRaises(admission.AdmissionError):
                    adapter.select(None,POLICY,lambda:LIVE,pin)
            self.assertFalse(pin.exists())

    def test_fence_rejects_substituted_package_and_missing_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            with self.assertRaises(admission.AdmissionError):
                adapter.fence(None,POLICY,lambda:LIVE,pin,B,DIGEST)
            adapter.promotion.write_pin(pin, POLICY, PLAN, ID)
            for sha,digest in ((A,DIGEST),(B,"sha256:"+"e"*64)):
                with self.assertRaises(admission.AdmissionError):
                    adapter.fence(None,POLICY,lambda:LIVE,pin,sha,digest)
            observe = lambda:LIVE
            with patch.object(adapter.promotion,"revalidate_promotion") as verify:
                adapter.fence("reader",POLICY,observe,pin,B,DIGEST)
                verify.assert_called_once()
                self.assertEqual(verify.call_args.args[:3], ("reader", POLICY, PLAN))
                self.assertEqual(verify.call_args.args[3](), A)

    def test_fence_refuses_same_sha_redeployment_and_unpinned_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            adapter.promotion.write_pin(pin, POLICY, PLAN, ID)
            def revalidate(reader, policy, plan, observe, *, now=None):
                self.assertEqual(observe(), A)
            with patch.object(adapter.promotion, "revalidate_promotion", side_effect=revalidate):
                with self.assertRaises(admission.AdmissionError):
                    adapter.fence(None, POLICY, lambda: (A, OTHER_ID), pin, B, DIGEST)
            pin.write_text(json.dumps(PLAN))
            with self.assertRaises(admission.AdmissionError):
                adapter.fence(None, POLICY, lambda: LIVE, pin, B, DIGEST)

    def test_pin_cannot_be_replaced_and_fence_rejects_foreign_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            with patch.object(adapter.promotion, "plan_promotion", return_value=PLAN), \
                 patch.object(adapter.promotion, "revalidate_promotion") as verify:
                adapter.select(None, POLICY, lambda: LIVE, pin)
                original = pin.read_bytes()
                with self.assertRaises(admission.AdmissionError):
                    adapter.select(None, POLICY, lambda: LIVE, pin)
                self.assertEqual(pin.read_bytes(), original)
                verify.reset_mock()
                foreign = json.loads(original)
                foreign["repository"] = "evilsysadmin/other"
                pin.write_text(json.dumps(foreign))
                with self.assertRaises(admission.AdmissionError):
                    adapter.fence(None, POLICY, lambda: LIVE, pin, B, DIGEST)
                verify.assert_not_called()

    def test_select_detects_redeploy_during_candidate_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = Path(tmp)/"pin.json"
            observe = Mock(side_effect=[LIVE, (A, OTHER_ID)])
            def revalidate(reader, policy, plan, current, *, now=None):
                current()
            with patch.object(adapter.promotion, "plan_promotion", return_value=PLAN), \
                 patch.object(adapter.promotion, "revalidate_promotion", side_effect=revalidate):
                with self.assertRaises(admission.AdmissionError):
                    adapter.select(None, POLICY, observe, pin)
            self.assertFalse(pin.exists())

    def test_canonical_identity_requires_owned_and_private_same_snapshot(self):
        deployment = {"id": ID, "environment": "production", "is_skipped": False,
                      "latest_stage": {"status": "success"},
                      "deployment_trigger": {"type": "ad_hoc", "metadata": {
                          "branch": "main", "commit_dirty": False, "commit_hash": A}}}
        project = {"canonical_deployment": deployment, "deployment_configs": {
            "production": {"env_vars": {adapter.publisher.KEY: {"type": "secret_text"}}},
            "preview": {"env_vars": {}},
        }}
        with patch.object(adapter.pages, "observe_canonical_identity", return_value=LIVE), \
             patch.object(adapter.publisher, "require_private", return_value=project) as private:
            self.assertEqual(adapter.canonical_identity(None), LIVE)
            private.assert_called_once_with(None)
            project["deployment_configs"]["preview"]["env_vars"] = {"foreign": {}}
            with self.assertRaisesRegex(admission.AdmissionError, "binding metadata"):
                adapter.canonical_identity(None)
            project["deployment_configs"]["preview"]["env_vars"] = {}
            project["deployment_configs"]["production"]["env_vars"] = {}
            with self.assertRaisesRegex(admission.AdmissionError, "binding metadata"):
                adapter.canonical_identity(None)
            project["deployment_configs"]["production"]["env_vars"] = {
                adapter.publisher.KEY: {"type": "secret_text"}}
            deployment["id"] = OTHER_ID
            with self.assertRaises(admission.AdmissionError):
                adapter.canonical_identity(None)
            deployment.pop("id")
            with self.assertRaises(adapter.pages.InventoryError):
                adapter.canonical_identity(None)

    def test_workflow_routes_and_fences_all_provider_writes(self):
        workflow = WORKFLOW.read_text()
        block = workflow.split("      - id: admit\n",1)[1]
        self.assertIn('if [[ "$PLAN_REASON" == "source-mismatch" ]]',block)
        self.assertIn("tactical_promotion_publish.py select",block)
        self.assertIn("proof = shared.admit",block)
        writes = block.split("      - if: steps.admit.outputs.admitted == 'true'",1)[1].split(
            "      - name: Verify reconciled protected Tactical release", 1)[0]
        self.assertNotIn("steps.decide.outputs.publish",writes)
        self.assertNotIn("steps.source.outputs.sha",writes)
        self.assertEqual(writes.count("tactical_promotion_publish.py fence"),2)
        for command in ("tactical_pages_provision.py project", "tactical_staging_publish.py bind",
                        "tactical_staging_publish.py domain"):
            self.assertIn('if [[ "$PROMOTION" == "false" ]]; then\n            python3 scripts/' + command, writes)
        self.assertLess(writes.index("tactical_promotion_publish.py fence"),
                        writes.index("tactical_pages_provision.py project"))
        self.assertLess(writes.rindex("tactical_promotion_publish.py fence"),
                        writes.index("project_pages_publish.py tactical-staging"))
        self.assertIn('release-verify "$SOURCE_SHA"',writes)
        self.assertNotIn("continue-on-error",block.split("name: Observe composite canonical metadata (advisory only)",1)[0])

if __name__ == "__main__":
    unittest.main()
