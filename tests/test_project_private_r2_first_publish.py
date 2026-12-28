"""Offline publication fences: synthetic export, no cloud credentials/network."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from test_project_private_r2_worker import PROJECT, SHA, candidate
import project_private_r2_first_publish as first

HOLDING = "b" * 40
REQUEST = "c" * 32
HOST = "staging.blackprotocol.shadowops.dpdns.org"
TARGET = "blackprotocol-staging"
ACCOUNT = "a" * 32
PROOF = "soc1_" + "a" * 43
OWNED = {"project": "present", "domain": "present", "dns": "present"}


def snapshot(sha=HOLDING, tag="", new=False):
    deployment = {"id": "00000000-0000-0000-0000-00000000000" + ("2" if new else "1"),
                  "url": "https://" + ("new" if new else "old") + "." + TARGET + ".pages.dev",
                  "environment": "production", "is_skipped": False,
                  "latest_stage": {"status": "success"},
                  "deployment_trigger": {"type": "ad_hoc", "metadata": {
                      "branch": "main", "commit_dirty": False, "commit_hash": sha, "commit_message": tag}}}
    return {"name": TARGET, "subdomain": TARGET + ".pages.dev",
            "canonical_deployment": deployment, "latest_deployment": deployment,
            "deployment_configs": {mode: {"fail_open": False, "compatibility_flags": ["global_fetch_strictly_public"]}
                                   for mode in ("production", "preview")}}


class FirstTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.candidate, self.manifest = candidate(self.directory)
        self.edge = self.directory / "edge"
        origin = self.manifest["sourceArtifact"]
        self.receipt = {"source_sha": SHA, "artifact_id": origin["artifactId"],
                        "artifact_digest": origin["digest"], "artifact_name": origin["name"],
                        "run_id": origin["runId"]}
        self.env = {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": first.evidence.REPO,
                    "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "evilsysadmin",
                    "GITHUB_RUN_ATTEMPT": "1", "PRIVATE_R2_FIRST_CONFIRM": first.CONFIRM,
                    "REGISTERED_PAGES_APPLY_ENABLED": "enabled", "GITHUB_SHA": "d"*40,
                    "REVIEWED_INFRA_SHA": "d"*40, "PROJECT": PROJECT, "SOURCE_SHA": SHA,
                    "HOLDING_SHA": HOLDING, "HOLDING_REQUEST_ID": REQUEST,
                    "CONFIRM_RELEASE": "releases/" + self.manifest["release"],
                    "CLOUDFLARE_INVENTORY_READ_TOKEN": "synthetic-read",
                    "PAGES_DEPLOY_TOKEN": "synthetic-deploy", "PAGES_PROVISION_TOKEN": "synthetic-provision",
                    "CLOUDFLARE_ACCOUNT_ID": ACCOUNT}
        self.client = Mock(account=ACCOUNT)
        self.bucket = Mock(account=ACCOUNT, bucket=self.manifest["bucket"])
        self.s3 = Mock()
        self.bind = Mock()
        self.upload = Mock()
        self.old = snapshot()
        self.new = None
        self.fence = Mock()
        self.audit = Mock()
        self.observe = Mock(return_value=True)
        self.proof = Mock(return_value=PROOF)
        self.ready = Mock()
        self.prepare = Mock(return_value=(self.manifest, self.receipt))
        self.upload.side_effect = lambda plan, env: setattr(self, "new", snapshot(SHA, plan["tag"], True))
        self.addCleanup(patch.stopall)
        patch.object(first.evidence, "verify").start()
        self.real_inventory = first.holding.inventory
        patch.object(first.holding, "inventory", side_effect=lambda *a, **k: (TARGET, self.new or self.old)).start()
        patch.object(first.pages, "_inspect", side_effect=lambda *a, **k: (OWNED, self.new or self.old)).start()
        self.objects = patch.object(first, "verify_objects").start()
        patch.object(first.objects, "require_private").start()

    def run_first(self):
        return first.first_publish(PROJECT, SHA, HOLDING, REQUEST, self.candidate, self.edge,
            client=self.client, bucket=self.bucket, s3=self.s3, actions=Mock(),
            proof_reader=self.proof, fence=self.fence, env=self.env, ready=self.ready,
            bind=self.bind, upload=self.upload, audit_holding=self.audit,
            observe=self.observe, sleep=Mock(), prepare=self.prepare)

    def test_exact_worker_only_upload_and_receipt(self):
        result = self.run_first()
        self.bind.assert_called_once()
        self.upload.assert_called_once()
        self.assertEqual(self.objects.call_count, 2)
        self.assertEqual(result["authenticated_gameplay"], "not-verified")
        self.assertEqual(result["release"], self.manifest["release"])
        argv = self.upload.call_args.args[0]["argv"]
        self.assertEqual(argv[argv.index("--project-name")+1], TARGET)
        self.assertEqual(argv[argv.index("--commit-hash")+1], SHA)
        self.assertEqual(set(x.name for x in self.edge.iterdir()), {"_routes.json", "_worker.js"})
        self.assertIn("old." + TARGET + ".pages.dev", self.observe.call_args.args[4])
        self.assertEqual(self.upload.call_args.args[1]["CLOUDFLARE_API_TOKEN"], self.env["PAGES_DEPLOY_TOKEN"])

    def test_wrong_release_and_private_object_failure_block_before_binding(self):
        self.env["CONFIRM_RELEASE"] = "releases/" + "f"*16
        with self.assertRaises(first.PublicationBlocked):
            self.run_first()
        self.env["CONFIRM_RELEASE"] = "releases/" + self.manifest["release"]
        self.objects.side_effect = first.PublicationBlocked("incomplete")
        with self.assertRaises(first.PublicationBlocked):
            self.run_first()
        self.bind.assert_not_called()
        self.upload.assert_not_called()

    def test_proof_drift_blocks_upload_after_first_binding(self):
        self.proof.side_effect = [PROOF, "soc1_" + "b"*43]
        with self.assertRaises(first.PublicationBlocked):
            self.run_first()
        self.bind.assert_called_once()
        self.upload.assert_not_called()

    def test_canonical_drift_after_binding_blocks_upload(self):
        self.bind.side_effect = lambda *a, **k: setattr(self, "new", snapshot(HOLDING, new=True))
        with self.assertRaises(first.pages.InventoryError):
            self.run_first()
        self.upload.assert_not_called()

    def test_failed_postflight_does_not_retry_upload(self):
        self.observe.return_value = False
        with self.assertRaises(first.PublicationBlocked):
            self.run_first()
        self.bind.assert_called_once()
        self.upload.assert_called_once()

    def test_context_blocks_non_main_rerun_or_shared_credential(self):
        for key, bad in (("GITHUB_REF", "refs/heads/other"), ("GITHUB_RUN_ATTEMPT", "2"),
                         ("PAGES_DEPLOY_TOKEN", self.env["CLOUDFLARE_INVENTORY_READ_TOKEN"]),
                         ("PAGES_PROVISION_TOKEN", self.env["CLOUDFLARE_INVENTORY_READ_TOKEN"]),
                         ("GITHUB_ACTOR", "other"), ("REGISTERED_PAGES_APPLY_ENABLED", "")):
            with self.subTest(key=key), self.assertRaises(first.PublicationBlocked):
                first.require_context({**self.env, key: bad})

    def test_one_writer_may_provision_and_deploy(self):
        first.require_context({**self.env, "PAGES_DEPLOY_TOKEN": self.env["PAGES_PROVISION_TOKEN"]})

    def test_compiled_plan_refuses_extra_or_modified_worker(self):
        first.worker.package_worker(PROJECT, self.candidate, self.edge)
        plan = first.plan_worker(PROJECT, self.candidate, self.edge, SHA)
        self.assertTrue(plan["tag"].startswith("shadowops-private-r2-v1:"))
        (self.edge / "index.wasm").write_bytes(b"runtime")
        with self.assertRaises(first.PublicationBlocked):
            first.plan_worker(PROJECT, self.candidate, self.edge, SHA)
        (self.edge / "index.wasm").unlink()
        (self.edge / "_worker.js").write_bytes(b"tampered")
        with self.assertRaises(first.PublicationBlocked):
            first.plan_worker(PROJECT, self.candidate, self.edge, SHA)

    def test_binding_only_expected_production_secret_and_bucket(self):
        policy = first.identity.ConsumerPolicy(PROJECT)
        response = Mock(status=200)
        response.read.return_value = json.dumps({"success": True, "result": {"name": TARGET}}).encode()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        opener = Mock()
        opener.open.return_value = response
        first.bind_once(self.client, policy, PROOF, project=PROJECT, token="synthetic", opener=opener)
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, first.pages.API + "/accounts/" + ACCOUNT + "/pages/projects/" + TARGET)
        self.assertEqual(req.get_method(), "PATCH")
        self.assertEqual(json.loads(req.data), {"deployment_configs": {"production": {
            "env_vars": {"SHADOWOPS_BLACKPROTOCOL_SERVICE_CREDENTIAL": {"type": "secret_text", "value": PROOF}},
            "r2_buckets": {"PRIVATE_R2": {"name": self.manifest["bucket"]}}}}})
        opener.open.assert_called_once()

    def test_real_holding_inventory_requires_exact_private_binding(self):
        value = snapshot()
        config = value["deployment_configs"]["production"]
        config["env_vars"] = {"SHADOWOPS_BLACKPROTOCOL_SERVICE_CREDENTIAL": {"type": "secret_text"}}
        config["r2_buckets"] = {"PRIVATE_R2": {"name": self.manifest["bucket"]}}
        # Use the actual inventory implementation, not the sequencer mock.
        with patch.object(first.pages, "_inspect", return_value=(OWNED, value)):
            real_inventory = self.real_inventory
            real_inventory(PROJECT, self.client, empty=False, allow_routing=True,
                           bound=True, private_r2_bound=True)
            with self.assertRaises(first.holding.HoldingBlocked):
                real_inventory(PROJECT, self.client, empty=False, allow_routing=True, bound=True)
            value["deployment_configs"]["preview"]["r2_buckets"] = config["r2_buckets"]
            with self.assertRaises(first.holding.HoldingBlocked):
                real_inventory(PROJECT, self.client, empty=False, allow_routing=True,
                               bound=True, private_r2_bound=True)

    def test_guest_requires_all_objects_denied_on_canonical_and_old_alias(self):
        def read(url, **kwargs):
            return (401 if url.startswith("https://" + HOST + "/") else 404, b"")
        self.assertTrue(first.guest_verified(snapshot(SHA, new=True), TARGET, HOST, self.manifest["files"],
                                            ["old."+TARGET+".pages.dev"], read=read))
        def leaked(url, **kwargs):
            return (200, b"") if url.endswith("/index.wasm") and "old." in url else read(url)
        self.assertFalse(first.guest_verified(snapshot(SHA, new=True), TARGET, HOST, self.manifest["files"],
                                             ["old."+TARGET+".pages.dev"], read=leaked))

if __name__ == "__main__":
    unittest.main()
