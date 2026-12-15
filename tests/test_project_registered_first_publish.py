"""First publication gates with synthetic source and provider callbacks."""
import sys
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_registered_first_publish as first


class FirstPublishTests(unittest.TestCase):
    def setUp(self):
        self.sha, self.old, self.request = "a"*40, "b"*40, "c"*32
        self.env = {"GITHUB_EVENT_NAME": "workflow_dispatch",
                    "GITHUB_REPOSITORY": first.evidence.REPO,
                    "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1",
                    "REGISTERED_PAGES_APPLY_ENABLED": "enabled",
                    "REGISTERED_PUBLISH_CONFIRM": "PUBLISH_REGISTERED_STAGING_FIRST",
                    "GITHUB_SHA": "d"*40, "REVIEWED_INFRA_SHA": "d"*40,
                    "SOURCE_SHA": self.sha, "HOLDING_SHA": self.old,
                    "HOLDING_REQUEST_ID": self.request, "PROJECT": "example-game",
                    "CLOUDFLARE_ACCOUNT_ID": "e"*32,
                    "CLOUDFLARE_INVENTORY_READ_TOKEN": "fixture-read",
                    "PAGES_PROVISION_TOKEN": "fixture-provision", "PAGES_DEPLOY_TOKEN": "fixture-deploy"}
        self.client = SimpleNamespace(account=self.env["CLOUDFLARE_ACCOUNT_ID"])
        self.policy = SimpleNamespace(audience="example-game", origin="https://staging.example-game.shadowops.dpdns.org")
        self.proof = Mock(return_value="soc1_"+"a"*43)
        self.fence, self.ready, self.bind, self.upload, self.holding = (Mock() for _ in range(5))
        self.observe = Mock(return_value={"status": "observed"})
        self.plan = {"argv": ["fixture", "composite"]}
        self.snapshot = {"canonical_deployment": {"deployment_trigger": {"metadata": {"commit_message": "composite"}}}}

    def invoke(self):
        with patch.object(first, "ConsumerPolicy", return_value=self.policy), \
             patch.object(first.provision, "_target", return_value=("example-game-staging", "staging.example-game.shadowops.dpdns.org")), \
             patch.object(first.evidence, "verify"), \
             patch.object(first.package, "prepare_admitted", return_value={"source_artifact_digest": "sha256:"+"f"*64}), \
             patch.object(first.publisher, "plan_registered_upload", return_value=self.plan), \
             patch.object(first.holding, "inventory", return_value=("example-game-staging", self.snapshot)), \
             patch.object(first.pages, "_inspect", return_value=({"project": "present", "domain": "present", "dns": "present"}, self.snapshot)), \
             patch.object(first.pages, "canonical_source_sha", return_value=self.sha):
            return first.first_publish("example-game", self.sha, self.old, self.request, Path("/fixture"),
                client=self.client, actions=object(), proof_reader=self.proof, fence=self.fence,
                env=self.env, ready=self.ready, bind=self.bind, upload=self.upload,
                audit_holding=self.holding, observe=self.observe, sleep=lambda _: None)

    def test_one_binding_one_upload_and_explicit_limit_of_evidence(self):
        result = self.invoke()
        self.assertEqual(self.bind.call_count, 1)
        self.assertEqual(self.upload.call_count, 1)
        self.assertEqual(self.proof.call_count, 2)
        self.assertEqual(self.holding.call_count, 3)
        self.assertTrue(self.holding.call_args.kwargs["bound"])
        self.assertEqual(self.upload.call_args.args[1]["CLOUDFLARE_API_TOKEN"], "fixture-deploy")
        self.assertEqual(result["authenticated_gameplay"], "not-verified")

    def test_context_callback_and_holding_fail_before_mutation(self):
        for field, value in (("GITHUB_RUN_ATTEMPT", "2"), ("REGISTERED_PUBLISH_CONFIRM", ""),
                             ("PAGES_DEPLOY_TOKEN", "fixture-read"), ("GITHUB_REF", "refs/heads/feature")):
            before = self.env[field]
            self.env[field] = value
            with self.assertRaises(first.PublishBlocked):
                self.invoke()
            self.env[field] = before
        self.ready.side_effect = first.PublishBlocked("inactive")
        with self.assertRaises(first.PublishBlocked):
            self.invoke()
        self.ready.side_effect = None
        self.holding.side_effect = first.PublishBlocked("uncertain previous binding")
        with self.assertRaises(first.PublishBlocked):
            self.invoke()
        self.bind.assert_not_called()
        self.upload.assert_not_called()

    def test_unknown_binding_outcome_and_proof_drift_never_upload(self):
        self.bind.side_effect = first.PublishBlocked("unknown")
        with self.assertRaises(first.PublishBlocked):
            self.invoke()
        self.upload.assert_not_called()
        self.bind.side_effect = None
        self.proof.side_effect = ["soc1_"+"a"*43, "soc1_"+"b"*43]
        with self.assertRaises(first.PublishBlocked):
            self.invoke()
        self.upload.assert_not_called()

    def test_public_callback_is_exact_and_jwks_required(self):
        reader = Mock(return_value=(200, b"https://staging.example-game.shadowops.dpdns.org/?shadowops=central"))
        keys = Mock()
        first.identity_ready(self.policy, read=reader, keys=keys)
        reader.assert_called_once_with(first.protection.ISSUER + "/login?app=example-game", body=True)
        keys.assert_called_once_with()
        reader.return_value = (200, b"https://staging.foreign-game.shadowops.dpdns.org/?shadowops=central")
        with self.assertRaises(first.PublishBlocked):
            first.identity_ready(self.policy, read=reader, keys=keys)
        self.assertEqual(keys.call_count, 1)
