"""Offline tests of the reusable deny-all holding deployment."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_onboarding as onboarding
import project_registered_holding as holding


class HoldingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "config/projects").mkdir(parents=True)
        (self.root / "config/identity").mkdir()
        proposal = onboarding.scaffold("example-game")
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        identity["environments"]["staging"]["consumers"].append(proposal["identity_proposal"]["consumer"])
        (self.root / proposal["descriptor_path"]).write_text(json.dumps(proposal["descriptor"]))
        (self.root / "config/identity/platform-contract.json").write_text(json.dumps(identity))
        self.directory = self.root / "shell"
        self.client = Mock(account="a"*32)
        self.snapshot = {"name": "example-game-staging", "subdomain": "example-game-staging.pages.dev",
            "production_branch": "main", "source": None, "latest_deployment": None,
            "canonical_deployment": None, "deployment_configs": {
                mode: {"fail_open": False, "compatibility_flags": ["global_fetch_strictly_public"]}
                for mode in ("production", "preview")}}
        self.state = {"project": "present", "domain": "absent", "dns": "absent"}

    def test_build_only_fixed_shell_and_reject_tampering(self):
        result = holding.build("example-game", self.directory, root=self.root)
        self.assertEqual(result["game_files"], 0)
        self.assertEqual({p.name for p in self.directory.iterdir()}, {"_worker.js", "index.html"})
        (self.directory / "index.wasm").write_bytes(b"not allowed")
        with self.assertRaises(holding.HoldingBlocked):
            holding.verify_shell("example-game", self.directory, root=self.root)
        with self.assertRaises(holding.HoldingBlocked):
            holding.build("example-game", self.directory, root=self.root)

    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_worker_denies_every_host_path_method_and_ignores_environment(self):
        worker = self.root / "worker.mjs"
        worker.write_bytes(holding.WORKER)
        js = """
          import {pathToFileURL} from 'node:url';
          const worker = (await import(pathToFileURL(process.argv[1]))).default;
          for (const host of ['staging.example-game.shadowops.dpdns.org','example-game-staging.pages.dev'])
            for (const path of ['/', '/index.wasm', '/assets/a.js', '/_worker.js', '/?shadowops=central'])
              for (const method of ['GET','HEAD','POST','PUT']) {
                const r = await worker.fetch(new Request(`https://${host}${path}`, {method}), {ASSETS:{fetch(){throw Error('leak')}}});
                if (r.status !== 404 || r.headers.get('x-shadowops-holding-shell') !== 'deny-only-v1') process.exit(1);
                if (method !== 'HEAD' && await r.text() !== 'Not found') process.exit(1);
              }
        """
        subprocess.run([shutil.which("node"), "--input-type=module", "-e", js, str(worker)],
                       check=True, capture_output=True, timeout=20)

    def test_preflight_requires_empty_unbound_fail_closed_project_and_distinct_token(self):
        holding.build("example-game", self.directory, root=self.root)
        self.client.get.return_value = []
        with patch.object(holding.pages, "_inspect", return_value=(self.state, self.snapshot)):
            holding.preflight("example-game", self.directory, self.client, read_token="read", deploy_token="write", root=self.root)
            for field, value in (("env_vars", {"SECRET": {}}), ("r2_buckets", {"BUCKET": {}}),
                                 ("fail_open", True), ("compatibility_flags", [])):
                altered = deepcopy(self.snapshot)
                altered["deployment_configs"]["production"][field] = value
                with patch.object(holding.pages, "_inspect", return_value=(self.state, altered)), \
                     self.assertRaises(holding.HoldingBlocked):
                    holding.preflight("example-game", self.directory, self.client, read_token="read", deploy_token="write", root=self.root)
            with self.assertRaises(holding.HoldingBlocked):
                holding.preflight("example-game", self.directory, self.client, read_token="same", deploy_token="same", root=self.root)
            self.client.get.return_value = [{"id": "existing"}]
            with self.assertRaises(holding.pages.InventoryError):
                holding.preflight("example-game", self.directory, self.client, read_token="read", deploy_token="write", root=self.root)

    def test_postflight_requires_exact_single_canonical_and_checks_all_aliases(self):
        deployment = {"id": "holding", "url": "https://1234abcd.example-game-staging.pages.dev",
            "environment": "production", "is_skipped": False, "latest_stage": {"status": "success"},
            "deployment_trigger": {"type": "ad_hoc", "metadata": {"branch": "main", "commit_dirty": False, "commit_hash": "b"*40}}}
        self.snapshot.update(latest_deployment=deployment, canonical_deployment=deployment)
        self.client.get.return_value = [deployment]
        check = Mock()
        with patch.object(holding.pages, "_inspect", return_value=(self.state, self.snapshot)):
            result = holding.postflight("example-game", "b"*40, self.client, root=self.root, check=check)
            self.assertFalse(result["game_ready"])
            self.assertEqual(check.call_count, 2 * len(holding.PATHS) * 3)
            with self.assertRaises(holding.HoldingBlocked):
                holding.postflight("example-game", "c"*40, self.client, root=self.root, check=check)
            self.client.get.return_value = [deployment, {"id": "foreign"}]
            with self.assertRaises(holding.HoldingBlocked):
                holding.postflight("example-game", "b"*40, self.client, root=self.root, check=check)

    def test_routed_postflight_checks_canonical_https_and_refuses_ownership_loss(self):
        deployment = {"id": "holding", "url": "https://1234abcd.example-game-staging.pages.dev",
            "environment": "production", "is_skipped": False, "latest_stage": {"status": "success"},
            "deployment_trigger": {"type": "ad_hoc", "metadata": {"branch": "main", "commit_dirty": False, "commit_hash": "b"*40}}}
        self.snapshot.update(latest_deployment=deployment, canonical_deployment=deployment)
        self.client.get.return_value = [deployment]
        owned = {"project": "present", "domain": "present", "dns": "present"}
        check = Mock()
        with patch.object(holding.pages, "_inspect", return_value=(owned, self.snapshot)), \
             patch.object(holding.pages, "inspect", return_value=owned):
            holding.postflight("example-game", "b"*40, self.client, root=self.root, check=check,
                               allow_routing=True, require_owned=True)
        self.assertIn("staging.example-game.shadowops.dpdns.org", {call.args[0] for call in check.call_args_list})
        with patch.object(holding.pages, "_inspect", return_value=(owned, self.snapshot)), \
             patch.object(holding.pages, "inspect", return_value=self.state), \
             self.assertRaises(holding.HoldingBlocked):
            holding.postflight("example-game", "b"*40, self.client, root=self.root, check=Mock(),
                               allow_routing=True, require_owned=True)

    def test_blocked_reason_is_fixed_contract_text_only(self):
        self.assertEqual(holding.blocked_reason(holding.HoldingBlocked("Guest denial not verified")),
                         "reason=Guest-denial-not-verified")
        self.assertEqual(holding.blocked_reason(onboarding.pages.InventoryError("Invalid canonical deployment metadata")),
                         "reason=Invalid-canonical-deployment-metadata")
        self.assertEqual(holding.blocked_reason(OSError("https://user:secret@example\nraw provider body")),
                         "reason=OSError")
        self.assertEqual(holding.blocked_reason(holding.HoldingBlocked("multi\nline")), "reason=HoldingBlocked")
        self.assertEqual(holding.blocked_reason(KeyError("token")), "reason=KeyError")

    def test_postflight_waits_like_the_domain_audit(self):
        text = (Path(__file__).resolve().parents[1] / ".github/workflows/project-onboarding.yml").read_text()
        job = text.split("  registered-holding-shell:", 1)[1].split("\n  registered-domain:", 1)[0]
        self.assertIn("timeout-minutes: 15", job)
        self.assertIn("for attempt in $(seq 1 20); do", job)
        self.assertIn("sleep 15", job)

    def test_workflow_uses_fixed_fences_and_project_scoped_secret_name(self):
        text = (onboarding.ROOT / ".github/workflows/project-onboarding.yml").read_text()
        job = text.split("  registered-holding-shell:", 1)[1].split("\n  registered-domain:", 1)[0]
        for value in ("inputs.mode == 'holding-shell'", "vars.SHADOWOPS_REGISTERED_PAGES_APPLY == 'enabled'",
                      "inputs.confirm == 'RECONCILE_REGISTERED_STAGING_PAGES'", "name: staging",
                      'onboarding_credential_name(sys.argv[1],"deploy")', "secrets.SHADOWOPS_STAGING_ONBOARDING_TOKEN", "secrets.SHADOWOPS_SHADOWOPS_BLACK_PROTOCOL_PAGES_DEPLOY_TOKEN",
                      "project_registered_holding.py preflight", "project_registered_holding.py postflight"):
            self.assertIn(value, job)
        self.assertNotIn("secrets.CLOUDFLARE_API_TOKEN", job)
        self.assertNotIn("secrets[", job)
        self.assertLess(job.index("project_registered_holding.py preflight"), job.index("wrangler@"))
        release = text.split("\n  registered-package:", 1)[1]
        self.assertNotIn("onboarding_credential_name", release)
        self.assertNotIn("SHADOWOPS_STAGING_ONBOARDING_TOKEN", release)



if __name__ == "__main__":
    unittest.main()
