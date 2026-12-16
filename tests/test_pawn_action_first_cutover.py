"""Offline tests for the first protected cutover, never real provider writes."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_first_cutover as c

SHA = "a" * 40
REV = "b" * 16
CONFIRM = "pawn-action/releases/" + REV
ACCOUNT = "c" * 32


class CutoverTests(unittest.TestCase):
    def test_scheduled_candidate_noops_before_expiring_artifact_admission(self):
        reader, source = Mock(account=ACCOUNT), Mock()
        source.get.return_value = {"sha": SHA}
        deployment = {"id": "existing", "environment": "production",
                      "deployment_trigger": {"metadata": {"commit_hash": SHA}}}
        project = {"name": c.PROJECT, "canonical_deployment": deployment,
                   "latest_deployment": deployment, "deployment_configs": {"production": {
                       "env_vars": {c.protected.REVISION_KEY: {"value": REV}}}}}
        reader.get.return_value = (200, project)
        gate = Mock()
        with patch.object(c.protected, "verify_bindings"):
            self.assertEqual(c.scheduled_candidate(reader, source, admit_source=gate),
                             {"action": "noop", "sourceSha": SHA})
            gate.assert_not_called()
            source.get.return_value = {"sha": "d" * 40}
            self.assertEqual(c.scheduled_candidate(reader, source, admit_source=gate)["action"], "release")
            gate.assert_called_once_with(source, "d" * 40)
            gate.side_effect = c.NoGreenMain("pending")
            self.assertEqual(c.scheduled_candidate(reader, source, admit_source=gate)["action"], "wait")
            gate.side_effect = ValueError("unavailable evidence")
            with self.assertRaises(ValueError):
                c.scheduled_candidate(reader, source, admit_source=gate)
            project["latest_deployment"] = {"id": "other"}
            with self.assertRaises(c.protected.ActivationError):
                c.scheduled_candidate(reader, source, admit_source=gate)
            reader.get.return_value = (200, {})
            with self.assertRaises(c.protected.ActivationError):
                c.scheduled_candidate(reader, source, admit_source=gate)

    def test_scheduled_workflow_reuses_only_protected_release_job(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/pawn-action-private-release.yml").read_text()
        candidate = workflow.split("\n  scheduled-candidate:\n", 1)[1].split("\n  release:\n", 1)[0]
        release = workflow.split("\n  release:\n", 1)[1].split("\n  refresh-worker:\n", 1)[0]
        self.assertIn("github.event_name == 'schedule'", candidate)
        self.assertIn("PAWN_ACTION_AUTO_RELEASE != 'disabled'", candidate)
        self.assertIn("secrets.CLOUDFLARE_INVENTORY_READ_TOKEN", candidate)
        self.assertIn("scheduled_candidate", candidate)
        for forbidden in ("secrets.CLOUDFLARE_API_TOKEN", "OCI_PRIVATE_KEY",
                          "PAWN_ACTION_PAGES_DEPLOY_TOKEN", "PAWN_ACTION_PAGES_PROVISION_TOKEN",
                          "pages deploy", "private_r2_publish.py apply", "first_cutover.py bind"):
            self.assertNotIn(forbidden, candidate)
        self.assertIn("needs.scheduled-candidate.outputs.action == 'release'", release)
        self.assertIn("github.event_name == 'schedule' && 'release' || inputs.operation", release)
        self.assertIn("test \"$(gh api \"repos/evilsysadmin/pawn-action/compare/$previous_sha...$SOURCE_SHA\" --jq .status)\" = ahead", release)
        self.assertIn("environment: staging", release)
        self.assertIn("env.OPERATION == 'release'", release)
        self.assertNotIn("if: inputs.operation", release)

    def test_release_plan_requires_existing_audited_release_and_noops_exact_match(self):
        reader = Mock(account=ACCOUNT)
        previous_sha, previous_rev = 'f' * 40, 'c' * 16
        deployment = {'id': 'existing', 'environment': 'production',
                      'deployment_trigger': {'metadata': {'commit_hash': previous_sha}}}
        project = {'name': c.PROJECT, 'canonical_deployment': deployment,
                   'latest_deployment': deployment, 'deployment_configs': {'production': {
                       'env_vars': {c.protected.REVISION_KEY: {'value': previous_rev}}}}}
        reader.get.return_value = (200, project)
        verify = Mock(return_value={'deploymentId': 'existing'})
        with patch.object(c.protected, 'verify_bindings'):
            result = c.release_plan(reader, SHA, REV, verify=verify)
            self.assertEqual((result['action'], result['previousSourceSha'], result['previousRelease']),
                             ('update', previous_sha, previous_rev))
            deployment['deployment_trigger']['metadata']['commit_hash'] = SHA
            project['deployment_configs']['production']['env_vars'][c.protected.REVISION_KEY]['value'] = REV
            self.assertEqual(c.release_plan(reader, SHA, REV, verify=verify)['action'], 'noop')
            project['latest_deployment'] = {'id': 'different'}
            with self.assertRaises(c.protected.ActivationError):
                c.release_plan(reader, SHA, REV, verify=verify)
            reader.get.return_value = (200, {})
            with self.assertRaises(c.protected.ActivationError):
                c.release_plan(reader, SHA, REV, verify=verify)
    def test_reconcile_only_known_holding_or_exact_audited_release(self):
        reader = Mock(account=ACCOUNT)
        deployment = {"id": "d", "environment": "production",
                      "url": "https://" + c.FIRST_ALIAS,
                      "deployment_trigger": {"metadata": {"commit_hash": c.FIRST_SHA}}}
        reader.get.return_value = (200, {"latest_deployment": deployment, "canonical_deployment": deployment})
        holding = Mock(return_value=({"dns": "owned", "custom_domain": "active"}, "", "", ""))
        verify = Mock()
        self.assertEqual(c.reconcile_plan(reader, SHA, REV, holding=holding, verify=verify)["action"], "activate")
        holding.assert_called_once_with(reader)
        verify.assert_not_called()
        holding.reset_mock()
        deployment["deployment_trigger"]["metadata"]["commit_hash"] = SHA
        self.assertEqual(c.reconcile_plan(reader, SHA, REV, holding=holding, verify=verify)["action"], "noop")
        verify.assert_called_once_with(reader, SHA, REV)
        holding.assert_not_called()
        verify.side_effect = c.protected.ActivationError("fixture")
        with self.assertRaises(c.protected.ActivationError):
            c.reconcile_plan(reader, SHA, REV, holding=holding, verify=verify)
        holding.assert_not_called()
        deployment["deployment_trigger"]["metadata"]["commit_hash"] = "f"*40
        with self.assertRaisesRegex(c.protected.ActivationError, "Unverified fresh holding"):
            c.reconcile_plan(reader, SHA, REV, holding=holding, verify=verify)
        holding.assert_not_called()

    def test_update_requires_exact_audited_distinct_predecessor(self):
        reader = Mock(account=ACCOUNT)
        previous_sha, previous_rev = "f"*40, "c"*16
        deployment = {"id": "previous-deployment", "environment": "production",
                      "deployment_trigger": {"metadata": {"commit_hash": previous_sha}}}
        project = {"name": c.PROJECT, "canonical_deployment": deployment,
                   "latest_deployment": deployment}
        reader.get.return_value = (200, project)
        verify = Mock(return_value={"deploymentId": "previous-deployment"})
        with patch.object(c.protected, "verify_bindings") as bindings:
            result = c.update_plan(reader, SHA, REV, previous_sha, previous_rev, verify=verify)
            self.assertEqual(result["action"], "update")
            verify.assert_called_once_with(reader, previous_sha, previous_rev)
            bindings.assert_called_once_with(project, previous_rev)
            with self.assertRaises(c.protected.ActivationError):
                c.update_plan(reader, SHA, REV, SHA, previous_rev, verify=verify)
            with self.assertRaises(c.protected.ActivationError):
                c.previous_deployment(project, previous_sha, previous_rev, expected_id="other")
            project["latest_deployment"] = {"id": "other"}
            with self.assertRaises(c.protected.ActivationError):
                c.update_plan(reader, SHA, REV, previous_sha, previous_rev, verify=verify)

    def test_update_binding_uses_audited_predecessor_guard(self):
        previous_sha, previous_rev = "f"*40, "c"*16
        creator, bucket, reader = Mock(), Mock(), Mock(account=ACCOUNT)
        plan = {"previousDeploymentId": "previous-deployment"}
        with patch.object(c, "require_release", return_value=(creator, bucket, REV)), \
             patch.object(c, "CloudflareReadClient", return_value=reader), \
             patch.object(c.protected, "vault_proof", return_value="fixture"), \
             patch.object(c, "update_plan", return_value=plan) as admit, \
             patch.object(c.protected, "bind") as bind, \
             patch.object(c, "previous_deployment") as guard:
            c.activate(Path("candidate"), SHA, CONFIRM, {}, Mock(),
                       previous_sha=previous_sha, previous_revision=previous_rev)
            admit.assert_called_once_with(reader, SHA, REV, previous_sha, previous_rev)
            bind.call_args.kwargs["previous_check"]({"name": c.PROJECT})
            guard.assert_called_once_with({"name": c.PROJECT}, previous_sha, previous_rev,
                                          expected_id="previous-deployment")

    def test_reconcile_missing_dns_or_ambiguous_deployment_blocks(self):
        reader = Mock(account=ACCOUNT)
        deployment = {"id": "d", "environment": "production",
                      "url": "https://" + c.FIRST_ALIAS,
                      "deployment_trigger": {"metadata": {"commit_hash": c.FIRST_SHA}}}
        reader.get.return_value = (200, {"latest_deployment": deployment, "canonical_deployment": deployment})
        holding = Mock(return_value=({"dns": "absent", "custom_domain": "absent"}, "", "", ""))
        with self.assertRaises(c.protected.ActivationError):
            c.reconcile_plan(reader, SHA, REV, holding=holding)
        reader.get.return_value = (200, {"latest_deployment": {}, "canonical_deployment": deployment})
        holding.reset_mock()
        with self.assertRaises(c.protected.ActivationError):
            c.reconcile_plan(reader, SHA, REV, holding=holding)
        holding.assert_not_called()

    def test_fresh_holding_requires_actions_evidence_before_inventory(self):
        reader = Mock(account=ACCOUNT)
        deployment = {"id": "d", "environment": "production", "url": "https://1234abcd." + c.ALIAS,
                      "deployment_trigger": {"metadata": {"commit_hash": "f"*40}}}
        reader.get.return_value = (200, {"latest_deployment": deployment, "canonical_deployment": deployment})
        holding = Mock(return_value=({"dns": "owned", "custom_domain": "active"}, "", "", ""))
        evidence = Mock()
        with patch.object(c.bootstrap, "verify", evidence):
            self.assertEqual(c.reconcile_plan(reader, SHA, REV, holding=holding,
                             env={"INFRA_ACTIONS_READ_TOKEN": "fixture"})["action"], "activate")
        evidence.assert_called_once()
        holding.assert_called_once_with(reader, fresh_sha="f"*40)
        holding.reset_mock()
        with patch.object(c.bootstrap, "verify", side_effect=c.bootstrap.EvidenceError("blocked")):
            with self.assertRaises(c.protected.ActivationError):
                c.reconcile_plan(reader, SHA, REV, holding=holding, env={"INFRA_ACTIONS_READ_TOKEN": "fixture"})
        holding.assert_not_called()

    def test_wrong_confirmation_stops_before_source_or_cloud(self):
        with patch.object(c, "entries_for", return_value=({"release": REV}, {})), \
             patch.object(c, "admit") as admit, patch.object(c, "BucketCreator") as creator:
            with self.assertRaises(c.protected.ActivationError):
                c.require_release(Path("candidate"), SHA, "wrong", {})
            admit.assert_not_called()
            creator.assert_not_called()

    def test_failed_release_readback_stops_before_binding(self):
        with patch.object(c, "require_release", side_effect=c.protected.ActivationError("unverified")), \
             patch.object(c.protected, "vault_proof") as proof, patch.object(c.protected, "bind") as bind:
            with self.assertRaises(c.protected.ActivationError):
                c.activate(Path("candidate"), SHA, CONFIRM, {}, Mock())
            proof.assert_not_called()
            bind.assert_not_called()

    def test_release_checks_all_remote_objects_and_privacy_before_binding(self):
        manifest = {"release": REV}
        entries = {"first": (Path("first"), {"sha256": "x"}),
                   "second": (Path("second"), {"sha256": "y"})}
        creator, bucket, store = Mock(), Mock(), Mock()
        with patch.object(c, "entries_for", return_value=(manifest, entries)), \
             patch.object(c, "GithubReader"), patch.object(c, "admit"), \
             patch.object(c, "require_receipt") as receipt, \
             patch.object(c, "BucketCreator", return_value=creator), \
             patch.object(c, "BucketInventory", return_value=bucket), \
             patch.object(c, "private") as privacy, \
             patch.object(c, "create_client", return_value=store), \
             patch.object(c, "verify_remote") as verify:
            self.assertEqual(c.require_release(Path("candidate"), SHA, CONFIRM, {}),
                             (creator, bucket, REV))
            receipt.assert_called_once()
            self.assertEqual(privacy.call_count, 2)
            self.assertEqual([x.args[1] for x in verify.call_args_list], ["first", "second"])

    def test_immutable_host_allowlist(self):
        self.assertEqual(c.deployment_host("https://a1b2." + c.ALIAS), "a1b2." + c.ALIAS)
        for url in ("http://a." + c.ALIAS, "https://a." + c.ALIAS + ".evil.example",
                    "https://other.example", "https://" + c.ALIAS,
                    "https://user@a." + c.ALIAS, "https://a." + c.ALIAS + "/path"):
            with self.subTest(url=url), self.assertRaises(c.protected.ActivationError):
                c.deployment_host(url)

    def test_deployment_inventory_fails_closed_on_ambiguity_or_missing_canonical(self):
        reader = Mock(account=ACCOUNT)
        for rows in ([{"id": "x", "url": "https://aa." + c.ALIAS}],
                     [{"id": "d", "url": "https://aa." + c.ALIAS}, {"id": "d", "url": "https://bb." + c.ALIAS}],
                     [{"id": "d", "url": "https://foreign.invalid"}], None):
            reader.get.return_value = (200, rows)
            with self.assertRaises((c.protected.ActivationError, ValueError)):
                c.deployment_hosts(reader, "d")

    def test_deployment_inventory_paginates_with_small_api_requests(self):
        reader = Mock(account=ACCOUNT)
        rows = [{"id": str(i), "url": "https://d" + str(i) + "." + c.ALIAS} for i in range(11)]
        reader.get.side_effect = [(200, rows[:10]), (200, rows[10:])]
        self.assertEqual(len(c.deployment_hosts(reader, "10")), 11)
        root = f"/accounts/{ACCOUNT}/pages/projects/{c.PROJECT}/deployments"
        self.assertEqual([call.args[0] for call in reader.get.call_args_list],
                         [root + "?per_page=10&page=1", root + "?per_page=10&page=2"])
        reader.reset_mock(side_effect=True)
        reader.get.side_effect = [(200, rows[:10]), (200, rows[:1])]
        with self.assertRaisesRegex(c.protected.ActivationError, "ambiguous"):
            c.deployment_hosts(reader, "0")

    def test_inventory_http_errors_identify_phase_without_raw_provider_text(self):
        reader = Mock(account=ACCOUNT)
        error = c.InventoryError("Cloudflare read-only request failed (HTTP 400)")
        reader.get.side_effect = error
        with self.assertRaisesRegex(c.protected.ActivationError, "Pages deployment listing: InventoryError"):
            c.deployment_hosts(reader, "d")
        with patch.object(c, "inspect", side_effect=error):
            with self.assertRaisesRegex(c.protected.ActivationError, "Pages domain inventory: InventoryError"):
                c.audit(reader, SHA, REV)
        with patch.object(c, "inspect", return_value={"dns": "owned", "custom_domain": "active"}):
            with self.assertRaisesRegex(c.protected.ActivationError, "Pages project readback: InventoryError"):
                c.audit(reader, SHA, REV)

    def test_audit_denies_anonymous_bytes_on_all_known_hosts(self):
        reader = Mock(account=ACCOUNT)
        deployment = {"id": "d", "environment": "production",
                      "url": "https://new." + c.ALIAS,
                      "deployment_trigger": {"metadata": {"commit_hash": SHA}}}
        holding = {"id": "h", "url": "https://1234abcd." + c.ALIAS}
        reader.get.side_effect = [(200, {"latest_deployment": deployment, "canonical_deployment": deployment}),
                                  (200, [holding, deployment]),
                                  (200, {"latest_deployment": deployment, "canonical_deployment": deployment}),
                                  (200, [holding, deployment])]
        headers = {"cache-control": "no-store", "x-content-type-options": "nosniff"}
        def response(host, path, method):
            if host != c.HOST:
                return 404, headers, b""
            if path == c.STATUS:
                return 200, headers, b'{"application":"pawn-action","game_ready":false}'
            if path in ("/", "/?shadowops=central"):
                return 401, headers, b"Accede con ShadowOps ID"
            if path == "/_shadowops/session.js":
                return 200, headers, b"/api/pawn-action/session"
            if path in c.ASSETS:
                return 401, headers, b""
            return 404, headers, b""
        probe = Mock(side_effect=response)
        with patch.object(c, "inspect", return_value={"dns": "owned", "custom_domain": "active"}), \
             patch.object(c.protected, "verify_bindings"):
            result = c.audit(reader, SHA, REV, request=probe)
            self.assertEqual(result["authenticatedGameplay"], "not-tested")
            self.assertGreater(result["guestChecks"], 50)
            self.assertEqual({call.args[0] for call in probe.call_args_list},
                             {c.HOST, c.ALIAS, "1234abcd." + c.ALIAS, "new." + c.ALIAS})
            with self.assertRaises(c.protected.ActivationError):
                c.audit(reader, SHA, REV, request=lambda *args: (200, headers, b"leaked"))

    def test_wrong_canonical_sha_stops_before_public_probes(self):
        reader = Mock(account=ACCOUNT)
        deployment = {"id": "d", "environment": "production",
                      "deployment_trigger": {"metadata": {"commit_hash": "f" * 40}}}
        reader.get.return_value = (200, {"latest_deployment": deployment, "canonical_deployment": deployment})
        probe = Mock()
        with patch.object(c, "inspect", return_value={"dns": "owned", "custom_domain": "active"}), \
             patch.object(c.protected, "verify_bindings"), self.assertRaises(c.protected.ActivationError):
            c.audit(reader, SHA, REV, request=probe)
        probe.assert_not_called()

    def test_audit_retries_inventory_failures_without_mutation(self):
        reader, pause = Mock(), Mock()
        result = {"authenticatedGameplay": "not-tested"}
        with patch.object(c, "audit", side_effect=[c.InventoryError("fixture"), result]) as audit:
            self.assertEqual(c.audit_with_retry(reader, SHA, REV, sleep=pause), result)
            self.assertEqual(audit.call_count, 2)
            pause.assert_called_once_with(10)
        pause.reset_mock()
        with patch.object(c, "audit", side_effect=c.InventoryError("fixture")) as audit:
            with self.assertRaises(c.InventoryError):
                c.audit_with_retry(reader, SHA, REV, sleep=pause)
            self.assertEqual(audit.call_count, 6)
            self.assertEqual(pause.call_count, 5)

    def test_inventory_diagnostics_do_not_expose_unrecognized_provider_text(self):
        for message in ("Pawn Action Pages project contains foreign custom domains",
                        "Cloudflare read-only request failed (HTTP 403)"):
            self.assertEqual(c.failure_reason(c.InventoryError(message)), "InventoryError: " + message)
        self.assertEqual(c.failure_reason(c.InventoryError("unexpected sensitive provider text")),
                         "InventoryError")

    def test_post_deploy_audit_uses_inventory_token(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/pawn-action-private-release.yml").read_text()
        block = workflow.split("- name: Audit live canonical HTTPS, login shell and immutable aliases", 1)[1]
        block = block.split("- name: Record verified reconciliation outcome", 1)[0]
        self.assertIn("secrets.CLOUDFLARE_INVENTORY_READ_TOKEN", block)
        self.assertNotIn("secrets.CLOUDFLARE_API_TOKEN", block)
        self.assertIn("pawn_action_first_cutover.py audit", block)

    def test_worker_refresh_requires_exact_observed_deployment_fence(self):
        reader = Mock(account=ACCOUNT)
        deployment = {"id": "live-deployment", "environment": "production",
                      "deployment_trigger": {"metadata": {"commit_hash": SHA}}}
        project = {"name": c.PROJECT, "canonical_deployment": deployment,
                   "latest_deployment": deployment}
        reader.get.return_value = (200, project)
        evidence = {"deploymentId": "live-deployment"}
        with patch.object(c.protected, "verify_bindings"):
            self.assertEqual(c.guard_refresh_audit(reader, SHA, REV, evidence,
                                                  expect="live-deployment"), evidence)
            self.assertEqual(c.guard_refresh_audit(reader, SHA, REV, evidence,
                                                  replace_id="old-deployment"), evidence)
            for args in ({"expect": "old-deployment"}, {"replace_id": "live-deployment"},
                         {"expect": "a", "replace_id": "b"}, {}):
                with self.assertRaises(c.protected.ActivationError):
                    c.guard_refresh_audit(reader, SHA, REV, evidence, **args)
            deployment["id"] = "changed"
            with self.assertRaises(c.protected.ActivationError):
                c.guard_refresh_audit(reader, SHA, REV, evidence, expect="live-deployment")

    def test_worker_refresh_workflow_has_no_binding_or_upload_authority(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/pawn-action-private-release.yml").read_text()
        block = workflow.split("\n  refresh-worker:\n", 1)[1].split("\n  audit:\n", 1)[0]
        self.assertIn("inputs.operation == 'refresh-worker'", block)
        self.assertIn("--expect-deployment-id", block)
        self.assertIn("--replaced-deployment-id", block)
        self.assertIn("pawn_action_private_r2.py require-private", block)
        self.assertIn("PAWN_ACTION_PAGES_DEPLOY_TOKEN", block)
        self.assertEqual(block.count("pages deploy "), 1)
        for forbidden in ("PAWN_ACTION_PAGES_PROVISION_TOKEN", "OCI_PRIVATE_KEY",
                          "PAWN_ACTION_R2_USE_CF_TOKEN", "private_r2_publish.py apply",
                          "first_cutover.py bind", "secrets.CLOUDFLARE_API_TOKEN"):
            self.assertNotIn(forbidden, block)

    def test_verify_workflow_is_read_only_and_requires_private_bucket(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/pawn-action-private-release.yml").read_text()
        audit_job = workflow.split("\n  audit:\n", 1)[1]
        verify_steps = audit_job.split("      - name: Recheck deployed release", 1)[0]
        self.assertIn("inputs.operation == 'verify'", verify_steps)
        self.assertIn("pawn_action_private_release_prepare.py", verify_steps)
        self.assertIn("pawn_action_private_r2.py require-private", verify_steps)
        self.assertIn("pawn_action_first_cutover.py audit", verify_steps)
        self.assertIn("CLOUDFLARE_INVENTORY_READ_TOKEN", verify_steps)
        for credential in ("PAWN_ACTION_PAGES_PROVISION_TOKEN", "PAWN_ACTION_PAGES_DEPLOY_TOKEN",
                           "PAWN_ACTION_PRIVATE_R2_SECRET_ACCESS_KEY", "OCI_PRIVATE_KEY"):
            self.assertNotIn(credential, verify_steps)


if __name__ == "__main__":
    unittest.main()
