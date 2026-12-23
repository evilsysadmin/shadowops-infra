"""Synthetic registered domain reconciliation; no cloud writes."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_onboarding as onboarding
import project_registered_domain as domain
import project_registered_holding as holding
import project_registered_holding_evidence as evidence
import project_locked_recovery as recovery

PROJECT, HOST, ALIAS = "example-game", "staging.example-game.shadowops.dpdns.org", "example-game-staging.pages.dev"
SHA, REQUEST = "b"*40, "c"*32


class DomainTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "config/projects").mkdir(parents=True)
        (self.root / "config/identity").mkdir()
        proposal = onboarding.scaffold(PROJECT)
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        identity["environments"]["staging"]["consumers"].append(proposal["identity_proposal"]["consumer"])
        (self.root / proposal["descriptor_path"]).write_text(json.dumps(proposal["descriptor"]))
        (self.root / "config/identity/platform-contract.json").write_text(json.dumps(identity))
        self.client = Mock(account="a"*32)
        self.writer = Mock(account="a"*32)
        self.actions = Mock()
        self.state = {"project": "present", "domain": "absent", "dns": "absent"}
        self.snapshot = {"subdomain": ALIAS}
        self.client.get.return_value = [{"name": domain.pages.ZONE, "id": "f"*32}]

    def inspect(self, *args, **kwargs):
        return dict(self.state), dict(self.snapshot)

    def test_create_domain_then_dns_once_with_exact_targets(self):
        def create(path, body, host):
            self.assertEqual(host, HOST)
            if path.endswith("/domains"):
                self.state["domain"] = "present"
            else:
                self.state["dns"] = "present"
        self.writer.create.side_effect = create
        proof = Mock()
        with patch.object(domain.pages, "_inspect", side_effect=self.inspect), \
             patch.object(domain.holding, "postflight") as perimeter:
            result = domain.reconcile(PROJECT, SHA, REQUEST, client=self.client, writer=self.writer,
                                      actions=self.actions, root=self.root, verify=proof, check=Mock())
        proof.assert_called_once_with(self.actions, PROJECT, SHA, REQUEST)
        self.assertEqual(result["writes"], 2)
        self.assertEqual(self.writer.create.call_count, 2)
        dns = self.writer.create.call_args_list[1].args
        self.assertEqual(dns[1], {"type": "CNAME", "name": HOST, "content": ALIAS, "proxied": True, "ttl": 1})
        self.assertGreaterEqual(perimeter.call_count, 3)

    def test_existing_domain_is_noop_after_owned_perimeter_check(self):
        self.state.update(domain="present", dns="present")
        with patch.object(domain.pages, "_inspect", side_effect=self.inspect), \
             patch.object(domain.holding, "postflight") as perimeter:
            result = domain.reconcile(PROJECT, SHA, REQUEST, client=self.client, writer=self.writer,
                                      actions=self.actions, root=self.root, verify=Mock(), check=Mock())
        self.assertEqual(result["writes"], 0)
        self.assertTrue(perimeter.call_args.kwargs["require_owned"])
        self.writer.create.assert_not_called()

    def test_auto_created_dns_is_adopted_without_second_post(self):
        def create(*args):
            self.state["domain"] = "present"
        self.writer.create.side_effect = create
        calls = 0
        def perimeter(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 3:
                self.state["dns"] = "present"
        with patch.object(domain.pages, "_inspect", side_effect=self.inspect), \
             patch.object(domain.holding, "postflight", side_effect=perimeter):
            result = domain.reconcile(PROJECT, SHA, REQUEST, client=self.client, writer=self.writer,
                                      actions=self.actions, root=self.root, verify=Mock(), check=Mock())
        self.assertEqual(result["writes"], 1)
        self.writer.create.assert_called_once()

    def test_partial_or_changed_alias_fails_before_dns_write(self):
        self.state["domain"] = "present"
        with patch.object(domain.pages, "_inspect", side_effect=self.inspect), \
             patch.object(domain.holding, "postflight"):
            with self.assertRaises(domain.DomainBlocked):
                domain.reconcile(PROJECT, SHA, REQUEST, client=self.client, writer=self.writer,
                                 actions=self.actions, root=self.root, verify=Mock(), check=Mock())
        self.writer.create.assert_not_called()
        self.state["domain"] = "absent"
        def create(*args):
            self.state["domain"] = "present"
            self.snapshot["subdomain"] = "example-game-staging-foreign.pages.dev"
        self.writer.create.side_effect = create
        with patch.object(domain.pages, "_inspect", side_effect=self.inspect), \
             patch.object(domain.holding, "postflight"):
            with self.assertRaises(domain.DomainBlocked):
                domain.reconcile(PROJECT, SHA, REQUEST, client=self.client, writer=self.writer,
                                 actions=self.actions, root=self.root, verify=Mock(), check=Mock())
        self.writer.create.assert_called_once()

    def test_unknown_post_is_not_retried_and_foreign_evidence_prevents_writes(self):
        self.writer.create.side_effect = OSError("unknown")
        with patch.object(domain.pages, "_inspect", side_effect=self.inspect), \
             patch.object(domain.holding, "postflight"):
            with self.assertRaises(OSError):
                domain.reconcile(PROJECT, SHA, REQUEST, client=self.client, writer=self.writer,
                                 actions=self.actions, root=self.root, verify=Mock(), check=Mock())
        self.writer.create.assert_called_once()
        self.writer.reset_mock()
        with self.assertRaises(evidence.EvidenceBlocked):
            domain.reconcile(PROJECT, SHA, REQUEST, client=self.client, writer=self.writer,
                             actions=self.actions, root=self.root, verify=Mock(side_effect=evidence.EvidenceBlocked()), check=Mock())
        self.writer.create.assert_not_called()

    def test_writer_refuses_foreign_paths_hosts_and_dns_targets(self):
        writer = domain.Writer("a"*32, "write", "read", project=PROJECT, root=self.root)
        with patch.object(domain.urllib.request, "build_opener") as network:
            for path, body, host in (
                    ("/zones/" + "f"*32 + "/dns_records", {"type": "CNAME", "name": HOST, "content": "foreign.pages.dev", "proxied": True, "ttl": 1}, HOST),
                    ("/accounts/" + "a"*32 + "/pages/projects/other/domains", {"name": HOST}, HOST),
                    ("/zones/" + "f"*32 + "/dns_records", {"type": "CNAME", "name": "foreign.example", "content": ALIAS, "proxied": True, "ttl": 1}, HOST),
                    ("/zones/" + "f"*32 + "/dns_records", {"type": "CNAME", "name": HOST, "content": ALIAS, "proxied": False, "ttl": 1}, HOST)):
                with self.assertRaises(domain.DomainBlocked):
                    writer.create(path, body, host)
            network.assert_not_called()

    def test_exact_workflow_evidence_rejects_duplicate_and_skipped_steps(self):
        row = {"id": 123, "display_title": "Project Holding " + PROJECT + " deploy " + REQUEST,
               "head_sha": SHA, "head_branch": "main", "event": "workflow_dispatch",
               "status": "completed", "conclusion": "success", "run_attempt": 1,
               "actor": {"login": "evilsysadmin"}, "head_repository": {"full_name": evidence.REPO},
               "path": ".github/workflows/" + evidence.WORKFLOW}
        steps = [{"name": name, "status": "completed", "conclusion": "success"} for name in evidence.STEPS]
        jobs = [{"name": "plan-contract", "status": "completed", "conclusion": "success"},
                {"name": "registered-holding-shell", "status": "completed", "conclusion": "success", "steps": steps}]
        reader = Mock()
        reader.get.side_effect = [{"total_count": 1, "workflow_runs": [row]}, {"total_count": 2, "jobs": jobs}]
        self.assertEqual(evidence.verify(reader, PROJECT, SHA, REQUEST), 123)
        steps[-1]["conclusion"] = "skipped"
        reader.get.side_effect = [{"total_count": 1, "workflow_runs": [row]}, {"total_count": 2, "jobs": jobs}]
        with self.assertRaises(evidence.EvidenceBlocked):
            evidence.verify(reader, PROJECT, SHA, REQUEST)
        reader.get.side_effect = [{"total_count": 2, "workflow_runs": [row, deepcopy(row)]}]
        with self.assertRaises(evidence.EvidenceBlocked):
            evidence.verify(reader, PROJECT, SHA, REQUEST)

    def test_same_run_evidence_requires_exact_first_attempt_and_all_previous_jobs(self):
        row = {"id": 123, "display_title": "Project Locked " + PROJECT + " reconcile 123",
               "head_sha": SHA, "head_branch": "main", "event": "workflow_dispatch",
               "status": "in_progress", "conclusion": None, "run_attempt": 1,
               "actor": {"login": "evilsysadmin"}, "head_repository": {"full_name": evidence.REPO},
               "path": ".github/workflows/" + evidence.WORKFLOW}
        def complete(name, names=()):
            return {"name": name, "status": "completed", "conclusion": "success",
                    "steps": [{"name": step, "status": "completed", "conclusion": "success"} for step in names]}
        jobs = [complete("plan-contract", evidence.LOCKED_PLAN_STEPS), complete("registered-pages-reconcile-empty", evidence.PAGES_STEPS),
                complete("registered-holding-shell", evidence.STEPS),
                {"name": "registered-domain", "status": "in_progress", "conclusion": None}]
        def reader(run, work):
            return Mock(**{"get.side_effect": [run, {"total_count": len(work), "jobs": work}]})
        r = reader(row, jobs)
        self.assertEqual(evidence.verify_same_run(r, PROJECT, SHA, '123', 123), 123)
        self.assertEqual([call.args[0] for call in r.get.call_args_list], [
            "/repos/" + evidence.REPO + "/actions/runs/123",
            "/repos/" + evidence.REPO + "/actions/runs/123/attempts/1/jobs?per_page=100"])
        for bad in (dict(row, id=124), dict(row, head_sha="d"*40),
                    dict(row, run_attempt=2), dict(row, status="completed", conclusion="success"),
                    dict(row, actor={"login": "other"}), dict(row, display_title="Project Holding " + PROJECT)):
            with self.subTest(bad=bad), self.assertRaises(evidence.EvidenceBlocked):
                evidence.verify_same_run(reader(bad, jobs), PROJECT, SHA, '123', 123)
        for index in range(len(jobs)):
            bad_jobs = deepcopy(jobs)
            bad_jobs[index]["status"] = "queued"
            with self.assertRaises(evidence.EvidenceBlocked):
                evidence.verify_same_run(reader(row, bad_jobs), PROJECT, SHA, '123', 123)
        bad_jobs = deepcopy(jobs)
        bad_jobs[2]["steps"][-1]["conclusion"] = "skipped"
        for work in (bad_jobs, jobs[1:], jobs + [deepcopy(jobs[2])]):
            with self.assertRaises(evidence.EvidenceBlocked):
                evidence.verify_same_run(reader(row, work), PROJECT, SHA, '123', 123)
        r = Mock(**{"get.side_effect": [row, {"total_count": 5, "jobs": jobs}]})
        with self.assertRaises(evidence.EvidenceBlocked):
            evidence.verify_same_run(r, PROJECT, SHA, '123', 123)
        r = Mock()
        with self.assertRaises(evidence.EvidenceBlocked):
            evidence.verify_same_run(r, PROJECT, SHA, '123', "123")
        r.get.assert_not_called()

    def test_same_run_reader_is_read_only_and_refuses_other_endpoints(self):
        reader = evidence.Reader("fixture")
        with patch.object(evidence.urllib.request, "build_opener") as network:
            for path in ("/repos/other/repo/actions/runs/123",
                         "/repos/" + evidence.REPO + "/actions/runs/123/artifacts",
                         "/repos/" + evidence.REPO + "/actions/runs/123/attempts/2/jobs?per_page=100",
                         "/repos/" + evidence.REPO + "/actions/runs/123?extra=1"):
                with self.assertRaises(evidence.EvidenceBlocked):
                    reader.get(path)
            network.assert_not_called()

    def _locked_recovery_fixture(self):
        path = self.root / ("config/projects/" + PROJECT + ".json")
        item = json.loads(path.read_text())
        item.pop("release")
        item["staging_domain"] = onboarding.LOCKED_DOMAIN
        path.write_text(json.dumps(item))
        deployment = {"id": "12345678-1234-4234-8234-123456789abc", "environment": "production",
                      "is_skipped": False, "latest_stage": {"status": "success"},
                      "deployment_trigger": {"type": "ad_hoc", "metadata": {
                          "commit_hash": SHA, "branch": "main", "commit_dirty": False}}}
        self.snapshot.update(canonical_deployment=deployment, latest_deployment=deepcopy(deployment))
        return recovery.HoldingReceipt(SHA, REQUEST)

    def test_locked_recovery_classifies_exact_state_without_write_authority(self):
        with self.assertRaises(onboarding.OnboardingError):
            recovery.observe(PROJECT, client=self.client, root=self.root)
        prior = self._locked_recovery_fixture()
        with patch.object(recovery.pages, "_inspect", side_effect=self.inspect), \
             patch.object(recovery.holding, "inventory") as empty, \
             patch.object(recovery.holding, "postflight") as live, \
             patch.object(recovery.HoldingReceipt, "verify", return_value=123) as proof:
            self.state.update(project="absent", domain="absent", dns="absent")
            absent = recovery.observe(PROJECT, client=self.client, root=self.root)
            self.assertEqual(absent["candidate_phase"], "pages")
            unknown = recovery.observe(PROJECT, client=self.client, root=self.root, uncertain_write=True)
            self.assertIsNone(unknown["candidate_phase"])
            self.state["project"] = "present"
            saved = deepcopy(self.snapshot)
            self.snapshot.update(canonical_deployment=None, latest_deployment=None)
            empty_result = recovery.observe(PROJECT, client=self.client, root=self.root)
            self.assertEqual(empty_result["candidate_phase"], "holding")
            empty.assert_called_once()
            self.snapshot = saved
            no_proof = recovery.observe(PROJECT, client=self.client, root=self.root)
            self.assertEqual(no_proof["reason"], "exact-holding-receipt-required")
            holding_result = recovery.observe(PROJECT, client=self.client, root=self.root,
                                              reader=self.actions, receipt=prior)
            self.assertEqual(holding_result["candidate_phase"], "domain")
            self.assertEqual(holding_result["holding_run_id"], 123)
            uncertain = recovery.observe(PROJECT, client=self.client, root=self.root,
                                          reader=self.actions, receipt=prior, uncertain_write=True)
            self.assertIsNone(uncertain["candidate_phase"])
            self.state["domain"] = "present"
            partial = recovery.observe(PROJECT, client=self.client, root=self.root,
                                        reader=self.actions, receipt=prior)
            self.assertEqual(partial["reason"], "partial-domain-observed-review-required")
            self.assertIsNone(partial["candidate_phase"])
            self.state["dns"] = "present"
            owned = recovery.observe(PROJECT, client=self.client, root=self.root,
                                      reader=self.actions, receipt=prior, uncertain_write=True)
            self.assertEqual(owned["status"], "locked-domain-observed")
            self.assertEqual(owned["recovery"], "no-write-needed")
            self.assertTrue(live.call_args.kwargs["require_owned"])
            self.assertGreaterEqual(proof.call_count, 4)
        for report in (absent, unknown, empty_result, no_proof, holding_result, uncertain, partial, owned):
            self.assertFalse(report["write_authorized"])
            self.assertFalse(report["publication_authorized"])
            self.assertFalse(report["game_ready"])
        self.writer.create.assert_not_called()

    def test_locked_recovery_rejects_bad_receipt_or_changed_provider_identity(self):
        prior = self._locked_recovery_fixture()
        with patch.object(recovery.pages, "_inspect", side_effect=self.inspect), \
             patch.object(recovery.HoldingReceipt, "verify", side_effect=evidence.EvidenceBlocked()), \
             patch.object(recovery.holding, "postflight") as live:
            blocked = recovery.observe(PROJECT, client=self.client, root=self.root,
                                        reader=self.actions, receipt=prior)
            self.assertEqual(blocked["reason"], "provider-or-receipt-unverified")
            live.assert_not_called()
        def diverge(*args, **kwargs):
            self.snapshot["canonical_deployment"]["id"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        with patch.object(recovery.pages, "_inspect", side_effect=self.inspect), \
             patch.object(recovery.HoldingReceipt, "verify", return_value=123), \
             patch.object(recovery.holding, "postflight", side_effect=diverge):
            blocked = recovery.observe(PROJECT, client=self.client, root=self.root,
                                        reader=self.actions, receipt=prior)
        self.assertEqual(blocked["status"], "review-required")
        self.assertFalse(blocked["write_authorized"])

    def test_completed_combined_receipt_only_proves_successful_prior_steps(self):
        row = {"id": 123, "display_title": "Project Locked " + PROJECT + " reconcile 123",
               "head_sha": SHA, "head_branch": "main", "event": "workflow_dispatch",
               "status": "completed", "conclusion": "failure", "run_attempt": 1,
               "actor": {"login": "evilsysadmin"}, "head_repository": {"full_name": evidence.REPO},
               "path": ".github/workflows/" + evidence.WORKFLOW}
        def complete(name, names=()):
            return {"name": name, "status": "completed", "conclusion": "success",
                    "steps": [{"name": step, "status": "completed", "conclusion": "success"} for step in names]}
        jobs = [complete("plan-contract", evidence.LOCKED_PLAN_STEPS), complete("registered-pages-reconcile-empty", evidence.PAGES_STEPS),
                complete("registered-holding-shell", evidence.STEPS),
                {"name": "registered-domain", "status": "completed", "conclusion": "failure"}]
        def reader(run, work):
            return Mock(**{"get.side_effect": [run, {"total_count": len(work), "jobs": work}]})
        self.assertEqual(evidence.verify_historical_combined_holding(reader(row, jobs),
                         PROJECT, SHA, '123', 123), 123)
        for bad in (dict(row, id=124), dict(row, run_attempt=2), dict(row, status="in_progress"),
                    dict(row, head_sha="d"*40), dict(row, actor={"login": "other"})):
            with self.assertRaises(evidence.EvidenceBlocked):
                evidence.verify_historical_combined_holding(reader(bad, jobs), PROJECT, SHA, '123', 123)
        bad_jobs = deepcopy(jobs)
        bad_jobs[2]["steps"][-1]["conclusion"] = "skipped"
        with self.assertRaises(evidence.EvidenceBlocked):
            evidence.verify_historical_combined_holding(reader(row, bad_jobs), PROJECT, SHA, '123', 123)

    def _combined_context(self):
        return {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": evidence.REPO,
                "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "evilsysadmin",
                "GITHUB_RUN_ATTEMPT": "1", "GITHUB_RUN_ID": "123", "GITHUB_SHA": SHA,
                "REGISTERED_LOCKED_MODE": "enabled",
                "REGISTERED_PAGES_CONFIRM": domain.registered.CONFIRM,
                "REGISTERED_PAGES_APPLY_ENABLED": "enabled"}

    def test_combined_locked_request_gates_before_any_provider_access(self):
        self._locked_recovery_fixture()
        env = self._combined_context()
        recovery.validate_locked_request(PROJECT, env=env, root=self.root)
        for override in ({"REGISTERED_LOCKED_MODE": ""}, {"GITHUB_ACTOR": "foreign"},
                         {"GITHUB_RUN_ATTEMPT": "2"}, {"GITHUB_REF": "refs/heads/other"},
                         {"REGISTERED_PAGES_APPLY_ENABLED": ""}, {"MANUAL_REQUEST_ID": REQUEST},
                         {"REVIEWED_INFRA_SHA": "d"*40}):
            with self.assertRaises(onboarding.OnboardingError):
                recovery.validate_locked_request(PROJECT, env={**env, **override}, root=self.root)
        with patch.object(recovery.pages, "CloudflareClient") as provider:
            self.assertEqual(recovery.main(["preflight-fresh", PROJECT], env={**env, "REGISTERED_LOCKED_MODE": ""}), 1)
            provider.assert_not_called()

    def test_combined_locked_domain_requires_current_run_evidence_and_context(self):
        self._locked_recovery_fixture()
        env = self._combined_context()
        with patch.object(domain, "reconcile") as reconcile, patch.object(evidence, "verify_same_run", return_value=123) as proof:
            for override in ({"GITHUB_RUN_ID": "124"}, {"GITHUB_RUN_ATTEMPT": "2"},
                             {"GITHUB_SHA": "d"*40}, {"REGISTERED_LOCKED_MODE": ""}):
                with self.assertRaises(domain.DomainBlocked):
                    domain.reconcile_locked(PROJECT, SHA, 123, env={**env, **override},
                                            client=self.client, writer=self.writer, actions=self.actions, root=self.root)
            reconcile.assert_not_called()
            domain.reconcile_locked(PROJECT, SHA, 123, env=env,
                                    client=self.client, writer=self.writer, actions=self.actions, root=self.root)
            self.assertEqual(reconcile.call_args.args, (PROJECT, SHA, "123"))
            verifier = reconcile.call_args.kwargs["verify"]
            self.assertEqual(verifier(self.actions, PROJECT, SHA, "123"), 123)
            proof.assert_called_once_with(self.actions, PROJECT, SHA, "123", 123)
        self.writer.create.assert_not_called()

    def test_combined_workflow_is_opt_in_and_requires_prior_jobs(self):
        workflow = (onboarding.ROOT / ".github/workflows/project-onboarding.yml").read_text()
        pages_job = workflow.split("  registered-pages-reconcile-empty:", 1)[1].split("\n  registered-holding-shell:", 1)[0]
        holding_job = workflow.split("  registered-holding-shell:", 1)[1].split("\n  registered-domain:", 1)[0]
        domain_job = workflow.split("  registered-domain:", 1)[1].split("\n  registered-package:", 1)[0]
        for job in (pages_job, holding_job, domain_job):
            for expected in ("vars.SHADOWOPS_LOCKED_ONBOARDING_ENABLED == 'enabled'",
                             "github.run_attempt == '1'", "github.actor == 'evilsysadmin'",
                             "github.ref == 'refs/heads/main'", "name: staging",
                             "group: shadowops-registered-pages-apply",
                             "cancel-in-progress: false",
                             "inputs.confirm == 'RECONCILE_REGISTERED_STAGING_PAGES'"):
                self.assertIn(expected, job)
            self.assertNotIn("secrets[", job)
        self.assertIn("needs.registered-pages-reconcile-empty.result == 'success'", holding_job)
        self.assertIn("needs.registered-holding-shell.result == 'success'", domain_job)
        self.assertIn("needs.registered-pages-reconcile-empty.result == 'skipped'", holding_job)
        self.assertIn("needs.registered-holding-shell.result == 'skipped'", domain_job)
        self.assertLess(pages_job.index("preflight-fresh"), pages_job.index("reconcile-empty-locked"))
        self.assertIn("reconcile-locked", domain_job)
        self.assertIn("Validate explicit consolidated locked request", workflow)
        self.assertIn("format('Project Locked {0} reconcile {1}', inputs.project, github.run_id)", workflow)
        self.assertNotIn("locked-onboard", workflow.split("  registered-package:", 1)[1])

    def test_workflow_fences_domain_and_does_not_receive_deploy_token(self):
        workflow = (onboarding.ROOT / ".github/workflows/project-onboarding.yml").read_text()
        job = workflow.split("  registered-domain:", 1)[1].split("\n  registered-package:", 1)[0]
        for value in ("inputs.mode == 'domain'", "github.ref == 'refs/heads/main'", "name: staging",
                      'onboarding_credential_name(sys.argv[1],"provision")', "project_registered_domain.py reconcile",
                      "project_registered_domain.py audit", "CLOUDFLARE_INVENTORY_READ_TOKEN"):
            self.assertIn(value, job)
        self.assertNotIn("PAGES_DEPLOY_TOKEN", job)
        self.assertNotIn("secrets[", job)
        self.assertIn("secrets.SHADOWOPS_STAGING_ONBOARDING_TOKEN", job)
        self.assertIn("secrets.SHADOWOPS_SHADOWOPS_BLACK_PROTOCOL_PAGES_PROVISION_TOKEN", job)
        self.assertNotIn("wrangler", job)


if __name__ == "__main__":
    unittest.main()
