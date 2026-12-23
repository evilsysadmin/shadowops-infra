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
        row = {"id": 123, "display_title": "Project Locked " + PROJECT + " reconcile " + REQUEST,
               "head_sha": SHA, "head_branch": "main", "event": "workflow_dispatch",
               "status": "in_progress", "conclusion": None, "run_attempt": 1,
               "actor": {"login": "evilsysadmin"}, "head_repository": {"full_name": evidence.REPO},
               "path": ".github/workflows/" + evidence.WORKFLOW}
        def complete(name, names=()):
            return {"name": name, "status": "completed", "conclusion": "success",
                    "steps": [{"name": step, "status": "completed", "conclusion": "success"} for step in names]}
        jobs = [complete("plan-contract"), complete("registered-pages-reconcile-empty", evidence.PAGES_STEPS),
                complete("registered-holding-shell", evidence.STEPS),
                {"name": "registered-domain", "status": "in_progress", "conclusion": None}]
        def reader(run, work):
            return Mock(**{"get.side_effect": [run, {"total_count": len(work), "jobs": work}]})
        r = reader(row, jobs)
        self.assertEqual(evidence.verify_same_run(r, PROJECT, SHA, REQUEST, 123), 123)
        self.assertEqual([call.args[0] for call in r.get.call_args_list], [
            "/repos/" + evidence.REPO + "/actions/runs/123",
            "/repos/" + evidence.REPO + "/actions/runs/123/attempts/1/jobs?per_page=100"])
        for bad in (dict(row, id=124), dict(row, head_sha="d"*40),
                    dict(row, run_attempt=2), dict(row, status="completed", conclusion="success"),
                    dict(row, actor={"login": "other"}), dict(row, display_title="Project Holding " + PROJECT)):
            with self.subTest(bad=bad), self.assertRaises(evidence.EvidenceBlocked):
                evidence.verify_same_run(reader(bad, jobs), PROJECT, SHA, REQUEST, 123)
        for index in range(len(jobs)):
            bad_jobs = deepcopy(jobs)
            bad_jobs[index]["status"] = "queued"
            with self.assertRaises(evidence.EvidenceBlocked):
                evidence.verify_same_run(reader(row, bad_jobs), PROJECT, SHA, REQUEST, 123)
        bad_jobs = deepcopy(jobs)
        bad_jobs[2]["steps"][-1]["conclusion"] = "skipped"
        for work in (bad_jobs, jobs[1:], jobs + [deepcopy(jobs[2])]):
            with self.assertRaises(evidence.EvidenceBlocked):
                evidence.verify_same_run(reader(row, work), PROJECT, SHA, REQUEST, 123)
        r = Mock(**{"get.side_effect": [row, {"total_count": 5, "jobs": jobs}]})
        with self.assertRaises(evidence.EvidenceBlocked):
            evidence.verify_same_run(r, PROJECT, SHA, REQUEST, 123)
        r = Mock()
        with self.assertRaises(evidence.EvidenceBlocked):
            evidence.verify_same_run(r, PROJECT, SHA, REQUEST, "123")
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
