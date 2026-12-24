"""Offline contracts for the declarative GitHub governance tool."""
import contextlib
import copy
import io
import json
import os
import pathlib
import subprocess
import sys
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import github_governance as gov  # noqa: E402

CONFIG = """
version: 1
owner: acme
managed_ruleset: Managed
discovery: {sample_pull_requests: 6, required_streak: 4, minimum_pull_requests: 3}
defaults:
  mode: audit
  rules: {block_deletion: true, block_force_push: true, require_pull_request: true,
          required_approvals: 0, strict_checks: false}
  required_checks: []
  ci_gate: none
repositories:
  game: {mode: enforce, required_checks: [test]}
  other: {rules: {strict_checks: true}}
excluded: {lab: personal}
"""
CI = "on: {pull_request: }\njobs: {test: {}, shadowops-ci-gate: {}}\n"


def pr_node(number, names, event="pull_request", conclusion="SUCCESS", app=gov.ACTIONS_APP_ID):
    nodes = [{"__typename": "CheckRun", "name": n, "conclusion": conclusion, "checkSuite": {
        "app": {"databaseId": app}, "workflowRun": {"event": event}}} for n in names]
    return {"number": number, "commits": {"nodes": [{"commit": {"statusCheckRollup": {
        "contexts": {"totalCount": len(nodes), "nodes": nodes}}}}]}}


class FakeGitHub:
    """Stores rulesets like GitHub: assigns ids and adds server-side parameters."""

    def __init__(self, rulesets=(), workflow=CI, checks=("test",)):
        self.rulesets = {r["id"]: copy.deepcopy(r) for r in rulesets}
        self.workflow, self.checks, self.writes = workflow, checks, []

    def query(self, text, variables):
        if "pullRequests" in text:
            return {"pullRequests": {"nodes": [pr_node(n, self.checks) for n in range(6, 0, -1)]}}
        return {"object": {"entries": [{"name": "ci.yml", "path": ".github/workflows/ci.yml",
                                        "object": {"text": self.workflow, "isTruncated": False}}]}}

    def get(self, path):
        parts = path.split("/")
        if len(parts) == 4:
            return {"full_name": "acme/" + parts[3], "private": False, "default_branch": "main"}
        if parts[4] == "branches":
            return {"protection": {"enabled": False}}
        return copy.deepcopy(self.rulesets[int(parts[5])])

    def pages(self, path):
        if "/rules/branches/" in path:
            return [{**r, "ruleset_id": s["id"]} for s in self.rulesets.values()
                    if s["enforcement"] == "active" for r in s["rules"]]
        return [{k: r[k] for k in ("id", "name", "enforcement", "target")} for r in self.rulesets.values()]

    def write(self, method, path, body):
        self.writes.append((method, path))
        number = 900 if method == "POST" else int(path.rsplit("/", 1)[1])
        stored = {**copy.deepcopy(body), "id": number, "source_type": "Repository"}
        for rule in stored["rules"]:
            if rule["type"] == "pull_request":
                rule["parameters"].setdefault("server_added", True)
        self.rulesets[number] = stored
        return copy.deepcopy(stored)


LEGACY = {"id": 1, "name": "Protect main", "enforcement": "active", "target": "branch",
          "rules": [{"type": "required_status_checks", "parameters": {
              "required_status_checks": [{"context": "legacy"}]}}]}


def configured(**game):
    raw = yaml.safe_load(CONFIG)
    raw["repositories"]["game"].update(game)
    return gov.parse_config(yaml.safe_dump(raw))


def applied(client, config, **kwargs):
    plans = gov.build_plans(client, config, ["game"])
    return gov.apply_plans(client, config, plans, gov.plan_digest(plans), **kwargs)


class ConfigTests(unittest.TestCase):
    def test_committed_configuration_is_valid_and_starts_non_destructive(self):
        config = gov.load_config(gov.DEFAULT_CONFIG)
        self.assertIn("shadowops-infra", config["repositories"])
        self.assertEqual(config["defaults"]["mode"], "audit")

    def test_defaults_and_overrides(self):
        config = gov.parse_config(CONFIG)
        self.assertEqual(config["repositories"]["game"]["mode"], "enforce")
        other = config["repositories"]["other"]
        self.assertEqual((other["mode"], other["rules"]["strict_checks"], other["rules"]["block_deletion"]),
                         ("audit", True, True))
        self.assertFalse(config["defaults"]["rules"]["strict_checks"])

    def test_rejects_unsafe_or_ambiguous_configuration(self):
        for old, new in (
                ("ci_gate: none", "ci_gate: maybe"),
                ("ci_gate: none", "ci_gate: none\n  surprise: 1"),
                ("defaults:\n  mode: audit", "defaults:\n  mode: enforce"),
                ("required_checks: []", "required_checks: [test]"),
                ("[test]", "[test, test]"),
                ("[test]", "[shadowops-ci-gate]"),
                ("[test]", "test"),
                ("required_approvals: 0", "required_approvals: true"),
                ("{lab: personal}", "{lab: ''}"),
                ("{lab: personal}", "{Game: duplicate}"),
                ("required_streak: 4", "required_streak: 9"),
                ("owner: acme", "owner: acme\nowner: other"),
                ("  other: {", "  game: {}\n  other: {")):
            with self.subTest(new=new):
                self.assertIn(old, CONFIG)
                with self.assertRaises(gov.GovernanceError):
                    gov.parse_config(CONFIG.replace(old, new, 1))


class DiscoveryTests(unittest.TestCase):
    discovery = {"sample_pull_requests": 6, "required_streak": 4, "minimum_pull_requests": 3}

    def reasons(self, nodes, workflow=CI, check="test"):
        files = workflow if isinstance(workflow, list) else [("ci.yml", workflow)]
        jobs, unreadable = gov.parse_workflows(files, "main")
        self.assertEqual(unreadable, [])
        return gov.assess_check(check, gov.parse_evidence(nodes), jobs, self.discovery)

    def test_check_on_every_recent_pr_is_safe(self):
        self.assertEqual(self.reasons([pr_node(n, ["test"]) for n in range(4)]), [])

    def test_nonexistent_check_is_rejected(self):
        self.assertEqual(self.reasons([pr_node(n, ["test"]) for n in range(4)], check="ghost"),
                         ["not_observed", "no_workflow_on_default_branch"])

    def test_intermittent_skipped_short_and_foreign_evidence(self):
        good = [pr_node(n, ["test"]) for n in range(4)]
        self.assertEqual(self.reasons(good[:3] + [pr_node(9, [])]), ["intermittent"])
        self.assertEqual(self.reasons(good[:2]), ["insufficient_history"])
        self.assertEqual(self.reasons([pr_node(n, ["test"], conclusion="SKIPPED") for n in range(4)]),
                         ["never_succeeded"])
        for kwargs in ({"event": "push"}, {"app": 1}):
            self.assertEqual(self.reasons([pr_node(n, ["test"], **kwargs) for n in range(4)]), ["not_observed"])
        good[0]["commits"]["nodes"][0]["commit"]["statusCheckRollup"]["contexts"]["totalCount"] = 101
        self.assertEqual(self.reasons(good), ["evidence_truncated"])
        good[0]["commits"]["nodes"][0]["commit"]["statusCheckRollup"] = None
        self.assertEqual(self.reasons(good), ["intermittent"])

    def test_filtered_triggers_are_rejected_even_when_always_observed(self):
        nodes = [pr_node(n, ["test"]) for n in range(4)]
        for trigger, reason in (("paths: [src/**]", "path_filtered"), ("paths-ignore: [docs/**]", "path_filtered"),
                                ("types: [labeled]", "event_type_filtered"), ("branches: [dev]", "branch_filtered"),
                                ("branches-ignore: [main]", "branch_filtered")):
            with self.subTest(trigger=trigger):
                self.assertEqual(self.reasons(
                    nodes, "on: {pull_request: {%s}}\njobs: {test: {}}" % trigger), [reason])
        self.assertEqual(self.reasons(nodes, "on: {pull_request: {branches: [main]}}\njobs: {test: {}}"), [])

    def test_same_name_in_two_workflows_is_ambiguous(self):
        nodes = [pr_node(n, ["test"]) for n in range(4)]
        self.assertEqual(self.reasons(nodes, [("a.yml", CI), ("b.yml", CI)]), ["ambiguous_producer"])

    def test_matrix_and_reusable_job_names(self):
        for job, name in (("t: {strategy: {matrix: {v: [1]}}}", "t (1)"),
                          ("t: {name: 'Shard ${{ matrix.v }}/5'}", "Shard 2/5"),
                          ("t: {uses: ./x.yml}", "t / inner")):
            with self.subTest(name=name):
                self.assertEqual(self.reasons([pr_node(n, [name]) for n in range(4)],
                                              "on: [pull_request]\njobs: {%s}" % job, name), [])

    def test_unreadable_workflow_blocks_the_plan(self):
        config = configured()
        plan = gov.build_plan(FakeGitHub(workflow="on: ["), config, "game")
        self.assertTrue(any("unreadable" in b for b in plan["blockers"]))


class ReconcileTests(unittest.TestCase):
    def test_create_is_idempotent_and_never_touches_existing_rulesets(self):
        config, client = configured(), FakeGitHub([LEGACY])
        self.assertEqual(applied(client, config)[0]["result"], "created")
        self.assertEqual(client.writes, [("POST", "/repos/acme/game/rulesets")])
        self.assertEqual(client.rulesets[1], LEGACY)
        plan = gov.build_plan(client, config, "game")
        self.assertEqual((plan["action"], plan["preserved_checks"], gov.verify_plan(plan)), ("none", ["legacy"], []))
        self.assertEqual(applied(client, config)[0]["result"], "unchanged")
        self.assertEqual(len(client.writes), 1)

    def test_update_repairs_drift_and_keeps_undeclared_rules(self):
        config, client = configured(), FakeGitHub()
        applied(client, config)
        live = client.rulesets[900]
        live["rules"] = [r for r in live["rules"] if r["type"] != "deletion"] + [{"type": "required_signatures"}]
        live["bypass_actors"] = [{"actor_id": 5}]
        plan = gov.build_plan(client, config, "game")
        self.assertEqual(plan["changes"], ["bypass actors present", "rule deletion differs"])
        self.assertTrue(gov.verify_plan(plan))
        self.assertEqual(applied(client, config)[0]["result"], "updated")
        after = {r["type"]: r for r in client.rulesets[900]["rules"]}
        self.assertTrue({"required_signatures", "deletion"} <= set(after))
        self.assertTrue(after["pull_request"]["parameters"]["server_added"])
        self.assertEqual(client.rulesets[900]["bypass_actors"], [])

    def test_blocked_audit_and_stale_plans_write_nothing(self):
        for config, client in ((configured(required_checks=["ghost"]), FakeGitHub()),
                               (configured(mode="audit"), FakeGitHub())):
            with self.assertRaises(gov.GovernanceError):
                applied(client, config)
            self.assertEqual(client.writes, [])
        config, client = configured(), FakeGitHub()
        plans = gov.build_plans(client, config, ["game"])
        with self.assertRaisesRegex(gov.GovernanceError, "digest"):
            gov.apply_plans(client, config, plans, "0" * 64)
        client.rulesets[7] = {**LEGACY, "id": 7, "name": "Managed"}
        with self.assertRaisesRegex(gov.GovernanceError, "changed after planning"):
            gov.apply_plans(client, config, plans, gov.plan_digest(plans))
        self.assertEqual(client.writes, [])

    def test_weakening_needs_explicit_acceptance(self):
        client = FakeGitHub()
        applied(client, configured())
        relaxed = configured(required_checks=[], rules={"block_deletion": False})
        self.assertEqual(gov.build_plan(client, relaxed, "game")["weakens"], ["rule deletion", "check test",
                                                                               "rule required_status_checks"])
        with self.assertRaisesRegex(gov.GovernanceError, "would relax"):
            applied(client, relaxed)
        self.assertEqual(len(client.writes), 1)
        applied(client, relaxed, allow_weakening=True)
        self.assertEqual(gov.build_plan(client, relaxed, "game")["action"], "none")

    def test_readback_mismatch_is_reported(self):
        config, client = configured(), FakeGitHub()
        real = client.write

        def lossy(method, path, body):
            result = real(method, path, body)
            client.rulesets[900]["enforcement"] = "disabled"
            return result
        client.write = lossy
        with self.assertRaisesRegex(gov.GovernanceError, "readback differs"):
            applied(client, config)

    def test_gate_migration_stages(self):
        both = ("test", gov.GATE)
        shadow = gov.build_plan(FakeGitHub(), configured(ci_gate="shadow"), "game")
        self.assertEqual((shadow["required_checks"], shadow["blockers"]), (["test"], []))
        self.assertIn("not ready", " ".join(shadow["notes"]))
        self.assertTrue(gov.build_plan(FakeGitHub(), configured(ci_gate="dual"), "game")["blockers"])
        client = FakeGitHub(checks=both)
        self.assertTrue(gov.build_plan(client, configured(ci_gate="only"), "game")["blockers"])
        applied(client, configured(ci_gate="dual"))
        final = gov.build_plan(client, configured(ci_gate="only"), "game")
        self.assertEqual((final["blockers"], final["weakens"]), ([], ["check test"]))
        applied(client, configured(ci_gate="only"), allow_weakening=True)
        self.assertEqual(gov._contexts(client.rulesets[900]["rules"]), {gov.GATE})

    def test_inventory_reports_drift(self):
        self.assertEqual(gov.inventory_findings(gov.parse_config(CONFIG), {"game", "lab", "new"}), [
            "unclassified public repository: new",
            "declared repository is not public or no longer exists: other"])


class ClientAndCliTests(unittest.TestCase):
    def test_read_client_cannot_mutate(self):
        client = gov.GitHub("t")
        client._send = mock.Mock(side_effect=AssertionError("network"))
        for call in (lambda: client.write("POST", "/x", {}), lambda: client.query("mutation{x}", {}),
                     lambda: gov.GitHub("t", writable=True).write("DELETE", "/x", {})):
            with self.assertRaises(gov.GovernanceError):
                call()

    def test_apply_ignores_ambient_tokens_and_needs_scope(self):
        with mock.patch.dict(os.environ, {"GH_TOKEN": "ambient-secret"}, clear=True), \
                mock.patch.object(gov, "GitHub", side_effect=AssertionError("client created")):
            for argv in (["apply"], ["apply", "--repo", "shadowops-infra", "--plan-digest", "0"]):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(gov.main(argv), 2)
                self.assertNotIn("ambient-secret", err.getvalue())

    def test_plan_fails_when_a_declared_check_is_unsafe(self):
        for checks, code in ((["test"], 0), (["ghost"], 1)):
            with mock.patch.object(gov, "GitHub", return_value=FakeGitHub()), \
                    mock.patch.object(gov, "load_config", return_value=configured(required_checks=checks)), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(gov.main(["plan", "--repo", "game"]), code)
            self.assertEqual("BLOCKER" in out.getvalue(), bool(code))

    def test_workflow_is_read_only(self):
        text = (ROOT / ".github/workflows/github-governance.yml").read_text(encoding="utf-8")
        workflow = yaml.safe_load(text)
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertTrue(all("permissions" not in job for job in workflow["jobs"].values()))
        self.assertEqual(workflow[True]["workflow_dispatch"]["inputs"]["command"]["options"],
                         ["audit", "discover", "plan", "verify"])
        self.assertNotIn("secrets.", text)
        self.assertNotIn(gov.WRITE_TOKEN_ENV, text)


class GateTemplateTests(unittest.TestCase):
    def test_gate_accepts_only_success_or_declared_skips(self):
        job = yaml.safe_load((ROOT / "ops/github-governance/templates/shadowops-ci-gate.yml").read_text(
            encoding="utf-8"))["jobs"][gov.GATE]
        self.assertEqual((job["name"], job["if"]), (gov.GATE, "${{ always() }}"))
        for results, skippable, passes in (
                ({"a": "success"}, [], True), ({"a": "success", "b": "skipped"}, ["b"], True),
                ({"a": "skipped"}, [], False), ({"a": "failure"}, ["a"], False),
                ({"a": "success", "b": "cancelled"}, ["b"], False), ({}, [], False)):
            with self.subTest(results=results):
                run = subprocess.run(["bash", "-c", job["steps"][0]["run"]], capture_output=True, check=False,
                                     env={**os.environ, "ALLOW_SKIPPED": json.dumps(skippable), "NEEDS": json.dumps(
                                         {k: {"result": v} for k, v in results.items()})})
                self.assertEqual(run.returncode == 0, passes, run.stderr)


if __name__ == "__main__":
    unittest.main()
