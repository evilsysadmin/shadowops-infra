"""Exercise the actual workflow decision shell without cloud calls."""
import os
from contextlib import redirect_stdout
from io import StringIO
import sys
from types import SimpleNamespace
from unittest.mock import patch, Mock
from pathlib import Path
import subprocess
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import project_release_admission as shared

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/tactical-staging.yml"

class ReconcileDispatchTests(unittest.TestCase):
    def decision(self, event, mode, expected=""):
        source = WORKFLOW.read_text()
        block = source.split("      - id: decide\n", 1)[1].split("      - name: Verify existing", 1)[0].split("        run: |\n", 1)[1]
        script = "\n".join(line[10:] for line in block.splitlines())
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "output"
            env = dict(os.environ, GITHUB_EVENT_NAME=event, MODE=mode,
                       EXPECTED_SHA=expected, SOURCE_SHA="a"*40, GITHUB_OUTPUT=str(out))
            result = subprocess.run(["bash", "-ec", 'python3(){ if [[ "${4:-}" == "--existing-only" ]]; then printf "existing-only\\n"; else printf "auto-plan\\n"; fi >> "$GITHUB_OUTPUT"; }\n'+script],
                                    env=env, capture_output=True, text=True)
            return result.returncode, out.read_text() if out.exists() else ""

    def test_reconcile_uses_idempotent_plan(self):
        self.assertIn("options: [publish, verify, reconcile, release, save-bind]", WORKFLOW.read_text())
        self.assertEqual(self.decision("workflow_dispatch", "reconcile"), (0, "auto-plan\n"))
        self.assertEqual(self.decision("workflow_dispatch", "release"), (0, "existing-only\n"))
        self.assertEqual(self.decision("schedule", ""), (0, "existing-only\n"))
        self.assertEqual(self.decision("push", ""), (0, "existing-only\n"))
        self.assertIn("TACTICAL_RELEASE_BLOCKED: explicit first activation required", WORKFLOW.read_text())

    def test_manual_publish_and_verify_unchanged(self):
        self.assertEqual(self.decision("workflow_dispatch", "publish"), (0, "publish=true\n"))
        self.assertEqual(self.decision("workflow_dispatch", "verify", "b"*40), (0, "publish=false\n"))

    def test_verify_concurrency_cannot_evict_delivery_or_be_evicted_by_it(self):
        workflow = WORKFLOW.read_text()
        group = workflow.split("concurrency:\n", 1)[1].split("jobs:", 1)[0]
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.mode == 'verify' && 'tactical-staging-verify'", group)
        self.assertIn("|| 'tactical-staging-delivery'", group)
        self.assertIn("tactical-staging-pr-{0}", group)
        self.assertIn("cancel-in-progress: false", group)
        self.assertIn("queue: max", group)
        self.assertEqual(self.decision("workflow_dispatch", "verify", "b"*40), (0, "publish=false\n"))

    def test_historical_sha_is_verify_only(self):
        for mode in ("reconcile", "publish", "release"):
            code, output = self.decision("workflow_dispatch", mode, "b"*40)
            self.assertNotEqual(code, 0)
            self.assertEqual(output, "")

    def test_authoritative_gate_uses_strict_catalog_and_fails_closed(self):
        block = WORKFLOW.read_text().split("      - id: admit\n", 1)[1]
        block = block.split("      - if:", 1)[0]
        self.assertIn("if: steps.decide.outputs.publish == 'true'", block)
        self.assertNotIn("continue-on-error", block)
        self.assertNotIn("tactical_source_admission", block)
        self.assertNotIn("Observe strict descriptor admission parity", WORKFLOW.read_text())
        python = block.split("          python3 - <<'PY'\n", 1)[1].split("          PY", 1)[0]
        script = "\n".join(line[10:] for line in python.splitlines())
        proof = {"source_sha": "a"*40, "run_id": 7, "artifact_id": 9,
                 "artifact_digest": "sha256:" + "b"*64}
        for failure in ("none", "provenance", "repository", "prefix", "token", "admission", "pending", "superseded", "forced-pending"):
            policy = SimpleNamespace(
                repository="other/repo" if failure == "repository" else "evilsysadmin/tactical-shadowops",
                artifact_prefix="wrong-" if failure == "prefix" else "tactical-staging-",
                require_head_repository=failure != "provenance", require_artifact_run=True,
            )
            new = SimpleNamespace(admit=Mock(return_value=proof), GithubEvidenceReader=Mock(),
                                  AdmissionDeferred=shared.AdmissionDeferred)
            if failure == "admission":
                new.admit.side_effect = ValueError("strict evidence rejected")
            elif failure in ("pending", "forced-pending"):
                new.admit.side_effect = shared.SourceCIPending("CI pending")
            elif failure == "superseded":
                new.admit.side_effect = shared.SourceSuperseded("main advanced")
            catalog = SimpleNamespace(release_registration=Mock(return_value=(policy, failure != "token")))
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "output"
                env = dict(SOURCE_SHA=proof["source_sha"], GH_TOKEN="test-token",
                           GITHUB_OUTPUT=str(output), GITHUB_EVENT_NAME="workflow_dispatch",
                           MODE="publish" if failure == "forced-pending" else "reconcile")
                with patch.dict(os.environ, env), patch.dict(sys.modules, {
                    "project_onboarding": catalog, "project_release_admission": new,
                }), patch.object(sys, "path", list(sys.path)), redirect_stdout(StringIO()) as stdout:
                    if failure == "none":
                        exec(compile(script, "admit", "exec"), {})
                        self.assertIn("TACTICAL_STRICT_RELEASE_ADMITTED", stdout.getvalue())
                        self.assertEqual(output.read_text(), "admitted=true\npromotion=false\n" + "".join(f"{k}={v}\n" for k,v in proof.items()))
                        new.admit.assert_called_once_with(new.GithubEvidenceReader.return_value,
                                                          proof["source_sha"], policy)
                    elif failure in ("pending", "superseded"):
                        with self.assertRaises(SystemExit) as exited:
                            exec(compile(script, "admit", "exec"), {})
                        self.assertEqual(exited.exception.code, 0)
                        self.assertEqual(output.read_text(), "admitted=false\n")
                        self.assertIn("TACTICAL_RELEASE_DEFERRED", stdout.getvalue())
                    elif failure == "forced-pending":
                        with self.assertRaises(shared.SourceCIPending):
                            exec(compile(script, "admit", "exec"), {})
                        self.assertFalse(output.exists())
                    elif failure == "admission":
                        with self.assertRaisesRegex(ValueError, "strict evidence rejected"):
                            exec(compile(script, "admit", "exec"), {})
                        self.assertFalse(output.exists())
                    else:
                        with self.assertRaisesRegex(SystemExit, "unexpected publisher policy"):
                            exec(compile(script, "admit", "exec"), {})
                        new.admit.assert_not_called()
                        self.assertFalse(output.exists())

    def test_every_post_admission_step_requires_positive_proof(self):
        block = WORKFLOW.read_text().split("      - id: admit\n", 1)[1]
        downstream, audit = block.split("          PY\n", 1)[1].split(
            "      - name: Verify reconciled protected Tactical release", 1)
        steps = [line.strip() for line in downstream.splitlines() if line.startswith("      - ")]
        self.assertTrue(steps)
        self.assertTrue(all(step in ("- if: steps.admit.outputs.admitted == 'true'",
                "- if: steps.admit.outputs.admitted == 'true' && steps.admit.outputs.promotion == 'relay'") for step in steps))
        self.assertIn("- if: steps.admit.outputs.admitted == 'true' && steps.admit.outputs.promotion == 'relay'",steps)
        audit, _ = audit.split("\n  recover-infra-revision:", 1)
        self.assertIn("inputs.mode == 'reconcile' && inputs.request_id != ''", audit)
        self.assertIn("tactical_staging_publish.py smoke-guest", audit)
        self.assertIn('tactical_staging_publish.py release-verify "$expected"', audit)
        for mutation in ("tactical_pages_provision.py", "project_pages_publish.py", "tactical_staging_publish.py bind",
                         "tactical_staging_publish.py domain"):
            self.assertNotIn(mutation, audit)
