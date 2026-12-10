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
            result = subprocess.run(["bash", "-ec", 'python3(){ printf "auto-plan\\n" >> "$GITHUB_OUTPUT"; }\n'+script],
                                    env=env, capture_output=True, text=True)
            return result.returncode, out.read_text() if out.exists() else ""

    def test_reconcile_uses_idempotent_plan(self):
        self.assertIn("options: [publish, verify, reconcile]", WORKFLOW.read_text())
        self.assertEqual(self.decision("workflow_dispatch", "reconcile"), (0, "auto-plan\n"))
        self.assertEqual(self.decision("schedule", ""), (0, "auto-plan\n"))

    def test_manual_publish_and_verify_unchanged(self):
        self.assertEqual(self.decision("workflow_dispatch", "publish"), (0, "publish=true\n"))
        self.assertEqual(self.decision("workflow_dispatch", "verify", "b"*40), (0, "publish=false\n"))

    def test_historical_sha_is_verify_only(self):
        for mode in ("reconcile", "publish"):
            code, output = self.decision("workflow_dispatch", mode, "b"*40)
            self.assertNotEqual(code, 0)
            self.assertEqual(output, "")

    def test_parity_observes_noop_without_writing_deployment_outputs(self):
        block = WORKFLOW.read_text().split("        name: Observe strict descriptor admission parity", 1)[1]
        block = block.split("      - if:", 1)[0]
        self.assertIn("continue-on-error: true", block)
        python = block.split("          python3 - <<'PY'\n", 1)[1].split("          PY", 1)[0]
        script = "\n".join(line[10:] for line in python.splitlines())
        proof = {"source_sha": "a"*40, "run_id": 7, "artifact_id": 9,
                 "artifact_digest": "sha256:" + "b"*64}
        for decision in ("true", "false"):
            for mismatch in (False, True):
                old = SimpleNamespace(admit=Mock(return_value=proof), GithubReader=Mock())
                new = SimpleNamespace(admit=Mock(return_value=dict(proof, artifact_id=10) if mismatch else proof),
                                      GithubEvidenceReader=Mock())
                catalog = SimpleNamespace(release_policy=Mock(return_value=object()))
                with self.subTest(decision=decision, mismatch=mismatch), tempfile.TemporaryDirectory() as tmp:
                    output = Path(tmp) / "output"
                    env = dict(SOURCE_SHA=proof["source_sha"], GH_TOKEN="test-token",
                               PUBLISH=decision, LEGACY_RUN_ID="7", LEGACY_ARTIFACT_ID="9",
                               LEGACY_DIGEST=proof["artifact_digest"], GITHUB_OUTPUT=str(output))
                    with patch.dict(os.environ, env), patch.dict(sys.modules, {
                        "project_onboarding": catalog, "project_release_admission": new,
                        "tactical_source_admission": old,
                    }), patch.object(sys, "path", list(sys.path)), redirect_stdout(StringIO()) as stdout:
                        if mismatch:
                            with self.assertRaisesRegex(SystemExit, "proof mismatch"):
                                exec(compile(script, "parity", "exec"), {})
                        else:
                            exec(compile(script, "parity", "exec"), {})
                            self.assertIn("STRICT_RELEASE_PARITY_OBSERVED", stdout.getvalue())
                    self.assertEqual(old.admit.call_count, int(decision == "false"))
                    new.admit.assert_called_once()
                    self.assertFalse(output.exists())
