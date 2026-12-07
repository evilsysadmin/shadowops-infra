"""Exercise the actual workflow decision shell without cloud calls."""
import os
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
