import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("inventory", Path(__file__).resolve().parents[1] / "scripts/workflow_secret_inventory.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class SecretInventoryTests(unittest.TestCase):
    def test_scopes_and_non_literal_lookup(self):
        rows = mod.scan_document(b'''on:
  workflow_call:
    secrets:
      CALLER_TOKEN: {required: true}
env:
  TOP: ${{ secrets.TOP_TOKEN }}
jobs:
  release:
    environment: {name: staging}
    env:
      A: ${{ secrets.SOME_TOKEN }}
      B: ${{ secrets['ANOTHER_TOKEN'] }}
      C: ${{ secrets[steps.target.outputs.secret] }}
      D: not-a-real-secret-value
  other:
    uses: ./.github/workflows/other.yml
    secrets: inherit
  prod:
    environment: ${{ inputs.env }}
    env:
      VALUE: ${{ toJSON(secrets) }}
  # secrets.COMMENT_TOKEN
''', path=".github/workflows/ci.yml")
        by_scope = {r["scope"]: r for r in rows}
        self.assertEqual(by_scope["release"]["environment"], "staging")
        self.assertEqual(by_scope["release"]["secrets"], ["ANOTHER_TOKEN", "SOME_TOKEN"])
        self.assertTrue(by_scope["release"]["dynamic_lookup"])
        self.assertTrue(by_scope["other"]["inherits_secrets"])
        self.assertEqual(by_scope["prod"]["environment"], "dynamic-or-nonstandard")
        self.assertTrue(by_scope["prod"]["dynamic_lookup"])
        self.assertEqual(by_scope["workflow-call-declarations"]["secrets"], ["CALLER_TOKEN"])
        self.assertEqual(by_scope["workflow"]["secrets"], ["TOP_TOKEN"])
        self.assertNotIn("not-a-real-secret-value", json.dumps(rows))
        self.assertNotIn("COMMENT_TOKEN", json.dumps(rows))
        self.assertNotIn("steps.target.outputs.secret", json.dumps(rows))

    def test_static_index_not_dynamic(self):
        self.assertEqual(mod.references("${{ secrets['TOKEN'] || secrets.TOKEN }}"), (["TOKEN"], False))

    def test_local_action_and_builtin_context(self):
        rows = mod.scan_document(b'runs: {using: composite, steps: [{run: "${{ secrets.GITHUB_TOKEN }}"}]}', path=".github/actions/x/action.yml", action=True)
        self.assertEqual(rows[0]["scope"], "action")
        self.assertEqual(rows[0]["secrets"], ["GITHUB_TOKEN"])

    def test_parse_error_does_not_expose_input(self):
        with self.assertRaisesRegex(mod.InventoryError, r"^invalid workflow YAML$"):
            mod.scan_document(b"secret-value-not-for-output: [", path="ci.yml")

    def test_cyclic_alias_fails(self):
        with self.assertRaisesRegex(mod.InventoryError, "recursive YAML alias"):
            mod.scan_document(b"jobs: {job: {env: &loop {x: *loop}}}", path="ci.yml")

    def test_committed_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.run(["git", "-C", tmp, *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            git("init", "-q")
            git("config", "user.name", "Inventory Test")
            git("config", "user.email", "inventory@example.invalid")
            path = root / ".github/workflows/ci.yml"
            path.parent.mkdir(parents=True)
            path.write_text("jobs: {ci: {env: {TOKEN: '${{ secrets.COMMITTED }}'}}}")
            git("add", ".")
            git("commit", "-qm", "fixture")
            path.write_text("jobs: {ci: {env: {TOKEN: '${{ secrets.UNCOMMITTED }}'}}}")
            (path.parent / "untracked.yml").write_text("jobs: {ci: {env: {TOKEN: '${{ secrets.UNTRACKED }}'}}}")
            result = mod.inventory(root)
            self.assertEqual(result["files_scanned"], 1)
            self.assertEqual(result["secret_names"], ["COMMITTED"])
            self.assertEqual(result["commit"], git("rev-parse", "HEAD").stdout.decode().strip())


if __name__ == "__main__":
    unittest.main()
