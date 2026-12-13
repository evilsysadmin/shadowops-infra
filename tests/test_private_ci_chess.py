import ast
import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "ops/private-ci/templates/chess-frontend.yml"
SHA = "a" * 40


class PrivateCiChessRecipe(unittest.TestCase):
    def setUp(self):
        self.text = TEMPLATE.read_text()
        lines = self.text.split("python3 - <<'PY'\n", 1)[1].split("\n          PY", 1)[0].splitlines()
        source = "\n".join(line[10:] for line in lines)
        tree = ast.parse(source)
        nodes = [node for node in tree.body if isinstance(node, (ast.Import, ast.FunctionDef))]
        ns = {}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "<admission>", "exec"), ns)
        self.admit = ns["admit"]

    def fixture(self):
        return {
            "https://api.github.com/repos/evilsysadmin/chess-studio": {
                "full_name": "evilsysadmin/chess-studio", "owner": {"login": "evilsysadmin"},
                "visibility": "public", "private": False, "fork": False, "archived": False,
                "default_branch": "main",
            },
            "https://api.github.com/repos/evilsysadmin/chess-studio/branches/main": {
                "name": "main", "protected": True, "commit": {"sha": SHA},
            },
        }

    def test_exact_sha_and_fixed_source(self):
        self.admit(SHA, self.fixture().__getitem__)
        for bad in ("main", SHA[:10], "$(id)", "A" * 40):
            with self.assertRaises(ValueError):
                self.admit(bad, lambda _: self.fail("unexpected request"))

    def test_fail_closed_on_stale_or_unprotected_main_and_wrong_repository(self):
        for endpoint, change in (
            ("/branches/main", {"protected": False}),
            ("/branches/main", {"commit": {"sha": "b" * 40}}),
            ("", {"full_name": "evilsysadmin/other"}),
            ("", {"visibility": "private"}),
            ("", {"fork": True}),
            ("", {"archived": True}),
        ):
            data = self.fixture()
            data["https://api.github.com/repos/evilsysadmin/chess-studio" + endpoint].update(change)
            with self.assertRaises(ValueError):
                self.admit(SHA, data.__getitem__)

    def test_template_has_no_publish_permissions_and_verifies_before_execution(self):
        self.assertIn("permissions: {}", self.text)
        self.assertIn("github.event.repository.private == true", self.text)
        self.assertIn("group: shadowops-private-canary", self.text)
        self.assertIn("runs-on: [shadowops-ci-canary]", self.text)
        self.assertNotIn("pull_request", self.text)
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("actions/checkout", self.text)
        self.assertLess(self.text.index('rev-parse HEAD'), self.text.index("npm ci --"))
        self.assertLess(self.text.index("npm ci --"), self.text.index("npm run test:all"))
        self.assertIn("npm run build", self.text)
        self.assertIn("GIT_CONFIG_GLOBAL: /dev/null", self.text)
        blocks = self.text.split("        run: |\n")[1:]
        self.assertEqual(len(blocks), 3)
        for block in blocks:
            body = []
            for line in block.splitlines():
                if not line.startswith("          "):
                    break
                body.append(line[10:])
            subprocess.run(["bash", "-n"], input="\n".join(body), text=True, check=True)


if __name__ == "__main__":
    unittest.main()
