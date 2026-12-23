import pathlib
import importlib.util
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "host/bootstrap-gapforge-runner.sh"


class GapForgeRunnerContract(unittest.TestCase):
    def test_shell_syntax_and_invalid_arguments(self):
        subprocess.run(["bash", "-n", str(SCRIPT)], check=True)
        for args in ([], ["--isolated-vm", "bad", "bad"]):
            result = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)

    def test_one_job_repo_scope_and_verification(self):
        source = SCRIPT.read_text()
        self.assertIn("systemd-detect-virt --vm --quiet", source)
        self.assertIn("nullforgeops/gapforge) label=gapforge-ci-canary", source)
        self.assertIn("evilsysadmin/shadowops-ci) label=shadowops-ci-canary", source)
        self.assertIn('--labels "$label" --no-default-labels', source)
        self.assertIn("PRIVATE-ISOLATED-GUEST", source)
        result = subprocess.run(["bash", str(SCRIPT), "--isolated-vm", "evilsysadmin/chess-studio", "1.2.3", "a" * 64], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Unadmitted runner registration repository", result.stderr)
        self.assertIn("--ephemeral", source)
        self.assertIn("Restart=no", source)
        self.assertIn("read -r -s", source)
        self.assertLess(source.index("sha256sum --check"), source.index("tar -xzf"))
        self.assertNotIn("/var/run/docker.sock", source)
        self.assertNotIn("systemctl enable --now gapforge-ci", source)
        self.assertNotIn("set -x", source)

    def test_external_boundary_documented(self):
        doc = (ROOT / "docs/gapforge-private-ci.md").read_text()
        self.assertIn("NAT alone is not isolation", doc)
        self.assertIn("No production workflow cutover", doc)
        self.assertIn("destroy/revert the guest", doc)

    def test_operator_admission_checks_real_visibility_account_and_admin(self):
        spec = importlib.util.spec_from_file_location("admission", ROOT / "host/private-ci-admission.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for repo, label in module.DESTINATIONS.items():
            owner = repo.split("/")[0]
            user = {"login": owner, "type": "User"}
            meta = {"full_name": repo, "private": True, "visibility": "private",
                    "archived": False, "fork": False, "owner": {"login": owner},
                    "permissions": {"admin": True}}
            query = lambda endpoint: user if endpoint == "user" else meta
            self.assertEqual(module.admit(repo, query)["label"], label)
            for change in ({"private": False}, {"visibility": "public"},
                           {"fork": True}, {"archived": True}, {"permissions": {"admin": False}}):
                saved = dict(meta)
                meta.update(change)
                with self.assertRaises(ValueError):
                    module.admit(repo, query)
                meta.clear()
                meta.update(saved)
            user["login"] = "other-account"
            with self.assertRaises(ValueError):
                module.admit(repo, query)
        with self.assertRaises(ValueError):
            module.admit("evilsysadmin/chess-studio", lambda endpoint: self.fail("unexpected API request"))


if __name__ == "__main__":
    unittest.main()
