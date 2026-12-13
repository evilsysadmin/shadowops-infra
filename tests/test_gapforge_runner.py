import pathlib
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
        self.assertIn("https://github.com/nullforgeops/gapforge", source)
        self.assertIn("--labels gapforge-ci-canary --no-default-labels", source)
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


if __name__ == "__main__":
    unittest.main()
