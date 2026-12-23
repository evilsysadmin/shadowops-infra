import subprocess
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "host/ensure-identity-staging-gh.sh"


class GhBootstrapTests(unittest.TestCase):
    def probe(self, help_text, status=0):
        script = 'source "$1"; mock_help="$2"; mock_status="$3"; gh() { printf "%s" "$mock_help"; return "$mock_status"; }; gh_ready'
        return subprocess.run(["bash","-c",script,"test",str(HELPER),help_text,str(status)],
                              capture_output=True).returncode

    def test_requires_all_admission_flags(self):
        flags = "--bundle-from-oci --source-digest --source-ref --signer-workflow --predicate-type --format"
        self.assertEqual(self.probe(flags),0)
        for flag in flags.split():
            self.assertNotEqual(self.probe(flags.replace(flag,"")),0)
        self.assertNotEqual(self.probe(flags,1),0)

    def test_bootstrap_invokes_dependency_before_wrapper_install(self):
        installer = (ROOT / "host/install-identity-staging.sh").read_text()
        self.assertIn("for file in host/ensure-identity-staging-gh.sh",installer)
        self.assertLess(installer.index('bash "$repo/host/ensure-identity-staging-gh.sh"'),
                        installer.index("install -o root -g root -m 0700"))
