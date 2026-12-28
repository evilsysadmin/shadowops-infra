"""The fixed staging command refuses stale wrappers before sudo; fixture only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_chronicles_wrapper as probe
import oci_chronicles_api_release as release

DIGEST="sha256:"+"a"*64
VAULT="ocid1.vault.oc1.eu-frankfurt-1.synthetic"

class GuardTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.wrapper=self.root/"wrapper"
        self.wrapper.write_bytes(b"known synthetic wrapper")
        self.wrapper.chmod(0o755)
        self.hash=hashlib.sha256(self.wrapper.read_bytes()).hexdigest()
        self.called=self.root/"sudo-called"
        self.fake("sudo",'printf "test stub only" > "$SUDO_CALLED"\n')
        self.fake("stat",'''case "$2" in
  %u) printf '0\n' ;;
  %a) printf '%s\n' "${TEST_MODE:-755}" ;;
  *) exit 70 ;;
esac
''')
    def fake(self,name,code):
        p=self.root/name
        p.write_text("#!/bin/sh\n"+code)
        p.chmod(0o755)
    def run_guard(self,**extra):
        self.called.unlink(missing_ok=True)
        with patch.object(release,"local_wrapper_digest",return_value=self.hash):
            command=release.command_for(DIGEST,VAULT)
        # Test fixture only. Production command generator always emits fixed path.
        command=command.replace(release.WRAPPER,str(self.wrapper))
        env={**os.environ,"PATH":str(self.root)+os.pathsep+os.environ["PATH"],
             "SUDO_CALLED":str(self.called),**extra}
        return subprocess.run(["bash","-c",command],env=env,capture_output=True,text=True,timeout=10)
    def assert_blocked(self,reason,**extra):
        p=self.run_guard(**extra)
        self.assertNotEqual(p.returncode,0)
        self.assertFalse(self.called.exists())
        self.assertIn("reason="+reason,p.stderr)
        self.assertNotIn(self.hash,p.stderr+p.stdout)
    def test_exact_current_runs_only_fixed_sudo(self):
        p=self.run_guard()
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertTrue(self.called.exists())
        self.assertEqual(p.stdout,"")
    def test_outdated_missing_unsafe_never_sudo(self):
        self.wrapper.write_bytes(b"other synthetic wrapper")
        self.assert_blocked("WRAPPER_OUTDATED")
        self.assert_blocked("WRAPPER_UNSAFE",TEST_MODE="777")
        self.wrapper.unlink()
        self.assert_blocked("WRAPPER_MISSING")
        self.wrapper.symlink_to("/dev/null")
        self.assert_blocked("WRAPPER_UNSAFE")
    def test_command_failure_rejects_without_hash_or_raw_output(self):
        self.fake("sha256sum","exit 71\n")
        self.assert_blocked("WRAPPER_UNVERIFIED")
        self.fake("sha256sum","printf 'bad-synthetic-hash  address\n'\n")
        self.assert_blocked("WRAPPER_UNVERIFIED")
    def test_shared_guard_matches_declared_pilot_file(self):
        manifest=json.loads((Path(__file__).resolve().parents[1]/"config/a1-installed/components.json").read_text())
        component=next(c for c in manifest["components"] if c["id"]=="chronicles-api-wrapper")
        self.assertEqual(len(component["files"]),1)
        file=component["files"][0]
        self.assertEqual(file["target"],release.WRAPPER)
        source=Path(__file__).resolve().parents[1]/file["source"]
        self.assertEqual(probe.local_wrapper_digest(),hashlib.sha256(source.read_bytes()).hexdigest())

    def test_production_command_has_not_changed(self):
        self.assertEqual(release.command_for(DIGEST,VAULT,"production"),
          f"set -euo pipefail\ntest -x {release.WRAPPER}\nsudo --non-interactive {release.WRAPPER} deploy {DIGEST} {VAULT} production 2>&1\n")
        for digest in ("", "x"*64, "a"*64+"; echo x"):
            with self.assertRaises(Exception):probe.staging_guard(digest)

if __name__=="__main__":unittest.main()
