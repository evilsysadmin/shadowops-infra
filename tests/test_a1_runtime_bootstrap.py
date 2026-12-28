"""No actual account, root, sudo, host state or Docker changes in unit tests."""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("a1_pilot_entry", ROOT / "host/a1-runtime-pilot-entry.py")
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


class BootstrapTests(unittest.TestCase):
    def test_exact_pinned_source(self):
        for name, digest in entry.FILES.items():
            self.assertEqual(hashlib.sha256((ROOT / "scripts" / name).read_bytes()).hexdigest(), digest)

    def test_installed_extra_file_and_tamper_refused(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(entry, "trusted"):
            lib = Path(tmp)
            for name in entry.FILES:
                (lib / name).write_bytes((ROOT / "scripts" / name).read_bytes())
            evidence = lib / "attestation"
            evidence.mkdir()
            for name in entry.PUBLIC_FILES:
                (evidence / name).write_bytes((ROOT / "tests/fixtures/a1-runtime-attestation" / name).read_bytes())
            entry.validate_library(lib)
            (lib / "extra.py").write_text("extra")
            with self.assertRaises(ValueError):
                entry.validate_library(lib)
            (lib / "extra.py").unlink()
            (lib / next(iter(entry.FILES))).write_text("altered")
            with self.assertRaises(ValueError):
                entry.validate_library(lib)

    def test_root_or_wrong_account_rejected(self):
        with patch.object(entry.os, "geteuid", return_value=0), patch.object(entry.pwd, "getpwnam") as who:
            with patch.object(entry.HOME.__class__, "lstat"):
                with self.assertRaises(ValueError):
                    entry.verify_account()

    def test_no_arguments_or_root_install_from_test(self):
        with patch.object(sys, "argv", ["entry", "--arbitrary"]), patch.object(entry, "verify_account") as verify:
            self.assertEqual(entry.main(), 2)
            verify.assert_not_called()
        script = ROOT / "host/install-a1-runtime-pilot.sh"
        self.assertEqual(subprocess.run(["bash", "-n", str(script)]).returncode, 0)
        # No valid arguments: refuses before touching any account even on root runner.
        self.assertEqual(subprocess.run(["bash", str(script)], capture_output=True).returncode, 77)

    def test_sudoers_exact_nonroot_no_args(self):
        policy = ROOT / "host/a1-runtime-pilot.sudoers"
        rules = [s for s in policy.read_text().splitlines() if s and not s.startswith("#")]
        self.assertEqual(rules, ['ocarun ALL=(shadowops-runtime) NOPASSWD: NOSETENV: /usr/local/sbin/shadowops-a1-runtime-pilot ""'])

    def test_fixed_command_scrubs_environment_and_cooldown(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(entry, "HOME", Path(tmp)), \
                patch.object(entry, "verify_account"), patch.object(entry, "validate_library"), \
                patch.object(sys, "argv", ["entry"]), patch.object(entry.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout=entry.ACK+"\n", stderr="")
            self.assertEqual(entry.main(), 0)
            args, kwargs = run.call_args
            self.assertEqual(args[0], ["/usr/bin/python3", "-I", "-B", str(entry.LIB / "a1_runtime_podman_pilot.py")])
            self.assertEqual(kwargs["env"], entry.ENV)
            self.assertEqual(kwargs["timeout"], 310)
            self.assertEqual(entry.main(), 1)
            run.assert_called_once()

    def test_wrong_output_does_not_claim_success(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(entry, "HOME", Path(tmp)), \
                patch.object(entry, "verify_account"), patch.object(entry, "validate_library"), \
                patch.object(sys, "argv", ["entry"]), patch.object(entry.subprocess, "run") as run, \
                patch.dict(sys.modules, {"a1_runtime_podman_pilot": __import__("types").SimpleNamespace(REASONS={"podman-rootless-pilot-blocked"})}):
            run.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout=entry.ACK+"\nextra\n", stderr="")
            self.assertEqual(entry.main(), 1)


if __name__ == "__main__":
    unittest.main()
