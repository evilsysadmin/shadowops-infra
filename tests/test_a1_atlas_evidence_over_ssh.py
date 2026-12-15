"""Offline operator transport and fixed command tests."""
import io
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import a1_atlas_evidence_over_ssh as evidence


class EvidenceTests(unittest.TestCase):
    def test_fixed_command_and_shell_syntax(self):
        sha = "a" * 40
        args = shlex.split(evidence.remote_command(sha))
        self.assertEqual(args[:5], ["sudo", "--non-interactive", "--", "/bin/bash", "-c"])
        self.assertEqual(args[-2:], ["a1-atlas-evidence", sha])
        result = subprocess.run(["bash", "-n"], input=args[5], text=True,
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        for forbidden in ("git fetch", "git pull", "git checkout", "docker restart",
                          "docker compose", "pip install"):
            self.assertNotIn(forbidden, args[5])
        for step in ("binding_inventory", "doctor", "mounted_inode", "grants", "plan"):
            self.assertIn("step " + step + " ", args[5])
        for name in ("bundle", "legacy-deploy", "legacy-backup", "atlas-prepare",
                     "atlas-project", "atlas-radar", "atlas-operator", "atlas-backup"):
            self.assertIn("installed_code " + name + " ", args[5])
        self.assertIn("A1_ATLAS_CUSTODY_READER_COMPATIBILITY status=not-verified", args[5])
        self.assertIn('cmp -s -- "$source" "$installed"', args[5])
        with self.assertRaises(evidence.access.Refused):
            evidence.remote_command("main; echo unexpected")

    def test_installed_code_comparison_is_read_only_and_fail_closed(self):
        # Exercise the actual fixed shell helper, using fixtures rather than A1.
        helper = evidence.REMOTE.split("code_file_state() {", 1)[1].split(
            "\ninstalled_code() {", 1)[0]
        script = ("set -eu\n"
                  "stat() { if [[ $1 == -c && $2 == %u ]]; then "
                  "printf '0\\n'; else command stat \"$@\"; fi; }\n"
                  "code_file_state() {" + helper + "\n"
                  "code_file_state \"$1\" \"$2\" \"$3\"\n")
        with tempfile.TemporaryDirectory() as directory:
            source, installed = (Path(directory) / name for name in ("source", "installed"))
            source.write_bytes(b"fixture")
            source.chmod(0o644)

            def status():
                result = subprocess.run(["bash", "-c", script, "fixture", str(source),
                                         str(installed), "644"], text=True,
                                        capture_output=True, timeout=5, check=True)
                return result.stdout

            self.assertEqual(status(), "missing")
            installed.write_bytes(b"fixture")
            installed.chmod(0o644)
            before = (installed.stat().st_mtime_ns, installed.read_bytes())
            self.assertEqual(status(), "current")
            self.assertEqual(before, (installed.stat().st_mtime_ns, installed.read_bytes()))
            installed.write_bytes(b"changed")
            self.assertEqual(status(), "outdated-or-unreadable")
            installed.write_bytes(b"longer fixture")
            self.assertEqual(status(), "outdated")
            installed.chmod(0o666)
            self.assertEqual(status(), "unsafe")
            installed.unlink()
            installed.symlink_to(source)
            self.assertEqual(status(), "unsafe")

    def test_main_resolution_requires_exact_single_ref(self):
        for stdout, rc in (("bad", 0), ("a" * 40 + "\trefs/heads/other\n", 0),
                           ("a" * 40 + "\trefs/heads/main\n", 1)):
            with self.assertRaises(evidence.access.Refused):
                evidence.resolve_main(lambda *_a, **_kw: SimpleNamespace(stdout=stdout, returncode=rc))
        self.assertEqual(evidence.resolve_main(lambda *_a, **_kw: SimpleNamespace(
            stdout="b" * 40 + "\trefs/heads/main\n", returncode=0)), "b" * 40)

    def test_ci_and_noninteractive_denied_before_ssh(self):
        for env, tty in (({"CI": "true"}, True), ({"GITHUB_ACTIONS": "true"}, True), ({}, False)):
            with patch.object(evidence.sys.stdin, "isatty", return_value=tty), \
                    patch.object(evidence, "resolve_main") as resolve, \
                    patch.object(evidence.subprocess, "run") as run, redirect_stderr(io.StringIO()):
                self.assertEqual(evidence.main([], env), 1)
                resolve.assert_not_called()
                run.assert_not_called()

    def test_fixed_operator_transport_and_exit_propagation(self):
        with patch.object(evidence.sys.stdin, "isatty", return_value=True), \
                patch.object(evidence.os, "geteuid", return_value=1000), \
                patch.object(evidence.shutil, "which", side_effect=lambda n: "/usr/bin/" + n), \
                patch.object(evidence.access, "check_edge_tls", return_value="TLSv1.3"), \
                patch.object(evidence, "resolve_main", return_value="a" * 40), \
                patch.object(evidence.subprocess, "run", return_value=SimpleNamespace(returncode=1)) as run, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(evidence.main([], {}), 1)
            args = run.call_args.args[0]
            self.assertIn("StrictHostKeyChecking=yes", args)
            self.assertIn("ClearAllForwardings=yes", args)
            self.assertIn("ForwardAgent=no", args)
            self.assertEqual(args[-2], "ubuntu@" + evidence.access.SSH_HOST)
            self.assertEqual(args[-1], evidence.remote_command("a" * 40))

    def test_wrong_host_or_root_blocked(self):
        for uid, env in ((0, {}), (1000, {"OCI_SSH_HOSTNAME": "foreign.example"})):
            with patch.object(evidence.sys.stdin, "isatty", return_value=True), \
                    patch.object(evidence.os, "geteuid", return_value=uid), \
                    patch.object(evidence, "resolve_main") as resolve, redirect_stderr(io.StringIO()):
                self.assertEqual(evidence.main([], env), 1)
                resolve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
