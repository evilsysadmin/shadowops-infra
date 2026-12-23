"""Offline tests for the local fleet credential metadata preflight."""
import pathlib
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import fleet_observer_doctor as doctor


class FleetDoctorTests(unittest.TestCase):
    def run_inspect(self, responses):
        read = Mock(side_effect=responses)
        messages = []
        status = doctor.inspect(read=read, emit=messages.append)
        return status, "\n".join(messages), read

    def test_ready_checks_only_repository_metadata(self):
        status, output, read = self.run_inspect([
            {"login": doctor.OWNER}, [{"name": name} for name in doctor.REQUIRED],
            [{"name": doctor.CLIENT, "value": "synthetic-client"},
             {"name": doctor.MODE, "value": "github-app"},
             {"name": "UNRELATED", "value": "private-value"}]])
        self.assertEqual(status, 0)
        self.assertIn("METADATA_READY", output)
        self.assertNotIn("synthetic-client", output)
        self.assertNotIn("private-value", output)
        self.assertEqual([call.args[0][:2] for call in read.call_args_list],
                         [["api", "--hostname"], ["secret", "list"], ["variable", "list"]])
        self.assertIn(doctor.REPO, read.call_args_list[1].args[0])
        self.assertIn(doctor.REPO, read.call_args_list[2].args[0])

    def test_missing_and_disabled_are_not_ready(self):
        status, output, _ = self.run_inspect([
            {"login": doctor.OWNER}, [], [{"name": doctor.MODE, "value": "unknown-private"}]])
        self.assertEqual(status, 1)
        self.assertIn("absent at repository scope", output)
        self.assertIn("github-app not enabled", output)
        self.assertNotIn("unknown-private", output)

    def test_wrong_account_stops_before_repository_reads(self):
        status, output, read = self.run_inspect([{"login": "nullforgeops"}])
        self.assertEqual(status, 2)
        self.assertIn("wrong GitHub account", output)
        read.assert_called_once()

    def test_provider_failure_is_unknown_not_missing(self):
        for error in (subprocess.CalledProcessError(1, ["gh"], stderr="private"),
                      subprocess.TimeoutExpired(["gh"], 30),
                      ValueError("private")):
            status, output, _ = self.run_inspect([{"login": doctor.OWNER}, error])
            self.assertEqual(status, 2)
            self.assertIn("UNKNOWN", output)
            self.assertNotIn("absent", output)
            self.assertNotIn("private", output)

    def test_malformed_metadata_fails_closed(self):
        for rows in ({}, [{"name": "x"}, {"name": "x"}], [{"name": None}]):
            status, output, _ = self.run_inspect([{"login": doctor.OWNER}, rows])
            self.assertEqual(status, 2)
            self.assertIn("UNKNOWN", output)

    def test_make_target_is_read_only(self):
        source = (ROOT / "Makefile").read_text()
        self.assertIn("fleet-observer-doctor:\n\t@$(PYTHON) scripts/fleet_observer_doctor.py", source)
