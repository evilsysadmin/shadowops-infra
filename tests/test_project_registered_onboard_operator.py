"""Offline sequencing, no SSH, Vault, or GitHub network."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_registered_onboard_operator as op

P = "shadowops-black-protocol"
REV = "a"*40
SOURCE = "b"*40
DIGEST = "sha256:" + "c"*64
READER = f"REGISTERED_READERS_LOCAL_VERIFIED project={P} reader_sha={REV} files={op.COUNT} source_sha={SOURCE} digest={DIGEST} custody=absent active=false"
ACTIVE = f"REGISTERED_RECONCILE_OK project={P} status=activated source_sha={SOURCE} digest={DIGEST}"
CAS = "timestamp REGISTERED_CUSTODY_VERIFIED " + json.dumps(
    {"project": P, "reader_sha": REV, "status": "present", "activation": "not-verified", "version": 5, "changed": True})


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.host = Mock(side_effect=[READER, ACTIVE])
        self.fence = Mock()
        self.dispatch = Mock()
        self.wait = Mock(return_value=(4, "success"))
        self.log = Mock(return_value=CAS)

    def call(self):
        return op.reconcile(P, REV, host=self.host, fence=self.fence, dispatch=self.dispatch,
                            wait=self.wait, log=self.log, report=Mock())

    def test_exact_sequence(self):
        self.assertEqual(self.call(), "activated")
        self.assertEqual([x.args[0] for x in self.host.call_args_list], ["prepare", "activate"])
        self.assertEqual(self.dispatch.call_args.args[1], SOURCE)
        self.assertEqual(self.wait.call_args.args[0], self.dispatch.call_args.args[0])
        self.log.assert_called_once_with(4)
        self.assertEqual(self.fence.call_count, 3)

    def test_wrong_root_receipt_prevents_dispatch(self):
        self.host.side_effect = [READER.replace(REV, "f"*40)]
        with self.assertRaises(op.Blocked):
            self.call()
        self.dispatch.assert_not_called()

    def test_already_active_is_noop(self):
        self.host.side_effect = [READER.replace("custody=absent active=false", "custody=present active=true")]
        self.assertEqual(self.call(), "already-configured-callbacks-verified")
        self.dispatch.assert_not_called()
        self.host.assert_called_once_with("prepare")

    def test_custody_mismatch_refuses_activation(self):
        self.log.return_value = CAS.replace(P, "another")
        with self.assertRaises(op.Blocked):
            self.call()
        self.host.assert_called_once_with("prepare")
        self.dispatch.assert_called_once()

    def test_drift_after_cas_refuses_activation(self):
        self.fence.side_effect = [None, None, op.Blocked("advanced")]
        with self.assertRaises(op.Blocked):
            self.call()
        self.host.assert_called_once_with("prepare")

    def test_activation_cannot_change_image(self):
        self.host.side_effect = [READER, ACTIVE.replace(DIGEST, "sha256:"+"d"*64)]
        with self.assertRaises(op.Blocked):
            self.call()

    def test_main_contracts_must_be_exact_and_green(self):
        row = dict(head_sha=REV, head_branch="main", event="push", status="completed", conclusion="success")
        op.require_green_main([row], REV)
        for rows in ([], [row, row], [dict(row, conclusion="failure")], [dict(row, head_sha=SOURCE)]):
            with self.assertRaises(op.Blocked):
                op.require_green_main(rows, REV)

    def test_run_correlation_is_exact(self):
        title = "Registered custody request"
        row = dict(displayTitle=title, headSha=REV, headBranch="main", event="workflow_dispatch", databaseId=5)
        self.assertEqual(op.matching_run([row], title, REV), row)
        self.assertIsNone(op.matching_run([dict(row,displayTitle="other")], title, REV))
        for rows in ([row, row], [dict(row, headSha=SOURCE)], [dict(row, event="push")]):
            with self.assertRaises(op.Blocked):
                op.matching_run(rows, title, REV)

    def test_after_write_failure_recovers_from_exact_root_receipt_without_dispatch_again(self):
        self.wait.return_value = (4, "failure")
        self.log.return_value = "timestamp REGISTERED_CUSTODY_BLOCKED type=CustodyBlocked reason=vault-update-unverified-inspect"
        self.host.side_effect = [READER, READER.replace("custody=absent", "custody=present"), ACTIVE]
        self.assertEqual(self.call(), "activated")
        self.dispatch.assert_called_once()
        self.assertEqual([x.args[0] for x in self.host.call_args_list], ["prepare", "prepare", "activate"])

    def test_other_failures_and_absent_custody_cannot_activate(self):
        self.wait.return_value = (4, "failure")
        self.log.return_value = "timestamp REGISTERED_CUSTODY_BLOCKED type=InventoryError reason=agent-poll-timeout"
        with self.assertRaises(op.Blocked):
            self.call()
        self.host.assert_called_once_with("prepare")
        self.dispatch.assert_called_once()
        self.host.reset_mock(side_effect=True)
        self.dispatch.reset_mock()
        self.log.return_value = "timestamp REGISTERED_CUSTODY_BLOCKED type=CustodyBlocked reason=vault-update-unverified-inspect"
        self.host.side_effect = [READER, READER]
        with self.assertRaises(op.Blocked):
            self.call()
        self.assertEqual([x.args[0] for x in self.host.call_args_list], ["prepare", "prepare"])
        self.dispatch.assert_called_once()

    def test_interactive_ssh_stderr_visible_no_raw_receipt_output(self):
        import contextlib
        import io
        with patch.object(op.subprocess, "run", return_value=Mock(returncode=66, stdout="private receipt")) as run:
            stream = io.StringIO()
            with contextlib.redirect_stderr(stream), self.assertRaises(op.Blocked):
                op.output(["ssh", "fixture"], data="payload", interactive_stderr=True)
            self.assertIsNone(run.call_args.kwargs["stderr"])
            self.assertEqual(stream.getvalue().strip(), "REGISTERED_ONBOARD_SSH_EXIT code=66")

    def test_fixed_route_never_grants_new_sudo(self):
        text = (op.ROOT / "host/identity-registered-onboard-over-ssh.sh").read_text()
        self.assertIn('verify-registered-readers "$project" "$vault"', text)
        self.assertIn('reconcile-registered "$project" "$vault"', text)
        self.assertIn('[[ "$(main_sha)" == "$expected" ]]', text)
        self.assertIn('verify_installation(trusted_catalog_root())', text)
        self.assertNotIn("sudoers", text)
        self.assertNotIn("production", text)


if __name__ == "__main__":
    unittest.main()
