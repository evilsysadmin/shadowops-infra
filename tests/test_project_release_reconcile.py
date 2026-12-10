"""Offline reconciliation contracts: no real provider or credential access."""
import json
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_release_reconcile as reconcile
import project_onboarding as onboarding
import project_release_admission as releases

TACTICAL = "tactical-shadowops"
BRIDGE = "matthias-bridge-squad"
SHA = "a" * 40


class ReconcileTests(unittest.TestCase):
    def test_batch_is_sorted_isolated_and_never_authorizes_publish(self):
        readers = {BRIDGE: object(), TACTICAL: object()}
        factory = Mock(side_effect=lambda name, policy, required: readers[name])
        proof = {"source_sha": SHA, "artifact_id": 7}
        with patch.object(releases, "current_sha", return_value=SHA), \
             patch.object(releases, "admit", return_value=proof) as admit:
            result = reconcile.observations(reader_factory=factory,
                                            references={TACTICAL: "b"*40, BRIDGE: SHA})
        rows = result["projects"]
        self.assertEqual([row["project"] for row in rows], [BRIDGE, TACTICAL])
        self.assertEqual([row["status"] for row in rows],
                         ["candidate-matches-reference", "candidate-differs-from-reference"])
        for row in rows:
            self.assertEqual(row["deployment"], "not-verified")
            self.assertEqual(row["archive"], "not-verified")
            self.assertFalse(row["publish_authorized"])
            self.assertEqual(row["reference_origin"], "caller-supplied")
        self.assertFalse(result["publish_authorized"])
        self.assertEqual([call.args[0] for call in admit.call_args_list],
                         [readers[BRIDGE], readers[TACTICAL]])

    def test_blocked_project_does_not_stop_others_or_leak_error(self):
        factory = Mock(side_effect=[releases.AdmissionError("secret detail"), object()])
        with patch.object(releases, "current_sha", return_value=SHA), \
             patch.object(releases, "admit", return_value={"source_sha": SHA}):
            result = reconcile.observations(reader_factory=factory)
        self.assertEqual([row["status"] for row in result["projects"]],
                         ["blocked", "candidate-admitted"])
        self.assertNotIn("secret detail", json.dumps(result))
        self.assertNotIn("proof", result["projects"][0])

    def test_invalid_selection_rejected_before_provider_calls(self):
        factory = Mock()
        for projects, refs in (([], {}), ([TACTICAL, TACTICAL], {}),
                               (["unknown"], {}), ([TACTICAL], {BRIDGE: SHA}),
                               ([TACTICAL], {TACTICAL: "bad"})):
            with self.subTest(projects=projects, refs=refs):
                with self.assertRaises(onboarding.OnboardingError):
                    reconcile.observations(reader_factory=factory, projects=projects,
                                            references=refs)
        factory.assert_not_called()

    def test_credentials_are_scoped_without_shared_fallback(self):
        factory = reconcile.scoped_reader_factory(environ={
            "GH_TOKEN": "unscoped", "TACTICAL_SOURCE_READ_TOKEN": "tactical",
            "MATTHIAS_BRIDGE_SQUAD_SOURCE_READ_TOKEN": "bridge",
        })
        with patch.object(releases, "GithubEvidenceReader") as reader:
            for name in (TACTICAL, BRIDGE):
                policy, required = onboarding.release_registration(name)
                factory(name, policy, required)
            self.assertEqual([call.args[1] for call in reader.call_args_list],
                             ["tactical", "bridge"])
        factory = reconcile.scoped_reader_factory(environ={"GH_TOKEN": "unscoped"})
        with self.assertRaises(releases.AdmissionError):
            factory(TACTICAL, *onboarding.release_registration(TACTICAL))

    def test_cli_partial_failure_exits_nonzero_and_prints_report(self):
        with patch.object(sys, "argv", ["reconcile", "--project", TACTICAL]), \
             patch.object(reconcile, "scoped_reader_factory", return_value=Mock(
                 side_effect=releases.AdmissionError("missing"))), redirect_stdout(StringIO()) as out:
            self.assertEqual(reconcile.main(), 1)
            self.assertEqual(json.loads(out.getvalue())["projects"][0]["status"], "blocked")
        with patch.object(sys, "argv", ["reconcile", "--reference", "invalid"]), \
             redirect_stderr(StringIO()) as err:
            self.assertEqual(reconcile.main(), 1)
            self.assertIn("RELEASE_OBSERVATION_BLOCKED", err.getvalue())


if __name__ == "__main__":
    unittest.main()
