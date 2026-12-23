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
                               (["unknown"], {}), (["shadowops-black-protocol"], {}), ([TACTICAL], {BRIDGE: SHA}),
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

    def test_staging_observation_is_separate_and_source_only_is_not_activated(self):
        client = Mock()
        factory = Mock(return_value=client)
        with patch.object(releases, "current_sha", return_value=SHA), \
             patch.object(releases, "admit", return_value={"source_sha": SHA}), \
             patch.object(reconcile.pages, "observe_canonical", return_value={
                 "status": "canonical-observed", "canonical_sha": "b"*40,
                 "deployment": "not-verified"}) as observe:
            result = reconcile.observations(reader_factory=Mock(), pages_client_factory=factory)
        bridge, tactical = result["projects"]
        self.assertEqual(bridge["staging"]["status"], "not-registered")
        self.assertEqual(tactical["staging_alignment"], "candidate-differs-from-canonical")
        self.assertEqual(tactical["deployment"], "not-verified")
        self.assertFalse(tactical["publish_authorized"])
        observe.assert_called_once_with(client, project_name="tactical-staging",
                                       hostname="staging.tactical.shadowops.dpdns.org")
        factory.assert_called_once()

    def test_staging_provider_failure_is_reported_without_claiming_alignment(self):
        with patch.object(releases, "current_sha", return_value=SHA), \
             patch.object(releases, "admit", return_value={"source_sha": SHA}):
            result = reconcile.observations(reader_factory=Mock(), projects=[TACTICAL],
                pages_client_factory=Mock(side_effect=reconcile.pages.InventoryError("private detail")))
        row = result["projects"][0]
        self.assertEqual(row["staging"]["status"], "blocked")
        self.assertNotIn("staging_alignment", row)
        self.assertNotIn("private detail", json.dumps(row))

    def test_advisory_plan_distinguishes_all_observation_states(self):
        for source_status, staging, expected in (
            ("blocked", {"status": "canonical-observed", "canonical_sha": SHA}, "wait-for-source-evidence"),
            ("candidate-admitted", {}, "observe-staging"),
            ("candidate-admitted", {"status": "not-registered"}, "no-staging-action"),
            ("candidate-admitted", {"status": "absent"}, "review-first-activation"),
            ("candidate-admitted", {"status": "blocked"}, "investigate-staging"),
            ("candidate-admitted", {"status": "canonical-observed", "canonical_sha": SHA}, "verify-existing-release"),
            ("candidate-admitted", {"status": "canonical-observed", "canonical_sha": "b"*40}, "review-release-candidate"),
            ("candidate-admitted", {"status": "canonical-observed", "canonical_sha": "bad"}, "investigate-staging"),
        ):
            row = {"project": TACTICAL, "source_sha": SHA, "status": source_status,
                   "reference_sha": SHA, "proof": {"source_sha": SHA}, "staging": staging}
            original = json.dumps(row, sort_keys=True)
            with self.subTest(staging=staging, source_status=source_status):
                result = reconcile.reconciliation_plan({"projects": [row]})
                item = result["projects"][0]
                self.assertEqual(item["action"], expected)
                self.assertFalse(item["publish_authorized"])
                self.assertFalse(result["publish_authorized"])
                self.assertEqual(item["deployment"], "not-verified")
                self.assertEqual(item["identity"], "not-verified")
                self.assertEqual(item["archive"], "not-verified")
                self.assertEqual(json.dumps(row, sort_keys=True), original)

    def test_reference_and_unbound_proof_cannot_authorize_candidate(self):
        row = {"project": TACTICAL, "source_sha": SHA, "reference_sha": SHA,
               "status": "candidate-matches-reference", "proof": {"source_sha": "b"*40},
               "staging": {"status": "canonical-observed", "canonical_sha": SHA}}
        item = reconcile.reconciliation_plan({"projects": [row]})["projects"][0]
        self.assertEqual(item["action"], "wait-for-source-evidence")
        self.assertFalse(item["publish_authorized"])

    def test_cli_plan_is_optional_and_read_only(self):
        row = {"project": TACTICAL, "status": "candidate-admitted",
               "source_sha": SHA, "proof": {"source_sha": SHA}}
        for flag in ([], ["--plan"]):
            report = {"projects": [row], "publish_authorized": False}
            with patch.object(sys, "argv", ["reconcile"] + flag), \
                 patch.object(reconcile, "scoped_reader_factory"), \
                 patch.object(reconcile, "observations", return_value=report), \
                 redirect_stdout(StringIO()) as out:
                self.assertEqual(reconcile.main(), 0)
                data = json.loads(out.getvalue())
                self.assertEqual("plan" in data, bool(flag))
                if flag:
                    self.assertEqual(data["plan"]["projects"][0]["action"], "observe-staging")
                    self.assertFalse(data["plan"]["publish_authorized"])


    def test_blocked_protection_overrides_matching_canonical_sha(self):
        row = {"project": TACTICAL, "status": "candidate-admitted",
               "source_sha": SHA, "proof": {"source_sha": SHA},
               "staging": {"status": "canonical-observed", "canonical_sha": SHA,
                           "protection": {"status": "blocked"}}}
        result = reconcile.reconciliation_plan({"projects": [row]})
        self.assertEqual(result["projects"][0]["action"], "investigate-staging")
        self.assertFalse(result["publish_authorized"])

    def test_protection_flag_requires_inventory_and_reports_blocked(self):
        with patch.object(sys, "argv", ["reconcile", "--observe-protection"]), \
             patch.object(reconcile, "observations") as observe, redirect_stderr(StringIO()):
            self.assertEqual(reconcile.main(), 1)
            observe.assert_not_called()
        report = {"projects": [{"status": "candidate-admitted",
                                "staging": {"status": "canonical-observed",
                                            "protection": {"status": "blocked"}}}]}
        with patch.object(sys, "argv", ["reconcile", "--observe-staging", "--observe-protection"]), \
             patch.object(reconcile, "scoped_reader_factory"), \
             patch.object(reconcile, "observations", return_value=report) as observe, \
             redirect_stdout(StringIO()):
            self.assertEqual(reconcile.main(), 1)
            self.assertTrue(observe.call_args.kwargs["observe_protection"])


    def test_missing_credentials_are_classified_without_provider_calls(self):
        env = {"GH_TOKEN": "unscoped", "CLOUDFLARE_API_TOKEN": "publisher",
               "CLOUDFLARE_ACCOUNT_ID": "a"*32, "TACTICAL_SOURCE_READ_TOKEN": " "}
        factory = reconcile.scoped_reader_factory(environ=env)
        with patch.object(releases, "GithubEvidenceReader") as github, \
             patch.object(reconcile.pages, "CloudflareClient") as cloudflare:
            result = reconcile.observations(reader_factory=factory, projects=[TACTICAL],
                pages_client_factory=lambda: reconcile.inventory_client_from_env(env))
            github.assert_not_called()
            cloudflare.assert_not_called()
        row = result["projects"][0]
        self.assertEqual(row["reason"], "source-read-credential-missing")
        self.assertEqual(row["staging"]["reason"], "inventory-read-credential-missing")
        self.assertFalse(row["publish_authorized"])
        self.assertNotIn("publisher", json.dumps(result))
        self.assertNotIn("unscoped", json.dumps(result))

    def test_inventory_uses_only_dedicated_token(self):
        with patch.object(reconcile.pages, "CloudflareClient") as client:
            reconcile.inventory_client_from_env({
                "CLOUDFLARE_ACCOUNT_ID": "a"*32,
                "CLOUDFLARE_INVENTORY_READ_TOKEN": "read-only",
                "CLOUDFLARE_API_TOKEN": "publisher"})
            client.assert_called_once_with({"CLOUDFLARE_ACCOUNT_ID": "a"*32,
                                           "CLOUDFLARE_API_TOKEN": "read-only"})

    def test_matrix_observation_never_reuses_private_token_or_claims_current_head(self):
        proof = {"source_sha": SHA}
        factory = Mock()
        with patch.object(reconcile.source_reports, "load_consolidated", return_value={
                TACTICAL: {"status": "metadata-observed", "proof": proof}}), \
             patch.object(reconcile.pages, "observe_canonical", return_value={
                 "status": "canonical-observed", "canonical_sha": SHA}):
            result = reconcile.observations(reader_factory=factory, projects=[TACTICAL],
                pages_client_factory=Mock(), matrix_report_path="report.json", execution={})
        factory.assert_not_called()
        row = result["projects"][0]
        self.assertEqual(row["status"], "candidate-observed-in-matrix")
        self.assertEqual(row["source_freshness"], "not-rechecked")
        self.assertEqual(row["staging_alignment"], "candidate-matches-canonical")
        plan = reconcile.reconciliation_plan(result)["projects"][0]
        self.assertEqual(plan["action"], "refresh-source-evidence")
        self.assertFalse(plan["publish_authorized"])

    def test_blocked_matrix_receipt_does_not_fall_back_to_private_token(self):
        factory = Mock()
        with patch.object(reconcile.source_reports, "load_consolidated", return_value={
                TACTICAL: {"status": "blocked", "reason": "source-proof-missing"}}):
            result = reconcile.observations(reader_factory=factory, projects=[TACTICAL],
                matrix_report_path="report.json", execution={})
        factory.assert_not_called()
        self.assertEqual(result["projects"][0]["reason"], "source-proof-missing")
        self.assertNotIn("proof", result["projects"][0])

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


    def test_upstream_failure_has_own_reason_and_no_admission(self):
        import urllib.error
        from github_evidence_retry import time
        policy, required = onboarding.release_registration(TACTICAL)
        reader = releases.GithubEvidenceReader(policy, "synthetic", private=required)
        reader.opener = Mock()
        reader.opener.open.side_effect = [
            urllib.error.HTTPError("https://api.github.com/", 503, "private detail", {}, None)
            for _ in range(5)]
        with patch.object(time, "sleep"):
            report = reconcile.observations(reader_factory=lambda *_: reader, projects=[TACTICAL])
        row = report["projects"][0]
        self.assertEqual(row["reason"], "github-upstream-unavailable")
        self.assertEqual(row["github_transport"],
                         {"attempts": 5, "retries": 4, "recovered": 0, "unavailable": 1})
        self.assertFalse(row["publish_authorized"])
        self.assertNotIn("proof", row)
        self.assertNotIn("private detail", json.dumps(report))
        self.assertEqual(reconcile.reconciliation_plan(report)["projects"][0]["action"],
                         "wait-for-source-evidence")

    def test_retry_recovery_is_counted_but_not_admission_proof(self):
        import urllib.error
        from unittest.mock import MagicMock
        from github_evidence_retry import time
        policy, required = onboarding.release_registration(TACTICAL)
        reader = releases.GithubEvidenceReader(policy, "synthetic", private=required)
        context = MagicMock()
        response = context.__enter__.return_value
        response.status = 200
        response.read.return_value = b'{"sha": "invalid"}'
        reader.opener = Mock()
        reader.opener.open.side_effect = [
            urllib.error.HTTPError("https://api.github.com/", 503, "test", {}, None), context]
        with patch.object(time, "sleep"):
            report = reconcile.observations(reader_factory=lambda *_: reader, projects=[TACTICAL])
        row = report["projects"][0]
        self.assertEqual(row["github_transport"],
                         {"attempts": 2, "retries": 1, "recovered": 1, "unavailable": 0})
        self.assertEqual(row["reason"], "strict-source-evidence-unavailable")
        self.assertNotIn("proof", row)

    def test_pending_ci_and_supersession_are_not_upstream_outages(self):
        for exc, reason in ((releases.SourceCIPending("private"), "source-ci-pending"),
                            (releases.SourceSuperseded("private"), "source-superseded")):
            with self.subTest(reason=reason):
                report = reconcile.observations(reader_factory=Mock(side_effect=exc), projects=[TACTICAL])
                self.assertEqual(report["projects"][0]["reason"], reason)
                self.assertFalse(report["publish_authorized"])
                self.assertNotIn("private", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
