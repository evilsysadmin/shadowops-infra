"""Offline onboarding contracts; never contact providers."""
from copy import deepcopy
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from unittest.mock import patch, MagicMock
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_onboarding as onboarding
import project_onboarding_operator as operator
from types import SimpleNamespace


class OnboardingTests(unittest.TestCase):
    def setUp(self):
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        state_patch = patch.object(operator.journal, "state_directory", return_value=Path(state.name) / "state")
        state_patch.start()
        self.addCleanup(state_patch.stop)
        self.source_gate = patch.object(operator, "admit_source", return_value={"source_sha": "fixture"})
        self.source_gate.start()
        self.addCleanup(self.source_gate.stop)
        self.identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        self.item = onboarding.load_json(onboarding.ROOT / "config/projects/tactical-shadowops.json")

    def test_football_verify_is_read_only_and_correlated(self):
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                       SimpleNamespace(stdout="b" * 40)])
        with patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="c" * 32)), \
             patch.object(operator, "dispatch") as dispatch, \
             patch.object(operator, "wait_football", return_value={"run_id": 123}) as wait:
            result = operator.run({"PROJECT": "football-of-matthias", "MODE": "verify"}, runner=runner)
        dispatch.assert_called_once_with(operator.FOOTBALL,
            {"verify_only": "true", "request_id": "c" * 32}, runner=runner)
        wait.assert_called_once_with("c" * 32, "b" * 40, verify_only=True, runner=runner)
        self.assertEqual(result["authenticated_gameplay"], "not-verified")
        self.assertFalse(operator.journal.state_directory().exists())

    def test_football_interrupted_apply_does_not_dispatch_twice(self):
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
            SimpleNamespace(stdout="b" * 40), SimpleNamespace(stdout="evilsysadmin")])
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="c" * 32)), \
             patch.object(operator, "dispatch", side_effect=TimeoutError()) as dispatch, \
             patch.object(operator, "wait_football", return_value={"run_id": 123}) as wait:
            with self.assertRaises(TimeoutError):
                operator.run({"PROJECT": "football-of-matthias", "MODE": "apply"}, runner=runner)
            operator.run({"PROJECT": "football-of-matthias", "MODE": "apply"}, runner=runner)
        dispatch.assert_called_once()
        wait.assert_called_once_with("c" * 32, "b" * 40, runner=runner)

    def test_operator_default_plan_is_read_only_and_exposes_existing_dns_adapter(self):
        runner = MagicMock()
        report = operator.run({"PROJECT": "pawn-action"}, runner=runner)
        self.assertIn("MODE=dns CONFIRM=staging.pawnaction.shadowops.dpdns.org",
                      report["operator_commands"]["dns"])
        self.assertFalse(report["publication_authorized"])
        runner.assert_not_called()

    def test_status_is_read_only_and_does_not_infer_game_readiness(self):
        runner = MagicMock()
        public = {"status": "observed", "http_status": 401, "deployment": "not-verified"}
        with patch.object(onboarding, "public_reachability", return_value=public):
            report = operator.run({"PROJECT": "pawn-action", "MODE": "status"}, runner=runner)
            self.assertEqual(report["local_onboarding"]["status"], "no-pending-journal-observed")
            self.assertEqual(report["deployment"], "not-verified")
            self.assertEqual(report["authenticated_gameplay"], "not-verified")
            self.assertFalse(operator.journal.state_directory().exists())
            other = operator.run({"PROJECT": "tactical-shadowops", "MODE": "status"}, runner=runner)
            self.assertEqual(other["local_onboarding"]["status"], "no-pending-journal-observed")
        runner.assert_not_called()

    def test_status_reports_existing_journal_without_mutating_it(self):
        entry = {"version": 1, "project": "pawn-action", "phase": "release-unknown",
                 "source_sha": "a" * 40, "request_id": "b" * 32}
        with operator.journal.session("pawn-action") as state:
            state.write(entry)
        directory = operator.journal.state_directory()
        before = {p.name: (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes())
                  for p in directory.iterdir()}
        with patch.object(onboarding, "public_reachability", return_value={"status": "blocked"}):
            result = operator.run({"PROJECT": "pawn-action", "MODE": "status"}, runner=MagicMock())
        self.assertEqual(result["local_onboarding"], entry)
        self.assertEqual(before, {p.name: (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes())
                                  for p in directory.iterdir()})

    def test_status_rejects_unsafe_or_corrupt_journal(self):
        with operator.journal.session("pawn-action") as state:
            state.write({"version": 1, "project": "pawn-action", "phase": "release-unknown",
                         "source_sha": "a" * 40, "request_id": "b" * 32})
        path = operator.journal.state_directory() / "pawn-action.json"
        path.write_text("{}")
        with self.assertRaises(operator.journal.JournalError):
            operator.run({"PROJECT": "pawn-action", "MODE": "status"})
        path.chmod(0o644)
        with self.assertRaises(operator.journal.JournalError):
            operator.run({"PROJECT": "pawn-action", "MODE": "status"})

    def test_verify_derives_target_and_observes_one_read_only_request(self):
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                       SimpleNamespace(stdout="a" * 40)])
        with patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="b" * 32)), \
             patch.object(operator, "dispatch") as dispatch, \
             patch.object(operator, "wait_verify", return_value={"run_id": 123}) as wait, \
             patch.object(onboarding, "public_reachability", return_value={"status": "observed", "http_status": 401}):
            result = operator.run({"PROJECT": "pawn-action", "MODE": "verify"}, runner=runner)
        dispatch.assert_called_once_with(operator.RELEASE,
            {"operation": "verify", "source_sha": "a" * 40, "request_id": "b" * 32}, runner=runner)
        wait.assert_called_once_with("b" * 32, runner=runner)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["private_asset_access"], "not-verified")
        self.assertEqual(result["authenticated_gameplay"], "not-verified")
        self.assertFalse(operator.journal.state_directory().exists())

    def test_verify_rejects_wrong_project_or_account_before_dispatch(self):
        with patch.object(operator, "dispatch") as dispatch:
            with self.assertRaises(onboarding.OnboardingError):
                operator.run({"PROJECT": "unknown-game", "MODE": "verify"})
            with self.assertRaises(onboarding.OnboardingError):
                operator.run({"PROJECT": "pawn-action", "MODE": "verify"},
                             runner=MagicMock(return_value=SimpleNamespace(stdout="other")))
            dispatch.assert_not_called()

    def test_verify_missing_source_evidence_does_not_dispatch(self):
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                       SimpleNamespace(stdout="a" * 40)])
        with patch.object(operator, "admit_source", side_effect=onboarding.OnboardingError("source unready")), \
             patch.object(operator, "dispatch") as dispatch:
            with self.assertRaisesRegex(onboarding.OnboardingError, "source unready"):
                operator.run({"PROJECT": "pawn-action", "MODE": "verify"}, runner=runner)
            dispatch.assert_not_called()

    def test_tactical_apply_resumes_uncertain_dispatch_without_repeating_it(self):
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
            SimpleNamespace(stdout="b"*40),
            SimpleNamespace(stdout="evilsysadmin")])
        env = {"PROJECT": "tactical-shadowops", "MODE": "apply"}
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="c"*32)), \
             patch.object(operator, "dispatch", side_effect=TimeoutError()) as dispatch, \
             patch.object(operator, "wait_tactical", return_value={"run_id": 123}) as wait:
            with self.assertRaises(TimeoutError):
                operator.run(env, runner=runner)
            with operator.journal.session("tactical-shadowops") as state:
                self.assertEqual(state.read()["phase"], "reconcile-unknown")
            result = operator.run(env, runner=runner)
        dispatch.assert_called_once_with(operator.TACTICAL,
            {"mode": "reconcile", "request_id": "c"*32}, runner=runner)
        wait.assert_called_once_with("c"*32, "b"*40, runner=runner)
        self.assertEqual(result["deployment"], "verified-at-run")
        self.assertEqual(result["authenticated_gameplay"], "not-verified")
        self.assertTrue(all("tactical-shadowops/commits" not in " ".join(call.args[0])
                            for call in runner.call_args_list))
        with operator.journal.session("tactical-shadowops") as state:
            self.assertIsNone(state.read())

    def test_tactical_wait_rejects_skipped_protected_release_verification(self):
        row = self.correlated_row(display_title="Tactical reconcile " + "c"*32,
                                  path=".github/workflows/" + operator.TACTICAL, head_sha="b"*40)
        names = ("Validate optional operator correlation ID", "Resolve current private Tactical main (read-only)",
                 "Reconcile current staging or dedicated first activation", "Verify reconciled protected Tactical release")
        steps = [{"name": name, "status": "completed", "conclusion": "success"} for name in names]
        jobs = {"jobs": [{"name": "contracts", "status": "completed", "conclusion": "success"},
                         {"name": "publish", "status": "completed", "conclusion": "success", "steps": steps}]}
        def runner():
            return MagicMock(side_effect=[SimpleNamespace(stdout=json.dumps({"workflow_runs": [row]})),
                                         SimpleNamespace(stdout=json.dumps(jobs))])
        self.assertEqual(operator.wait_tactical("c"*32, "b"*40, runner=runner())["run_id"], 123)
        steps[-1]["conclusion"] = "skipped"
        with self.assertRaises(onboarding.OnboardingError):
            operator.wait_tactical("c"*32, "b"*40, runner=runner())

    def test_tactical_verify_dispatches_only_read_only_audit(self):
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                       SimpleNamespace(stdout="b"*40)])
        with patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="c"*32)), \
             patch.object(operator, "dispatch") as dispatch, \
             patch.object(operator, "wait_tactical_verify", return_value={"run_id": 123}) as wait:
            result = operator.run({"PROJECT": "tactical-shadowops", "MODE": "verify"}, runner=runner)
        dispatch.assert_called_once_with(operator.TACTICAL,
            {"mode": "verify", "request_id": "c"*32}, runner=runner)
        wait.assert_called_once_with("c"*32, "b"*40, runner=runner)
        self.assertEqual(result["deployment"], "verified-at-run")
        self.assertEqual(result["authenticated_gameplay"], "not-verified")

    def test_verify_requires_all_read_only_workflow_evidence(self):
        with patch.object(operator, "wait_workflow", return_value={}) as wait:
            operator.wait_verify("a" * 32)
        self.assertEqual(wait.call_args.kwargs["job_names"], ("contracts", "audit"))
        self.assertEqual(wait.call_args.kwargs["operation"], "verify")
        self.assertEqual(len(wait.call_args.kwargs["required_steps"]), 3)

    def registered_root(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / "config/projects").mkdir(parents=True)
        (root / "config/identity").mkdir()
        proposal = onboarding.scaffold("example-game")
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        identity["environments"]["staging"]["consumers"].append(proposal["identity_proposal"]["consumer"])
        (root / proposal["descriptor_path"]).write_text(json.dumps(proposal["descriptor"]))
        (root / "config/identity/platform-contract.json").write_text(json.dumps(identity))
        return root

    def test_registered_verify_checks_current_source_and_holding_without_mutation(self):
        root = self.registered_root()
        runner = MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin"))
        env = {"PROJECT": "example-game", "MODE": "verify"}
        with patch.object(operator, "registered_source", return_value="a"*40) as source, \
             patch.object(operator.holding, "probe") as probe, \
             patch.object(operator, "dispatch") as dispatch:
            result = operator.run(env, root=root, runner=runner)
        source.assert_called_once_with("example-game", root=root, runner=runner)
        self.assertEqual(probe.call_count, 8)
        self.assertEqual({call.args[0] for call in probe.call_args_list},
                         {"staging.example-game.shadowops.dpdns.org"})
        self.assertEqual(result["source_sha"], "a"*40)
        self.assertEqual(result["local_https"], "locked-shell-observed")
        self.assertEqual(result["status"], "blocked")
        for key in ("provider_ownership", "identity", "deployment", "authenticated_gameplay"):
            self.assertEqual(result[key], "not-verified")
        self.assertFalse(operator.journal.state_directory().exists())
        dispatch.assert_not_called()

    def test_registered_verify_retains_journal_and_blocks_unverified_https(self):
        root = self.registered_root()
        entry = {"version": 3, "project": "example-game", "phase": "domain-ready",
                 "source_sha": "a"*40, "infra_sha": "b"*40, "request_id": "c"*32,
                 "holding_sha": "d"*40, "holding_request_id": "e"*32}
        with operator.journal.session("example-game") as state:
            state.write(entry)
        path = operator.journal.state_directory() / "example-game.json"
        before = (path.stat().st_mtime_ns, path.read_bytes())
        with patch.object(operator, "registered_source", return_value="f"*40), \
             patch.object(operator.holding, "probe", side_effect=operator.holding.HoldingBlocked("fixture")), \
             patch.object(operator, "dispatch") as dispatch:
            result = operator.run({"PROJECT": "example-game", "MODE": "verify"}, root=root,
                                  runner=MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin")))
        self.assertEqual(result["local_onboarding"], entry)
        self.assertEqual(result["source_sha"], "f"*40)
        self.assertEqual(result["reason"], "local-locked-https-unverified")
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(before, (path.stat().st_mtime_ns, path.read_bytes()))
        dispatch.assert_not_called()

    def test_registered_verify_rejects_ci_wrong_account_or_unadmitted_source(self):
        root = self.registered_root()
        env = {"PROJECT": "example-game", "MODE": "verify"}
        with patch.object(operator, "registered_source", side_effect=onboarding.OnboardingError("source unready")), \
             patch.object(operator.holding, "probe") as probe, \
             patch.object(operator, "dispatch") as dispatch:
            runner = MagicMock()
            with self.assertRaises(onboarding.OnboardingError):
                operator.run({**env, "CI": "true"}, root=root, runner=runner)
            runner.assert_not_called()
            for login in ("other", "evilsysadmin"):
                with self.assertRaises(onboarding.OnboardingError):
                    operator.run(env, root=root, runner=MagicMock(return_value=SimpleNamespace(stdout=login)))
        probe.assert_not_called()
        dispatch.assert_not_called()
        self.assertFalse(operator.journal.state_directory().exists())

    def test_registered_resume_observes_only_selected_phase(self):
        root = self.registered_root()
        runner = MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin"))
        env = {"PROJECT": "example-game", "MODE": "resume", "REQUEST_ID": "c"*32}
        for phase in ("pages", "holding", "domain"):
            with self.subTest(phase=phase):
                entry = {"version": 3 if phase == "domain" else 2, "project": "example-game",
                         "phase": phase + "-unknown", "source_sha": "a"*40,
                         "infra_sha": "b"*40, "request_id": "c"*32}
                if phase == "domain":
                    entry.update(holding_sha="d"*40, holding_request_id="e"*32)
                with operator.journal.session("example-game") as state:
                    state.write(entry)
                with patch.object(operator.os, "geteuid", return_value=1000), \
                     patch.object(operator.sys.stdin, "isatty", return_value=True), \
                     patch.object(operator, "wait_registered_" + phase, return_value={"run_id": 123}) as wait, \
                     patch.object(operator, "dispatch") as dispatch, \
                     patch.object(operator, "project_credential_present") as credential:
                    result = operator.run(env, root=root, runner=runner)
                    again = operator.run(env, root=root, runner=runner)
                wait.assert_called_once_with("example-game", "c"*32, "b"*40, runner=runner)
                dispatch.assert_not_called()
                credential.assert_not_called()
                self.assertEqual(result["phase"], phase + "-ready")
                self.assertEqual(result["run_id"], 123)
                self.assertEqual(again["phase"], phase + "-ready")
                self.assertEqual(result["deployment"], "not-verified")
                with operator.journal.session("example-game") as state:
                    self.assertEqual(state.read(), {**entry, "phase": phase + "-ready"})

    def test_registered_resume_rejects_missing_mismatched_and_failed_requests(self):
        root = self.registered_root()
        env = {"PROJECT": "example-game", "MODE": "resume", "REQUEST_ID": "c"*32}
        runner = MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin"))
        entry = {"version": 2, "project": "example-game", "phase": "pages-unknown",
                 "source_sha": "a"*40, "infra_sha": "b"*40, "request_id": "c"*32}
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator, "dispatch") as dispatch, \
             patch.object(operator, "wait_registered_pages", side_effect=onboarding.OnboardingError("fixture")) as wait:
            with self.assertRaises(onboarding.OnboardingError):
                operator.run(env, root=root, runner=runner)
            with operator.journal.session("example-game") as state:
                state.write(entry)
            for request in ("", "d"*32):
                with self.assertRaises(onboarding.OnboardingError):
                    operator.run({**env, "REQUEST_ID": request}, root=root, runner=runner)
            wait.assert_not_called()
            with self.assertRaisesRegex(onboarding.OnboardingError, "fixture"):
                operator.run(env, root=root, runner=runner)
            dispatch.assert_not_called()
        with operator.journal.session("example-game") as state:
            self.assertEqual(state.read(), entry)

    def test_tactical_explicit_resume_never_dispatches(self):
        env = {"PROJECT": "tactical-shadowops", "MODE": "resume", "REQUEST_ID": "c"*32}
        entry = {"version": 4, "project": "tactical-shadowops", "phase": "reconcile-unknown",
                 "infra_sha": "b"*40, "request_id": "c"*32}
        runner = MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin"))
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator, "dispatch") as dispatch, \
             patch.object(operator, "wait_tactical", return_value={"run_id": 123}) as wait:
            with self.assertRaises(onboarding.OnboardingError):
                operator.run(env, runner=runner)
            with operator.journal.session("tactical-shadowops") as state:
                state.write(entry)
            with self.assertRaises(onboarding.OnboardingError):
                operator.run({**env, "REQUEST_ID": "d"*32}, runner=runner)
            self.assertEqual(operator.run(env, runner=runner)["run_id"], 123)
            wait.assert_called_once_with("c"*32, "b"*40, runner=runner)
            dispatch.assert_not_called()
        with operator.journal.session("tactical-shadowops") as state:
            self.assertIsNone(state.read())

    def test_registered_apply_resumes_exact_unknown_request_without_redispatch(self):
        root = self.registered_root()
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                       SimpleNamespace(stdout="d"*40),
                                       SimpleNamespace(stdout="evilsysadmin")])
        env = {"PROJECT": "example-game", "MODE": "apply"}
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="c"*32)), \
             patch.object(operator, "registered_source", return_value="a"*40) as source, \
             patch.object(operator, "project_deploy_credential_present", return_value=False), \
             patch.object(operator, "dispatch", side_effect=TimeoutError()) as dispatch, \
             patch.object(operator, "wait_registered_pages", return_value={"run_id": 123}) as wait:
            with self.assertRaises(TimeoutError):
                operator.run(env, root=root, runner=runner)
            with operator.journal.session("example-game") as state:
                self.assertEqual(state.read()["phase"], "pages-unknown")
            result = operator.run(env, root=root, runner=runner)
        self.assertEqual(dispatch.call_count, 1)
        source.assert_called_once()
        wait.assert_called_once_with("example-game", "c"*32, "d"*40, runner=runner)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["deployment"], "not-verified")
        self.assertEqual(result["reason"], "project-deploy-credential-not-provisioned")
        with operator.journal.session("example-game") as state:
            self.assertEqual(state.read()["phase"], "pages-ready")

    def test_registered_holding_uncertain_dispatch_is_never_repeated(self):
        root = self.registered_root()
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
            SimpleNamespace(stdout="d"*40), SimpleNamespace(stdout="e"*40),
            SimpleNamespace(stdout="evilsysadmin"), SimpleNamespace(stdout="evilsysadmin")])
        env = {"PROJECT": "example-game", "MODE": "apply"}
        uuids = [SimpleNamespace(hex="c"*32), SimpleNamespace(hex="f"*32)]
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.uuid, "uuid4", side_effect=uuids), \
             patch.object(operator, "registered_source", return_value="a"*40), \
             patch.object(operator, "project_deploy_credential_present", return_value=True) as credential, \
             patch.object(operator, "project_credential_present", return_value=False), \
             patch.object(operator, "dispatch", side_effect=[None, TimeoutError()]) as dispatch, \
             patch.object(operator, "wait_registered_pages") as pages, \
             patch.object(operator, "wait_registered_holding") as holding:
            with self.assertRaises(TimeoutError):
                operator.run(env, root=root, runner=runner)
            with operator.journal.session("example-game") as state:
                self.assertEqual(state.read()["phase"], "holding-unknown")
            result = operator.run(env, root=root, runner=runner)
            again = operator.run(env, root=root, runner=runner)
        self.assertEqual(dispatch.call_count, 2)
        self.assertEqual(dispatch.call_args.args[1]["mode"], "holding-shell")
        pages.assert_called_once()
        holding.assert_called_once_with("example-game", "f"*32, "e"*40, runner=runner)
        credential.assert_called_once()
        self.assertEqual(result["holding"], "historical-run-verified-current-not-rechecked")
        self.assertEqual(again["deployment"], "not-verified")
        with operator.journal.session("example-game") as state:
            self.assertEqual(state.read()["phase"], "holding-ready")

    def test_registered_domain_unknown_resumes_without_repeating_writes(self):
        root = self.registered_root()
        entry = {"version": 2, "project": "example-game", "phase": "holding-ready", "source_sha": "a"*40,
                 "infra_sha": "b"*40, "request_id": "c"*32}
        with operator.journal.session("example-game") as state:
            state.write(entry)
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"), SimpleNamespace(stdout="d"*40),
                                       SimpleNamespace(stdout="evilsysadmin"), SimpleNamespace(stdout="evilsysadmin")])
        env = {"PROJECT": "example-game", "MODE": "apply"}
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="e"*32)), \
             patch.object(operator, "project_credential_present", return_value=True) as credential, \
             patch.object(operator, "dispatch", side_effect=TimeoutError()) as dispatch, \
             patch.object(operator, "wait_registered_domain") as wait, \
             patch.object(operator.holding, "probe") as probe:
            with self.assertRaises(TimeoutError):
                operator.run(env, root=root, runner=runner)
            with operator.journal.session("example-game") as state:
                pending = state.read()
            self.assertEqual((pending["phase"], pending["holding_sha"], pending["holding_request_id"]),
                             ("domain-unknown", "b"*40, "c"*32))
            result = operator.run(env, root=root, runner=runner)
            again = operator.run(env, root=root, runner=runner)
        dispatch.assert_called_once()
        self.assertEqual(dispatch.call_args.args[1]["mode"], "domain")
        wait.assert_called_once_with("example-game", "e"*32, "d"*40, runner=runner)
        credential.assert_called_once()
        self.assertEqual(probe.call_count, 16)
        self.assertEqual(result["local_https"], "locked-shell-observed")
        self.assertEqual(again["deployment"], "not-verified")
        with operator.journal.session("example-game") as state:
            self.assertEqual(state.read()["phase"], "domain-ready")

    def test_locked_domain_complete_is_success_without_claiming_game_readiness(self):
        project = "tactics-of-matthias"
        entry = {"version": 3, "project": project, "phase": "domain-ready", "source_sha": "a"*40,
                 "infra_sha": "b"*40, "request_id": "c"*32, "holding_sha": "d"*40, "holding_request_id": "e"*32}
        with operator.journal.session(project) as state:
            state.write(entry)
        runner = MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin"))
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.holding, "probe") as probe, \
             patch.object(operator, "dispatch") as dispatch:
            report = operator.run({"PROJECT": project, "MODE": "apply"}, runner=runner)
            self.assertEqual(report["status"], "locked-domain-ready")
            self.assertEqual(report["scope"], "locked-domain-only")
            self.assertFalse(report["game_ready"])
            self.assertFalse(report["publication_authorized"])
            self.assertEqual(report["provider_ownership"], "not-rechecked")
            self.assertEqual(report["deployment"], "not-verified")
            self.assertEqual(report["identity"], "not-reconciled")
            self.assertEqual(probe.call_count, 8)
            dispatch.assert_not_called()
        with patch.object(operator, "run", return_value=report), patch.object(sys, "argv", ["operator"]), redirect_stdout(StringIO()):
            self.assertEqual(operator.main(), 0)
        with operator.journal.session(project) as state:
            self.assertEqual(state.read(), entry)
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.holding, "probe", side_effect=operator.holding.HoldingBlocked("unavailable")):
            blocked = operator.run({"PROJECT": project, "MODE": "apply"}, runner=runner)
        self.assertEqual(blocked["status"], "blocked")
        with patch.object(operator, "run", return_value=blocked), patch.object(sys, "argv", ["operator"]), redirect_stdout(StringIO()):
            self.assertEqual(operator.main(), 1)

    def test_locked_domain_verify_reports_only_live_https_observation(self):
        project = "tactics-of-matthias"
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                       SimpleNamespace(stdout="a"*40 + "\n")])
        with patch.object(operator.holding, "probe") as probe, patch.object(operator, "dispatch") as dispatch:
            report = operator.run({"PROJECT": project, "MODE": "verify"}, runner=runner)
        self.assertEqual(report["status"], "locked-domain-observed")
        self.assertEqual(report["provider_ownership"], "not-verified")
        self.assertEqual(report["source"], "main-observed-not-admitted")
        self.assertFalse(report["game_ready"])
        self.assertFalse(report["publication_authorized"])
        self.assertEqual(probe.call_count, 8)
        dispatch.assert_not_called()
        self.assertFalse(operator.journal.state_directory().exists())
        with patch.object(operator, "run", return_value=report), patch.object(sys, "argv", ["operator"]), redirect_stdout(StringIO()):
            self.assertEqual(operator.main(), 0)

    def test_registered_domain_failed_local_https_retains_completed_request(self):
        root = self.registered_root()
        entry = {"version": 3, "project": "example-game", "phase": "domain-ready", "source_sha": "a"*40,
                 "infra_sha": "b"*40, "request_id": "c"*32, "holding_sha": "d"*40, "holding_request_id": "e"*32}
        with operator.journal.session("example-game") as state:
            state.write(entry)
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.holding, "probe", side_effect=operator.holding.HoldingBlocked("unavailable")), \
             patch.object(operator, "dispatch") as dispatch:
            result = operator.run({"PROJECT": "example-game", "MODE": "apply"}, root=root,
                                  runner=MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin")))
        self.assertEqual(result["reason"], "local-locked-https-unverified")
        dispatch.assert_not_called()
        with operator.journal.session("example-game") as state:
            self.assertEqual(state.read()["phase"], "domain-ready")

    def test_project_deploy_credential_reads_metadata_only_and_rejects_unknown(self):
        absent = SimpleNamespace(returncode=1, stderr="gh: Not Found (HTTP 404)")
        present = SimpleNamespace(returncode=0, stderr="")
        runner = MagicMock(side_effect=[absent, present])
        self.assertTrue(operator.project_deploy_credential_present("example-game", runner=runner))
        self.assertEqual(len(runner.call_args_list), 2)
        self.assertTrue(all("SHADOWOPS_EXAMPLE_GAME_PAGES_DEPLOY_TOKEN" in c.args[0][-1]
                            for c in runner.call_args_list))
        denied = SimpleNamespace(returncode=1, stderr="gh: Forbidden (HTTP 403)")
        with self.assertRaises(onboarding.OnboardingError):
            operator.project_deploy_credential_present("example-game", runner=MagicMock(return_value=denied))

    def test_registered_apply_missing_source_evidence_makes_no_request(self):
        root = self.registered_root()
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator, "registered_source", side_effect=onboarding.OnboardingError("source unready")), \
             patch.object(operator, "dispatch") as dispatch:
            with self.assertRaisesRegex(onboarding.OnboardingError, "source unready"):
                operator.run({"PROJECT": "example-game", "MODE": "apply"}, root=root,
                             runner=MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin")))
        dispatch.assert_not_called()
        with operator.journal.session("example-game") as state:
            self.assertIsNone(state.read())

    def test_registered_source_reader_restricts_paths(self):
        root = self.registered_root()
        runner = MagicMock(return_value=SimpleNamespace(stdout='{"sha":"' + 'a'*40 + '"}'))
        def verify(reader, sha, policy):
            self.assertEqual(reader.get("/repos/evilsysadmin/example-game/commits/main")["sha"], sha)
            for path in ("/repos/evilsysadmin/other/commits/main", "https://evil.test/", "/repos/evilsysadmin/example-game/../other"):
                with self.assertRaises(operator.releases.AdmissionError):
                    reader.get(path)
        with patch.object(operator.releases, "admit", side_effect=verify):
            self.assertEqual(operator.registered_source("example-game", root=root, runner=runner), "a"*40)

    def test_registered_pages_requires_exact_head_and_completed_steps(self):
        row = self.correlated_row(display_title="Project Pages example-game reconcile " + "c"*32,
                                  path=".github/workflows/" + operator.COMMON, head_sha="d"*40)
        steps = [{"name": name, "status": "completed", "conclusion": "success"} for name in (
            "Require current reviewed Infra main", "Reconcile only an absent or empty registered Pages project")]
        jobs = {"jobs": [{"name": "plan-contract", "status": "completed", "conclusion": "success"},
                         {"name": "registered-pages-reconcile-empty", "status": "completed",
                          "conclusion": "success", "steps": steps}]}
        def runner():
            return MagicMock(side_effect=[SimpleNamespace(stdout=json.dumps({"workflow_runs": [row]})),
                                         SimpleNamespace(stdout=json.dumps(jobs))])
        self.assertEqual(operator.wait_registered_pages("example-game", "c"*32, "d"*40, runner=runner())["run_id"], 123)
        steps[1]["conclusion"] = "skipped"
        with self.assertRaises(onboarding.OnboardingError):
            operator.wait_registered_pages("example-game", "c"*32, "d"*40, runner=runner())
        with self.assertRaises(onboarding.OnboardingError):
            operator.wait_registered_pages("example-game", "c"*32, "e"*40, runner=runner())

    def test_registered_holding_requires_exact_head_and_deploy_evidence(self):
        row = self.correlated_row(display_title="Project Holding example-game deploy " + "c"*32,
                                  path=".github/workflows/" + operator.COMMON, head_sha="d"*40)
        names = ("Validate exact request and select per-project deploy credential",
                 "Build exact deny-all holding shell", "Admit exact empty project and independent deploy credential",
                 "Deploy only the deny-all holding Worker", "Verify canonical holding release and deny all aliases")
        steps = [{"name": name, "status": "completed", "conclusion": "success"} for name in names]
        jobs = {"jobs": [{"name": "plan-contract", "status": "completed", "conclusion": "success"},
                         {"name": "registered-holding-shell", "status": "completed", "conclusion": "success", "steps": steps}]}
        def runner():
            return MagicMock(side_effect=[SimpleNamespace(stdout=json.dumps({"workflow_runs": [row]})),
                                         SimpleNamespace(stdout=json.dumps(jobs))])
        self.assertEqual(operator.wait_registered_holding("example-game", "c"*32, "d"*40, runner=runner())["run_id"], 123)
        steps[3]["conclusion"] = "skipped"
        with self.assertRaises(onboarding.OnboardingError):
            operator.wait_registered_holding("example-game", "c"*32, "d"*40, runner=runner())
        with self.assertRaises(onboarding.OnboardingError):
            operator.wait_registered_holding("example-game", "c"*32, "e"*40, runner=runner())

    def test_registered_domain_requires_exact_head_and_unskipped_https_audit(self):
        row = self.correlated_row(display_title="Project Domain example-game reconcile " + "c"*32,
                                  path=".github/workflows/" + operator.COMMON, head_sha="d"*40)
        steps = [{"name": name, "status": "completed", "conclusion": "success"} for name in (
            "Validate domain request and project-scoped credential",
            "Reconcile exact domain behind verified holding shell", "Verify exact locked HTTPS and DNS")]
        jobs = {"jobs": [{"name": "plan-contract", "status": "completed", "conclusion": "success"},
                         {"name": "registered-domain", "status": "completed", "conclusion": "success", "steps": steps}]}
        def runner():
            return MagicMock(side_effect=[SimpleNamespace(stdout=json.dumps({"workflow_runs": [row]})),
                                         SimpleNamespace(stdout=json.dumps(jobs))])
        self.assertEqual(operator.wait_registered_domain("example-game", "c"*32, "d"*40, runner=runner())["run_id"], 123)
        steps[-1]["conclusion"] = "skipped"
        with self.assertRaises(onboarding.OnboardingError):
            operator.wait_registered_domain("example-game", "c"*32, "d"*40, runner=runner())
        with self.assertRaises(onboarding.OnboardingError):
            operator.wait_registered_domain("example-game", "c"*32, "e"*40, runner=runner())

    def test_identity_reconcile_uses_fixed_existing_ssh_route(self):
        vault = "ocid1.vault.oc1.eu.fixtureidentifier"
        env = {"PROJECT": "pawn-action", "MODE": "identity-reconcile", "VAULT_OCID": vault}
        runner = MagicMock()
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.shutil, "which", side_effect=lambda name: "/usr/bin/" + name), \
             patch.object(operator, "locate_staging_vault", return_value=vault) as locate, \
             patch.object(operator.access, "check_edge_tls") as tls:
            result = operator.run(env, runner=runner)
            self.assertEqual(result["status"], "identity-reconcile-completed")
            self.assertEqual(result["game_ready"], "not-verified")
            args = runner.call_args.args[0]
            self.assertIn("StrictHostKeyChecking=yes", args)
            self.assertIn("ForwardAgent=no", args)
            self.assertEqual(args[-2], "ubuntu@" + operator.access.SSH_HOST)
            self.assertEqual(operator.shlex.split(args[-1]),
                             ["sudo", "--", "/usr/local/sbin/shadowops-identity-atlas-project",
                              "reconcile-project", "pawn-action", vault])
            tls.assert_called_once_with(operator.access.SSH_HOST)
            runner.reset_mock()
            operator.run({**env, "VAULT_OCID": ""}, runner=runner)
            self.assertEqual(operator.shlex.split(runner.call_args.args[0][-1]),
                             ["sudo", "--", "/usr/local/sbin/shadowops-identity-atlas-project",
                              "reconcile-project", "pawn-action", vault])
            locate.assert_called_once_with(runner=runner)
            runner.reset_mock()
            operator.reconcile_identity("pawn-action", env, runner=runner, verify_only=True)
            self.assertEqual(operator.shlex.split(runner.call_args.args[0][-1]),
                             ["sudo", "--", "/usr/local/sbin/shadowops-identity-atlas-project",
                              "verify-project", "pawn-action", vault])
            runner.reset_mock()
            for bad in ({**env, "VAULT_OCID": "bad"}, {**env, "PROJECT": "tactical-shadowops"},
                        {**env, "CI": "true"}, {**env, "CONFIRM": "unexpected"},
                        {**env, "SOURCE_SHA": "a"*40}):
                with self.assertRaises(onboarding.OnboardingError):
                    operator.run(bad, runner=runner)
            runner.assert_not_called()

    def test_locator_uses_exact_evidence_encrypted_artifact_and_never_logs_vault(self):
        vault = "ocid1.vault.oc1.eu-frankfurt-1.syntheticlocator"
        public = b"-----BEGIN PUBLIC KEY-----\nfixture\n-----END PUBLIC KEY-----\n"
        calls = []
        def runner(args, **kwargs):
            calls.append(args)
            if args[:2] == ["gh", "api"]:
                return SimpleNamespace(stdout="evilsysadmin" if args[-1] == ".login" else "b"*40)
            if args[:2] == ["openssl", "genpkey"]:
                path = Path(args[args.index("-out") + 1])
                path.write_bytes(b"private")
                path.chmod(0o600)
                return SimpleNamespace(stdout=b"")
            if args[:2] == ["openssl", "pkey"]:
                Path(args[args.index("-out") + 1]).write_bytes(public)
                return SimpleNamespace(stdout=b"")
            if args[:3] == ["gh", "run", "download"]:
                (Path(args[args.index("--dir") + 1]) / "vault-locator.enc").write_bytes(b"x"*512)
                return SimpleNamespace(stdout="")
            if args[:2] == ["openssl", "pkeyutl"]:
                return SimpleNamespace(stdout=vault.encode())
            raise AssertionError(args)
        with patch.object(operator, "dispatch") as dispatch, \
             patch.object(operator, "wait_workflow", return_value={"run_id": 123}) as wait:
            self.assertEqual(operator.locate_staging_vault(runner=runner), vault)
        request = operator.hashlib.sha256(public).hexdigest()[:32]
        self.assertEqual(dispatch.call_args.args[0], operator.VAULT_LOCATOR)
        self.assertEqual(dispatch.call_args.args[1]["request_id"], request)
        self.assertEqual(wait.call_args.kwargs["expected_head"], "b"*40)
        self.assertEqual(wait.call_args.kwargs["job_names"], ("locate",))
        self.assertTrue(any(args[:3] == ["gh", "run", "download"] for args in calls))
        self.assertNotIn(vault, repr(calls))

    def test_locator_refuses_foreign_account_before_key_or_dispatch(self):
        runner = MagicMock(return_value=SimpleNamespace(stdout="nullforgeops"))
        with patch.object(operator, "dispatch") as dispatch:
            with self.assertRaises(onboarding.OnboardingError):
                operator.locate_staging_vault(runner=runner)
        runner.assert_called_once()
        dispatch.assert_not_called()

    def test_locator_real_ephemeral_key_roundtrip_with_synthetic_workflow(self):
        from staging_vault_locator import encrypt_identifier
        import subprocess
        vault = "ocid1.vault.oc1.eu-frankfurt-1.syntheticlocator"
        captured = {}
        def fake_dispatch(name, fields, **kwargs):
            captured.update(fields)
        def runner(args, **kwargs):
            if args[:2] == ["gh", "api"]:
                return SimpleNamespace(stdout="evilsysadmin" if args[-1] == ".login" else "b"*40)
            if args[:3] == ["gh", "run", "download"]:
                cipher = encrypt_identifier(vault, captured["public_key"], captured["request_id"])
                (Path(args[args.index("--dir") + 1]) / "vault-locator.enc").write_bytes(cipher)
                return SimpleNamespace(stdout="")
            return subprocess.run(args, **kwargs)
        with patch.object(operator, "dispatch", side_effect=fake_dispatch), \
             patch.object(operator, "wait_workflow", return_value={"run_id": 123}):
            self.assertEqual(operator.locate_staging_vault(runner=runner), vault)

    def test_apply_pilot_discovers_source_then_reconciles_then_dispatches(self):
        env = {"PROJECT": "pawn-action", "MODE": "apply", "VAULT_OCID": "ocid1.vault.oc1.eu.fixtureidentifier"}
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin\n"),
                                        SimpleNamespace(stdout="a"*40+"\n"),
                                        SimpleNamespace(stdout="a"*40)])
        events = []
        def identity(*args, **kwargs):
            kwargs["before_execute"]()
            events.append("identity")
        def release(name, fields, **kwargs):
            if name == operator.CUSTODY:
                events.append("custody")
                self.assertEqual(fields, {"action": "pawn-action-custody", "request_id": "c"*32})
                return
            events.append("release")
            self.assertEqual(name, operator.RELEASE)
            self.assertEqual(fields, {"operation": "reconcile", "source_sha": "a"*40, "request_id": "c"*32})
            return {"status": "dispatch-submitted", "deployment": "not-verified"}
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(onboarding, "public_reachability", side_effect=[{"status": "observed", "http_status": 503}, {"status": "observed", "http_status": 401}]), \
             patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="c"*32)), \
             patch.object(operator, "reconcile_identity", side_effect=identity), \
             patch.object(operator, "dispatch", side_effect=release), \
             patch.object(operator, "wait_custody"), \
             patch.object(operator, "wait_reconcile", return_value={"deployment": "verified-protected-release"}) as wait:
            result = operator.run(env, runner=runner)
        self.assertEqual(events, ["custody", "identity", "release"])
        wait.assert_called_once_with("c"*32, runner=runner)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["deployment"], "verified-protected-release")
        self.assertEqual(result["authenticated_gameplay"], "not-verified")

    def test_apply_source_admission_failure_blocks_all_mutations(self):
        self.source_gate.stop()
        runner = MagicMock(side_effect=[
            SimpleNamespace(stdout="evilsysadmin"), SimpleNamespace(stdout="a"*40),
            SimpleNamespace(stdout=json.dumps({"sha": "a"*40})),
            SimpleNamespace(stdout=json.dumps({"workflow_runs": []}))])
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator, "dispatch") as dispatch, \
             patch.object(operator, "reconcile_identity") as identity, \
             patch.object(onboarding, "public_reachability") as public:
            with self.assertRaisesRegex(onboarding.OnboardingError, "source main lacks"):
                operator.run({"PROJECT": "pawn-action", "MODE": "apply"}, runner=runner)
            dispatch.assert_not_called()
            identity.assert_not_called()
            public.assert_not_called()
        with operator.journal.session("pawn-action") as state:
            self.assertIsNone(state.read())

    def test_source_reader_limits_cli_to_exact_source_repository(self):
        self.source_gate.stop()
        runner = MagicMock(return_value=SimpleNamespace(stdout='{"ok": true}'))
        def verify(reader, sha):
            self.assertEqual(sha, "a"*40)
            self.assertEqual(reader.get("/repos/evilsysadmin/pawn-action/commits/main"), {"ok": True})
            for path in ("/repos/evilsysadmin/other/commits/main", "https://example.test/", "/repos/evilsysadmin/pawn-action/../other"):
                with self.assertRaises(operator.source_admission.AdmissionError):
                    reader.get(path)
            return {"source_sha": sha}
        with patch.object(operator.source_admission, "admit", side_effect=verify):
            self.assertEqual(operator.admit_source("a"*40, runner=runner)["source_sha"], "a"*40)
        runner.assert_called_once()

    def correlated_row(self, **overrides):
        row = {"id": 123, "display_title": "Pawn Action reconcile " + "c"*32,
               "head_sha": "b"*40, "event": "workflow_dispatch", "head_branch": "main",
               "path": ".github/workflows/" + operator.RELEASE, "run_attempt": 1,
               "actor": {"login": operator.OWNER},
               "head_repository": {"full_name": operator.REPO_PATH},
               "status": "completed", "conclusion": "success"}
        row.update(overrides)
        return row

    def verified_jobs(self):
        names = ("Admit exact source main and download its authenticated CI ZIP",
                 "Classify live release and derive confirmation from admitted artifact",
                 "Verify dedicated R2 bucket privacy",
                 "Record verified reconciliation outcome")
        return {"jobs": [
            {"name": "contracts", "status": "completed", "conclusion": "success"},
            {"name": "release", "status": "completed", "conclusion": "success",
             "steps": [{"name": name, "status": "completed", "conclusion": "success"}
                       for name in names]}]}

    def test_wait_correlates_exact_request_and_requires_release_evidence(self):
        other = self.correlated_row(id=999, display_title="Pawn Action reconcile " + "d"*32)
        row = self.correlated_row(status="in_progress", conclusion=None)
        runner = MagicMock(side_effect=[
            SimpleNamespace(stdout=json.dumps({"workflow_runs": [other, row]})),
            SimpleNamespace(stdout=json.dumps(self.correlated_row())),
            SimpleNamespace(stdout=json.dumps(self.verified_jobs()))])
        pause = MagicMock()
        result = operator.wait_reconcile("c"*32, runner=runner, sleep=pause)
        self.assertEqual(result["run_id"], 123)
        self.assertEqual(result["deployment"], "verified-protected-release")
        self.assertEqual(result["game_ready"], "not-verified")
        self.assertTrue(result["run_url"].endswith("/123"))
        self.assertIn("/runs/123", runner.call_args_list[1].args[0][-1])
        self.assertIn("/runs/123/attempts/1/jobs", runner.call_args_list[2].args[0][-1])
        pause.assert_called_once_with(15)

    def test_wait_locator_rejects_advanced_or_unreviewed_workflow_revision(self):
        row = self.correlated_row(display_title="Staging Vault locator " + "c"*32,
                                  path=".github/workflows/" + operator.VAULT_LOCATOR)
        runner = MagicMock(return_value=SimpleNamespace(stdout=json.dumps({"workflow_runs": [row]})))
        with self.assertRaisesRegex(onboarding.OnboardingError, "revision differs"):
            operator.wait_workflow("c"*32, workflow=operator.VAULT_LOCATOR,
                operation="locator", title_prefix="Staging Vault", expected_head="d"*40,
                job_names=("locate",), evidence_job="locate", required_steps=(), runner=runner)
        runner.assert_called_once()

    def test_wait_bootstrap_requires_exact_run_and_all_bootstrap_steps(self):
        row = self.correlated_row(display_title="Pawn Action bootstrap " + "c"*32,
                                  path=".github/workflows/" + operator.BOOTSTRAP)
        steps = [{"name": name, "status": "completed", "conclusion": "success"}
                 for name in ("Validate optional operator correlation ID", *operator.bootstrap_evidence.STEPS)]
        jobs = {"jobs": [{"name": operator.bootstrap_evidence.CONTRACTS, "status": "completed", "conclusion": "success"},
                         {"name": operator.bootstrap_evidence.JOB, "status": "completed", "conclusion": "success", "steps": steps}]}
        runner = MagicMock(side_effect=[SimpleNamespace(stdout=json.dumps({"workflow_runs": [row]})),
                                       SimpleNamespace(stdout=json.dumps(jobs))])
        self.assertEqual(operator.wait_bootstrap("c"*32, runner=runner)["run_id"], 123)
        steps[-1]["conclusion"] = "skipped"
        runner = MagicMock(side_effect=[SimpleNamespace(stdout=json.dumps({"workflow_runs": [row]})),
                                       SimpleNamespace(stdout=json.dumps(jobs))])
        with self.assertRaises(onboarding.OnboardingError):
            operator.wait_bootstrap("c"*32, runner=runner)

    def test_wait_custody_requires_exact_run_and_unskipped_write_gate(self):
        row = self.correlated_row(display_title="Pawn Action custody " + "c"*32,
                                  path=".github/workflows/" + operator.CUSTODY)
        steps = [{"name": name, "status": "completed", "conclusion": "success"}
                 for name in ("Validate optional operator correlation ID", "Require current reviewed Infra main",
                              "Reconcile only Pawn Action staging Vault credential")]
        jobs = {"jobs": [{"name": "contracts", "status": "completed", "conclusion": "success"},
                         {"name": "pawn-action-custody", "status": "completed", "conclusion": "success", "steps": steps}]}
        runner = MagicMock(side_effect=[SimpleNamespace(stdout=json.dumps({"workflow_runs": [row]})),
                                       SimpleNamespace(stdout=json.dumps(jobs))])
        self.assertEqual(operator.wait_custody("c"*32, runner=runner)["run_id"], 123)
        steps[-1]["conclusion"] = "skipped"
        runner = MagicMock(side_effect=[SimpleNamespace(stdout=json.dumps({"workflow_runs": [row]})),
                                       SimpleNamespace(stdout=json.dumps(jobs))])
        with self.assertRaises(onboarding.OnboardingError):
            operator.wait_custody("c"*32, runner=runner)

    def test_interrupted_custody_is_observed_without_repeating_dispatch(self):
        entry = {"version": 1, "project": "pawn-action", "phase": "custody-unknown",
                 "source_sha": "a"*40, "request_id": "c"*32}
        with operator.journal.session("pawn-action") as state:
            state.write(entry)
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator, "wait_custody") as wait, \
             patch.object(operator, "_continue_identity", return_value={"status": "fixture"}), \
             patch.object(operator, "dispatch") as dispatch:
            result = operator.run({"PROJECT": "pawn-action", "MODE": "apply"},
                                  runner=MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin")))
        wait.assert_called_once()
        dispatch.assert_not_called()
        self.assertEqual(result["status"], "fixture")

    def test_apply_bootstraps_missing_dns_then_continues_to_release(self):
        env = {"PROJECT": "pawn-action", "MODE": "apply"}
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                        SimpleNamespace(stdout="a"*40),
                                        SimpleNamespace(stdout="a"*40), SimpleNamespace(stdout="a"*40)])
        events = []
        def dispatch(name, fields, **kwargs):
            events.append((name, fields))
        def identity(*args, **kwargs):
            kwargs["before_execute"]()
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="c"*32)), \
             patch.object(onboarding, "public_reachability", side_effect=[
                 {"status": "blocked", "reason": "dns-unavailable"},
                 {"status": "observed", "http_status": 503},
                 {"status": "observed", "http_status": 401}]), \
             patch.object(operator, "dispatch", side_effect=dispatch), \
             patch.object(operator, "wait_bootstrap") as wait, \
             patch.object(operator, "wait_custody"), \
             patch.object(operator, "reconcile_identity", side_effect=identity), \
             patch.object(operator, "wait_reconcile", return_value={"deployment": "verified-protected-release"}):
            result = operator.run(env, runner=runner)
        self.assertEqual([event[0] for event in events], [operator.BOOTSTRAP, operator.CUSTODY, operator.RELEASE])
        self.assertEqual(events[0][1], {"operation": "bootstrap", "confirm": "pawn-action-staging:bootstrap", "request_id": "c"*32})
        wait.assert_called_once_with("c"*32, runner=runner)
        self.assertEqual(result["status"], "verified")
        with operator.journal.session("pawn-action") as state:
            self.assertIsNone(state.read())

    def test_interrupted_bootstrap_is_observed_without_redispatch(self):
        env = {"PROJECT": "pawn-action", "MODE": "apply"}
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"), SimpleNamespace(stdout="a"*40),
                                        SimpleNamespace(stdout="evilsysadmin"), SimpleNamespace(stdout="a"*40),
                                        SimpleNamespace(stdout="a"*40)])
        def identity(*args, **kwargs):
            kwargs["before_execute"]()
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="c"*32)), \
             patch.object(onboarding, "public_reachability", side_effect=[
                 {"status": "blocked", "reason": "dns-unavailable"},
                 {"status": "observed", "http_status": 503},
                 {"status": "observed", "http_status": 401}]), \
             patch.object(operator, "dispatch", side_effect=[TimeoutError(), None, None]) as dispatch, \
             patch.object(operator, "wait_bootstrap") as wait, \
             patch.object(operator, "wait_custody"), \
             patch.object(operator, "reconcile_identity", side_effect=identity), \
             patch.object(operator, "wait_reconcile", return_value={"deployment": "verified-protected-release"}):
            with self.assertRaises(TimeoutError):
                operator.run(env, runner=runner)
            result = operator.run(env, runner=runner)
        self.assertEqual([c.args[0] for c in dispatch.call_args_list], [operator.BOOTSTRAP, operator.CUSTODY, operator.RELEASE])
        wait.assert_called_once_with("c"*32, runner=runner)
        self.assertEqual(result["status"], "verified")

    def test_bootstrap_blocks_when_source_unavailable_or_https_stays_unavailable(self):
        env = {"PROJECT": "pawn-action", "MODE": "apply"}
        for current, public in (("invalid", {"status": "observed", "http_status": 503}),
                                ("a"*40, {"status": "blocked", "reason": "https-unavailable"})):
            with self.subTest(current=current, public=public):
                with operator.journal.session("pawn-action") as state:
                    state.write({"version": 1, "project": "pawn-action", "phase": "bootstrap-unknown",
                                 "source_sha": "a"*40, "request_id": "c"*32})
                runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"), SimpleNamespace(stdout=current)])
                with patch.object(operator.os, "geteuid", return_value=1000), \
                     patch.object(operator.sys.stdin, "isatty", return_value=True), \
                     patch.object(operator, "wait_bootstrap"), \
                     patch.object(onboarding, "public_reachability", return_value=public), \
                     patch.object(operator, "reconcile_identity") as identity, \
                     patch.object(operator, "dispatch") as dispatch:
                    with self.assertRaises(onboarding.OnboardingError):
                        operator.run(env, runner=runner)
                    identity.assert_not_called()
                    dispatch.assert_not_called()
                with operator.journal.session("pawn-action") as state:
                    self.assertEqual(state.read()["phase"], "bootstrap-unknown")

    def test_bootstrap_adopts_advanced_source_before_identity(self):
        entry = {"version": 1, "project": "pawn-action", "phase": "bootstrap-unknown",
                 "source_sha": "a"*40, "request_id": "c"*32}
        with operator.journal.session("pawn-action") as state:
            state.write(entry)
            with patch.object(operator, "wait_bootstrap"), \
                 patch.object(onboarding, "public_reachability", return_value={"status": "observed", "http_status": 503}), \
                 patch.object(operator, "_start_custody", return_value={"status": "fixture"}) as identity:
                result = operator._continue_after_bootstrap("pawn-action", {}, state, entry,
                    root=onboarding.ROOT, runner=MagicMock(return_value=SimpleNamespace(stdout="b"*40)))
            self.assertEqual(result["status"], "fixture")
            self.assertEqual(state.read()["source_sha"], "b"*40)
            self.assertEqual(identity.call_args.args[3]["source_sha"], "b"*40)

    def test_bootstrap_source_admission_failure_stops_before_custody(self):
        entry = {"version": 1, "project": "pawn-action", "phase": "bootstrap-unknown",
                 "source_sha": "a"*40, "request_id": "c"*32}
        with operator.journal.session("pawn-action") as state:
            state.write(entry)
            with patch.object(operator, "wait_bootstrap"), \
                 patch.object(operator, "admit_source", side_effect=onboarding.OnboardingError("source unready")), \
                 patch.object(operator, "_start_custody") as custody:
                with self.assertRaisesRegex(onboarding.OnboardingError, "source unready"):
                    operator._continue_after_bootstrap("pawn-action", {}, state, entry,
                        root=onboarding.ROOT, runner=MagicMock(return_value=SimpleNamespace(stdout="b"*40)))
            custody.assert_not_called()
            self.assertEqual(state.read()["phase"], "bootstrap-unknown")

    def test_wait_rejects_duplicate_wrong_actor_failed_and_rerun_requests(self):
        row = self.correlated_row()
        for rows in ([row, self.correlated_row(id=456)],
                     [self.correlated_row(actor={"login": "other"})],
                     [self.correlated_row(run_attempt=2)],
                     [self.correlated_row(conclusion="failure")],
                     [self.correlated_row(head_branch="feature")]):
            runner = MagicMock(return_value=SimpleNamespace(stdout=json.dumps({"workflow_runs": rows})))
            with self.assertRaises(onboarding.OnboardingError):
                operator.wait_reconcile("c"*32, runner=runner)
            runner.assert_called_once()

    def test_wait_rejects_successful_workflow_with_skipped_release_or_terminal_step(self):
        for target in ("job", "step"):
            jobs = self.verified_jobs()
            if target == "job":
                jobs["jobs"][1]["conclusion"] = "skipped"
            else:
                jobs["jobs"][1]["steps"][-1]["conclusion"] = "skipped"
            runner = MagicMock(side_effect=[
                SimpleNamespace(stdout=json.dumps({"workflow_runs": [self.correlated_row()]})),
                SimpleNamespace(stdout=json.dumps(jobs))])
            with self.assertRaises(onboarding.OnboardingError):
                operator.wait_reconcile("c"*32, runner=runner)
            self.assertEqual(runner.call_count, 2)

    def test_wait_discovery_and_completion_deadlines_never_dispatch(self):
        for rows in ([], [self.correlated_row(status="queued", conclusion=None)]):
            runner = MagicMock(return_value=SimpleNamespace(stdout=json.dumps({"workflow_runs": rows})))
            with self.assertRaises(onboarding.OnboardingError):
                operator.wait_reconcile("c"*32, runner=runner,
                                        clock=MagicMock(side_effect=[0, 0, 1]) if rows else MagicMock(side_effect=[0, 1]),
                                        discovery_seconds=0, completion_seconds=0)
            runner.assert_called_once()

    def failed_binding_jobs(self):
        names = {
            "Admit exact source main and download its authenticated CI ZIP": "success",
            "Classify live release and derive confirmation from admitted artifact": "success",
            "Verify live Identity and build protected Worker before any release write": "success",
            "Verify dedicated R2 bucket privacy": "success",
            "Upload only exact private immutable objects and verify SHA256 readback": "success",
            "Verify all private release bytes and bind only Pawn Action staging": "failure",
            "Deploy only the protected Worker, never Godot assets": "skipped",
            "Audit live canonical HTTPS, login shell and immutable aliases": "skipped",
            "Record verified reconciliation outcome": "skipped",
        }
        return {"jobs": [
            {"name": "contracts", "status": "completed", "conclusion": "success"},
            {"name": "release", "status": "completed", "conclusion": "failure",
             "steps": [{"name": n, "status": "completed", "conclusion": c} for n, c in names.items()]}]}

    def test_recover_requires_exact_terminal_predeploy_failure(self):
        row = self.correlated_row(conclusion="failure")
        jobs = self.failed_binding_jobs()
        with patch.object(operator, "github_json", side_effect=[{"workflow_runs": [row]}, row, jobs]):
            self.assertTrue(operator.failed_pilot_before_deploy("c"*32, runner=MagicMock()).endswith("/123"))
        for bad in (self.correlated_row(conclusion="success"), self.correlated_row(status="in_progress"),
                    self.correlated_row(conclusion="failure", run_attempt=2)):
            with patch.object(operator, "github_json", return_value={"workflow_runs": [bad]}):
                with self.assertRaises(onboarding.OnboardingError):
                    operator.failed_pilot_before_deploy("c"*32, runner=MagicMock())
        for conclusion in ("success", "failure", None):
            bad_jobs = self.failed_binding_jobs()
            step = next(s for s in bad_jobs["jobs"][1]["steps"] if s["name"].startswith("Deploy only"))
            step["conclusion"] = conclusion
            with patch.object(operator, "github_json", side_effect=[{"workflow_runs": [row]}, row, bad_jobs]):
                with self.assertRaises(onboarding.OnboardingError):
                    operator.failed_pilot_before_deploy("c"*32, runner=MagicMock())

    def test_recover_replaces_journal_only_for_explicit_failed_request(self):
        pending = {"version": 1, "project": "pawn-action", "phase": "release-unknown",
                   "request_id": "c"*32, "source_sha": "a"*40}
        with operator.journal.session("pawn-action") as state:
            state.write(pending)
        env = {"PROJECT": "pawn-action", "MODE": "recover", "REQUEST_ID": "c"*32}
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                       SimpleNamespace(stdout="a"*40)])
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator, "failed_pilot_before_deploy", return_value="https://example.invalid/123") as failed, \
             patch.object(onboarding, "public_reachability", return_value={"status": "observed", "http_status": 503}), \
             patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="d"*32)), \
             patch.object(operator, "dispatch", side_effect=TimeoutError()) as dispatch, \
             patch.object(operator, "reconcile_identity") as identity:
            with self.assertRaises(onboarding.OnboardingError):
                operator.run({**env, "REQUEST_ID": "b"*32}, runner=runner)
            failed.assert_not_called()
            self.assertEqual(operator.journal.observe("pawn-action"), pending)
            with self.assertRaises(TimeoutError):
                operator.run(env, runner=runner)
            failed.assert_called_once_with("c"*32, runner=runner)
            dispatch.assert_called_once_with(operator.RELEASE,
                {"operation": "reconcile", "source_sha": "a"*40, "request_id": "d"*32}, runner=runner)
            identity.assert_not_called()
        self.assertEqual(operator.journal.observe("pawn-action"), {**pending, "request_id": "d"*32})

    def test_resume_observes_same_request_without_repeating_writes(self):
        runner = MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin\n"))
        evidence = {"run_id": 123, "run_url": "https://example.invalid/run/123",
                    "deployment": "verified-protected-release"}
        with patch.object(operator, "wait_reconcile", return_value=evidence) as wait, \
             patch.object(operator, "dispatch") as dispatch, \
             patch.object(operator, "reconcile_identity") as identity, \
             patch.object(onboarding, "public_reachability", return_value={"status": "observed", "http_status": 401}):
            result = operator.run({"PROJECT": "pawn-action", "MODE": "resume", "REQUEST_ID": "c"*32}, runner=runner)
        wait.assert_called_once_with("c"*32, runner=runner)
        dispatch.assert_not_called()
        identity.assert_not_called()
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["historical_run"], "verified-protected-release")
        self.assertEqual(result["deployment"], "current-release-not-verified")
        self.assertEqual(result["authenticated_gameplay"], "not-verified")

    def test_resume_refuses_wrong_account_or_invalid_request_before_observation(self):
        with patch.object(operator, "wait_reconcile") as wait:
            for env, login in (({"PROJECT": "pawn-action", "MODE": "resume", "REQUEST_ID": "bad"}, "evilsysadmin"),
                               ({"PROJECT": "pawn-action", "MODE": "resume", "REQUEST_ID": "c"*32}, "nullforgeops"),
                               ({"PROJECT": "pawn-action", "MODE": "apply", "REQUEST_ID": "c"*32}, "evilsysadmin"),
                               ({"PROJECT": "tactical-shadowops", "MODE": "resume", "REQUEST_ID": "c"*32}, "evilsysadmin")):
                with self.assertRaises(onboarding.OnboardingError):
                    operator.run(env, runner=MagicMock(return_value=SimpleNamespace(stdout=login)))
            wait.assert_not_called()

    def test_resume_reports_unreachable_public_endpoint_as_blocked(self):
        with patch.object(operator, "wait_reconcile", return_value={"deployment": "verified-protected-release"}), \
             patch.object(onboarding, "public_reachability", return_value={"status": "blocked"}):
            result = operator.run({"PROJECT": "pawn-action", "MODE": "resume", "REQUEST_ID": "c"*32},
                                  runner=MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin")))
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["historical_run"], "verified-protected-release")

    def test_apply_recovers_uncertain_dispatch_without_repeating_operations(self):
        env = {"PROJECT": "pawn-action", "MODE": "apply"}
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                        SimpleNamespace(stdout="a"*40), SimpleNamespace(stdout="a"*40)])
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(onboarding, "public_reachability", return_value={"status": "observed", "http_status": 503}), \
             patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="c"*32)), \
             patch.object(operator, "reconcile_identity") as identity, \
             patch.object(operator, "wait_custody"), \
             patch.object(operator, "dispatch", side_effect=[None, TimeoutError()]) as dispatch:
            with self.assertRaises(TimeoutError):
                operator.run(env, runner=runner)
            identity.assert_called_once()
            self.assertEqual(dispatch.call_count, 2)
            with patch.object(operator, "resume_pilot", return_value={"status": "observed", "deployment": "current-release-not-verified"}) as resume:
                result = operator.run(env, runner=runner)
            resume.assert_called_once_with("pawn-action", "c"*32, root=onboarding.ROOT, runner=runner)
            self.assertEqual(result["status"], "observed")
            identity.assert_called_once()
            self.assertEqual(dispatch.call_count, 2)
        with operator.journal.session("pawn-action") as state:
            self.assertIsNone(state.read())

    def test_apply_unknown_identity_blocks_when_readonly_verification_fails(self):
        env = {"PROJECT": "pawn-action", "MODE": "apply"}
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                        SimpleNamespace(stdout="a"*40),
                                        SimpleNamespace(stdout="evilsysadmin")])
        def unknown(*args, **kwargs):
            if kwargs.get("verify_only"):
                raise onboarding.OnboardingError("verification blocked")
            kwargs["before_execute"]()
            raise TimeoutError
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(onboarding, "public_reachability", return_value={"status": "observed", "http_status": 503}), \
             patch.object(operator, "reconcile_identity", side_effect=unknown) as identity, \
             patch.object(operator, "wait_custody"), \
             patch.object(operator, "dispatch") as dispatch:
            with self.assertRaises(TimeoutError):
                operator.run(env, runner=runner)
            with self.assertRaisesRegex(onboarding.OnboardingError, "verification blocked"):
                operator.run(env, runner=runner)
            self.assertEqual(identity.call_count, 2)
            self.assertTrue(identity.call_args.kwargs["verify_only"])
            dispatch.assert_called_once()
            self.assertEqual(dispatch.call_args.args[0], operator.CUSTODY)

    def test_apply_recovers_verified_identity_without_repeating_activation(self):
        env = {"PROJECT": "pawn-action", "MODE": "apply"}
        entry = {"version": 1, "project": "pawn-action", "phase": "identity-unknown",
                 "source_sha": "a"*40, "request_id": "c"*32}
        with operator.journal.session("pawn-action") as state:
            state.write(entry)
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                       SimpleNamespace(stdout="a"*40)])
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator, "reconcile_identity") as identity, \
             patch.object(operator, "dispatch") as dispatch, \
             patch.object(operator, "wait_reconcile", return_value={"deployment": "verified-protected-release"}), \
             patch.object(onboarding, "public_reachability", return_value={"status": "observed", "http_status": 401}):
            result = operator.run(env, runner=runner)
        self.assertTrue(identity.call_args.kwargs["verify_only"])
        self.assertEqual(dispatch.call_args.args[1], {"operation": "reconcile", "source_sha": "a"*40, "request_id": "c"*32})
        self.assertEqual(result["status"], "verified")
        with operator.journal.session("pawn-action") as state:
            self.assertIsNone(state.read())

    def test_apply_refreshes_advanced_source_and_recovers_without_reactivating_identity(self):
        env = {"PROJECT": "pawn-action", "MODE": "apply"}
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
            SimpleNamespace(stdout="a"*40), SimpleNamespace(stdout="b"*40),
            SimpleNamespace(stdout="evilsysadmin"), SimpleNamespace(stdout="b"*40)])
        def identity(*args, **kwargs):
            if not kwargs.get("verify_only"):
                kwargs["before_execute"]()
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator.uuid, "uuid4", return_value=SimpleNamespace(hex="c"*32)), \
             patch.object(operator, "admit_source", side_effect=[None, onboarding.OnboardingError("new source CI pending"), None]), \
             patch.object(onboarding, "public_reachability", return_value={"status": "observed", "http_status": 401}), \
             patch.object(operator, "reconcile_identity", side_effect=identity) as identity_call, \
             patch.object(operator, "wait_custody"), \
             patch.object(operator, "wait_reconcile", return_value={"deployment": "verified-protected-release"}), \
             patch.object(operator, "dispatch") as dispatch:
            with self.assertRaisesRegex(onboarding.OnboardingError, "new source CI pending"):
                operator.run(env, runner=runner)
            self.assertEqual(dispatch.call_count, 1)
            with operator.journal.session("pawn-action") as state:
                pending = state.read()
            self.assertEqual((pending["phase"], pending["source_sha"]), ("identity-unknown", "a"*40))
            result = operator.run(env, runner=runner)
        self.assertEqual(identity_call.call_count, 2)
        self.assertTrue(identity_call.call_args.kwargs["verify_only"])
        self.assertEqual(dispatch.call_count, 2)
        self.assertEqual(dispatch.call_args.args[1]["source_sha"], "b"*40)
        self.assertEqual(result["source_sha"], "b"*40)

    def test_identity_preflight_failure_does_not_create_uncertain_journal(self):
        env = {"PROJECT": "pawn-action", "MODE": "apply"}
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                        SimpleNamespace(stdout="a"*40)])
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(onboarding, "public_reachability", return_value={"status": "observed", "http_status": 503}), \
             patch.object(operator, "dispatch"), patch.object(operator, "wait_custody"), \
             patch.object(operator, "reconcile_identity", side_effect=onboarding.OnboardingError("preflight")):
            with self.assertRaisesRegex(onboarding.OnboardingError, "preflight"):
                operator.run(env, runner=runner)
        with operator.journal.session("pawn-action") as state:
            self.assertEqual(state.read()["phase"], "custody-unknown")

    def test_journal_rejects_concurrent_and_corrupt_state(self):
        with operator.journal.session("pawn-action") as state:
            with self.assertRaisesRegex(ValueError, "already running"):
                with operator.journal.session("pawn-action"):
                    pass
            path = operator.journal.state_directory() / "pawn-action.json"
            path.write_text("{bad json")
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "Invalid onboarding journal"):
                state.read()

    def test_domain_journal_requires_exact_source_sha(self):
        entry = {"version": 3, "project": "example-game", "phase": "domain-ready",
                 "source_sha": "a"*40, "infra_sha": "b"*40, "request_id": "c"*32,
                 "holding_sha": "d"*40, "holding_request_id": "e"*32}
        with operator.journal.session("example-game") as state:
            state.write(entry)
            self.assertEqual(state.read(), entry)
            for invalid in ("", "not-a-sha", None, 123):
                with self.subTest(invalid=invalid):
                    state.write({**entry, "source_sha": invalid})
                    with self.assertRaisesRegex(ValueError, "Invalid onboarding journal"):
                        state.read()

    def test_journal_refuses_symlink_or_insecure_permissions(self):
        directory = operator.journal.state_directory()
        directory.mkdir(mode=0o700)
        path = directory / "pawn-action.json"
        path.symlink_to(directory / "missing")
        with operator.journal.session("pawn-action") as state:
            with self.assertRaises(OSError):
                state.read()
        path.unlink()
        path.write_text("{}")
        path.chmod(0o644)
        with operator.journal.session("pawn-action") as state:
            with self.assertRaisesRegex(ValueError, "Unsafe onboarding journal file"):
                state.read()

    def test_apply_pilot_blocks_before_release_if_identity_or_dns_fails(self):
        env = {"PROJECT": "pawn-action", "MODE": "apply"}
        for public in ({"status": "blocked"}, {"status": "observed", "http_status": 503}):
            runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin\n"),
                                            SimpleNamespace(stdout="a"*40+"\n")])
            with patch.object(operator.os, "geteuid", return_value=1000), \
                 patch.object(operator.sys.stdin, "isatty", return_value=True), \
                 patch.object(onboarding, "public_reachability", return_value=public), \
                 patch.object(operator, "reconcile_identity", side_effect=onboarding.OnboardingError("fixture")) as identity, \
                 patch.object(operator, "wait_custody"), \
                 patch.object(operator, "dispatch") as release:
                with self.assertRaises(onboarding.OnboardingError):
                    operator.run(env, runner=runner)
                self.assertEqual(release.call_count, int(public["status"] == "observed"))
                self.assertEqual(identity.call_count, int(public["status"] == "observed"))

    def test_operator_explicit_dns_dispatch_and_account_boundary(self):
        env = {"PROJECT": "pawn-action", "MODE": "dns",
               "CONFIRM": "staging.pawnaction.shadowops.dpdns.org"}
        runner = MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin\n"))
        result = operator.run(env, runner=runner)
        self.assertEqual(result["status"], "dispatch-submitted")
        self.assertEqual(result["game_ready"], "not-verified")
        self.assertEqual(runner.call_args.args[0],
                         ["gh", "workflow", "run", operator.DNS, "--ref", "main",
                          "--repo", operator.REPO, "-f", "action=attach",
                          "-f", "confirm=staging.pawnaction.shadowops.dpdns.org"])
        for bad in ({**env, "CONFIRM": ""}, {**env, "PROJECT": "tactical-shadowops"},
                    {**env, "CI": "true"}, {**env, "MODE": "apply"}):
            runner.reset_mock()
            with self.assertRaises(onboarding.OnboardingError):
                operator.run(bad, runner=runner)
            runner.assert_not_called()
        runner.return_value = SimpleNamespace(stdout="other-account")
        with self.assertRaises(onboarding.OnboardingError):
            operator.run(env, runner=runner)
        self.assertEqual(runner.call_count, 1)

    def test_operator_private_release_exact_input_and_scope(self):
        sha = "a" * 40
        receipt = "pawn-action/releases/" + "b" * 16
        self.assertEqual(operator.workflow("pawn-action", "identity-check"),
                         (operator.IDENTITY, {}))
        self.assertEqual(operator.workflow("pawn-action", "release-prepare", source_sha=sha),
                         (operator.RELEASE, {"operation": "prepare", "source_sha": sha}))
        for mode, operation in (("release-activate", "activate"), ("release-audit", "audit")):
            self.assertEqual(operator.workflow("pawn-action", mode, receipt, source_sha=sha),
                             (operator.RELEASE, {"operation": operation, "source_sha": sha,
                                                 "confirm_release": receipt}))
        for project, mode, confirm, source in (
                ("pawn-action", "release-activate", "", sha),
                ("pawn-action", "release-activate", "foreign/releases/" + "b"*16, sha),
                ("pawn-action", "release-prepare", "", "main"),
                ("pawn-action", "release-prepare", receipt, sha),
                ("pawn-action", "identity-check", "", sha),
                ("tactical-shadowops", "release-prepare", "", sha)):
            with self.subTest(mode=mode, project=project), self.assertRaises(onboarding.OnboardingError):
                operator.workflow(project, mode, confirm, source_sha=source)

    def test_release_activation_dispatch_does_not_claim_deployment(self):
        runner = MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin\n"))
        env = {"PROJECT": "pawn-action", "MODE": "release-activate",
               "SOURCE_SHA": "a"*40, "CONFIRM": "pawn-action/releases/"+"b"*16}
        result = operator.run(env, runner=runner)
        self.assertEqual(result["deployment"], "not-verified")
        self.assertEqual(result["game_ready"], "not-verified")
        self.assertEqual(runner.call_args.args[0],
                         ["gh", "workflow", "run", operator.RELEASE, "--ref", "main",
                          "--repo", operator.REPO, "-f", "operation=activate",
                          "-f", "source_sha="+"a"*40, "-f", "confirm_release="+env["CONFIRM"]])
        runner.reset_mock()
        with self.assertRaises(onboarding.OnboardingError):
            operator.run({**env, "GITHUB_ACTIONS": "true"}, runner=runner)
        runner.assert_not_called()

    def test_operator_common_inspection_and_locked_audit(self):
        self.assertEqual(operator.workflow("tactical-shadowops", "inspect"),
                         (operator.COMMON, {"project": "tactical-shadowops", "mode": "inspect"}))
        self.assertEqual(operator.workflow("pawn-action", "dns-audit"),
                         (operator.DNS, {"action": "audit"}))
        with self.assertRaises(onboarding.OnboardingError):
            operator.workflow("unknown", "inspect")

    def test_pawn_action_registered_without_generic_publish_authority(self):
        item = onboarding.catalog()["pawn-action"]
        self.assertEqual(item["frontend"]["hostname"], "staging.pawnaction.shadowops.dpdns.org")
        self.assertNotIn("release", item)
        self.assertNotIn("pawn-action", onboarding.release_catalog())
        phases = {p["id"]: p["status"] for p in onboarding.plan("pawn-action")["phases"]}
        self.assertEqual(phases["publish-frontend"], "blocked-specialized-delivery")
        with self.assertRaises(onboarding.OnboardingError):
            onboarding.pages_provision_plan("pawn-action", client=MagicMock())

    def locked_only(self):
        """Black Protocol's shape before its release profile: domain phases only."""
        item = deepcopy(onboarding.catalog()["shadowops-black-protocol"])
        item.pop("release")
        item["staging_domain"] = onboarding.LOCKED_DOMAIN
        return item

    def test_black_protocol_private_r2_profile_without_publication_authority(self):
        import project_identity_worker as identity_worker
        import project_registered_pages_provision as provision
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        item = onboarding.catalog()["shadowops-black-protocol"]
        host = "staging.blackprotocol.shadowops.dpdns.org"
        self.assertEqual(item["frontend"], {"provider": "cloudflare-pages",
                                            "project": "blackprotocol-staging", "hostname": host})
        self.assertEqual(item["identity"], {"audience": "blackprotocol"})
        self.assertEqual(item["release"], {"profile": "private-r2-godot-v1", "max_zip": 32 * 1024 * 1024})
        self.assertNotIn("staging_domain", item)
        self.assertTrue(onboarding.locked_domain_eligible(item))
        policy = onboarding.release_policy("shadowops-black-protocol")
        self.assertEqual((policy.repository, policy.workflow, policy.event, policy.artifact_prefix),
                         ("evilsysadmin/shadowops-black-protocol", "web-export.yml",
                          "push", "blackprotocol-staging-"))
        self.assertIn("shadowops-black-protocol", onboarding.release_catalog())
        report = onboarding.plan("shadowops-black-protocol")
        phases = {p["id"]: p["status"] for p in report["phases"]}
        self.assertEqual(phases["publish-frontend"], "blocked-specialized-delivery")
        self.assertEqual(provision._locked_target("shadowops-black-protocol", onboarding.ROOT),
                         ("blackprotocol-staging", host))
        with self.assertRaises(provision.ProvisionError):
            provision._target("shadowops-black-protocol", onboarding.ROOT)
        with self.assertRaises(provision.ProvisionError):
            provision._locked_target("pawn-action", onboarding.ROOT)
        with self.assertRaises(provision.ProvisionError):
            provision._locked_target("tactical-shadowops", onboarding.ROOT)
        with self.assertRaises(onboarding.OnboardingError):
            identity_worker.render(deepcopy(item), identity)
        for bad in ({"profile": "private-r2-godot-v2", "max_zip": 1024},
                    {"profile": "private-r2-godot-v1", "max_zip": 50 * 1024 * 1024 + 1}):
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.validate(dict(deepcopy(item), release=bad), identity)
        commands = operator.run({"PROJECT": "shadowops-black-protocol", "MODE": "plan"})
        self.assertFalse(commands["publication_authorized"])
        self.assertEqual(commands["operator_commands"]["apply"],
                         "make onboard-game PROJECT=shadowops-black-protocol MODE=apply")

    def test_tactics_independent_locked_domain_without_publication_authority(self):
        import project_identity_worker as identity_worker
        import project_registered_pages_provision as provision
        project = "tactics-of-matthias"
        item = onboarding.catalog()[project]
        self.assertEqual(item["source"], {"repository": "evilsysadmin/tactics-of-matthias",
                                          "access": "public", "read_secret": None})
        self.assertEqual(item["identity"], {"audience": "tactics"})
        self.assertEqual(item["staging_domain"], onboarding.LOCKED_DOMAIN)
        self.assertEqual(item["release"], {"profile": "private-r2-vite-v1", "max_zip": 16777216})
        self.assertIn(project, onboarding.release_catalog())
        self.assertNotIn(project, onboarding.fleet_release_catalog())
        self.assertEqual(provision._locked_target(project, onboarding.ROOT),
                         ("tactics-staging", "staging.tactics.shadowops.dpdns.org"))
        with self.assertRaises(provision.ProvisionError):
            provision._target(project, onboarding.ROOT)
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        with self.assertRaises(onboarding.OnboardingError):
            identity_worker.render(deepcopy(item), identity)
        plan = operator.run({"PROJECT": project, "MODE": "plan"})
        self.assertFalse(plan["publication_authorized"])
        self.assertEqual({p["id"]: p["status"] for p in plan["phases"]}["publish-frontend"],
                         "blocked-specialized-delivery")
        self.assertEqual(plan["deferred"]["persistence"]["database"], "shadowops_tactics_staging")
        self.assertEqual(plan["deferred"]["backend"]["rollout"], "deferred")
        self.assertEqual(plan["required_project_credentials"],
                         {"onboarding": onboarding.SHARED_ONBOARDING_SECRET})
        for phase in ("create", "deploy", "provision"):
            self.assertEqual(onboarding.onboarding_credential_name(project, phase),
                             onboarding.SHARED_ONBOARDING_SECRET)

    def test_locked_domain_profile_is_exact_and_exclusive_with_release(self):
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        item = self.locked_only()
        onboarding.validate(deepcopy(item), identity)
        self.assertTrue(onboarding.locked_domain_eligible(item))
        phases = {p["id"]: p["status"] for p in onboarding._plan("shadowops-black-protocol", item)["phases"]}
        self.assertEqual(phases["publish-frontend"], "blocked-specialized-delivery")
        for value in ("locked-holding-v2", "", None, True):
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.validate(dict(deepcopy(item), staging_domain=value), identity)
        for profile in ("protected-web-v1", "private-r2-godot-v1"):
            both = dict(deepcopy(item), release={"profile": profile, "max_zip": 1024})
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.validate(both, identity)

    def test_black_protocol_verify_observes_main_without_claiming_admission(self):
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                       SimpleNamespace(stdout="a" * 40 + "\n")])
        env = {"PROJECT": "shadowops-black-protocol", "MODE": "verify"}
        with patch.object(operator, "registered_source") as admitted, \
             patch.object(operator.holding, "probe") as probe, \
             patch.object(operator, "dispatch") as dispatch:
            result = operator.run(env, runner=runner)
        admitted.assert_not_called()
        dispatch.assert_not_called()
        self.assertEqual(runner.call_args_list[1].args[0],
            ["gh", "api", "--hostname", "github.com",
             "repos/evilsysadmin/shadowops-black-protocol/commits/main", "--jq", ".sha"])
        self.assertEqual({call.args[0] for call in probe.call_args_list},
                         {"staging.blackprotocol.shadowops.dpdns.org"})
        self.assertEqual(result["source_sha"], "a" * 40)
        self.assertEqual(result["source"], "main-observed-not-admitted")
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["deployment"], "not-verified")
        self.assertFalse(operator.journal.state_directory().exists())

    def test_locked_source_refuses_pages_published_profile_and_bad_sha(self):
        item = onboarding.catalog()["shadowops-black-protocol"]
        main = SimpleNamespace(stdout="a" * 40 + "\n")
        self.assertEqual(operator.locked_source(item, runner=MagicMock(return_value=main)), "a" * 40)
        self.assertEqual(operator.locked_source(self.locked_only(), runner=MagicMock(return_value=main)),
                         "a" * 40)
        with self.assertRaises(onboarding.OnboardingError):
            operator.locked_source(dict(item, release={"profile": "protected-web-v1", "max_zip": 1024}),
                                   runner=MagicMock())
        with self.assertRaises(onboarding.OnboardingError):
            operator.locked_source(item, runner=MagicMock(return_value=SimpleNamespace(stdout="main")))
    def test_public_dns_https_distinguishes_transport_from_game_readiness(self):
        host = "staging.pawnaction.shadowops.dpdns.org"
        resolve = MagicMock(return_value=[("fixture",)])
        reader = MagicMock(return_value=(503, b""))
        result = onboarding.public_reachability("pawn-action", resolve=resolve, reader=reader)
        resolve.assert_called_once_with(host, 443, type=onboarding.socket.SOCK_STREAM)
        reader.assert_called_once_with("https://" + host + "/", body=False)
        self.assertEqual(result["dns"], "resolved")
        self.assertEqual(result["http_status"], 503)
        self.assertEqual(result["deployment"], "not-verified")
        self.assertEqual(result["authenticated_access"], "not-verified")
        reader.reset_mock()
        resolve.side_effect = OSError()
        self.assertEqual(onboarding.public_reachability("pawn-action", resolve=resolve, reader=reader)["reason"], "dns-unavailable")
        reader.assert_not_called()
        resolve.side_effect = None
        reader.side_effect = onboarding.protection.ProtectionError("fixture")
        self.assertEqual(onboarding.public_reachability("pawn-action", resolve=resolve, reader=reader)["reason"], "https-unavailable")

    def test_scaffold_generates_valid_reviewable_third_project_without_writes(self):
        with patch.object(onboarding.pages, "CloudflareClient") as cloud, \
             patch.object(onboarding.releases, "GithubEvidenceReader") as github:
            proposal = onboarding.scaffold("example-game")
            self.assertEqual(proposal, onboarding.scaffold("example-game"))
            self.assertEqual(proposal["mode"], "scaffold-only")
            self.assertEqual(proposal["descriptor_path"], "config/projects/example-game.json")
            descriptor = proposal["descriptor"]
            self.assertEqual(descriptor["source"]["repository"], "evilsysadmin/example-game")
            self.assertEqual(descriptor["source"]["read_secret"], "EXAMPLE_GAME_SOURCE_READ_TOKEN")
            self.assertEqual(descriptor["frontend"]["hostname"], "staging.example-game.shadowops.dpdns.org")
            self.assertIsNone(descriptor["backend"])
            self.assertIsNone(descriptor["persistence"])
            self.assertFalse(proposal["publication_authorized"])
            self.assertEqual(proposal["deployment"], "not-executed")
            identity = deepcopy(self.identity)
            identity["environments"]["staging"]["consumers"].append(
                proposal["identity_proposal"]["consumer"])
            self.assertEqual(onboarding.validate(descriptor, identity), descriptor)
            policy = onboarding._release_policy(descriptor)
            self.assertEqual(proposal["source_contract"]["artifact_prefix"], policy.artifact_prefix)
            self.assertIn("review-protected-package-and-worker-adapter", proposal["remaining"])
            cloud.assert_not_called()
            github.assert_not_called()

    def test_locked_scaffold_and_credential_plan_never_authorize_publication(self):
        runner = MagicMock()
        proposal = operator.run({"PROJECT": "example-game", "MODE": "scaffold",
                                 "PROFILE": "locked-holding-v1", "HOST_SLUG": "example",
                                 "SOURCE_ACCESS": "public"}, runner=runner)
        descriptor = proposal["descriptor"]
        self.assertEqual(descriptor["staging_domain"], onboarding.LOCKED_DOMAIN)
        self.assertNotIn("release", descriptor)
        self.assertEqual(descriptor["frontend"]["hostname"], "staging.example.shadowops.dpdns.org")
        self.assertEqual(descriptor["identity"], {"audience": "example"})
        self.assertEqual(proposal["source_contract"]["admission"], "main-observed-not-admitted")
        self.assertEqual(proposal["persistence_proposal"],
                         {"path": "config/identity/a1-persistence-registry.json",
                          "audience": "example", "entry": {"mode": "unclassified"}})
        self.assertFalse(proposal["publication_authorized"])
        self.assertEqual(proposal["credential_profile"], "shared-onboarding-v1")
        self.assertNotIn("required_project_credentials", proposal)
        self.assertEqual(proposal["operator_commands"]["credentials"],
                         "make onboard-game PROJECT=example-game MODE=credentials")
        runner.assert_not_called()
        for host in ("tactical", "blackprotocol", "../other", "x"*46):
            with self.subTest(host=host), self.assertRaises(onboarding.OnboardingError):
                onboarding.scaffold("example-game", profile=onboarding.LOCKED_DOMAIN, host_slug=host)
        with self.assertRaises(onboarding.OnboardingError):
            onboarding.scaffold("example-game", profile="invented")

    def test_locked_projects_use_only_common_onboarding_secret(self):
        root = self.registered_root()
        path = root / "config/projects/example-game.json"
        descriptor = json.loads(path.read_text())
        self.assertEqual(onboarding.onboarding_credential_name("example-game", "deploy", root=root),
                         "SHADOWOPS_EXAMPLE_GAME_PAGES_DEPLOY_TOKEN")
        descriptor.pop("release")
        descriptor["staging_domain"] = onboarding.LOCKED_DOMAIN
        path.write_text(json.dumps(descriptor))
        for phase in ("create", "deploy", "provision"):
            self.assertEqual(onboarding.onboarding_credential_name("example-game", phase, root=root),
                             onboarding.SHARED_ONBOARDING_SECRET)
        for project, phase in (("bad-game", "deploy"), ("example-game", "publish")):
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.onboarding_credential_name(project, phase, root=root)
        runner = MagicMock(side_effect=[SimpleNamespace(stdout="evilsysadmin"),
                                       SimpleNamespace(returncode=1, stderr="HTTP 404")])
        with patch.object(operator, "dispatch") as dispatch:
            report = operator.run({"PROJECT": "example-game", "MODE": "credentials"}, root=root, runner=runner)
        self.assertEqual(report["missing"], [onboarding.SHARED_ONBOARDING_SECRET])
        self.assertEqual(runner.call_count, 2)
        self.assertIn("/environments/staging/secrets/" + onboarding.SHARED_ONBOARDING_SECRET,
                      runner.call_args.args[0][-1])
        dispatch.assert_not_called()
        runner.reset_mock(side_effect=True)
        runner.return_value = SimpleNamespace(stdout="evilsysadmin")
        with patch.object(operator.os, "geteuid", return_value=1000), \
             patch.object(operator.sys.stdin, "isatty", return_value=True), \
             patch.object(operator, "credential_present", return_value=False) as metadata, \
             patch.object(operator, "dispatch") as dispatch:
            blocked = operator.run({"PROJECT": "example-game", "MODE": "apply"}, root=root, runner=runner)
        self.assertEqual(blocked["reason"], "shared-onboarding-credential-not-provisioned")
        metadata.assert_called_once_with(onboarding.SHARED_ONBOARDING_SECRET, runner=runner)
        dispatch.assert_not_called()
        with operator.journal.session("example-game") as state:
            self.assertIsNone(state.read())

    def test_registered_credentials_reports_both_names_without_mutation(self):
        root = self.registered_root()
        runner = MagicMock(return_value=SimpleNamespace(stdout="evilsysadmin"))
        with patch.object(operator, "project_credential_present", side_effect=[True, False]) as check, \
             patch.object(operator, "dispatch") as dispatch:
            report = operator.run({"PROJECT": "example-game", "MODE": "credentials"}, root=root, runner=runner)
        self.assertEqual(report["credentials"]["deploy"],
                         {"name": "SHADOWOPS_EXAMPLE_GAME_PAGES_DEPLOY_TOKEN", "present": True})
        self.assertEqual(report["missing"], ["SHADOWOPS_EXAMPLE_GAME_PAGES_PROVISION_TOKEN"])
        self.assertEqual(report["permission_scopes"], "not-verified")
        self.assertFalse(report["publication_authorized"])
        self.assertEqual(report["next_command"], "make onboard-game PROJECT=example-game MODE=apply")
        self.assertEqual([call.args[:2] for call in check.call_args_list],
                         [("example-game", "DEPLOY"), ("example-game", "PROVISION")])
        dispatch.assert_not_called()
        self.assertFalse(operator.journal.state_directory().exists())
        runner.return_value = SimpleNamespace(stdout="wrong-account")
        with patch.object(operator, "project_credential_present") as check:
            with self.assertRaises(onboarding.OnboardingError):
                operator.run({"PROJECT": "example-game", "MODE": "credentials"}, root=root, runner=runner)
        check.assert_not_called()

    def test_scaffold_only_outputs_reference_names_not_secret_values(self):
        with patch.dict(operator.os.environ, {
            "EXAMPLE_GAME_SOURCE_READ_TOKEN": "synthetic-sensitive-value",
            onboarding.SHARED_ONBOARDING_SECRET: "synthetic-onboarding-value",
        }), patch.object(sys, "argv", ["project_onboarding.py", "example-game",
                                       "--scaffold", "--profile", "locked-holding-v1"]), redirect_stdout(StringIO()) as out:
            self.assertEqual(onboarding.main(), 0)
        printed = out.getvalue()
        self.assertNotIn("synthetic-sensitive-value", printed)
        self.assertNotIn("synthetic-onboarding-value", printed)
        self.assertEqual(json.loads(printed)["descriptor"]["source"]["read_secret"],
                         "EXAMPLE_GAME_SOURCE_READ_TOKEN")

    def test_scaffold_public_cli_and_existing_registration_rejection(self):
        with patch.object(sys, "argv", ["project_onboarding.py", "example-game",
                                       "--scaffold", "--source-access", "public"]), redirect_stdout(StringIO()) as out:
            self.assertEqual(onboarding.main(), 0)
            result = json.loads(out.getvalue())
        self.assertEqual(result["descriptor"]["source"]["access"], "public")
        self.assertIsNone(result["descriptor"]["source"]["read_secret"])
        for name in ("tactical-shadowops", "matthias-bridge-squad", "../example",
                     "Example", "a"*46):
            with self.subTest(name=name), self.assertRaises(onboarding.OnboardingError):
                onboarding.scaffold(name)

    def test_scaffold_rejects_existing_identity_and_release_namespace(self):
        identity = deepcopy(self.identity)
        identity["environments"]["staging"]["consumers"].append(
            {"audience": "example-game", "origin": "https://staging.example-game.shadowops.dpdns.org",
             "status": "explicit-opt-in-required-not-activated"})
        with patch.object(onboarding, "catalog", return_value={}), \
             patch.object(onboarding, "_release_catalog", return_value={}), \
             patch.object(onboarding, "load_json", return_value=identity):
            with self.assertRaisesRegex(onboarding.OnboardingError, "Identity registration"):
                onboarding.scaffold("example-game")
        foreign = onboarding.releases.profile_policy("protected-web-v1",
            "evilsysadmin/another", "example-game-staging", 1000)
        with patch.object(onboarding, "catalog", return_value={}), \
             patch.object(onboarding, "_release_catalog", return_value={"another": (foreign, True)}), \
             patch.object(onboarding, "load_json", return_value=deepcopy(self.identity)):
            with self.assertRaisesRegex(onboarding.OnboardingError, "release namespace"):
                onboarding.scaffold("example-game")

    def test_pages_provision_plan_is_read_only_and_preserves_flags(self):
        client = MagicMock()
        client.account = "a"*32
        base = {"identity_gate": "not-verified", "deployment": "not-verified"}
        absent = dict(base, project="absent", domain="absent", dns="absent")
        present = dict(base, project="present", domain="present", dns="present")
        project = {"deployment_configs": {
            "production": {"fail_open": True, "compatibility_flags": ["nodejs_compat"]},
            "preview": {"fail_open": False, "compatibility_flags": ["global_fetch_strictly_public"]}}}
        for inventory, snapshot, status, actions in (
                (absent, None, "review-first-activation", ["create-dedicated-pages-project", "enforce-pages-policy"]),
                (dict(absent, project="present"), project, "blocked", []),
                (present, project, "review-policy-repair", ["enforce-pages-policy"])):
            with patch.object(onboarding.pages, "_inspect", return_value=(inventory, snapshot)) as inspect:
                result = onboarding.pages_provision_plan("tactical-shadowops", client=client)
                inspect.assert_called_once_with(client, project_name="tactical-staging",
                                                hostname="staging.tactical.shadowops.dpdns.org")
            self.assertEqual(result["status"], status)
            self.assertEqual(result["actions"], actions)
            self.assertFalse(result["publication_authorized"])
            self.assertFalse(result["mutation_authorized"])
            self.assertEqual(result["identity_activation"], "not-executed")
        self.assertIn("nodejs_compat", result["desired_deployment_configs"]["production"]["compatibility_flags"])
        project["deployment_configs"] = result["desired_deployment_configs"]
        with patch.object(onboarding.pages, "_inspect", return_value=(present, project)):
            self.assertEqual(onboarding.pages_provision_plan("tactical-shadowops", client=client)["status"], "converged")
            project["deployment_configs"]["preview"]["compatibility_flags"].append("global_fetch_private_origin")
            self.assertEqual(onboarding.pages_provision_plan("tactical-shadowops", client=client)["status"], "blocked")
        client.write.assert_not_called()
        with self.assertRaises(onboarding.OnboardingError):
            onboarding.pages_provision_plan("matthias-bridge-squad", client=client)

    def test_pages_provision_cli_requires_dedicated_inventory_read_token(self):
        import os
        args = ["project_onboarding.py", "tactical-shadowops", "--plan-pages-provision"]
        with patch.object(sys, "argv", args), \
             patch.dict(os.environ, {"CLOUDFLARE_ACCOUNT_ID": "a"*32,
                                     "CLOUDFLARE_API_TOKEN": "publisher-token"}, clear=True), \
             redirect_stderr(StringIO()), redirect_stdout(StringIO()) as out:
            self.assertEqual(onboarding.main(), 1)
            self.assertEqual(out.getvalue(), "")
        with patch.object(sys, "argv", args), \
             patch.dict(os.environ, {"CLOUDFLARE_ACCOUNT_ID": "a"*32,
                                     "CLOUDFLARE_API_TOKEN": "publisher-token",
                                     "CLOUDFLARE_INVENTORY_READ_TOKEN": "read-only-token"}, clear=True), \
             patch.object(onboarding.pages, "CloudflareClient") as factory, \
             patch.object(onboarding, "pages_provision_plan", return_value={"status": "converged"}), \
             redirect_stdout(StringIO()):
            self.assertEqual(onboarding.main(), 0)
            factory.assert_called_once_with({"CLOUDFLARE_ACCOUNT_ID": "a"*32,
                                             "CLOUDFLARE_API_TOKEN": "read-only-token"})

    def test_pilot_valid_and_plan_deterministic(self):
        original = deepcopy(self.item)
        self.assertEqual(onboarding.validate(self.item, self.identity), original)
        result = onboarding.plan("tactical-shadowops")
        self.assertEqual(result, onboarding.plan("tactical-shadowops"))
        self.assertEqual(result["live_state"], "unverified")
        self.assertEqual(result["mode"], "plan-only")
        self.assertEqual(result["deferred"]["persistence"]["database"], "shadowops_tactical_staging")
        seen = set()
        for phase in result["phases"]:
            self.assertLessEqual(set(phase["requires"]), seen)
            self.assertNotIn(phase["id"], seen)
            seen.add(phase["id"])
        self.assertNotIn("backend", seen)

    def test_fleet_plan_validates_all_descriptors_without_provider_calls(self):
        with patch.object(onboarding.pages, "CloudflareClient") as cloudflare, \
             patch.object(onboarding.releases, "GithubEvidenceReader") as github:
            report = onboarding.fleet_plan()
            self.assertEqual(report, onboarding.fleet_plan())
            self.assertEqual(report["mode"], "plan-only")
            self.assertEqual(report["live_state"], "unverified")
            self.assertEqual([x["project"] for x in report["projects"]],
                             sorted(onboarding.catalog()))
            for item in report["projects"]:
                self.assertEqual(item, onboarding.plan(item["project"]))
            self.assertEqual([x["project"] for x in report["source_only"]],
                             sorted(set(onboarding.release_catalog()) - set(onboarding.catalog())))
            for item in report["source_only"]:
                self.assertEqual(item["deployment"], "not-authorized")
                self.assertEqual(item["staging"], "not-registered")
            with patch.object(sys, "argv", ["project_onboarding.py", "--catalog"]), redirect_stdout(StringIO()) as out:
                self.assertEqual(onboarding.main(), 0)
                self.assertEqual(json.loads(out.getvalue()), report)
            cloudflare.assert_not_called()
            github.assert_not_called()

    def test_fleet_plan_rejects_bad_release_catalog(self):
        with patch.object(onboarding, "_release_catalog", side_effect=onboarding.OnboardingError("bad namespace")):
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.fleet_plan()

    def test_invalid_inputs_fail_closed(self):
        for mutation in (
            lambda x: x.update(environment="production"),
            lambda x: x.update(schema_version=True),
            lambda x: x.update(extra="unexpected"),
            lambda x: x["source"].update(repository="another-owner/tactical-shadowops"),
            lambda x: x["source"].update(read_secret="secret-value"),
            lambda x: x["identity"].update(audience="football"),
            lambda x: x["frontend"].update(hostname="staging.football.shadowops.dpdns.org"),
            lambda x: x["frontend"].update(project="tactical-production"),
            lambda x: x["backend"].update(rollout="immediate"),
            lambda x: x["persistence"].update(database="shadowops_identity_staging"),
            lambda x: x.update(backend=None),
        ):
            item = deepcopy(self.item)
            mutation(item)
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.validate(item, self.identity)

    def test_optional_services_and_public_source(self):
        item = deepcopy(self.item)
        item.update(backend=None, persistence=None)
        item["source"].update(access="public", read_secret=None)
        self.assertEqual(onboarding.validate(item, self.identity), item)

    def test_catalog_blocks_resource_collision_and_unknown_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config/identity").mkdir(parents=True)
            (root / "config/projects").mkdir()
            (root / "config/identity/platform-contract.json").write_text(json.dumps(self.identity))
            (root / "config/projects/tactical-shadowops.json").write_text(json.dumps(self.item))
            duplicate = deepcopy(self.item)
            duplicate["project"] = "another-game"
            duplicate["source"]["repository"] = "evilsysadmin/another-game"
            (root / "config/projects/another-game.json").write_text(json.dumps(duplicate))
            with self.assertRaisesRegex(onboarding.OnboardingError, "Duplicate project resource"):
                onboarding.catalog(root)
        with self.assertRaises(onboarding.OnboardingError):
            onboarding.plan("unknown")

    def test_release_inventory_is_read_only_and_exact_main(self):
        sha = "a" * 40
        green = {"head_sha": sha, "head_branch": "main", "event": "push",
                 "status": "completed", "conclusion": "success"}
        class Reader:
            def __init__(self, runs, final=sha):
                self.runs, self.final, self.calls = runs, final, []
            def get(self, path):
                self.calls.append(path)
                if "/actions/runs?" in path:
                    return {"workflow_runs": self.runs}
                return {"sha": sha if len(self.calls) == 1 else self.final}
        for runs, expected in (([green], "green-push-observed"),
                               ([dict(green, head_sha="b"*40)], "awaiting-green-push"),
                               ([dict(green, event="pull_request")], "awaiting-green-push"),
                               ([dict(green, conclusion="failure")], "awaiting-green-push"),
                               ([], "awaiting-green-push")):
            reader = Reader(runs)
            result = onboarding.release_inventory("tactical-shadowops", reader=reader)
            self.assertEqual(result["status"], expected)
            self.assertEqual(result["admission"], "not-checked")
            self.assertEqual(result["deployment"], "not-verified")
            self.assertEqual(len(reader.calls), 3)
            self.assertTrue(all(p.startswith("/repos/evilsysadmin/tactical-shadowops/")
                                for p in reader.calls))
        self.assertEqual(onboarding.release_inventory(
            "tactical-shadowops", reader=Reader([green], "b"*40))["reason"], "main-advanced")

    def test_standard_release_profile_matches_pilot_contract_but_is_strict(self):
        import tactical_source_admission as tactical
        policy = onboarding.release_policy("tactical-shadowops")
        self.assertEqual(policy.repository, tactical.SOURCE)
        self.assertEqual(policy.workflow, tactical.WORKFLOW)
        self.assertEqual(policy.jobs, onboarding.releases.TACTICAL_SHARDED_JOBS)
        self.assertEqual(dict(policy.legacy_jobs), {tactical.JOB: tactical.REQUIRED_STEPS})
        self.assertEqual(policy.artifact_prefix, tactical.ARTIFACT)
        self.assertEqual(policy.max_zip, tactical.MAX_ZIP)
        self.assertTrue(policy.require_head_repository)
        self.assertTrue(policy.require_artifact_run)
        self.assertEqual(onboarding.plan("tactical-shadowops")["release"], self.item["release"])

    def test_profile_cannot_override_trust_or_skip_required_checks(self):
        for config in (None, {}, {"profile": "other", "max_zip": 1000},
                       {"profile": "protected-web-v1", "max_zip": True},
                       {"profile": "protected-web-v1", "max_zip": 0},
                       {"profile": "protected-web-v1", "max_zip": 51 * 1024 * 1024},
                       {"profile": "protected-web-v1", "max_zip": 1000, "jobs": []},
                       {"profile": "protected-web-v1", "max_zip": 1000,
                        "require_artifact_run": False}):
            item = deepcopy(self.item)
            item["release"] = config
            with self.subTest(config=config), self.assertRaises(onboarding.OnboardingError):
                onboarding.validate(item, self.identity)
        item = deepcopy(self.item)
        del item["release"]
        self.assertEqual(onboarding.validate(item, self.identity), item)
        with self.assertRaises(onboarding.OnboardingError):
            onboarding._release_policy(item)

    def test_descriptor_driven_admission_uses_strict_provenance(self):
        policy = onboarding.release_policy("tactical-shadowops")
        sha = "a" * 40
        class Reader:
            def __init__(self, strict=True):
                self.strict = strict
            def get(self, path):
                self.assert_path(path)
                if path.endswith("/commits/main"):
                    return {"sha": sha}
                if "/workflows/" in path:
                    return {"workflow_runs": [{"id": 7, "head_sha": sha,
                        "head_branch": "main", "event": "push", "status": "completed",
                        "conclusion": "success", "head_repository": {"full_name": policy.repository}}]}
                if "/jobs?" in path:
                    return {"jobs": [{"name": name, "status": "completed",
                        "conclusion": "success", "completed_at": "now",
                        "steps": [{"name": step, "status": "completed", "conclusion": "success"}
                                  for step in steps]} for name, steps in policy.jobs]}
                if "/artifacts?" in path:
                    return {"artifacts": [{"id": 9, "name": policy.artifact_prefix + sha,
                        "expired": False, "size_in_bytes": 100, "digest": "sha256:" + "b"*64,
                        "workflow_run": {"id": 7 if self.strict else 8,
                                         "head_sha": sha, "head_branch": "main"}}]}
                raise AssertionError(path)
            def assert_path(self, path):
                assert path.startswith("/repos/" + policy.repository + "/")
        proof = onboarding.admit_project_release("tactical-shadowops", reader=Reader(), expected_sha=sha)
        self.assertEqual(proof["artifact_id"], 9)
        with self.assertRaises(onboarding.releases.AdmissionError):
            onboarding.admit_project_release("tactical-shadowops", reader=Reader(False), expected_sha=sha)

    def test_evidence_reader_is_bounded_and_repository_scoped(self):
        policy = onboarding.release_policy("tactical-shadowops")
        with self.assertRaises(onboarding.releases.AdmissionError):
            onboarding.releases.GithubEvidenceReader(policy)
        reader = onboarding.releases.GithubEvidenceReader(policy, "test-token")
        with patch.object(reader.opener, "open") as request:
            for path in ("/repos/evilsysadmin/other/commits/main",
                         "/repos/" + policy.repository + "/../../user",
                         "/repos/" + policy.repository + "/actions/runs/7/artifacts?per_page=99"):
                with self.assertRaises(onboarding.releases.AdmissionError):
                    reader.get(path)
            request.assert_not_called()
            response = MagicMock()
            response.status = 200
            response.read.return_value = b'{"sha":"abc"}'
            request.return_value.__enter__.return_value = response
            self.assertEqual(reader.get("/repos/" + policy.repository + "/commits/main"), {"sha": "abc"})
            req = request.call_args.args[0]
            self.assertEqual(req.get_method(), "GET")
            self.assertEqual(req.full_url, "https://api.github.com/repos/" + policy.repository + "/commits/main")
            response.read.assert_called_once_with(2_000_001)
            response.read.return_value = b"x" * 2_000_001
            with self.assertRaises(onboarding.releases.AdmissionError):
                reader.get("/repos/" + policy.repository + "/commits/main")

    def test_release_cli_never_claims_archive_or_deployment(self):
        sha = "a" * 40
        for args in (["--admit-release", sha], ["--admit-current-release"]):
            with patch.object(sys, "argv", ["project_onboarding.py", "tactical-shadowops"] + args), \
                 patch.object(onboarding.releases, "GithubEvidenceReader"), \
                 patch.object(onboarding.releases, "current_sha", return_value=sha), \
                 patch.object(onboarding.releases, "admit", return_value={"source_sha": sha}) as admit, \
                 redirect_stdout(StringIO()) as out:
                self.assertEqual(onboarding.main(), 0)
                self.assertEqual(admit.call_args.args[1], sha)
                result = json.loads(out.getvalue())
                self.assertEqual(result["admission"], "metadata-only")
                self.assertEqual(result["archive"], "not-verified")
                self.assertEqual(result["deployment"], "not-verified")
        with patch.object(sys, "argv", ["project_onboarding.py", "tactical-shadowops", "--admit-current-release"]), \
             patch.object(onboarding.releases, "GithubEvidenceReader", side_effect=onboarding.releases.AdmissionError("blocked")), \
             redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out:
            self.assertEqual(onboarding.main(), 1)
            self.assertIn("ONBOARDING_RELEASE_BLOCKED", err.getvalue())
            self.assertEqual(out.getvalue(), "")

    def test_source_only_bridge_registration_does_not_activate_staging(self):
        policy, token_required = onboarding.release_registration("matthias-bridge-squad")
        self.assertTrue(token_required)
        self.assertEqual(policy.repository, "evilsysadmin/matthias-bridge-squad")
        self.assertEqual(policy.workflow, "pages.yml")
        self.assertEqual(policy.artifact_prefix, "bridgesquad-private-release-")
        self.assertEqual(policy.max_zip, 2_000_000)
        self.assertTrue(policy.require_head_repository and policy.require_artifact_run)
        self.assertNotIn("matthias-bridge-squad", onboarding.catalog())
        with self.assertRaises(onboarding.OnboardingError):
            onboarding.plan("matthias-bridge-squad")
        with patch.object(sys, "argv", ["project_onboarding.py", "matthias-bridge-squad", "--admit-release", "a"*40]), \
             patch.object(onboarding.releases, "GithubEvidenceReader") as reader, \
             patch.object(onboarding.releases, "admit", return_value={"source_sha": "a"*40}) as admit, \
             redirect_stdout(StringIO()) as out:
            self.assertEqual(onboarding.main(), 0)
            self.assertTrue(reader.call_args.kwargs["private"])
            self.assertEqual(admit.call_args.args[2], policy)
            self.assertEqual(json.loads(out.getvalue())["deployment"], "not-verified")

    def test_source_only_catalog_rejects_conflicts_and_policy_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config/identity").mkdir(parents=True)
            (root / "config/projects").mkdir()
            (root / "config/release-sources").mkdir()
            (root / "config/identity/platform-contract.json").write_text(json.dumps(self.identity))
            (root / "config/projects/tactical-shadowops.json").write_text(json.dumps(self.item))
            source = {"schema_version": 1, "project": "another-game",
                      "profile": "sealed-html-v1", "artifact_namespace": "another",
                      "max_zip": 1000}
            for mutation in (
                {"schema_version": True}, {"project": "tactical-shadowops"},
                {"profile": "unknown"}, {"max_zip": 2_000_001},
                {"artifact_namespace": "../another"}, {"require_artifact_run": False},
                {"profile": "protected-web-v1", "artifact_namespace": "tactical-staging"},
            ):
                candidate = dict(source, **mutation)
                path = root / "config/release-sources" / (candidate["project"] + ".json")
                path.write_text(json.dumps(candidate))
                with self.subTest(mutation=mutation), self.assertRaises(onboarding.OnboardingError):
                    onboarding.release_catalog(root)
                path.unlink()
            path = root / "config/release-sources/another-game.json"
            path.write_text(json.dumps(source))
            self.assertIn("another-game", onboarding.release_catalog(root))
            (root / "config/release-sources/other-game.json").write_text(
                json.dumps(dict(source, project="other-game")))
            with self.assertRaisesRegex(onboarding.OnboardingError, "Duplicate release artifact namespace"):
                onboarding.release_catalog(root)

    def test_duplicate_json_keys_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "descriptor.json"
            path.write_text('{"schema_version":1,"schema_version":2}')
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.load_json(path)


if __name__ == "__main__":
    unittest.main()
