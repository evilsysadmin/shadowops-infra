"""Offline contracts for the shared, explicitly authorized host entrypoint."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location(
    "atlas_project_host", ROOT / "host/identity-atlas-staging-cyberradar.py")
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
import radar_atlas_host_operator as op


VAULT = "ocid1.vault.oc1.eu.fixtureidentifier"
OLD_SHA, NEW_SHA = "a"*40, "b"*40
OLD_DIGEST, NEW_DIGEST = "sha256:"+"c"*64, "sha256:"+"d"*64
ARGS = ["deploy-project", "tactical-shadowops", VAULT, "staradvs",
        OLD_SHA, OLD_DIGEST, NEW_SHA, NEW_DIGEST]


class ProjectEntrypointTests(unittest.TestCase):
    def test_diagnostics_allowlist_and_redaction(self):
        from contextlib import redirect_stderr
        from io import StringIO
        for message, code in (
                ("Recent matching Atlas restore evidence required", "restore-evidence-invalid"),
                ("Recent authenticated Atlas backup required", "backup-invalid-or-expired"),
                ("Atlas rollback unverified; checkpoint retained", "rollback-unverified-stop"),
                ("Candidate failed; previous release verified", "candidate-failed-rollback-verified"),
                ("mongodb+srv://fixture:synthetic-secret@fixture.mongodb.net", "unclassified-stop")):
            output = StringIO()
            with patch.object(host, "execute_project", side_effect=ValueError(message)), \
                 patch.object(sys, "argv", ["operator", *ARGS]), redirect_stderr(output):
                self.assertEqual(host.main(), 1)
            self.assertEqual(output.getvalue().strip(), "IDENTITY_ATLAS_RADAR_BLOCKED reason=" + code)
        self.assertEqual(host.blocked_reason(BlockingIOError("fixture")), "lock-busy")

    def test_explicit_project_selects_exact_release_pair(self):
        project, vault, previous, candidate = host.parse_project(ARGS)
        self.assertEqual(project, "tactical-shadowops")
        self.assertEqual(vault, VAULT)
        self.assertEqual(previous, {"config":host.PREDECESSORS["staradvs"],
                                    "source_sha":OLD_SHA,"digest":OLD_DIGEST})
        self.assertEqual(candidate, {"config":host.PROJECT_CANDIDATES[project],
                                     "source_sha":NEW_SHA,"digest":NEW_DIGEST})
        legacy = host.parse(["deploy", *ARGS[2:]])
        self.assertEqual(legacy[2]["config"], host.RADAR)

    def test_unprivileged_unknown_and_invalid_requests_never_load_helpers(self):
        load, update = Mock(), Mock()
        for argv, uid in [(ARGS, 1000), (["deploy-project","unknown",*ARGS[2:]],0),
                          ([*ARGS[:3],"/tmp/foreign",*ARGS[4:]],0),
                          ([*ARGS[:-1],"latest"],0)]:
            with self.assertRaises(ValueError):
                host.execute_project(argv, uid=lambda:uid, load=load, update=update)
        load.assert_not_called()
        update.assert_not_called()

    def test_root_entrypoint_reuses_fixed_helpers_and_exact_project(self):
        load, update = Mock(), Mock()
        host.execute_project(ARGS, uid=lambda:0, load=load, update=update)
        project, vault, previous, candidate = host.parse_project(ARGS)
        self.assertEqual(update.call_args.args, (project, previous, candidate))
        self.assertEqual(update.call_args.kwargs["vault"], vault)
        self.assertEqual(load.call_count, len(host.HELPERS))

    def test_shared_vault_adapter_selects_only_requested_consumer(self):
        local = Mock()
        local.read_bundle.return_value = object()
        _, _, previous, candidate = host.parse_project(ARGS)
        with patch.object(op,"service_config",return_value={"consumers":{"tactical":"fixture"}}), \
             patch.object(op,"update_project") as update:
            op.update_project_from_vault("tactical-shadowops",previous,candidate,
                                         vault=VAULT,local_reader=local)
            local.read_bundle.assert_not_called()
            self.assertEqual(update.call_args.args, ("tactical-shadowops",previous,candidate))
            self.assertIn("tactical", update.call_args.kwargs["vault_service"]()["consumers"])
        with patch.object(op,"update_project") as update:
            with self.assertRaises(op.ActivationBlocked):
                op.update_project_from_vault("unknown",previous,candidate,vault=VAULT,local_reader=local)
            update.assert_not_called()

    def test_installation_preserves_root_only_scope(self):
        installer = (ROOT / "host/install-identity-staging.sh").read_text()
        sudoers = (ROOT / "host/identity-staging.sudoers").read_text()
        self.assertIn('install -o root -g root -m 0700 "$repo/host/identity-atlas-staging-cyberradar.py" /usr/local/sbin/shadowops-identity-atlas-project',installer)
        self.assertNotIn("shadowops-identity-atlas-project",sudoers)
