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

    def test_image_upgrade_requires_root_and_distinct_exact_pair(self):
        args = ["upgrade-image", OLD_SHA, OLD_DIGEST, NEW_SHA, NEW_DIGEST]
        load, upgrade = Mock(), Mock()
        for bad, uid in [(args, 1000), (args[:-1], 0),
                         ([*args[:-1], "latest"], 0),
                         (["upgrade-image", OLD_SHA, OLD_DIGEST, OLD_SHA, NEW_DIGEST], 0)]:
            with self.assertRaises(ValueError):
                host.execute_image_upgrade(bad, uid=lambda: uid, load=load, upgrade=upgrade)
        load.assert_not_called()
        upgrade.assert_not_called()
        host.execute_image_upgrade(args, uid=lambda: 0, load=load, upgrade=upgrade)
        self.assertEqual(upgrade.call_args.args, (OLD_SHA, OLD_DIGEST, NEW_SHA, NEW_DIGEST))
        self.assertEqual(set(upgrade.call_args.kwargs), set(host.HELPERS))

    def test_image_upgrade_explicit_reference_is_opt_in_and_region_scoped(self):
        args = ["upgrade-image", OLD_SHA, OLD_DIGEST, NEW_SHA, NEW_DIGEST]
        load, upgrade = Mock(), Mock()
        for bad in ("not-a-vault", VAULT, "ocid1.vault.oc1.us-ashburn-1.fixturevaultidentifier"):
            with self.assertRaises(ValueError):
                host.execute_image_upgrade([*args, bad], uid=lambda: 0, load=load, upgrade=upgrade)
        load.assert_not_called()
        upgrade.assert_not_called()
        locator = "ocid1.vault.oc1.eu-frankfurt-1.fixturevaultidentifier"
        host.execute_image_upgrade([*args, locator], uid=lambda: 0, load=load, upgrade=upgrade)
        self.assertEqual(upgrade.call_args.args, (OLD_SHA, OLD_DIGEST, NEW_SHA, NEW_DIGEST))
        self.assertEqual(upgrade.call_args.kwargs["vault"], locator)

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

    def test_catalog_is_fixed_to_trusted_committed_metadata(self):
        import os
        import subprocess
        import tempfile
        from identity_staging_host_catalog import trusted_catalog_root, CatalogBlocked

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir(mode=0o700)
            (root / "config/projects").mkdir(parents=True)
            (root / "config/identity").mkdir()
            descriptor = root / "config/projects/example-game.json"
            descriptor.write_text("{}")
            (root / "config/identity/platform-contract.json").write_text("{}")
            def git(*args):
                subprocess.run(["git", "-C", str(root), *args], check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            git("init")
            git("add", "config")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "-m", "fixture")
            kwargs = {"root": root, "expected_uid": os.getuid()}
            self.assertEqual(trusted_catalog_root(**kwargs), root)
            descriptor.write_text("{\"changed\":true}")
            with self.assertRaises(CatalogBlocked):
                trusted_catalog_root(**kwargs)
            descriptor.write_text("{}")
            extra = root / "config/projects/extra-game.json"
            extra.write_text("{}")
            with self.assertRaises(CatalogBlocked):
                trusted_catalog_root(**kwargs)
            extra.unlink()
            descriptor.chmod(0o666)
            with self.assertRaises(CatalogBlocked):
                trusted_catalog_root(**kwargs)
            descriptor.unlink()
            descriptor.symlink_to(root / "config/identity/platform-contract.json")
            with self.assertRaises(CatalogBlocked):
                trusted_catalog_root(**kwargs)

    def test_registered_verify_reuses_fixed_helpers_and_discovered_vault(self):
        from types import SimpleNamespace
        root = Path("/opt/shadowops-infra")
        local = Mock()
        local.discover_staging_vault.return_value = VAULT
        helpers = {name: Mock() for name in host.HELPERS}
        helpers["local_reader"] = local
        load = Mock(side_effect=lambda name, path: helpers[name])
        policy = Mock(return_value=(SimpleNamespace(project="example-game"), root))
        registered = Mock(return_value={"status": "already-configured-callbacks-verified"})
        legacy = Mock()
        result = host.execute_reconcile(["verify-project", "example-game"],
            uid=lambda: 0, load=load, policy_for=policy, registered=registered, reconcile=legacy)
        self.assertEqual(result["status"], "already-configured-callbacks-verified")
        policy.assert_called_once_with("example-game")
        local.discover_staging_vault.assert_called_once_with()
        registered.assert_called_once_with("example-game", root=root, vault=VAULT, verify_only=True, **helpers)
        legacy.assert_not_called()

    def test_registered_route_blocks_mutations_overrides_and_unknown_before_helpers(self):
        load, registered, policy = Mock(), Mock(), Mock(side_effect=ValueError("Unknown project"))
        for argv, uid in [
            (["verify-project", "example-game"], 1000),
            (["verify-project", "../foreign"], 0),
            (["verify-project", "example-game", VAULT], 0),
            (["reconcile-project", "example-game"], 0),
            (["verify-project", "unknown"], 0),
        ]:
            with self.assertRaises(ValueError):
                host.execute_reconcile(argv, uid=lambda: uid, load=load,
                                       policy_for=policy, registered=registered)
        policy.assert_called_once_with("unknown")
        load.assert_not_called()
        registered.assert_not_called()

    def test_registered_adapter_reads_current_custody_only_through_trusted_reader(self):
        root = Path("/opt/shadowops-infra")
        local = Mock()
        with patch.object(host, "prepare_imports"), \
             patch("identity_staging_host_catalog.trusted_catalog_root", return_value=root) as trusted, \
             patch.object(op, "reconcile_registered") as reconcile:
            host.installed_registered_reconcile("example-game", root=root, vault=VAULT,
                                                local_reader=local, verify_only=True)
            local.registered_service_config.assert_not_called()
            self.assertTrue(reconcile.call_args.kwargs["verify_only"])
            current = reconcile.call_args.kwargs["vault_service"]
            self.assertIs(current(), local.registered_service_config.return_value)
            local.registered_service_config.assert_called_once_with(VAULT)
            trusted.return_value = Path("/foreign")
            with self.assertRaises(ValueError):
                current()
            local.registered_service_config.assert_called_once_with(VAULT)

    def test_installation_preserves_root_only_scope(self):
        installer = (ROOT / "host/install-identity-staging.sh").read_text()
        sudoers = (ROOT / "host/identity-staging.sudoers").read_text()
        self.assertIn('install -o root -g root -m 0700 "$repo/host/identity-atlas-staging-cyberradar.py" /usr/local/sbin/shadowops-identity-atlas-project',installer)
        self.assertNotIn("shadowops-identity-atlas-project",sudoers)
        for module in ("identity_staging_host_catalog", "project_registered_identity", "project_registered_identity_transition", "project_onboarding", "project_staging_protection", "project_pages_inventory", "project_pages_provision", "project_release_admission", "github_evidence_retry"):
            self.assertIn("scripts/" + module + ".py", installer)
            self.assertIn("/usr/local/lib/shadowops/" + module + ".py", installer)
