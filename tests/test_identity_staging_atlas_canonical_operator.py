"""Synthetic locked integration; no real Docker, Vault, Mongo or user traffic."""
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import a1_atlas_canonical_operator as op


def fixture():
    uri = "mongodb+srv://{}:synthetic@fixture.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin"
    return dict(environment="staging", mongo_privilege_mode="database-scoped",
                mongo_ca_pem="", mongo_uri=uri.format("runtime"),
                admin_inventory_mongo_uri=uri.format("inventory"),
                consumers={"chronicles": "soc1_" + "A" * 43})


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.previous = {"config": op.inventory.ROOT + "atlas-bridgesquad-service.json",
                         "digest": "sha256:" + "a"*64, "source_sha": "b"*40}
        self.candidate = {**self.previous, "config": op.canonical.CANONICAL}
        self.current = self.previous
        self.files = {Path(self.previous["config"]): fixture(), Path(self.candidate["config"]): fixture()}
        self.events = []
        self.pending = None
        self.observer = Mock()
        self.observer.observe.side_effect = lambda: deepcopy(self.current)
        self.observer.public_sha.return_value = self.previous["source_sha"]
        self.journal = Mock()
        self.journal.begin.side_effect = self.begin
        self.journal.clear.side_effect = self.clear
        self.manifest = op.prepare.doctor.decode(op.prepare.plan.MANIFEST.read_bytes())
        self.custody = Mock(return_value=True)
        self.auth = Mock(return_value=True)
        self.preflight = Mock(return_value=True)
        self.restore = Mock()
        self.image = Mock(return_value=True)

    @contextmanager
    def lock(self, _):
        self.events.append("locked")
        try:
            yield
        finally:
            self.events.append("unlocked")

    def begin(self, old, new):
        self.pending = (old, new)
        self.events.append("journal")

    def clear(self, old, new):
        self.assertEqual(self.pending, (old, new))
        self.pending = None
        self.events.append("clear")

    def compose(self, item, *, operation):
        if operation == "activate":
            self.assertIsNotNone(self.pending)
            self.events.append("activate:" + item["config"])
            self.current = deepcopy(item)
        return {}

    def evidence(self):
        return {"binding": op.inventory.KNOWN[self.current["config"]],
                "image": "ghcr.io/evilsysadmin/shadowops-identity@" + self.current["digest"],
                "revision": self.current["source_sha"],
                "mounted_inode_matches_host": True,
                "host_config_runtime_grants_verified": True,
                "host_config_inventory_grants_verified": True}

    def execute(self, **overrides):
        args = dict(manifest=self.manifest, registered=frozenset({"chronicles"}),
                    release_helper=Mock(), backup=Mock(), custody_ready=self.custody,
                    authenticated_journeys=self.auth, preflight=self.preflight,
                    lock=self.lock, checkpoint=lambda _: self.journal,
                    observer_factory=lambda: self.observer,
                    load=lambda path: deepcopy(self.files[path]), mount_audit=self.evidence,
                    grants_audit=self.evidence, image_admitted=self.image, restore=self.restore,
                    check_shared=lambda: None, compose_action=self.compose)
        with patch.object(op.prepare, "pending_clear"), patch.object(op.canonical, "validate_compose"):
            return op.reconcile(self.previous, self.candidate, **{**args, **overrides})

    def test_candidate_activated_and_retry_is_noop(self):
        result = self.execute()
        self.assertEqual(result["status"], "canonical-verified")
        self.assertEqual(self.events, ["locked", "journal", "activate:" + self.candidate["config"], "clear", "unlocked"])
        self.assertEqual(self.preflight.call_count, 2)
        self.assertEqual(self.restore.call_count, 2)
        self.assertEqual(self.auth.call_args_list[0].args, (self.previous, ("chronicles",)))
        self.events.clear()
        self.assertEqual(self.execute()["status"], "canonical-already-verified")
        self.assertEqual(self.events, ["locked", "unlocked"])

    def test_candidate_failed_journey_rolls_back(self):
        self.auth.side_effect = lambda item, _: item == self.previous
        with self.assertRaisesRegex(op.canonical.AtlasTransitionBlocked, "previous release verified"):
            self.execute()
        self.assertEqual(self.current, self.previous)
        self.assertIsNone(self.pending)
        self.assertIn("activate:" + self.previous["config"], self.events)

    def test_failed_rollback_retains_journal(self):
        self.auth.side_effect = [True, False, False]
        with self.assertRaisesRegex(op.canonical.AtlasTransitionBlocked, "rollback unverified"):
            self.execute()
        self.assertIsNotNone(self.pending)

    def test_preflight_custody_and_auth_denial_never_activate(self):
        for callback in (self.preflight, self.custody, self.auth, self.image):
            callback.return_value = False
            self.events.clear()
            with self.assertRaises(op.ActivationBlocked):
                self.execute()
            self.assertEqual(self.events, ["locked", "unlocked"])
            self.assertIsNone(self.pending)
            callback.return_value = True

    def test_config_conflict_never_activates(self):
        self.files[Path(self.candidate["config"])]["unexpected"] = True
        with self.assertRaises(op.canonical.AtlasTransitionBlocked):
            self.execute()
        self.assertEqual(self.events, ["locked", "unlocked"])

    def test_compose_adapter_limits_canonical_scope(self):
        from radar_atlas_host_operator import compose_run, COMPOSE, UP_COMMAND
        executor = Mock(return_value=SimpleNamespace(returncode=0, stdout="{}"))
        compose_run(self.candidate, operation="activate", executor=executor, include_canonical=True)
        self.assertEqual(executor.call_args.args[0], COMPOSE + UP_COMMAND)
        self.assertEqual(executor.call_args.kwargs["env"]["IDENTITY_ATLAS_SERVICE_CONFIG"], self.candidate["config"])
        with self.assertRaises(op.canonical.AtlasTransitionBlocked):
            compose_run(self.candidate, operation="activate", executor=executor)
        with self.assertRaises(op.canonical.AtlasTransitionBlocked):
            compose_run({**self.candidate, "config": "/foreign"}, operation="activate",
                        executor=executor, include_canonical=True)
        self.assertEqual(executor.call_count, 1)


if __name__ == "__main__":
    unittest.main()
