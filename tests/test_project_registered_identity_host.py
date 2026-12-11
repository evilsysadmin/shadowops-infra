"""Offline host adapter contracts, no Docker/Vault/provider execution."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_registered_identity_host as registered
import radar_identity_image_admission as image
from identity_staging_atlas_transition import AtlasTransitionBlocked, STARADVS_CONFIG
from test_project_registered_identity_transition import RegisteredTransitionTests
from test_identity_staging_atlas_release_pair import pair, NEW


class RegisteredHostTests(unittest.TestCase):
    def setUp(self):
        fixture = RegisteredTransitionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.root, self.policy = fixture.root, fixture.policy
        self.previous = pair(STARADVS_CONFIG)
        self.candidate = pair(self.policy.candidate_config, NEW, "d"*40)

    def test_selects_shared_locked_host_sequence_with_fixed_policy(self):
        helpers = dict(prepare=Mock(), release_helper=Mock(), preflight=Mock(),
                       backup=Mock(), vault_service=Mock())
        with patch.object(registered.host, "_update", return_value={"ok": True}) as update:
            self.assertEqual(registered.update_registered("example-game", self.previous,
                              self.candidate, root=self.root, **helpers), {"ok": True})
        kw = update.call_args.kwargs
        policy = kw["registered_policy"]
        self.assertIs(kw["lock"], registered.host.exclusive)
        self.assertIs(kw["restore"], registered.host.require_atlas_restore_evidence)
        self.assertIs(kw["activation"].__self__, policy)
        self.assertIs(kw["checkpoint"].__self__, policy)
        self.assertIs(kw["image_admitted"].keywords["registered_policy"], policy)
        self.assertEqual(kw["custody_factory"](helpers["prepare"]).candidate_source,
                         self.candidate["config"])
        self.assertIs(kw["observation_factory"](Mock()).policy, policy)
        with patch.object(registered.host, "_update") as update:
            with self.assertRaises(AtlasTransitionBlocked):
                registered.update_registered("example-game", self.previous,
                    {**self.candidate, "config": "/tmp/foreign"}, root=self.root, **helpers)
            update.assert_not_called()

    def test_private_adapter_rejects_foreign_paths_and_legacy_stage(self):
        prepare = Mock()
        custody = registered.RegisteredPrivateConfig(prepare, self.policy)
        for path in ("/tmp/foreign", "/etc/shadowops/identity-staging/atlas-registered-other-service.json"):
            with self.assertRaises(registered.host.ActivationBlocked):
                custody.load(path)
        with self.assertRaises(registered.host.ActivationBlocked):
            custody.stage(self.previous["config"], {"environment": "staging"})
        prepare._write_new.assert_not_called()
        prepare.load_private.assert_not_called()

    def test_registered_callback_validates_all_destinations_before_request(self):
        observer = registered.RegisteredObservation(Mock(), self.policy)
        good = {"example-game": "https://staging.example-game.shadowops.dpdns.org/?shadowops=central"}
        with patch.object(observer, "_get", return_value='<body data-return-url="' +
                          good["example-game"] + '">') as get:
            self.assertTrue(observer.callbacks_ready(good))
            get.assert_called_once_with("/login?app=example-game")
            get.reset_mock()
            with self.assertRaises(registered.host.ActivationBlocked):
                observer.callbacks_ready({**good, "tactical": "https://foreign.example/"})
            get.assert_not_called()

    def test_compose_and_signed_image_commands_only_accept_reviewed_candidate(self):
        runner = Mock()
        runner.return_value.returncode = 0
        runner.return_value.stdout = "{}"
        registered.host.compose_run(self.candidate, operation="config", executor=runner,
                                    registered_policy=self.policy)
        self.assertEqual(runner.call_args.kwargs["env"]["IDENTITY_ATLAS_SERVICE_CONFIG"],
                         self.candidate["config"])
        args = image.command(self.candidate, registered_policy=self.policy)
        self.assertIn(self.candidate["source_sha"], args)
        self.assertIn("oci://" + image.IMAGE + "@" + self.candidate["digest"], args)
        bad = {**self.candidate, "config": "/tmp/foreign"}
        with self.assertRaises(AtlasTransitionBlocked):
            image.command(bad, registered_policy=self.policy)
        with self.assertRaises(AtlasTransitionBlocked):
            registered.host.compose_run(bad, operation="activate", executor=runner,
                                        registered_policy=self.policy)
        self.assertEqual(runner.call_count, 1)
        with self.assertRaises(registered.host.ActivationBlocked):
            registered.host.update_project("example-game", self.previous, self.candidate)


if __name__ == "__main__":
    unittest.main()
