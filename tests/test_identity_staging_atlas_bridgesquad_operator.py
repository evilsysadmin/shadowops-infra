"""Bridge Squad root-only operator wiring, using synthetic releases and no host I/O."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from test_identity_staging_atlas_release_pair import inspect, pair, NEW
from identity_staging_atlas_transition import TACTICAL_CONFIG, AtlasTransitionBlocked
from radar_atlas_release_pair import RADAR_CONFIG
from radar_atlas_host_observation import HostObservation
from radar_atlas_private_config import PrivateConfig
from radar_identity_image_admission import command
import identity_staging_atlas_bridgesquad_release as bridge
import radar_atlas_host_operator as op

spec = importlib.util.spec_from_file_location(
    "bridge_host", ROOT / "host/identity-atlas-staging-cyberradar.py")
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
VAULT = "ocid1.vault.oc1.eu.fixtureidentifier"


class BridgeSquadOperatorTests(unittest.TestCase):
    def test_explicit_project_selects_only_bridge_mount(self):
        for predecessor, config in (("tactical", TACTICAL_CONFIG), ("cyberradar", RADAR_CONFIG)):
            old, new = pair(config), pair(bridge.BRIDGESQUAD_CONFIG, NEW, "d"*40)
            args = ["deploy-project", "bridgesquad", VAULT, predecessor,
                    old["source_sha"], old["digest"], new["source_sha"], new["digest"]]
            self.assertEqual(host.parse_project(args), ("bridgesquad", VAULT, old, new))
            load, update = Mock(), Mock()
            with self.assertRaises(ValueError):
                host.execute_project(args, uid=lambda: 1000, load=load, update=update)
            load.assert_not_called()
            update.assert_not_called()
            host.execute_project(args, uid=lambda: 0, load=load, update=update)
            self.assertEqual(update.call_args.args, ("bridgesquad", old, new))
            with self.assertRaises(ValueError):
                host.parse_project([args[0], "tactical-shadowops", *args[2:]])
            with self.assertRaises(ValueError):
                host.parse(["deploy", *args[2:]])

    def test_shared_adapter_selects_fixed_bridge_policies(self):
        old, new = pair(TACTICAL_CONFIG), pair(bridge.BRIDGESQUAD_CONFIG, NEW, "d"*40)
        helpers = dict(prepare=Mock(), release_helper=Mock(), preflight=Mock(),
                       backup=Mock(), vault_service=Mock())
        with patch.object(op, "_update") as shared:
            op.update_project("bridgesquad", old, new, **helpers)
            kw = shared.call_args.kwargs
            self.assertIs(kw["pair_policy"], bridge.check_pair)
            self.assertIs(kw["checkpoint"], bridge.BridgeSquadCheckpoint)
            self.assertIs(kw["activation"], op._activate_bridgesquad)
            self.assertTrue(kw["include_bridgesquad"])
            self.assertEqual(kw["custody_factory"](helpers["prepare"]).candidate_source,
                             bridge.BRIDGESQUAD_CONFIG)
            observation = kw["observation_factory"](Mock())
            self.assertTrue(observation.include_bridgesquad)
            self.assertEqual(observation.origins["tactical"], "tactical")
        with self.assertRaises(AtlasTransitionBlocked):
            op.update_bridgesquad(old, pair(RADAR_CONFIG), **helpers)

    def test_bridge_scope_is_opt_in_for_observation_compose_and_attestation(self):
        release = pair(bridge.BRIDGESQUAD_CONFIG)
        runner = Mock(side_effect=["a"*12, json.dumps(inspect(bridge.BRIDGESQUAD_CONFIG))])
        self.assertEqual(HostObservation(runner, include_bridgesquad=True).observe(), release)
        runner = Mock(side_effect=["a"*12, json.dumps(inspect(bridge.BRIDGESQUAD_CONFIG))])
        with self.assertRaises(AtlasTransitionBlocked):
            HostObservation(runner).observe()
        self.assertEqual(PrivateConfig(Mock(), candidate_source=bridge.BRIDGESQUAD_CONFIG)._path(
            bridge.BRIDGESQUAD_CONFIG), Path(bridge.BRIDGESQUAD_CONFIG))
        with self.assertRaises(op.ActivationBlocked):
            PrivateConfig(Mock())._path(bridge.BRIDGESQUAD_CONFIG)
        executor = Mock()
        executor.return_value.returncode = 0
        executor.return_value.stdout = "{}"
        with self.assertRaises(AtlasTransitionBlocked):
            op.compose_run(release, operation="config", executor=executor)
        executor.assert_not_called()
        self.assertEqual(op.compose_run(release, operation="config", executor=executor,
                                        include_bridgesquad=True), {})
        self.assertEqual(executor.call_args.kwargs["env"]["IDENTITY_ATLAS_SERVICE_CONFIG"],
                         bridge.BRIDGESQUAD_CONFIG)
        with self.assertRaises(AtlasTransitionBlocked):
            command(release)
        self.assertEqual(command(release, include_bridgesquad=True),
                         command(pair(RADAR_CONFIG)))

    def test_vault_reader_requires_bridge_custody_and_never_mutates(self):
        old, new = pair(TACTICAL_CONFIG), pair(bridge.BRIDGESQUAD_CONFIG)
        local = Mock()
        with patch.object(op, "update_project") as update, patch.object(op, "service_config") as service:
            op.update_project_from_vault("bridgesquad", old, new, vault=VAULT, local_reader=local)
            local.read_bundle.assert_not_called()
            read = update.call_args.kwargs["vault_service"]
            service.return_value = {"consumers": {"tactical": "fixture"}}
            with self.assertRaises(op.ActivationBlocked):
                read()
            service.return_value = {"consumers": {"bridgesquad": "fixture"}}
            self.assertEqual(read(), service.return_value)
            local.read_bundle.assert_called_with(VAULT)

    def test_activation_checks_exact_callbacks_and_uses_shared_rollback(self):
        old, new = pair(TACTICAL_CONFIG), pair(bridge.BRIDGESQUAD_CONFIG)
        with patch.object(op, "activate_consumer") as activate:
            op._activate_bridgesquad(old, new)
            kw = activate.call_args.kwargs
            self.assertIs(kw["guarded_release"], bridge.guarded_release)
            self.assertIs(kw["candidate_config"], bridge.candidate_config)
            self.assertEqual(kw["callbacks_for"]({"consumers": {"bridgesquad": "fixture"}}),
                             {"bridgesquad": "https://staging.bridgesquad.shadowops.dpdns.org/?shadowops=central"})
            with self.assertRaises(op.ActivationBlocked):
                kw["callbacks_for"]({"consumers": {"unknown": "fixture"}})

    def test_installation_keeps_entrypoint_root_only(self):
        installer = (ROOT / "host/install-identity-staging.sh").read_text()
        sudoers = (ROOT / "host/identity-staging.sudoers").read_text()
        self.assertIn("scripts/identity_staging_atlas_bridgesquad_release.py", installer)
        self.assertIn("/usr/local/lib/shadowops/identity_staging_atlas_bridgesquad_release.py", installer)
        self.assertNotIn("shadowops-identity-atlas-project", sudoers)


if __name__ == "__main__":
    unittest.main()
