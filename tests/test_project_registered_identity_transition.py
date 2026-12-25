"""Registered transition with real shared checkpoint and simulated host callbacks."""
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_onboarding as onboarding
import project_registered_identity_transition as transition
from identity_staging_atlas_activation import ActivationBlocked
from identity_staging_atlas_transition import AtlasTransitionBlocked
from test_radar_atlas_activation import Fixture
from test_identity_staging_atlas_release_pair import inspect, pair, NEW
from test_cyberradar_identity_custody import key
from test_radar_atlas_private_config import Fixture as PrivateFixture
from radar_atlas_private_config import PrivateConfig
from radar_atlas_host_observation import HostObservation, HOST
from test_radar_atlas_connectivity import preflight, metadata
from test_radar_identity_image_admission import records
import radar_atlas_connectivity as connectivity
import radar_identity_image_admission as image_admission
import radar_atlas_host_operator as host_operator
from types import SimpleNamespace
from contextlib import nullcontext


def public_fixture_descriptor(project):
    """Public synthetic source: no credential value or secret-name reference.

    These tests exercise Identity custody/activation, not source authentication.
    Keep the real descriptor schema and registry validation.
    """
    return {"schema_version": 1, "project": project, "environment": "staging",
            "source": {"repository": "evilsysadmin/" + project,
                       "access": "public", "read_secret": None},
            "identity": {"audience": project},
            "frontend": {"provider": "cloudflare-pages", "project": project + "-staging",
                         "hostname": "staging." + project + ".shadowops.dpdns.org"},
            "backend": None, "persistence": None,
            "release": {"profile": "protected-web-v1", "max_zip": 30 * 1024 * 1024}}


class RegisteredTransitionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "config/projects").mkdir(parents=True)
        (self.root / "config/identity").mkdir()
        proposal = onboarding.scaffold("example-game", access="public")
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        identity["environments"]["staging"]["consumers"].append(proposal["identity_proposal"]["consumer"])
        (self.root / proposal["descriptor_path"]).write_text(json.dumps(public_fixture_descriptor("example-game")))
        (self.root / "config/identity/platform-contract.json").write_text(json.dumps(identity))
        self.policy = transition.ReleasePolicy("example-game", root=self.root)

    def fixture(self, directory):
        f = Fixture(directory)
        f.candidate = {**f.previous, "config": self.policy.candidate_config}
        f.journal = self.policy.checkpoint(directory, expected_uid=os.getuid())
        f.vault["consumers"]["example-game"] = "soc1_" + key(6)
        return f

    def run_transition(self, f):
        # The fixed Compose validator has independent contract tests; exercise
        # the real journal, consumer derivation, engine and rollback here.
        with patch.object(self.policy, "validate_compose") as compose:
            result = self.policy.activate(
                f.previous, f.candidate, active=f.active, vault_service=f.vault,
                journal=f.journal, restore_ready=lambda:f.restore,
                custody_ready=lambda:f.vault_stable, image_admitted=lambda _:f.admitted,
                observe=lambda:f.current, public_sha=lambda:f.current["source_sha"],
                load_config=lambda p:deepcopy(f.configs[p]), stage_config=f.stage,
                compose_config=lambda _: {}, preflight=f.probe,
                callbacks_ready=f.ready, activate=f.activate)
            self.assertEqual(compose.call_count, 2)
            return result

    def test_lifecycle_active_mount_and_writer_preserved_by_registered_consumer(self):
        from identity_staging_atlas import normalize_atlas_uri
        with tempfile.TemporaryDirectory() as directory:
            f=self.fixture(directory)
            active=deepcopy(f.active)
            active.pop("mongo_privilege_mode")
            active["admin_inventory_mongo_uri"]=active["admin_inventory_mongo_uri"].replace("inventory:fixture","inventory:other-fixture")
            active["admin_lifecycle_mongo_uri"]=normalize_atlas_uri(
                "mongodb+srv://writer:writer-fixture@cluster.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin")
            active["admin_lifecycle_enabled"]=True
            self.assertEqual(self.policy.config_path(pair(transition.LIFECYCLE_ENABLED_CONFIG)),Path(transition.LIFECYCLE_ENABLED_CONFIG))
            self.assertEqual(self.policy.config_path(pair(transition.LIFECYCLE_WRITER_CONFIG)),Path(transition.LIFECYCLE_WRITER_CONFIG))
            candidate=self.policy.consumer.candidate_config(active,f.vault)
            self.assertTrue(candidate["admin_lifecycle_enabled"])
            self.assertEqual(candidate["admin_lifecycle_mongo_uri"],active["admin_lifecycle_mongo_uri"])
            self.assertNotIn("mongo_privilege_mode",candidate)
            self.assertEqual(candidate["consumers"]["example-game"],f.vault["consumers"]["example-game"])
            self.assertEqual(self.policy.unchanged_image_config(active,f.vault),active)
            from project_registered_identity import RegisteredIdentityBlocked
            for unsafe in ({**active,"admin_lifecycle_mongo_uri":active["mongo_uri"]},
                           {**active,"mongo_privilege_mode":"database-scoped"}):
                with self.assertRaises((ValueError,RegisteredIdentityBlocked)):
                    self.policy.consumer.candidate_config(unsafe,f.vault)
            with self.assertRaises(ValueError):
                self.policy.consumer.candidate_config(active,{**f.vault,"admin_lifecycle_mongo_uri":active["admin_lifecycle_mongo_uri"]})

    def test_post_exposure_generic_update_never_uses_legacy_backup_gate(self):
        active={"mongo_privilege_mode":"","admin_lifecycle_enabled":True,"admin_lifecycle_mongo_uri":"private"}
        with patch("identity_staging_atlas_admission.lifecycle_exposed",return_value=True):
            self.assertTrue(host_operator.lifecycle_restore_mode(active))
            with self.assertRaises(ActivationBlocked):
                host_operator.lifecycle_restore_mode({"mongo_privilege_mode":"database-scoped"})
            with self.assertRaises(ActivationBlocked):
                host_operator.lifecycle_restore_mode({**active,"admin_lifecycle_enabled":False})
        with patch("identity_staging_atlas_admission.lifecycle_exposed",return_value=False):
            with self.assertRaises(ActivationBlocked):host_operator.lifecycle_restore_mode(active)
            self.assertFalse(host_operator.lifecycle_restore_mode({"mongo_privilege_mode":"database-scoped"}))
        calls=[]
        def run(args,**kwargs):
            calls.append(args)
            name=args[2]
            return SimpleNamespace(returncode=0,stdout="FragmentPath=/etc/systemd/system/"+name+
                 "\nDropInPaths=\nActiveState=active\nUnitFileState=enabled\n")
        self.assertTrue(host_operator.lifecycle_timer_ready(run,unit_check=lambda:True))
        self.assertEqual([x[2] for x in calls],["identity-atlas-staging-backup-v3.service","identity-atlas-staging-backup-v3.timer"])
        self.assertFalse(host_operator.lifecycle_timer_ready(run,unit_check=lambda:False))
        def drift(args,**kwargs):
            value=run(args,**kwargs)
            value.stdout=value.stdout.replace("DropInPaths=","DropInPaths=/etc/override")
            return value
        self.assertFalse(host_operator.lifecycle_timer_ready(drift,unit_check=lambda:True))


    def test_registered_consumer_uses_existing_transition_and_journal(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            result = self.run_transition(f)
            self.assertEqual(f.changes, [f.candidate])
            self.assertEqual(f.probes, [f.previous, f.candidate])
            self.assertEqual(result["consumer_count"], len(f.active["consumers"]) + 1)
            self.assertNotIn("cyberradar", f.configs[f.candidate["config"]]["consumers"])
            self.assertEqual(f.callbacks[-1]["example-game"],
                             "https://staging.example-game.shadowops.dpdns.org/?shadowops=central")
            self.assertFalse(f.journal.path.exists())

    def test_rollback_restores_existing_consumers_or_retains_journal(self):
        for rollback_bad in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                f = self.fixture(directory)
                f.bad_candidate, f.bad_rollback = True, rollback_bad
                with self.assertRaises(AtlasTransitionBlocked):
                    self.run_transition(f)
                self.assertEqual(f.changes, [f.candidate, f.previous])
                self.assertEqual(set(f.callbacks[-1]), set(f.active["consumers"]))
                self.assertEqual(f.journal.path.exists(), rollback_bad)

    def test_preflight_restore_and_custody_fail_before_transition(self):
        for field, value in (("admitted",False), ("restore",False), ("bad_probe",True),
                             ("drift",True), ("vault_stable",False)):
            with tempfile.TemporaryDirectory() as directory:
                f = self.fixture(directory)
                setattr(f, field, value)
                with self.assertRaises(ActivationBlocked):
                    self.run_transition(f)
                self.assertEqual(f.changes, [])
                self.assertFalse(f.journal.path.exists())

    def test_pair_refuses_foreign_paths_and_conflicting_image_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            self.policy.check_pair(f.previous, f.candidate)
            for path in ("/tmp/foreign.json", "/etc/shadowops/identity-staging/atlas-registered-other-service.json",
                         f.previous["config"]):
                with self.assertRaises(AtlasTransitionBlocked):
                    self.policy.check_pair(f.previous, {**f.candidate, "config": path})
            for change in ({"digest": NEW}, {"source_sha": "d"*40},
                           {"digest": NEW, "source_sha": "d"*40}):
                with self.assertRaises(AtlasTransitionBlocked):
                    self.policy.check_pair(f.previous, {**f.candidate, **change})
            with self.assertRaises(AtlasTransitionBlocked):
                self.policy.check_pair(f.candidate, f.previous)

    def test_portal_config_path_requires_exact_reviewed_registration(self):
        portal = transition.ReleasePolicy("universe-portal", root=self.root)
        expected = "/etc/shadowops/identity-staging/atlas-registered-universe-portal-service.json"
        self.assertEqual(portal.candidate_config, expected)
        self.assertEqual(portal.config_path(pair(expected)), Path(expected))
        self.assertEqual(self.policy.config_path(pair(expected)), Path(expected))
        for foreign in (expected + ".bak", "/tmp/atlas-registered-universe-portal-service.json"):
            with self.assertRaises(AtlasTransitionBlocked):
                portal.config_path(pair(foreign))
        registry_path = self.root / "config/identity/platform-contract.json"
        identity = onboarding.load_json(registry_path)
        identity["environments"]["staging"]["consumers"] = [
            c for c in identity["environments"]["staging"]["consumers"]
            if c["audience"] != "universe-portal"]
        registry_path.write_text(json.dumps(identity))
        from project_registered_identity import RegisteredIdentityBlocked
        with self.assertRaises(RegisteredIdentityBlocked):
            transition.ReleasePolicy("universe-portal", root=self.root)
        refreshed = transition.ReleasePolicy("example-game", root=self.root)
        with self.assertRaises(AtlasTransitionBlocked):
            refreshed.config_path(pair(expected))

    def test_portal_transition_preserves_existing_image_and_consumers(self):
        self.policy = transition.ReleasePolicy("universe-portal", root=self.root)
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            # Fixture carries dormant example-game plus the reviewed portal proof.
            f.vault["consumers"]["universe-portal"] = "soc1_" + key(7)
            self.policy.check_pair(f.previous, f.candidate)
            with self.assertRaises(AtlasTransitionBlocked):
                self.policy.check_pair(f.previous, {**f.candidate, "digest": NEW})
            result = self.run_transition(f)
            self.assertEqual(result["digest"], f.previous["digest"])
            self.assertEqual(result["source_sha"], f.previous["source_sha"])
            self.assertEqual(f.configs[f.candidate["config"]]["registered_origins"],
                             {"universe-portal": "https://staging.shadowops.dpdns.org"})
            for name in f.active["consumers"]:
                self.assertEqual(f.configs[f.candidate["config"]]["consumers"][name],
                                 f.active["consumers"][name])
            self.assertNotIn("example-game", f.configs[f.candidate["config"]]["consumers"])
            self.assertEqual(f.callbacks[-1]["universe-portal"],
                             "https://staging.shadowops.dpdns.org/?shadowops=central")
            self.assertFalse(f.journal.path.exists())


    def portal_image_fixture(self, directory):
        self.policy = transition.ReleasePolicy("universe-portal", root=self.root)
        f = self.fixture(directory)
        path = self.policy.candidate_config
        f.previous = pair(path)
        f.candidate = pair(path, NEW, "d"*40)
        f.current = f.previous
        f.active["consumers"]["universe-portal"] = "soc1_" + key(7)
        f.active["registered_origins"] = {"universe-portal": "https://staging.shadowops.dpdns.org"}
        f.vault["consumers"]["universe-portal"] = f.active["consumers"]["universe-portal"]
        f.configs = {path: deepcopy(f.active)}
        f.journal = self.policy.image_checkpoint(directory, expected_uid=os.getuid())
        return f

    def run_portal_image(self, f):
        with patch.object(self.policy, "validate_compose"):
            return self.policy.activate_image(
                f.previous, f.candidate, active=f.active, vault_service=f.vault,
                journal=f.journal, restore_ready=lambda: f.restore,
                custody_ready=lambda: f.vault_stable, image_admitted=lambda _: f.admitted,
                observe=lambda: f.current, public_sha=lambda: f.current["source_sha"],
                load_config=lambda path: deepcopy(f.configs[path]),
                stage_config=lambda *_: self.fail("image upgrade wrote registered config"),
                compose_config=lambda _: {}, preflight=f.probe, callbacks_ready=f.ready,
                activate=f.activate)

    def test_registered_portal_image_only_upgrade_preserves_entire_config(self):
        with tempfile.TemporaryDirectory() as directory:
            f=self.portal_image_fixture(directory)
            before=deepcopy(f.configs)
            result=self.run_portal_image(f)
            self.assertEqual(f.configs,before)
            self.assertEqual(f.changes,[f.candidate])
            self.assertEqual(result["source_sha"],f.candidate["source_sha"])
            self.assertEqual(f.callbacks[-1]["universe-portal"],
                             "https://staging.shadowops.dpdns.org/?shadowops=central")
            self.assertEqual(set(f.callbacks[-1]),set(f.active["consumers"]))
            self.assertFalse(f.journal.path.exists())

    def test_registered_portal_image_only_rollback_keeps_old_config_and_callbacks(self):
        for rollback_bad in (False,True):
            with tempfile.TemporaryDirectory() as directory:
                f=self.portal_image_fixture(directory)
                before=deepcopy(f.configs)
                f.bad_candidate,f.bad_rollback=True,rollback_bad
                with self.assertRaises(AtlasTransitionBlocked):
                    self.run_portal_image(f)
                self.assertEqual(f.configs,before)
                self.assertEqual(f.changes,[f.candidate,f.previous])
                self.assertEqual(f.journal.path.exists(),rollback_bad)

    def test_registered_image_only_rejects_changed_custody_or_mount(self):
        for mode in ("proof","origin","vault-field","path","same-image"):
            with tempfile.TemporaryDirectory() as directory:
                f=self.portal_image_fixture(directory)
                if mode=="proof":f.vault["consumers"]["universe-portal"]="soc1_"+key(9)
                elif mode=="origin":f.active["registered_origins"]["universe-portal"]="https://staging.universe-portal.shadowops.dpdns.org"
                elif mode=="vault-field":f.vault["signing_seed"]=key(11)
                elif mode=="path":f.candidate["config"]=transition.predecessor.PAWN_CONFIG
                else:f.candidate["digest"]=f.previous["digest"]
                with self.subTest(mode=mode),self.assertRaises(ValueError):
                    self.run_portal_image(f)
                self.assertFalse(f.changes)
                self.assertFalse(f.journal.path.exists())

    def test_registered_consumer_preserves_existing_pawn_action_and_image(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            pawn = transition.predecessor.PAWN_CONFIG
            f.previous = pair(pawn)
            f.current = f.previous
            f.candidate = {**f.previous, "config": self.policy.candidate_config}
            f.active["consumers"]["pawn-action"] = "soc1_" + key(8)
            f.vault["consumers"]["pawn-action"] = f.active["consumers"]["pawn-action"]
            f.configs = {pawn: deepcopy(f.active)}
            self.assertEqual(self.policy.observe_release(inspect(pawn)), f.previous)
            result = self.run_transition(f)
            self.assertEqual(result["source_sha"], f.previous["source_sha"])
            self.assertEqual(result["digest"], f.previous["digest"])
            self.assertEqual(f.configs[f.candidate["config"]]["consumers"]["pawn-action"],
                             f.active["consumers"]["pawn-action"])
            self.assertIn("pawn-action", f.callbacks[-1])

    def test_second_registered_game_preserves_first_game_and_image(self):
        proposal = onboarding.scaffold("first-game", access="public")
        registry_path = self.root / "config/identity/platform-contract.json"
        identity = onboarding.load_json(registry_path)
        identity["environments"]["staging"]["consumers"].append(proposal["identity_proposal"]["consumer"])
        registry_path.write_text(json.dumps(identity))
        (self.root / proposal["descriptor_path"]).write_text(json.dumps(public_fixture_descriptor("first-game")))
        self.policy = transition.ReleasePolicy("example-game", root=self.root)
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            path = str(transition.CONFIG_ROOT / "atlas-registered-first-game-service.json")
            f.previous = pair(path)
            f.current = f.previous
            f.candidate = {**f.previous, "config": self.policy.candidate_config}
            f.active["consumers"]["first-game"] = "soc1_" + key(8)
            f.active["registered_origins"] = {"first-game": "https://staging.first-game.shadowops.dpdns.org"}
            f.vault["consumers"]["first-game"] = f.active["consumers"]["first-game"]
            f.configs = {path: deepcopy(f.active)}
            self.assertEqual(self.policy.observe_release(inspect(path)), f.previous)
            result = self.run_transition(f)
            self.assertEqual(result["source_sha"], f.previous["source_sha"])
            self.assertEqual(f.configs[f.candidate["config"]]["consumers"]["first-game"],
                             f.active["consumers"]["first-game"])
            self.assertIn("first-game", f.callbacks[-1])
            self.assertEqual(f.configs[f.candidate["config"]]["registered_origins"], {
                "first-game": "https://staging.first-game.shadowops.dpdns.org",
                "example-game": "https://staging.example-game.shadowops.dpdns.org"})
            with patch.object(transition, "_validate_fixed_config") as validate:
                self.policy.validate_compose({}, f.previous)
                validate.assert_called_once_with({}, f.previous["digest"], path)
            for invalid in (path + ".bak", str(transition.CONFIG_ROOT / "atlas-registered-foreign-service.json")):
                with self.assertRaises(AtlasTransitionBlocked):
                    self.policy.check_pair({**f.previous, "config": invalid}, f.candidate)
            with self.assertRaises(AtlasTransitionBlocked):
                self.policy.check_pair(f.candidate, f.candidate)
            with self.assertRaises(AtlasTransitionBlocked):
                self.policy.check_pair(f.previous, {**f.candidate, "digest": NEW})

    def test_pending_journal_and_foreign_policy_refuse_before_activation(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            other = transition.ReleasePolicy("example-game", root=self.root)
            with self.assertRaises(AtlasTransitionBlocked):
                other.activate(f.previous, f.candidate, journal=f.journal)
            f.journal.begin(f.previous, f.candidate)
            with self.assertRaisesRegex(ActivationBlocked, "Pending"):
                self.run_transition(f)
            self.assertTrue(f.journal.path.exists())
            self.assertEqual(f.changes, [])
            self.assertEqual(f.probes, [])

    def test_compose_policy_uses_exact_derived_config(self):
        with tempfile.TemporaryDirectory() as directory:
            f = self.fixture(directory)
            with patch.object(transition, "_validate_fixed_config") as validate:
                self.policy.validate_compose({}, f.candidate)
                validate.assert_called_once_with({}, f.candidate["digest"], self.policy.candidate_config)
            with self.assertRaises(AtlasTransitionBlocked):
                self.policy.validate_compose({}, {**f.candidate, "config": "/tmp/foreign"})

    def test_registered_paths_are_pinned_to_reviewed_catalog(self):
        candidate = pair(self.policy.candidate_config)
        self.assertEqual(self.policy.config_path(candidate), Path(self.policy.candidate_config))
        legacy = pair(transition.predecessor.PAWN_CONFIG)
        self.assertEqual(self.policy.config_path(legacy), Path(transition.predecessor.PAWN_CONFIG))
        for untrusted in ("/tmp/foreign", self.policy.candidate_config + ".bak",
                          "/etc/shadowops/identity-staging/atlas-registered-foreign-service.json",
                          "/etc/shadowops/identity-staging/../identity-staging/atlas-registered-example-game-service.json"):
            with self.subTest(untrusted=untrusted), self.assertRaises(AtlasTransitionBlocked):
                self.policy.config_path({**candidate, "config": untrusted})
        proposal = onboarding.scaffold("later-game", access="public")
        registry_path = self.root / "config/identity/platform-contract.json"
        identity = onboarding.load_json(registry_path)
        identity["environments"]["staging"]["consumers"].append(proposal["identity_proposal"]["consumer"])
        registry_path.write_text(json.dumps(identity))
        (self.root / proposal["descriptor_path"]).write_text(json.dumps(public_fixture_descriptor("later-game")))
        later = str(transition.CONFIG_ROOT / "atlas-registered-later-game-service.json")
        with self.assertRaises(AtlasTransitionBlocked):
            self.policy.config_path({**candidate, "config": later})
        refreshed = transition.ReleasePolicy("example-game", root=self.root)
        self.assertEqual(refreshed.config_path({**candidate, "config": later}), Path(later))

    def test_registered_private_config_stages_only_exact_candidate(self):
        fixture = PrivateFixture()
        adapter = PrivateConfig(fixture, candidate_source=self.policy.candidate_config,
                                registered_policy=self.policy)
        config = {"environment": "staging", "consumers": {"example-game": "fixture"}}
        with patch.object(Path, "lstat", lambda p: fixture.lstat(p)):
            adapter.stage(self.policy.candidate_config, config)
            self.assertEqual(adapter.load(self.policy.candidate_config), config)
            with self.assertRaises(ActivationBlocked):
                adapter.stage("/tmp/foreign", config)
            with self.assertRaises(ActivationBlocked):
                adapter.load("/etc/shadowops/identity-staging/atlas-registered-foreign-service.json")
        self.assertEqual(fixture.writes, [self.policy.candidate_config])

    def test_registered_observer_requires_registered_exact_callback(self):
        expected = "https://staging.example-game.shadowops.dpdns.org/?shadowops=central"
        def runner(args, *, timeout):
            if args[:2] == ["docker", "ps"]:
                return "a"*64
            if args[:2] == ["docker", "inspect"]:
                return json.dumps(inspect(self.policy.candidate_config))
            if args[-1] == HOST + "/login?app=example-game":
                return '<body data-return-url="' + expected + '">\n200'
            raise AssertionError("Unexpected command")
        observer = HostObservation(runner, registered_policy=self.policy)
        self.assertEqual(observer.observe(), pair(self.policy.candidate_config))
        self.assertTrue(observer.callbacks_ready({"example-game": expected}))
        for callbacks in ({"foreign-game": expected}, {"example-game": expected + ".evil"}):
            with self.assertRaises(ActivationBlocked):
                observer.callbacks_ready(callbacks)

    def test_registered_image_and_connectivity_keep_existing_gates(self):
        candidate = pair(self.policy.candidate_config)
        image_runner = unittest.mock.Mock(return_value=SimpleNamespace(
            returncode=0, stdout=json.dumps(records(candidate))))
        self.assertTrue(image_admission.verify_image(candidate, runner=image_runner, registered_policy=self.policy))
        self.assertIn(candidate['source_sha'], image_runner.call_args.args[0])
        calls = []
        def runner(args, timeout=120):
            calls.append(args)
            if args[1:3] == ["image", "inspect"]:
                return json.dumps({"org.opencontainers.image.revision": candidate['source_sha'],
                    "org.opencontainers.image.source": "https://github.com/evilsysadmin/shadowops-infra"})
            return ""
        with patch.object(Path, 'lstat', metadata):
            self.assertTrue(connectivity.connectivity(candidate, preflight=preflight,
                image_admitted=lambda _: True, runner=runner, nonce="c"*24, registered_policy=self.policy))
        self.assertIn("type=bind,src=" + self.policy.candidate_config +
                      ",dst=/run/secrets/identity-staging.json,readonly", next(c for c in calls if c[1] == "run"))
        calls.clear()
        with self.assertRaises(ValueError):
            connectivity.connectivity({**candidate, 'config': '/tmp/untrusted'}, preflight=preflight,
                image_admitted=lambda _: True, runner=runner, registered_policy=self.policy)
        self.assertEqual(calls, [])

    def test_registered_host_adapter_reuses_shared_guarded_operator(self):
        previous = pair(transition.predecessor.PAWN_CONFIG)
        candidate = {**previous, 'config': self.policy.candidate_config}
        helpers = {name: unittest.mock.Mock() for name in ('prepare', 'release_helper', 'preflight', 'backup', 'vault_service')}
        with patch.object(host_operator, '_update', return_value={'source_sha': previous['source_sha']}) as update:
            result = host_operator.update_registered('example-game', previous, candidate, root=self.root, **helpers)
        self.assertEqual(result['source_sha'], previous['source_sha'])
        args = update.call_args.kwargs
        policy = args['registered_policy']
        policy.check_pair(previous, candidate)
        self.assertIs(args['activation'].__self__, policy)
        self.assertIs(args['checkpoint'].__self__, policy)
        self.assertEqual(args['custody_factory'](helpers['prepare']).candidate_source, candidate['config'])
        self.assertIs(args['observation_factory'](unittest.mock.Mock()).registered_policy, policy)
        with self.assertRaises(ValueError):
            policy.check_pair(previous, {**candidate, 'config': '/tmp/untrusted'})

    def test_registered_reconcile_discovers_pair_and_noop_without_extra_activation(self):
        for active_now in (False, True):
            with self.subTest(active_now=active_now), tempfile.TemporaryDirectory() as directory:
                f = self.fixture(directory)
                if active_now:
                    f.active = self.policy.consumer.candidate_config(f.active, f.vault)
                    f.current = f.candidate
                    f.configs = {f.current["config"]: deepcopy(f.active)}
                observer = unittest.mock.Mock()
                observer.observe.return_value = f.current
                observer.public_sha.return_value = f.current["source_sha"]
                observer.callbacks_ready.return_value = True
                private = unittest.mock.Mock()
                private.load.side_effect = lambda path: deepcopy(f.configs[path])
                with patch.object(host_operator, "STATE", Path(directory)), \
                     patch.object(host_operator, "HostObservation", return_value=observer), \
                     patch.object(host_operator, "PrivateConfig", return_value=private), \
                     patch.object(host_operator, "verify_image", return_value=True), \
                     patch.object(host_operator, "update_registered", return_value={"source_sha": f.current["source_sha"]}) as update, \
                     patch.object(transition.ReleasePolicy, "checkpoint",
                                  lambda policy, path: transition.RegisteredCheckpoint(path, policy=policy, expected_uid=os.getuid())):
                    kwargs = dict(root=self.root, prepare=unittest.mock.Mock(), release_helper=unittest.mock.Mock(),
                                  preflight=unittest.mock.Mock(), backup=unittest.mock.Mock(),
                                  vault_service=lambda: deepcopy(f.vault), lock=lambda _: nullcontext(),
                                  check_shared=lambda: None)
                    if active_now:
                        result = host_operator.reconcile_registered("example-game", verify_only=True, **kwargs)
                        self.assertFalse(result["activation_performed"])
                        update.assert_not_called()
                        observer.callbacks_ready.assert_called_once_with(self.policy.consumer.callbacks_for(f.active))
                        observer.callbacks_ready.return_value = False
                        with self.assertRaises(ActivationBlocked):
                            host_operator.reconcile_registered("example-game", **kwargs)
                        update.assert_not_called()
                    else:
                        with self.assertRaises(ActivationBlocked):
                            host_operator.reconcile_registered("example-game", verify_only=True, **kwargs)
                        update.assert_not_called()
                        result = host_operator.reconcile_registered("example-game", **kwargs)
                        self.assertTrue(result["activation_performed"])
                        self.assertEqual(update.call_args.args, ("example-game", f.previous, f.candidate))
                    self.assertEqual(result["authenticated_gameplay"], "not-verified")
                    private.stage.assert_not_called()
                    pending = transition.RegisteredCheckpoint(Path(directory), policy=self.policy, expected_uid=os.getuid())
                    pending.begin(f.previous, f.candidate)
                    update.reset_mock()
                    with self.assertRaisesRegex(ActivationBlocked, "Pending"):
                        host_operator.reconcile_registered("example-game", **kwargs)
                    update.assert_not_called()

    def test_exact_consumer_reconcile_checks_live_pair_and_v3_before_activation(self):
        import identity_staging_atlas_backup_v3 as v3
        with tempfile.TemporaryDirectory() as directory:
            f=self.fixture(directory)
            observer=unittest.mock.Mock()
            observer.observe.return_value=f.previous
            private=unittest.mock.Mock()
            private.load.return_value=deepcopy(f.active)
            with patch.object(host_operator,"STATE",Path(directory)), \
                 patch.object(host_operator,"HostObservation",return_value=observer), \
                 patch.object(host_operator,"PrivateConfig",return_value=private), \
                 patch.object(host_operator,"lifecycle_restore_mode",return_value=True) as marker, \
                 patch.object(host_operator,"lifecycle_timer_ready",return_value=True) as timer, \
                 patch.object(v3,"require_installed_v3_restore") as restore, \
                 patch.object(host_operator,"update_registered",return_value={"source_sha":f.previous["source_sha"]}) as update, \
                 patch.object(transition.ReleasePolicy,"checkpoint",lambda policy,path:transition.RegisteredCheckpoint(path,policy=policy,expected_uid=os.getuid())):
                kwargs=dict(root=self.root,prepare=unittest.mock.Mock(),release_helper=unittest.mock.Mock(),
                            preflight=unittest.mock.Mock(),backup=unittest.mock.Mock(),
                            vault_service=lambda:deepcopy(f.vault),lock=lambda _:nullcontext(),check_shared=lambda:None)
                with self.assertRaisesRegex(ActivationBlocked,"Expected previous release differs"):
                    host_operator.reconcile_registered("example-game",expected_release=("f"*40,f.previous["digest"]),**kwargs)
                private.load.assert_not_called();update.assert_not_called()
                expected=(f.previous["source_sha"],f.previous["digest"])
                marker.return_value=False
                with self.assertRaisesRegex(ActivationBlocked,"Lifecycle backup timer not verified"):
                    host_operator.reconcile_registered("example-game",expected_release=expected,**kwargs)
                restore.assert_not_called();update.assert_not_called()
                marker.return_value=True;timer.return_value=False
                with self.assertRaises(ActivationBlocked):
                    host_operator.reconcile_registered("example-game",expected_release=expected,**kwargs)
                restore.assert_not_called();update.assert_not_called()
                timer.return_value=True
                result=host_operator.reconcile_registered("example-game",expected_release=expected,**kwargs)
                self.assertTrue(result["activation_performed"])
                restore.assert_called_once_with(f.active,Path(directory))
                self.assertEqual(update.call_args.args,("example-game",f.previous,f.candidate))
                private.stage.assert_not_called()

    def test_registered_host_adapter_runs_locked_transition_and_rollback(self):
        for rollback in (False, True):
            with self.subTest(rollback=rollback), tempfile.TemporaryDirectory() as directory:
                f = self.fixture(directory)
                f.bad_candidate = rollback
                observer = unittest.mock.Mock()
                observer.observe.side_effect = lambda: f.current
                observer.public_sha.side_effect = lambda: f.current['source_sha']
                observer.callbacks_ready.side_effect = f.ready
                private = unittest.mock.Mock()
                private.load.side_effect = lambda path: deepcopy(f.configs[path])
                private.stage.side_effect = f.stage
                def compose(item, *, operation, **kwargs):
                    if operation == 'activate':
                        f.activate(item)
                    return {}
                with patch.object(host_operator, 'STATE', Path(directory)), \
                     patch.object(host_operator, 'HostObservation', return_value=observer), \
                     patch.object(host_operator, 'PrivateConfig', return_value=private), \
                     patch.object(host_operator, 'compose_run', side_effect=compose), \
                     patch.object(host_operator, 'verify_image', return_value=True), \
                     patch.object(host_operator, 'connectivity', side_effect=lambda item, **kwargs: f.probe(item)), \
                     patch.object(transition.ReleasePolicy, 'validate_compose'), \
                     patch.object(transition.ReleasePolicy, 'checkpoint',
                                  lambda policy, path: transition.RegisteredCheckpoint(path, policy=policy, expected_uid=os.getuid())):
                    kwargs = dict(root=self.root, prepare=unittest.mock.Mock(), release_helper=unittest.mock.Mock(),
                        preflight=unittest.mock.Mock(), backup=unittest.mock.Mock(),
                        vault_service=lambda: deepcopy(f.vault), lock=lambda _: nullcontext(),
                        check_shared=lambda: None, restore=lambda *args: None)
                    if rollback:
                        with self.assertRaises(AtlasTransitionBlocked):
                            host_operator.update_registered('example-game', f.previous, f.candidate, **kwargs)
                        self.assertEqual(f.changes, [f.candidate, f.previous])
                    else:
                        result = host_operator.update_registered('example-game', f.previous, f.candidate, **kwargs)
                        self.assertEqual(result['consumer_count'], len(f.active['consumers']) + 1)
                        self.assertEqual(f.changes, [f.candidate])
                self.assertEqual(f.probes, [f.previous, f.candidate])


if __name__ == "__main__":
    unittest.main()
