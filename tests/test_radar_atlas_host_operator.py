from contextlib import contextmanager
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from test_identity_staging_atlas_release_pair import pair, NEW
from identity_staging_atlas_transition import STARADVS_CONFIG, AtlasTransitionBlocked
from radar_atlas_release_pair import RADAR_CONFIG
import radar_atlas_host_operator as op


class HostOperatorTests(unittest.TestCase):
    def test_upgrade_explicit_vault_preserves_current_bundle_gate(self):
        previous = pair(op.pawn.PAWN_CONFIG)
        candidate = pair(op.pawn.PAWN_CONFIG, NEW, "d"*40)
        locator = "ocid1.vault.oc1.eu-frankfurt-1.fixturevaultidentifier"
        local, observer = Mock(), Mock()
        observer.observe.return_value = previous
        local.discover_staging_vault.side_effect = ValueError("discovery unavailable")
        with patch.object(op, "HostObservation", return_value=observer), \
             patch.object(op, "_update") as update, \
             patch.object(op, "service_config", return_value={"environment": "staging"}) as derive:
            kwargs = dict(prepare=Mock(), release_helper=Mock(), preflight=Mock(), backup=Mock(),
                          local_reader=local)
            args = (previous["source_sha"], previous["digest"], candidate["source_sha"], candidate["digest"])
            with self.assertRaises(ValueError):
                op.upgrade_active_image(*args, **kwargs)
            update.assert_not_called()
            local.discover_staging_vault.reset_mock()
            op.upgrade_active_image(*args, vault=locator, **kwargs)
            local.discover_staging_vault.assert_not_called()
            local.read_bundle.assert_not_called()
            self.assertEqual(update.call_args.args, (previous, candidate))
            self.assertEqual(update.call_args.kwargs["vault_service"](), {"environment": "staging"})
            local.read_bundle.assert_called_once_with(locator)
            derive.assert_called_once_with(local.read_bundle.return_value)
            update.reset_mock()
            with self.assertRaises(op.ActivationBlocked):
                op.upgrade_active_image(*args, vault="ocid1.vault.oc1.us-ashburn-1.fixturevaultidentifier", **kwargs)
            update.assert_not_called()

    def test_fixed_compose_command_and_environment(self):
        r = pair(RADAR_CONFIG)
        executor = Mock(return_value=NS(returncode=0, stdout='{}'))
        self.assertEqual(op.compose_run(r, operation="config", executor=executor), {})
        op.compose_run(r, operation="activate", executor=executor)
        args, kwargs = executor.call_args
        self.assertEqual(args[0], op.COMPOSE + op.UP_COMMAND)
        self.assertEqual(args[0][-1], "identity")
        self.assertIn("--no-deps", args[0])
        self.assertEqual(kwargs["env"]["IDENTITY_ATLAS_SERVICE_CONFIG"], RADAR_CONFIG)
        self.assertEqual(kwargs["env"]["IDENTITY_IMAGE_DIGEST"], r["digest"])
        self.assertEqual(len(executor.call_args_list), 2)
        with self.assertRaises(op.ActivationBlocked):
            op.compose_run(r, operation="down", executor=executor)
        with self.assertRaises(AtlasTransitionBlocked):
            op.compose_run(pair("/tmp/foreign"), operation="activate", executor=executor)
        self.assertEqual(len(executor.call_args_list), 2)

    def test_locked_integration_wires_existing_adapters_and_rechecks_compose(self):
        previous, candidate = pair(STARADVS_CONFIG), pair(RADAR_CONFIG, NEW, "d"*40)
        events = []
        @contextmanager
        def lock(path):
            self.assertEqual(path,op.STATE)
            events.append("locked")
            try:
                yield
            finally:
                events.append("unlocked")
        prepare, release, preflight, backup = Mock(), Mock(), Mock(), Mock()
        observer = Mock()
        observer.observe.return_value = previous
        custody = Mock()
        custody.load.return_value = {"environment":"staging"}
        journal = Mock()
        journal.path.exists.return_value = False
        journal.path.is_symlink.return_value = False
        compose = Mock(return_value={})
        restore = Mock()
        admitted = Mock(return_value=True)
        vault = Mock(return_value={"environment":"staging"})
        shared = Mock()
        def orchestrate(old,new,**kw):
            self.assertEqual(events,["locked"])
            self.assertEqual((old,new),(previous,candidate))
            self.assertIs(kw["image_admitted"],admitted)
            self.assertTrue(kw["restore_ready"]())
            self.assertTrue(kw["custody_ready"]())
            vault.return_value = {"environment":"staging","changed":True}
            self.assertFalse(kw["custody_ready"]())
            self.assertTrue(kw["preflight"](candidate))
            kw["stage_config"](RADAR_CONFIG, {})
            kw["activate"](candidate)
            kw["activate"](previous)
            return {"source_sha":new["source_sha"]}
        with patch.object(op,"HostObservation",return_value=observer), \
             patch.object(op,"PrivateConfig",return_value=custody), \
             patch.object(op,"connectivity",return_value=True), \
             patch.object(op,"validate_compose") as validate, \
             patch.object(op,"activate_radar",side_effect=orchestrate):
            result = op.update(previous,candidate,prepare=prepare,release_helper=release,
                               preflight=preflight,backup=backup,vault_service=vault,image_admitted=admitted,
                               lock=lock,check_shared=shared,restore=restore,compose=compose,
                               checkpoint=lambda _:journal)
        self.assertEqual(result,{"source_sha":candidate["source_sha"]})
        self.assertEqual(events,["locked","unlocked"])
        self.assertEqual(validate.call_count,2)
        self.assertEqual(shared.call_count,3)
        self.assertEqual([c.kwargs["operation"] for c in compose.call_args_list],
                         ["config","activate","config","activate"])
        restore.assert_called_once_with(backup.private_config.return_value,op.STATE)

    def test_restore_refresh_inside_lock_then_readonly_final_gate(self):
        from contextlib import nullcontext
        previous, candidate = pair(STARADVS_CONFIG), pair(RADAR_CONFIG, NEW, "d"*40)
        backup = Mock()
        backup.ensure_restore_locked.return_value = "refreshed"
        journal = Mock()
        journal.path.exists.return_value = False
        journal.path.is_symlink.return_value = False
        observer, custody = Mock(), Mock()
        observer.observe.return_value = previous
        custody.load.return_value={"environment":"staging","mongo_privilege_mode":"database-scoped"}
        restore = Mock(side_effect=[op.BackupError("expired"), {}, op.BackupError("changed")])
        def orchestrate(old, new, **kw):
            self.assertTrue(kw["restore_ready"]())
            backup.ensure_restore_locked.assert_called_once_with()
            with self.assertRaises(op.BackupError):
                kw["restore_ready"]()
            backup.ensure_restore_locked.assert_called_once_with()
            return {"blocked": True}
        compose = Mock()
        with patch.object(op,"HostObservation",return_value=observer), \
             patch.object(op,"PrivateConfig",return_value=custody), \
             patch.object(op,"activate_radar",side_effect=orchestrate):
            result = op.update(previous,candidate,prepare=Mock(),release_helper=Mock(),
                               preflight=Mock(),backup=backup,vault_service=Mock(),
                               image_admitted=Mock(),lock=lambda _:nullcontext(),
                               check_shared=Mock(),restore=restore,compose=compose,
                               checkpoint=lambda _:journal)
        self.assertEqual(result, {"blocked": True})
        compose.assert_not_called()
        self.assertEqual(restore.call_count,3)

    def test_post_exposure_restore_gate_never_falls_back_to_legacy(self):
        from contextlib import nullcontext
        previous,candidate=pair(STARADVS_CONFIG),pair(RADAR_CONFIG,NEW,"d"*40)
        backup=Mock()
        journal=Mock()
        journal.path.exists.return_value=False
        journal.path.is_symlink.return_value=False
        observer,custody=Mock(),Mock()
        observer.observe.return_value=previous
        active={"environment":"staging","admin_lifecycle_enabled":True,"admin_lifecycle_mongo_uri":"private"}
        custody.load.return_value=active
        restore=Mock()
        def orchestrate(old,new,**kw):
            self.assertTrue(kw["restore_ready"]())
            with self.assertRaises(op.BackupError):
                kw["restore_ready"]()
            return {"blocked":True}
        with patch.object(op,"HostObservation",return_value=observer), \
             patch.object(op,"PrivateConfig",return_value=custody), \
             patch.object(op,"lifecycle_restore_mode",return_value=True), \
             patch.object(op,"lifecycle_timer_ready",return_value=True), \
             patch("identity_staging_atlas_backup_v3.require_installed_v3_restore",side_effect=[{},op.BackupError("stale")]) as v3, \
             patch.object(op,"activate_radar",side_effect=orchestrate):
            result=op.update(previous,candidate,prepare=Mock(),release_helper=Mock(),preflight=Mock(),
                backup=backup,vault_service=Mock(),image_admitted=Mock(),lock=lambda _:nullcontext(),
                check_shared=Mock(),restore=restore,compose=Mock(),checkpoint=lambda _:journal)
        self.assertEqual(result,{"blocked":True})
        self.assertEqual(v3.call_count,2)
        restore.assert_not_called()
        backup.ensure_restore_locked.assert_not_called()

    def test_pending_journal_blocks_before_host_or_vault_access(self):
        @contextmanager
        def lock(_):
            yield
        journal=Mock()
        journal.path.exists.return_value=True
        vault, shared=Mock(),Mock()
        with patch.object(op,"HostObservation") as observation, self.assertRaisesRegex(op.ActivationBlocked,"Pending"):
            op.update(pair(STARADVS_CONFIG),pair(RADAR_CONFIG),prepare=Mock(),
                      release_helper=Mock(),preflight=Mock(),backup=Mock(),
                      vault_service=vault,image_admitted=Mock(),lock=lock,
                      check_shared=shared,checkpoint=lambda _:journal)
        observation.assert_not_called()
        vault.assert_not_called()
        shared.assert_not_called()


    def test_existing_vault_reader_is_read_only_and_validates_bundle(self):
        from test_cyberradar_identity_custody import fixture, key
        bundle = fixture()
        vault = "ocid1.vault.oc1.eu.fixtureidentifier"
        local = Mock()
        local.read_bundle.return_value = bundle
        previous, candidate = pair(STARADVS_CONFIG), pair(RADAR_CONFIG)
        def call(old, new, **kwargs):
            with self.assertRaisesRegex(op.ActivationBlocked, "custody unavailable"):
                kwargs["vault_service"]()
            bundle["consumers"]["cyberradar"] = "soc1_" + key(5)
            cfg = kwargs["vault_service"]()
            self.assertEqual(cfg["consumers"]["cyberradar"], "soc1_" + key(5))
            self.assertEqual(cfg["environment"], "staging")
            return {"source_sha":new["source_sha"]}
        with patch.object(op, "update", side_effect=call):
            result = op.update_from_vault(previous,candidate,vault=vault,local_reader=local)
        self.assertEqual(result, {"source_sha":candidate["source_sha"]})
        self.assertEqual(local.read_bundle.call_count,2)
        local.read_bundle.assert_called_with(vault)
        with patch.object(op,"update") as update, self.assertRaises(op.ActivationBlocked):
            op.update_from_vault(previous,candidate,vault="foreign",local_reader=local)
        update.assert_not_called()


if __name__=="__main__":
    unittest.main()

class SharedHostAdapterTests(unittest.TestCase):
    def test_tactical_selects_reviewed_policy_and_fixed_candidate(self):
        from identity_staging_atlas_transition import TACTICAL_CONFIG
        previous, candidate = pair(STARADVS_CONFIG), pair(TACTICAL_CONFIG, NEW, "d"*40)
        helpers = dict(prepare=Mock(), release_helper=Mock(), preflight=Mock(),
                       backup=Mock(), vault_service=Mock())
        with patch.object(op, "_update", return_value={"source_sha":candidate["source_sha"]}) as update:
            result = op.update_project("tactical-shadowops", previous, candidate, **helpers)
            self.assertEqual(result["source_sha"], candidate["source_sha"])
            kw = update.call_args.kwargs
            self.assertIs(kw["pair_policy"], op.check_tactical_pair)
            self.assertIs(kw["checkpoint"], op.TacticalReleaseCheckpoint)
            self.assertIs(kw["activation"], op._activate_tactical)
            self.assertEqual(kw["custody_factory"](helpers["prepare"]).candidate_source, TACTICAL_CONFIG)
            self.assertEqual(kw["observation_factory"](Mock()).origins["tactical"], "tactical")
            self.assertNotIn("tactical", op.HostObservation(Mock()).origins)
        with self.assertRaises(op.ActivationBlocked):
            op.update_project("unreviewed", previous, candidate, **helpers)
        with self.assertRaises(AtlasTransitionBlocked):
            op.update_tactical(previous, pair(RADAR_CONFIG), **helpers)

    def test_tactical_private_candidate_scope_is_not_radar_scope(self):
        from identity_staging_atlas_transition import TACTICAL_CONFIG
        prepare = Mock()
        custody = op.PrivateConfig(prepare, candidate_source=TACTICAL_CONFIG)
        with self.assertRaises(op.ActivationBlocked):
            custody.stage(RADAR_CONFIG, {"environment":"staging"})
        with self.assertRaises(op.ActivationBlocked):
            op.PrivateConfig(prepare).stage(TACTICAL_CONFIG, {"environment":"staging"})
        prepare._write_new.assert_not_called()
        with self.assertRaises(op.ActivationBlocked):
            op.PrivateConfig(prepare, candidate_source="/tmp/unreviewed")
