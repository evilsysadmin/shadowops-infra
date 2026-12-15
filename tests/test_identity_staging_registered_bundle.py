"""Offline registered-consumer custody candidate; never connects to Vault."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import identity_staging_bundle as bundle
import project_registered_custody as custody
import project_onboarding as onboarding
from test_radar_identity_vault import Fake, key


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


class RegisteredBundleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / 'config/projects').mkdir(parents=True)
        (self.root / 'config/identity').mkdir()
        contract = onboarding.load_json(onboarding.ROOT / 'config/identity/platform-contract.json')
        for project in ('first-game', 'second-game'):
            proposal = onboarding.scaffold(project, access='public')
            contract['environments']['staging']['consumers'].append(proposal['identity_proposal']['consumer'])
            (self.root / proposal['descriptor_path']).write_text(json.dumps(public_fixture_descriptor(project)))
        (self.root / 'config/identity/platform-contract.json').write_text(json.dumps(contract))

    def test_candidate_preserves_all_custody_and_reuses_existing_proof(self):
        original = Fake().bundle
        before = deepcopy(original)
        with patch.object(bundle, 'random32', side_effect=[key(8), key(9)]) as random:
            first = bundle.registered_candidate(original, 'first-game', root=self.root)
            again = bundle.registered_candidate(first, 'first-game', root=self.root)
            second = bundle.registered_candidate(again, 'second-game', root=self.root)
        self.assertEqual(original, before)
        self.assertEqual(first, again)
        self.assertEqual(random.call_count, 2)
        expected = deepcopy(before)
        expected['consumers'].update({'first-game': 'soc1_' + key(8), 'second-game': 'soc1_' + key(9)})
        self.assertEqual(second, expected)
        bundle.validate(second, registered_root=self.root)
        service = bundle.service_config(second, registered_root=self.root)
        self.assertEqual(service['consumers'], second['consumers'])
        self.assertEqual(service['signing_seed'], before['signing_seed'])
        with self.assertRaises(bundle.BundleError):
            bundle.service_config(second)
        with self.assertRaises(bundle.BundleError):
            bundle.validate(second)  # Existing fixed operators remain fail-closed.

    def test_existing_conditional_operators_preserve_registered_proofs(self):
        import identity_staging_pawn_custody as pawn
        import radar_identity_vault as radar

        for operator in ("pawn-action", "cyberradar"):
            with self.subTest(operator=operator):
                fake = Fake()
                with patch.object(bundle, "random32", return_value=key(8)):
                    fake.bundle = bundle.registered_candidate(fake.bundle, "first-game", root=self.root)
                before = deepcopy(fake.bundle)

                def operate(root=None):
                    if operator == "pawn-action":
                        return pawn.reconcile(fake.sdk, {}, "vault", "compartment",
                                              registered_root=root, sleep=lambda _: None)
                    return radar.operate(fake.sdk, {}, "vault", "compartment",
                                         "enable", fake.version, registered_root=root,
                                         sleep=lambda _: None)

                # Legacy callers still fail closed without an explicit catalog.
                with self.assertRaises(bundle.BundleError):
                    operate()
                self.assertEqual(fake.writes, [])
                with patch.object(bundle, "random32", return_value=key(9)):
                    self.assertTrue(operate(self.root)["changed"])
                    self.assertFalse(operate(self.root)["changed"])
                before["consumers"][operator] = "soc1_" + key(9)
                self.assertEqual(fake.bundle, before)
                self.assertEqual(len(fake.writes), 1)
                fake.bundle["consumers"]["foreign-game"] = "soc1_" + key(10)
                with self.assertRaises(bundle.BundleError):
                    operate(self.root)
                self.assertEqual(len(fake.writes), 1)

    def test_legacy_provisioner_preserves_registered_custody_with_exact_cas(self):
        import identity_staging_provision as provision
        from types import SimpleNamespace

        fake = Fake()
        with patch.object(bundle, "random32", return_value=key(8)):
            fake.bundle = bundle.registered_candidate(fake.bundle, "first-game", root=self.root)
        before = deepcopy(fake.bundle)
        with self.assertRaises(provision.ProvisionError):
            provision.load_existing(fake.sdk, {}, "vault", "compartment")
        cf = SimpleNamespace(account="fixture", call=lambda *args: before["tunnel_token"])
        with patch.object(provision, "config_from_env", return_value={}), \
             patch.object(provision, "resolve_existing_host", return_value=("compartment", "instance")), \
             patch.object(provision, "resolve_vault", return_value=("vault", "key", "compartment")), \
             patch.object(provision, "ensure_tunnel", return_value="fixture"), \
             patch.object(provision, "dns_plan", return_value=("zone", "target", True)), \
             patch.object(bundle, "random32", return_value=key(9)):
            for _ in range(2):
                provision.provision(fake.sdk, {"IDENTITY_STAGING_FOOTBALL": "enable"}, cf,
                                    registered_root=self.root)
        before["consumers"]["football"] = "soc1_" + key(9)
        self.assertEqual(fake.bundle, before)
        self.assertEqual(len(fake.writes), 1)
        self.assertEqual(fake.writes[0]["if_match"], "7")

    def test_legacy_provisioner_rejects_stale_or_appearing_custody(self):
        import identity_staging_provision as provision

        fake = Fake()
        observed = provision.load_existing(fake.sdk, {}, "vault", "compartment")
        candidate = deepcopy(observed.bundle)
        candidate["tunnel_token"] = "replacement-token-" + "a"*64
        with self.assertRaises(provision.ProvisionError):
            provision.store(fake.sdk, {}, "compartment", "vault", "key", candidate)
        self.assertEqual(fake.writes, [])
        # Simulate the provider rejecting the single stale conditional update.
        fake.reject_update = True
        with self.assertRaises(RuntimeError):
            provision.store(fake.sdk, {}, "compartment", "vault", "key", candidate, existing=observed)
        self.assertEqual(len(fake.writes), 1)
        self.assertEqual(fake.bundle, observed.bundle)

    def test_foreign_consumer_and_reused_proof_are_rejected(self):
        original = Fake().bundle
        for project in ('unknown-game', 'tactical-shadowops', '../first-game'):
            with self.subTest(project=project), self.assertRaises(bundle.BundleError):
                bundle.registered_candidate(original, project, root=self.root)
        foreign = deepcopy(original)
        foreign['consumers']['unknown-game'] = 'soc1_' + key(9)
        with self.assertRaises(bundle.BundleError):
            bundle.registered_candidate(foreign, 'first-game', root=self.root)
        existing = next(iter(original['consumers'].values()))[5:]
        with patch.object(bundle, 'random32', return_value=existing), self.assertRaises(bundle.BundleError):
            bundle.registered_candidate(original, 'first-game', root=self.root)

    def test_read_only_preflight_handles_absent_and_existing_registered_proofs(self):
        fake = Fake()
        with patch.object(bundle, 'random32', return_value=key(8)):
            fake.bundle = bundle.registered_candidate(fake.bundle, 'first-game', root=self.root)
        for project, status in (('first-game', 'present'), ('second-game', 'absent')):
            result = custody.observe(fake.sdk, {}, 'vault', 'compartment', project, root=self.root)
            self.assertEqual(result, {'project': project, 'status': status, 'version': 7,
                                      'changed': False, 'activation': 'not-verified'})
            self.assertNotIn('soc1_', json.dumps(result))
        self.assertEqual(fake.writes, [])

    def test_read_only_preflight_fails_before_mutation_on_unsafe_custody(self):
        for mutate in (lambda f: f.rows.clear(), lambda f: f.rows.append(f.rows[0]),
                       lambda f: setattr(f, 'change_on_read', True),
                       lambda f: f.bundle.update(environment='production')):
            fake = Fake()
            mutate(fake)
            with self.assertRaises(ValueError):
                custody.observe(fake.sdk, {}, 'vault', 'compartment', 'first-game', root=self.root)
            self.assertEqual(fake.writes, [])

    def test_reconcile_requires_reader_compatibility_and_preserves_custody(self):
        fake = Fake()
        before = deepcopy(fake.bundle)
        with self.assertRaises(custody.CustodyBlocked):
            custody.reconcile(fake.sdk, {}, 'vault', 'compartment', 'first-game',
                              readers_compatible=lambda: False, root=self.root, sleep=lambda _: None)
        self.assertEqual(fake.writes, [])
        with patch.object(bundle, 'random32', return_value=key(8)):
            result = custody.reconcile(fake.sdk, {}, 'vault', 'compartment', 'first-game',
                                       readers_compatible=lambda: True, root=self.root, sleep=lambda _: None)
            with self.assertRaises(custody.CustodyBlocked):
                custody.reconcile(fake.sdk, {}, 'vault', 'compartment', 'first-game',
                                  readers_compatible=lambda: False, root=self.root, sleep=lambda _: None)
            again = custody.reconcile(fake.sdk, {}, 'vault', 'compartment', 'first-game',
                                      readers_compatible=lambda: True, root=self.root, sleep=lambda _: None)
        before['consumers']['first-game'] = 'soc1_' + key(8)
        self.assertEqual(fake.bundle, before)
        self.assertEqual((result['changed'], result['version']), (True, 8))
        self.assertEqual((again['changed'], again['version']), (False, 8))
        self.assertEqual(len(fake.writes), 1)
        self.assertNotIn('soc1_', json.dumps(result))

    def test_registered_reconcile_delegates_to_shared_cas(self):
        fake = Fake()
        from radar_identity_vault import commit_candidate
        with patch.object(bundle, 'random32', return_value=key(8)), \
             patch.object(custody, 'commit_candidate', wraps=commit_candidate) as commit:
            result = custody.reconcile(fake.sdk, {}, 'vault', 'compartment', 'first-game',
                                       readers_compatible=lambda: True, root=self.root, sleep=lambda _: None)
        commit.assert_called_once()
        self.assertEqual(result['version'], 8)
        self.assertEqual(len(fake.writes), 1)
        self.assertEqual(commit.call_args.kwargs['version'], 7)
        self.assertEqual(commit.call_args.kwargs['etag'], '7')

    def test_reconcile_never_retries_uncertain_write_or_mismatched_readback(self):
        for flag, error in (('reject_update', RuntimeError), ('bad_readback', custody.CustodyBlocked)):
            fake = Fake()
            if flag == 'bad_readback':
                original_update = fake.update_secret
                def corrupt(*args, **kwargs):
                    original_update(*args, **kwargs)
                    fake.bundle['consumers'].pop('first-game')
                fake.update_secret = corrupt
            else:
                setattr(fake, flag, True)
            with self.subTest(flag=flag), self.assertRaises(error):
                custody.reconcile(fake.sdk, {}, 'vault', 'compartment', 'first-game',
                                  readers_compatible=lambda: True, root=self.root, sleep=lambda _: None)
            self.assertEqual(len(fake.writes), 1)


if __name__ == '__main__':
    unittest.main()
