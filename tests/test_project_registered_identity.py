"""Descriptor-driven Identity policy with synthetic custody; no live I/O."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_onboarding as onboarding
import project_registered_identity as registered
from test_cyberradar_identity_custody import RadarCustodyTests, key


class RegisteredIdentityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "config/projects").mkdir(parents=True)
        (self.root / "config/identity").mkdir()
        proposal = onboarding.scaffold("example-game")
        self.identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        self.identity["environments"]["staging"]["consumers"].append(
            proposal["identity_proposal"]["consumer"])
        self.descriptor = proposal["descriptor"]
        self.save()
        self.active, self.vault = RadarCustodyTests().configs()
        self.vault["consumers"]["example-game"] = "soc1_" + key(6)

    def save(self):
        (self.root / "config/projects/example-game.json").write_text(json.dumps(self.descriptor))
        (self.root / "config/identity/platform-contract.json").write_text(json.dumps(self.identity))

    def policy(self):
        return registered.ConsumerPolicy("example-game", root=self.root)

    def test_registered_candidate_preserves_all_existing_custody_and_callbacks(self):
        policy = self.policy()
        old = deepcopy((self.active, self.vault))
        result = policy.candidate_config(self.active, self.vault)
        expected = deepcopy(self.active)
        expected["consumers"]["example-game"] = self.vault["consumers"]["example-game"]
        expected["registered_origins"] = {"example-game": "https://staging.example-game.shadowops.dpdns.org"}
        self.assertEqual(result, expected)
        self.assertNotIn("cyberradar", result["consumers"])
        self.assertEqual((self.active, self.vault), old)
        self.assertEqual(policy.callbacks_for(result), {
            **policy.callbacks_for(self.active),
            "example-game": "https://staging.example-game.shadowops.dpdns.org/?shadowops=central"})
        self.assertEqual(policy.callbacks_for({"environment": "staging",
                         "consumers": {"cka-simulator": "fixture", "pawn-action": "fixture"}}),
                         {"cka-simulator": "https://staging.cka.shadowops.dpdns.org/?shadowops=central",
                          "pawn-action": "https://staging.pawnaction.shadowops.dpdns.org/?shadowops=central"})

    def test_runtime_origins_are_derived_only_from_reviewed_active_consumers(self):
        policy = self.policy()
        result = policy.candidate_config(self.active, self.vault)
        for origins in ({}, {"example-game": "https://staging.other-game.shadowops.dpdns.org"},
                        {**result["registered_origins"], "cyberradar": "https://staging.cyberradar.shadowops.dpdns.org"}):
            changed = deepcopy(result)
            changed["registered_origins"] = origins
            with self.assertRaises(registered.RegisteredIdentityBlocked):
                policy.callbacks_for(changed)
        supplied = deepcopy(self.vault)
        supplied["registered_origins"] = result["registered_origins"]
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            policy.candidate_config(self.active, supplied)

    def test_public_plan_contains_no_private_values_and_grants_no_authority(self):
        plan = self.policy().plan()
        self.assertEqual(plan["credential_binding"], "SHADOWOPS_EXAMPLE_GAME_SERVICE_CREDENTIAL")
        self.assertEqual(plan["custody"], "not-verified")
        self.assertEqual(plan["activation"], "not-executed")
        self.assertFalse(plan["publication_authorized"])
        self.assertNotIn(self.vault["consumers"]["example-game"], json.dumps(plan))

    def test_portal_has_single_reviewed_origin_without_game_descriptor(self):
        portal = registered.ConsumerPolicy("universe-portal", root=self.root)
        vault = deepcopy(self.vault)
        vault["consumers"]["universe-portal"] = "soc1_" + key(7)
        expected = deepcopy(self.active)
        expected["consumers"]["universe-portal"] = vault["consumers"]["universe-portal"]
        expected["registered_origins"] = {"universe-portal": "https://staging.shadowops.dpdns.org"}
        self.assertEqual(portal.candidate_config(self.active, vault), expected)
        self.assertFalse(portal.plan()["publication_authorized"])
        self.assertEqual(portal.callback_for("universe-portal"),
                         "https://staging.shadowops.dpdns.org/?shadowops=central")
        row = next(c for c in self.identity["environments"]["staging"]["consumers"]
                   if c["audience"] == "universe-portal")
        for wrong in ("https://shadowops.dpdns.org",
                      "https://staging.universe-portal.shadowops.dpdns.org",
                      "https://staging.shadowops.dpdns.org.evil.example"):
            row["origin"] = wrong
            self.save()
            with self.assertRaises(registered.RegisteredIdentityBlocked):
                registered.ConsumerPolicy("universe-portal", root=self.root)
        row["origin"] = "https://staging.shadowops.dpdns.org"
        row["status"] = "active"
        self.save()
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            registered.ConsumerPolicy("universe-portal", root=self.root)

    def test_other_consumer_cannot_claim_portal_origin(self):
        row = next(c for c in self.identity["environments"]["staging"]["consumers"]
                   if c["audience"] == "example-game")
        row["origin"] = "https://staging.shadowops.dpdns.org"
        self.save()
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            self.policy()

    def test_bad_or_reused_proofs_and_existing_consumer_drift_are_blocked(self):
        policy = self.policy()
        for change in (
                lambda a,v:v["consumers"].pop("example-game"),
                lambda a,v:v["consumers"].update({"example-game":v["consumers"]["chronicles"]}),
                lambda a,v:v["consumers"].update({"example-game":"soc1_"+key(1)}),
                lambda a,v:v["consumers"].update({"unknown":"soc1_"+key(7)}),
                lambda a,v:v["consumers"].update({"chronicles":"soc1_"+key(7)}),
                lambda a,v:v.update(signing_seed=key(8)),
                lambda a,v:a.update(environment="production")):
            active, vault = deepcopy((self.active,self.vault))
            change(active,vault)
            before = deepcopy((active,vault))
            with self.assertRaises(registered.RegisteredIdentityBlocked):
                policy.candidate_config(active,vault)
            self.assertEqual((active,vault),before)

    def test_unregistered_or_nonpending_applications_refused(self):
        for name in ("unknown","matthias-bridge-squad","tactical-shadowops"):
            with self.assertRaises(registered.RegisteredIdentityBlocked):
                registered.ConsumerPolicy(name,root=self.root)
        self.identity["environments"]["staging"]["consumers"][-1]["status"] = "active"
        self.save()
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            self.policy()

    def test_duplicate_and_foreign_callback_registry_refused(self):
        consumers = self.identity["environments"]["staging"]["consumers"]
        consumers.append(deepcopy(consumers[-1]))
        self.save()
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            self.policy()
        consumers.pop()
        consumers[0]["origin"] = "https://foreign.example.org"
        self.save()
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            self.policy()

    def test_callback_projection_rejects_unknown_or_production_consumers(self):
        policy = self.policy()
        for config in ({"environment":"production","consumers":{"example-game":"fixture"}},
                       {"environment":"staging","consumers":{"unknown":"fixture"}}):
            with self.assertRaises(registered.RegisteredIdentityBlocked):
                policy.callbacks_for(config)


class PrivateR2AudienceTests(unittest.TestCase):
    """private-r2-godot-v1 may register a hostname-label audience != project."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "config/projects").mkdir(parents=True)
        (self.root / "config/identity").mkdir()
        self.identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        self.descriptor = onboarding.load_json(
            onboarding.ROOT / "config/projects/shadowops-black-protocol.json")
        self.extra = {}
        self.save()
        self.active, self.vault = RadarCustodyTests().configs()
        self.vault["consumers"]["blackprotocol"] = "soc1_" + key(6)

    def save(self):
        for path in (self.root / "config/projects").iterdir():
            path.unlink()
        for name, item in {"shadowops-black-protocol": self.descriptor, **self.extra}.items():
            (self.root / "config/projects" / (name + ".json")).write_text(json.dumps(item))
        (self.root / "config/identity/platform-contract.json").write_text(json.dumps(self.identity))

    def test_project_and_audience_resolve_to_the_same_registration(self):
        for key_ in ("shadowops-black-protocol", "blackprotocol"):
            policy = registered.ConsumerPolicy(key_, root=self.root)
            self.assertEqual((policy.project, policy.audience, policy.origin),
                             ("shadowops-black-protocol", "blackprotocol",
                              "https://staging.blackprotocol.shadowops.dpdns.org"))
        plan = policy.plan()
        self.assertEqual(plan["credential_binding"], "SHADOWOPS_BLACKPROTOCOL_SERVICE_CREDENTIAL")
        self.assertEqual(plan["callback"],
                         "https://staging.blackprotocol.shadowops.dpdns.org/?shadowops=central")
        self.assertFalse(plan["publication_authorized"])

    def test_candidate_adds_only_the_audience_with_its_registered_origin(self):
        policy = registered.ConsumerPolicy("shadowops-black-protocol", root=self.root)
        result = policy.candidate_config(self.active, self.vault)
        expected = deepcopy(self.active)
        expected["consumers"]["blackprotocol"] = self.vault["consumers"]["blackprotocol"]
        expected["registered_origins"] = {
            "blackprotocol": "https://staging.blackprotocol.shadowops.dpdns.org"}
        self.assertEqual(result, expected)
        self.assertNotIn("shadowops-black-protocol", result["consumers"])
        self.assertEqual(policy.callbacks_for(result)["blackprotocol"],
                         "https://staging.blackprotocol.shadowops.dpdns.org/?shadowops=central")

    def test_protected_web_still_requires_audience_equal_to_project(self):
        self.descriptor["release"] = {"profile": "protected-web-v1", "max_zip": 31457280}
        self.save()
        for key_ in ("shadowops-black-protocol", "blackprotocol"):
            with self.subTest(key=key_), self.assertRaises(registered.RegisteredIdentityBlocked):
                registered.ConsumerPolicy(key_, root=self.root)

    def test_audience_must_be_the_hostname_label_and_pending(self):
        row = next(c for c in self.identity["environments"]["staging"]["consumers"]
                   if c["audience"] == "blackprotocol")
        row["status"] = "active"
        self.save()
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            registered.ConsumerPolicy("blackprotocol", root=self.root)
        row["status"] = registered.PENDING
        self.descriptor["frontend"]["hostname"] = "staging.black-protocol.shadowops.dpdns.org"
        self.save()
        with self.assertRaises((registered.RegisteredIdentityBlocked, onboarding.OnboardingError)):
            registered.ConsumerPolicy("shadowops-black-protocol", root=self.root)

    def test_a_key_naming_one_project_and_another_audience_is_refused(self):
        other = deepcopy(self.descriptor)
        other["project"] = "blackprotocol"
        other["source"]["repository"] = "evilsysadmin/blackprotocol"
        other["identity"]["audience"] = "otherproto"
        other["frontend"] = {"provider": "cloudflare-pages", "project": "otherproto-staging",
                             "hostname": "staging.otherproto.shadowops.dpdns.org"}
        self.extra = {"blackprotocol": other}
        self.identity["environments"]["staging"]["consumers"].append(
            {"audience": "otherproto", "origin": "https://staging.otherproto.shadowops.dpdns.org",
             "status": registered.PENDING})
        self.save()
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            registered.ConsumerPolicy("blackprotocol", root=self.root)
        self.assertEqual(registered.ConsumerPolicy("shadowops-black-protocol", root=self.root).audience,
                         "blackprotocol")
        self.assertEqual(registered.ConsumerPolicy("otherproto", root=self.root).project,
                         "blackprotocol")

    def test_vite_uses_same_registered_custody_and_preserves_live_godot(self):
        descriptor = onboarding.load_json(
            onboarding.ROOT / "config/projects/tactics-of-matthias.json")
        # The real descriptor is now registered, but no live authorization.
        actual = registered.ConsumerPolicy("tactics-of-matthias")
        self.assertEqual(actual.audience, "tactics")
        self.assertFalse(actual.plan()["publication_authorized"])
        self.assertEqual(descriptor["staging_domain"], onboarding.LOCKED_DOMAIN)
        descriptor.pop("staging_domain")
        descriptor["release"] = {"profile": "private-r2-vite-v1", "max_zip": 16 * 1024 * 1024}
        self.extra = {"tactics-of-matthias": descriptor}
        self.save()
        self.vault["consumers"]["tactics"] = "soc1_" + key(7)
        black = registered.ConsumerPolicy("shadowops-black-protocol", root=self.root)
        prior = black.candidate_config(self.active, self.vault)
        original = deepcopy((prior, self.vault))
        for target in ("tactics-of-matthias", "tactics"):
            policy = registered.ConsumerPolicy(target, root=self.root)
            self.assertEqual((policy.project, policy.audience, policy.origin),
                             ("tactics-of-matthias", "tactics", "https://staging.tactics.shadowops.dpdns.org"))
            result = policy.candidate_config(prior, self.vault)
            expected = deepcopy(prior)
            expected["consumers"]["tactics"] = self.vault["consumers"]["tactics"]
            expected["registered_origins"]["tactics"] = "https://staging.tactics.shadowops.dpdns.org"
            self.assertEqual(result, expected)
            self.assertEqual((prior, self.vault), original)
            plan = policy.plan()
            self.assertEqual(plan["credential_binding"], "SHADOWOPS_TACTICS_SERVICE_CREDENTIAL")
            self.assertFalse(plan["publication_authorized"])
            self.assertNotIn(self.vault["consumers"]["tactics"], json.dumps(plan))
            self.assertEqual(policy.callbacks_for(result)["tactics"],
                             "https://staging.tactics.shadowops.dpdns.org/?shadowops=central")
        # Relay declaration is exact, private to this profile and does not
        # authorize a runtime or change the custody candidate.
        descriptor["backend"]["relay"] = {"profile": "tactics-runs-v1",
            "origin": "https://tactics-api-staging.shadowops.dpdns.org"}
        self.save()
        self.assertEqual(registered.ConsumerPolicy("tactics", root=self.root).audience, "tactics")
        descriptor["backend"]["relay"]["origin"] = "https://foreign.invalid"
        self.save()
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            registered.ConsumerPolicy("tactics", root=self.root)
        descriptor["backend"]["relay"]["origin"] = "https://tactics-api-staging.shadowops.dpdns.org"
        self.save()
        # No alias/host mismatch or implicit already-active registration.
        row = next(c for c in self.identity["environments"]["staging"]["consumers"]
                   if c["audience"] == "tactics")
        row["status"] = "active"
        self.save()
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            registered.ConsumerPolicy("tactics", root=self.root)
        row["status"] = registered.PENDING
        descriptor["frontend"]["hostname"] = "staging.tactics-other.shadowops.dpdns.org"
        self.save()
        with self.assertRaises(registered.RegisteredIdentityBlocked):
            registered.ConsumerPolicy("tactics", root=self.root)

    def test_registration_grants_no_pages_publication(self):
        import project_registered_pages_provision as provision
        import project_pages_publish as publish
        with self.assertRaises(Exception) as raised:
            provision._target("shadowops-black-protocol", self.root)
        self.assertNotIsInstance(raised.exception, AssertionError)
        with self.assertRaises(Exception):
            publish.plan_registered_upload("shadowops-black-protocol", self.root, "e" * 40,
                                           "sha256:" + "0" * 64, root=self.root)


if __name__ == "__main__":
    unittest.main()
