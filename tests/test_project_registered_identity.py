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


if __name__ == "__main__":
    unittest.main()
