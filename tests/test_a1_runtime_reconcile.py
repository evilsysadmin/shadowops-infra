import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/a1_runtime_reconcile.py"
SPEC = importlib.util.spec_from_file_location("runtime", SCRIPT)
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)


def rel(generation, mark):
    return {"generation": generation, "source_sha": mark * 40,
            "image_digest": "sha256:" + mark * 64, "contract_digest": "sha256:" + "f" * 64}


def rcpt(release, result="pass"):
    return {"release": release, "result": result}


class RuntimeReconcileTest(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c = rel(1, "a"), rel(2, "b"), rel(3, "c")
        self.desired = {"schema": 1, "mode": "simulation", "environment": "staging", "project": R.PILOT,
                        "candidate": self.b, "expected_previous": self.a}
        self.obs = {"release": self.a, "health": "pass"}
        self.e = {"admission": rcpt(self.b), "predecessor": rcpt(self.a), "backup": rcpt(self.a),
                  "host_budget": rcpt(self.b), "journey": None, "rollback_image": rcpt(self.a), "rollback_journey": None}

    def journal(self, phase):
        return {"transaction": R.transaction(self.b, self.a), "previous": self.a, "candidate": self.b, "phase": phase}

    def plan(self, action, j=None):
        result = R.plan(self.desired, self.obs, j, self.e)
        self.assertEqual(result["action"], action, result)
        self.assertEqual(result["writes"], 0)
        self.assertIs(result["mutation_authorized"], False)
        return result

    def test_exact_release_lifecycle_and_idempotence(self):
        first = self.plan("prepare-journal")
        self.assertEqual(first, self.plan("prepare-journal"))
        self.plan("prepare-apply", self.journal("prepared"))
        self.obs["release"] = self.b
        self.plan("verify-candidate", self.journal("applying"))
        self.e["journey"] = rcpt(self.b)
        self.plan("record-commit", self.journal("applying"))
        self.plan("noop", self.journal("committed"))
        self.plan("noop")

    def test_queued_c_cannot_displace_active_b(self):
        self.desired.update(candidate=self.c, expected_previous=self.b)
        result = self.plan("prepare-apply", self.journal("prepared"))
        self.assertEqual(result["candidate_generation"], 2)
        self.obs["release"] = self.b
        self.e["journey"] = rcpt(self.b)
        self.plan("record-commit", self.journal("applying"))
        self.e.update(admission=rcpt(self.c), predecessor=rcpt(self.b), backup=rcpt(self.b),
                      host_budget=rcpt(self.c), rollback_image=rcpt(self.b))
        self.assertEqual(self.plan("prepare-journal", self.journal("committed"))["candidate_generation"], 3)

    def test_crash_after_applying_journal_but_before_observed_change_no_replay(self):
        self.plan("observe-hold", self.journal("applying"))
        self.obs["release"] = None
        self.obs["health"] = "unknown"
        self.plan("observe-hold", self.journal("applying"))

    def test_candidate_appearing_before_applying_journal_is_not_adopted(self):
        self.obs["release"] = self.b
        self.e["journey"] = rcpt(self.b)
        self.plan("observe-hold", self.journal("prepared"))

    def test_exact_failed_candidate_rolls_back_no_retry_even_when_desired_still_b(self):
        self.obs.update(release=self.b, health="fail")
        self.plan("prepare-rollback", self.journal("applying"))
        self.plan("observe-hold", self.journal("rolling-back"))
        self.obs.update(release=self.a, health="pass")
        self.plan("observe-hold", self.journal("rolling-back"))
        self.e["rollback_journey"] = rcpt(self.a)
        self.plan("record-rollback", self.journal("rolling-back"))
        self.plan("hold", self.journal("rolled-back"))

    def test_failed_authenticated_journey_even_when_health_green(self):
        self.obs["release"] = self.b
        self.e["journey"] = rcpt(self.b, "fail")
        self.plan("prepare-rollback", self.journal("applying"))
        self.e["rollback_image"] = None
        self.plan("observe-hold", self.journal("applying"))

    def test_exact_predecessor_and_bound_admission(self):
        for gate in ("admission", "predecessor", "backup", "host_budget", "rollback_image"):
            with self.subTest(gate=gate):
                original = self.e[gate]
                self.e[gate] = rcpt(self.c)
                self.plan("hold")
                self.e[gate] = original
        self.obs["release"] = rel(1, "d")
        self.plan("hold")

    def test_reject_stale_or_equivocal_live_generation(self):
        self.obs["release"] = self.c
        self.plan("hold")
        self.obs["release"] = rel(2, "d")
        self.plan("hold")

    def test_same_bytes_under_new_generation_not_redeployed(self):
        self.desired["candidate"] = {**self.a, "generation": 2}
        self.plan("hold")

    def test_contract_digest_mismatch_is_not_same_release(self):
        wrong = {**self.b, "contract_digest": "sha256:" + "e" * 64}
        self.e["admission"] = rcpt(wrong)
        self.plan("hold")
        self.obs["release"] = wrong
        self.plan("observe-hold", self.journal("applying"))

    def test_new_generation_after_verified_rollback_requires_exact_actual_predecessor(self):
        self.e["rollback_journey"] = rcpt(self.a)
        self.desired.update(candidate=self.c, expected_previous=self.b)
        self.plan("hold", self.journal("rolled-back"))
        self.desired["expected_previous"] = self.a
        self.e.update(admission=rcpt(self.c), host_budget=rcpt(self.c))
        self.plan("prepare-journal", self.journal("rolled-back"))

    def test_unrelated_or_unknown_live_identity_holds_active_transaction(self):
        self.obs["release"] = self.c
        self.plan("observe-hold", self.journal("applying"))

    def test_terminal_drift_is_not_success(self):
        self.obs["release"] = self.b
        self.plan("observe-hold", self.journal("committed"))
        self.obs["release"] = self.a
        self.plan("observe-hold", self.journal("rolled-back"))

    def test_production_and_other_project_are_invalid(self):
        for key, value in (("environment", "production"), ("project", "chronicles"), ("mode", "live")):
            with self.subTest(key=key):
                broken = {**self.desired, key: value}
                with self.assertRaises(R.Invalid):
                    R.plan(broken, self.obs, None, self.e)

    def test_reject_caller_supplied_commands_and_malformed_journal(self):
        bad = {**self.desired, "command": "never executed"}
        with self.assertRaises(R.Invalid):
            R.plan(bad, self.obs, None, self.e)
        j = self.journal("prepared")
        j["transaction"] = "wrong"
        with self.assertRaises(R.Invalid):
            R.plan(self.desired, self.obs, j, self.e)

    def test_cli_json_only_no_mutation_and_redacted_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "scenario.json"
            f.write_text(json.dumps({"desired": self.desired, "observed": self.obs, "journal": None, "evidence": self.e}))
            run = subprocess.run([sys.executable, "-B", str(SCRIPT), str(f)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0)
            self.assertEqual(json.loads(run.stdout)["action"], "prepare-journal")
            self.assertFalse(json.loads(run.stdout)["mutation_authorized"])
            f.write_text('{"unexpected-sensitive-literal": [')
            run = subprocess.run([sys.executable, "-B", str(SCRIPT), str(f)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2)
            self.assertNotIn("unexpected-sensitive-literal", run.stderr)

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(R.Invalid):
            json.loads('{"schema":1,"schema":2}', object_pairs_hook=R.unique_pairs)


if __name__ == "__main__":
    unittest.main()
