"""Offline contracts for exact, explicit private Pawn Action retirement."""
from pathlib import Path
import json
import os
import subprocess
import sys
import textwrap
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_private_r2_retention as r
import pawn_action_private_r2_publish as pub
from pawn_action_source_admission import AdmissionError

ACTIVE, ROLL1, ROLL2, OLD, NEXT, OTHER = (str(i) * 16 for i in range(1, 7))
SHA = "a" * 40
ANCHOR = {"release": ACTIVE, "sourceSha": "b" * 40, "deploymentId": "active-deployment"}


def group(release, size=100):
    return {pub.PREFIX + release + "/" + name: size for name in pub.REQUIRED}


def fixture():
    inventory = {**group(ACTIVE), **group(ROLL1), **group(ROLL2),
                 **group(OLD), **group(OTHER)}
    entries = {key: (None, {"bytes": size}) for key, size in group(NEXT).items()}
    options = dict(anchor=ANCHOR, candidate=NEXT, source_sha=SHA,
                   retain=[ROLL1, ROLL2], retire=[OLD])
    return inventory, entries, options


class Store:
    def __init__(self, objects):
        self.objects = dict(objects)
        self.deletes = []
        self.fail = False

    def list_objects_v2(self, **args):
        assert args["Bucket"] == pub.BUCKET
        return {"IsTruncated": False, "Contents": [
            {"Key": key, "Size": size} for key, size in self.objects.items()]}

    def delete_object(self, **args):
        assert args["Bucket"] == pub.BUCKET
        key = args["Key"]
        self.deletes.append(key)
        if self.fail:
            raise RuntimeError("private provider details")
        del self.objects[key]
        return {"ResponseMetadata": {"HTTPStatusCode": 204}}


class RetentionTests(unittest.TestCase):
    def test_exact_approved_plan_retires_only_named_release(self):
        existing, entries, opts = fixture()
        store, guard = Store(existing), Mock()
        plan = r.build_plan(existing, entries, **opts)
        self.assertEqual(plan["reclaimBytes"], 400)
        self.assertEqual(plan["writes"], 0)
        self.assertEqual(plan["protectedReleases"], sorted([ACTIVE, ROLL1, ROLL2, NEXT]))
        self.assertEqual(plan["confirmation"], r.build_plan(dict(reversed(list(existing.items()))), entries, **opts)["confirmation"])
        self.assertEqual(store.deletes, [])
        result = r.apply_plan(store, entries, confirmation=plan["confirmation"], guard=guard, **opts)
        self.assertEqual(set(store.deletes), set(group(OLD)))
        self.assertEqual(store.objects, {k: v for k, v in existing.items() if k not in group(OLD)})
        self.assertEqual(result["deletedObjects"], 4)
        self.assertEqual(guard.call_count, 3)

    def test_protects_active_rollbacks_candidate_and_unknown(self):
        existing, entries, opts = fixture()
        for bad in (ACTIVE, ROLL1, ROLL2, NEXT, "9" * 16):
            with self.subTest(bad=bad), self.assertRaises(AdmissionError):
                r.build_plan(existing, entries, **{**opts, "retire": [bad]})
        existing[pub.PREFIX + OLD + "/unknown.bin"] = 5
        with self.assertRaises(AdmissionError):
            r.build_plan(existing, entries, **opts)
        del existing[pub.PREFIX + OLD + "/unknown.bin"]
        del existing[next(iter(group(ROLL1)))]
        with self.assertRaises(AdmissionError):
            r.build_plan(existing, entries, **opts)

    def test_changed_inventory_or_deployment_confirmation_never_deletes(self):
        existing, entries, opts = fixture()
        plan = r.build_plan(existing, entries, **opts)
        for changed, other_opts in (
            ({**existing, pub.PREFIX + OTHER + "/index.png": 12}, opts),
            (existing, {**opts, "anchor": {**ANCHOR, "deploymentId": "new"}}),
        ):
            store = Store(changed)
            with self.assertRaises(AdmissionError):
                r.apply_plan(store, entries, confirmation=plan["confirmation"], guard=Mock(), **other_opts)
            self.assertEqual(store.deletes, [])

    def test_insufficient_capacity_and_guard_failure_do_not_delete(self):
        existing, entries, opts = fixture()
        store = Store(existing)
        with patch.object(pub, "MAX_BYTES", 1):
            plan = r.build_plan(existing, entries, **opts)
            self.assertGreater(plan["shortfallBytes"], 0)
            with self.assertRaises(AdmissionError):
                r.apply_plan(store, entries, confirmation=plan["confirmation"], guard=Mock(), **opts)
        plan = r.build_plan(existing, entries, **opts)
        with self.assertRaises(AdmissionError):
            r.apply_plan(store, entries, confirmation=plan["confirmation"],
                         guard=Mock(side_effect=AdmissionError("active changed")), **opts)
        self.assertEqual(store.deletes, [])

    def test_uncertain_delete_stops_without_retry(self):
        existing, entries, opts = fixture()
        store = Store(existing)
        store.fail = True
        plan = r.build_plan(existing, entries, **opts)
        with self.assertRaisesRegex(AdmissionError, "outcome uncertain"):
            r.apply_plan(store, entries, confirmation=plan["confirmation"], guard=Mock(), **opts)
        self.assertEqual(len(store.deletes), 1)

    def test_cleanup_plan_is_bound_to_deployed_sha_not_pending_source(self):
        existing, entries, opts = fixture()
        cleanup = {**opts, "candidate": None, "source_sha": ANCHOR["sourceSha"]}
        plan = r.build_plan(existing, {}, **cleanup)
        self.assertEqual(plan["mode"], "cleanup-only")
        self.assertIsNone(plan["candidateRelease"])
        self.assertFalse(plan["publicationCapacityVerified"])
        self.assertEqual(plan["availableBytesAfter"], pub.MAX_BYTES - 1600)
        self.assertEqual(plan["protectedReleases"], [ACTIVE, ROLL1, ROLL2])
        store = Store(existing)
        for wrong in ({**cleanup, "source_sha": SHA},
                      {**cleanup, "retire": [ACTIVE]},
                      {**cleanup, "retire": [ROLL1]}):
            with self.assertRaises(AdmissionError):
                r.apply_plan(store, {}, confirmation=plan["confirmation"], guard=Mock(), **wrong)
        with self.assertRaises(AdmissionError):
            r.build_plan(existing, entries, **cleanup)
        with self.assertRaises(AdmissionError):
            r.apply_plan(store, entries, confirmation=plan["confirmation"], guard=Mock(), **opts)
        self.assertEqual(store.deletes, [])
        result = r.apply_plan(store, {}, confirmation=plan["confirmation"], guard=Mock(), **cleanup)
        self.assertEqual(result["deletedObjects"], 4)
        self.assertEqual(result["verifiedRemainingBytes"], 1600)

    def test_cleanup_cli_does_not_admit_or_download_pending_main(self):
        existing, _, _ = fixture()
        store = Store(existing)
        args = ["--cleanup-only", "--source-sha", ANCHOR["sourceSha"],
                "--retain-releases", ROLL1 + "," + ROLL2, "--retire-releases", OLD]
        with patch.object(r, "BucketCreator"), patch.object(r, "BucketInventory"), \
             patch.object(r, "CloudflareReadClient"), patch.object(r, "live_anchor", return_value=ANCHOR), \
             patch.object(r, "assert_anchor"), patch.object(pub, "private"), \
             patch.object(pub, "create_client", return_value=store), \
             patch.object(r, "admit") as admit, patch.object(pub, "entries_for") as entries, \
             patch("builtins.print") as output:
            self.assertEqual(r.main(["plan", *args], {}), 0)
            plan = json.loads(output.call_args.args[0].split(" ", 1)[1])
            self.assertEqual(store.deletes, [])
            self.assertEqual(r.main(["apply", *args, "--confirm-plan", plan["confirmation"]], {}), 0)
            self.assertEqual(len(store.deletes), 4)
            admit.assert_not_called()
            entries.assert_not_called()
        with patch.object(pub, "create_client") as client:
            self.assertEqual(r.main(["plan", *args, "--candidate", "/unused"], {}), 1)
            client.assert_not_called()

    def test_single_rollback_cleanup_preserves_active_and_predecessor(self):
        existing, _, opts = fixture()
        opts = {**opts, "candidate": None, "source_sha": ANCHOR["sourceSha"],
                "retain": [ROLL1], "retire": [ROLL2, OLD]}
        store = Store(existing)
        plan = r.build_plan(existing, {}, **opts)
        self.assertEqual(plan["protectedReleases"], [ACTIVE, ROLL1])
        self.assertEqual(plan["reclaimBytes"], 800)
        for bad in ([], [ROLL1, ROLL2, OTHER], [ROLL1, ROLL1]):
            with self.assertRaises(AdmissionError):
                r.build_plan(existing, {}, **{**opts, "retain": bad})
        with self.assertRaises(AdmissionError):
            r.build_plan(existing, {}, **{**opts, "retire": [ROLL1]})
        r.apply_plan(store, {}, confirmation=plan["confirmation"], guard=Mock(), **opts)
        self.assertEqual(store.objects, {**group(ACTIVE), **group(ROLL1), **group(OTHER)})

    def test_explicit_id_parser(self):
        self.assertEqual(r.revisions(ROLL2 + "," + ROLL1, count=2), [ROLL1, ROLL2])
        for bad in ("", "*", OLD + "," + OLD, OLD + "/index.pck", OLD.upper() + " "):
            with self.subTest(bad=bad), self.assertRaises(AdmissionError):
                r.revisions(bad)


    def test_retirement_workflow_read_only_plan_survives_main_advancement(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/pawn-action-private-release.yml").read_text()
        block = workflow.split("      - name: Plan or apply exact private R2 retirement\n", 1)[1]
        block = block.split("\n      - name:", 1)[0].split("        run: |\n", 1)[1]
        shell = textwrap.dedent(block)
        stub = """
git() { printf '%s\\n' "$LOCAL_SHA"; }
gh() { printf '%s\\n' "$REMOTE_SHA"; }
python3() { printf 'PYTHON %s\\n' "$*"; }
"""
        def run(operation, local=SHA, remote="b"*40):
            env = {**os.environ, "GITHUB_SHA": SHA, "LOCAL_SHA": local,
                   "REMOTE_SHA": remote, "OPERATION": operation,
                   "INFRA_ACTIONS_READ_TOKEN": "fixture",
                   "SOURCE_SHA": SHA, "RETAIN_RELEASES": ROLL1,
                   "RETIRE_RELEASES": OLD, "RETENTION_CONFIRMATION": "",
                   "RUNNER_TEMP": "/unused"}
            return subprocess.run(["bash", "-c", stub + shell], env=env,
                                  capture_output=True, text=True, check=False)
        for operation in ("cleanup-plan", "retention-plan"):
            with self.subTest(operation=operation):
                result = run(operation)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("PAWN_ACTION_RETENTION_READ_ONLY_PIN", result.stdout)
                self.assertIn("PYTHON scripts/pawn_action_private_r2_retention.py plan ", result.stdout)
                self.assertNotEqual(run(operation, local="c"*40).returncode, 0)
        for operation in ("cleanup-apply", "retention-apply"):
            with self.subTest(operation=operation):
                blocked = run(operation)
                self.assertNotEqual(blocked.returncode, 0)
                self.assertIn("Retirement apply blocked", blocked.stdout)
                self.assertNotIn("PYTHON", blocked.stdout)
                allowed = run(operation, remote=SHA)
                self.assertEqual(allowed.returncode, 0, allowed.stderr)
                self.assertIn("PYTHON scripts/pawn_action_private_r2_retention.py apply ", allowed.stdout)


if __name__ == "__main__":
    unittest.main()
