"""Offline contracts for exact, explicit private Pawn Action retirement."""
from pathlib import Path
import json
import sys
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

    def test_explicit_id_parser(self):
        self.assertEqual(r.revisions(ROLL2 + "," + ROLL1, count=2), [ROLL1, ROLL2])
        for bad in ("", "*", OLD + "," + OLD, OLD + "/index.pck", OLD.upper() + " "):
            with self.subTest(bad=bad), self.assertRaises(AdmissionError):
                r.revisions(bad)


class ReceiptSelectionTests(unittest.TestCase):
    def chain(self):
        import pawn_action_retention_selection as selection
        from pawn_action_release_receipt import build_receipt, HOST
        rows = []
        inventory = {}
        # Oldest to newest; IDs intentionally not ordered lexically.
        for index, revision in enumerate(["e"*16, "4"*16, "c"*16, "2"*16, "a"*16]):
            sha = str(index+1)*40
            files = {name: {"key": pub.PREFIX+revision+"/"+name, "bytes": 100,
                            "sha256": "b"*64} for name in sorted(pub.REQUIRED)}
            manifest = {"release": revision, "sourceSha": sha, "files": files,
                        "sourceArtifact": {"runId": index+1, "artifactId": index+10,
                                           "digest": "sha256:"+"a"*64}}
            audit = {"host": HOST, "sourceSha": sha, "release": revision,
                     "deploymentId": "deployment-"+str(index), "guestChecks": 50,
                     "authenticatedGameplay": "not-tested"}
            prev = rows[-1] if rows else {}
            row = build_receipt(manifest, audit, source_sha=sha, infra_sha="d"*40,
                                run_id=index+100, attempt=1,
                                previous_sha=prev.get("sourceSha", ""),
                                previous_release=prev.get("release", ""))
            rows.append(row)
            inventory.update({f["key"]: f["bytes"] for f in row["files"]})
        anchor = {k: rows[-1][k] for k in ("release", "sourceSha", "deploymentId")}
        return selection, rows, inventory, anchor

    def test_selects_only_canonical_old_chain_and_preserves_candidate(self):
        s, rows, inventory, anchor = self.chain()
        inventory.update(group("9"*16))
        result = s.select(list(reversed(rows)), inventory, anchor=anchor, candidate="e"*16)
        self.assertEqual(result["rollbackReleases"], ["2"*16, "c"*16])
        self.assertEqual(result["retireCandidates"], ["4"*16])
        self.assertEqual(result["reclaimBytes"], len(pub.REQUIRED)*100)
        self.assertFalse(result["deletionAuthorized"])
        self.assertEqual(result["writes"], 0)

    def test_unknown_or_mismatched_old_objects_are_never_selected(self):
        s, rows, inventory, anchor = self.chain()
        inventory[pub.PREFIX+"e"*16+"/unrecognized"] = 10
        inventory[rows[1]["files"][0]["key"]] += 1
        self.assertEqual(s.select(rows, inventory, anchor=anchor, candidate="9"*16)["retireCandidates"], [])

    def test_protected_mismatch_missing_receipts_and_duplicates_fail_closed(self):
        s, rows, inventory, anchor = self.chain()
        for history, live in [(rows[-2:], anchor), (rows+[rows[0]], anchor),
                              (rows, {**anchor, "deploymentId": "different"})]:
            with self.assertRaises(AdmissionError):
                s.select(history, inventory, anchor=live, candidate="9"*16)
        inventory[rows[-2]["files"][0]["key"]] += 1
        with self.assertRaises(AdmissionError):
            s.select(rows, inventory, anchor=anchor, candidate="9"*16)

    def test_receipt_identity_and_chain_mismatch_fail_closed(self):
        import copy
        s, rows, inventory, anchor = self.chain()
        for mutate in (lambda r: r["producer"].update(repository="other/repo"),
                       lambda r: r.update(deletionAuthorized=True),
                       lambda r: r["previous"].update(sourceSha="f"*40)):
            changed = copy.deepcopy(rows)
            mutate(changed[-1])
            with self.assertRaises(AdmissionError):
                s.select(changed, inventory, anchor=anchor, candidate="9"*16)


if __name__ == "__main__":
    unittest.main()
