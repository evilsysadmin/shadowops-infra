import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_auto_retention as a
import pawn_action_private_r2_publish as pub
import pawn_action_release_receipt as receipt
from pawn_action_source_admission import AdmissionError
from test_pawn_action_private_r2_publish import FakeS3, candidate
from test_pawn_action_retention_selection import fixture
from test_pawn_action_retention_preview import Source


class Store(FakeS3):
    def __init__(self, objects):
        super().__init__(objects)
        self.deletes = []
        self.fail_delete = False

    def delete_object(self, **args):
        assert args["Bucket"] == pub.BUCKET
        self.deletes.append(args["Key"])
        if self.fail_delete:
            raise RuntimeError("uncertain")
        del self.objects[args["Key"]]
        return {"ResponseMetadata": {"HTTPStatusCode": 204}}


class AutoRetentionTests(unittest.TestCase):
    def options(self):
        chain, _, _, opts = fixture()
        objects = {}
        for row in chain:
            for file in row["files"]:
                payload = file["key"].encode().ljust(file["bytes"], b"x")
                file["sha256"] = hashlib.sha256(payload).hexdigest()
                objects[file["key"]] = payload
        unknown = pub.PREFIX + "f" * 16 + "/index.pck"
        objects[unknown] = b"untracked"
        store = Store(objects)
        return chain, store, dict(anchor=opts["anchor"], current=chain[-1],
                                  history=chain[:-1], source_reader=Source(), guard=Mock()), unknown

    def test_retains_exact_two_after_success_even_without_capacity_pressure(self):
        chain, store, opts, unknown = self.options()
        result = a.retain_two(store, **opts)
        protected = {f["key"] for row in chain[-2:] for f in row["files"]}
        self.assertEqual(set(store.objects), protected | {unknown})
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["reclaimBytes"], 1200)
        self.assertEqual(result["writes"], 12)
        self.assertEqual(set(store.deletes), {f["key"] for row in chain[:3] for f in row["files"]})
        self.assertEqual(store.puts, [])
        # Already retired releases remain historical receipts, not live files.
        self.assertEqual(a.retain_two(store, **opts)["writes"], 0)

    def test_missing_receipt_defers_and_changed_or_corrupt_protected_blocks(self):
        chain, store, opts, _ = self.options()
        self.assertEqual(a.retain_two(store, **{**opts, "history": chain[:-2]})["status"], "manual-review-required")
        self.assertEqual(store.deletes, [])
        key = chain[-2]["files"][0]["key"]
        store.objects[key] = b"z" * len(store.objects[key])
        with self.assertRaises(AdmissionError):
            a.retain_two(store, **opts)
        self.assertEqual(store.deletes, [])

    def test_current_producer_in_history_or_live_anchor_mismatch_never_deletes(self):
        chain, store, opts, _ = self.options()
        for change in ({"history": chain}, {"anchor": {**opts["anchor"], "deploymentId": "changed"}},
                       {"guard": Mock(side_effect=AdmissionError("fence changed"))}):
            with self.subTest(change=change), self.assertRaises(AdmissionError):
                a.retain_two(store, **{**opts, **change})
            self.assertEqual(store.deletes, [])

    def test_uncertain_delete_never_retries(self):
        _, store, opts, _ = self.options()
        store.fail_delete = True
        with self.assertRaises(AdmissionError):
            a.retain_two(store, **opts)
        self.assertEqual(len(store.deletes), 1)

    def test_fresh_receipt_bound_to_exact_workflow_and_cutover(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, manifest, _ = candidate(root)
            audit_path = root / "audit.txt"
            saved = root / "receipt.json"
            audit = {"host": receipt.HOST, "sourceSha": manifest["sourceSha"],
                     "release": manifest["release"], "deploymentId": "canonical",
                     "guestChecks": 10, "authenticatedGameplay": "not-tested"}
            audit_path.write_text(receipt.PREFIX + json.dumps(audit) + "\n")
            env = {"GITHUB_REPOSITORY": a.provenance.REPO, "GITHUB_REF": "refs/heads/main",
                   "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_JOB": "release",
                   "GITHUB_WORKFLOW_REF": a.provenance.REPO + "/" + a.provenance.WORKFLOW + "@refs/heads/main",
                   "OPERATION": "release", "RECONCILE_ACTION": "update",
                   "SOURCE_SHA": manifest["sourceSha"], "GITHUB_SHA": "c" * 40,
                   "GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "1",
                   "PREVIOUS_SOURCE_SHA": "b" * 40, "PREVIOUS_RELEASE": "d" * 16}
            row = receipt.build_receipt(manifest, audit, source_sha=env["SOURCE_SHA"],
                                        infra_sha=env["GITHUB_SHA"], run_id=42, attempt=1,
                                        previous_sha=env["PREVIOUS_SOURCE_SHA"],
                                        previous_release=env["PREVIOUS_RELEASE"])
            saved.write_text(json.dumps(row))
            self.assertEqual(a.fresh_receipt(path, audit_path, saved, env), row)
            for key, bad in (("GITHUB_REF", "refs/heads/test"), ("OPERATION", "cleanup-apply"),
                             ("RECONCILE_ACTION", "noop"), ("GITHUB_RUN_ATTEMPT", "2")):
                with self.subTest(key=key), self.assertRaises(AdmissionError):
                    a.fresh_receipt(path, audit_path, saved, {**env, key: bad})
            saved.write_text(json.dumps({**row, "deploymentId": "changed"}))
            with self.assertRaises(AdmissionError):
                a.fresh_receipt(path, audit_path, saved, env)
