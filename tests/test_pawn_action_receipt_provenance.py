import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_receipt_provenance as p
from pawn_action_source_admission import AdmissionError
from test_pawn_action_retention_selection import make


def archive(value, name="pawn-action-release-receipt.json"):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(name, json.dumps(value))
    return out.getvalue()


class Fixture:
    def __init__(self):
        self.value = make(8)
        self.value["producer"]["infraSha"] = p.INTRO
        self.raw = archive(self.value)
        self.run = {"id": 8, "run_attempt": 1, "workflow_id": p.WORKFLOW_ID,
                    "path": p.WORKFLOW, "head_branch": "main", "event": "workflow_dispatch",
                    "repository": {"full_name": p.REPO}, "head_repository": {"full_name": p.REPO},
                    "head_sha": p.INTRO, "status": "completed", "conclusion": "success"}
        self.jobs = {"total_count": 1, "jobs": [{
            "name": "release", "run_id": 8, "run_attempt": 1, "head_sha": p.INTRO,
            "status": "completed", "conclusion": "success",
            "steps": [{"name": s, "status": "completed", "conclusion": "success"} for s in p.STEPS]
        }]}
        self.item = {"name": "pawn-action-release-receipt-8-1", "id": 42, "expired": False}
        self.rehash()

    def rehash(self):
        self.item.update(size_in_bytes=len(self.raw), digest="sha256:" + hashlib.sha256(self.raw).hexdigest())

    def get(self, path):
        if path.endswith("/jobs?per_page=100"):
            return self.jobs
        if path.endswith("/artifacts?per_page=100"):
            return {"total_count": 1, "artifacts": [self.item]}
        if path.endswith("/actions/runs/8"):
            return self.run
        raise AssertionError(path)

    def download(self, artifact_id):
        assert artifact_id == 42
        return self.raw


class ProvenanceTests(unittest.TestCase):
    def test_exact_run_attempt_and_archive(self):
        f = Fixture()
        self.assertEqual(p.read_receipt(f, 8, 1, 42), f.value)

    def test_wrong_workflow_fork_attempt_or_job_fails(self):
        for key, value in (("path", "other.yml"), ("workflow_id", 9),
                           ("event", "pull_request"), ("run_attempt", 2),
                           ("head_branch", "feature"), ("head_repository", {"full_name": "fork/repo"})):
            f = Fixture()
            f.run[key] = value
            with self.subTest(key=key), self.assertRaises(AdmissionError):
                p.read_receipt(f, 8, 1, 42)
        f = Fixture()
        f.jobs["jobs"][0]["steps"][0]["conclusion"] = "skipped"
        with self.assertRaises(AdmissionError):
            p.read_receipt(f, 8, 1, 42)

    def test_wrong_digest_payload_or_unsafe_archive(self):
        f = Fixture()
        f.raw += b"x"
        with self.assertRaises(AdmissionError):
            p.read_receipt(f, 8, 1, 42)
        f = Fixture()
        f.value["producer"]["runAttempt"] = 2
        f.raw = archive(f.value)
        f.rehash()
        with self.assertRaises(AdmissionError):
            p.read_receipt(f, 8, 1, 42)
        f = Fixture()
        f.raw = archive(f.value, "../pawn-action-release-receipt.json")
        f.rehash()
        with self.assertRaises(AdmissionError):
            p.read_receipt(f, 8, 1, 42)

    def test_missing_expired_or_ambiguous_evidence(self):
        f = Fixture()
        f.item["expired"] = True
        with self.assertRaises(AdmissionError):
            p.read_receipt(f, 8, 1, 42)
        f = Fixture()
        with self.assertRaises(AdmissionError):
            p.select_artifact({"total_count": 2, "artifacts": [f.item]}, f.run, 42)
        with self.assertRaises(AdmissionError):
            p.ancestry({"status": "diverged"}, "a"*40)
