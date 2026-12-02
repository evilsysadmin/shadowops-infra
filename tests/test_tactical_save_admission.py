import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import tactical_save_admission as save

SHA = "a" * 40


class Reader:
    def __init__(self):
        self.fail_mongo = False
        self.skip_image = False
    def get(self, path):
        if "/workflows/" in path:
            mongo = "mongo-save-ci.yml" in path
            return {"workflow_runs": [{"id": 2 if mongo else 1, "head_sha": SHA,
                "head_branch": "main", "event": "push", "status": "completed",
                "conclusion": "failure" if mongo and self.fail_mongo else "success"}]}
        if "/jobs?" in path:
            mongo = "/runs/2/" in path
            steps = save.REQUIRED_MONGO if mongo else save.REQUIRED_IMAGE
            return {"jobs": [{"name": "mongo-integration" if mongo else "image-contract",
                "status": "completed", "conclusion": "success", "completed_at": "now",
                "steps": [{"name": name, "status": "completed", "conclusion":
                    "skipped" if self.skip_image and name == "Verify packaged image round trip" else "success"} for name in steps]}]}
        if "/artifacts?" in path:
            return {"artifacts": [{"name": "tactical-save-arm64-" + SHA,
                "id": 9, "expired": False, "size_in_bytes": 1000, "digest": "sha256:" + "b" * 64}]}
        raise AssertionError(path)


class AdmissionTests(unittest.TestCase):
    def test_both_matching_runtime_jobs_required(self):
        reader = Reader()
        self.assertEqual(save.admit(reader, SHA)["artifact_id"], 9)
        reader.fail_mongo = True
        with self.assertRaises(save.AdmissionError):
            save.admit(reader, SHA)
        reader.fail_mongo = False
        reader.skip_image = True
        with self.assertRaises(save.AdmissionError):
            save.admit(reader, SHA)

    def test_receipt_and_both_hashes_required(self):
        data = b"synthetic image archive"
        receipt = {"schema": 1, "source_sha": SHA, "architecture": "arm64",
                   "image_id": "sha256:" + "c" * 64,
                   "archive_sha256": hashlib.sha256(data).hexdigest()}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "runtime.zip"
            def write(entries):
                with zipfile.ZipFile(path, "w") as archive:
                    for key, value in entries.items():
                        archive.writestr(key, value)
                return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            digest = write({save.IMAGE: data, save.RECEIPT: json.dumps(receipt)})
            self.assertEqual(save.verify_archive(path, SHA, digest), receipt)
            with self.assertRaises(save.AdmissionError):
                save.verify_archive(path, "d" * 40, digest)
            with self.assertRaises(save.AdmissionError):
                save.verify_archive(path, SHA, "sha256:" + "d" * 64)
            for entries in [
                {save.IMAGE: b"different", save.RECEIPT: json.dumps(receipt)},
                {save.IMAGE: data, save.RECEIPT: json.dumps({**receipt, "architecture": "amd64"})},
                {save.IMAGE: data, save.RECEIPT: json.dumps(receipt), "extra": "unexpected"},
            ]:
                digest = write(entries)
                with self.assertRaises(save.AdmissionError):
                    save.verify_archive(path, SHA, digest)

    def test_malformed_ci_inventory_fails_closed(self):
        class Broken:
            def get(self, path):
                return {"workflow_runs": [None]}
        with self.assertRaises(save.AdmissionError):
            save.admit(Broken(), SHA)
