import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import radar_source_admission as src

SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64

def evidence():
    branch = {"name": "main", "protected": True, "commit": {"sha": SHA}}
    run = {"id": 12, "head_sha": SHA, "head_branch": "main", "event": "push",
           "status": "completed", "conclusion": "success", "path": ".github/workflows/ci.yml",
           "repository": {"full_name": src.SOURCE}, "head_repository": {"full_name": src.SOURCE}}
    jobs = [{"name": "validate", "run_id": 12, "head_sha": SHA, "status": "completed",
             "conclusion": "success", "steps": [{"name": s, "status": "completed", "conclusion": "success"} for s in src.STEPS]}]
    artifacts = [{"name": "radar-static-" + SHA, "expired": False, "id": 42,
                  "size_in_bytes": 100, "digest": DIGEST}]
    return [branch, run, jobs, artifacts, SHA, copy.deepcopy(branch)]

def make_zip(path, extra=None, corrupt=False):
    files = {name: (b"" if name == ".nojekyll" else name.encode()) for name in src.FILES}
    inventory = [{"path": n, "bytes": len(files[n]), "sha256": hashlib.sha256(files[n]).hexdigest()} for n in sorted(files)]
    manifest = {"schemaVersion": 1, "repository": src.SOURCE, "sourceSha": SHA,
                "files": inventory, "contentSha256": hashlib.sha256(json.dumps(inventory,separators=(",", ":")).encode()).hexdigest()}
    if corrupt:
        files["index.html"] = b"tampered"
    files["release.json"] = json.dumps(manifest).encode()
    if extra:
        files[extra] = b"unexpected"
    with zipfile.ZipFile(path, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()

class AdmissionTests(unittest.TestCase):
    def test_exact_evidence(self):
        self.assertEqual(src.admit(*evidence())["artifact_id"], 42)

    def test_reject_unprotected_stale_or_wrong_run(self):
        for change in (
            lambda x: x[0].update(protected=False),
            lambda x: x[5]["commit"].update(sha="c"*40),
            lambda x: x[1].update(event="pull_request"),
            lambda x: x[1]["head_repository"].update(full_name="other/repo"),
            lambda x: x[2][0]["steps"][0].update(conclusion="skipped"),
            lambda x: x[3][0].update(expired=True),
            lambda x: x[3].append(copy.deepcopy(x[3][0])),
        ):
            with self.subTest(change=change):
                e=evidence()
                change(e)
                with self.assertRaises(src.AdmissionError):
                    src.admit(*e)

    def test_zip_exact_inventory_and_digest(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"release.zip"
            digest=make_zip(p)
            self.assertEqual(src.verify_zip(p,SHA,digest)["files"],len(src.FILES)+1)
            with self.assertRaises(src.AdmissionError):
                src.verify_zip(p,SHA,DIGEST)
            for extra in ("_worker.js","review.html","../escape","work/draft.json"):
                with self.assertRaises(src.AdmissionError):
                    src.verify_zip(p,SHA,make_zip(p,extra=extra))
            with self.assertRaises(src.AdmissionError):
                src.verify_zip(p,SHA,make_zip(p,corrupt=True))

if __name__ == "__main__":
    unittest.main()
