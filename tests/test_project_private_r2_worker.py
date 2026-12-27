"""Offline private-r2-godot-v1 Worker compiler: synthetic candidates, no network."""
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_identity_worker as workers
import project_onboarding as onboarding
import project_private_r2_package as package
import project_private_r2_worker as worker

PROJECT = "shadowops-black-protocol"
SHA = "e" * 40
EXPORT = {"index.html": b"<html>godot</html>", "index.js": b"var Engine;",
          "index.wasm": b"\0asm" + b"w" * 64, "index.pck": b"GDPC" + b"p" * 32,
          "index.png": b"\x89PNG"}


def candidate(directory, files=EXPORT):
    directory = Path(directory)
    path = directory / "web.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as out:
        for entry, data in files.items():
            out.writestr(entry, data)
    digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    receipt = {"runId": 5, "artifactId": 7, "digest": digest, "name": "blackprotocol-staging-" + SHA}
    value = package.prepare(PROJECT, path, SHA, receipt, directory / "candidate")
    return directory / "candidate", value


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.candidate, self.value = candidate(self.dir)

    def tearDown(self):
        self.tmp.cleanup()

    def test_compiles_the_shared_gate_with_one_pinned_release(self):
        release, output = worker.render(PROJECT, self.candidate)
        text = output.decode("utf-8")
        self.assertEqual(release, self.value["release"])
        self.assertIn("export const HOST='staging.blackprotocol.shadowops.dpdns.org';", text)
        self.assertIn("export const AUDIENCE='blackprotocol';", text)
        self.assertIn("env.SHADOWOPS_BLACKPROTOCOL_SERVICE_CREDENTIAL", text)
        self.assertIn("const RELEASE='" + release + "';", text)
        files = json.loads(re.search(r"const FILES=Object\.freeze\((\{.*?\})\);", text).group(1))
        self.assertEqual(files, {name: [package.CONTENT_TYPES[name], len(data)]
                                 for name, data in EXPORT.items()})
        # Delivery is never Pages assets and never a configurable release.
        self.assertNotIn("env.ASSETS", text)
        self.assertNotIn("__CFG_", text)
        self.assertEqual(text.count("env.PRIVATE_R2"), 1)
        self.assertNotRegex(text, r"env\.[A-Z_]*RELEASE")
        self.assertEqual(worker.render(PROJECT, self.candidate), (release, output))

    def test_only_engine_and_package_may_be_kept_and_tagged_by_content(self):
        _, output = worker.render(PROJECT, self.candidate)
        text = output.decode("utf-8")
        tags = json.loads(re.search(r"const TAGS=Object\.freeze\((\{.*?\})\);", text).group(1))
        self.assertEqual(tags, {name: '"' + hashlib.sha256(EXPORT[name]).hexdigest() + '"'
                                for name in ("index.wasm", "index.pck")})
        self.assertEqual(set(worker.REVALIDATED), {PROJECT})

    def test_only_the_delivery_step_differs_from_the_protected_web_gate(self):
        _, output = worker.render(PROJECT, self.candidate)
        descriptor = onboarding.catalog(onboarding.ROOT)[PROJECT]
        identity = onboarding.load_json(onboarding.ROOT / "config/identity/platform-contract.json")
        shared = workers.render_template(
            workers.template_values(descriptor, identity, "private-r2-godot-v1"))
        head, tail = shared.split(worker.HANDLE)
        self.assertTrue(output.startswith(head))
        restored = output.replace(worker.DELIVER, worker.ASSETS_BLOCK)
        self.assertTrue(restored.endswith(worker.HANDLE + tail))

    def test_refuses_tampered_or_foreign_candidates(self):
        (self.candidate / "runtime" / "index.js").write_bytes(b"var Evil;")
        with self.assertRaises(worker.WorkerError):
            worker.render(PROJECT, self.candidate)
        (self.dir / "other").mkdir()
        other, _ = candidate(self.dir / "other")
        (other / "runtime" / "extra.html").write_bytes(b"x")
        with self.assertRaises(worker.WorkerError):
            worker.render(PROJECT, other)
        with self.assertRaises(worker.WorkerError):
            worker.render(PROJECT, self.dir / "missing")

    def test_refuses_projects_outside_the_profile(self):
        catalog = onboarding.catalog(onboarding.ROOT)
        protected = sorted(name for name, item in catalog.items()
                           if item.get("release", {}).get("profile") == "protected-web-v1")
        self.assertTrue(protected)
        for project in protected[:2] + ["not-registered"]:
            with self.subTest(project=project), self.assertRaises(worker.WorkerError):
                worker.render(project, self.candidate)

    def test_package_is_worker_only_and_create_once(self):
        result = worker.package_worker(PROJECT, self.candidate, self.dir / "edge")
        self.assertEqual(result["files"], ["_routes.json", "_worker.js"])
        self.assertEqual(result["credentialBinding"], "SHADOWOPS_BLACKPROTOCOL_SERVICE_CREDENTIAL")
        self.assertEqual(result["binding"], "PRIVATE_R2")
        self.assertIs(result["deployAuthorized"], False)
        self.assertEqual(sorted(p.name for p in (self.dir / "edge").iterdir()),
                         ["_routes.json", "_worker.js"])
        self.assertEqual(json.loads((self.dir / "edge" / "_routes.json").read_text()),
                         {"version": 1, "include": ["/*"], "exclude": []})
        for data in EXPORT.values():
            self.assertNotIn(data, (self.dir / "edge" / "_worker.js").read_bytes())
        with self.assertRaises(worker.WorkerError):
            worker.package_worker(PROJECT, self.candidate, self.dir / "edge")

    def test_cli_blocks_without_leaking_details(self):
        self.assertEqual(worker.main([PROJECT, "package", "--candidate", str(self.candidate)]), 1)
        self.assertEqual(worker.main([PROJECT, "render", "--candidate", str(self.dir / "nope")]), 1)


if __name__ == "__main__":
    unittest.main()
