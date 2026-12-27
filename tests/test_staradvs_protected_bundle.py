"""Star Adventures must never publish a bare static bundle after Identity cutover work."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import staradvs_protected_bundle as protected
import staradvs_pages as pages

SHA = "a" * 40
JS = b"console.log('pinned-staradvs-js')"


def fixture(tmp: str) -> Path:
    dist = Path(tmp) / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text(
        '<title>Star Adventures</title><div id="root"></div>'
        '<script type="module" src="/assets/index-fixed.js"></script>', encoding="utf-8")
    (dist / "assets/index-fixed.js").write_bytes(JS)
    (dist / "release.json").write_text(json.dumps({
        "build": SHA, "environment": "staging",
        "entry_js": {
            "path": "/assets/index-fixed.js",
            "sha256": hashlib.sha256(JS).hexdigest(),
        },
    }), encoding="utf-8")
    return dist


class ProtectedBundleTests(unittest.TestCase):
    def test_default_publication_is_paused_without_environment_override(self):
        self.assertEqual(protected.policy_status(), "pending-identity")
        self.assertEqual(protected.main(["gate"]), 10)
        for obj in ({"mode": "active"}, {"mode": "auto"},
                    {"mode": "pending-identity", "bypass": True}, {}):
            with tempfile.TemporaryDirectory() as tmp:
                config = Path(tmp) / "policy.json"
                config.write_text(json.dumps(obj), encoding="utf-8")
                with self.assertRaises(protected.ProtectionError):
                    protected.policy_status(config)

    def test_package_uses_exact_pinned_worker_and_verifies_both_digests(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = fixture(tmp)
            protected.prepare(dist, SHA)
            protected.verify(dist, SHA)
            self.assertEqual((dist / "_worker.js").read_bytes(), protected.WORKER.read_bytes())
            data = json.loads((dist / "release.json").read_text())
            self.assertEqual(data["authentication"], protected.AUTH)
            self.assertEqual(data["build"], SHA)
            with self.assertRaisesRegex(protected.ProtectionError, "overwrite"):
                protected.prepare(dist, SHA)
            with self.assertRaisesRegex(protected.ProtectionError, "Worker differs"):
                (dist / "_worker.js").write_text("export default {fetch(){return new Response('open')}}")
                protected.verify(dist, SHA)

    def test_missing_worker_and_static_build_cannot_pass_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = fixture(tmp)
            with self.assertRaises(protected.ProtectionError):
                protected.verify(dist, SHA)
            protected.prepare(dist, SHA)
            (dist / "_worker.js").unlink()
            with self.assertRaises(protected.ProtectionError):
                protected.verify(dist, SHA)

    def test_protects_exact_js_release_and_untrusted_asset_routes(self):
        for mutation in ("js", "sha", "identity", "routes", "function", "symlink"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                dist = fixture(tmp)
                protected.prepare(dist, SHA)
                if mutation == "js":
                    (dist / "assets/index-fixed.js").write_text("wrong JS")
                elif mutation == "sha":
                    (dist / "release.json").write_text(
                        (dist / "release.json").read_text().replace(SHA, "b" * 40))
                elif mutation == "identity":
                    (dist / "release.json").write_text(
                        (dist / "release.json").read_text().replace('"staradvs"', '"snooker"'))
                elif mutation == "routes":
                    (dist / "_routes.json").write_text('{"exclude":["/assets/*"]}')
                elif mutation == "function":
                    (dist / "functions").mkdir()
                else:
                    (dist / "assets/external").symlink_to(dist / "index.html")
                with self.assertRaises(protected.ProtectionError):
                    protected.verify(dist, SHA)

    def test_bad_source_manifest_or_conflicting_worker_is_not_overwritten(self):
        for mutation in ("sha", "entry", "worker", "routes"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                dist = fixture(tmp)
                if mutation == "sha":
                    (dist / "release.json").write_text(
                        (dist / "release.json").read_text().replace(SHA, "b" * 40))
                elif mutation == "entry":
                    (dist / "assets/index-fixed.js").write_text("tampered")
                elif mutation == "worker":
                    (dist / "_worker.js").write_text("unsafe")
                else:
                    (dist / "_routes.json").write_text("{}")
                with self.assertRaises(protected.ProtectionError):
                    protected.prepare(dist, SHA)

    def test_optional_notes_are_sha_bound_and_receipt_verified(self):
        for mutation in (None,"tamper","missing","bad-sha","oversize","symlink","receipt"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                dist = fixture(tmp)
                notes = dist / "release-notes.json"
                notes.write_text(json.dumps({"schema":1,"source_sha":SHA,"entries":[{"id":"example","kind":"new","text":"Novedad"}]}))
                pages.write_manifest(dist,SHA)
                protected.prepare(dist,SHA)
                protected.verify(dist,SHA)
                if mutation is None:
                    continue
                if mutation == "tamper":
                    notes.write_text(notes.read_text().replace("Novedad","Otra nota"))
                elif mutation == "missing":
                    notes.unlink()
                elif mutation == "bad-sha":
                    notes.write_text(notes.read_text().replace(SHA,"b"*40))
                elif mutation == "oversize":
                    notes.write_bytes(b"x"*4097)
                elif mutation == "symlink":
                    notes.unlink(); notes.symlink_to(dist / "index.html")
                elif mutation == "receipt":
                    manifest = dist / "release.json"
                    data = json.loads(manifest.read_text()); data["player_notes"]["bytes"] += 1
                    manifest.write_text(json.dumps(data))
                with self.assertRaises(protected.ProtectionError):
                    protected.verify(dist,SHA)

    def test_contract_only_is_bound_to_one_exact_legacy_source_and_push(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = fixture(tmp)
            protected.prepare(dist, SHA)
            record = Path(tmp) / "rollout.json"
            record.write_text(json.dumps({"infra_before_sha":"b"*40,
                "already_published_source_sha":SHA,"verified_publish_run":123}))
            self.assertFalse(protected.publish_intent(dist,SHA,"push","b"*40,record))
            self.assertTrue(protected.publish_intent(dist,SHA,"push","c"*40,record))
            self.assertTrue(protected.publish_intent(dist,SHA,"workflow_dispatch","",record))
            value = json.loads(record.read_text());value["already_published_source_sha"] = "c"*40
            record.write_text(json.dumps(value))
            self.assertTrue(protected.publish_intent(dist,SHA,"push","b"*40,record))
            record.write_text('{"broken":true}')
            with self.assertRaises(protected.ProtectionError):
                protected.publish_intent(dist,SHA,"push","b"*40,record)
            record.unlink()
            self.assertTrue(protected.publish_intent(dist,SHA,"push","b"*40,record))

    def test_contract_only_cannot_skip_a_source_with_notes(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = fixture(tmp)
            (dist / "release-notes.json").write_text(json.dumps({"schema":1,"source_sha":SHA,"entries":[]}))
            pages.write_manifest(dist,SHA)
            protected.prepare(dist,SHA)
            record=Path(tmp)/"rollout.json"
            record.write_text(json.dumps({"infra_before_sha":"b"*40,"already_published_source_sha":SHA,"verified_publish_run":123}))
            with self.assertRaises(protected.ProtectionError):
                protected.publish_intent(dist,SHA,"push","b"*40,record)

    def test_existing_publisher_has_no_static_only_deploy_path(self):
        flow = (ROOT / ".github/workflows/staradvs-pages-staging.yml").read_text()
        self.assertIn("staradvs_protected_bundle.py gate", flow)
        self.assertIn("steps.protection.outputs.allowed == 'true'", flow)
        self.assertIn("staradvs_protected_bundle.py prepare", flow)
        self.assertIn("staradvs_protected_bundle.py verify", flow)
        self.assertIn("staradvs_protected_bundle.py gate", flow.split("npx --yes wrangler@")[0])
        self.assertIn("staradvs_protected_bundle.py verify", flow.split("npx --yes wrangler@")[0])
        self.assertIn("config/staradvs-protected-release.json", flow)
        self.assertIn("scripts/staradvs_protected_bundle.py", flow)
        self.assertIn("tests/test_staradvs_protected_bundle.py", flow)


if __name__ == "__main__":
    unittest.main()
