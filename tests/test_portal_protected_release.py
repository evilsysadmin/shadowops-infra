"""Offline protection assembly tests, never deploy or contact Identity."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from portal_release import assemble, EXPECTED
from portal_protected_release import prepare, verify, ProtectedPortalError, AUTHENTICATION
from portal_root_release import validate_verified_dist, Admit

SHA = "a" * 40


class ProtectedPortalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dist = self.root / "source"
        self.dest = self.root / "sealed"
        (self.dist / "art").mkdir(parents=True)
        (self.dist / "assets").mkdir()
        (self.dist / "index.html").write_text('<div id="app"></div>')
        (self.dist / "assets/main-abcd.js").write_text("export const portal=1;")
        (self.dist / "_headers").write_text("/release.json\n  Cache-Control: no-store, max-age=0\n")
        for kind in sorted(EXPECTED):
            data = b"glTF" + (2).to_bytes(4, "little") + kind.encode().ljust(64, b"0")
            digest = hashlib.sha256(data).hexdigest()
            (self.dist / "art" / (kind + "-" + digest[:12] + ".glb")).write_bytes(data)
        receipt = assemble(self.dist, SHA)
        (self.dist / "release.json").write_text(json.dumps(receipt))

    def test_staging_workflow_is_candidate_only_during_identity_transition(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/portal-pages-staging.yml").read_text()
        job = workflow.split("  candidate:\n", 1)[1]
        for required in ("github.event_name == 'push' || github.event_name == 'workflow_dispatch'",
                         "github.ref == 'refs/heads/main'",
                         "python3 scripts/portal_protected_release.py prepare",
                         "python3 scripts/portal_protected_release.py verify",
                         "SHADOWOPS_PORTAL_PROTECTED_CANDIDATE_PREPARED", "contents: read", "actions: read"):
            self.assertIn(required, job)
        for forbidden in ("wrangler", "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID",
                          "SHADOWOPS_UNIVERSE_STAGING_PUBLIC_READY",
                          "upload-artifact", "portal_pages.py domain", "environment:"):
            self.assertNotIn(forbidden, job)

    def test_portal_only_no_transform_preserves_other_game_worker(self):
        from project_identity_worker import render_portal, render_registered
        root=Path(__file__).resolve().parents[1]
        portal=render_portal()
        self.assertIn(b"next.headers.set('Cache-Control','no-store, no-transform')",portal)
        self.assertEqual(portal,(root/"edge/portal-identity-gate.mjs").read_bytes())
        self.assertEqual(render_registered("tactical-shadowops",root=root),
                         (root/"edge/tactical-identity-gate.mjs").read_bytes())

    def test_exact_protected_candidate_and_worker_hash(self):
        result = prepare(self.dist, SHA, self.dest)
        self.assertEqual(result["authentication"], AUTHENTICATION)
        self.assertEqual(result["build"], SHA)
        self.assertEqual(len(result["glb_assets"]), 6)
        self.assertEqual(result["files"]["_worker.js"],
                         hashlib.sha256((self.dest / "_worker.js").read_bytes()).hexdigest())
        self.assertFalse((self.dist / "_worker.js").exists())
        self.assertEqual(verify(self.dest, SHA), result)
        with self.assertRaises(Admit):
            validate_verified_dist(self.dest, SHA)

    def test_tampering_blocks_verify(self):
        prepare(self.dist, SHA, self.dest)
        for name in ("_worker.js", "assets/main-abcd.js", "index.html"):
            with self.subTest(name=name):
                f = self.dest / name
                original = f.read_bytes()
                f.write_bytes(original + b"bad")
                with self.assertRaises(ProtectedPortalError):
                    verify(self.dest, SHA)
                f.write_bytes(original)
        (self.dest / "_routes.json").write_text("{}")
        with self.assertRaises(ProtectedPortalError):
            verify(self.dest, SHA)

    def test_source_routes_workers_redirects_and_links_refused(self):
        for name in ("_worker.js", "_routes.json", "_redirects", "extra.html"):
            with self.subTest(name=name):
                path = self.dist / name
                path.write_text("untrusted")
                with self.assertRaises(ProtectedPortalError):
                    prepare(self.dist, SHA, self.dest)
                self.assertFalse(self.dest.exists())
                path.unlink()
        (self.dist / "assets/linked.js").symlink_to(self.dist / "assets/main-abcd.js")
        with self.assertRaises(ProtectedPortalError):
            prepare(self.dist, SHA, self.dest)

    def test_sha_and_release_directory_reuse_refused(self):
        with self.assertRaises(ProtectedPortalError):
            prepare(self.dist, "b" * 40, self.dest)
        self.dest.mkdir()
        with self.assertRaises(ProtectedPortalError):
            prepare(self.dist, SHA, self.dest)


if __name__ == "__main__":
    unittest.main()
