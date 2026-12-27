"""Offline contracts for protected Pawn Action Pages package and bindings."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pawn_action_protected_pages as p

REV = "a" * 16
PROOF = "soc1_" + "b" * 43
ACCOUNT = "c" * 32


def project():
    return {"name": p.PROJECT, "production_branch": "main", "source": None,
            "deployment_configs": {mode: {"compatibility_flags": ["url_standard"],
                "env_vars": {}, "r2_buckets": {}} for mode in ("production", "preview")}}


class ProtectedPagesTests(unittest.TestCase):
    def test_package_contains_only_worker_modules_and_deny_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "site"
            report = p.package(target)
            self.assertEqual(report["gameFiles"], 0)
            self.assertEqual(set(x.name for x in target.iterdir()), {"_worker.js", "_headers", "index.html"})
            worker = target / "_worker.js"
            self.assertEqual(set(x.name for x in worker.iterdir()), set(p.SOURCES) | {"index.js"})
            for name in p.SOURCES:
                self.assertEqual((worker / name).read_bytes(), (p.MODULES / name).read_bytes())
            self.assertIn("private-delivery.mjs", (worker / "index.js").read_text())
            self.assertNotIn("index.wasm", (target / "index.html").read_text())
            with self.assertRaises(p.ActivationError):
                p.package(target)

    def test_embeds_only_exact_notes_receipt_in_reviewed_worker(self):
        from test_pawn_action_web_package import archive_bytes, digest, SHA
        import pawn_action_web_package as pkg
        import zipfile
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path = root / "source.zip"
            path.write_bytes(archive_bytes())
            notes = json.dumps({"schema": 1, "source_sha": SHA, "entries": []}).encode()
            with zipfile.ZipFile(path, "a") as out:
                out.writestr("release-notes.json", notes)
            candidate = root / "candidate"
            manifest = pkg.prepare(path, digest(path.read_bytes()), SHA, 1, 2, candidate)
            out = root / "edge"
            self.assertEqual(p.package(out, candidate, SHA)["gameFiles"], 0)
            code = (out / "_worker.js/private-delivery.mjs").read_text()
            metadata = json.loads(code.split("const PLAYER_NOTES = Object.freeze(")[1].split(");", 1)[0])
            self.assertEqual(metadata, {"release": manifest["release"], "source_sha": SHA,
                "bytes": len(notes), "sha256": manifest["files"]["release-notes.json"]["sha256"]})
            self.assertNotIn("key", metadata)
            self.assertFalse((out / "release-notes.json").exists())
            with self.assertRaises(p.ActivationError):
                p.package(root / "bad", candidate)
            with self.assertRaises(ValueError):
                p.package(root / "wrong", candidate, "b"*40)

    def test_publisher_reads_only_existing_pawn_consumer_through_shared_reader(self):
        sdk, env = Mock(), {}
        with patch("identity_staging_provision.read_consumer_proof", return_value=PROOF) as read:
            self.assertEqual(p.vault_proof(sdk, env), PROOF)
            read.assert_called_once_with(sdk, env, "pawn-action")
            for invalid in (None, {}, "malformed"):
                read.return_value = invalid
                with self.assertRaisesRegex(p.ActivationError, "Dedicated Pawn Action proof missing or malformed"):
                    p.vault_proof(sdk, env)
        with patch("identity_staging_provision.read_consumer_proof",
                   side_effect=ValueError("custody unavailable")):
            with self.assertRaises(ValueError):
                p.vault_proof(sdk, env)

    def test_exact_bindings_and_preview_has_no_secrets(self):
        before = project()
        pristine = copy.deepcopy(before)
        payload = p.configs(before, REV, PROOF)
        self.assertEqual(before, pristine)
        prod = payload["deployment_configs"]["production"]
        preview = payload["deployment_configs"]["preview"]
        self.assertEqual(prod["r2_buckets"], {p.BUCKET_KEY: {"name": p.BUCKET}})
        self.assertEqual(prod["env_vars"][p.REVISION_KEY]["value"], REV)
        self.assertEqual(prod["env_vars"][p.PROOF_KEY]["value"], PROOF)
        self.assertEqual(set(preview), {"fail_open", "compatibility_flags"})
        self.assertFalse(prod["fail_open"])
        self.assertFalse(preview["fail_open"])
        self.assertIn(p.STRICT, prod["compatibility_flags"])
        p.verify_bindings({**before, **payload}, REV)

    def test_reject_foreign_project_preview_secret_and_bucket(self):
        for fault in ("project", "preview", "bucket", "private_origin", "other_binding"):
            with self.subTest(fault=fault):
                before = project()
                prod = before["deployment_configs"]["production"]
                if fault == "project":
                    before["name"] = "other-project"
                elif fault == "preview":
                    before["deployment_configs"]["preview"]["env_vars"] = {"other": {"type": "secret_text"}}
                elif fault == "bucket":
                    prod["r2_buckets"] = {p.BUCKET_KEY: {"name": "other-bucket"}}
                elif fault == "private_origin":
                    prod["compatibility_flags"].append("global_fetch_private_origin")
                else:
                    prod["kv_namespaces"] = {"OTHER": {"namespace_id": "other"}}
                with self.assertRaises(p.ActivationError):
                    p.configs(before, REV, PROOF)

    def test_patch_allowlist_rejects_unexpected_mutation_before_network(self):
        payload = p.configs(project(), REV, PROOF)
        payload["deployment_configs"]["production"]["r2_buckets"][p.BUCKET_KEY]["name"] = "other"
        with patch.object(p.urllib.request, "build_opener") as network:
            with self.assertRaises(p.ActivationError):
                p.patch_project(ACCOUNT, "fixture", payload)
            network.assert_not_called()

    def test_patch_exact_destination_and_method(self):
        response = Mock(status=200)
        response.read.return_value = b'{"success":true}'
        payload = p.configs(project(), REV, PROOF)
        from unittest.mock import MagicMock
        context = MagicMock()
        context.__enter__.return_value = response
        with patch.object(p.urllib.request, "build_opener") as opener:
            opener.return_value.open.return_value = context
            p.patch_project(ACCOUNT, "fixture", payload)
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.get_method(), "PATCH")
        self.assertEqual(request.full_url, p.API + f"/accounts/{ACCOUNT}/pages/projects/{p.PROJECT}")
        self.assertEqual(json.loads(request.data), payload)

    def test_bind_preflight_and_readback(self):
        reader, bucket, creator = Mock(account=ACCOUNT), Mock(account=ACCOUNT), Mock(account=ACCOUNT, token="fixture")
        before = project()
        after = {**before, **p.configs(before, REV, PROOF)}
        reader.get.side_effect = [(200, before), (200, after)]
        domain = Mock(return_value=({"dns": "owned", "custom_domain": "active"}, "/exact", "zone", "alias"))
        identity, writer = Mock(), Mock()
        with patch.object(p, "private") as privacy, patch.object(p, "require_private_art", side_effect=p.ArtAdmissionError("unverified")):
            result = p.bind(reader, bucket, creator, REV, PROOF, check_identity=identity,
                            domain_inventory=domain, writer=writer)
        privacy.assert_called_once_with(bucket)
        identity.assert_called_once_with()
        writer.assert_called_once()
        self.assertFalse(result["deployed"])
        self.assertFalse(result["artBinding"])

    def test_verified_art_binding_is_exact_and_optional(self):
        before = project()
        old = {**before, **p.configs(before, REV, PROOF)}
        new = {**before, **p.configs(old, REV, PROOF, art_enabled=True)}
        p.verify_bindings(old, REV)
        p.verify_bindings(new, REV, art_enabled=True)
        with self.assertRaises(p.ActivationError):
            p.verify_bindings(old, REV, art_enabled=True)
        self.assertEqual(new["deployment_configs"]["production"]["r2_buckets"],
                         {p.BUCKET_KEY: {"name": p.BUCKET},
                          p.ART_BUCKET_KEY: {"name": "pawn-action"}})
        reader, bucket, creator = Mock(account=ACCOUNT), Mock(account=ACCOUNT), Mock(account=ACCOUNT, token="fixture")
        reader.get.side_effect = [(200, old), (200, new)]
        domain = Mock(return_value=({"dns": "owned", "custom_domain": "active"}, "/exact", "zone", "alias"))
        writer = Mock()
        with patch.object(p, "private"), patch.object(p, "require_private_art") as art:
            result = p.bind(reader, bucket, creator, REV, PROOF, domain_inventory=domain,
                            writer=writer, check_identity=Mock())
        art.assert_called_once_with(reader)
        self.assertTrue(result["artBinding"])
        bad = copy.deepcopy(new)
        bad["deployment_configs"]["production"]["r2_buckets"][p.ART_BUCKET_KEY]["name"] = "foreign"
        with self.assertRaises(p.ActivationError):
            p.configs(bad, REV, PROOF, art_enabled=True)
        with self.assertRaises(p.ActivationError):
            p.verify_bindings(bad, REV)
        with patch.object(p.urllib.request, "build_opener") as network:
            with self.assertRaises(p.ActivationError):
                p.patch_project(ACCOUNT, "fixture", {"deployment_configs": bad["deployment_configs"]})
            network.assert_not_called()

    def test_identity_failure_prevents_binding_write(self):
        reader, bucket, creator = Mock(account=ACCOUNT), Mock(account=ACCOUNT), Mock(account=ACCOUNT)
        domain = Mock(return_value=({"dns": "owned", "custom_domain": "active"}, "/exact", "zone", "alias"))
        writer = Mock()
        with patch.object(p, "private"), self.assertRaises(p.ActivationError):
            p.bind(reader, bucket, creator, REV, PROOF, domain_inventory=domain, writer=writer,
                   check_identity=Mock(side_effect=p.ActivationError("unavailable")))
        writer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
