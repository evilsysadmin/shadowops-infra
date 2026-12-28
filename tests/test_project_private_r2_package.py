"""Offline private-r2-godot-v1 candidate: synthetic exports, no network."""
import hashlib
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import project_private_r2_package as package

PROJECT = "shadowops-black-protocol"
SHA = "e" * 40
EXPORT = {"index.html": b"<html>godot</html>", "index.js": b"var Engine;",
          "index.wasm": b"\0asm" + b"w" * 64, "index.pck": b"GDPC" + b"p" * 32,
          "index.png": b"\x89PNG"}


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def archive(self, files=EXPORT, name="web.zip", extra=None):
        path = self.dir / name
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as out:
            for entry, data in files.items():
                out.writestr(entry, data)
            if extra:
                extra(out)
        return path, "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()

    def receipt(self, digest, sha=SHA):
        return {"runId": 5, "artifactId": 7, "digest": digest, "name": "blackprotocol-staging-" + sha}

    def test_candidate_is_deterministic_closed_and_never_authorized(self):
        path, digest = self.archive()
        value = package.prepare(PROJECT, path, SHA, self.receipt(digest), self.dir / "out")
        self.assertEqual((value["bucket"], value["hostname"], value["profile"]),
                         ("blackprotocol-staging-private", "staging.blackprotocol.shadowops.dpdns.org",
                          "private-r2-godot-v1"))
        self.assertIs(value["publishAuthorized"], False)
        self.assertEqual(set(value["files"]), set(EXPORT))
        for name, entry in value["files"].items():
            self.assertEqual(entry["key"], "releases/" + value["release"] + "/" + name)
            self.assertEqual(entry["sha256"], hashlib.sha256(EXPORT[name]).hexdigest())
        self.assertEqual(value["files"]["index.wasm"]["contentType"], "application/wasm")
        self.assertEqual(package.validate(PROJECT, self.dir / "out", SHA), value)
        # Same bytes in another ZIP order give the same content ID.
        reordered, digest2 = self.archive(dict(reversed(list(EXPORT.items()))), "again.zip")
        again = package.prepare(PROJECT, reordered, SHA, self.receipt(digest2), self.dir / "again")
        self.assertEqual(again["release"], value["release"])

    def test_optional_notes_are_sha_bound_and_legacy_packages_remain_valid(self):
        data = json.dumps({"schema": 1, "source_sha": SHA,
                           "entries": [{"id": "menu", "kind": "fix", "text": "Mejora del menú."}]}).encode()
        files = {**EXPORT, "release-notes.json": data}
        path, digest = self.archive(files)
        out = self.dir / "notes"
        result = package.prepare(PROJECT, path, SHA, self.receipt(digest), out)
        self.assertEqual(result["files"]["release-notes.json"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(result["files"]["release-notes.json"]["bytes"], len(data))
        self.assertEqual(package.validate(PROJECT, out, SHA), result)
        for i, bad in enumerate((data.replace(SHA.encode(), b"f"*40), b"{}", b"x"*4097,
                                  data.replace(b'"menu"', b'"<script>"'))):
            path, digest = self.archive({**EXPORT, "release-notes.json": bad}, f"bad{i}.zip")
            with self.assertRaises(package.PackageError):
                package.prepare(PROJECT, path, SHA, self.receipt(digest), self.dir / f"bad{i}")
        (out / "runtime/release-notes.json").write_bytes(data + b" ")
        with self.assertRaises(package.PackageError):
            package.validate(PROJECT, out, SHA)

    def test_digest_receipt_and_destination_are_exact(self):
        path, digest = self.archive()
        for receipt in (self.receipt("sha256:" + "0" * 64), self.receipt(digest, "f" * 40),
                        {**self.receipt(digest), "runId": 0}, {"digest": digest}):
            with self.subTest(receipt=receipt), self.assertRaises(package.PackageError):
                package.prepare(PROJECT, path, SHA, receipt, self.dir / "out")
        self.assertFalse((self.dir / "out").exists())
        (self.dir / "taken").mkdir()
        with self.assertRaises(package.PackageError):
            package.prepare(PROJECT, path, SHA, self.receipt(digest), self.dir / "taken")
        with self.assertRaises(package.PackageError):
            package.prepare(PROJECT, path, "main", self.receipt(digest), self.dir / "out")

    def test_only_the_closed_godot_file_list_is_accepted(self):
        def symlink(out):
            info = zipfile.ZipInfo("index.icon.png")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            out.writestr(info, "index.png")
        cases = {
            "unknown": ({**EXPORT, "evil.html": b"x"}, None),
            "nested": ({**EXPORT, "assets/index.js": b"x"}, None),
            "missing wasm": ({k: v for k, v in EXPORT.items() if k != "index.wasm"}, None),
            "empty": ({**EXPORT, "index.pck": b""}, None),
            "directory": (EXPORT, lambda out: out.writestr("index.icon.png/", b"")),
            "symlink": (EXPORT, symlink),
        }
        for label, (files, extra) in cases.items():
            with self.subTest(label):
                path, digest = self.archive(files, label.replace(" ", "-") + ".zip", extra)
                with self.assertRaises(package.PackageError):
                    package.prepare(PROJECT, path, SHA, self.receipt(digest), self.dir / label)

    def test_validate_recomputes_from_disk(self):
        path, digest = self.archive()
        out = self.dir / "out"
        package.prepare(PROJECT, path, SHA, self.receipt(digest), out)
        (out / "runtime/index.js").write_bytes(b"tampered")
        with self.assertRaises(package.PackageError):
            package.validate(PROJECT, out, SHA)
        (out / "runtime/index.js").write_bytes(EXPORT["index.js"])
        package.validate(PROJECT, out, SHA)
        (out / "runtime/index.icon.png").write_bytes(b"extra")
        with self.assertRaises(package.PackageError):
            package.validate(PROJECT, out, SHA)
        (out / "runtime/index.icon.png").unlink()
        manifest = json.loads((out / "release.json").read_text())
        manifest["publishAuthorized"] = True
        (out / "release.json").write_text(json.dumps(manifest))
        with self.assertRaises(package.PackageError):
            package.validate(PROJECT, out, SHA)

    def test_other_profiles_are_refused(self):
        path, digest = self.archive()
        for project in ("pawn-action", "tactical-shadowops", "unknown"):
            with self.subTest(project=project), self.assertRaises(package.PackageError):
                package.prepare(project, path, SHA, self.receipt(digest), self.dir / project)


class VitePackageTests(unittest.TestCase):
    archive = PackageTests.archive
    tearDown = PackageTests.tearDown
    # The actual descriptor retains locked domain onboarding alongside the
    # release profile. This temporary registry has no provider credentials.
    def setUp(self):
        PackageTests.setUp(self)
        import shutil
        self.root = self.dir / "reviewed-fixture"
        identity = self.root / "config/identity"
        identity.mkdir(parents=True)
        shutil.copyfile(package.onboarding.ROOT / "config/identity/platform-contract.json",
                        identity / "platform-contract.json")
        projects = self.root / "config/projects"
        projects.mkdir()
        item = package.onboarding.load_json(package.onboarding.ROOT / "config/projects/tactics-of-matthias.json")
        item.pop("staging_domain")
        item["release"] = {"profile": "private-r2-vite-v1", "max_zip": 16 * 1024 * 1024}
        (projects / "tactics-of-matthias.json").write_text(json.dumps(item))
        self.files = {
            "index.html": b'<!doctype html><html><head><script type="module" crossorigin src="/assets/index-C392E1Y7.js"></script><link rel="stylesheet" crossorigin href="/assets/index-DNx2NkvY.css"></head><body><div id="app"></div></body></html>',
            "assets/index-C392E1Y7.js": b"export const fixture = 1;",
            "assets/index-DNx2NkvY.css": b"body{background:#000}",
        }

    def vite_receipt(self, digest):
        return {"runId": 5, "artifactId": 7, "digest": digest, "name": "tactics-staging-" + SHA}

    def test_vite_uses_same_immutable_candidate_and_nested_asset_contract(self):
        path, digest = self.archive(self.files)
        result = package.prepare("tactics-of-matthias", path, SHA, self.vite_receipt(digest),
                                 self.dir / "vite", root=self.root)
        self.assertEqual(result["profile"], "private-r2-vite-v1")
        self.assertEqual(result["bucket"], "tactics-staging-private")
        self.assertEqual(result["hostname"], "staging.tactics.shadowops.dpdns.org")
        self.assertFalse(result["publishAuthorized"])
        self.assertEqual(result["files"]["assets/index-C392E1Y7.js"]["contentType"],
                         "text/javascript; charset=utf-8")
        self.assertEqual(result, package.validate("tactics-of-matthias", self.dir / "vite", SHA, root=self.root))
        policy = package.context("tactics-of-matthias", self.root)["policy"]
        self.assertEqual((policy.workflow, policy.artifact_prefix), ("ci.yml", "tactics-staging-"))
        self.assertTrue(policy.require_artifact_run)
        self.assertNotIn("tactics-of-matthias", package.onboarding.fleet_release_catalog(self.root))
        # The very same offline object/Worker adapters handle this profile;
        # private first/update workflow allowlists remain unchanged.
        import project_private_r2_publish as publish
        import project_private_r2_worker as worker
        manifest, entries = publish.entries_for("tactics-of-matthias", self.dir / "vite", SHA, root=self.root)
        self.assertEqual(manifest, result)
        self.assertEqual(set(entries), {entry["key"] for entry in result["files"].values()})
        import test_project_private_r2_publish as fixtures
        from unittest.mock import patch
        with patch.object(fixtures, "BUCKET", "tactics-staging-private"):
            s3, target = fixtures.FakeS3(), fixtures.Bucket()
            published = publish.publish(s3, target, manifest, entries)
            self.assertEqual(published["created"], len(entries))
            self.assertEqual({key: data for key, data in s3.objects.items()},
                {result["files"][name]["key"]: data for name, data in self.files.items()})
            again = publish.publish(s3, target, manifest, entries)
            self.assertEqual(again["reused"], len(entries))
            self.assertEqual(len(s3.puts), len(entries))
        release, output = worker.render("tactics-of-matthias", self.dir / "vite", root=self.root)
        self.assertEqual(release, result["release"])
        source = output.decode()
        self.assertIn("staging.tactics.shadowops.dpdns.org", source)
        self.assertIn("assets/index-C392E1Y7.js", source)
        self.assertNotIn("env.ASSETS", source)
        self.assertNotIn("'wasm-unsafe-eval'", source)
        self.assertIn("script-src 'self'; worker-src 'self';", source)
        self.assertEqual(worker.package_worker("tactics-of-matthias", self.dir / "vite",
            self.dir / "worker", root=self.root)["files"], ["_routes.json", "_worker.js"])
        # Registration permits packaging, not runtime or publication.
        actual = package.context("tactics-of-matthias")
        self.assertEqual(actual["policy"].artifact_prefix, "tactics-staging-")

    def test_tactics_optional_notes_receipt_is_exact_and_worker_bound(self):
        data = json.dumps({"schema":1,"source_sha":SHA,"entries":[{"id":"notice","kind":"new","text":"Novedades de Tactics"}]}).encode()
        path,digest = self.archive({**self.files,"release-notes.json":data})
        out = self.dir / "notes"
        value = package.prepare("tactics-of-matthias",path,SHA,self.vite_receipt(digest),out,root=self.root)
        receipt = value["files"]["release-notes.json"]
        self.assertEqual(receipt["sha256"],hashlib.sha256(data).hexdigest())
        self.assertEqual(receipt["bytes"],len(data))
        self.assertEqual(receipt["contentType"],"application/json; charset=utf-8")
        import project_private_r2_worker as worker
        _, source = worker.render("tactics-of-matthias",out,root=self.root)
        self.assertIn(b'release-notes.json',source)
        self.assertIn(receipt["sha256"].encode(),source)
        self.assertIn(b"style-src 'self'",source)
        for i,bad in enumerate((b"{}",b"x"*4097,data.replace(SHA.encode(),b"f"*40))):
            path,digest = self.archive({**self.files,"release-notes.json":bad},f"bad-notes-{i}.zip")
            with self.assertRaises(package.PackageError):
                package.prepare("tactics-of-matthias",path,SHA,self.vite_receipt(digest),self.dir / f"bad-notes-{i}",root=self.root)
        (out / "runtime/release-notes.json").write_bytes(data+b" ")
        with self.assertRaises(package.PackageError):
            package.validate("tactics-of-matthias",out,SHA,root=self.root)

    def test_vite_rejects_bad_names_missing_content_and_extra_active_html(self):
        changes = [
            {"assets/../index-C392E1Y7.js": b"x"}, {"assets/file.js": b"x"},
            {"assets/index-C392E1Y7.js.map": b"x"}, {"assets/private-abcdefgh.json": b"x"},
            {"assets/nested/index-C392E1Y7.js": b"x"}, {"assets/index-C392E1Y7.svg": b"x"},
            {"assets/INDEX-C392E1Y7.JS": b"x"}, {"assets/INDEX-C392E1Y7.js": b"x"},
            {"index.html": b'<script src="https://else.invalid/index.js"></script>'},
            {"index.html": b'<script type="module" src="/assets/absent-abcdefgh.js"></script>'},
            {"index.html": b'<meta http-equiv="refresh" content="0;url=https://else.invalid"><script type="module" src="/assets/index-C392E1Y7.js"></script>'},
        ]
        for number, update in enumerate(changes):
            files = {**self.files, **update}
            path, digest = self.archive(files, name=f"invalid-{number}.zip")
            with self.subTest(update=list(update)), self.assertRaises(package.PackageError):
                package.prepare("tactics-of-matthias", path, SHA, self.vite_receipt(digest),
                                self.dir / f"bad-{number}", root=self.root)

    def test_vite_disk_tamper_and_nested_links_block(self):
        path, digest = self.archive(self.files)
        out = self.dir / "vite"
        package.prepare("tactics-of-matthias", path, SHA, self.vite_receipt(digest), out, root=self.root)
        linked = out / "runtime/assets/other-abcdefgh.js"
        linked.symlink_to("index-C392E1Y7.js")
        with self.assertRaises(package.PackageError):
            package.validate("tactics-of-matthias", out, SHA, root=self.root)
        linked.unlink()
        (out / "runtime/assets/index-C392E1Y7.js").write_bytes(b"tamper")
        with self.assertRaises(package.PackageError):
            package.validate("tactics-of-matthias", out, SHA, root=self.root)


if __name__ == "__main__":
    unittest.main()
