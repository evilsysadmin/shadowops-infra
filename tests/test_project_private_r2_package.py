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


if __name__ == "__main__":
    unittest.main()
