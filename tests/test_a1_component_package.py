"""Public component package boundary: only a fixed signed data envelope."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import a1_component_package as p

SHA = "a" * 40


class PackageTests(unittest.TestCase):
    def test_roundtrip_is_deterministic(self):
        data = b"public source bytes\n"
        raw = p.encode(SHA, data)
        meta, actual = p.decode(raw, SHA)
        self.assertEqual(actual, data)
        self.assertEqual(meta, {"source_sha": SHA, "payload_sha256":
                               "sha256:" + hashlib.sha256(data).hexdigest()})
        self.assertEqual(raw, p.encode(SHA, data))

    def test_refuses_unsafe_or_dynamic_envelope(self):
        raw = p.encode(SHA, b"source")
        value = json.loads(raw)
        for key, new in (("schema", True), ("environment", "production"),
                         ("component", "identity"), ("source_sha", "b"*40),
                         ("payload", "AAAA"), ("payload_sha256", "sha256:"+"0"*64),
                         ("target", "/etc/passwd"), ("command", "id"), ("mode", "0777")):
            with self.subTest(key=key):
                altered = {**value, key: new}
                with self.assertRaises(p.Blocked):
                    p.decode((json.dumps(altered, sort_keys=True, separators=(",", ":"))
                              + "\n").encode(), SHA)
        for invalid in (raw[:-1], raw.replace(b'"schema":1', b'"schema":1,"schema":1'),
                        raw.replace(b'"payload":"', b'"payload":"!'), b"x"*(p.MAX_PACKAGE+1)):
            with self.assertRaises(p.Blocked):
                p.decode(invalid, SHA)

    def test_refuses_wrong_expected_revision_or_bad_size(self):
        with self.assertRaises(p.Blocked):
            p.decode(p.encode(SHA, b"source"), "b"*40)
        for data in (b"", b"x"*(p.MAX_SOURCE+1)):
            with self.assertRaises(p.Blocked):
                p.encode(SHA, data)

    def test_actual_git_source_only(self):
        sha = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
        meta, actual = p.decode(p.build(ROOT, sha), sha)
        expected = subprocess.check_output(["git", "-C", str(ROOT), "show",
                                            sha + ":" + p.SOURCE])
        self.assertEqual(actual, expected)
        self.assertEqual(meta["payload_sha256"], p.digest(expected))
        self.assertNotIn("target", json.loads(p.build(ROOT, sha)))


if __name__ == "__main__":
    unittest.main()
