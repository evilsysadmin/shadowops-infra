"""Simulate exact release custody, interruption and unsafe evidence."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import a1_component_package as package
import a1_component_publish as transport

SHA = "a"*40
TAG = "a1-staging-components-" + SHA
DATA = package.encode(SHA, b"public source")
BUNDLE = b"synthetic bundle"


class GitHub:
    def __init__(self, *, present=False, draft=True, assets=None):
        self.present = present
        self.draft = draft
        self.assets = dict(assets or {})
        self.calls = []
        self.target = SHA
        self.foreign_tag = False

    def __call__(self, *args):
        self.calls.append(args)
        result = lambda value=b"", code=0, err=b"": subprocess.CompletedProcess(args, code, value, err)
        if args[:2] == ("attestation", "verify"):
            path, bundle = Path(args[2]), Path(args[4])
            if path.read_bytes() != DATA or bundle.read_bytes() != BUNDLE:
                return result(code=1)
            assert "--source-digest" in args and args[args.index("--source-digest")+1] == SHA
            assert args[args.index("--signer-workflow")+1] == transport.SIGNER
            return result()
        if args[:2] == ("release", "view"):
            if not self.present:
                return result(code=1, err=b"release not found\n")
            return result(json.dumps({"tagName": TAG, "targetCommitish": self.target,
                         "isDraft": self.draft, "assets": [{"name": k, "size": len(v)}
                                                           for k, v in self.assets.items()]}).encode())
        if args[:2] == ("release", "create"):
            assert not self.present and "--draft" in args
            self.present = True
            return result()
        if args[:2] == ("release", "upload"):
            assert self.draft and "--clobber" not in args
            path = Path(args[3])
            assert path.name not in self.assets
            self.assets[path.name] = path.read_bytes()
            return result()
        if args[:2] == ("release", "download"):
            name = args[args.index("--pattern")+1]
            (Path(args[args.index("--dir")+1]) / name).write_bytes(self.assets[name])
            return result()
        if args[:2] == ("release", "edit"):
            assert self.draft and set(self.assets) == set(transport.NAMES)
            self.draft = False
            return result()
        if args[0] == "api":
            if self.foreign_tag:
                return result(json.dumps({"ref": "refs/tags/"+TAG,
                          "object": {"type": "commit", "sha": "b"*40}}).encode())
            if not self.present or self.draft:
                return result(b'{"message":"Not Found"}', code=1,
                              err=b"gh: Not Found (HTTP 404)\n")
            return result(json.dumps({"ref": "refs/tags/"+TAG,
                          "object": {"type": "commit", "sha": self.target}}).encode())
        raise AssertionError(args)


class PublishTests(unittest.TestCase):
    def apply(self, gh, *, data=DATA, bundle=BUNDLE):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / transport.NAMES[0]).write_bytes(data)
            (root / transport.NAMES[1]).write_bytes(bundle)
            return transport.publish(root, SHA, gh)

    def test_create_draft_upload_verify_publish_then_noop(self):
        gh = GitHub()
        self.assertEqual(self.apply(gh), "published")
        self.assertFalse(gh.draft)
        self.assertEqual(gh.assets, dict(zip(transport.NAMES, (DATA, BUNDLE))))
        gh.calls.clear()
        self.assertEqual(self.apply(gh), "already-published")
        self.assertFalse(any(c[:2] in {("release", "upload"), ("release", "edit"),
                                      ("release", "create")} for c in gh.calls))

    def test_interrupted_draft_resumes_without_overwriting(self):
        for name, value in zip(transport.NAMES, (DATA, BUNDLE)):
            with self.subTest(asset=name):
                gh = GitHub(present=True, assets={name:value})
                self.assertEqual(self.apply(gh), "published")
                uploads = [c for c in gh.calls if c[:2] == ("release", "upload")]
                self.assertEqual(len(uploads), 1)
                self.assertNotEqual(Path(uploads[0][3]).name, name)

    def test_wrong_content_or_extra_asset_blocks_without_publication(self):
        for assets in ({transport.NAMES[0]:b"wrong"},
                       {transport.NAMES[1]:b"wrong"},
                       {"unreviewed-data.txt":b"secret"}):
            with self.subTest(assets=assets):
                gh = GitHub(present=True, assets=assets)
                with self.assertRaises((package.Blocked, ValueError)):
                    self.apply(gh)
                self.assertTrue(gh.draft)
                self.assertFalse(any(c[:2] in {("release","edit"),("release","upload")}
                                     for c in gh.calls))

    def test_foreign_existing_tag_never_creates_release(self):
        gh = GitHub()
        gh.foreign_tag = True
        with self.assertRaises(package.Blocked):
            self.apply(gh)
        self.assertFalse(gh.present)
        self.assertFalse(any(c[:2] == ("release","create") for c in gh.calls))

    def test_wrong_source_and_signature_refused_before_any_release_access(self):
        gh = GitHub()
        with self.assertRaises(package.Blocked):
            self.apply(gh, bundle=b"bad")
        self.assertEqual(len(gh.calls), 1)
        self.assertEqual(gh.calls[0][:2], ("attestation", "verify"))
        gh = GitHub(present=True)
        gh.target = "b"*40
        with self.assertRaises(package.Blocked):
            self.apply(gh)
        self.assertFalse(any(c[:2] in {("release","edit"),("release","upload")}
                             for c in gh.calls))


if __name__ == "__main__":
    unittest.main()
