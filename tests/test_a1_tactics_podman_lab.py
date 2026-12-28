import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch, Mock
from types import SimpleNamespace
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_tactics_podman_lab as lab

FIXTURES=ROOT/"tests/fixtures/a1-tactics-lab"

class TacticsLabTests(unittest.TestCase):
    def test_exact_signed_source_manifest_and_public_bundle(self):
        manifest=(FIXTURES/"api-manifest.json").read_bytes()
        bundle=(FIXTURES/"api-bundle.json").read_bytes()
        self.assertEqual(hashlib.sha256(manifest).hexdigest(),lab.DIGEST[7:])
        self.assertEqual(hashlib.sha256(bundle).hexdigest(),lab.BUNDLE_SHA)
        self.assertIn("arm64", [p.get("platform",{}).get("architecture") for p in json.loads(manifest)["manifests"]])
        self.assertIn("dsseEnvelope",json.loads(bundle))
        self.assertEqual(lab.SOURCE,"c8b826d3bbcfa6cd9edc86f8b7d0e40e5dc3a66d")

    def test_fixture_dns_fixed_loopback_only(self):
        spec=importlib.util.spec_from_file_location("isolated_authority",FIXTURES/"authority.py")
        mod=importlib.util.module_from_spec(spec)
        # Import doesn't contact DNS or real services; read only mock fixtures.
        with patch.object(Path,"read_text",return_value="fixture-only"):
            spec.loader.exec_module(mod)
        def query(name,kind):
            return struct.pack("!HHHHHH",123,0x100,1,0,0,0)+mod.name_wire(name)+struct.pack("!HH",kind,1)
        for name,kind,count in [(mod.HOSTNAME,1,1),(mod.MONGO_HOST,1,1),(mod.MONGO_SRV,33,1),
                                ("external.example.",1,0),(mod.HOSTNAME,28,0),("lab.mongodb.net.",16,0)]:
            answer=mod.dns_answer(query(name,kind))
            self.assertEqual(struct.unpack("!HHHHHH",answer[:12])[3],count)
        answer=mod.dns_answer(query(mod.HOSTNAME,1))
        self.assertTrue(answer.endswith(b"\x7f\x00\x00\x01"))

    def isolated_cleanup(self,images,volumes=()):
        fixture=object.__new__(lab.Lab)
        fixture.api="api";fixture.mongo="mongo";fixture.authority="authority";fixture.copy="copy"
        fixture.volume="db";fixture.created=set()
        fixture.root=Path("/fixture-private");fixture.runtime=Path("/fixture-runtime")
        a="a"*64;b="b"*64
        fixture.owned_image_ids=[a,b]
        image_ids=set(images)
        def cli(*args,**kwargs):
            if args==("volume","exists","db"):return SimpleNamespace(returncode=1)
            if args==("ps","-aq"):return SimpleNamespace(stdout="")
            if args==("volume","ls","-q"):return SimpleNamespace(stdout="\n".join(volumes))
            if args==("images","--no-trunc","-aq"):
                return SimpleNamespace(stdout="\n".join("sha256:"+i for i in image_ids))
            if args[:3]==("image","rm","--force"):
                image_ids.remove(args[3]);return SimpleNamespace(stdout="")
            self.fail(f"unexpected command: {args}")
        fixture.cli=Mock(side_effect=cli)
        return fixture,image_ids

    def test_cleanup_exact_owned_images_only(self):
        fixture,left=self.isolated_cleanup(["a"*64,"b"*64])
        with patch.object(lab.shutil,"rmtree") as remove:
            fixture.cleanup()
        self.assertEqual(left,set())
        self.assertEqual(remove.call_count,2)

    def test_cleanup_refuses_unknown_images_or_volumes(self):
        for images,volumes,reason in [
            (["a"*64,"c"*64],[],"private-store-unowned-image"),
            (["a"*64],["unknown"],"private-container-or-volume-cleanup")]:
            fixture,_=self.isolated_cleanup(images,volumes)
            with patch.object(lab.shutil,"rmtree") as remove:
                with self.assertRaisesRegex(RuntimeError,reason):
                    fixture.cleanup()
                remove.assert_not_called()
            self.assertFalse(any(c.args[:2]==("image","rm") for c in fixture.cli.call_args_list))

    def test_container_creation_disables_implicit_image_volumes(self):
        fixture=object.__new__(lab.Lab);fixture.created=set();fixture.cli=Mock()
        fixture.add("mongo","test-image")
        self.assertIn("--image-volume=ignore",fixture.cli.call_args.args)
        self.assertEqual(fixture.created,{"mongo"})

    def test_production_entry_not_allowed(self):
        with patch.dict("os.environ",{},clear=True):
            with self.assertRaises(RuntimeError):
                lab.Lab()

if __name__=="__main__":
    unittest.main()
