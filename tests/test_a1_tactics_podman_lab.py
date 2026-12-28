import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch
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

    def test_production_entry_not_allowed(self):
        with patch.dict("os.environ",{},clear=True):
            with self.assertRaises(RuntimeError):
                lab.Lab()

if __name__=="__main__":
    unittest.main()
