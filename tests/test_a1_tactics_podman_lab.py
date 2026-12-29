import hashlib
import os
import tempfile
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch, Mock, MagicMock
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

    def test_distinct_compatible_signed_candidate_manifest_and_bundle(self):
        manifest=(FIXTURES/"candidate-manifest.json").read_bytes()
        bundle=(FIXTURES/"candidate-bundle.json").read_bytes()
        self.assertEqual(hashlib.sha256(manifest).hexdigest(),lab.CANDIDATE_DIGEST[7:])
        self.assertEqual(hashlib.sha256(bundle).hexdigest(),lab.CANDIDATE_BUNDLE_SHA)
        self.assertIn("arm64", [p.get("platform",{}).get("architecture") for p in json.loads(manifest)["manifests"]])
        self.assertIn("dsseEnvelope",json.loads(bundle))
        self.assertNotEqual(lab.SOURCE,lab.CANDIDATE_SOURCE)
        self.assertNotEqual(lab.DIGEST,lab.CANDIDATE_DIGEST)
        self.assertNotEqual(lab.CANDIDATE_SOURCE,"f2ba66bc46cf9287bfd6d830b6d745611620fa09")

    def test_rehearsal_verifies_both_signed_sources_before_use(self):
        fixture=object.__new__(lab.Lab)
        fixture.root=MagicMock();trust=Mock();fixture.root.__truediv__.return_value=trust
        fixture.run=Mock(return_value=SimpleNamespace(stdout="trusted-root"))
        fixture.verify_signed_image=Mock(side_effect=["a"*64,"b"*64])
        with patch.object(lab.common,"trusted_executable",return_value="gh"):
            fixture.verify_image()
        self.assertEqual(fixture.a,"a"*64);self.assertEqual(fixture.b,"b"*64)
        self.assertEqual(fixture.verify_signed_image.call_count,2)
        self.assertEqual(fixture.verify_signed_image.call_args_list[0].args[:4],(lab.SOURCE,lab.DIGEST,lab.BUNDLE_SHA,"api"))
        self.assertEqual(fixture.verify_signed_image.call_args_list[1].args[:4],(lab.CANDIDATE_SOURCE,lab.CANDIDATE_DIGEST,lab.CANDIDATE_BUNDLE_SHA,"candidate"))

    def test_journey_requires_candidate_write_before_exact_baseline_rollback(self):
        def fixture(path,lines):
            f=object.__new__(lab.Lab)
            f.root=Path(path);f.uid=os.geteuid()
            f.a="a"*64;f.b="b"*64;f.api="api";f.authority="authority"
            f.start_api=Mock();f.remove=Mock()
            f.cli=Mock(side_effect=lambda *_:SimpleNamespace(stdout="sha256:"+f.start_api.call_args.args[0]))
            f.exec=Mock(side_effect=[SimpleNamespace(stdout=line) for line in lines])
            def backup(store):
                file=store.path/"checkpoint.ejson";file.write_bytes(b"fixture");file.chmod(0o400)
                return file,hashlib.sha256(b"fixture").hexdigest()
            f.fixture_backup=backup
            return f
        initial="TACTICS_LAB_INITIAL_CHECKPOINT_OK\n"
        candidate="TACTICS_LAB_CANDIDATE_NEW_CHECKPOINT_OK\nTACTICS_LAB_CANDIDATE_FRESHNESS_FAILURE_OK\n"
        rollback="TACTICS_LAB_ROLLBACK_SAME_SESSION_CHECKPOINT_OK\n"
        with tempfile.TemporaryDirectory() as path:
            f=fixture(path,[initial,candidate,rollback]);f.journey()
            self.assertEqual([x.args[0] for x in f.start_api.call_args_list],[f.a,f.b,f.a])
            self.assertEqual([x.args[-2:] for x in f.exec.call_args_list],[("initial",lab.SOURCE),("candidate",lab.CANDIDATE_SOURCE),("rollback",lab.SOURCE)])
        with tempfile.TemporaryDirectory() as path:
            f=fixture(path,[initial,"TACTICS_LAB_CANDIDATE_FRESHNESS_FAILURE_OK\n"])
            with self.assertRaisesRegex(RuntimeError,"candidate-failure-receipt"):f.journey()
            self.assertEqual([x.args[0] for x in f.start_api.call_args_list],[f.a,f.b])

    def test_backup_restore_requires_exact_private_copy_and_unrelated_db_denial(self):
        import a1_component_consumer as component
        raw='[{"_id":"fixture","version":{"$numberInt":"1"}}]'
        for denied in (1,0):
            with tempfile.TemporaryDirectory() as path:
                f=object.__new__(lab.Lab);f.uid=os.geteuid()
                f.mongo_eval=Mock(side_effect=[SimpleNamespace(stdout=raw),SimpleNamespace(stdout=raw),
                            SimpleNamespace(stdout=raw),SimpleNamespace(returncode=denied)])
                store=component.Store(Path(path),f.uid)
                if denied:
                    file,sha=f.fixture_backup(store)
                    self.assertEqual(file.read_text(),raw);self.assertEqual(file.stat().st_mode&0o777,0o400)
                    self.assertEqual(sha,hashlib.sha256(raw.encode()).hexdigest())
                else:
                    with self.assertRaisesRegex(RuntimeError,"fixture-principal-too-broad"):f.fixture_backup(store)
                self.assertIn("tactics_runs_rehearsal_restore",f.mongo_eval.call_args_list[1].args[0])
                self.assertIn("nonempty fixture restore",f.mongo_eval.call_args_list[1].args[0])

    def test_fixture_commits_legal_wait_if_no_moves_without_skipping_write(self):
        spec=importlib.util.spec_from_file_location("isolated_authority",FIXTURES/"authority.py")
        mod=importlib.util.module_from_spec(spec)
        with patch.object(Path,"read_text",return_value="fixture-only"):
            spec.loader.exec_module(mod)
        world={"runId":"fixture","worldVersion":1,"state":{"turn":1},
               "legalActions":{"moves":[],"memberId":"fixture-member","wait":True}}
        committed={"worldVersion":2,"state":{"turn":2}}
        with patch.object(mod,"status",return_value=committed) as status:
            self.assertEqual(mod.move(world,"synthetic"),committed)
            self.assertEqual(status.call_args.args[-1],{"expectedWorldVersion":1,"action":{"kind":"wait","memberId":"fixture-member"}})
        with patch.object(mod,"status",return_value={"worldVersion":2,"state":world["state"]}):
            with self.assertRaises(AssertionError):mod.move(world,"synthetic")
        world["legalActions"]["wait"]=False
        with patch.object(mod,"status") as status:
            with self.assertRaises(AssertionError):mod.move(world,"synthetic")
            status.assert_not_called()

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
        fixture.api="api";fixture.mongo="mongo";fixture.authority="authority"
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
