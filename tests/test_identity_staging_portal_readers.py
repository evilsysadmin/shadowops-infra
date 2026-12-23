"""Portal root reader compatibility: synthetic fixtures and mocked host only."""
from copy import deepcopy
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
import sys
import types
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import identity_staging_registered_reader_policy as readers
import portal_registered_host_readiness as readiness
import identity_staging_bundle as bundle
from project_registered_identity_transition import ReleasePolicy
from test_cyberradar_identity_custody import fixture, RadarCustodyTests, key

ROOT=Path(__file__).resolve().parents[1]
VAULT="ocid1.vault.oc1.eu-frankfurt-1.aaaaaaaaaaaaaaaa"


def validate(value):
    bundle.validate(value,registered_root=ROOT)


class ReaderTests(unittest.TestCase):
    def test_compare_refuses_stale_installed_bytes(self):
        sources=(("scripts/reader.py","/usr/local/lib/reader.py","644"),)
        self.assertEqual(readers.compare_readers(lambda _:b"source",lambda *_:b"source",sources=sources),1)
        with self.assertRaises(readers.ReaderCompatibilityBlocked):
            readers.compare_readers(lambda _:b"source",lambda *_:b"old",sources=sources)

    def test_prospective_portal_uses_only_in_memory_candidate(self):
        active,_=RadarCustodyTests().configs()
        raw=fixture()
        before=deepcopy((active,raw))
        self.assertEqual(readiness.prospective_portal_config(active,raw,root=ROOT,reader=validate),
                         {"custody_present":False,"active":False})
        self.assertEqual((active,raw),before)

    def test_existing_portal_proof_and_config_must_match(self):
        active,_=RadarCustodyTests().configs()
        raw=fixture()
        raw["consumers"]["universe-portal"]="soc1_"+key(7)
        policy=ReleasePolicy("universe-portal",root=ROOT).consumer
        active=policy.candidate_config(active,bundle.service_config(raw,registered_root=ROOT))
        self.assertEqual(readiness.prospective_portal_config(active,raw,root=ROOT,reader=validate),
                         {"custody_present":True,"active":True})
        bad=deepcopy(raw);bad["consumers"]["universe-portal"]="soc1_"+key(9)
        with self.assertRaises(ValueError):
            readiness.prospective_portal_config(active,bad,root=ROOT,reader=validate)

    def test_root_observation_proves_stability_without_writing(self):
        active,_=RadarCustodyTests().configs()
        raw=fixture()
        previous={"source_sha":"a"*40,"digest":"sha256:"+"b"*64,"config":"/fixture"}
        observation=types.SimpleNamespace(observe=lambda:previous,public_sha=lambda:previous["source_sha"],
                                          callbacks_ready=lambda _:True)
        local=types.SimpleNamespace(read_bundle=lambda *a,**kw:deepcopy(raw))
        result=readiness.verify_host_readers(vault=VAULT,local_reader=local,prepare=object(),root=ROOT,
             verify_code=lambda _:{"source_sha":"c"*40,"files":32},
             observer_factory=lambda *a,**kw:observation,
             custody_factory=lambda *a,**kw:types.SimpleNamespace(load=lambda _:deepcopy(active)),
             reader=validate)
        self.assertEqual(result["status"],"portal-reader-compatible")
        self.assertFalse(result["activation_performed"])
        self.assertFalse(result["custody_present"])
        self.assertNotIn("soc1_",str(result))
        values=iter((raw,{**raw,"tunnel_token":"fixture_different"}))
        local.read_bundle=lambda *a,**kw:deepcopy(next(values))
        with self.assertRaises(readiness.PortalReaderBlocked):
            readiness.verify_host_readers(vault=VAULT,local_reader=local,prepare=object(),root=ROOT,
                 verify_code=lambda _:{"source_sha":"c"*40,"files":32},
                 observer_factory=lambda *a,**kw:observation,
                 custody_factory=lambda *a,**kw:types.SimpleNamespace(load=lambda _:deepcopy(active)),
                 reader=validate)

    def test_root_portal_operation_only_explicit_reviewed_modes(self):
        loader=SourceFileLoader("portal_host_entry_ops",str(ROOT/"host/identity-atlas-staging-cyberradar.py"))
        spec=spec_from_loader(loader.name,loader);host=module_from_spec(spec);loader.exec_module(host)
        seen=[]
        options=dict(uid=lambda:0,load=lambda *a:object(),
                     operate=lambda operation,**kw:seen.append((operation,kw)))
        host.execute_portal_operation(["reconcile-portal",VAULT],**options)
        self.assertEqual(seen[-1][0],"reconcile-portal")
        self.assertIsNone(seen[-1][1]["image_pair"])
        pair=["a"*40,"sha256:"+"b"*64,"c"*40,"sha256:"+"d"*64]
        host.execute_portal_operation(["upgrade-portal-image",VAULT,*pair],**options)
        self.assertEqual(seen[-1][1]["image_pair"],tuple(pair))
        for args in (["reconcile-project",VAULT],["reconcile-portal","wrong"],
                     ["upgrade-portal-image",VAULT,*pair[:2],*pair[:2]]):
            with self.assertRaises(ValueError):
                host.execute_portal_operation(args,**options)
        with self.assertRaises(ValueError):
            host.execute_portal_operation(["reconcile-portal",VAULT],uid=lambda:1000)
        proof={"status":"portal-reader-compatible","custody_present":True,
               "reader_sha":"a"*40,"reader_files":32}
        code={"source_sha":"a"*40,"files":32}
        local=types.SimpleNamespace(registered_service_config=lambda _:{"consumers":{"universe-portal":"synthetic"}})
        current=host.portal_custody_reader(vault=VAULT,local_reader=local,root=ROOT,proof=proof,
                                            verify_code=lambda _:code,catalog_root=lambda:ROOT)
        self.assertIn("universe-portal",current()["consumers"])
        code["files"]=31
        with self.assertRaises(ValueError):
            current()
        with self.assertRaises(ValueError):
            host.portal_custody_reader(vault=VAULT,local_reader=local,root=ROOT,
                 proof={**proof,"custody_present":False},verify_code=lambda _:code,catalog_root=lambda:ROOT)

    def test_registered_image_upgrade_dispatches_same_mount_to_guarded_update(self):
        from unittest.mock import patch
        import radar_atlas_host_operator as operator
        policy=ReleasePolicy("universe-portal",root=ROOT)
        with patch.object(operator, "HostObservation") as observe, \
                patch.object(operator, "_update", return_value={"source_sha": "c"*40}) as update:
            observe.return_value.observe.return_value = {"config": policy.candidate_config,
                "source_sha":"a"*40, "digest":"sha256:"+"b"*64}
            operator.upgrade_registered_portal_image("a"*40,"sha256:"+"b"*64,
                 "c"*40,"sha256:"+"d"*64,root=ROOT,prepare=object(),release_helper=object(),
                 preflight=object(),backup=object(),vault_service=lambda:{})
            old,new=update.call_args.args
            self.assertEqual(old["config"],policy.candidate_config)
            self.assertEqual(new["config"],old["config"])
            self.assertEqual(new["source_sha"],"c"*40)
            self.assertEqual(update.call_args.kwargs["activation"].__name__,"activate_image")
            self.assertEqual(update.call_args.kwargs["checkpoint"].__name__,"image_checkpoint")
        with self.assertRaises(ValueError):
            operator.upgrade_registered_portal_image("a"*40,"sha256:"+"b"*64,
                 "a"*40,"sha256:"+"b"*64,root=ROOT,prepare=object(),release_helper=object(),
                 preflight=object(),backup=object(),vault_service=lambda:{})

    def test_root_cli_exact_scope_and_installer(self):
        loader=SourceFileLoader("portal_host_entry",str(ROOT/"host/identity-atlas-staging-cyberradar.py"))
        spec=spec_from_loader(loader.name,loader);host=module_from_spec(spec);loader.exec_module(host)
        calls=[]
        result=host.execute_portal_reader_verify(["verify-portal-readers",VAULT],uid=lambda:0,
              load=lambda *a:object(),verify=lambda **kw:calls.append(kw) or {"status":"portal-reader-compatible"})
        self.assertEqual(result["status"],"portal-reader-compatible")
        self.assertEqual(calls[0]["vault"],VAULT)
        with self.assertRaises(ValueError):
            host.execute_portal_reader_verify(["verify-portal-readers",VAULT],uid=lambda:1000)
        with self.assertRaises(ValueError):
            host.execute_portal_reader_verify(["verify-portal-readers","wrong"],uid=lambda:0)
        installer=(ROOT/"host/install-identity-staging.sh").read_text()
        for module in ("identity_staging_registered_reader_policy","portal_registered_host_readiness"):
            self.assertIn("scripts/"+module+".py",installer)
            self.assertIn("/usr/local/lib/shadowops/"+module+".py",installer)


if __name__=="__main__":
    unittest.main()
