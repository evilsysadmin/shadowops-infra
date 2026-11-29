import importlib.util
import json
from pathlib import Path
import stat
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from radar_atlas_connectivity import connectivity
from radar_atlas_release_pair import RADAR_CONFIG
from radar_atlas_activation import ActivationBlocked
from identity_staging_atlas_transition import STARADVS_CONFIG, AtlasTransitionBlocked

spec=importlib.util.spec_from_file_location("legacy_preflight",Path(__file__).resolve().parents[1]/"host"/"identity-atlas-staging-preflight.py")
preflight=importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)
SHA="a"*40
DIGEST="sha256:"+"b"*64

def release(path=RADAR_CONFIG):
    return {"config":path,"digest":DIGEST,"source_sha":SHA}

def metadata(path):
    if str(path).endswith(".json"):
        return NS(st_mode=stat.S_IFREG|0o400,st_uid=65532,st_nlink=1,st_size=100)
    return NS(st_mode=stat.S_IFDIR|0o755,st_uid=0)

class ConnectivityTests(unittest.TestCase):
    def test_fixed_mount_and_cleanup_for_both_releases(self):
        for path in (RADAR_CONFIG,STARADVS_CONFIG):
            calls=[]
            def runner(args,timeout=120):
                calls.append(args)
                return json.dumps({"org.opencontainers.image.revision":SHA,"org.opencontainers.image.source":"https://github.com/evilsysadmin/shadowops-infra"}) if args[1:3]==["image","inspect"] else ""
            with patch.object(Path,"lstat",metadata):
                self.assertTrue(connectivity(release(path),preflight=preflight,image_admitted=lambda _:True,runner=runner,nonce="c"*24))
            command=next(c for c in calls if c[1]=="run")
            self.assertIn("type=bind,src="+path+",dst=/run/secrets/identity-staging.json,readonly",command)
            self.assertEqual(calls[-1],["docker","network","rm","shadowops-identity-atlas-probe-"+"c"*24])
        with self.assertRaises(preflight.PreflightError):
            preflight.execute(DIGEST,SHA,config_path=RADAR_CONFIG)

    def test_denied_provenance_and_paths_never_invoke_docker(self):
        def deny(*args,**kwargs):
            self.fail("Unexpected Docker operation")
        for path,allowed,error in ((RADAR_CONFIG,False,ActivationBlocked),("/tmp/foreign",True,AtlasTransitionBlocked)):
            with self.assertRaises(error):
                connectivity(release(path),preflight=preflight,image_admitted=lambda _:allowed,runner=deny)
        for attr,value in (("st_mode",stat.S_IFLNK|0o400),("st_mode",stat.S_IFREG|0o644),("st_uid",0),("st_nlink",2),("st_size",0)):
            def bad(path):
                m=metadata(path)
                if str(path)==RADAR_CONFIG:
                    setattr(m,attr,value)
                return m
            with patch.object(Path,"lstat",bad),self.assertRaises(ActivationBlocked):
                connectivity(release(),preflight=preflight,image_admitted=lambda _:True,runner=deny)

    def test_failed_probe_removes_only_temporary_network(self):
        calls=[]
        def runner(args,timeout=120):
            calls.append(args)
            if args[1]=="run":
                raise preflight.PreflightError("fixture failure")
            return json.dumps({"org.opencontainers.image.revision":SHA,"org.opencontainers.image.source":"https://github.com/evilsysadmin/shadowops-infra"}) if args[1:3]==["image","inspect"] else ""
        with patch.object(Path,"lstat",metadata),self.assertRaises(preflight.PreflightError):
            connectivity(release(),preflight=preflight,image_admitted=lambda _:True,runner=runner,nonce="d"*24)
        self.assertEqual(calls[-1],["docker","network","rm","shadowops-identity-atlas-probe-"+"d"*24])

if __name__=="__main__":
    unittest.main()
