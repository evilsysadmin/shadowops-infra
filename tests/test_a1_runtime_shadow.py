import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT / "scripts"))
import a1_runtime_shadow as shadow

SOURCE="c8b826d3bbcfa6cd9edc86f8b7d0e40e5dc3a66d"
INFRA="076c3071ba90aa289a2dee82f4e5d1dc5231d74e"
REQUEST="8132608830"
OBS=f"SHADOWOPS_A1_STAGING_RUNTIME_OBSERVED service=tactics-api source_sha={SOURCE} ready=true image_attestation=not-verified authenticated_gameplay=not-verified host_mutations=none"


class ShadowAdoption(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)
        for path in (shadow.DESIRED,*shadow.CONTRACTS):
            target=self.root/path
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(ROOT/path,target)

    def compare(self,observation=OBS):
        result=shadow.compare(observation,REQUEST,INFRA,root=self.root)
        self.assertFalse(result["mutation_authorized"])
        self.assertEqual(result["writes"],0)
        self.assertEqual(result["publisher"],"legacy-registered-backend")
        self.assertEqual(result["observed_image_attestation"],"not-verified")
        self.assertEqual(result["observed_host_contract"],"not-verified")
        return result

    def test_real_historical_observation_matches_source_not_full_runtime(self):
        result=self.compare()
        self.assertEqual(result["status"],"source-current-shadow")
        self.assertEqual(result["desired_source_sha"],result["observed_source_sha"])
        self.assertEqual(result["catalog_contract_digest"],result["desired_contract_digest"])
        self.assertEqual(result["authenticated_gameplay"],"not-verified")

    def test_report_source_drift_without_mutation(self):
        result=self.compare(OBS.replace(SOURCE,"b"*40))
        self.assertEqual(result["status"],"source-drift")
        self.assertNotEqual(result["observed_source_sha"],result["desired_source_sha"])

    def test_descriptor_drift_keeps_source_match_but_blocks_shadow(self):
        path=self.root/shadow.CONTRACTS[1]
        data=json.loads(path.read_text());data["api_memory_mib"]+=1
        path.write_text(json.dumps(data))
        result=self.compare()
        self.assertEqual(result["status"],"contract-drift")
        self.assertNotEqual(result["catalog_contract_digest"],result["desired_contract_digest"])

    def test_frontend_only_change_does_not_invalidate_backend_shadow(self):
        path=self.root/shadow.CONTRACTS[0]
        data=json.loads(path.read_text());data["release"]["max_zip"]+=1
        path.write_text(json.dumps(data))
        self.assertEqual(self.compare()["status"],"source-current-shadow")

    def test_refuse_mutation_authorization_production_and_unknown_project(self):
        path=self.root/shadow.DESIRED
        data=json.loads(path.read_text())
        for changed in ({**data,"mode":"apply"},{**data,"environment":"production"},
                        {**data,"project":"other-game"},{**data,"mutation_authorized":True},
                        {**data,"image_digest":"latest"}):
            path.write_text(json.dumps(changed))
            with self.assertRaises(shadow.ShadowBlocked):self.compare()

    def test_refuse_malformed_or_other_host_observation(self):
        for bad in (OBS+"\nextra",OBS.replace("ready=true","ready=false"),OBS.replace("tactics-api","other-api"),
                    OBS.replace("image_attestation=not-verified","image_attestation=verified")):
            with self.assertRaises(shadow.ShadowBlocked):self.compare(bad)
        with self.assertRaises(shadow.ShadowBlocked): shadow.compare(OBS,"bad",INFRA,root=self.root)

    def test_cli_fault_output_does_not_expose_input(self):
        p=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/a1_runtime_shadow.py"),"--request-id",REQUEST,"--infra-sha",INFRA],
                         input="not-a-valid-receipt-private-marker",text=True,capture_output=True)
        self.assertEqual(p.returncode,2)
        self.assertNotIn("private-marker",p.stderr+p.stdout)


if __name__=="__main__":unittest.main()
