"""One exact read-only V2 OCI route; existing artifact proof, no live calls."""
import json
from pathlib import Path
import sys
import unittest
from contextlib import redirect_stdout
import io
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_runtime_control_v2_probe as p
import oci_host_probe as hp
import oci_control_plane as cp
from test_oci_host_probe import HostSDK,ENV
from test_chronicles_a1_release_evidence import Reader,RUN,SOURCE,INFRA,ARTIFACT

class ReaderWithListing(Reader):
    def get(self,path):
        if path==p.PREFIX+"/actions/artifacts?name=chronicles-api-staging-"+SOURCE+"&per_page=100":
            return {"artifacts":[self.item],"total_count":1}
        return super().get(path)


class V2ProbeTest(unittest.TestCase):
    def proof(self):
        return p.discover(INFRA,reader=ReaderWithListing(),live_build=lambda:SOURCE,healthy=lambda:True)

    def test_exact_v2_command_and_oci_zero(self):
        proof=self.proof();raw=p.command(proof)
        self.assertLessEqual(len(raw.encode()),4096)
        self.assertIn("['observe-registered','tactics-of-matthias']",raw)
        self.assertIn("['observe-chronicles',str(c['generation'])",raw)
        self.assertNotIn("GH_TOKEN",raw)
        hp.assert_v2_command_safe(raw,proof)
        with self.assertRaises(cp.InventoryError):hp.assert_v2_command_safe(raw+"\necho unsafe",proof)
        x={**p.expected(proof),"policy_sha":"a"*40}
        output=json.dumps(x,separators=(",",":"))
        self.assertLessEqual(len(output.encode()),1024)
        sdk=HostSDK(output=output);out=io.StringIO()
        with redirect_stdout(out):
            hp.execute(sdk,cp.config_from_env(sdk,ENV),probe="runtime-control-v2",v2_proof=proof)
        self.assertIn(p.MARKER,out.getvalue())
        obj=sdk.invocations[0][1]["create_instance_agent_command_details"]
        self.assertEqual(obj.kwargs["content"].kwargs["source"].kwargs["text"],raw)
        for code in (False,None,1):
            with self.assertRaises(cp.InventoryError):
                hp.execute(HostSDK(output=output,code=code),cp.config_from_env(sdk,ENV),
                           probe="runtime-control-v2",v2_proof=proof)

    def test_mismatch_and_old_artifact_fail_closed(self):
        proof=self.proof();x={**p.expected(proof),"policy_sha":"a"*40}
        for change in ({"writes":1},{"policy_digest":"sha256:"+"d"*64},{"policy_sha":"latest"},
                       {"chronicles":{**x["chronicles"],"image_digest":"sha256:"+"d"*64}}):
            with self.assertRaises(ValueError):p.classify(json.dumps({**x,**change}),proof)
        for route in ("/repos/else/actions","/repos/evilsysadmin/shadowops-infra/issues/1","https://external.invalid"):
            with self.assertRaises(p.Blocked):p.Reader().get(route)
        with patch.object(p.Reader,"_read",side_effect=AssertionError):
            with self.assertRaises(p.Blocked):p.Reader().download(False)

if __name__=="__main__":unittest.main()
