import datetime as dt
import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_component_status_probe as probe
import oci_host_probe as host

class StatusTest(unittest.TestCase):
    def setUp(self):
        self.now=dt.datetime(2026,12,28,19,0,tzinfo=dt.timezone.utc)
        self.digest="a"*64
        self.row={"timer_active":True,"receipt":{"schema":1,"environment":"staging","runtime_mutation":False,
            "observed_at":self.now.isoformat(),"components":[{"component":"chronicles-api-wrapper","status":"already-current",
                "payload":"sha256:"+self.digest,"source_sha":"b"*40}]}}
    def output(self):
        return json.dumps({"timer_active":self.row["timer_active"],"receipt_text":json.dumps(self.row["receipt"])})
    def test_exact_fresh_status_and_no_mutation(self):
        verdict,okay=probe.classify(self.output(),self.digest,now=self.now)
        self.assertTrue(okay)
        self.assertIn("status=current",verdict)
        host.assert_command_safe(probe.COMMAND)
        self.assertNotIn("sudo ",probe.COMMAND)
        self.assertNotIn("docker",probe.COMMAND)
    def test_stale_and_wrong_payload_and_timer_fail_closed(self):
        self.assertFalse(probe.classify(self.output(),"c"*64,now=self.now)[1])
        self.assertFalse(probe.classify(self.output(),self.digest,now=self.now+dt.timedelta(hours=1))[1])
        self.row["timer_active"]=False
        self.assertFalse(probe.classify(self.output(),self.digest,now=self.now)[1])
    def test_blocked_and_unknown_records(self):
        self.row["receipt"]["components"]=[{"component":"chronicles-api-wrapper","status":"blocked","reason":"failed-component-generation-held"}]
        verdict,okay=probe.classify(self.output(),self.digest,now=self.now)
        self.assertFalse(okay);self.assertIn("status=blocked",verdict)
        self.row["receipt"]["components"][0]["reason"]="forbidden arbitrary output"
        with self.assertRaises(ValueError):probe.classify(self.output(),self.digest,now=self.now)
        with self.assertRaises(ValueError):probe.classify('{"timer_active":true,"timer_active":false}',self.digest,now=self.now)
