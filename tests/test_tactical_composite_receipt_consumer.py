import base64
import hashlib
import io
import json
import sys
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import tactical_composite_receipt_consumer as consumer
from project_release_admission import AdmissionError
A="a"*40
I="b"*40
D="sha256:"+"c"*64
WORKER=b"reviewed Worker source"
W=hashlib.sha256(WORKER).hexdigest()
CANONICAL={"deployment_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
           "tag":consumer.composite.composite(A,D,W)}
PROOF={"source_sha":A,"artifact_digest":D,"run_id":34,"artifact_id":56}
RECEIPT={"schema":1,"application":"tactical-shadowops","environment":"staging",
         "source_sha":A,"source_artifact_digest":D,"worker_sha256":W,
         "infra_sha":I,"infra_run_id":12,"infra_run_attempt":1,
         "source_run_id":34,"source_artifact_id":56,"canonical":CANONICAL,
         "authority":"publisher-receipt-not-runtime-attestation"}
STEPS=["Publish reviewed protected candidate","Run python3 scripts/tactical_staging_publish.py smoke-guest",
       'Run python3 scripts/tactical_staging_publish.py release-verify "$SOURCE_SHA"',
       "Record verified publisher composite receipt","Retain publisher composite receipt (advisory only)"]
def archive(value=RECEIPT, name="tactical-composite-receipt.json"):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w") as z:
        z.writestr(name,json.dumps(value))
    return stream.getvalue()
class ReceiptConsumerTests(unittest.TestCase):
    def setUp(self):
        self.raw=archive()
        self.run={"id":12,"run_attempt":1,"path":consumer.WORKFLOW,"head_branch":"main",
                  "event":"push","status":"completed","conclusion":"success",
                  "head_sha":I,"head_repository":{"full_name":consumer.REPO}}
        self.job={"name":"publish","status":"completed","conclusion":"success",
                  "steps":[{"name":name,"status":"completed","conclusion":"success"} for name in STEPS]}
        self.artifact={"name":"tactical-composite-receipt-12-1","id":9,"expired":False,
                       "workflow_run":{"id":12,"head_sha":I,"head_branch":"main"}}
        self.worker={"type":"file","path":"edge/tactical-identity-gate.mjs","encoding":"base64",
                     "size":len(WORKER),"content":base64.b64encode(WORKER).decode()}
        self.rows={}
        self.reader=Mock()
        self.reader.get.side_effect=lambda route:self.rows[route]
        self.download=Mock(side_effect=lambda _:self.raw)
    def validate(self,**kwargs):
        self.artifact.update(size_in_bytes=len(self.raw),digest="sha256:"+hashlib.sha256(self.raw).hexdigest())
        p=consumer.PREFIX
        self.rows={p+"/actions/runs/12/attempts/1":self.run,
                   p+"/actions/runs/12/attempts/1/jobs?per_page=100":{"jobs":[self.job],"total_count":1},
                   p+"/actions/runs/12/artifacts?per_page=100":{"artifacts":[self.artifact],"total_count":1},
                   p+"/contents/edge/tactical-identity-gate.mjs?ref="+I:self.worker}
        return consumer.validate_receipt(self.reader,self.download,**{
            "run_id":12,"attempt":1,"source_proof":PROOF,"canonical":CANONICAL,"trusted_head":I,**kwargs})
    def test_receipt_requires_independent_reviewed_worker_and_provenance(self):
        self.assertEqual(self.validate(),W)
        self.download.assert_called_once_with(9)
    def test_untrusted_or_failed_run_rejected_before_download(self):
        self.run["event"]="pull_request"
        with self.assertRaises(AdmissionError):
            self.validate()
        self.download.assert_not_called()
    def test_skipped_publish_rejected(self):
        self.job["steps"][0]["conclusion"]="skipped"
        with self.assertRaises(AdmissionError):
            self.validate()
        self.download.assert_not_called()
    def test_expired_or_foreign_receipt_rejected(self):
        self.artifact["expired"]=True
        with self.assertRaises(AdmissionError):
            self.validate()
        self.download.assert_not_called()
    def test_changed_worker_or_canonical_rejected(self):
        self.worker["content"]=base64.b64encode(b"x"*len(WORKER)).decode()
        with self.assertRaises(AdmissionError):
            self.validate()
        self.worker["content"]=base64.b64encode(WORKER).decode()
        with self.assertRaises(AdmissionError):
            self.validate(canonical={**CANONICAL,"deployment_id":"bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"})
    def test_tampered_receipt_schema_or_source_rejected(self):
        for value in ({**RECEIPT,"schema":True},{**RECEIPT,"source_artifact_id":99},{**RECEIPT,"extra":"x"}):
            self.raw=archive(value)
            with self.assertRaises(AdmissionError):
                self.validate()
    def test_zip_digest_and_entry_are_strict(self):
        with self.assertRaises(AdmissionError):
            consumer.unpack(self.raw,"sha256:"+"0"*64)
        self.raw=archive(name="../tactical-composite-receipt.json")
        with self.assertRaises(AdmissionError):
            self.validate()
if __name__=="__main__":
    unittest.main()
