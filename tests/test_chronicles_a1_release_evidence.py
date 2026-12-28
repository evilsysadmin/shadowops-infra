"""Existing generation.txt, exact producer attempt, no new live mutation."""
import base64
import copy
import hashlib
import io
from pathlib import Path
import sys
import unittest
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import chronicles_a1_release_evidence as e
import a1_release_gate as gate
import chronicles_staging_receipt as staging

RUN=12345678;ATTEMPT=2;ARTIFACT=123;SOURCE="a"*40;INFRA="b"*40
IMAGE="sha256:"+"c"*64;WRAPPER=b"public wrapper bytes"
CONTRACT="sha256:"+hashlib.sha256(WRAPPER).hexdigest()
REPO={"full_name":staging.INFRA,"id":e.REPO_ID}
T="2026-12-28T18:44:53Z"


class Reader:
    def __init__(self):
        self.run={"id":RUN,"run_attempt":ATTEMPT,"workflow_id":e.WORKFLOW_ID,"status":"completed",
                  "conclusion":"success","path":staging.API_WORKFLOW,"event":"push",
                  "head_sha":INFRA,"head_branch":"main","repository":REPO,"head_repository":REPO,
                  "run_started_at":T}
        self.job={"name":"Run the admitted API on the A1 via its root wrapper ()",
                  "run_id":RUN,"run_attempt":ATTEMPT,"head_sha":INFRA,"status":"completed",
                  "conclusion":"success","steps":[{"name":n,"status":"completed","conclusion":"success",
                                                  "started_at":T,"completed_at":T} for n in e.STEPS]}
        out=io.BytesIO()
        with zipfile.ZipFile(out,"w") as archive:archive.writestr("generation.txt",SOURCE+"\n"+IMAGE+"\n")
        self.raw=out.getvalue()
        self.item={"name":"chronicles-api-staging-"+SOURCE,"id":ARTIFACT,"expired":False,
                   "size_in_bytes":len(self.raw),"digest":"sha256:"+hashlib.sha256(self.raw).hexdigest(),
                   "created_at":T,"workflow_run":{"id":RUN,"head_sha":INFRA,"head_branch":"main",
                                                  "head_repository_id":e.REPO_ID,"repository_id":e.REPO_ID}}
        self.wrapper={"path":"host/chronicles-api-deploy.py","type":"file","encoding":"base64",
                      "size":len(WRAPPER),"content":base64.b64encode(WRAPPER).decode()}
        self.head=INFRA
        self.calls=[]
    def get(self,path):
        self.calls.append(path)
        root=e.PREFIX+f"/actions/runs/{RUN}"
        data={root:self.run,root+f"/attempts/{ATTEMPT}/jobs?per_page=100":{"jobs":[self.job],"total_count":1},
              root+"/artifacts?per_page=100":{"artifacts":[self.item],"total_count":1},
              e.PREFIX+"/contents/host/chronicles-api-deploy.py?ref="+INFRA:self.wrapper,
              e.PREFIX+"/commits/main":{"sha":self.head}}
        return copy.deepcopy(data[path])
    def download(self,artifact_id):
        if artifact_id!=ARTIFACT:raise AssertionError
        return self.raw


def invoke(reader,**kwargs):
    return e.read(reader,run_id=RUN,attempt=ATTEMPT,artifact_id=ARTIFACT,source=SOURCE,trusted_head=INFRA,
                  live_build=kwargs.get("live_build",lambda:SOURCE),healthy=kwargs.get("healthy",lambda:True))


class EvidenceTest(unittest.TestCase):
    def test_exact_existing_receipt_and_attempt(self):
        r=Reader();result=invoke(r)
        self.assertEqual(result["release"],{"generation":e.generation(RUN,ATTEMPT),
            "source_sha":SOURCE,"image_digest":IMAGE,"contract_digest":CONTRACT})
        self.assertIs(result["mutation_authorized"],False)
        self.assertIs(result["rollback_verified"],False)
        self.assertEqual(r.calls.count(e.PREFIX+f"/actions/runs/{RUN}"),2)

    def test_wrong_attempt_workflow_job_and_old_artifact_block(self):
        for change in (lambda r:r.run.update(run_attempt=1),
                       lambda r:r.run.update(workflow_id=111),
                       lambda r:r.job.update(run_attempt=1),
                       lambda r:r.job.update(name="Run the admitted API on the A1 via its root wrapper (production)"),
                       lambda r:r.job["steps"][3].update(conclusion="skipped"),
                       lambda r:r.item.update(created_at="2026-12-28T18:44:52Z"),
                       lambda r:r.item["workflow_run"].update(head_sha="d"*40),
                       lambda r:r.item.update(expired=True),
                       lambda r:r.wrapper.update(type="symlink"),
                       lambda r:setattr(r,"raw",r.raw+b"x")):
            r=Reader();change(r)
            with self.subTest(change=change),self.assertRaises(staging.ReceiptError):invoke(r)

    def test_before_after_public_build_and_exact_runtime(self):
        with self.assertRaises(staging.ReceiptError):invoke(Reader(),live_build=iter([SOURCE,"d"*40]).__next__)
        with self.assertRaises(staging.ReceiptError):invoke(Reader(),healthy=lambda:False)
        candidate={"generation":e.generation(RUN,ATTEMPT),"source_sha":SOURCE,
                   "image_digest":IMAGE,"contract_digest":CONTRACT}
        predecessor={**candidate,"generation":candidate["generation"]-1,"source_sha":"d"*40}
        tx=gate.transaction("chronicles-api",candidate,predecessor)
        def verify(observer):
            return e.candidate_receipt(tx,Reader(),run_id=RUN,attempt=ATTEMPT,artifact_id=ARTIFACT,
                                      trusted_head=INFRA,live_build=lambda:SOURCE,healthy=lambda:True,
                                      observe_runtime=observer)
        self.assertEqual(verify(lambda _:candidate),gate.expected_receipt(tx,"committed"))
        with self.assertRaises(staging.ReceiptError):verify(lambda _:predecessor)
        seen=iter([candidate,predecessor])
        with self.assertRaises(staging.ReceiptError):verify(lambda _:next(seen))
        bad=gate.transaction("chronicles-api",{**candidate,"generation":e.generation(RUN,1)},
                             {**predecessor,"generation":e.generation(RUN,1)-1})
        with self.assertRaises(staging.ReceiptError):
            e.candidate_receipt(bad,Reader(),run_id=RUN,attempt=ATTEMPT,artifact_id=ARTIFACT,trusted_head=INFRA,
                                live_build=lambda:SOURCE,healthy=lambda:True,observe_runtime=lambda _:candidate)

if __name__=="__main__":unittest.main()
