"""Offline protected update sequencing. No real network or credentials."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from test_project_private_r2_worker import PROJECT, SHA, candidate
from test_project_private_r2_first_publish import snapshot, ACCOUNT, TARGET, OWNED
import project_private_r2_update as update

PRIOR = "b"*40
PRIOR_TAG = "shadowops-private-r2-v1:" + "c"*64
PRIOR_ID = "00000000-0000-0000-0000-000000000001"
NEW_ID = "00000000-0000-0000-0000-000000000002"


class UpdateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.candidate, self.manifest = candidate(self.directory)
        self.edge = self.directory / "edge"
        origin = self.manifest["sourceArtifact"]
        self.receipt = {"source_sha": SHA,"artifact_id":origin["artifactId"],"artifact_digest":origin["digest"],
                        "artifact_name":origin["name"],"run_id":origin["runId"]}
        self.env = {"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REPOSITORY":update.first.evidence.REPO,
                    "GITHUB_REF":"refs/heads/main","GITHUB_ACTOR":"evilsysadmin","GITHUB_RUN_ATTEMPT":"1",
                    "PRIVATE_R2_UPDATE_CONFIRM":update.CONFIRM,"REGISTERED_PAGES_APPLY_ENABLED":"enabled",
                    "GITHUB_SHA":"d"*40,"REVIEWED_INFRA_SHA":"d"*40,"PROJECT":PROJECT,"SOURCE_SHA":SHA,
                    "PREVIOUS_SHA":PRIOR,"CLOUDFLARE_INVENTORY_READ_TOKEN":"read","PAGES_DEPLOY_TOKEN":"deploy",
                    "PAGES_PROVISION_TOKEN":"provision","CLOUDFLARE_ACCOUNT_ID":ACCOUNT}
        self.client=Mock(account=ACCOUNT)
        self.bucket=Mock(account=ACCOUNT,bucket=self.manifest["bucket"])
        self.ready=Mock();self.fence=Mock();self.store=Mock();self.retire=Mock(return_value=[])
        self.observe=Mock(return_value=True)
        self.prior=snapshot(PRIOR,PRIOR_TAG)
        self.actual=(self.prior,(PRIOR,PRIOR_ID),PRIOR_TAG)
        self.snapshot=Mock(side_effect=lambda *a,**k:self.actual)
        self.prepare=Mock(return_value=(self.manifest,self.receipt))
        self.upload=Mock(side_effect=self.published)
        self.addCleanup(patch.stopall)
        self.verify=patch.object(update.first,"verify_objects").start()
        patch.object(update.objects,"require_private").start()

    def published(self,plan,env):
        self.actual=(snapshot(SHA,plan["tag"],True),(SHA,NEW_ID),plan["tag"])

    def run_update(self):
        return update.update(PROJECT,PRIOR,SHA,self.candidate,self.edge,client=self.client,bucket=self.bucket,
            s3=Mock(),fence=self.fence,env=self.env,ready=self.ready,observe=self.observe,
            prepare=self.prepare,upload=self.upload,store_objects=self.store,sleep=Mock(),snapshot=self.snapshot,retire=self.retire)

    def test_exact_forward_release_create_only_then_worker_once(self):
        result=self.run_update()
        self.assertEqual(result["source_sha"],SHA)
        self.assertEqual(result["previous_deployment_id"],PRIOR_ID)
        self.assertEqual(result["deployment_id"],NEW_ID)
        self.assertEqual(result["authenticated_gameplay"],"not-verified")
        self.store.assert_called_once();self.verify.assert_called_once();self.upload.assert_called_once()
        self.assertEqual(self.observe.call_count,2)

    def test_wrong_previous_or_unprotected_shell_refuses_all_writes(self):
        self.actual=(self.prior,("f"*40,PRIOR_ID),PRIOR_TAG)
        with self.assertRaises(update.Blocked):self.run_update()
        self.actual=(self.prior,(PRIOR,PRIOR_ID),PRIOR_TAG)
        self.observe.return_value=False
        with self.assertRaises(update.Blocked):self.run_update()
        self.store.assert_not_called();self.upload.assert_not_called()

    def test_drift_after_objects_refuses_worker_upload(self):
        self.store.side_effect=lambda *a,**k:setattr(self,"actual",(self.prior,(PRIOR,NEW_ID),PRIOR_TAG))
        with self.assertRaises(update.pages.InventoryError):self.run_update()
        self.store.assert_called_once();self.upload.assert_not_called()

    def test_failed_postflight_does_not_repeat_mutations(self):
        self.observe.side_effect=[True]+[False]*10
        with self.assertRaises(update.Blocked):self.run_update()
        self.store.assert_called_once();self.upload.assert_called_once()

    def test_retention_runs_on_the_live_source_and_can_stop_the_upload(self):
        self.run_update()
        self.assertEqual(self.retire.call_args.args[4],PRIOR)
        self.retire.side_effect=update.retention.RetentionError("no")
        self.actual=(self.prior,(PRIOR,PRIOR_ID),PRIOR_TAG)
        self.store.reset_mock();self.upload.reset_mock()
        self.edge=self.directory/"second-edge"
        with self.assertRaises(update.retention.RetentionError):self.run_update()
        self.store.assert_not_called();self.upload.assert_not_called()

    def test_ancestry_strict_and_two_way(self):
        reader=Mock()
        policy=Mock(repository="evilsysadmin/shadowops-black-protocol")
        good=dict(status="ahead",ahead_by=2,behind_by=0,base_commit={"sha":PRIOR},merge_base_commit={"sha":PRIOR})
        reader.get.return_value=good
        update.require_forward(reader,policy,PRIOR,SHA)
        for data in (dict(good,status="diverged"),dict(good,behind_by=1),dict(good,merge_base_commit={"sha":SHA})):
            reader.get.return_value=data
            with self.assertRaises(update.Blocked):update.require_forward(reader,policy,PRIOR,SHA)

    def test_snapshot_allows_only_the_expected_latest_while_canonical_converges(self):
        new_tag="shadowops-private-r2-v1:"+"e"*64
        previous=snapshot(PRIOR,PRIOR_TAG)
        previous["latest_deployment"]=snapshot(SHA,new_tag,True)["canonical_deployment"]
        with patch.object(update.pages,"_inspect",return_value=(OWNED,previous)), \
             patch.object(update.holding,"inventory",return_value=(TARGET,previous)):
            with self.assertRaises(update.Blocked):
                update.protected_snapshot(PROJECT,self.client)
            observed=update.protected_snapshot(PROJECT,self.client,expected_latest=(SHA,new_tag))
            self.assertEqual(observed[1],(PRIOR,PRIOR_ID))
            with self.assertRaises(update.Blocked):
                update.protected_snapshot(PROJECT,self.client,expected_latest=(SHA,PRIOR_TAG))

    def test_reject_context_rerun_or_same_source(self):
        for key,bad in (("GITHUB_RUN_ATTEMPT","2"),("PREVIOUS_SHA",SHA),("GITHUB_REF","refs/heads/other"),
                        ("PROJECT","pawn-action"),("PAGES_DEPLOY_TOKEN","read")):
            with self.assertRaises(update.Blocked):update.require_context({**self.env,key:bad})

    def test_unnamed_previous_is_read_from_live_and_never_goes_back(self):
        policy=Mock(repository="evilsysadmin/shadowops-black-protocol")
        env={**self.env,"PREVIOUS_SHA":""}
        reader=Mock()
        def resolve(live):
            return update.resolve_previous(env,policy,reader=reader,live_sha=lambda:live)
        self.assertEqual(resolve(SHA)[1],"already-live")
        reader.get.return_value=dict(status="ahead",behind_by=0)
        self.assertEqual(resolve(PRIOR)[1],"superseded")
        self.assertIn(f"compare/{SHA}...{PRIOR}",reader.get.call_args.args[0])
        for status in ("behind","diverged"):
            reader.get.return_value=dict(status=status,behind_by=1)
            resolved,reason=resolve(PRIOR)
            self.assertIsNone(reason);self.assertEqual(resolved["PREVIOUS_SHA"],PRIOR)
        with self.assertRaises(update.Blocked):resolve("not-a-sha")
        with self.assertRaises(update.Blocked):
            update.resolve_previous({**env,"GITHUB_ACTOR":"someone"},policy,reader=reader,live_sha=lambda:PRIOR)

    def test_tactics_reuses_update_without_retiring_or_relaxing_relay(self):
        import hashlib,zipfile
        project=update.tactics.PROJECT
        path=self.directory/"vite.zip"
        files={"index.html":b'<html><head><script type="module" src="/assets/app-abcdefgh.js"></script></head><body></body></html>',
               "assets/app-abcdefgh.js":b"export const fixture=1;"}
        with zipfile.ZipFile(path,"w") as archive:
            for name,data in files.items():archive.writestr(name,data)
        origin={"runId":5,"artifactId":7,"digest":"sha256:"+hashlib.sha256(path.read_bytes()).hexdigest(),"name":"tactics-staging-"+SHA}
        candidate=self.directory/"vite"
        manifest=update.package.prepare(project,path,SHA,origin,candidate)
        receipt={"source_sha":SHA,"artifact_id":7,"artifact_digest":origin["digest"],"artifact_name":origin["name"],"run_id":5}
        def tactics_snapshot(sha,tag,new=False):
            import json
            return json.loads(json.dumps(snapshot(sha,tag,new)).replace(TARGET,"tactics-staging"))
        self.actual=(tactics_snapshot(PRIOR,PRIOR_TAG),(PRIOR,PRIOR_ID),PRIOR_TAG)
        self.upload.side_effect=lambda plan,env:setattr(self,"actual",(tactics_snapshot(SHA,plan["tag"],True),(SHA,NEW_ID),plan["tag"]))
        env={**self.env,"PROJECT":project,"GITHUB_ACTOR":"github-actions[bot]","GITHUB_TRIGGERING_ACTOR":"github-actions[bot]",
             "INFRA_SHA":self.env["GITHUB_SHA"]}
        self.bucket.bucket=manifest["bucket"]
        guest=Mock(return_value=True);backend=Mock(return_value=True)
        def run():
            return update.update(project,PRIOR,SHA,candidate,self.edge,client=self.client,bucket=self.bucket,
                s3=Mock(),fence=self.fence,env=env,ready=self.ready,observe=self.observe,
                prepare=Mock(return_value=(manifest,receipt)),upload=self.upload,store_objects=self.store,
                sleep=Mock(),snapshot=self.snapshot,retire=self.retire,guest_api=guest,backend_probe=backend)
        guest.return_value=False
        with self.assertRaises(update.Blocked):run()
        self.store.assert_not_called();self.upload.assert_not_called()
        guest.return_value=True;guest.reset_mock();backend.reset_mock()
        result=run()
        self.assertEqual(result["source_sha"],SHA)
        self.assertEqual(result["authenticated_gameplay"],"not-verified")
        self.retire.assert_not_called();self.store.assert_called_once();self.upload.assert_called_once()
        self.assertEqual(guest.call_count,2);self.assertEqual(backend.call_count,2)
        for bad in ({"GITHUB_ACTOR":"evilsysadmin"},{"INFRA_SHA":"f"*40},{"PREVIOUS_SHA":""}):
            with self.assertRaises(update.Blocked):update.require_context({**env,**bad})

    def test_named_previous_is_left_alone(self):
        live=Mock()
        self.assertEqual(update.resolve_previous(self.env,Mock(),reader=Mock(),live_sha=live),(self.env,None))
        live.assert_not_called()

if __name__=="__main__":unittest.main()
