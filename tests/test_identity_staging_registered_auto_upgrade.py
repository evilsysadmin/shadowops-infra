import datetime as dt
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import identity_staging_registered_auto_upgrade as u
import staging_dispatch as d

INFRA="a"*40
OLD="b"*40
NEW="c"*40
D1="sha256:"+"1"*64
D2="sha256:"+"2"*64
PAIR=(OLD,D1,NEW,D2)
NOW=dt.datetime.fromisoformat("2026-12-24T00:00:00+00:00")
USER={"id":d.OWNER_ID,"login":d.OWNER,"type":"User"}
MARKER="REGISTERED_AUTO_UPGRADE_OK old_sha="+OLD+" source_sha="+NEW+" digest="+D2

def live(sha):
    return {"service":"shadowops-identity","environment":"staging","source_sha":sha}

class UpgradeWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.env={"GITHUB_REPOSITORY":d.REPO,"GITHUB_REPOSITORY_ID":str(d.REPO_ID),
                  "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch",
                  "GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":INFRA,"GITHUB_ACTOR":"github-actions[bot]",
                  "GITHUB_TRIGGERING_ACTOR":"github-actions[bot]","REQUEST_ID":"456","DISPATCH_ISSUE":"123",
                  "INFRA_SHA":INFRA,"CONFIRM":u.CONFIRM,"OLD_SHA":OLD,"OLD_DIGEST":D1,"NEW_SHA":NEW,"NEW_DIGEST":D2}
        self.issue={"state":"open","number":123,"user":USER,"author_association":"OWNER"}
        self.comment={"id":456,"user":USER,"author_association":"OWNER",
                      "issue_url":f"https://api.github.com/repos/{d.REPO}/issues/123",
                      "created_at":"2026-12-23T23:59:00Z","updated_at":"2026-12-23T23:59:00Z",
                      "body":"/shadowops staging identity-upgrade "+INFRA+" "+" ".join(PAIR)}

    def test_exact_owner_comment_and_old_source(self):
        self.assertEqual(u.admitted(self.env,now=NOW,call=Mock(side_effect=[self.issue,self.comment]),observe=lambda:live(OLD)),("456",INFRA,PAIR))
        with self.assertRaises(u.Blocked):
            u.admitted(self.env,now=NOW,call=Mock(side_effect=[self.issue,self.comment]),observe=lambda:live(NEW))

    def test_rejects_bad_actor_ref_inputs_before_provider_read(self):
        for key,value in (("GITHUB_ACTOR","attacker"),("GITHUB_TRIGGERING_ACTOR","attacker"),
                          ("GITHUB_RUN_ATTEMPT","2"),("GITHUB_REF","refs/heads/feature"),
                          ("INFRA_SHA",NEW),("REQUEST_ID","x;id"),("NEW_DIGEST",D1),("CONFIRM","other")):
            call=Mock()
            with self.assertRaises((u.Blocked,d.Blocked)):
                u.admitted(dict(self.env,**{key:value}),now=NOW,call=call)
            call.assert_not_called()

    def test_rejects_edited_or_unverified_comment(self):
        for key,value in (("updated_at","2026-12-24T00:00:00Z"),("body","withdrawn"),("author_association","COLLABORATOR"),("issue_url","https://invalid")):
            with self.assertRaises(u.Blocked):
                u.admitted(self.env,now=NOW,call=Mock(side_effect=[self.issue,dict(self.comment,**{key:value})]),observe=lambda:live(OLD))

    def test_exact_command_and_receipt(self):
        self.assertEqual(u.command(PAIR),"set -eu\ntest -x "+u.WRAPPER+"\nsudo --non-interactive "+u.WRAPPER+" upgrade "+" ".join(PAIR)+"\n")
        self.assertEqual(u.exact_receipt("SUCCEEDED",SimpleNamespace(text=MARKER+"\n",exit_code=0),PAIR),MARKER)
        for state,text,code in (("SUCCEEDED","",0),("FAILED",MARKER,0),("SUCCEEDED",MARKER,1),("SUCCEEDED",MARKER+"\nextra",0)):
            with self.assertRaises(u.Blocked):
                u.exact_receipt(state,SimpleNamespace(text=text,exit_code=code),PAIR)
        with self.assertRaisesRegex(u.Blocked,"rollback-unverified-stop"):
            u.exact_receipt("FAILED",SimpleNamespace(text="REGISTERED_AUTO_UPGRADE_BLOCKED reason=rollback-unverified-stop",exit_code=1),PAIR)
        with self.assertRaisesRegex(u.Blocked,"active-mount-unverified"):
            u.exact_receipt("FAILED",SimpleNamespace(text="REGISTERED_AUTO_UPGRADE_BLOCKED reason=active-mount-unverified",exit_code=1),PAIR)

    def test_oci_exact_host_and_one_submission(self):
        client=Mock()
        client.create_instance_agent_command.return_value=SimpleNamespace(data=SimpleNamespace(id="synthetic-command"))
        client.get_instance_agent_command_execution.return_value=SimpleNamespace(data=SimpleNamespace(lifecycle_state="SUCCEEDED",content=SimpleNamespace(text=MARKER,exit_code=0)))
        model=lambda **kw:SimpleNamespace(**kw)
        models=SimpleNamespace(**{key:model for key in ["CreateInstanceAgentCommandDetails","InstanceAgentCommandTarget","InstanceAgentCommandContent","InstanceAgentCommandSourceViaTextDetails","InstanceAgentCommandOutputViaTextDetails"]})
        sdk=SimpleNamespace(compute_instance_agent=SimpleNamespace(models=models,ComputeInstanceAgentClient=lambda _:client),
                            retry=SimpleNamespace(NoneRetryStrategy=lambda:"no-retry"))
        with patch.object(u,"verified_run_command_host",return_value=("adopted-compartment","adopted-host")):
            self.assertEqual(u.run_once(sdk,{"region":u.DEFAULT_REGION},"456",PAIR),MARKER)
            self.assertEqual(client.create_instance_agent_command.call_count,1)
            call=client.create_instance_agent_command.call_args.kwargs
            self.assertEqual(call["retry_strategy"],"no-retry")
            self.assertEqual(call["create_instance_agent_command_details"].target.instance_id,"adopted-host")
            self.assertEqual(call["create_instance_agent_command_details"].content.source.text,u.command(PAIR))
            client.create_instance_agent_command.side_effect=TimeoutError()
            with self.assertRaises(TimeoutError):u.run_once(sdk,{"region":u.DEFAULT_REGION},"456",PAIR)
            self.assertEqual(client.create_instance_agent_command.call_count,2)

    def test_oci_receipt_not_live_success_without_https(self):
        admit=lambda _:("456",INFRA,PAIR)
        run=Mock(return_value=MARKER)
        with patch.object(u,"config_from_env",return_value={"region":u.DEFAULT_REGION}):
            with self.assertRaises(u.Blocked):u.operate(self.env,admit=admit,run=run,observe=lambda:live(OLD),sdk=object())
            self.assertEqual(run.call_count,1)
            result=u.operate(self.env,admit=admit,run=run,observe=lambda:live(NEW),sdk=object())
            self.assertIn("request_id=456",result)
            self.assertIn("source_sha="+NEW,result)

    def test_workflow_uses_staging_exact_actor_and_shared_host_lock(self):
        y=(Path(__file__).resolve().parents[1]/".github/workflows/identity-staging-registered-upgrade.yml").read_text()
        for value in ("environment: staging","shadowops-oci-host-operations","cancel-in-progress: false",
                      "github.actor == 'github-actions[bot]'","inputs.infra_sha == github.sha",
                      "github.run_attempt == '1'","issues: read"):
            self.assertIn(value,y)
        self.assertNotIn("actions: write",y)
        self.assertNotIn("environment: production",y)

if __name__=="__main__":unittest.main()
