import datetime as dt
import json
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_release_dispatch as p
import a1_registered_auth_evidence as auth
import staging_dispatch as dispatch

INFRA="a"*40
NOW=dt.datetime(2026,12,29,7,0,tzinfo=dt.timezone.utc)
def content(text,exit_code=0):return SimpleNamespace(text=text,exit_code=exit_code)


class Dispatch(unittest.TestCase):
    def test_strict_host_command_no_shell_or_arbitrary_path(self):
        for command in ("status","plan registered-tactics","apply registered-tactical "+"a"*900,
                        "challenge registered-tactical committed "+"b"*40+" "+"b"*40,
                        "settle registered-tactics committed","rollback registered-tactical"):
            args=p.parse(command)
            script=p.host_command(args,"c"*64)
            self.assertLessEqual(len(script),4096)
            self.assertIn("sudo --non-interactive "+p.WRAPPER+" "+command,script)
            self.assertIn("sha256sum --check --status",script)
        for command in ("bash -c id","status extra","plan registered-tactics /tmp/x","apply registered-tactical $(id)",
                        "apply registered-tactical "+"a"*951,"rollback production","settle registered-tactical candidate-failed",
                        "challenge registered-tactical committed "+"a"*40+" "+"b"*40,
                        "plan  registered-tactics","plan registered-tactics\n"):
            with self.assertRaises(p.Blocked):p.parse(command)

    def test_root_policy_commands_are_separate_and_receipts_bound(self):
        old="b"*64;new="c"*64
        for command in (f"root-policy status {new}",f"root-policy recover {new}",f"root-policy apply {INFRA} {old} {new}"):
            args=p.parse(command)
            script=p.host_command(args,"d"*64)
            self.assertIn("sudo --non-interactive "+p.ROOT_POLICY_WRAPPER+" "+command.removeprefix("root-policy "),script)
        for command in ("root-policy shell /bin/sh",f"root-policy recover {new} --force",f"root-policy apply {INFRA} {new} {new}"):
            with self.assertRaises(p.Blocked):p.parse(command)
        row={"status":"committed","installed_manifest_sha256":new}
        self.assertEqual(p.receipt("SUCCEEDED",content("REGISTERED_ROOT_POLICY "+json.dumps(row)),INFRA,p.parse(f"root-policy apply {INFRA} {old} {new}")),row)
        with self.assertRaises(p.Blocked):p.receipt("SUCCEEDED",content("REGISTERED_ROOT_POLICY "+json.dumps(dict(row,installed_manifest_sha256=old))),INFRA,p.parse(f"root-policy apply {INFRA} {old} {new}"))

    def test_owner_request_current_main_only(self):
        owner={"id":dispatch.OWNER_ID,"login":dispatch.OWNER,"type":"User"}
        date="2026-12-29T06:59:30Z"
        env={"GITHUB_REPOSITORY":dispatch.REPO,"GITHUB_REPOSITORY_ID":str(dispatch.REPO_ID),
             "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_SHA":INFRA,"GITHUB_ACTOR":"github-actions[bot]","GITHUB_TRIGGERING_ACTOR":"github-actions[bot]",
             "DISPATCH_ISSUE":"123","REQUEST_ID":"456","INFRA_SHA":INFRA,"REGISTERED_OPERATION":"status",
             "GITHUB_WORKFLOW_REF":p.DIRECT_WORKFLOW_REF}
        issue={"number":123,"state":"open","author_association":"OWNER","user":owner}
        comment={"id":456,"author_association":"OWNER","user":owner,"created_at":date,"updated_at":date,
                 "issue_url":f"https://api.github.com/repos/{dispatch.REPO}/issues/123",
                 "body":f"/shadowops staging a1-registered-release {INFRA} status"}
        def verify(c=comment,main=INFRA):
            return p.admit(env,now=NOW,call=Mock(side_effect=[issue,c,{"object":{"sha":main}}]))
        self.assertEqual(verify(),("456",INFRA,["status"]))
        with self.assertRaises(p.Blocked):verify(c=dict(comment,updated_at="2026-12-29T07:00:00Z"))
        with self.assertRaises(p.Blocked):verify(c=dict(comment,body=comment["body"]+" extra"))
        with self.assertRaises(p.Blocked):verify(main="b"*40)

    def test_train_caller_and_exact_descriptor_authorize_only_status_plan(self):
        owner={"id":dispatch.OWNER_ID,"login":dispatch.OWNER,"type":"User"}
        date="2026-12-29T06:59:30Z"
        front="b"*40
        tx=json.loads((p.DESCRIPTORS/"registered-tactical.json").read_bytes())["transaction"]["id"]
        env={"GITHUB_REPOSITORY":dispatch.REPO,"GITHUB_REPOSITORY_ID":str(dispatch.REPO_ID),
             "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_SHA":INFRA,"GITHUB_ACTOR":"github-actions[bot]","GITHUB_TRIGGERING_ACTOR":"github-actions[bot]",
             "DISPATCH_ISSUE":"123","REQUEST_ID":"456","INFRA_SHA":INFRA,"REGISTERED_OPERATION":"status",
             "GITHUB_WORKFLOW_REF":p.TRAIN_WORKFLOW_REF,"TRAIN_MODE":"inspect","TRAIN_TRANSACTION":tx,"TRAIN_FRONTEND_SHA":front}
        issue={"number":123,"state":"open","author_association":"OWNER","user":owner}
        comment={"id":456,"author_association":"OWNER","user":owner,"created_at":date,"updated_at":date,
                 "issue_url":f"https://api.github.com/repos/{dispatch.REPO}/issues/123",
                 "body":f"/shadowops staging a1-registered-train inspect {INFRA} registered-tactical {tx} {front}"}
        def verify(e=env,c=comment,live=front,main=INFRA):
            # Rejected/malformed descendant cases never perform network I/O in tests.
            with patch("a1_registered_release_adapter.tactical_backend_equivalent", return_value=False):
                return p.admit(e,now=NOW,call=Mock(side_effect=[issue,c,{"object":{"sha":live}},{"object":{"sha":main}}]))
        self.assertEqual(verify(),("456",INFRA,["status"]))
        self.assertEqual(verify(dict(env,REGISTERED_OPERATION="plan registered-tactical")),("456",INFRA,["plan","registered-tactical"]))
        # Exact owner anchor B, protected compatible witness C, newer gameplay D.
        selected="c"*40;latest="d"*40
        with patch("a1_registered_release_adapter.tactical_backend_equivalent", return_value=True) as proof:
            self.assertEqual(p.admit(dict(env,TRAIN_FRONTEND_SHA=selected), now=NOW,
                call=Mock(side_effect=[issue,comment,{"object":{"sha":latest}},{"object":{"sha":INFRA}}])),
                ("456",INFRA,["status"]))
            self.assertEqual([(call.args[1],call.args[2]) for call in proof.call_args_list],[(front,selected),(selected,latest)])
        for denied in ([False], [True,False]):
            with patch("a1_registered_release_adapter.tactical_backend_equivalent", side_effect=denied):
                with self.assertRaises(p.Blocked):
                    p.admit(dict(env,TRAIN_FRONTEND_SHA=selected), now=NOW,
                        call=Mock(side_effect=[issue,comment,{"object":{"sha":latest}},{"object":{"sha":INFRA}}]))
        for bad in (dict(env,REGISTERED_OPERATION="apply registered-tactical abc"),
                    dict(env,REGISTERED_OPERATION="settle registered-tactical committed"),
                    dict(env,REGISTERED_OPERATION="rollback registered-tactical"),
                    dict(env,REGISTERED_OPERATION="plan registered-tactics"),
                    dict(env,REGISTERED_OPERATION="root-policy status "+"a"*64),
                    dict(env,GITHUB_WORKFLOW_REF=p.DIRECT_WORKFLOW_REF),dict(env,TRAIN_TRANSACTION="c"*64),
                    dict(env,TRAIN_FRONTEND_SHA="c"*40),dict(env,TRAIN_TRANSACTION="",TRAIN_FRONTEND_SHA="")):
            with self.assertRaises(p.Blocked):verify(bad)
        with self.assertRaises(p.Blocked):verify(live="c"*40)
        with self.assertRaises(p.Blocked):verify(main="c"*40)
        bad_tx="c"*64
        with self.assertRaises(p.Blocked):verify(dict(env,TRAIN_TRANSACTION=bad_tx),dict(comment,body=comment["body"].replace(tx,bad_tx)))

    def test_train_public_outputs_are_finite_and_nonmutating(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            out=Path(folder)/"output"
            env={"TRAIN_MODE":"inspect","TRAIN_TRANSACTION":"a"*64,"TRAIN_FRONTEND_SHA":"b"*40,"GITHUB_OUTPUT":str(out)}
            p.train_outputs({"active":None,"terminal":{"registered-tactical":"committed"},"writes":0},["status"],env)
            p.train_outputs({"phase":"already-committed","writes":0,"deployment_authorized":False},["plan","registered-tactical"],env)
            self.assertEqual(out.read_text(),"phase=idle\noutcome=committed\nactive_lane=none\nready=false\ntoken=\nwrites=0\nphase=already-committed\noutcome=none\nactive_lane=none\nready=false\ntoken=\nwrites=0\n")
            for bad in ("arbitrary","already-committed\nprivate"):
                with self.assertRaises(p.Blocked):p.train_outputs({"phase":bad,"writes":0,"deployment_authorized":False},["plan","registered-tactical"],env)
            with self.assertRaises(p.Blocked):p.train_outputs({"writes":0},["apply","registered-tactical","token"],env)

    def test_release_train_authorizes_only_exact_transaction_and_fresh_stage_tokens(self):
        from a1_registered_budget_publish import encode
        from a1_registered_auth_publish import admitted as admit_auth
        from a1_registered_budget_publish import admitted as admit_budget
        owner={"id":dispatch.OWNER_ID,"login":dispatch.OWNER,"type":"User"}
        created="2026-12-29T06:59:30Z";front="b"*40
        tx=json.loads((p.DESCRIPTORS/"registered-tactical.json").read_bytes())["transaction"]
        env={"GITHUB_REPOSITORY":dispatch.REPO,"GITHUB_REPOSITORY_ID":str(dispatch.REPO_ID),
             "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_SHA":INFRA,"GITHUB_ACTOR":"github-actions[bot]","GITHUB_TRIGGERING_ACTOR":"github-actions[bot]",
             "DISPATCH_ISSUE":"123","REQUEST_ID":"456","INFRA_SHA":INFRA,"REGISTERED_OPERATION":"status",
             "GITHUB_WORKFLOW_REF":p.TRAIN_WORKFLOW_REF,"TRAIN_MODE":"release","TRAIN_TRANSACTION":tx["id"],"TRAIN_FRONTEND_SHA":front}
        issue={"number":123,"state":"open","author_association":"OWNER","user":owner}
        comment={"id":456,"author_association":"OWNER","user":owner,"created_at":created,"updated_at":created,
                 "issue_url":f"https://api.github.com/repos/{dispatch.REPO}/issues/123",
                 "body":f"/shadowops staging a1-registered-train release {INFRA} registered-tactical {tx['id']} {front}"}
        def call(c=comment):
            return Mock(side_effect=[issue,c,{"object":{"sha":front}},{"object":{"sha":INFRA}}])
        def verify(operation,token=""):
            return p.admit(dict(env,REGISTERED_OPERATION=operation,TRAIN_AUTH_CHALLENGE=token),now=NOW,call=call())
        def challenge(phase,**changes):
            row={"schema":1,"environment":"staging","lane":tx["lane"],"transaction":tx["id"],"phase":phase,
                 "release":auth.public_release(auth.expected_release(tx,phase)),"frontend_sha":front,"frontend_release":front,
                 "infra_sha":INFRA,"nonce":"f"*64,"issued_at":auth.iso(NOW), "expires_at":auth.iso(NOW+auth.TTL)}
            return auth.token(dict(row,**changes))
        pre=challenge("predecessor-verified");post=challenge("committed");back=challenge("rolled-back")
        budget_row={"schema":2,"environment":"staging","lane":tx["lane"],"transaction":tx["id"],"infra_sha":INFRA,
            "bucket":"shadowops-staging-registered-backups","issued_at":auth.iso(NOW),"expires_at":auth.iso(NOW+auth.TTL),
            "month":"2026-12","storage_bound":"under-1GiB","reported_request_bound":25000,
            "max_new_bytes":24*1024*1024,"max_bucket_bytes":256*1024*1024,"owner_scope_verified":True,
            "free_tier_no_upgrade":True,"reported_window_end":"2026-12-29T00:00:00Z"}
        budget_token=encode(budget_row)
        self.assertEqual(verify("challenge registered-tactical predecessor-verified "+front+" "+front)[2][0],"challenge")
        self.assertEqual(verify("apply registered-tactical "+budget_token,pre)[2][0],"apply")
        self.assertEqual(verify("settle registered-tactical committed",post)[2][0],"settle")
        self.assertEqual(verify("rollback registered-tactical")[2],["rollback","registered-tactical"])
        self.assertEqual(verify("challenge registered-tactical rolled-back "+front+" "+front)[2][0],"challenge")
        self.assertEqual(verify("settle registered-tactical rolled-back",back)[2],["settle","registered-tactical","rolled-back"])
        self.assertEqual(admit_auth(dict(env,AUTH_CHALLENGE=back),call=call(),now=NOW)["phase"],"rolled-back")
        for operation,token in (("apply registered-tactical "+budget_token,post),
                                ("settle registered-tactical committed",pre),
                                ("settle registered-tactical rolled-back",post),
                                ("apply registered-tactical "+encode(dict(budget_row,transaction="c"*64)),pre),
                                ("rollback registered-tactical",post),
                                ("root-policy status "+"a"*64,""),
                                ("settle registered-tactical committed",back),
                                ("rollback registered-tactics",""),
                                ("challenge registered-tactical rolled-back "+front+" "+front,back)):
            with self.assertRaises(ValueError):verify(operation,token)
        self.assertEqual(admit_auth(dict(env,AUTH_CHALLENGE=pre),call=call(),now=NOW)["transaction"],tx["id"])
        self.assertEqual(admit_auth(dict(env,AUTH_CHALLENGE=post),call=call(),now=NOW)["phase"],"committed")
        with self.assertRaises(ValueError):admit_auth(dict(env,AUTH_CHALLENGE=challenge("committed",transaction="d"*64)),call=call(),now=NOW)
        self.assertEqual(admit_budget(dict(env,LANE=tx["lane"],TRANSACTION=tx["id"]),call=call(),now=NOW),(INFRA,tx["lane"],tx["id"]))
        with self.assertRaises(ValueError):admit_budget(dict(env,LANE=tx["lane"],TRANSACTION="d"*64),call=call(),now=NOW)

    def test_train_links_status_plan_signed_stages_with_recovery_not_replay(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/a1-registered-release-train.yml").read_text()
        self.assertIn("operation: status",workflow)
        self.assertIn("    steps:\n      - name: Report only verified terminal or inspect result\n        run: |",workflow)
        self.assertIn("needs.status.outputs.phase == 'idle'",workflow)
        self.assertIn("operation: plan registered-tactical",workflow)
        self.assertIn("REGISTERED_TRAIN_INSPECT_OK phase=%s writes=0 mutation_authorized=false",workflow)
        self.assertIn("inputs.mode == 'release' && needs.plan.result == 'success'",workflow)
        self.assertEqual(workflow.count("operation: apply registered-tactical"),1)
        self.assertIn("always() && inputs.mode == 'release' && (needs.apply.result == 'success' || needs.apply.result == 'failure')",workflow)
        self.assertIn("needs.recover_status.outputs.phase == 'awaiting-verification'",workflow)
        self.assertIn("needs.committed_auth.outputs.verified == 'true'",workflow)
        self.assertEqual(workflow.count("run: python3 -B scripts/a1_registered_frontend_select.py"),3)
        self.assertIn("operation: challenge registered-tactical predecessor-verified ${{ needs.predecessor_frontend.outputs.frontend_sha }}",workflow)
        self.assertIn("operation: challenge registered-tactical committed ${{ needs.committed_frontend.outputs.frontend_sha }}",workflow)
        self.assertIn("needs.final_status.outputs.outcome == 'committed'",workflow)
        self.assertEqual(workflow.count("operation: rollback registered-tactical"),1)
        for forbidden in ("operation: root-policy","actions: write","secrets: inherit"):
            self.assertNotIn(forbidden,workflow)
        control=(Path(__file__).resolve().parents[1]/".github/workflows/a1-registered-release-control.yml").read_text()
        self.assertIn("workflow_call:",control)
        self.assertIn("value: ${{ jobs.control.outputs.phase }}",control)
        self.assertIn("TRAIN_TRANSACTION: ${{ inputs.train_transaction }}",control)

    def test_train_passes_only_existing_staging_browser_secrets_to_both_auth_phases(self):
        root=Path(__file__).resolve().parents[1]/".github/workflows"
        train=(root/"a1-registered-release-train.yml").read_text()
        auth=(root/"a1-registered-auth-evidence.yml").read_text()
        names=("PORTAL_E2E_USERNAME","PORTAL_E2E_PASSWORD")
        for phase in ("predecessor","committed"):
            job=train.split("\n  "+phase+"_auth:\n",1)[1].split("\n  "+("budget:" if phase=="predecessor" else "settle:"),1)[0]
            self.assertIn("uses: ./.github/workflows/a1-registered-auth-evidence.yml",job)
            secrets=job.split("\n    secrets:\n",1)[1]
            self.assertEqual(secrets.strip().splitlines(),[
                "PORTAL_E2E_USERNAME: ${{ secrets.PORTAL_E2E_USERNAME }}",
                "      PORTAL_E2E_PASSWORD: ${{ secrets.PORTAL_E2E_PASSWORD }}",
            ])
        call=auth.split("  workflow_call:\n",1)[1].split("\npermissions:",1)[0]
        for name in names:
            self.assertIn(f"      {name}:\n        required: true",call)
        verify,sign=auth.split("\n  verify:\n",1)[1].split("\n  sign:\n",1)
        self.assertIn("environment: staging",verify)
        self.assertLess(verify.index("REGISTERED_AUTH_CREDENTIALS_MISSING"),verify.index("Install existing pinned browser"))
        self.assertNotIn("id-token: write",verify)
        self.assertNotIn("attestations: write",verify)
        for name in names:
            self.assertNotIn(name,sign)

    def test_recovery_jobs_do_not_inherit_failed_or_skipped_apply_ancestor(self):
        root=Path(__file__).resolve().parents[1]/".github/workflows"
        train=(root/"a1-registered-release-train.yml").read_text()
        names=("committed_frontend","committed_challenge","committed_auth","settle")
        for job,after in zip(names,(*names[1:],"final_status")):
            block=train.split("\n  "+job+":\n",1)[1].split("\n  "+after+":\n",1)[0]
            self.assertIn("!cancelled() && inputs.mode == 'release'",block)
            if job!="committed_frontend":
                self.assertIn("needs.committed_frontend.result == 'success'",block)
                self.assertIn("needs.committed_frontend.outputs.frontend_sha != ''",block)
            if job in ("committed_auth","settle"):
                self.assertIn("needs.committed_challenge.result == 'success'",block)
                self.assertIn("needs.committed_challenge.outputs.token != ''",block)
            if job=="settle":
                self.assertIn("needs.committed_auth.result == 'success'",block)
                self.assertIn("needs.committed_auth.outputs.verified == 'true'",block)
        self.assertIn("needs.recover_status.outputs.phase == 'awaiting-verification'",train)
        self.assertIn("needs.recover_status.outputs.active_lane == 'registered-tactical'",train)
        for file in ("a1-registered-release-control.yml","a1-registered-auth-evidence.yml"):
            self.assertIn("!cancelled() && needs.contracts.result == 'success'",(root/file).read_text())
        self.assertIn("if [[ \"$FINAL_RESULT\" == success && \"$FINAL_PHASE\" == already-committed && \"$FINAL_WRITES\" == 0 ]]",train)

    def test_rollback_leg_never_blindly_replays_and_proves_terminal_predecessor(self):
        import tempfile
        train=(Path(__file__).resolve().parents[1]/".github/workflows/a1-registered-release-train.yml").read_text()
        rollback=train.split("\n  rollback:\n",1)[1].split("\n  rollback_status:",1)[0]
        self.assertIn("needs.committed_frontend.result == 'success'",rollback)
        self.assertIn("needs.committed_challenge.result == 'failure' || needs.committed_auth.result == 'failure'",rollback)
        self.assertNotIn("'rolling-back'",rollback)
        self.assertIn("needs.status.outputs.phase == 'idle'",rollback)
        self.assertIn("needs.plan.outputs.phase == 'predecessor-exact'",rollback)
        self.assertIn("needs.apply.result == 'success' || needs.apply.result == 'failure'",rollback)
        self.assertIn("needs.committed_challenge.outputs.token != ''",rollback)
        self.assertIn("needs.recover_status.outputs.active_lane == 'registered-tactical'",rollback)
        self.assertIn("needs.rollback_status.outputs.phase == 'rolling-back'",train)
        self.assertIn("operation: challenge registered-tactical rolled-back",train)
        self.assertIn("operation: settle registered-tactical rolled-back",train)
        self.assertIn("needs.rolled_back_auth.outputs.verified == 'true'",train)
        with tempfile.TemporaryDirectory() as name:
            out=Path(name)/"output"
            env={"TRAIN_MODE":"release","TRAIN_TRANSACTION":"c"*64,"TRAIN_FRONTEND_SHA":"d"*40,"GITHUB_OUTPUT":str(out)}
            p.train_outputs({"result":"awaiting-authenticated-rollback-verification"},["rollback","registered-tactical"],env)
            self.assertIn("writes=unreported",out.read_text())
            self.assertNotIn("outcome=rolled-back",out.read_text())
            with self.assertRaises(p.Blocked):p.train_outputs({"result":"rolled-back"},["rollback","registered-tactical"],env)
            with self.assertRaises(p.Blocked):p.train_outputs({"result":"committed"},["settle","registered-tactical","rolled-back"],env)
            p.train_outputs({"result":"rolled-back"},["settle","registered-tactical","rolled-back"],env)
            self.assertIn("outcome=rolled-back",out.read_text())

    def test_ambiguous_apply_can_only_request_durable_reconciliation_in_release_train(self):
        import tempfile
        args=["apply","registered-tactical","a"*20]
        env={"TRAIN_MODE":"release","TRAIN_TRANSACTION":"c"*64,"TRAIN_FRONTEND_SHA":"d"*40}
        for reason in ("host-submit-unverified-inspect","host-outcome-unverified-inspect"):
            result=p.ambiguous_train_apply(p.Blocked(reason),args,env)
            self.assertEqual(result,{"lane":"registered-tactical","action":"apply","result":"requires-recovery"})
            with tempfile.TemporaryDirectory() as name:
                out=Path(name)/"output"
                p.train_outputs(result,args,dict(env,GITHUB_OUTPUT=str(out)))
                self.assertIn("outcome=requires-recovery\n",out.read_text())
                self.assertIn("writes=unreported\n",out.read_text())
                self.assertNotIn("committed",out.read_text())
        for error,operation,context in (
            ("host-stage-backup-capture-inspect",args,env),
            ("host-operation-receipt-unverified",args,env),
            ("infra-superseded",args,env),
            ("host-outcome-unverified-inspect",args,{}),
            ("host-outcome-unverified-inspect",args,dict(env,TRAIN_MODE="inspect")),
            ("host-outcome-unverified-inspect",["settle","registered-tactical","committed"],env),
            ("host-outcome-unverified-inspect",["apply","registered-tactics","a"*20],env),
        ):
            with self.assertRaises(p.Blocked):
                p.ambiguous_train_apply(p.Blocked(error),operation,context)

    def test_actual_terminal_report_fails_closed_after_ambiguous_apply(self):
        import subprocess,textwrap
        train=(Path(__file__).resolve().parents[1]/".github/workflows/a1-registered-release-train.yml").read_text()
        script=textwrap.dedent(train.split("      - name: Report only verified terminal or inspect result\n        run: |\n",1)[1])
        base={"MODE":"release","STATUS_RESULT":"success","STATUS_PHASE":"idle","STATUS_WRITES":"0",
              "PLAN_RESULT":"success","PLAN_PHASE":"predecessor-exact","PLAN_WRITES":"0",
              "FINAL_RESULT":"skipped","FINAL_PHASE":"","FINAL_WRITES":""}
        def report(**changes):
            return subprocess.run(["/bin/bash","-c",script],env=dict(base,**changes),capture_output=True,text=True)
        for changes in ({},
                        {"FINAL_RESULT":"success","FINAL_PHASE":"already-committed","FINAL_WRITES":"unreported"},
                        {"FINAL_RESULT":"failure","FINAL_PHASE":"already-committed","FINAL_WRITES":"0"}):
            result=report(**changes)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout.strip(),"REGISTERED_TRAIN_RELEASE_HELD inspect-durable-state-before-retry")
        result=report(FINAL_RESULT="success",FINAL_PHASE="already-committed",FINAL_WRITES="0")
        self.assertEqual(result.returncode,0)
        self.assertEqual(result.stdout.strip(),"REGISTERED_TRAIN_RELEASE_OK phase=committed verified=true")
        for changes in ({"FINAL_RESULT":"success","FINAL_PHASE":"already-rolled-back","FINAL_WRITES":"0"},
                        {"PLAN_PHASE":"already-rolled-back"}):
            result=report(**changes)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout.strip(),"REGISTERED_TRAIN_RELEASE_ROLLED_BACK predecessor_verified=true writes=0")
        noop=report(PLAN_PHASE="already-committed")
        self.assertEqual(noop.returncode,0)
        self.assertEqual(noop.stdout.strip(),"REGISTERED_TRAIN_RELEASE_OK phase=already-committed writes=0")

    def test_exact_bounded_receipts_and_no_ambiguous_success(self):
        status={"status":"installed","writes":0,"active":None,"terminal":dict.fromkeys(p.LANES)}
        self.assertEqual(p.receipt("SUCCEEDED",content("REGISTERED_RELEASE_CONTROL "+json.dumps(status)),INFRA,["status"]),status)
        for bad in (dict(status,writes=1),dict(status,active={"lane":"production","phase":"applying"})):
            with self.assertRaises(p.Blocked):p.receipt("SUCCEEDED",content("REGISTERED_RELEASE_CONTROL "+json.dumps(bad)),INFRA,["status"])
        for state,code,raw in (("FAILED",1,"REGISTERED_RELEASE_CONTROL committed"),
                               ("SUCCEEDED",1,"REGISTERED_RELEASE_CONTROL committed"),
                               ("SUCCEEDED",0,None),("SUCCEEDED",0,"REGISTERED_RELEASE_CONTROL unknown")):
            with self.assertRaises(p.Blocked):p.receipt(state,content(raw,code),INFRA,["settle","registered-tactics","committed"])
        self.assertEqual(p.receipt("SUCCEEDED",content("REGISTERED_RELEASE_CONTROL awaiting-authenticated-rollback-verification"),
                                   INFRA,["rollback","registered-tactics"])["action"],"rollback")
        self.assertEqual(p.receipt("SUCCEEDED",content("REGISTERED_RELEASE_CONTROL committed"),
                                   INFRA,["settle","registered-tactics","committed"])["result"],"committed")

    def test_failure_diagnostic_is_literal_and_not_a_success(self):
        args=["apply","registered-tactical","a"*20]
        for stage in p.HOST_STAGES:
            with self.assertRaisesRegex(p.Blocked,"^host-stage-"+stage+"-inspect$"):
                p.receipt("FAILED",content("REGISTERED_CONTROL_HOST_BLOCKED stage="+stage,1),INFRA,args)
        with self.assertRaisesRegex(p.Blocked,"^host-outcome-unverified-inspect$"):
            p.receipt("FAILED",content("REGISTERED_CONTROL_HOST_BLOCKED stage=private-content",1),INFRA,args)
        with self.assertRaises(p.Blocked):
            p.receipt("SUCCEEDED",content("REGISTERED_CONTROL_HOST_BLOCKED stage=backup-capture"),INFRA,args)
        import subprocess,shlex
        shell=p.host_command(args,"b"*64)
        tail=shell[shell.index("else\n  nl="):]
        for payload,wanted in (
            ("REGISTERED_CONTROL_STAGE backup-capture\nREGISTERED_RELEASE_CONTROL_BLOCKED inspect-durable-state-before-retry",
             "REGISTERED_CONTROL_HOST_BLOCKED stage=backup-capture"),
            ("REGISTERED_CONTROL_STAGE private-content\nREGISTERED_RELEASE_CONTROL_BLOCKED inspect-durable-state-before-retry",
             "REGISTERED_CONTROL_HOST_BLOCKED inspect-durable-state-before-retry"),
            ("REGISTERED_CONTROL_STAGE backup-capture\nprivate-content\nREGISTERED_RELEASE_CONTROL_BLOCKED inspect-durable-state-before-retry",
             "REGISTERED_CONTROL_HOST_BLOCKED inspect-durable-state-before-retry")):
            r=subprocess.run(["/bin/sh","-c","result="+shlex.quote(payload)+"\nif false; then :; "+tail],capture_output=True,text=True)
            self.assertEqual(r.returncode,1)
            self.assertEqual(r.stdout.strip(),wanted)
            self.assertEqual(r.stderr,"")

    def test_read_only_backup_preflight_projection_exact(self):
        row={"lane":"registered-tactical","phase":"predecessor-exact","source_sha":"a"*40,"candidate_sha":"b"*40,
             "writes":0,"backup_verified":False,"authenticated_verified":False,"deployment_authorized":False,
             "backup_preflight":{"custody":"verified","effective_reader":"verified","restore_image":"absent","local_checkpoint":"archive-only"}}
        args=["plan","registered-tactical"]
        def observe(v):return p.receipt("SUCCEEDED",content("REGISTERED_RELEASE_CONTROL "+json.dumps(v)),INFRA,args)
        self.assertEqual(observe(row),row)
        for k,v in (("local_checkpoint","private-name"),("restore_image","unknown"),("effective_reader",True)):
            bad={**row,"backup_preflight":{**row["backup_preflight"],k:v}}
            with self.assertRaises(p.Blocked):observe(bad)

    def test_reader_phase_is_finite_and_consistent(self):
        import a1_registered_backup_host as host
        self.assertEqual(p.READER_PHASES,host.READER_PHASES)
        row={"lane":"registered-tactical","phase":"predecessor-exact","source_sha":"a"*40,"candidate_sha":"b"*40,
             "writes":0,"backup_verified":False,"authenticated_verified":False,"deployment_authorized":False,
             "backup_preflight":{"custody":"unverified","effective_reader":"unverified","restore_image":"absent",
                                 "local_checkpoint":"absent","reader_phase":"backup-read-http-404"}}
        args=["plan","registered-tactical"]
        def observe(v):return p.receipt("SUCCEEDED",content("REGISTERED_RELEASE_CONTROL "+json.dumps(v)),INFRA,args)
        self.assertEqual(observe(row),row)
        for phase in ("private-credential","verified",True):
            bad={**row,"backup_preflight":{**row["backup_preflight"],"reader_phase":phase}}
            with self.assertRaises(p.Blocked):observe(bad)

    def test_challenge_binds_exact_frontend_lane_phase_and_infra(self):
        row={"schema":1,"environment":"staging","lane":"registered-tactics","transaction":"a"*64,"phase":"committed",
             "release":{"source_sha":"b"*40,"image_digest":"sha256:"+"c"*64},
             "frontend_sha":"d"*40,"frontend_release":"e"*16,"infra_sha":INFRA,"nonce":"f"*64,
             "issued_at":"2026-12-29T07:00:00Z","expires_at":"2026-12-29T07:20:00Z"}
        token=auth.token(row)
        args=["challenge","registered-tactics","committed","d"*40,"e"*16]
        self.assertEqual(p.receipt("SUCCEEDED",content("REGISTERED_AUTH_CHALLENGE "+token),INFRA,args)["token"],token)
        with self.assertRaises(p.Blocked):p.receipt("SUCCEEDED",content("REGISTERED_AUTH_CHALLENGE "+token),"b"*40,args)
        with self.assertRaises(p.Blocked):p.receipt("SUCCEEDED",content("REGISTERED_AUTH_CHALLENGE "+token),INFRA,args[:-1]+["f"*16])

    def test_oci_submit_once_and_ambiguous_outcome_fails(self):
        sdk=Mock();config={"region":"eu-frankfurt-1"}
        sdk.compute_instance_agent.ComputeInstanceAgentClient.return_value.create_instance_agent_command.side_effect=TimeoutError
        client=sdk.compute_instance_agent.ComputeInstanceAgentClient.return_value
        fence=Mock()
        with patch.object(p.control,"verified_run_command_host",return_value=("compartment","instance")):
            with self.assertRaisesRegex(p.Blocked,"host-submit-unverified-inspect"):
                p.invoke(sdk,config,"123",INFRA,["rollback","registered-tactics"],"b"*64,fence=fence)
        client.create_instance_agent_command.assert_called_once()
        client.get_instance_agent_command_execution.assert_not_called()


if __name__=="__main__":unittest.main()
