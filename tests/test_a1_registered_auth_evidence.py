import datetime as dt
import json
import os
from pathlib import Path
import tempfile
import sys
import unittest
from contextlib import nullcontext
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_auth_evidence as a
import a1_registered_auth_publish as publish
import a1_component_consumer as component
import a1_release_gate as gate
import a1_component_package as pkg
import staging_dispatch as dispatch

NOW=dt.datetime(2026,12,29,6,30,tzinfo=dt.timezone.utc)
INFRA="a"*40
FRONT="b"*40
A={"generation":1,"source_sha":"c"*40,"image_digest":"sha256:"+"1"*64,"contract_digest":"sha256:"+"2"*64}
B=dict(A,generation=2,source_sha="d"*40,image_digest="sha256:"+"3"*64)


class Auth(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.store=component.Store(Path(self.temp.name),os.getuid())
        self.journal=gate.Journal(self.store);self.journal.initialize()
        self.tx=gate.transaction("registered-tactics",B,A)
        self.projection=Mock(return_value=True)
        self.clock=Mock(return_value=NOW)
        self.nonce=Mock(return_value="f"*64)

    def issue(self,phase="predecessor-verified",tx=None,infra=INFRA,front=FRONT):
        tx=tx or self.tx
        return a.issue(self.journal,tx,phase,infra,front,"1"*16 if tx["lane"]=="registered-tactics" else front,
                       host_guard=nullcontext,projection=self.projection,clock=self.clock,nonce=self.nonce)

    def verify(self,phase="predecessor-verified",tx=None,infra=INFRA,verify=None,fetch=None):
        return a.verify(self.journal,tx or self.tx,phase,infra,projection=self.projection,clock=self.clock,
                        fetch=fetch or Mock(return_value=b"bundle"),verify_signed=verify or Mock(return_value=True))

    def test_exact_nonce_and_fresh_signature_for_both_lanes(self):
        for lane in ("registered-tactics","registered-tactical"):
            tx=gate.transaction(lane,B,A)
            token=self.issue(tx=tx)
            self.assertLess(len(token)+32,1024)
            self.assertEqual(self.issue(tx=tx),token)
            row=a.from_token(token)
            self.assertEqual(row["transaction"],tx["id"])
            self.assertEqual(row["release"],a.public_release(A))
            self.assertEqual(row["nonce"],"f"*64)
            path=a.path_for(self.store,lane,"predecessor-verified")
            self.assertEqual(path.stat().st_mode&0o777,0o400)
            verify=Mock(return_value=True);fetch=Mock(return_value=b"bundle")
            self.assertEqual(self.verify(tx=tx,verify=verify,fetch=fetch),gate.expected_receipt(tx,"predecessor-verified"))
            fetch.assert_called_once_with(a.receipt(row))
            verify.assert_called_once_with(a.receipt(row),b"bundle",INFRA,a.SIGNER)

    def test_expired_or_changed_challenge_refuses_to_verify(self):
        old=self.issue()
        self.clock.return_value=NOW+a.TTL
        with self.assertRaises(pkg.Blocked):self.verify()
        self.nonce.return_value="e"*64
        renewed=self.issue()
        self.assertNotEqual(old,renewed)
        self.assertEqual(a.from_token(renewed)["nonce"],"e"*64)
        with self.assertRaises(pkg.Blocked):self.verify(infra="e"*40)
        with self.assertRaises(pkg.Blocked):self.verify(verify=Mock(return_value=False))
        self.projection.return_value=False
        with self.assertRaises(pkg.Blocked):self.verify()
        self.projection.return_value=True
        def drift(*_):self.projection.return_value=False;return True
        with self.assertRaises(pkg.Blocked):self.verify(verify=drift)

    def test_journal_phase_and_exact_release_bindings(self):
        with self.assertRaises(pkg.Blocked):self.issue("committed")
        self.issue()
        state=self.journal.load();state["active"]={"transaction":self.tx,"phase":"awaiting-verification"}
        self.journal._save(state)
        with self.assertRaises(pkg.Blocked):self.verify()
        candidate=a.from_token(self.issue("committed"))
        self.assertEqual(candidate["release"],a.public_release(B))
        self.assertEqual(self.verify("committed"),gate.expected_receipt(self.tx,"committed"))
        with self.assertRaises(pkg.Blocked):self.issue("candidate-failed")
        self.assertEqual(a.from_token(self.issue("rolled-back"))["release"],a.public_release(A))

    def test_public_token_tampering_and_missing_browser_result(self):
        token=self.issue();row=a.from_token(token)
        for invalid in (token+"=",token+" extra", "!", "A"*951):
            with self.assertRaises(Exception):a.from_token(invalid)
        with self.assertRaises(pkg.Blocked):a.checked(dict(row,environment="production"))
        with self.assertRaises(pkg.Blocked):a.checked(dict(row,front="other"))
        with tempfile.TemporaryDirectory() as root:
            env={"RUNNER_TEMP":root,"GITHUB_JOB":"verify","GITHUB_OUTPUT":str(Path(root)/"output")}
            publish.operate("prepare",env,admit=Mock(return_value=row))
            path=Path(root)/"registered-auth"
            with self.assertRaises(FileNotFoundError):publish.operate("browser-success",env,admit=Mock(return_value=row))
            (path/"verified").write_text("WRONG")
            with self.assertRaises(pkg.Blocked):publish.operate("browser-success",env,admit=Mock(return_value=row))
            (path/"verified").write_text("REGISTERED_AUTH_BROWSER_OK\n")
            publish.operate("browser-success",env,admit=Mock(return_value=row))
            self.assertEqual((Path(root)/"output").read_text(),"verified=true\n")
            with self.assertRaises(pkg.Blocked):publish.operate("receipt",dict(env,AUTH_BROWSER_VERIFIED="true"),admit=Mock(return_value=row))
        with tempfile.TemporaryDirectory() as root:
            env={"RUNNER_TEMP":root,"GITHUB_JOB":"sign","AUTH_BROWSER_VERIFIED":"true"}
            publish.operate("prepare",env,admit=Mock(return_value=row))
            path=Path(root)/"registered-auth"
            with self.assertRaises(pkg.Blocked):publish.operate("receipt",dict(env,AUTH_BROWSER_VERIFIED="false"),admit=Mock(return_value=row))
            publish.operate("receipt",env,admit=Mock(return_value=row))
            self.assertEqual((path/"receipt.json").read_bytes(),a.receipt(row))
            publish.operate("recheck",env,admit=Mock(return_value=row))

    def test_signer_exact_owner_and_current_main(self):
        token=self.issue()
        date="2026-12-29T06:30:01Z"
        now=NOW+dt.timedelta(seconds=2)
        owner={"id":dispatch.OWNER_ID,"login":dispatch.OWNER,"type":"User"}
        env={"GITHUB_REPOSITORY":dispatch.REPO,"GITHUB_REPOSITORY_ID":str(dispatch.REPO_ID),
             "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_SHA":INFRA,"GITHUB_ACTOR":"github-actions[bot]","GITHUB_TRIGGERING_ACTOR":"github-actions[bot]",
             "DISPATCH_ISSUE":"123","REQUEST_ID":"456","INFRA_SHA":INFRA,"AUTH_CHALLENGE":token}
        issue={"number":123,"state":"open","author_association":"OWNER","user":owner}
        comment={"id":456,"author_association":"OWNER","user":owner,"created_at":date,"updated_at":date,
                 "issue_url":f"https://api.github.com/repos/{dispatch.REPO}/issues/123",
                 "body":f"/shadowops staging a1-registered-auth {INFRA} {token}"}
        def verify(c=comment,main=INFRA):
            return publish.admitted(env,now=now,call=Mock(side_effect=[issue,c,{"object":{"sha":main}}]))
        self.assertEqual(verify(),a.from_token(token))
        with self.assertRaises(Exception):verify(c=dict(comment,updated_at="2026-12-29T06:30:02Z"))
        with self.assertRaises(Exception):verify(c=dict(comment,body=comment["body"]+" extra"))
        with self.assertRaises(Exception):verify(main="b"*40)

    def test_definite_local_failure_requires_exact_release_and_repeated_explicit_503(self):
        from io import BytesIO
        root=Path(__file__).resolve().parents[1]
        spec=a.backend.target("tactics-of-matthias",root)
        release={"service":"tactics-api","environment":"staging","source_sha":B["source_sha"]}
        class Reply(BytesIO):
            def __init__(self,status,body):
                super().__init__(json.dumps(body).encode())
                self.status=status
                self.headers={"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}
        def response(status,body):return Reply(status,body)
        def run(rows,identity=None):
            opener=Mock();opener.open.side_effect=rows
            identity=identity or Mock(return_value={"api":"exact","tunnel":"exact"})
            result=a.definite_local_failure("tactics-of-matthias",root,self.tx,opener=opener,identity=identity,pause=lambda _:None)
            self.assertTrue(all(call.args[0].full_url.startswith(f"http://127.0.0.1:{spec['loopback_port']}/api/") for call in opener.open.call_args_list))
            return result
        def exact_rows():return [response(200,release),response(503,{"ok":False}),response(200,release),response(503,{"ok":False}),response(200,release)]
        proof=run(exact_rows())
        self.assertEqual(proof,{"transaction":self.tx["id"],"release":B,"outcome":"candidate-failed","authenticated_journey":False,"health":False})
        for failure in (response(200,{"ok":True}),response(503,{"ok":0}),response(503,{"error":"unavailable"}),TimeoutError()):
            with self.assertRaises(pkg.Blocked):run([response(200,release),failure])
        with self.assertRaises(pkg.Blocked):run([response(200,dict(release,source_sha=A["source_sha"]))])
        with self.assertRaises(pkg.Blocked):run(exact_rows(),Mock(side_effect=[{"api":"exact"},{"api":"other"}]))

    def test_bundle_fetch_is_fixed_digest_only(self):
        raw=a.receipt(a.from_token(self.issue()))
        get=Mock(return_value=json.dumps({"attestations":[{"bundle":{"test":"fixture"}}]}).encode())
        self.assertEqual(a.bundles(raw,get),component.canonical({"test":"fixture"}))
        self.assertIn("/attestations/"+pkg.digest(raw)+"?per_page=5",get.call_args.args[0])


if __name__=="__main__":unittest.main()
