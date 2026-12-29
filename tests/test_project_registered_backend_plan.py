"""Offline registered backend plan. No provider or registry network."""
import datetime as dt
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import project_registered_backend_plan as plan
import staging_dispatch as dispatch

INFRA="a"*40
SOURCE="b"*40
DIGEST="sha256:"+"c"*64
URI="mongodb+srv://opaque-user:opaque-secret@cluster.example.mongodb.net/shadowops_tactics_staging?tls=true&authSource=admin"
NOW=dt.datetime.fromisoformat('2026-12-24T17:00:00+00:00')
USER={"id":dispatch.OWNER_ID,"login":dispatch.OWNER,"type":"User"}

class PlanTests(unittest.TestCase):
    def env(self):
        return {key:"fixture-secret" for key in plan.PRIVATE_REQUIRED}|{key+"_PRESENT":"true" for key in plan.PRESENCE_REQUIRED}

    def test_only_named_presence_and_custody_metadata_printed(self):
        env=self.env()
        read=Mock(return_value={"mongo_custody":"metadata-exact","identity_custody":"absent"})
        result=plan.observe(env,admit=lambda _:("7",INFRA,SOURCE),
                            image=lambda _:{"status":"image-attested","digest":DIGEST},custody=read)
        self.assertEqual(result["missing_configuration_names"],[])
        self.assertEqual(result["mongo_custody"],"metadata-exact")
        self.assertEqual(result["identity_custody"],"absent")
        self.assertEqual(result["image"]["digest"],DIGEST)
        for key in ("mongo_privileges_verified","oci_wrapper_verified","tunnel_ownership_verified","identity_custody_verified","provisioning_authorized"):
            self.assertFalse(result[key])
        self.assertEqual(result["writes"],0)
        self.assertNotIn("fixture-secret",json.dumps(result))
        self.assertNotIn("TACTICS_STAGING_MONGO_URI",plan.REQUIRED)
        env.pop("OCI_PRIVATE_KEY")
        result=plan.observe(env,admit=lambda _:("7",INFRA,SOURCE),
                            image=lambda _:{"status":"registry-or-attestation-unverified"},custody=read)
        self.assertEqual(result["missing_configuration_names"],["OCI_PRIVATE_KEY"])
        self.assertEqual(result["mongo_custody"],"not-observed")
        self.assertEqual(result["writes"],0)
        self.assertEqual(read.call_count,1)

    def test_exact_signed_source_observes_existing_host_without_authorizing_mutation(self):
        image=lambda _:{ "status":"image-attested","digest":DIGEST,"source_lineage":"exact-main"}
        custody=lambda *a,**kw:{"mongo_custody":"metadata-exact","identity_custody":"absent"}
        host=Mock(return_value={"status":"verified","reader_sha":INFRA,"available_mib":2048,"disk_free_mib":4096})
        result=plan.observe(self.env(),admit=lambda _:("7",INFRA,SOURCE),image=image,custody=custody,host=host)
        self.assertTrue(result["oci_wrapper_verified"])
        self.assertEqual(result["host_plan"]["reader_sha"],INFRA)
        self.assertFalse(result["provisioning_authorized"])
        self.assertFalse(result["mongo_privileges_verified"])
        self.assertFalse(result["tunnel_ownership_verified"])
        self.assertEqual(result["writes"],0)
        self.assertEqual(host.call_count,1)
        ancestor=lambda _:{ "status":"image-attested","digest":DIGEST,"source_lineage":"backend-compatible-ancestor"}
        result=plan.observe(self.env(),admit=lambda _:("7",INFRA,SOURCE),image=ancestor,custody=custody,host=host)
        self.assertEqual(result["host_plan"],{"status":"not-observed","reason":"source-not-exact-main"})
        self.assertEqual(host.call_count,1)
        host.return_value={"status":"blocked","reason":"host-policy-mismatch","secret":"no"}
        with self.assertRaises(plan.PlanBlocked):
            plan.observe(self.env(),admit=lambda _:("7",INFRA,SOURCE),image=image,custody=custody,host=host)
        host.return_value={"status":"blocked","reason":"opaque-provider-output"}
        with self.assertRaises(plan.PlanBlocked):
            plan.observe(self.env(),admit=lambda _:("7",INFRA,SOURCE),image=image,custody=custody,host=host)
        host.return_value={"status":"blocked","reason":"host-wrapper-hash-mismatch"}
        result=plan.observe(self.env(),admit=lambda _:("7",INFRA,SOURCE),image=image,custody=custody,host=host)
        self.assertFalse(result["oci_wrapper_verified"])
        self.assertEqual(result["host_plan"]["reason"],"host-wrapper-hash-mismatch")

    def test_host_preflight_reuses_fixed_inspector_and_exact_source_fence(self):
        from project_registered_backend_prepare import Blocked as HostBlocked
        from oci_control_plane import DEFAULT_REGION
        import hashlib
        fence=Mock();find=Mock(return_value=("fixture-compartment","fixture-instance"))
        inspect=Mock(return_value={"reader_sha":INFRA,"available_mib":2048,"disk_free_mib":4096})
        call=Mock(return_value={"object":{"sha":SOURCE}});sdk=Mock()
        with patch("oci_control_plane.config_from_env",return_value={"region":DEFAULT_REGION}):
            result=plan.host_observation(self.env(),"7",INFRA,SOURCE,DIGEST,fence,sdk=sdk,call=call,find=find,inspect=inspect)
            self.assertEqual(result["status"],"verified")
            self.assertEqual(inspect.call_args.args[2:7],("7",("fixture-compartment","fixture-instance"),INFRA,SOURCE,DIGEST))
            self.assertEqual(inspect.call_args.args[7],hashlib.sha256((plan.onboarding.ROOT/"host/registered-backend-staging.py").read_bytes()).hexdigest())
            self.assertEqual(fence.call_count,2)
            result=plan.host_observation(self.env(),"7",INFRA,SOURCE,DIGEST,fence,sdk=sdk,
                        call=Mock(return_value={"object":{"sha":INFRA}}),find=find,inspect=inspect)
            self.assertEqual(result,{"status":"blocked","reason":"source-not-exact-main"})
            self.assertEqual(inspect.call_count,1)
            inspect.side_effect=HostBlocked("PRIVATE_PROVIDER_DETAIL")
            result=plan.host_observation(self.env(),"7",INFRA,SOURCE,DIGEST,fence,sdk=sdk,call=call,find=find,inspect=inspect)
            self.assertEqual(result,{"status":"blocked","reason":"host-admission-unverified"})

    def test_existing_tactical_state_observes_loopback_without_mutation(self):
        import project_registered_backend_prepare as prepare
        from oci_control_plane import DEFAULT_REGION
        fence=Mock();find=Mock(return_value=('fixture-compartment','fixture-instance'))
        host=Mock(side_effect=prepare.Blocked('host-existing-backend-requires-update-admission'))
        call=Mock(return_value={'object':{'sha':SOURCE}})
        observed={'status':'observed','ready':True,'release_matches':True,'guest_denied':True,
                  'writes':0,'image_digest_verified':False,'publication_authorized':False}
        probe=Mock(return_value=observed)
        with patch.object(plan,'PROJECT','tactical-shadowops'),patch.object(prepare,'PROJECT','tactical-shadowops'),patch('oci_control_plane.config_from_env',return_value={'region':DEFAULT_REGION}):
            value=plan.host_observation(self.env(),'7',INFRA,SOURCE,DIGEST,fence,sdk=Mock(),call=call,find=find,inspect=host,runtime_inspect=probe)
            self.assertEqual(value,{'status':'blocked','reason':'host-existing-backend-requires-update-admission','runtime_observation':observed})
            probe.assert_called_once()
            probe.return_value={**observed,'private':'SECRET_FIXTURE'}
            value=plan.host_observation(self.env(),'7',INFRA,SOURCE,DIGEST,fence,sdk=Mock(),call=call,find=find,inspect=host,runtime_inspect=probe)
            self.assertEqual(value['runtime_observation'],{'status':'blocked','reason':'runtime-observation-unverified'})
            host.side_effect=prepare.Blocked('host-wrapper-hash-mismatch');probe.reset_mock()
            plan.host_observation(self.env(),'7',INFRA,SOURCE,DIGEST,fence,sdk=Mock(),call=call,find=find,inspect=host,runtime_inspect=probe)
            probe.assert_not_called()
        self.assertFalse(plan.valid_runtime_observation({**observed,'publication_authorized':True}))

    def test_existing_verified_root_receipt_stays_blocked_and_guest_probe_independent(self):
        import project_registered_backend_prepare as prepare
        from oci_control_plane import DEFAULT_REGION
        projection={'status':'observed','first_receipt_verified':True,'image_digest_verified':True,
                    'runtime_projection':'matched','ready':True,'image_attested':True,'writes':0,
                    'deployment_authorized':False,'publication_authorized':False}
        runtime={'status':'observed','ready':True,'release_matches':True,'guest_denied':True,
                 'writes':0,'image_digest_verified':False,'publication_authorized':False}
        probe=Mock(return_value=runtime)
        with patch.object(plan,'PROJECT','tactical-shadowops'),patch.object(prepare,'PROJECT','tactical-shadowops'),patch('oci_control_plane.config_from_env',return_value={'region':DEFAULT_REGION}):
            value=plan.host_observation(self.env(),'7',INFRA,SOURCE,DIGEST,Mock(),sdk=Mock(),
                   call=Mock(return_value={'object':{'sha':SOURCE}}),find=Mock(return_value=('c','i')),
                   inspect=Mock(side_effect=prepare.ExistingBackend(projection)),runtime_inspect=probe)
            self.assertEqual(value,{'status':'blocked','reason':'host-existing-backend-requires-update-admission',
                                    'root_observation':projection,'runtime_observation':runtime})
        self.assertFalse(plan.valid_root_observation({**projection,'publication_authorized':True}))
        self.assertFalse(plan.valid_root_observation({**projection,'extra':'secret'}))

    def test_unexpected_provider_payload_rejected_not_logged(self):
        with self.assertRaises(ValueError):
            plan.observe(self.env(),admit=lambda _:("7",INFRA,SOURCE),
                image=lambda _:{"status":"image-attested","digest":DIGEST},
                custody=lambda *a,**kw:{"mongo_custody":"fixture-secret","identity_custody":"absent"})

    def test_failed_phase_returns_fixed_reason_not_provider_exception(self):
        def bad(*args,**kwargs):
            raise RuntimeError("PRIVATE_PROVIDER_DETAIL")
        with self.assertRaises(plan.PlanBlocked) as caught:
            plan.observe(self.env(),admit=lambda _:("7",INFRA,SOURCE),
                image=lambda _:{"status":"image-attested","digest":DIGEST},custody=bad)
        self.assertEqual(str(caught.exception),"custody-observation")
        self.assertIsNone(caught.exception.__cause__)

    def test_identity_read_classifies_only_fixed_redacted_errors(self):
        from types import SimpleNamespace
        from identity_staging_bundle import BundleError
        from project_registered_identity import RegisteredIdentityBlocked
        from radar_identity_vault import CustodyBlocked
        class ProviderError(Exception):
            status=403
        sdk=SimpleNamespace(exceptions=SimpleNamespace(ServiceError=ProviderError))
        cases=[(RegisteredIdentityBlocked("secret"),"identity-registration"),
               (BundleError("secret"),"identity-bundle-validation"),
               (CustodyBlocked("Current secret version has not converged"),"identity-vault-read-lag"),
               (CustodyBlocked("secret"),"identity-vault-unclassified"),
               (ProviderError("secret"),"identity-vault-http-403"),
               (ValueError("secret"),"identity-custody-read")]
        for error, expected in cases:
            with self.subTest(expected=expected), self.assertRaises(plan.PlanBlocked) as caught:
                plan.identity_read(Mock(side_effect=error),sdk)
            self.assertEqual(str(caught.exception),expected)
            self.assertIsNone(caught.exception.__cause__)

    def test_uri_strict_dedicated_tls_no_credential_disclosure(self):
        self.assertTrue(plan.valid_mongo_uri(URI))
        for bad in (URI.replace("shadowops_tactics_staging","shadowops_identity_staging"),
                    URI.replace("tls=true","tls=false"),URI+"&tlsInsecure=true",
                    URI.replace(".mongodb.net",".unrelated.invalid"),
                    URI.replace("authSource=admin","authSource=other"),URI+"&tls=true"):
            self.assertFalse(plan.valid_mongo_uri(bad))

    def test_attestation_checks_exact_main_multi_arch_signed_digest_only(self):
        current=Mock(return_value={"object":{"sha":SOURCE}})
        manifest=json.dumps({"digest":DIGEST,"manifests":[
            {"platform":{"os":"linux","architecture":"arm64"}},
            {"platform":{"os":"linux","architecture":"amd64"}}]}).encode()
        proc=Mock(side_effect=[subprocess.CompletedProcess([],0,stdout=manifest),
                               subprocess.CompletedProcess([],0,stdout=manifest),
                               subprocess.CompletedProcess([],0,stdout=b"verified but private output")])
        self.assertEqual(plan.image_observation(SOURCE,call=current,runner=proc),
                         {"status":"image-attested","digest":DIGEST,"source_lineage":"exact-main"})
        self.assertEqual(current.call_count,2)
        args=proc.call_args_list[-1].args[0]
        self.assertEqual(args[:4],["gh","attestation","verify","oci://"+plan.IMAGE+"@"+DIGEST])
        self.assertIn(SOURCE,args)
        self.assertIn("evilsysadmin/tactics-of-matthias/.github/workflows/api.yml",args)
        self.assertNotIn("private output",json.dumps(plan.image_observation(SOURCE,call=current,runner=Mock(side_effect=RuntimeError("secret-ish")))))
        stale=plan.image_observation(SOURCE,call=Mock(return_value={"object":{"sha":INFRA}}),runner=Mock())
        self.assertEqual(stale,{"status":"source-superseded"})

    def test_read_only_plan_rechecks_exact_owner_comment(self):
        env={"GITHUB_REPOSITORY":dispatch.REPO,"GITHUB_REPOSITORY_ID":str(dispatch.REPO_ID),
             "GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
             "GITHUB_SHA":INFRA,"GITHUB_ACTOR":"github-actions[bot]","GITHUB_TRIGGERING_ACTOR":"github-actions[bot]",
             "REQUEST_ID":"7","DISPATCH_ISSUE":"8","INFRA_SHA":INFRA,"SOURCE_SHA":SOURCE,
             "PROJECT":plan.PROJECT,"CONFIRM":plan.CONFIRM}
        issue={"state":"open","number":8,"user":USER,"author_association":"OWNER"}
        comment={"id":7,"user":USER,"author_association":"OWNER","issue_url":f"https://api.github.com/repos/{dispatch.REPO}/issues/8",
                 "created_at":"2026-12-24T16:59:00Z","updated_at":"2026-12-24T16:59:00Z",
                 "body":f"/shadowops staging backend-plan {plan.PROJECT} {INFRA} {SOURCE}"}
        repo={"id":plan.backend.target(plan.PROJECT)["source_repository_id"],"full_name":"evilsysadmin/"+plan.PROJECT,
              "default_branch":"main","private":False}
        look=Mock(side_effect=[issue,comment,{"object":{"sha":INFRA}},repo,{"object":{"sha":SOURCE}}])
        self.assertEqual(plan.admitted(env,now=NOW,call=look),("7",INFRA,SOURCE))
        with self.assertRaises(dispatch.Blocked):
            plan.admitted(env,now=NOW,call=Mock(side_effect=[issue,comment,{"object":{"sha":INFRA}},repo,{"object":{"sha":INFRA}}]))
        bad={**comment,"body":comment["body"]+" extra"}
        with self.assertRaises(dispatch.Blocked):
            plan.admitted(env,now=NOW,call=Mock(side_effect=[issue,bad]))
        with self.assertRaises(dispatch.Blocked):
            plan.admitted({**env,"PROJECT":"other"},now=NOW,call=Mock())

if __name__=="__main__":
    unittest.main()
