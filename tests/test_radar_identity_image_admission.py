import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from test_identity_staging_atlas_release_pair import pair
from radar_atlas_release_pair import RADAR_CONFIG
from radar_atlas_activation import ActivationBlocked
import radar_identity_image_admission as admission
import radar_atlas_host_operator as operator


def records(release, name=admission.IMAGE, predicate=admission.PROVENANCE):
    return [{"verificationResult":{"signature":{"certificate":{
             "sourceRepositoryIdentifier":admission.REPO_ID,
             "sourceRepositoryOwnerIdentifier":admission.OWNER_ID}}, "statement":{"predicateType":predicate,
             "subject":[{"name":name,"digest":{"sha256":release["digest"][7:]}}]}}}]


class ImageAdmissionTests(unittest.TestCase):
    def test_exact_signed_workflow_main_sha_and_digest(self):
        release=pair(RADAR_CONFIG)
        runner=Mock(return_value=NS(returncode=0,stdout=json.dumps(records(release))))
        with patch.dict("os.environ",{"GH_TOKEN":"synthetic-token","GH_HOST":"foreign.example"}):
            self.assertTrue(admission.verify_image(release,runner=runner))
        args,kw=runner.call_args
        self.assertEqual(args[0],["gh","attestation","verify","oci://"+admission.IMAGE+"@"+release["digest"],
                "--bundle-from-oci","--repo",admission.REPO,"--signer-workflow",admission.SIGNER,
                "--source-ref","refs/heads/main","--source-digest",release["source_sha"],
                "--predicate-type",admission.PROVENANCE,"--format","json"])
        self.assertNotIn("synthetic-token",args[0])
        self.assertEqual(kw["env"]["GH_HOST"],"github.com")
        self.assertNotIn("GH_TOKEN",kw["env"])
        self.assertNotIn("GITHUB_TOKEN",kw["env"])
        self.assertEqual(kw["timeout"],90)

    def test_reject_wrong_subject_digest_type_or_failed_verifier(self):
        release=pair(RADAR_CONFIG)
        for response in (NS(returncode=1,stdout=json.dumps(records(release))),
                         NS(returncode=0,stdout="[]"),
                         NS(returncode=0,stdout="{"),
                         NS(returncode=0,stdout=json.dumps(records(release,name="foreign"))),
                         NS(returncode=0,stdout=json.dumps(records(release,predicate="foreign"))),
                         NS(returncode=0,stdout=json.dumps(records({**release,"digest":"sha256:"+"f"*64}))),
                         NS(returncode=0,stdout="x"*(2*1024*1024+1))):
            with self.assertRaises(ActivationBlocked):
                admission.verify_image(release,runner=Mock(return_value=response))
        for error in (FileNotFoundError(),subprocess.TimeoutExpired("gh",90)):
            with self.assertRaises(ActivationBlocked):
                admission.verify_image(release,runner=Mock(side_effect=error))

    def test_registry_bundle_must_prove_immutable_repository_and_owner(self):
        release=pair(RADAR_CONFIG)
        for field in ("sourceRepositoryIdentifier","sourceRepositoryOwnerIdentifier"):
            for value in (None,"999999"):
                evidence=records(release)
                cert=evidence[0]["verificationResult"]["signature"]["certificate"]
                if value is None:
                    cert.pop(field)
                else:
                    cert[field]=value
                with self.assertRaises(ActivationBlocked):
                    admission.verify_image(release,runner=Mock(return_value=NS(
                        returncode=0,stdout=json.dumps(evidence))))

    def test_invalid_release_never_invokes_verifier_and_default_is_wired(self):
        runner=Mock()
        with self.assertRaises(ValueError):
            admission.verify_image({**pair(RADAR_CONFIG),"source_sha":"main"},runner=runner)
        runner.assert_not_called()
        import inspect
        self.assertIs(inspect.signature(operator.update).parameters["image_admitted"].default,admission.verify_image)


if __name__=="__main__":
    unittest.main()
