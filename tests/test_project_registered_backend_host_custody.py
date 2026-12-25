"""Synthetic custody and image pull receipts: no real secret, OCI or Docker."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import project_registered_backend as backend
import project_registered_backend_host_custody as custody
from project_registered_backend_snapshot import SnapshotBlocked

PROJECT = "tactics-of-matthias"
SPEC = backend.target(PROJECT)
SOURCE = "b"*40
DIGEST = "sha256:" + "c"*64
VAULT = "ocid1.vault.oc1.eu-frankfurt-1." + "a"*30
BUNDLE = {"schema_version": 1, "project": PROJECT, "environment": "staging",
          "mongo_uri": "mongodb+srv://fixture:synthetic@sample.mongodb.net/shadowops_tactics_staging?tls=true&authSource=admin",
          "identity_service_proof": "soc1_"+"Q"*43, "tunnel_token": "Z"*40}


def encoded(value):
    return base64.b64encode(json.dumps(value).encode()).decode()


class CustodyTests(unittest.TestCase):
    def test_only_derived_secret_and_current_version(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, encoded(BUNDLE), ""))
        result = custody.read_bundle(PROJECT, ROOT, locator=lambda: VAULT, sdk=Mock(), runner=runner)
        self.assertEqual(result, BUNDLE)
        args = runner.call_args.args[0]
        self.assertEqual(args[:3], [str(custody.OCI_PYTHON), "-I", "-c"])
        self.assertIn('stage="CURRENT"', args[-1])
        self.assertEqual(runner.call_args.kwargs["env"]["SHADOWOPS_SECRET_NAME"],
                         "shadowops-tactics-staging-runtime-env")
        self.assertEqual(runner.call_args.kwargs["env"]["SHADOWOPS_VAULT_ID"], VAULT)
        self.assertNotIn(BUNDLE["mongo_uri"], str(args))

    def test_bad_bundle_values_are_redacted_and_blocked(self):
        for raw in (encoded({**BUNDLE,"project":"pawn-action"}),
                    encoded({**BUNDLE,"environment":"production"}),
                    encoded({**BUNDLE,"mongo_uri":BUNDLE["mongo_uri"].replace("shadowops_tactics_staging","shadowops_identity_staging")}),
                    base64.b64encode(b'{"project":"a","project":"b"}').decode(), "not base64",
                    "a"*(custody.MAX_BUNDLE+1)):
            runner = Mock(return_value=subprocess.CompletedProcess([],0,raw,"synthetic-private-output"))
            with self.assertRaisesRegex(SnapshotBlocked, "^runtime-bundle-unverified$"):
                custody.read_bundle(PROJECT,ROOT,locator=lambda:VAULT,sdk=Mock(),runner=runner)
        runner = Mock()
        with self.assertRaises(SnapshotBlocked):
            custody.read_bundle(PROJECT,ROOT,locator=lambda:"https://evil",sdk=Mock(),runner=runner)
        runner.assert_not_called()

    def test_first_bundle_requires_active_exact_identity_proof_without_disclosure(self):
        marker=("REGISTERED_READERS_LOCAL_VERIFIED project=tactics-of-matthias reader_sha="+"a"*40+
                " files=39 source_sha="+SOURCE+" digest="+DIGEST+" custody=present active=true")
        def run(*a,**kw):
            if a[0][0]=="/usr/local/sbin/shadowops-identity-atlas-project":
                self.assertEqual(a[0][1:],["verify-registered-readers",PROJECT,VAULT])
                return subprocess.CompletedProcess([],0,marker,"" )
            self.assertEqual(kw["env"]["SHADOWOPS_SECRET_NAME"],"identity-staging-operator-bundle")
            return subprocess.CompletedProcess([],0,encoded({"consumers":{"tactics":BUNDLE["identity_service_proof"]}}),"")
        actual=custody.read_bound_bundle(PROJECT, ROOT, locator=lambda:VAULT,sdk=Mock(),runner=run,
                                        runtime=lambda *a,**kw:BUNDLE,guard=Mock())
        self.assertEqual(actual,BUNDLE)
        for bad in (marker.replace("active=true","active=false"),marker+"\nSECRET"):
            with self.assertRaisesRegex(SnapshotBlocked,"^runtime-identity-binding-unverified$"):
                custody.read_bound_bundle(PROJECT,ROOT,locator=lambda:VAULT,sdk=Mock(),
                    runner=Mock(return_value=subprocess.CompletedProcess([],0,bad,"")),runtime=lambda *a,**kw:BUNDLE,guard=Mock())
        different=Mock(side_effect=[subprocess.CompletedProcess([],0,marker,""),
            subprocess.CompletedProcess([],0,encoded({"consumers":{"tactics":"PRIVATE"}}),"")])
        with self.assertRaisesRegex(SnapshotBlocked,"^runtime-identity-binding-unverified$"):
            custody.read_bound_bundle(PROJECT,ROOT,locator=lambda:VAULT,sdk=Mock(),runner=different,
                                     runtime=lambda *a,**kw:BUNDLE,guard=Mock())
        self.assertEqual(different.call_count,2)

    def test_pinned_arm64_pull_then_fixed_metadata(self):
        api = SPEC["image"]+"@"+DIGEST
        calls=[]
        def runner(args, **kwargs):
            calls.append(args)
            result='"linux" "arm64" "65532:65532" "'+SOURCE+'"' if args[-1]==api else '"linux" "arm64"'
            return subprocess.CompletedProcess(args,0,result,"")
        custody.pull_exact(SPEC,SOURCE,DIGEST,api,backend.TUNNEL_IMAGE,runner=runner)
        self.assertEqual(calls[0],["docker","pull","--platform","linux/arm64",api])
        self.assertEqual(calls[2],["docker","pull","--platform","linux/arm64",backend.TUNNEL_IMAGE])
        self.assertNotIn(".Config.Env", str(calls))
        with self.assertRaisesRegex(SnapshotBlocked, "unreviewed-image-pull"):
            custody.pull_exact(SPEC,SOURCE,DIGEST,api,"evil/image:latest",runner=runner)
        runner = Mock(return_value=subprocess.CompletedProcess([],0,'"linux" "amd64" "65532:65532" "'+SOURCE+'"',""))
        with self.assertRaisesRegex(SnapshotBlocked, "image-pull-unverified"):
            custody.pull_exact(SPEC,SOURCE,DIGEST,api,backend.TUNNEL_IMAGE,runner=runner)


if __name__ == "__main__":
    unittest.main()
