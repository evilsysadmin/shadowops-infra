"""Declarative, offline common runtime contracts. Never touch Docker or OCI."""
from copy import deepcopy
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import project_registered_backend as backend
import project_onboarding as onboarding

PROJECT="tactics-of-matthias"
SOURCE="a"*40
DIGEST="sha256:"+"b"*64
URI="mongodb+srv://fixture-user:fixture%24password@sample.mongodb.net/shadowops_tactics_staging?tls=true&authSource=admin"
BUNDLE={"schema_version":1,"project":PROJECT,"environment":"staging","mongo_uri":URI,
        "identity_service_proof":"soc1_"+"Q"*43,"tunnel_token":"fixturetoken"+"Z"*32}

class Response(io.BytesIO):
    status=200

class BackendTests(unittest.TestCase):
    def test_exact_plan_from_registered_project_and_no_authority(self):
        plan=backend.summary(PROJECT)
        self.assertEqual(plan["database"],"shadowops_tactics_staging")
        self.assertEqual(plan["image"],"ghcr.io/evilsysadmin/tactics-api")
        self.assertEqual(plan["origin"],"https://tactics-api-staging.shadowops.dpdns.org")
        self.assertEqual((plan["service"],plan["network"]),("shadowops-tactics-staging",)*2)
        self.assertFalse(plan["provisioning_authorized"])
        self.assertEqual(plan["writes"],0)
        self.assertNotIn("fixture",json.dumps(plan))
        for project in ("chronicles-of-matthias","missing","../tactics-of-matthias"):
            with self.assertRaises(backend.BackendBlocked):backend.summary(project)

    def test_compose_is_staging_only_no_network_or_resource_escape(self):
        compose=backend.compose(PROJECT,SOURCE,DIGEST)
        self.assertEqual(set(compose["services"]),{"api","tunnel"})
        api,tunnel=compose["services"]["api"],compose["services"]["tunnel"]
        self.assertEqual(api["image"],"ghcr.io/evilsysadmin/tactics-api@"+DIGEST)
        self.assertEqual(api["ports"],["127.0.0.1:18083:8080"])
        self.assertNotIn("ports",tunnel)
        self.assertEqual(tunnel["image"],backend.TUNNEL_IMAGE)
        self.assertEqual(api["environment"],{"ENVIRONMENT":"staging","TACTICS_BUILD_SHA":SOURCE})
        self.assertEqual(api["cpus"],"0.35");self.assertEqual(tunnel["cpus"],"0.15")
        self.assertEqual(api["mem_limit"],"192m");self.assertEqual(tunnel["mem_limit"],"128m")
        for svc in (api,tunnel):
            self.assertEqual(svc["platform"],"linux/arm64")
            self.assertEqual(svc["user"],"65532:65532")
            self.assertTrue(svc["read_only"])
            self.assertEqual(svc["cap_drop"],["ALL"])
            self.assertEqual(svc["security_opt"],["no-new-privileges:true"])
            self.assertEqual(svc["networks"],["app"])
            for key in ("privileged","volumes","network_mode","cap_add","devices","build","pid"):
                self.assertNotIn(key,svc)
        self.assertNotIn("fixture",json.dumps(compose))
        for bad in ("latest", "production", DIGEST+";echo"):
            with self.assertRaises(backend.BackendBlocked):backend.compose(PROJECT,SOURCE,bad)

    def test_vault_bundle_uses_only_the_three_runtime_values(self):
        result=backend.runtime_env(PROJECT,BUNDLE)
        self.assertEqual(set(result),{"api.env","tunnel.env"})
        self.assertIn("TACTICS_MONGO_URI='"+URI+"'",result["api.env"])
        self.assertIn("TACTICS_IDENTITY_FRESHNESS_CREDENTIAL=",result["api.env"])
        self.assertNotIn("TUNNEL_TOKEN",result["api.env"])
        self.assertEqual(result["tunnel.env"],"TUNNEL_TOKEN='"+BUNDLE["tunnel_token"]+"'\n")
        for change in ({"environment":"production"},{"project":"pawn-action"},{"extra":"value"},
                       {"mongo_uri":URI.replace("shadowops_tactics_staging","shadowops_identity_staging")},
                       {"identity_service_proof":"old-proof"},{"tunnel_token":"fake\nINJECT=true"},
                       {"mongo_uri":URI.replace("%24","'")}):
            with self.subTest(change=list(change)), self.assertRaises(backend.BackendBlocked):
                backend.runtime_env(PROJECT,{**BUNDLE,**change})

    def test_readiness_uses_only_loopback_and_exact_source_receipt(self):
        responses=[Response(b'{"ok":true}'),Response(json.dumps({"service":"tactics-api","environment":"staging","source_sha":SOURCE}).encode())]
        opener=Mock();opener.open.side_effect=responses
        self.assertEqual(backend.verify_local_api(PROJECT,SOURCE,opener=opener),{"project":PROJECT,"source_sha":SOURCE,"ready":True})
        self.assertEqual([x.args[0].full_url for x in opener.open.call_args_list],
                         ["http://127.0.0.1:18083/api/ready","http://127.0.0.1:18083/api/release"])
        for bad in (b'{"ok":false}',b'{"ok":1}',b'{"ok":true,"secret":"no"}'):
            opener=Mock();opener.open.return_value=Response(bad)
            with self.assertRaises(backend.BackendBlocked):backend.verify_local_api(PROJECT,SOURCE,opener=opener)
        opener=Mock();opener.open.side_effect=[Response(b'{"ok":true}'),Response(b'{"service":"tactics-api","environment":"production","source_sha":"wrong"}')]
        with self.assertRaises(backend.BackendBlocked):backend.verify_local_api(PROJECT,SOURCE,opener=opener)

    def test_unreviewed_ports_resource_limits_or_runtime_fields_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for relative in ("config/identity","config/projects","config/registered-backends"):
                shutil.copytree(onboarding.ROOT/relative,root/relative)
            path=root/"config/registered-backends/tactics-of-matthias.json"
            original=json.loads(path.read_text())
            for change in ({"loopback_port":18081},{"loopback_port":18091},{"loopback_port":80},
                           {"api_cpu_millis":2000},{"api_memory_mib":1024},
                           {"environment":"production"},{"image":"foreign/image"},{"runtime":"/etc"},
                           {"profile":"shell-command"},{"source_repository_id":True},{"source_repository_id":0}):
                path.write_text(json.dumps({**original,**change}))
                with self.subTest(change=change), self.assertRaises(backend.BackendBlocked):
                    backend.summary(PROJECT,root=root)
