"""Offline provider transport, ownership and ambiguous-create contracts."""
import copy
import io
import json
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import project_registered_backend_provider as provider

PROJECT="tactics-of-matthias"
ACCOUNT="a"*32
ZONE="b"*32
ID="12345678-1234-1234-1234-123456789abc"
TOKEN="fixture_"+"z"*43
HOST="tactics-api-staging.shadowops.dpdns.org"
TUNNEL="/accounts/"+ACCOUNT+"/cfd_tunnel"
DNS="/zones/"+ZONE+"/dns_records"
CONFIG=TUNNEL+"/"+ID+"/configurations"


class Fake:
    account=ACCOUNT
    def __init__(self):
        self.row=None
        self.config={"tunnel_id":ID,"source":"cloudflare","version":0,"config":{}}
        self.records=[]
        self.zone=[{"id":ZONE,"status":"active","name":"shadowops.dpdns.org","account":{"id":ACCOUNT}}]
        self.calls=[]
        self.partial=False
        self.fail_put=False

    def call(self, method, path, payload=None):
        self.calls.append((method,path))
        plain,_,query=path.partition("?")
        def result(value):
            return {"success":True,"result":copy.deepcopy(value)}
        def collection(rows):
            assert parse_qs(query)["page"]==["1"]
            return {**result(rows),"result_info":{"count":len(rows),"page":1,
                        "total_count":len(rows)+(1 if self.partial else 0),"total_pages":1}}
        if method=="GET":
            if plain=="/zones": return collection(self.zone)
            if plain==TUNNEL: return collection([self.row] if self.row else [])
            if plain==DNS: return collection(self.records)
            if plain==CONFIG: return result(self.config)
            if plain==TUNNEL+"/"+ID+"/token": return result(TOKEN)
        if method=="POST" and plain==TUNNEL:
            assert self.row is None
            self.row={"id":ID,"name":payload["name"],"config_src":"cloudflare","deleted_at":None,
                      "status":"inactive","connections":[]}
            return result(self.row)
        if method=="PUT" and plain==CONFIG:
            self.config={"tunnel_id":ID,"source":"cloudflare","version":1,"config":copy.deepcopy(payload["config"])}
            if self.fail_put: raise provider.ProviderBlocked("ambiguous response")
            return result(self.config)
        raise AssertionError((method,plain))

    def writes(self):
        return [(m,p) for m,p in self.calls if m!="GET"]


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.cf=Fake()
        self.t=provider.Tunnel(PROJECT,self.cf)
        self.fence=Mock()
        self.record=Mock()

    def prepare(self,owned=None):
        return self.t.prepare(owned,fence=self.fence,record=self.record)

    def test_exact_game_routes_exclude_health_and_non_game_paths(self):
        actual=self.t.ingress[0]
        self.assertEqual((self.t.name,self.t.host,actual["service"]),
                         ("shadowops-tactics-staging",HOST,"http://api:8080"))
        for path in ("/api/tactics/runs","/api/tactics/runs/run-"+"e"*64+"/actions",
                     "/api/tactics/runs/run-"+"f"*64+"/bootstrap"):
            self.assertIsNotNone(re.fullmatch(actual["path"],path))
        for path in ("/api/ready","/api/release","/api/health","/api/tactics/runs/evil",
                     "/api/tactics/runs/run-"+"g"*64+"/actions","/api/tactics/runs/",
                     "/api/tactics/runs/run-"+"f"*64+"/bootstrap/extra"):
            self.assertIsNone(re.fullmatch(actual["path"],path))
        self.assertEqual(self.t.ingress[-1],{"service":"http_status:404"})
        self.assertFalse(self.t.config["warp-routing"]["enabled"])

    def test_first_prepare_persists_id_before_configuration_and_never_dns(self):
        self.assertEqual(self.t.inspect(),{"project":PROJECT,"environment":"staging",
                         "tunnel":"absent","dns":"absent","writes":0,"publication_authorized":False})
        def persisted(owned):
            self.assertEqual(owned,ID)
            self.assertEqual(self.cf.writes(),[("POST",TUNNEL)])
        self.record.side_effect=persisted
        self.assertEqual(self.prepare(),(ID,TOKEN))
        self.assertEqual(self.cf.writes(),[("POST",TUNNEL),("PUT",CONFIG)])
        self.record.assert_called_once_with(ID)
        self.assertEqual(self.t.inspect(ID)["tunnel"],"converged")
        self.assertEqual(self.prepare(ID),(ID,TOKEN))
        self.assertEqual(len(self.cf.writes()),2)
        self.assertNotIn(TOKEN,json.dumps(self.t.inspect(ID)))

    def test_explicit_null_version_zero_resumes_owned_inactive_tunnel_once(self):
        self.cf.row={"id":ID,"name":self.t.name,"config_src":"cloudflare","deleted_at":None,
                     "status":"inactive","connections":[]}
        self.cf.config["config"]=None
        digest=provider.journal.resource_hash(PROJECT,"tunnel",ID)
        self.assertEqual(self.t.resolve_owned(digest),ID)
        self.assertEqual(self.t.configuration(ID),"empty")
        self.assertEqual(self.prepare(ID),(ID,TOKEN))
        self.assertEqual(self.cf.writes(),[("PUT",CONFIG)])
        self.record.assert_not_called()
        self.assertEqual(self.prepare(ID),(ID,TOKEN))
        self.assertEqual(self.cf.writes(),[("PUT",CONFIG)])

    def test_null_is_not_authority_for_existing_or_unverified_configuration(self):
        self.cf.row={"id":ID,"name":self.t.name,"config_src":"cloudflare","deleted_at":None,
                     "status":"inactive","connections":[]}
        self.cf.config["config"]=None
        self.cf.config["version"]=1
        with self.assertRaises(provider.ProviderBlocked):self.prepare(ID)
        self.cf.config["version"]=0
        del self.cf.config["config"]
        with self.assertRaises(provider.ProviderBlocked):self.prepare(ID)
        self.cf.config["config"]=None
        self.cf.row["status"]="healthy"
        with self.assertRaises(provider.ProviderBlocked):self.prepare(ID)
        self.cf.row["status"]="inactive";self.cf.row["connections"]=[{"id":"other"}]
        with self.assertRaises(provider.ProviderBlocked):self.prepare(ID)
        self.cf.row["connections"]=[]
        self.cf.records=[{"name":HOST,"content":ID+".cfargotunnel.com","type":"CNAME",
                          "proxied":True,"comment":self.t.comment}]
        with self.assertRaises(provider.ProviderBlocked):self.prepare(ID)
        self.assertEqual(self.cf.writes(),[])

    def test_hash_receipt_resolves_owned_tunnel_without_adoption(self):
        self.assertIsNone(self.t.resolve_owned(None))
        self.prepare()
        digest=provider.journal.resource_hash(PROJECT,"tunnel",ID)
        self.assertEqual(self.t.resolve_owned(digest),ID)
        for ambiguous in (None,"a"*64,"not-a-digest"):
            with self.assertRaises((provider.ProviderBlocked,provider.journal.JournalBlocked)):
                self.t.resolve_owned(ambiguous)
        self.cf.row["id"]="a2345678-1234-1234-1234-123456789abc"
        with self.assertRaises(provider.ProviderBlocked):self.t.resolve_owned(digest)

    def test_lost_create_receipt_blocks_adoption_and_configure(self):
        self.record.side_effect=RuntimeError("journal failed")
        with self.assertRaises(RuntimeError): self.prepare()
        self.assertEqual(self.cf.writes(),[("POST",TUNNEL)])
        with self.assertRaises(provider.ProviderBlocked): self.prepare()
        self.assertEqual(self.cf.writes(),[("POST",TUNNEL)])
        self.assertFalse(any(path.endswith("/token") for _,path in self.cf.calls))

    def test_ambiguous_config_write_resumes_only_exact_readback(self):
        self.cf.fail_put=True
        with self.assertRaises(provider.ProviderBlocked): self.prepare()
        self.record.assert_called_once_with(ID)
        self.assertEqual(self.prepare(ID),(ID,TOKEN))
        self.assertEqual(len(self.cf.writes()),2)
        self.cf.config["config"]["ingress"][0]["service"]="http://foreign:8080"
        with self.assertRaises(provider.ProviderBlocked): self.prepare(ID)
        self.assertEqual(len(self.cf.writes()),2)

    def test_preexisting_dns_partial_list_foreign_zone_and_active_empty_refused(self):
        self.cf.records=[{"name":HOST,"content":"elsewhere.invalid","type":"CNAME"}]
        with self.assertRaises(provider.ProviderBlocked): self.prepare()
        self.cf.records=[];self.cf.partial=True
        with self.assertRaises(provider.ProviderBlocked): self.prepare()
        self.cf.partial=False;self.cf.zone[0]["account"]["id"]="d"*32
        with self.assertRaises(provider.ProviderBlocked): self.prepare()
        self.assertEqual(self.cf.writes(),[])
        self.cf.zone[0]["account"]["id"]=ACCOUNT
        self.cf.row={"id":ID,"name":self.t.name,"config_src":"cloudflare","deleted_at":None,
                     "status":"healthy","connections":[{"id":"other"}]}
        with self.assertRaises(provider.ProviderBlocked): self.prepare(ID)
        self.assertEqual(self.cf.writes(),[])

    def test_owned_dns_does_not_authorize_mutation_or_adoption(self):
        self.prepare()
        self.cf.records=[{"name":HOST,"content":ID+".cfargotunnel.com","type":"CNAME",
                          "proxied":True,"comment":self.t.comment}]
        self.assertEqual(self.t.inspect(ID)["dns"],"converged")
        self.cf.records[0]["comment"]="other owner"
        with self.assertRaises(provider.ProviderBlocked): self.prepare(ID)
        self.assertEqual(len(self.cf.writes()),2)

    def test_failed_fence_blocks_before_mutation(self):
        self.fence.side_effect=provider.ProviderBlocked("stale revision")
        with self.assertRaises(provider.ProviderBlocked): self.prepare()
        self.assertEqual(self.cf.calls,[])

    def test_response_bound_and_redacted_errors_no_redirect(self):
        class Response(io.BytesIO):
            status=200
        opener=Mock()
        client=provider.Client(ACCOUNT,TOKEN,opener=opener)
        opener.open.return_value=Response(b'{"success":true,"result":{}}')
        self.assertEqual(client.call("GET","/zones"),{"success":True,"result":{}})
        request=opener.open.call_args.args[0]
        self.assertEqual(request.full_url,"https://api.cloudflare.com/client/v4/zones")
        self.assertEqual(request.headers["Authorization"],"Bearer "+TOKEN)
        opener.open.side_effect=RuntimeError(TOKEN)
        with self.assertRaises(provider.ProviderBlocked) as exc: client.call("POST",TUNNEL,{})
        self.assertNotIn(TOKEN,str(exc.exception))
        self.assertEqual(opener.open.call_count,2)
        opener.open.side_effect=None
        opener.open.return_value=Response(b"x"*(provider.LIMIT+1))
        with self.assertRaises(provider.ProviderBlocked): client.call("GET","/zones")
        with self.assertRaises(provider.ProviderBlocked): client.call("DELETE","/zones")
        with self.assertRaises(provider.ProviderBlocked): client.call("GET","//foreign.invalid")
        self.assertIsNone(backend_redirect().redirect_request(None,None,None,None,None))


def backend_redirect():
    return provider.backend.NoRedirect()


class VaultTests(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace as NS
        from unittest.mock import patch
        from test_project_registered_backend import BUNDLE
        self.bundle=copy.deepcopy(BUNDLE)
        self.sdk=Mock()
        self.rows=[]
        self.sdk.pagination.list_call_get_all_results.side_effect=lambda *a,**k:NS(data=list(self.rows))
        self.vclient=self.sdk.vault.VaultsClient.return_value
        self.reader=self.sdk.secrets.SecretsClient.return_value
        self.models=self.sdk.vault.models
        self.models.Base64SecretContentDetails.side_effect=lambda **k:NS(**k)
        self.models.CreateSecretDetails.side_effect=lambda **k:NS(**k)
        self.create=self.sdk.vault.VaultsClientCompositeOperations.return_value.create_secret_and_wait_for_state
        self.secret_id="ocid1.vaultsecret.oc1.eu-frankfurt-1.fixture"
        def created(details,**kw):
            self.rows.append(NS(id=self.secret_id,secret_name=details.secret_name,vault_id=details.vault_id,
                    compartment_id=details.compartment_id,key_id=details.key_id,
                    lifecycle_state="ACTIVE",freeform_tags=details.freeform_tags))
            self.reader.get_secret_bundle_by_name.return_value=NS(data=NS(
                    secret_id=self.secret_id,secret_bundle_content=NS(content=details.secret_content.content)))
            return NS(data=self.rows[0])
        self.create.side_effect=created
        with patch("oci_control_plane.resolve_existing_host",return_value=("compartment","host")), \
             patch("chronicles_api_provision.resolve_vault",return_value=("vault","key","compartment")):
            self.v=provider.Vault(PROJECT,self.sdk,{"region":"eu-frankfurt-1"})
        self.fence=Mock();self.record=Mock()

    def ensure(self,owned=None,bundle=None):
        return self.v.ensure(owned,self.bundle if bundle is None else bundle,
                     fence=self.fence,record=self.record,request_id="fixture1")

    def test_create_once_and_readback_exact_private_bytes(self):
        self.assertEqual(self.v.inspect()["runtime_custody"],"absent")
        self.assertEqual(self.ensure(),self.secret_id)
        self.record.assert_called_once_with(self.secret_id)
        self.assertEqual(self.ensure(self.secret_id),self.secret_id)
        self.create.assert_called_once()
        details=self.create.call_args.args[0]
        self.assertEqual(details.secret_name,"shadowops-tactics-staging-runtime-env")
        self.assertEqual(details.freeform_tags,{"application":PROJECT,"environment":"staging",
                                                    "managed-by":"shadowops-infra"})
        self.assertEqual(len(self.create.call_args.kwargs["operation_kwargs"]["opc_retry_token"]),64)
        self.vclient.update_secret.assert_not_called()
        self.assertNotIn(self.bundle["mongo_uri"],json.dumps(self.v.inspect(self.secret_id)))

    def test_hash_receipt_resolves_owned_vault_without_reading_secret(self):
        self.assertIsNone(self.v.resolve_owned(None))
        self.ensure()
        before=self.reader.get_secret_bundle_by_name.call_count
        digest=provider.journal.resource_hash(PROJECT,"vault",self.secret_id)
        self.assertEqual(self.v.resolve_owned(digest),self.secret_id)
        for ambiguous in (None,"a"*64,"not-a-digest"):
            with self.assertRaises((provider.ProviderBlocked,provider.journal.JournalBlocked)):
                self.v.resolve_owned(ambiguous)
        self.assertEqual(self.reader.get_secret_bundle_by_name.call_count,before)
        self.rows[0].freeform_tags={"application":"foreign"}
        with self.assertRaises(provider.ProviderBlocked):self.v.resolve_owned(digest)

    def test_foreign_or_duplicate_and_lost_receipt_never_read_or_update(self):
        self.record.side_effect=RuntimeError("journal failed")
        with self.assertRaises(RuntimeError): self.ensure()
        with self.assertRaises(provider.ProviderBlocked): self.ensure()
        self.reader.get_secret_bundle_by_name.assert_not_called()
        self.rows[0].freeform_tags={"application":"foreign"}
        with self.assertRaises(provider.ProviderBlocked): self.ensure(self.secret_id)
        self.rows.append(self.rows[0])
        with self.assertRaises(provider.ProviderBlocked): self.ensure(self.secret_id)
        self.create.assert_called_once()
        self.vclient.update_secret.assert_not_called()

    def test_drifted_payload_or_wrong_id_blocks_without_rewriting(self):
        self.ensure()
        from types import SimpleNamespace as NS
        previous=self.reader.get_secret_bundle_by_name.return_value.data
        previous.secret_id="ocid1.vaultsecret.oc1.foreign"
        with self.assertRaises(provider.ProviderBlocked): self.ensure(self.secret_id)
        previous.secret_id=self.secret_id
        previous.secret_bundle_content=NS(content="e30=")
        with self.assertRaises(provider.ProviderBlocked): self.ensure(self.secret_id)
        self.create.assert_called_once()
        self.vclient.update_secret.assert_not_called()

    def test_invalid_bundle_blocks_before_inventory_or_create(self):
        for changes in ({"environment":"production"},{"mongo_uri":"wrong"},
                        {"identity_service_proof":"other"},{"tunnel_token":"bad"}):
            with self.assertRaises(provider.backend.BackendBlocked):
                self.ensure(bundle={**self.bundle,**changes})
        self.sdk.pagination.list_call_get_all_results.assert_not_called()
        self.create.assert_not_called()
