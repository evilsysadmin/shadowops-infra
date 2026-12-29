"""Private OCI object custody tests; no provider credentials or network."""
from datetime import timedelta
from email.utils import format_datetime
from io import BytesIO
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

from test_a1_registered_backup import NOW, KEY, release, gate, backup, pkg
import a1_registered_backup_remote as remote
import a1_registered_release_data as data

COMPARTMENT="ocid1.compartment.oc1..syntheticfixture"
NAMESPACE="fixture-account"

def response(data=None, **kw):
    return NS(data=data,headers=kw.pop("headers",{}),status=kw.pop("status",200),**kw)

class ObjectStore:
    def __init__(self):
        self.bucket=NS(name=remote.BUCKET,namespace=NAMESPACE,compartment_id=COMPARTMENT,
                       public_access_type="NoPublicAccess",storage_tier="Standard",versioning="Disabled",
                       freeform_tags=dict(remote.TAGS))
        self.rule=NS(display_name=remote.RULE,duration=NS(time_amount=8,time_unit="DAYS"),
                     id="fixture",time_modified=NOW-timedelta(days=1),time_rule_locked=None)
        self.objects={}
        self.pars=[]
        self.page=None
        self.puts=0
        self.ambiguous=False
        self.modified=NOW
    def get_namespace(self):return response(NAMESPACE)
    def get_bucket(self,ns,bucket):
        assert (ns,bucket)==(NAMESPACE,remote.BUCKET)
        return response(self.bucket)
    def list_preauthenticated_requests(self,ns,bucket,**kw):
        assert kw=={"limit":1}
        return response(self.pars)
    def list_retention_rules(self,ns,bucket,**kw):
        assert kw=={}
        return response(NS(items=[self.rule]))
    def list_objects(self,ns,bucket,**kw):
        assert kw=={"fields":"name,size","limit":remote.MAX_OBJECTS+1}
        return response(NS(objects=[NS(name=k,size=len(v)) for k,v in self.objects.items()],next_start_with=self.page))
    def put_object(self,ns,bucket,name,body,**kw):
        assert (ns,bucket)==(NAMESPACE,remote.BUCKET)
        assert kw["if_none_match"]=="*" and kw["content_type"]=="application/octet-stream" and kw["retry_strategy"]=="none"
        assert kw["content_length"]==len(body) and name not in self.objects
        assert body.startswith(backup.MAGIC)
        self.puts+=1;self.objects[name]=body
        if self.ambiguous:raise RuntimeError("ambiguous response")
        return response()
    def get_object(self,ns,bucket,name):
        blob=self.objects[name]
        raw=BytesIO(blob)
        return response(NS(raw=raw,close=raw.close),headers={"content-length":str(len(blob)),
                         "last-modified":format_datetime(self.modified,usegmt=True)})

class RemoteTest(unittest.TestCase):
    def setUp(self):
        self.store=ObjectStore()
        self.tx=gate.transaction("registered-tactics",release(2,"b"),release(1,"a"))
        self.rows=backup.exact_rows([{"_id":"fixture","state":"private-checkpoint"}])
        self.blob=backup.seal(self.tx,self.rows,KEY,NOW,NOW+timedelta(days=8))
    def preserve(self,**params):
        args=dict(now=NOW,budget=lambda n:True,no_retry="none")
        return remote.preserve(self.store,COMPARTMENT,self.tx,self.blob,KEY,**{**args,**params})
    def test_pinned_oci_retention_interface_without_network(self):
        import os
        try:import oci
        except ImportError:
            if os.environ.get("REQUIRE_OCI_SDK_CONTRACT")=="1":self.fail("pinned OCI SDK missing")
            self.skipTest("OCI SDK optional outside pinned fixture")
        self.assertEqual(oci.__version__,"2.185.2")
        client=object.__new__(oci.object_storage.ObjectStorageClient)
        client.base_client=Mock();client.retry_strategy=False
        client.base_client.get_preferred_retry_strategy.return_value=False
        rule=oci.object_storage.models.RetentionRule(display_name=remote.RULE,
            duration=oci.object_storage.models.Duration(time_amount=8,time_unit="DAYS"),
            id="fixture",time_modified=NOW-timedelta(days=1),time_rule_locked=None)
        client.base_client.call_api.return_value=response(oci.object_storage.models.RetentionRuleCollection(items=[rule]))
        with self.assertRaises(ValueError):client.list_retention_rules(NAMESPACE,remote.BUCKET,limit=2)
        client.base_client.call_api.assert_not_called()
        self.store.list_retention_rules=client.list_retention_rules
        self.assertEqual(remote.policy(self.store,COMPARTMENT)[0],NAMESPACE)
        self.assertEqual(client.base_client.call_api.call_args.kwargs["query_params"],{})
        client.base_client.call_api.return_value=response(NS(items=[rule]),headers={"opc-next-page":"page"})
        with self.assertRaises(pkg.Blocked):remote.policy(self.store,COMPARTMENT)
        client.base_client.call_api.return_value=response(NS(items=[rule,rule]))
        with self.assertRaises(pkg.Blocked):remote.policy(self.store,COMPARTMENT)

    def test_exact_create_only_and_retry_readback(self):
        budget=Mock(return_value=True)
        result=self.preserve(budget=budget)
        budget.assert_called_once_with(len(self.blob))
        self.assertEqual(self.preserve(budget=Mock(side_effect=AssertionError())),result)
        self.assertEqual(self.store.puts,1)
        self.assertEqual(result["ciphertext_sha256"],pkg.digest(self.blob))
        self.assertFalse(result["retention_locked"])
        self.assertNotIn("private-checkpoint",str(result))
    def test_ambiguous_put_can_only_observe_on_next_call(self):
        self.store.ambiguous=True
        with self.assertRaises(RuntimeError):self.preserve()
        self.store.ambiguous=False
        self.assertTrue(self.preserve()["remote_readback_verified"])
        self.assertEqual(self.store.puts,1)
    def test_wrong_bucket_public_link_cost_and_incomplete_inventory_block_before_put(self):
        for field,value in (("public_access_type","ObjectRead"),("compartment_id","other"),
                            ("storage_tier","Archive"),("versioning","Enabled"),("freeform_tags",{})):
            prior=getattr(self.store.bucket,field);setattr(self.store.bucket,field,value)
            with self.assertRaises(pkg.Blocked):self.preserve()
            setattr(self.store.bucket,field,prior)
        self.store.pars=[object()]
        with self.assertRaises(pkg.Blocked):self.preserve()
        self.store.pars=[];self.store.page="more"
        with self.assertRaises(pkg.Blocked):self.preserve()
        self.store.page=None
        with self.assertRaises(pkg.Blocked):self.preserve(budget=lambda _:False)
        with patch.object(remote,"BUCKET_CAP",len(self.blob)-1):
            with self.assertRaises(pkg.Blocked):self.preserve()
        self.assertEqual(self.store.puts,0)
    def test_retention_and_different_ciphertext_block(self):
        self.store.rule.duration.time_amount=6
        with self.assertRaises(pkg.Blocked):self.preserve()
        self.store.rule.duration.time_amount=8
        self.preserve()
        self.store.modified=NOW-timedelta(seconds=1)
        with self.assertRaises(pkg.Blocked):self.preserve()
        self.store.modified=NOW
        self.store.objects[remote.object_name(self.tx)]=b"x"*len(self.blob)
        with self.assertRaises(pkg.Blocked):self.preserve()
        self.assertEqual(self.store.puts,1)
    def test_gate_requires_exact_remote_ciphertext_and_restore(self):
        result=self.preserve()
        local={"logical_sha256":backup.logical_digest(self.rows),"ciphertext_sha256":pkg.digest(self.blob),
               "created_at":backup.iso(NOW),"retained_until":backup.iso(NOW+timedelta(days=8))}
        receipt=remote.combine_private_receipt(self.tx,local,result,isolated=True,now=NOW)
        self.assertTrue(data.backup_matches(receipt,self.tx,NOW))
        for changed in ({**result,"ciphertext_sha256":"sha256:"+"a"*64},
                        {**result,"remote_readback_verified":False},
                        {**result,"retention_rule_observed":False}):
            with self.assertRaises(pkg.Blocked):remote.combine_private_receipt(self.tx,local,changed,isolated=True,now=NOW)
        with self.assertRaises(pkg.Blocked):remote.combine_private_receipt(self.tx,local,result,isolated=False,now=NOW)

if __name__=="__main__":unittest.main()
