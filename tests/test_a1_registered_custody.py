import sys
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_custody as c
import a1_registered_storage_probe as p

ROOT="ocid1.tenancy.oc1."+"a"*32
STAGING="ocid1.compartment.oc1."+"b"*32
INSTANCE="ocid1.instance.oc1.eu-frankfurt-1."+"c"*32
GROUP="ocid1.dynamicgroup.oc1."+"d"*32
NAMESPACE="fixture"
def response(data,headers=None): return NS(data=data,headers=headers or {})

class Bucket(unittest.TestCase):
    def setUp(self):
        self.client=Mock()
        self.client.list_buckets.return_value=response([NS(name=p.BUCKET)])
        self.value=NS(name=p.BUCKET,namespace=NAMESPACE,compartment_id=STAGING,approximate_size=0,
                      public_access_type="NoPublicAccess",storage_tier="Standard",versioning="Disabled",
                      freeform_tags=p.TAGS,auto_tiering="Disabled",replication_enabled=False,is_read_only=False,object_lifecycle_policy_etag=None,
                      object_events_enabled=False,kms_key_id=None)
        self.client.get_bucket.return_value=response(self.value)
        self.client.list_preauthenticated_requests.return_value=response([])
        self.client.list_multipart_uploads.return_value=response([])
        self.client.list_objects.return_value=response(NS(objects=[],next_start_with=None))
        self.client.list_retention_rules.return_value=response(NS(items=[]))
    def state(self):return c.empty_bucket(self.client,NAMESPACE,STAGING)
    def test_empty_then_unlocked_exact(self):
        self.assertEqual(self.state(),"empty-no-rule")
        rule=NS(display_name=p.RULE,duration=NS(time_amount=8,time_unit="DAYS"),time_rule_locked=None)
        self.client.list_retention_rules.return_value=response(NS(items=[rule]))
        self.assertEqual(self.state(),"exact")
        rule.time_rule_locked="locked"
        with self.assertRaises(p.Blocked):self.state()
        self.client.list_buckets.return_value=response([])
        self.assertEqual(self.state(),"absent")
    def test_documented_null_auto_tiering_default_and_explicit_enabled_rejected(self):
        self.value.auto_tiering=None
        self.assertEqual(self.state(),"empty-no-rule")
        self.value.auto_tiering="InfrequentAccess"
        self.assertEqual(p.reserved_shape(self.client,NAMESPACE,self.value),"auto-tiering-enabled")
        with self.assertRaises(p.Blocked):self.state()
        self.value.auto_tiering="UNKNOWN_ENUM_VALUE"
        self.assertEqual(p.reserved_shape(self.client,NAMESPACE,self.value),"auto-tiering-unverified")
        with self.assertRaises(p.Blocked):self.state()
        self.value.auto_tiering=None
        self.client.list_objects.return_value=response(NS(objects=[NS(name="private")],next_start_with=None))
        with self.assertRaises(p.Blocked):self.state()

    def test_missing_approximate_size_accepted_only_after_exact_empty_proof(self):
        self.value.approximate_size=None
        self.assertEqual(self.state(),"empty-no-rule")
        self.client.list_objects.return_value=response(NS(objects=[NS(name="private")],next_start_with=None))
        with self.assertRaises(p.Blocked):self.state()
        self.client.list_objects.return_value=response(NS(objects=[],next_start_with=None))
        self.client.list_multipart_uploads.return_value=response([NS(id="pending")])
        with self.assertRaises(p.Blocked):self.state()

    def test_nonempty_public_or_collision_refused(self):
        for field,bad in (("approximate_size",1),("public_access_type","ObjectRead"),
                          ("versioning","Enabled"),("auto_tiering","InfrequentAccess"),
                          ("replication_enabled",True),("object_events_enabled",True),("kms_key_id","other-key")):
            before=getattr(self.value,field)
            setattr(self.value,field,bad)
            with self.assertRaises(p.Blocked):self.state()
            setattr(self.value,field,before)
        self.client.list_buckets.return_value=response([NS(name=p.BUCKET.upper())])
        with self.assertRaises(p.Blocked):self.state()
    def test_partial_or_policy_refused(self):
        self.client.list_objects.return_value=response(NS(objects=[],next_start_with="next"))
        with self.assertRaises(p.Blocked):self.state()
        self.client.list_objects.return_value=response(NS(objects=[],next_start_with=None))
        self.client.list_multipart_uploads.return_value=response([NS(id="pending")])
        with self.assertRaises(p.Blocked):self.state()
        self.client.list_multipart_uploads.return_value=response([])
        self.value.object_lifecycle_policy_etag="unexpected"
        with self.assertRaises(p.Blocked):self.state()

class Reconcile(unittest.TestCase):
    def setUp(self):
        self.sdk=Mock()
        self.config={"tenancy":ROOT,"region":"eu-frankfurt-1"}
        self.client=self.sdk.object_storage.ObjectStorageClient.return_value
        self.identity=self.sdk.identity.IdentityClient.return_value
        self.client.get_namespace.return_value=response(NAMESPACE)
        self.bucket="absent";self.scope="absent-no-broad-runtime-grant"
        self.plan="free-tier-no-upgrade";self.meter="reported-under-25k";self.band="under-1GiB"
        self.resolve=Mock(return_value=(STAGING,INSTANCE));self.fence=Mock()
        self.patch1=patch.object(c,"empty_bucket",side_effect=lambda *a:self.bucket)
        self.patch2=patch.object(p,"iam_scope",side_effect=lambda *a:self.scope)
        self.patch1.start();self.patch2.start()
        self.addCleanup(self.patch1.stop);self.addCleanup(self.patch2.stop)
        self.client.create_bucket.side_effect=lambda *a,**kw:setattr(self,"bucket","empty-no-rule")
        self.client.create_retention_rule.side_effect=lambda *a,**kw:setattr(self,"bucket","exact")
        self.identity.create_dynamic_group.side_effect=lambda *a,**kw:setattr(self,"scope","partial-no-broad-runtime-grant")
        self.identity.create_policy.side_effect=lambda *a,**kw:setattr(self,"scope","exact-no-broad-runtime-grant")
        self.identity.list_dynamic_groups.return_value=response([NS(name=p.GROUP,compartment_id=ROOT,
            lifecycle_state="ACTIVE",matching_rule=p.matching_rule(INSTANCE),id=GROUP)])
        self.identity.get_dynamic_group.side_effect=lambda ident:response(self.identity.list_dynamic_groups.return_value.data[0])
    def observe(self,*args):
        return {"subscription_plan":self.plan,"home_region_verified":True,
                "aggregate_approximate_storage":self.band,"reported_request_meter":self.meter,
                "iam_scope":self.scope,"bucket":{"present":self.bucket!="absent","policy_exact":self.bucket=="exact"}}
    def apply(self):return c.reconcile(self.sdk,self.config,self.fence,observe=self.observe,resolve=self.resolve)
    def no_other_changes(self):
        for name in ("put_object","delete_object","delete_bucket","update_bucket","update_retention_rule","create_preauthenticated_request"):
            getattr(self.client,name).assert_not_called()
        for name in ("update_dynamic_group","update_policy","delete_policy","create_auth_token"):
            getattr(self.identity,name).assert_not_called()
    def test_create_once_then_idempotent(self):
        out=self.apply()
        self.assertEqual(out["created"],["bucket","retention","group","policy"])
        self.assertEqual(out["object_writes"],0)
        self.assertFalse(out["account_budget_verified"])
        self.assertFalse(out["instance_access_verified"])
        self.assertEqual(self.apply()["created"],[])
        self.client.create_bucket.assert_called_once()
        self.client.create_retention_rule.assert_called_once()
        self.identity.create_dynamic_group.assert_called_once()
        self.identity.create_policy.assert_called_once()
        self.assertEqual(self.sdk.object_storage.models.CreateBucketDetails.call_args.kwargs["public_access_type"],"NoPublicAccess")
        self.assertEqual(self.sdk.object_storage.models.Duration.call_args.kwargs,{"time_amount":8,"time_unit":"DAYS"})
        self.assertEqual(self.sdk.identity.models.CreateDynamicGroupDetails.call_args.kwargs["matching_rule"],p.matching_rule(INSTANCE))
        self.assertEqual(self.sdk.identity.models.CreatePolicyDetails.call_args.kwargs["statements"],p.policy_statements(GROUP,STAGING))
        self.no_other_changes()
    def test_create_policy_reuses_only_equivalent_exact_group(self):
        self.bucket="exact";self.scope="partial-no-broad-runtime-grant"
        group=self.identity.list_dynamic_groups.return_value.data[0]
        group.matching_rule=f"ALL {{instance.id = '{INSTANCE}'}}"
        self.assertEqual(self.apply()["created"],["policy"])
        self.client.create_bucket.assert_not_called();self.identity.create_dynamic_group.assert_not_called()
        self.identity.create_policy.assert_called_once()
        self.scope="partial-no-broad-runtime-grant"
        group.matching_rule=f"ANY {{instance.id = '{INSTANCE}', instance.compartment.id = 'other'}}"
        with self.assertRaises(p.Blocked):self.apply()
        self.identity.create_policy.assert_called_once()

    def test_paid_budget_or_broad_grants_block_all_mutations(self):
        for field,bad in (("plan","paid-or-upgrade"),("meter","unverified"),("band","under-10GiB"),
                          ("scope","potential-broad-runtime-grant")):
            before=getattr(self,field);setattr(self,field,bad)
            with self.assertRaises(p.Blocked):self.apply()
            setattr(self,field,before)
        self.client.create_bucket.assert_not_called();self.identity.create_policy.assert_not_called()
        self.no_other_changes()
    def test_ambiguity_after_create_never_retries(self):
        self.client.create_bucket.side_effect=RuntimeError("ambiguous create")
        with self.assertRaises(RuntimeError):self.apply()
        self.client.create_bucket.assert_called_once()
        self.client.create_retention_rule.assert_not_called()
        self.identity.create_dynamic_group.assert_not_called()
    def test_free_plan_rechecked_before_group(self):
        def retention(*a,**kw):
            self.bucket="exact";self.plan="paid-or-upgrade"
        self.client.create_retention_rule.side_effect=retention
        with self.assertRaises(p.Blocked):self.apply()
        self.identity.create_dynamic_group.assert_not_called()
        self.identity.create_policy.assert_not_called()
    def test_superseded_owner_or_host_blocks(self):
        self.fence.side_effect=p.Blocked("superseded")
        with self.assertRaises(p.Blocked):self.apply()
        self.client.create_bucket.assert_not_called()
        self.fence.side_effect=None
        self.resolve.side_effect=[(STAGING,INSTANCE),(STAGING,INSTANCE+"x")]
        with self.assertRaises(p.Blocked):self.apply()
        self.client.create_bucket.assert_not_called()

if __name__=="__main__":unittest.main()
