import sys
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import a1_registered_storage_probe as p

ROOT='ocid1.tenancy.oc1.'+'a'*32
STAGING='ocid1.compartment.oc1.'+'b'*32
OTHER='ocid1.compartment.oc1.'+'c'*32
NAMESPACE='fixture'
REGION='eu-frankfurt-1'
def response(value,headers=None):return NS(data=value,headers=headers or {})


class Inventory(unittest.TestCase):
    def setUp(self):
        self.sdk=Mock()
        self.identity=self.sdk.identity.IdentityClient.return_value
        self.client=self.sdk.object_storage.ObjectStorageClient.return_value
        self.config={'region':REGION,'tenancy':ROOT}
        self.identity.list_region_subscriptions.return_value=response([NS(is_home_region=True,region_name=REGION,status='READY')])
        self.identity.list_compartments.return_value=response([NS(id=STAGING),NS(id=OTHER)])
        self.client.get_namespace.return_value=response(NAMESPACE)
        self.client.list_buckets.side_effect=lambda n,c,**kw:response([NS(name='fixture-unrelated')]) if c==OTHER else response([])
        self.client.get_bucket.side_effect=lambda n,name,**kw:response(NS(name=name,namespace=n,compartment_id=OTHER,approximate_size=1024))
        self.host=patch.object(p.control,'resolve_existing_host',return_value=(STAGING,'synthetic'))
        self.host.start();self.addCleanup(self.host.stop)

    def verify(self):return p.observe(self.sdk,self.config)

    def test_absence_exact_scope_and_coarse_account_only(self):
        out=self.verify()
        self.assertEqual(out['bucket'],{'present':False,'policy_exact':False,'below_dedicated_cap':False})
        self.assertEqual(out['aggregate_approximate_storage'],'under-1GiB')
        self.assertFalse(out['account_budget_verified'])
        self.assertFalse(out['monthly_requests_verified'])
        self.assertEqual(out['writes'],0)
        self.assertNotIn('fixture-unrelated',str(out))
        for name in ('create_bucket','put_object','delete_object','get_object'):
            getattr(self.client,name).assert_not_called()

    def test_actual_rules_and_private_policy_verified_without_reading_data(self):
        self.client.list_buckets.side_effect=lambda n,c,**kw:response([NS(name=p.BUCKET)]) if c==STAGING else response([])
        bucket=NS(name=p.BUCKET,namespace=NAMESPACE,compartment_id=STAGING,approximate_size=512,
                  public_access_type='NoPublicAccess',storage_tier='Standard',versioning='Disabled',freeform_tags=p.TAGS)
        self.client.get_bucket.side_effect=None;self.client.get_bucket.return_value=response(bucket)
        self.client.list_preauthenticated_requests.return_value=response([])
        self.client.list_retention_rules.return_value=response(NS(items=[NS(display_name=p.RULE,duration=NS(time_amount=8,time_unit='DAYS'))]))
        self.assertTrue(self.verify()['bucket']['policy_exact'])
        self.client.list_preauthenticated_requests.return_value=response([NS(id='private')])
        self.assertFalse(self.verify()['bucket']['policy_exact'])
        bucket.public_access_type='ObjectRead'
        self.assertFalse(self.verify()['bucket']['policy_exact'])

    def test_reserved_missing_approximate_size_requires_complete_empty_inventory(self):
        bucket=NS(name=p.BUCKET,namespace=NAMESPACE,compartment_id=STAGING,approximate_size=None,
                  public_access_type="NoPublicAccess",storage_tier="Standard",versioning="Disabled",freeform_tags=p.TAGS,
                  auto_tiering="Disabled",replication_enabled=False,is_read_only=False,object_lifecycle_policy_etag=None,
                  object_events_enabled=False,kms_key_id=None)
        self.client.list_objects.return_value=response(NS(objects=[],next_start_with=None))
        self.client.list_multipart_uploads.return_value=response([])
        self.client.list_preauthenticated_requests.return_value=response([])
        self.client.list_retention_rules.return_value=response(NS(items=[]))
        self.client.list_buckets.side_effect=lambda n,c,**kw:response([NS(name=p.BUCKET)]) if c==STAGING else response([])
        self.client.get_bucket.side_effect=None
        self.client.get_bucket.return_value=response(bucket)
        out=self.verify()
        self.assertEqual(out["bucket_shape"],"empty-no-rule")
        self.assertEqual(out["aggregate_approximate_storage"],"under-1GiB")
        self.assertTrue(out["bucket"]["below_dedicated_cap"])
        self.assertFalse(out["account_budget_verified"])
        self.client.list_objects.return_value=response(NS(objects=[NS(name="secret-object")],next_start_with=None))
        out=self.verify()
        self.assertEqual(out["bucket_shape"],"nonempty-or-size-unverified")
        self.assertFalse(out["bucket"]["below_dedicated_cap"])
        self.assertEqual(out["aggregate_approximate_storage"],"unverified")
        self.assertNotIn("secret-object",str(out))
        self.client.list_objects.return_value=response(NS(objects=[],next_start_with=None))
        self.client.list_multipart_uploads.return_value=response([],{"opc-next-page":"page"})
        self.assertFalse(self.verify()["bucket"]["below_dedicated_cap"])
        bucket.name="unrelated"
        with self.assertRaises(p.Blocked):p.observed_size(self.client,NAMESPACE,bucket)

    def test_occupied_registered_custody_exact_bounded_no_contents(self):
        bucket=NS(name=p.BUCKET,namespace=NAMESPACE,compartment_id=STAGING,approximate_size=0,
                  public_access_type="NoPublicAccess",storage_tier="Standard",versioning="Disabled",freeform_tags=p.TAGS,
                  auto_tiering=None,replication_enabled=False,is_read_only=False,object_lifecycle_policy_etag=None,
                  object_events_enabled=False,kms_key_id=None)
        name="registered-tactical/"+"d"*64+".backup"
        row=NS(name=name,size=1024)
        other=NS(name="registered-tactics/"+"e"*64+".backup",size=512)
        self.client.list_objects.return_value=response(NS(objects=[row],next_start_with=None))
        self.client.list_multipart_uploads.return_value=response([])
        self.client.list_preauthenticated_requests.return_value=response([])
        self.client.list_retention_rules.return_value=response(NS(items=[
            NS(display_name=p.RULE,duration=NS(time_amount=8,time_unit="DAYS"),time_rule_locked=None)]))
        self.client.list_buckets.side_effect=lambda n,c,**kw:response([NS(name=p.BUCKET)]) if c==STAGING else response([])
        self.client.get_bucket.side_effect=None
        self.client.get_bucket.return_value=response(bucket)
        out=self.verify()
        self.assertEqual(out["bucket_shape"],"occupied-one-exact")
        self.assertEqual(out["bucket"],{"present":True,"policy_exact":True,"below_dedicated_cap":True})
        self.assertEqual(p.observed_size(self.client,NAMESPACE,bucket),1024)
        bucket.approximate_size=None
        self.assertEqual(p.observed_size(self.client,NAMESPACE,bucket),1024)
        self.client.list_objects.return_value=response(NS(objects=[row,other],next_start_with=None))
        self.assertEqual(self.verify()["bucket_shape"],"occupied-multiple-exact")
        self.assertEqual(p.observed_size(self.client,NAMESPACE,bucket),1536)
        bucket.approximate_size=2048
        self.assertEqual(p.observed_size(self.client,NAMESPACE,bucket),2048)
        self.assertNotIn(name,str(out))
        self.client.list_objects.assert_called_with(NAMESPACE,p.BUCKET,fields="name,size",limit=p.MAX_OBJECTS+1)
        for obj in (NS(name="unrelated",size=1),NS(name=name,size=0),NS(name=name,size=True),
                    NS(name=name,size=p.MAX_OBJECT+1)):
            self.client.list_objects.return_value=response(NS(objects=[obj],next_start_with=None))
            self.assertFalse(self.verify()["bucket"]["below_dedicated_cap"])
        self.client.list_objects.return_value=response(NS(objects=[row,row],next_start_with=None))
        self.assertFalse(self.verify()["bucket"]["below_dedicated_cap"])
        self.client.list_objects.return_value=response(NS(objects=[row],next_start_with="next"))
        self.assertFalse(self.verify()["bucket"]["below_dedicated_cap"])
        self.client.list_objects.return_value=response(NS(objects=[row],next_start_with=None),{"opc-next-page":"page"})
        self.assertFalse(self.verify()["bucket"]["below_dedicated_cap"])
        self.client.list_objects.return_value=response(NS(objects=[row],next_start_with=None))
        self.client.list_multipart_uploads.return_value=response([NS(id="pending")])
        self.assertFalse(self.verify()["bucket"]["below_dedicated_cap"])
        self.client.list_multipart_uploads.return_value=response([])
        self.client.list_objects.return_value=response(NS(objects=[
            NS(name="registered-tactical/"+format(n,"064x")+".backup",size=1)
            for n in range(p.MAX_OBJECTS)],next_start_with=None))
        self.assertFalse(self.verify()["bucket"]["below_dedicated_cap"])
        self.client.list_objects.return_value=response(NS(objects=[
            NS(name="registered-tactical/"+format(n,"064x")+".backup",size=p.MAX_OBJECT)
            for n in range(11)],next_start_with=None))
        self.assertFalse(self.verify()["bucket"]["below_dedicated_cap"])
        for method in ("get_object","put_object","delete_object","create_preauthenticated_request"):
            getattr(self.client,method).assert_not_called()

    def test_reserved_observation_failure_stays_visible_without_fabricated_size(self):
        self.client.list_buckets.side_effect=lambda n,c,**kw:response([NS(name=p.BUCKET)]) if c==STAGING else response([])
        self.client.get_bucket.side_effect=RuntimeError("private diagnostic")
        out=self.verify()
        self.assertEqual(out["bucket_shape"],"observation-unverified")
        self.assertTrue(out["bucket"]["present"])
        self.assertFalse(out["bucket"]["below_dedicated_cap"])
        self.assertNotIn("private diagnostic",str(out))

    def test_partial_account_inventory_never_claims_headroom(self):
        self.identity.list_compartments.return_value=response([NS(id=STAGING)],{'opc-next-page':'more'})
        out=self.verify()
        self.assertEqual(out['aggregate_approximate_storage'],'unverified')
        self.assertFalse(out['account_budget_verified'])
        self.assertFalse(out['bucket']['present'])

    def test_incomplete_fixed_compartment_or_wrong_home_region_blocks(self):
        self.client.list_buckets.side_effect=None
        self.client.list_buckets.return_value=response([],{'opc-next-page':'more'})
        with self.assertRaises(p.Blocked):self.verify()
        self.identity.list_region_subscriptions.return_value=response([NS(is_home_region=True,region_name='other-region',status='READY')])
        self.client.get_namespace.reset_mock()
        with self.assertRaises(p.Blocked):self.verify()
        self.client.get_namespace.assert_not_called()



class Usage(unittest.TestCase):
    def setUp(self):
        import datetime as dt
        self.sdk=Mock()
        self.client=self.sdk.usage_api.UsageapiClient.return_value
        self.config={"tenancy":ROOT,"region":REGION}
        self.now=dt.datetime(2026,12,29,tzinfo=dt.timezone.utc)
    def verify(self,rows,headers=None):
        self.client.request_summarized_usages.return_value=response(NS(items=rows),headers)
        return p.request_usage(self.sdk,self.config,now=self.now)
    def test_scoped_known_request_meter_and_no_zero_inference(self):
        row=NS(sku_part_number="B91627",unit="REQUESTS",computed_quantity=1.1)
        self.assertEqual(self.verify([row]),"reported-under-25k")
        args=self.sdk.usage_api.models.RequestSummarizedUsagesDetails.call_args.kwargs
        self.assertEqual(args["query_type"],"USAGE_ONLY")
        self.assertEqual(args["granularity"],"DAILY")
        self.assertIs(args["is_aggregate_by_time"],True)
        self.assertEqual(args["group_by"],["skuPartNumber","unit"])
        self.assertEqual({x.kwargs["value"] for x in self.sdk.usage_api.models.Dimension.call_args_list},{"B91627","B88323"})
        self.assertEqual(self.verify([]),"no-meter-rows")
        row.computed_quantity=2.5
        self.assertEqual(self.verify([row]),"reported-at-or-above-25k")
    def test_deny_partial_unknown_and_negative_values(self):
        row=NS(sku_part_number="B91627",unit="REQUESTS",computed_quantity=1)
        self.assertEqual(self.verify([row],{"opc-next-page":"more"}),"incomplete-meter-page")
        self.assertEqual(self.verify([row,row]),"duplicate-meter")
        row.unit="USD"
        self.assertEqual(self.verify([row]),"unrecognized-meter")
        row.unit="REQUESTS";row.computed_quantity=-2
        self.assertEqual(self.verify([row]),"invalid-meter-quantity")

    def test_only_fixed_request_failure_categories_are_reported(self):
        class ServiceError(Exception): pass
        for status,category in ((403,"meter-http-403"),(400,"meter-http-400"),
                                (429,"meter-http-429"),(503,"meter-http-503"),
                                ("403","request-transport-unverified"),(418,"request-transport-unverified")):
            error=ServiceError("private diagnostic must not leave the runner")
            error.status=status
            self.client.request_summarized_usages.side_effect=error
            self.assertEqual(p.request_usage(self.sdk,self.config,now=self.now),category)
            self.assertIn(category,p.METER_RESULTS)
        self.client.request_summarized_usages.side_effect=None
        self.sdk.usage_api.UsageapiClient.side_effect=RuntimeError("private")
        self.assertEqual(p.request_usage(self.sdk,self.config,now=self.now),"request-client-unverified")
        self.sdk.usage_api.models.Filter.side_effect=RuntimeError("private")
        self.assertEqual(p.request_usage(self.sdk,self.config,now=self.now),"request-model-unverified")

class SubscriptionPlan(unittest.TestCase):
    def setUp(self):
        self.sdk=Mock()
        self.client=self.sdk.osp_gateway.SubscriptionServiceClient.return_value
        self.config={"tenancy":ROOT,"region":REGION}
        self.row=NS(plan_type="FREE_TIER",upgrade_state="PROMO",is_intent_to_pay=False,
                    time_plan_upgrade=None,payment_options="must-not-leak")
    def verify(self,rows,headers=None):
        self.client.list_subscriptions.return_value=response(NS(items=rows),headers)
        return p.subscription_plan(self.sdk,self.config)
    def test_exact_free_plan_and_no_payment_access(self):
        self.assertEqual(self.verify([self.row]),"free-tier-no-upgrade")
        self.assertEqual(self.client.list_subscriptions.call_args.args,(REGION,ROOT))
        self.client.get_subscription.assert_not_called()
        self.client.pay_subscription.assert_not_called()
        self.client.update_subscription.assert_not_called()
    def test_ambiguous_invalid_or_paid_cannot_admit(self):
        self.assertEqual(self.verify([]),"unverified")
        self.assertEqual(self.verify([self.row,self.row]),"unverified")
        self.assertEqual(self.verify([self.row],{"opc-next-page":"page"}),"unverified")
        for field,value in (("plan_type","PAYG"),("upgrade_state","SUBMITTED"),
                            ("is_intent_to_pay",True),("time_plan_upgrade","date")):
            before=getattr(self.row,field)
            setattr(self.row,field,value)
            self.assertEqual(self.verify([self.row]),"paid-or-upgrade")
            setattr(self.row,field,before)
        self.row.is_intent_to_pay=None
        self.assertEqual(self.verify([self.row]),"unverified")
        self.row.upgrade_state="UNKNOWN_ENUM_VALUE"
        self.assertEqual(self.verify([self.row]),"unverified")
    def test_provider_error_only_whitelisted_status(self):
        class ServiceError(Exception): pass
        exc=ServiceError("private billing response")
        exc.status=403
        self.client.list_subscriptions.side_effect=exc
        self.assertEqual(p.subscription_plan(self.sdk,self.config),"plan-http-403")


class IAMScope(unittest.TestCase):
    def setUp(self):
        self.sdk=Mock()
        self.identity=Mock()
        self.instance="ocid1.instance.oc1.eu-frankfurt-1."+"d"*32
        self.groupid="ocid1.dynamicgroup.oc1."+"e"*32
        self.config={"tenancy":ROOT,"region":REGION}
        self.identity.list_dynamic_groups.return_value=response([])
        self.identity.get_dynamic_group.side_effect=lambda ident:response(self.identity.list_dynamic_groups.return_value.data[0])
        self.identity.get_compartment.return_value=response(NS(id=STAGING,compartment_id=ROOT,lifecycle_state="ACTIVE"))
        self.policies={ROOT:[],STAGING:[]}
        self.identity.list_policies.side_effect=lambda c,**kw:response(self.policies[c])
    def plan(self):
        return p.iam_scope(self.sdk,self.config,self.identity,ROOT,STAGING,self.instance)
    def row(self,c,name,statements):
        return NS(compartment_id=c,name=name,statements=statements,lifecycle_state="ACTIVE")
    def group(self,rule=None):
        self.identity.list_dynamic_groups.return_value=response([NS(name=p.GROUP,compartment_id=ROOT,
             id=self.groupid,lifecycle_state="ACTIVE",matching_rule=rule or p.matching_rule(self.instance))])
    def test_absence_partial_and_exact(self):
        self.policies[ROOT]=[self.row(ROOT,"human-admin",["Allow group Administrators to manage all-resources in tenancy"])]
        self.assertEqual(self.plan(),"absent-no-broad-runtime-grant")
        self.group()
        self.assertEqual(self.plan(),"partial-no-broad-runtime-grant")
        statements=p.policy_statements(self.groupid,STAGING)
        self.assertIn("OBJECT_CREATE",statements[1])
        self.assertIn("OBJECT_READ",statements[1])
        self.assertNotIn("OBJECT_OVERWRITE",str(statements))
        self.assertNotIn("OBJECT_DELETE",str(statements))
        self.assertNotIn("PAR_MANAGE",str(statements))
        self.policies[STAGING]=[self.row(STAGING,p.POLICY,statements)]
        self.assertEqual(self.plan(),"exact-no-broad-runtime-grant")
        for mutation in ("create_dynamic_group","create_policy","update_policy","update_dynamic_group","delete_policy"):
            getattr(self.identity,mutation).assert_not_called()
    def test_conflicting_reserved_group_or_policy(self):
        self.group("instance.compartment.id = 'broad'")
        self.assertEqual(self.plan(),"reserved-group-rule-mismatch")
        self.group()
        self.policies[STAGING]=[self.row(STAGING,p.POLICY,["Allow dynamic-group x to manage all-resources in tenancy"])]
        self.assertEqual(self.plan(),"conflicting-reserved-resource")
    def test_semantically_exact_single_instance_only_and_finite_group_diagnosis(self):
        for rule in (p.matching_rule(self.instance),f"ANY {{ instance.id = '{self.instance}' }}",
                     f"all{{instance.id='{self.instance}'}}"):
            self.group(rule)
            self.assertEqual(self.plan(),"partial-no-broad-runtime-grant")
        for rule in (f"ANY {{instance.id = '{self.instance}', instance.compartment.id = 'other'}}",
                     f"ALL {{instance.id = '{self.instance}', instance.id != 'other'}}",
                     f"instance.id != '{self.instance}'",f"instance.id = '{self.instance}x'"):
            self.group(rule)
            self.assertIn(self.plan(),("reserved-group-rule-mismatch","reserved-group-rule-other-syntax"))
        self.group()
        g=self.identity.list_dynamic_groups.return_value.data[0]
        g.lifecycle_state="CREATING"
        self.assertEqual(self.plan(),"reserved-group-state-pending")
        g.lifecycle_state="ACTIVE";g.compartment_id=OTHER
        self.assertEqual(self.plan(),"reserved-group-tenancy-conflict")
        g.compartment_id=ROOT;g.id="foreign"
        self.assertEqual(self.plan(),"reserved-group-id-unverified")

    def test_authoritative_get_exact_id_and_finite_rule_diagnostics(self):
        self.group()
        listed=self.identity.list_dynamic_groups.return_value.data[0]
        detail=NS(**vars(listed))
        listed.matching_rule=None
        self.identity.get_dynamic_group.side_effect=lambda ident:response(detail)
        self.assertEqual(self.plan(),"partial-no-broad-runtime-grant")
        self.identity.get_dynamic_group.assert_called_with(self.groupid)
        detail.matching_rule=None
        self.assertEqual(self.plan(),"reserved-group-rule-missing")
        detail.matching_rule=f'instance.id = "{self.instance}"'
        self.assertEqual(self.plan(),"reserved-group-rule-doublequote-exact")
        detail.matching_rule=f"resource.id = '{self.instance}'"
        self.assertEqual(self.plan(),"reserved-group-rule-resourceid-exact")
        detail.matching_rule=f"ANY {{instance.id = '{self.instance}', instance.compartment.id = 'other'}}"
        self.assertEqual(self.plan(),"reserved-group-rule-other-syntax")
        detail.matching_rule=p.matching_rule(self.instance)
        detail.id=self.groupid+"x"
        self.assertEqual(self.plan(),"reserved-group-detail-id-changed")

    def test_broad_runtime_grants_block_even_if_reserved_is_absent(self):
        for statement in (
            "Allow dynamic-group other to manage object-family in tenancy",
            "Allow any-user to read buckets in tenancy",
            "Allow any-group to {OBJECT_READ} in tenancy",
            "Admit any-user of tenancy foreign to manage objects in tenancy",
            "Allow service example to manage all-resources in tenancy",
            "Allow dynamic-group other to read objects in tenancy where target.bucket.name='SHADOWOPS-STAGING-REGISTERED-BACKUPS'",
        ):
            self.policies[ROOT]=[self.row(ROOT,"fixture",[statement])]
            self.assertEqual(self.plan(),"potential-broad-runtime-grant",statement)
        self.policies[ROOT]=[self.row(ROOT,"fixture",[
            "Allow dynamic-group other to read objects in tenancy where target.bucket.name='other-bucket'",
            "Allow dynamic-group other to read secret-family in tenancy"])]
        self.assertEqual(self.plan(),"absent-no-broad-runtime-grant")
    def test_incomplete_or_cycle_fails_closed(self):
        self.identity.list_policies.side_effect=lambda c,**kw:response([],{"opc-next-page":"private"})
        self.assertEqual(self.plan(),"unverified")
        self.identity.get_compartment.return_value=response(NS(id=STAGING,compartment_id=STAGING,lifecycle_state="ACTIVE"))
        self.assertEqual(self.plan(),"unverified")


class RetentionDiagnostic(unittest.TestCase):
    def setUp(self):
        self.client=Mock()
    def verify(self,rows,headers=None):
        self.client.list_retention_rules.return_value=response(NS(items=rows),headers)
        return p.retention_shape(self.client,NAMESPACE)
    def test_exact_or_unverifiable_retention(self):
        self.assertEqual(self.verify([]),"empty-no-rule")
        self.assertEqual(self.verify(None),"retention-list-null")
        self.assertEqual(self.verify({}),"retention-list-malformed")
        self.assertEqual(self.verify([],{"opc-next-page":"private"}),"retention-list-incomplete")
        rule=NS(display_name=p.RULE,duration=NS(time_amount=8,time_unit="DAYS"),time_rule_locked=None)
        self.assertEqual(self.verify([rule]),"empty-exact")
        rule.time_rule_locked="locked"
        self.assertEqual(self.verify([rule]),"retention-rule-mismatch")
        self.assertEqual(self.verify([rule,rule]),"retention-rule-mismatch")
    def test_error_codes_never_infer_empty(self):
        class ServiceError(Exception):pass
        err=ServiceError("private provider response")
        for status in (400,403,404):
            err.status=status
            self.client.list_retention_rules.side_effect=err
            self.assertEqual(p.retention_shape(self.client,NAMESPACE),f"retention-http-{status}")
            self.client.list_retention_rules.assert_called_with(NAMESPACE,p.BUCKET)
        self.client.list_retention_rules.side_effect=ValueError("private SDK detail")
        self.assertEqual(p.retention_shape(self.client,NAMESPACE),"retention-transport-unverified")

    def test_actual_pinned_sdk_argument_contract_without_network(self):
        import os
        try:import oci
        except ImportError:
            if os.environ.get("REQUIRE_OCI_SDK_CONTRACT")=="1":self.fail("pinned OCI SDK missing")
            self.skipTest("OCI SDK optional outside pinned contract job")
        self.assertEqual(oci.__version__,"2.185.2")
        client=object.__new__(oci.object_storage.ObjectStorageClient)
        client.base_client=Mock()
        client.retry_strategy=False
        client.base_client.get_preferred_retry_strategy.return_value=False
        client.base_client.call_api.return_value=response(oci.object_storage.models.RetentionRuleCollection(items=[]))
        with self.assertRaises(ValueError):client.list_retention_rules(NAMESPACE,p.BUCKET,limit=2)
        client.base_client.call_api.assert_not_called()
        self.assertEqual(p.retention_shape(client,NAMESPACE),"empty-no-rule")
        self.assertEqual(client.base_client.call_api.call_args.kwargs["operation_name"],"list_retention_rules")
        self.assertEqual(client.base_client.call_api.call_args.kwargs["query_params"],{})



class VaultDiagnosis(unittest.TestCase):
    instance="ocid1.instance.oc1.eu-frankfurt-1."+"d"*32
    vault="ocid1.vault.oc1.eu-frankfurt-1."+"v"*32
    secret="ocid1.vaultsecret.oc1.eu-frankfurt-1."+"s"*32
    def event(self,name,status,**kw):
        return NS(data=NS(event_name=kw.get("event_name","GetSecretBundleByName"),
            identity=NS(principal_id=kw.get("instance",self.instance)),
            request=NS(action=kw.get("action","GET"),parameters={"secretName":[name]}),
            resource_id=kw.get("resource_id",None),resource_name=kw.get("resource_name",None),
            response=NS(status=status,payload={"secret":"must-not-leak"})))
    def test_exact_instance_and_target_only(self):
        runtime,backup=p.VAULT_DIAG_NAMES
        ids={runtime:None,backup:self.secret}
        events=[self.event(runtime,"200"),self.event(backup,404),
                self.event(backup,200,instance="foreign"),self.event(backup,200,action="POST"),
                self.event(backup+"-other",200)]
        self.assertEqual(p.vault_lookup_states(events,self.instance,p.VAULT_DIAG_NAMES,ids),
                         {runtime:"http-200",backup:"http-404"})
        self.assertEqual(p.vault_lookup_states(events+[self.event(None,200,resource_id=self.secret)],
            self.instance,p.VAULT_DIAG_NAMES,ids)[backup],"mixed-status")
        self.assertEqual(p.vault_lookup_states([],self.instance,p.VAULT_DIAG_NAMES,ids)[backup],"not-observed")
        self.assertEqual(p.vault_lookup_states([self.event(backup,418)],self.instance,p.VAULT_DIAG_NAMES,ids)[backup],"unverified")
    def test_metadata_only_exact_vault_scope_and_complete_list(self):
        client=Mock();name=p.VAULT_DIAG_NAMES[1]
        client.list_secrets.return_value=response([NS(id=self.secret,secret_name=name,vault_id=self.vault,
              compartment_id=STAGING,lifecycle_state="ACTIVE")])
        self.assertEqual(p.vault_secret_metadata(client,STAGING,self.vault,name),("present-active",self.secret))
        client.get_secret_bundle_by_name.assert_not_called()
        client.list_secrets.return_value.headers["opc-next-page"]="private"
        with self.assertRaises(p.Blocked):p.vault_secret_metadata(client,STAGING,self.vault,name)
        client.list_secrets.return_value=response([])
        self.assertEqual(p.vault_secret_metadata(client,STAGING,self.vault,name),("absent",None))
    def test_known_group_reference_is_not_a_permission_proof(self):
        identity=Mock();group=NS(id="ocid1.dynamicgroup.oc1."+"g"*32,name=p.GROUP,compartment_id=ROOT,
              lifecycle_state="ACTIVE",matching_rule=p.matching_rule(self.instance))
        identity.list_dynamic_groups.return_value=response([group])
        identity.get_dynamic_group.return_value=response(group)
        identity.get_compartment.return_value=response(NS(id=STAGING,compartment_id=ROOT,lifecycle_state="ACTIVE"))
        name=p.VAULT_DIAG_NAMES[1];statement=(f"Allow dynamic-group id {group.id} to read secret-bundles "
              f"in compartment id {STAGING} where target.secret.name='{name}'")
        def test(statement):
            identity.list_policies.side_effect=lambda c,**kw:response([NS(compartment_id=c,lifecycle_state="ACTIVE",statements=[statement])])
            return p.vault_policy_reference(identity,ROOT,STAGING,self.instance,name,self.secret)
        self.assertEqual(test(statement),"exact-dedicated-reference")
        self.assertEqual(test(statement.replace(group.id,"some-other-group")),"other-reference")
        self.assertEqual(test("Allow dynamic-group unrelated to read secret-family in tenancy"),"none-observed")
        identity.create_policy.assert_not_called();identity.update_policy.assert_not_called()
    def test_audit_pagination_bounded_and_pinned_sdk(self):
        import datetime as dt
        end=dt.datetime(2026,12,30,13,15,tzinfo=dt.timezone.utc);start=end-dt.timedelta(minutes=90)
        client=Mock();client.list_events.side_effect=[response([1],{"opc-next-page":"a"}),response([2])]
        self.assertEqual(p.bounded_audit_events(client,STAGING,start,end),[1,2])
        self.assertEqual(client.list_events.call_args_list[0].kwargs,{})
        self.assertEqual(client.list_events.call_args_list[1].kwargs,{"page":"a"})
        client.list_events.side_effect=[response([],{"opc-next-page":"a"})]*2
        with self.assertRaises(p.Blocked):p.bounded_audit_events(client,STAGING,start,end)
        try:import oci
        except ImportError:return
        self.assertEqual(oci.__version__,"2.185.2")
        client=object.__new__(oci.audit.AuditClient);client.base_client=Mock();client.retry_strategy=False
        client.base_client.get_preferred_retry_strategy.return_value=False
        client.base_client.call_api.return_value=response([])
        with self.assertRaises(ValueError):client.list_events(STAGING,start,end,limit=1000)
        self.assertEqual(p.bounded_audit_events(client,STAGING,start,end),[])
        self.assertEqual(client.base_client.call_api.call_args.kwargs["operation_name"],"list_events")
    def test_diagnostics_project_only_finite_metadata_no_content(self):
        import datetime as dt
        sdk=Mock();config={"region":REGION,"tenancy":ROOT}
        sdk.key_management.KmsVaultClient.return_value.list_vaults.return_value=response([
            NS(display_name=p.control.COMPARTMENT,lifecycle_state="ACTIVE",compartment_id=STAGING,id=self.vault)])
        client=sdk.vault.VaultsClient.return_value
        client.list_secrets.side_effect=lambda comp,**kw:response([NS(id=self.secret,secret_name=kw["name"],
            vault_id=self.vault,compartment_id=comp,lifecycle_state="ACTIVE")])
        audit=sdk.audit.AuditClient.return_value
        audit.list_events.return_value=response([self.event(p.VAULT_DIAG_NAMES[1],404)])
        with patch.object(p.control,"resolve_existing_host",return_value=(STAGING,self.instance)),              patch.object(p,"vault_policy_reference",return_value="none-observed"), \
             patch("chronicles_api_provision.resolve_vault",return_value=(self.vault,"unused",STAGING)):
            out=p.vault_diagnostics(sdk,config,now=dt.datetime(2026,12,30,13,15,tzinfo=dt.timezone.utc))
        self.assertEqual(out,{"runtime_secret":"present-active","backup_secret":"present-active",
             "runtime_lookup":"not-observed","backup_lookup":"http-404","backup_policy_reference":"none-observed",
             "vault_phase":"vault-resolved","audit_phase":"complete"})
        self.assertNotIn(self.secret,str(out));self.assertNotIn("must-not-leak",str(out))
        sdk.secrets.SecretsClient.assert_not_called();client.get_secret.assert_not_called()
    def test_vault_failure_does_not_hide_audit_or_policy(self):
        import datetime as dt
        sdk=Mock();config={"region":REGION,"tenancy":ROOT}
        err=RuntimeError("private error");err.status=403
        sdk.audit.AuditClient.return_value.list_events.return_value=response([self.event(p.VAULT_DIAG_NAMES[1],404)])
        with patch.object(p.control,"resolve_existing_host",return_value=(STAGING,self.instance)),              patch.object(p,"vault_policy_reference",return_value="none-observed"),              patch("chronicles_api_provision.resolve_vault",side_effect=err):
            out=p.vault_diagnostics(sdk,config,now=dt.datetime(2026,12,30,13,15,tzinfo=dt.timezone.utc))
        self.assertEqual(out["vault_phase"],"vault-http-403")
        self.assertEqual(out["backup_secret"],"unverified")
        self.assertEqual(out["backup_lookup"],"http-404")
        self.assertEqual(out["audit_phase"],"complete")
        self.assertEqual(out["backup_policy_reference"],"none-observed")

if __name__=='__main__':unittest.main()
