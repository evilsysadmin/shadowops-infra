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


if __name__=='__main__':unittest.main()
