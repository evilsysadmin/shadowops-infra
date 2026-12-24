"""Fixed production candidate observation. No OCI credentials or resource writes."""
import copy
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import oci_production_host_candidate as p

CONFIG={'region':p.REGION,'tenancy':'private-tenancy'}
DOMAINS=[f'PRIVATE:EU-FRANKFURT-1-AD-{i}' for i in range(1,4)]
CANDIDATE={'shape':p.SHAPE,'ocpus':1,'memory_in_gbs':6,'boot_volume_gbs':50}
CURRENT={'runner_present':False,'fits_free_capacity':True,'proposed_runner':CANDIDATE,
         'used':{'ocpus':1,'memory_in_gbs':6,'storage_gbs':50}}


def row(status='AVAILABLE', count=1, **change):
    return NS(**({'instance_shape':p.SHAPE,'instance_shape_config':NS(ocpus=1,memory_in_gbs=6),
                'availability_status':status,'available_count':count,'fault_domain':None}|change))


def result(domain=DOMAINS[0], rows=None, **change):
    return NS(**({'availability_domain':domain,'compartment_id':CONFIG['tenancy'],
                'shape_availabilities':rows if rows is not None else [row()]}|change))


class Candidate(unittest.TestCase):
    def setUp(self):
        self.no_retry=object()
        self.quota=Mock(side_effect=lambda service,limit,tenancy,**kw:
            NS(data=NS(available=(1 if 'core' in limit else 6))))
        self.capacity=Mock(side_effect=lambda req,**kw:NS(data=result(req.availability_domain)))
        self.sdk=NS(identity=NS(IdentityClient=lambda _:NS(list_availability_domains=lambda _:NS(
                         data=[NS(name=name) for name in DOMAINS]))),
                    pagination=NS(list_call_get_all_results=lambda fn,*a,**kw:fn(*a,**kw)),
                    core=NS(ComputeClient=lambda *a,**kw:NS(create_compute_capacity_report=self.capacity),
                            models=NS(CreateComputeCapacityReportDetails=NS,
                                      CreateCapacityReportShapeAvailabilityDetails=NS,CapacityReportInstanceShapeConfig=NS)),
                    limits=NS(LimitsClient=lambda *a,**kw:NS(get_resource_availability=self.quota)),
                    retry=NS(NoneRetryStrategy=lambda:self.no_retry))

    def observe(self, current=CURRENT, config=CONFIG):
        with patch.object(p.free,'inspect',return_value=copy.deepcopy(current)):
            return p.inspect(self.sdk,config)

    def test_exact_three_ad_observation_no_reservation(self):
        obs=self.observe()
        self.assertEqual(obs['domains'],[{'ad':f'AD-{n}','root_quota':'fits','physical_capacity':'available',
            'root_available':{'ocpus':1,'memory_in_gbs':6},'provider_statuses':['AVAILABLE'],
            'reported_scope':'whole-ad'} for n in range(1,4)])
        self.assertFalse(any(obs[k] for k in ('placement_guaranteed','allocation_performed','production_admission','cost_verified')))
        self.assertEqual(self.quota.call_count,6)
        self.assertEqual(self.capacity.call_count,3)
        for args,kwargs in self.capacity.call_args_list:
            req=args[0]
            self.assertEqual(req.compartment_id,CONFIG['tenancy'])
            self.assertIn(req.availability_domain,DOMAINS)
            self.assertEqual(len(req.shape_availabilities),1)
            shape=req.shape_availabilities[0]
            self.assertEqual(shape.instance_shape,p.SHAPE)
            self.assertEqual(vars(shape.instance_shape_config),{'ocpus':1,'memory_in_gbs':6})
            self.assertIs(kwargs['retry_strategy'],self.no_retry)
        self.assertNotIn('PRIVATE',str(obs))
        self.assertNotIn('private-tenancy',str(obs))

    def test_existing_runner_and_exhausted_envelope_never_request_report(self):
        with self.assertRaises(p.InventoryError):
            self.observe(CURRENT|{'runner_present':True})
        self.assertEqual(self.observe(CURRENT|{'fits_free_capacity':False})['domains'],[])
        self.quota.assert_not_called()
        self.capacity.assert_not_called()

    def test_quota_denied_malformed_or_insufficient_are_not_capacity(self):
        for value in (None,False,-1,0,float('nan')):
            self.quota.side_effect=lambda *a,**kw:NS(data=NS(available=value))
            obs=self.observe()
            self.assertTrue(all(d['physical_capacity']=='not-requested' for d in obs['domains']))
            self.assertTrue(all(d['root_quota']==('insufficient' if type(value) is int and value==0 else 'unknown') for d in obs['domains']))
        self.quota.side_effect=RuntimeError('secret provider detail')
        self.assertEqual(self.observe()['domains'][0]['root_quota'],'unknown')
        self.capacity.assert_not_called()

    def test_missing_permission_or_bad_provider_report_is_unknown(self):
        self.capacity.side_effect=RuntimeError('private request details')
        self.assertTrue(all(d['physical_capacity']=='unknown' for d in self.observe()['domains']))
        self.assertEqual(self.capacity.call_count,3)
        self.capacity.reset_mock()
        self.capacity.side_effect=lambda req,**kw:NS(data=result(req.availability_domain,rows=[row(count=True)]))
        self.assertTrue(all(d['physical_capacity']=='unknown' for d in self.observe()['domains']))

    def test_strict_scope_shape_and_state(self):
        bad=[result(compartment_id='wrong'), result('wrong'),
             result(rows=[row(instance_shape='other')]),result(rows=[row(instance_shape_config=NS(ocpus=1,memory_in_gbs=12))]),
             result(rows=[row(count=0)]),result(rows=[row(count=True)]),
             result(rows=[row('OUT_OF_HOST_CAPACITY',1)]),
             result(rows=[row(),row()]),result(rows=[])]
        for response in bad:
            with self.subTest(response=response),self.assertRaises(p.InventoryError):
                p.capacity_evidence(response,DOMAINS[0],CONFIG['tenancy'])
        self.assertEqual(p.capacity_evidence(result(rows=[row('OUT_OF_HOST_CAPACITY',0)]),DOMAINS[0],CONFIG['tenancy']),
                         {'physical_capacity':'unavailable','provider_statuses':['OUT_OF_HOST_CAPACITY'],'reported_scope':'whole-ad'})
        self.assertEqual(p.capacity_evidence(result(rows=[row('OUT_OF_HOST_CAPACITY',0,fault_domain='FAULT-DOMAIN-1')]),DOMAINS[0],CONFIG['tenancy']),
                         {'physical_capacity':'unknown','provider_statuses':['OUT_OF_HOST_CAPACITY'],'reported_scope':'partial-fault-domains'})

    def test_hardware_unsupported_distinct_from_host_exhaustion(self):
        self.capacity.side_effect=lambda req,**kw:NS(data=result(req.availability_domain,
            rows=[row('HARDWARE_NOT_SUPPORTED',0)]))
        for d in self.observe()['domains']:
            self.assertEqual(d['physical_capacity'],'unavailable')
            self.assertEqual(d['provider_statuses'],['HARDWARE_NOT_SUPPORTED'])
            self.assertEqual(d['root_available'],{'ocpus':1,'memory_in_gbs':6})
        rows=[row('HARDWARE_NOT_SUPPORTED',0,fault_domain='FAULT-DOMAIN-1'),
              row('OUT_OF_HOST_CAPACITY',0,fault_domain='FAULT-DOMAIN-2'),
              row('OUT_OF_HOST_CAPACITY',0,fault_domain='FAULT-DOMAIN-3')]
        self.assertEqual(p.capacity_evidence(result(rows=rows),DOMAINS[0],CONFIG['tenancy']),
            {'physical_capacity':'unavailable','provider_statuses':['HARDWARE_NOT_SUPPORTED','OUT_OF_HOST_CAPACITY'],
             'reported_scope':'all-fault-domains'})

    def test_incomplete_or_denied_diagnostics_cannot_assert_exhaustion(self):
        self.capacity.side_effect=RuntimeError('provider detail must not leak')
        for d in self.observe()['domains']:
            self.assertEqual(d['physical_capacity'],'unknown')
            self.assertEqual(d['provider_statuses'],[])
            self.assertIsNone(d['reported_scope'])
        self.quota.side_effect=lambda *a,**kw:NS(data=NS(available=False))
        for d in self.observe()['domains']:
            self.assertIsNone(d['root_available'])
            self.assertEqual(d['provider_statuses'],[])

    def test_wrong_region_and_partial_ad_list_block(self):
        with self.assertRaises(p.InventoryError):
            self.observe(config=CONFIG|{'region':'other'})
        self.sdk.identity.IdentityClient=lambda _:NS(list_availability_domains=lambda _:NS(data=[NS(name=DOMAINS[0])]))
        with self.assertRaises(p.InventoryError):
            self.observe()
        self.capacity.assert_not_called()


if __name__=='__main__':
    unittest.main()
