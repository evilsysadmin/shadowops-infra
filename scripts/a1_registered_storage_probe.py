#!/usr/bin/env python3
"""Read-only inventory of registered staging backup custody and free-tier headroom.

No object contents, bucket names, OCI IDs, credentials or provider diagnostics
leave the process. Approximate storage is not spend authorization: versions,
multipart parts, billing latency and monthly request allowance are not proven.
"""
import datetime as dt
import json
import os
import sys
import re

import oci_control_plane as control
import staging_dispatch as dispatch

BUCKET='shadowops-staging-registered-backups'
TAGS={'application':'shadowops','environment':'staging','purpose':'registered-backup','managed-by':'shadowops-infra'}
RULE='registered-staging-seven-day-restore'
CAP=256*1024*1024
MAX_COMPARTMENTS=32
MAX_BUCKETS=64
ID=re.compile(r'ocid1\.(compartment|tenancy)\.oc1\.[A-Za-z0-9._-]{10,200}\Z')
OPERATION='a1-staging-backup-inventory'


class Blocked(ValueError): pass


def require(ok):
    if not ok: raise Blocked('storage-observation-incomplete')


def complete(response,cap,*,field=None):
    rows=response.data if field is None else getattr(response.data,field,None)
    require(not response.headers.get('opc-next-page') and isinstance(rows,list) and len(rows)<=cap)
    return rows


def bucket_policy(client,namespace,compartment,bucket):
    matches=(bucket.name==BUCKET and bucket.namespace==namespace and bucket.compartment_id==compartment
             and bucket.public_access_type=='NoPublicAccess' and bucket.storage_tier=='Standard'
             and bucket.versioning=='Disabled' and bucket.freeform_tags==TAGS)
    if not matches:return False
    pars=complete(client.list_preauthenticated_requests(namespace,BUCKET,limit=1),1)
    rules=complete(client.list_retention_rules(namespace,BUCKET,limit=2),2,field='items')
    return (not pars and len(rules)==1 and rules[0].display_name==RULE
            and rules[0].duration is not None and type(rules[0].duration.time_amount) is int
            and rules[0].duration.time_amount==8 and rules[0].duration.time_unit=='DAYS')


def namespace_for(client):
    namespace=client.get_namespace().data
    require(isinstance(namespace,str) and re.fullmatch(r'[a-z0-9][a-z0-9-]{2,62}',namespace))
    return namespace


def scoped_bucket(client,namespace,compartment,name):
    value=client.get_bucket(namespace,name,fields=['approximateSize']).data
    require(value.name==name and value.namespace==namespace and value.compartment_id==compartment
            and type(value.approximate_size) is int and value.approximate_size>=0)
    return value


def account_band(sdk,config,identity,root,regions,staging):
    # Read only fixed account scope. Denied or incomplete tenancy inventory
    # never becomes a budget receipt, even when the dedicated bucket is absent.
    rows=complete(identity.list_compartments(root,access_level='ANY',compartment_id_in_subtree=True,
                  lifecycle_state='ACTIVE',limit=MAX_COMPARTMENTS+1),MAX_COMPARTMENTS)
    ids=[root]+[row.id for row in rows]
    require(staging in ids and len(ids)==len(set(ids)) and all(isinstance(x,str) and ID.fullmatch(x) for x in ids))
    total=0;number=0
    for region in regions:
        require(region.status=='READY' and isinstance(region.region_name,str)
                and re.fullmatch(r'[a-z][a-z0-9-]{2,40}',region.region_name))
        client=sdk.object_storage.ObjectStorageClient(dict(config,region=region.region_name))
        namespace=namespace_for(client)
        for compartment in ids:
            buckets=complete(client.list_buckets(namespace,compartment,limit=MAX_BUCKETS+1),MAX_BUCKETS)
            number+=len(buckets);require(number<=MAX_BUCKETS)
            names=set()
            for row in buckets:
                name=row.name
                require(isinstance(name,str) and len(name)<=256 and name not in names)
                names.add(name)
                value=scoped_bucket(client,namespace,compartment,name)
                total+=value.approximate_size
                if name==BUCKET:
                    require(region.region_name==config['region'] and compartment==staging)
    # Coarse aggregate only; no provider IDs, bucket sizes or cost information.
    return ('under-1GiB' if total<1024**3 else 'under-10GiB' if total<10*1024**3
          else 'under-19GB' if total<19_000_000_000 else 'at-or-above-19GB')


def observe(sdk,config):
    require(config.get('region')==control.DEFAULT_REGION)
    identity=sdk.identity.IdentityClient(config)
    root=config['tenancy'];require(isinstance(root,str) and ID.fullmatch(root))
    regions=complete(identity.list_region_subscriptions(root),4)
    home=[r for r in regions if getattr(r,'is_home_region',False) is True]
    require(len(home)==1 and home[0].region_name==config['region'] and home[0].status=='READY')
    # Resolve exact adopted host via existing inventory; no SSH or Run Command.
    staging,_=control.resolve_existing_host(sdk,config)
    require(ID.fullmatch(staging))
    client=sdk.object_storage.ObjectStorageClient(config)
    namespace=namespace_for(client)
    buckets=complete(client.list_buckets(namespace,staging,limit=MAX_BUCKETS+1),MAX_BUCKETS)
    found=[row for row in buckets if row.name==BUCKET]
    require(len(found)<=1)
    if found:
        value=scoped_bucket(client,namespace,staging,BUCKET)
        reserved={'present':True,'policy_exact':bucket_policy(client,namespace,staging,value),
                  'below_dedicated_cap':value.approximate_size<CAP}
    else:reserved={'present':False,'policy_exact':False,'below_dedicated_cap':False}
    try:band=account_band(sdk,config,identity,root,regions,staging)
    except Exception:band='unverified'
    return {'bucket':reserved,'aggregate_approximate_storage':band,'home_region_verified':True,
            'account_budget_verified':False,'monthly_requests_verified':False,
            'instance_principal_verified':False,'writes':0,'allocation_performed':False}


def run(env,sdk,*,admit=dispatch.admit_exact_main_owner_request,observe_fn=observe):
    def fence():
        return admit(env,dt.datetime.now(dt.timezone.utc),operation=OPERATION)
    before=fence()
    result=observe_fn(sdk,control.config_from_env(sdk,env))
    require(fence()==before)
    return result


def main():
    try:
        import oci
        value=run(os.environ,oci)
        # Explicit literal projection; raw provider objects are never logged.
        bucket=value['bucket']
        band=value['aggregate_approximate_storage']
        public={'bucket':{'present':bucket['present'] is True,'policy_exact':bucket['policy_exact'] is True,
                          'below_dedicated_cap':bucket['below_dedicated_cap'] is True},
                'aggregate_approximate_storage':next((x for x in ('under-1GiB','under-10GiB','under-19GB',
                    'at-or-above-19GB','unverified') if band==x),'unverified'),
                'home_region_verified':value['home_region_verified'] is True,
                'account_budget_verified':False,'monthly_requests_verified':False,
                'instance_principal_verified':False,'writes':0,'allocation_performed':False}
        print('REGISTERED_STORAGE_INVENTORY '+json.dumps(public,sort_keys=True))
        return 0
    except Exception:
        print('REGISTERED_STORAGE_INVENTORY_BLOCKED read_only=true account_budget_verified=false',file=sys.stderr)
        return 1


if __name__=='__main__':raise SystemExit(main())
