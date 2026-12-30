#!/usr/bin/env python3
"""Read-only inventory of registered staging backup custody and free-tier headroom.

No object contents, bucket names, OCI IDs, credentials or raw provider diagnostics
leave the process. A finite request meter category may be reported. Approximate storage is not spend authorization: versions,
multipart parts, billing latency and monthly request allowance are not proven.
"""
import datetime as dt
from decimal import Decimal, ROUND_CEILING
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
MAX_OBJECT=24*1024*1024
MAX_OBJECTS=256
BACKUP_NAME=re.compile(r"(registered-tactics|registered-tactical)/[a-f0-9]{64}\.backup\Z")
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
    rules=complete(client.list_retention_rules(namespace,BUCKET),2,field='items')
    return (not pars and len(rules)==1 and rules[0].display_name==RULE
            and rules[0].duration is not None and type(rules[0].duration.time_amount) is int
            and rules[0].duration.time_amount==8 and rules[0].duration.time_unit=='DAYS')


def namespace_for(client):
    namespace=client.get_namespace().data
    require(isinstance(namespace,str) and re.fullmatch(r'[a-z0-9][a-z0-9-]{2,62}',namespace))
    return namespace


def scoped_bucket(client,namespace,compartment,name):
    value=client.get_bucket(namespace,name,fields=['approximateSize']).data
    require(value.name==name and value.namespace==namespace and value.compartment_id==compartment)
    return value


def exact_dedicated_inventory(client,namespace):
    """Bounded complete object metadata only; no names or sizes are published.
    Reject unrelated objects, ambiguous inventory, duplicate names or multipart
    uploads. This is the same fixed registered name and size envelope as A1.
    """
    objects=client.list_objects(namespace,BUCKET,fields="name,size",limit=MAX_OBJECTS+1)
    rows=complete(objects,MAX_OBJECTS,field="objects")
    require(not objects.data.next_start_with)
    names=set()
    size=0
    for row in rows:
        require(isinstance(row.name,str) and BACKUP_NAME.fullmatch(row.name)
                and row.name not in names and type(row.size) is int and 0<row.size<=MAX_OBJECT)
        names.add(row.name)
        size+=row.size
    require(size<=CAP)
    require(not complete(client.list_multipart_uploads(namespace,BUCKET,limit=1),1))
    return len(rows),size


def exact_empty_inventory(client,namespace):
    """Provisioning is still empty-only; never adopt an occupied bucket."""
    require(exact_dedicated_inventory(client,namespace)==(0,0))


def dedicated_usage(client,namespace,bucket):
    size=bucket.approximate_size
    require(bucket.name==BUCKET and bucket.public_access_type=="NoPublicAccess"
            and bucket.versioning=="Disabled" and bucket.storage_tier=="Standard" and bucket.freeform_tags==TAGS)
    require(size is None or (type(size) is int and size>=0))
    count,exact=exact_dedicated_inventory(client,namespace)
    # Account estimate stays conservative even when the approximate counter
    # lags in either direction. The exact bounded dedicated list is mandatory.
    return count,max(size or 0,exact)


def observed_size(client,namespace,bucket):
    if bucket.name==BUCKET:return dedicated_usage(client,namespace,bucket)[1]
    size=bucket.approximate_size
    require(type(size) is int and size>=0)
    return size


RETENTION_HTTP=(400,401,403,404,409,422,429,500,502,503,504)
RETENTION_SHAPES=frozenset({"empty-no-rule","empty-exact","retention-list-null",
    "retention-list-malformed","retention-list-incomplete","retention-rule-mismatch",
    "retention-transport-unverified"} | {f"retention-http-{status}" for status in RETENTION_HTTP})


def retention_shape(client,namespace):
    """Finite safe read-only diagnosis with a bounded complete first page.

    OCI SDK 2.185.2 ListRetentionRules does not accept a limit parameter.
    The service allows at most 100 rules per bucket. Reject any next page
    or more than two returned rows locally; no null/404 absence inference.
    """
    try:
        reply=client.list_retention_rules(namespace,BUCKET)
    except Exception as exc:
        status=getattr(exc,"status",None)
        return ("retention-http-"+str(status) if type(status) is int and status in RETENTION_HTTP
                else "retention-transport-unverified")
    try:
        if reply.headers.get("opc-next-page"):return "retention-list-incomplete"
        rows=reply.data.items
        if rows is None:return "retention-list-null"
        if not isinstance(rows,list):return "retention-list-malformed"
        if len(rows)>2:return "retention-list-incomplete"
        if not rows:return "empty-no-rule"
        if (len(rows)==1 and rows[0].display_name==RULE and rows[0].duration is not None
            and type(rows[0].duration.time_amount) is int and rows[0].duration.time_amount==8
            and rows[0].duration.time_unit=="DAYS" and rows[0].time_rule_locked is None):
            return "empty-exact"
        return "retention-rule-mismatch"
    except Exception:return "retention-list-malformed"


BUCKET_SHAPES=frozenset({"absent","empty-no-rule","empty-exact","metadata-unverified","not-private",
    "wrong-tier-or-version","tag-mismatch","auto-tiering-unverified","auto-tiering-enabled","replication-or-readonly-unverified",
    "lifecycle-events-key-unverified","nonempty-or-size-unverified","public-link-unverified",
    "object-inventory-unverified","observation-unverified","occupied-one-exact","occupied-multiple-exact"} | RETENTION_SHAPES)


def reserved_shape(client,namespace,bucket):
    """Finite safe diagnosis for empty or occupied registered custody.
    Do not log provider metadata, IDs, response bodies, object names or exceptions.
    """
    try:
        if bucket.public_access_type!="NoPublicAccess":return "not-private"
        if bucket.storage_tier!="Standard" or bucket.versioning!="Disabled":return "wrong-tier-or-version"
        if bucket.freeform_tags!=TAGS:return "tag-mismatch"
        # OCI documents Disabled by default and shows null for auto-tiering
        # on private Standard buckets returned by GetBucket, even with fields.
        # https://docs.oracle.com/en-us/iaas/Content/Object/Tasks/managingbuckets_topic-To_view_bucket_details.htm
        # This is not a wildcard: explicit enabled or UNKNOWN_ENUM_VALUE stops.
        if bucket.auto_tiering=="InfrequentAccess":return "auto-tiering-enabled"
        if bucket.auto_tiering not in (None,"Disabled"):return "auto-tiering-unverified"
        if bucket.replication_enabled is not False or bucket.is_read_only is not False:
            return "replication-or-readonly-unverified"
        if bucket.object_lifecycle_policy_etag is not None or bucket.object_events_enabled is not False or bucket.kms_key_id is not None:
            return "lifecycle-events-key-unverified"
    except Exception:return "metadata-unverified"
    try:
        count,size=exact_dedicated_inventory(client,namespace)
        approx=bucket.approximate_size
        require(approx is None or (type(approx) is int and 0<=approx<=CAP))
        if count==0 and approx not in (0,None):return "nonempty-or-size-unverified"
    except Exception:return "nonempty-or-size-unverified"
    try:
        if complete(client.list_preauthenticated_requests(namespace,BUCKET,limit=1),1):
            return "public-link-unverified"
    except Exception:return "public-link-unverified"
    retention=retention_shape(client,namespace)
    if count:
        if retention=="empty-exact":return "occupied-one-exact" if count==1 else "occupied-multiple-exact"
        if retention=="empty-no-rule":return "retention-rule-mismatch"
    return retention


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
                total+=observed_size(client,namespace,value)
                if name.casefold()==BUCKET.casefold():
                    require(name==BUCKET and region.region_name==config['region'] and compartment==staging)
    # Coarse aggregate only; no provider IDs, bucket sizes or cost information.
    return ('under-1GiB' if total<1024**3 else 'under-10GiB' if total<10*1024**3
          else 'under-19GB' if total<19_000_000_000 else 'at-or-above-19GB')


# Oracle's documented Object Storage request SKUs charge in 10,000-request
# monthly units. Do not equate missing billing rows with zero usage.
REQUEST_SKUS=frozenset({"B91627","B88323"})
REQUEST_UNITS=frozenset({"REQUEST","REQUESTS","REQUEST_COUNT","10K_REQUESTS","10000_REQUESTS",
                        "10,000 REQUESTS PER MONTH","REQUESTS_PER_MONTH","10K REQUESTS","10,000 REQUESTS"})
# Only these finite categories may leave the provider runner. No response
# bodies, exception messages, provider IDs, quantities or headers.
METER_HTTP=(400,401,403,404,409,422,429,500,502,503,504)
METER_RESULTS=frozenset({"no-complete-day","no-meter-rows","unrecognized-meter",
                        "reported-under-25k","reported-at-or-above-25k","unverified",
                        "request-model-unverified","request-client-unverified",
                        "request-transport-unverified","incomplete-meter-page",
                        "duplicate-meter","invalid-meter-quantity"} |
                        {f"meter-http-{status}" for status in METER_HTTP})

def request_usage(sdk,config,*,now=None):
    """Bounded current-month Usage API observation, not an authorization.

    Query only the documented Object Storage request SKUs. OCI does not support
    TOTAL granularity; use DAILY with is_aggregate_by_time=True. Billing lag and the
    remainder of today are deliberately not counted as reviewed headroom.
    Multiply even an ambiguous request-like unit by 10k conservatively;
    missing/unknown/partial values stay unverified. Never print raw usage.
    """
    now=now or dt.datetime.now(dt.timezone.utc)
    end=now.replace(hour=0,minute=0,second=0,microsecond=0)
    start=end.replace(day=1)
    if start==end:return "no-complete-day"
    try:
        models=sdk.usage_api.models
        filters=models.Filter(operator="OR",dimensions=[
            models.Dimension(key="skuPartNumber",value=sku) for sku in sorted(REQUEST_SKUS)])
        details=models.RequestSummarizedUsagesDetails(
            tenant_id=config["tenancy"],time_usage_started=start,time_usage_ended=end,
            granularity="DAILY",query_type="USAGE_ONLY",group_by=["skuPartNumber","unit"],
            filter=filters,is_aggregate_by_time=True)
    except Exception:
        return "request-model-unverified"
    try:
        client=sdk.usage_api.UsageapiClient(config,timeout=(5,20),retry_strategy=sdk.retry.NoneRetryStrategy())
    except Exception:
        return "request-client-unverified"
    try:
        reply=client.request_summarized_usages(details,limit=32)
    except Exception as exc:
        # OCI ServiceError.status is a numeric HTTP status; never emit the
        # service message, request identifier or any other exception field.
        status=getattr(exc,"status",None)
        return ("meter-http-"+str(status) if type(status) is int and status in METER_HTTP
                else "request-transport-unverified")
    try:
        rows=complete(reply,32,field="items")
    except Exception:
        return "incomplete-meter-page"
    try:
        if not rows:return "no-meter-rows"
        total=Decimal(0)
        seen=set()
        for row in rows:
            sku=getattr(row,"sku_part_number",None);unit=getattr(row,"unit",None)
            if sku not in REQUEST_SKUS or not isinstance(unit,str) or unit.upper() not in REQUEST_UNITS:
                return "unrecognized-meter"
            key=(sku,unit.upper())
            if key in seen:return "duplicate-meter"
            seen.add(key)
            quantity=getattr(row,"computed_quantity",None)
            if type(quantity) not in (int,float,Decimal):return "invalid-meter-quantity"
            value=Decimal(str(quantity))
            if not value.is_finite() or value<0:return "invalid-meter-quantity"
            total+=value
        bound=(total*10000).to_integral_value(rounding=ROUND_CEILING)
        return "reported-under-25k" if bound<25000 else "reported-at-or-above-25k"
    except Exception:
        return "unverified"



# Only the subscription plan and upgrade state are inspected. Billing addresses,
# payment options and all other response fields must never be logged or used.
PLAN_RESULTS=frozenset({"free-tier-no-upgrade","paid-or-upgrade","unverified"} |
                       {f"plan-http-{status}" for status in METER_HTTP})

def subscription_plan(sdk,config):
    """Read the exact tenancy's commercial plan; never change it.

    Oracle OSP SubscriptionSummary.plan_type (not account_type) is FREE_TIER
    or PAYG. A single complete, unambiguous free plan with no upgrade in
    progress is evidence of account class, not complete request metering.
    """
    try:
        client=sdk.osp_gateway.SubscriptionServiceClient(
            config,timeout=(5,20),retry_strategy=sdk.retry.NoneRetryStrategy())
        reply=client.list_subscriptions(config["region"],config["tenancy"],limit=2,
                                       retry_strategy=sdk.retry.NoneRetryStrategy())
        rows=complete(reply,2,field="items")
        if len(rows)!=1:return "unverified"
        row=rows[0]
        if (row.plan_type=="PAYG" or row.upgrade_state in ("SUBMITTED","UPGRADED")
            or row.is_intent_to_pay is True or row.time_plan_upgrade is not None):
            return "paid-or-upgrade"
        if (row.plan_type=="FREE_TIER" and row.upgrade_state in (None,"PROMO")
            and row.is_intent_to_pay is False):
            return "free-tier-no-upgrade"
        return "unverified"
    except Exception as exc:
        status=getattr(exc,"status",None)
        return ("plan-http-"+str(status) if type(status) is int and status in METER_HTTP
                else "unverified")


# The only IAM resources this inventory can identify for future adoption.
GROUP='shadowops-staging-registered-backup-a1'
POLICY='shadowops-staging-registered-backup-a1-access'
INSTANCE_ID=re.compile(r'ocid1\.instance\.oc1\.[A-Za-z0-9._-]{10,200}\Z')
GROUP_ID=re.compile(r'ocid1\.dynamicgroup\.oc1\.[A-Za-z0-9._-]{10,200}\Z')
SCOPE_RESULTS=frozenset({'absent-no-broad-runtime-grant','exact-no-broad-runtime-grant',
                         'partial-no-broad-runtime-grant','conflicting-reserved-resource',
                         'potential-broad-runtime-grant','unverified',
                         'reserved-group-name-conflict','reserved-group-tenancy-conflict',
                         'reserved-group-state-pending','reserved-group-state-unverified',
                         'reserved-group-id-unverified','reserved-group-rule-mismatch',
                         'reserved-group-rule-missing','reserved-group-rule-doublequote-exact',
                         'reserved-group-rule-resourceid-exact','reserved-group-rule-other-syntax',
                         'reserved-group-detail-unverified','reserved-group-detail-id-changed'})

def matching_rule(instance):
    require(isinstance(instance,str) and INSTANCE_ID.fullmatch(instance))
    return f"instance.id = '{instance}'"

def exact_instance_rule(rule,instance):
    """Only a SINGLE equality to the exact instance.

    OCI permits ANY or ALL around a rule expression. Both mean the same
    thing when (and only when) there is one equality. No extra predicate,
    negation, wildcard, or other resource/compartment is admitted.
    """
    require(isinstance(instance,str) and INSTANCE_ID.fullmatch(instance))
    if not isinstance(rule,str) or len(rule)>512:return False
    term=r"instance\.id\s*=\s*'"+re.escape(instance)+r"'"
    return bool(re.fullmatch(r"\s*(?:"+term+r"|(?i:all|any)\s*\{\s*"+term+r"\s*\})\s*",rule))


def group_metadata(group,root):
    if group.name!=GROUP:return "reserved-group-name-conflict"
    if group.compartment_id!=root:return "reserved-group-tenancy-conflict"
    if group.lifecycle_state=="CREATING":return "reserved-group-state-pending"
    if group.lifecycle_state!="ACTIVE":return "reserved-group-state-unverified"
    if not isinstance(group.id,str) or not GROUP_ID.fullmatch(group.id):return "reserved-group-id-unverified"
    return "exact"


def group_shape(group,root,instance):
    shape=group_metadata(group,root)
    if shape!="exact":return shape
    rule=group.matching_rule
    if exact_instance_rule(rule,instance):return "exact"
    if not isinstance(rule,str) or not rule.strip():return "reserved-group-rule-missing"
    # Diagnostic ONLY. Neither alternative syntax nor additional predicates
    # are accepted. Emit no actual rule, OCID, or provider response.
    if len(rule)<=512:
        double=r'instance\.id\s*=\s*"'+re.escape(instance)+r'"'
        resource=r"resource\.id\s*=\s*'"+re.escape(instance)+r"'"
        def single(term):
            return bool(re.fullmatch(r"\s*(?:"+term+r"|(?i:all|any)\s*\{\s*"+term+r"\s*\})\s*",rule))
        if single(double):return "reserved-group-rule-doublequote-exact"
        if single(resource):return "reserved-group-rule-resourceid-exact"
        if instance in rule:return "reserved-group-rule-other-syntax"
    return "reserved-group-rule-mismatch"


def authoritative_group(identity,listed,root,instance):
    """Use list only to locate the fixed ID, then authoritative GET by ID."""
    shape=group_metadata(listed,root)
    if shape!="exact":return shape,None
    try:
        detail=identity.get_dynamic_group(listed.id).data
        if detail.id!=listed.id:return "reserved-group-detail-id-changed",None
        shape=group_shape(detail,root,instance)
        return shape,detail if shape=="exact" else None
    except Exception:return "reserved-group-detail-unverified",None


def policy_statements(group,compartment):
    require(isinstance(group,str) and GROUP_ID.fullmatch(group) and isinstance(compartment,str) and ID.fullmatch(compartment))
    scope=f"in compartment id {compartment} where"
    subject=f"Allow dynamic-group id {group} to"
    return [
        f"{subject} read buckets {scope} target.bucket.name='{BUCKET}'",
        f"{subject} manage objects {scope} all {{target.bucket.name='{BUCKET}', any {{request.permission='OBJECT_CREATE',request.permission='OBJECT_READ',request.permission='OBJECT_INSPECT'}}}}",
    ]

def possible_runtime_object_grant(statement):
    """Conservative conflict indicator, not a general IAM policy evaluator.

    Existing human IAM administrative group grants are not modified. Any
    resource-principal or cross-tenancy object grant is treated as potentially
    overlapping unless it is clearly for a single different exact bucket.
    """
    require(isinstance(statement,str) and 0<len(statement)<=8192)
    s=' '.join(statement.lower().split())
    if s.startswith(('define ','endorse ','allow group ')):
        return False
    if not s.startswith(('allow ','admit ')):
        return True
    resource=re.search(r'\bto\s+(?:inspect|read|use|manage)\s+(?:all-resources|object-family|buckets|objects|objectstorage-namespaces)\b',s)
    permissions=re.search(r'\bto\s*\{[^}]*\b(?:object_|bucket_|par_|objectstorage_)[a-z_]+',s)
    if not resource and not permissions:
        # Recognized verb/resource syntax for a non-object service, or explicit
        # named permissions with no object/bucket/PAR scope.
        return not bool(re.search(r'\bto\s+(?:inspect|read|use|manage)\s+[a-z0-9-]+\s+in\b|\bto\s*\{[a-z0-9_, ]+\}\s+in\b',s))
    # A single unconditional exact name equality excludes this fixed bucket.
    m=re.search(r"\bwhere\s+target\.bucket\.name\s*=\s*'([a-z0-9._-]+)'\s*$",s)
    return not (m and m.group(1)!=BUCKET.lower())

def iam_scope(sdk,config,identity,root,staging,instance):
    """Observe only reserved group and the policy inheritance path, no writes."""
    try:
        require(INSTANCE_ID.fullmatch(instance))
        groups=complete(identity.list_dynamic_groups(root,name=GROUP,limit=2),2)
        require(len(groups)<=1)
        group=groups[0] if groups else None
        if group is not None:
            shape,group=authoritative_group(identity,group,root,instance)
            if shape!="exact":return shape
        # Inherited IAM policies live in parent compartments. Refuse an
        # ambiguous hierarchy or incomplete results rather than claim isolation.
        chain=[staging]
        while chain[-1]!=root:
            require(len(chain)<=16)
            row=identity.get_compartment(chain[-1]).data
            require(row.id==chain[-1] and row.lifecycle_state=='ACTIVE' and
                    ID.fullmatch(row.compartment_id) and row.compartment_id not in chain)
            chain.append(row.compartment_id)
        owned=None
        broad=False
        for compartment in chain:
            rows=complete(identity.list_policies(compartment,limit=101),100)
            for row in rows:
                require(isinstance(row.name,str) and row.compartment_id==compartment and
                        isinstance(row.statements,list) and len(row.statements)<=200)
                if row.name.casefold()==POLICY.casefold():
                    if (owned is not None or not group or compartment!=staging or row.name!=POLICY
                        or row.lifecycle_state!='ACTIVE' or row.statements!=policy_statements(group.id,staging)):
                        return 'conflicting-reserved-resource'
                    owned=row
                elif row.lifecycle_state=='ACTIVE':
                    broad=broad or any(possible_runtime_object_grant(s) for s in row.statements)
                else:
                    # An in-flight IAM policy could become active while we're
                    # applying. Do not ignore it.
                    require(row.lifecycle_state in ('DELETED','INACTIVE'))
        if broad:return 'potential-broad-runtime-grant'
        if owned:return 'exact-no-broad-runtime-grant'
        if group:return 'partial-no-broad-runtime-grant'
        return 'absent-no-broad-runtime-grant'
    except Exception:
        return 'unverified'


def observe(sdk,config):
    require(config.get('region')==control.DEFAULT_REGION)
    identity=sdk.identity.IdentityClient(config)
    root=config['tenancy'];require(isinstance(root,str) and ID.fullmatch(root))
    regions=complete(identity.list_region_subscriptions(root),4)
    home=[r for r in regions if getattr(r,'is_home_region',False) is True]
    require(len(home)==1 and home[0].region_name==config['region'] and home[0].status=='READY')
    # Resolve exact adopted host via existing inventory; no SSH or Run Command.
    staging,instance=control.resolve_existing_host(sdk,config)
    require(ID.fullmatch(staging))
    client=sdk.object_storage.ObjectStorageClient(config)
    namespace=namespace_for(client)
    buckets=complete(client.list_buckets(namespace,staging,limit=MAX_BUCKETS+1),MAX_BUCKETS)
    found=[row for row in buckets if row.name==BUCKET]
    require(len(found)<=1)
    shape="absent"
    reserved={'present':bool(found),'policy_exact':False,'below_dedicated_cap':False}
    if found:
        try:
            value=scoped_bucket(client,namespace,staging,BUCKET)
            shape=reserved_shape(client,namespace,value)
            try:reserved['policy_exact']=bucket_policy(client,namespace,staging,value)
            except Exception:pass
            try:
                count,size=dedicated_usage(client,namespace,value)
                reserved['below_dedicated_cap']=count<MAX_OBJECTS and size<CAP
            except Exception:pass
        except Exception:shape="observation-unverified"
    try:band=account_band(sdk,config,identity,root,regions,staging)
    except Exception:band='unverified'
    return {'bucket':reserved,'bucket_shape':shape,'aggregate_approximate_storage':band,'home_region_verified':True,
            'account_budget_verified':False,'monthly_requests_verified':False,
            'subscription_plan':subscription_plan(sdk,config),
            'iam_scope':iam_scope(sdk,config,identity,root,staging,instance),
            'reported_request_meter':request_usage(sdk,config),'instance_principal_verified':False,'writes':0,'allocation_performed':False}


# Read-only control-plane diagnosis when the installed host refuses backup
# custody. Never read a secret bundle or export an Audit event. Keep this
# separate from admission/cost proofs, which must not depend on audit latency.
VAULT_DIAG_NAMES = ("shadowops-tactical-staging-runtime-env", "shadowops-tactical-staging-backup-reader")
VAULT_DIAG_STATES = frozenset({"present-active", "absent", "unverified"})
VAULT_LOOKUP_STATES = frozenset({"not-observed", "mixed-status", "unverified", "http-200", "http-401", "http-403", "http-404"})
VAULT_POLICY_STATES = frozenset({"exact-dedicated-reference", "other-reference", "none-observed", "unverified"})
VAULT_PHASE_STATES = frozenset({"host-unverified","vault-resolution-unverified","vault-resolved","unverified"} |
    {f"vault-http-{status}" for status in METER_HTTP})
AUDIT_PHASE_STATES = frozenset({"complete","lookup-unverified","not-attempted","unverified"} |
    {f"audit-http-{status}" for status in METER_HTTP})


def vault_secret_metadata(client, staging, vault, name):
    rows=complete(client.list_secrets(staging,vault_id=vault,name=name,limit=2),2)
    require(len(rows)<=1)
    if not rows:return "absent",None
    row=rows[0]
    require(row.secret_name==name and row.vault_id==vault and row.compartment_id==staging
            and row.lifecycle_state=="ACTIVE" and isinstance(row.id,str)
            and re.fullmatch(r"ocid1\.vaultsecret\.oc1\.[A-Za-z0-9._-]{10,200}",row.id))
    return "present-active",row.id


def vault_lookup_states(events, instance, names, ids):
    """Only exact instance and exact named secret retrieval events qualify."""
    found={name:set() for name in names}
    for event in events:
        d=event.data
        if (d is None or d.event_name not in ("GetSecretBundleByName","GetSecretBundle")
                or d.identity is None or d.identity.principal_id!=instance
                or d.request is None or d.request.action!="GET" or d.response is None):continue
        params=d.request.parameters
        if not isinstance(params,dict):params={}
        key=params.get("secretName",params.get("secret_name"))
        if isinstance(key,list) and len(key)==1:key=key[0]
        for name in names:
            if key is not None and key!=name:continue
            if key!=name and d.resource_name!=name and not (ids[name] is not None and d.resource_id==ids[name]):continue
            status=d.response.status
            status=str(status) if type(status) in (str,int) else ""
            label="http-"+status
            found[name].add(label if label in VAULT_LOOKUP_STATES else "unverified")
    return {name:next(iter(value)) if len(value)==1 else "mixed-status" if value else "not-observed"
            for name,value in found.items()}


def vault_policy_reference(identity,root,staging,instance,name,secret_id):
    """Report references, not an IAM evaluator or proof of effective access."""
    groups=complete(identity.list_dynamic_groups(root,name=GROUP,limit=2),2)
    require(len(groups)==1)
    shape,group=authoritative_group(identity,groups[0],root,instance)
    require(shape=="exact" and group is not None)
    chain=[staging]
    while chain[-1]!=root:
        require(len(chain)<=16)
        row=identity.get_compartment(chain[-1]).data
        require(row.id==chain[-1] and row.lifecycle_state=="ACTIVE" and ID.fullmatch(row.compartment_id)
                and row.compartment_id not in chain)
        chain.append(row.compartment_id)
    exact=False;other=False
    for compartment in chain:
        for row in complete(identity.list_policies(compartment,limit=101),100):
            require(row.compartment_id==compartment and isinstance(row.statements,list) and len(row.statements)<=200)
            if row.lifecycle_state!="ACTIVE":
                require(row.lifecycle_state in ("DELETED","INACTIVE"));continue
            for statement in row.statements:
                require(isinstance(statement,str) and 0<len(statement)<=8192)
                normalized=" ".join(statement.lower().split())
                if not re.match(r"(?:allow|admit) (?:dynamic-group|any-user|any-group) ",normalized):continue
                if not (re.search(r"\b(?:secret-bundles|secret-family|all-resources|secret_bundle_read)\b",normalized)):continue
                # The only positively identified dedicated reference is a
                # single exact secret condition for the reviewed A1 group.
                names=(name,secret_id) if secret_id else (name,)
                if any(re.fullmatch(r"allow dynamic-group id "+re.escape(group.id.lower())+
                    r" to read secret-bundles in compartment id "+re.escape(staging.lower())+
                    r" where target\.secret\."+kind+r"\s*=\s*'"+re.escape(value.lower())+r"'",normalized)
                    for kind,value in zip(("name","id"),names)):
                    exact=True
                elif any(value.lower() in normalized for value in names):other=True
    return "exact-dedicated-reference" if exact else "other-reference" if other else "none-observed"


def bounded_audit_events(client,staging,start,end):
    # Audit SDK ListEvents supports page, not limit. Bound pagination locally.
    events=[];seen=set();kwargs={}
    for _ in range(4):
        reply=client.list_events(staging,start,end,**kwargs)
        require(isinstance(reply.data,list) and len(events)+len(reply.data)<=1000)
        events.extend(reply.data)
        page=reply.headers.get("opc-next-page")
        if not page:return events
        require(isinstance(page,str) and 0<len(page)<=4096 and page not in seen)
        seen.add(page);kwargs={"page":page}
    raise Blocked("audit-observation-incomplete")


def vault_diagnostics(sdk,config,*,now=None):
    """Independent exact metadata, policy and recent Audit observations.

    No secret content, policy text, IDs, logs, or exception messages returned.
    A failure in one observation never suppresses the others. Reuse the same
    reviewed Vault/key resolution used by the successful provisioning path.
    """
    result={"runtime_secret":"unverified","backup_secret":"unverified",
            "runtime_lookup":"unverified","backup_lookup":"unverified","backup_policy_reference":"unverified",
            "vault_phase":"host-unverified","audit_phase":"not-attempted"}
    try:
        require(config.get("region")==control.DEFAULT_REGION)
        staging,instance=control.resolve_existing_host(sdk,config)
        require(ID.fullmatch(staging) and INSTANCE_ID.fullmatch(instance))
    except Exception:return result
    ids=dict.fromkeys(VAULT_DIAG_NAMES)
    result["vault_phase"]="vault-resolution-unverified"
    try:
        from chronicles_api_provision import resolve_vault
        vault,_,compartment=resolve_vault(sdk,config,staging)
        require(compartment==staging and isinstance(vault,str) and vault.startswith("ocid1.vault."))
        result["vault_phase"]="vault-resolved"
        client=sdk.vault.VaultsClient(config)
        for label,name in zip(("runtime","backup"),VAULT_DIAG_NAMES):
            try:result[label+"_secret"],ids[name]=vault_secret_metadata(client,staging,vault,name)
            except Exception:pass
    except Exception as exc:
        status=getattr(exc,"status",None)
        if type(status) is int and status in METER_HTTP:result["vault_phase"]="vault-http-"+str(status)
    # Policy references by name remain observable without Vault metadata.
    try:
        result["backup_policy_reference"]=vault_policy_reference(sdk.identity.IdentityClient(config),
            config["tenancy"],staging,instance,VAULT_DIAG_NAMES[1],ids[VAULT_DIAG_NAMES[1]])
    except Exception:pass
    # Audit is independent of the Vault and IAM endpoints. Exact name or ID
    # matching remains mandatory; no secret values or request payloads used.
    result["audit_phase"]="lookup-unverified"
    try:
        finish=now or dt.datetime.now(dt.timezone.utc)
        audit=sdk.audit.AuditClient(config,timeout=(5,20),retry_strategy=sdk.retry.NoneRetryStrategy())
        events=bounded_audit_events(audit,staging,finish-dt.timedelta(minutes=90),finish)
        lookup=vault_lookup_states(events,instance,VAULT_DIAG_NAMES,ids)
        for label,name in zip(("runtime","backup"),VAULT_DIAG_NAMES):result[label+"_lookup"]=lookup[name]
        result["audit_phase"]="complete"
    except Exception as exc:
        status=getattr(exc,"status",None)
        if type(status) is int and status in METER_HTTP:result["audit_phase"]="audit-http-"+str(status)
    return result


def run(env,sdk,*,admit=dispatch.admit_exact_main_owner_request,observe_fn=observe):
    def fence():
        return admit(env,dt.datetime.now(dt.timezone.utc),operation=OPERATION)
    before=fence()
    config=control.config_from_env(sdk,env)
    result=observe_fn(sdk,config)
    result["vault_diagnostics"]=vault_diagnostics(sdk,config)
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
                'bucket_shape':next((x for x in BUCKET_SHAPES if value['bucket_shape']==x),'observation-unverified'),
                'aggregate_approximate_storage':next((x for x in ('under-1GiB','under-10GiB','under-19GB',
                    'at-or-above-19GB','unverified') if band==x),'unverified'),
                'home_region_verified':value['home_region_verified'] is True,
                'account_budget_verified':False,'monthly_requests_verified':False,
                'subscription_plan':next((x for x in PLAN_RESULTS if value['subscription_plan']==x),'unverified'),
                'iam_scope':next((x for x in SCOPE_RESULTS if value['iam_scope']==x),'unverified'),
                'reported_request_meter':next((x for x in METER_RESULTS if value['reported_request_meter']==x),'unverified'),
                'instance_principal_verified':False,'writes':0,'allocation_performed':False}
        diag=value['vault_diagnostics']
        public['vault_diagnostics']={key:next((state for state in allowed if diag[key]==state),'unverified')
            for key,allowed in (("runtime_secret",VAULT_DIAG_STATES),("backup_secret",VAULT_DIAG_STATES),
            ("runtime_lookup",VAULT_LOOKUP_STATES),("backup_lookup",VAULT_LOOKUP_STATES),
            ("backup_policy_reference",VAULT_POLICY_STATES),("vault_phase",VAULT_PHASE_STATES),
            ("audit_phase",AUDIT_PHASE_STATES))}
        print('REGISTERED_STORAGE_INVENTORY '+json.dumps(public,sort_keys=True))
        return 0
    except Exception:
        print('REGISTERED_STORAGE_INVENTORY_BLOCKED read_only=true account_budget_verified=false',file=sys.stderr)
        return 1


if __name__=='__main__':raise SystemExit(main())
