#!/usr/bin/env python3
"""Create only the fixed EMPTY staging backup custody, under verified Free Tier.

This is a provider control-plane operation, not a backup admission. It never
uploads/reads data, alters existing IAM, creates a credential, changes a
subscription, deletes/locks anything, or claims complete current-month usage.
An ambiguous operation stops; a fresh owner request may reconcile exact state.
"""
import datetime as dt
import json
import os
import sys

import a1_registered_storage_probe as probe
import oci_control_plane as control
import staging_dispatch as dispatch

OPERATION = "a1-staging-backup-custody"
ALLOWED_SCOPE = frozenset({"absent-no-broad-runtime-grant","partial-no-broad-runtime-grant",
                            "exact-no-broad-runtime-grant"})

def require(ok):
    if not ok: raise probe.Blocked("registered-custody-precondition")

def empty_bucket(client, namespace, staging):
    rows = probe.complete(client.list_buckets(namespace,staging,limit=probe.MAX_BUCKETS+1),probe.MAX_BUCKETS)
    found = [r for r in rows if r.name.casefold()==probe.BUCKET.casefold()]
    require(len(found)<=1)
    if not found: return "absent"
    require(found[0].name==probe.BUCKET)
    b = probe.scoped_bucket(client,namespace,staging,probe.BUCKET)
    require(b.public_access_type=="NoPublicAccess" and b.storage_tier=="Standard" and
            b.versioning=="Disabled" and b.freeform_tags==probe.TAGS and b.approximate_size==0 and
            b.auto_tiering=="Disabled" and b.replication_enabled is False and b.is_read_only is False and
            b.object_lifecycle_policy_etag is None and b.object_events_enabled is False and b.kms_key_id is None)
    require(not probe.complete(client.list_preauthenticated_requests(namespace,probe.BUCKET,limit=1),1))
    require(not probe.complete(client.list_multipart_uploads(namespace,probe.BUCKET,limit=1),1))
    objects=client.list_objects(namespace,probe.BUCKET,limit=1)
    require(not objects.headers.get("opc-next-page") and objects.data.objects==[] and not objects.data.next_start_with)
    rules=probe.complete(client.list_retention_rules(namespace,probe.BUCKET,limit=2),2,field="items")
    if not rules: return "empty-no-rule"
    require(len(rules)==1 and rules[0].display_name==probe.RULE and
            rules[0].duration is not None and type(rules[0].duration.time_amount) is int and
            rules[0].duration.time_amount==8 and rules[0].duration.time_unit=="DAYS" and
            rules[0].time_rule_locked is None)
    return "exact"

def free_headroom(value):
    require(value["subscription_plan"]=="free-tier-no-upgrade" and value["home_region_verified"] is True and
            value["aggregate_approximate_storage"]=="under-1GiB" and
            value["reported_request_meter"]=="reported-under-25k" and value["iam_scope"] in ALLOWED_SCOPE)

def reconcile(sdk,config,fence,*,observe=probe.observe,resolve=control.resolve_existing_host):
    root=config["tenancy"]
    staging,instance=resolve(sdk,config)
    identity=sdk.identity.IdentityClient(config)
    client=sdk.object_storage.ObjectStorageClient(config)
    namespace=probe.namespace_for(client)
    no_retry=sdk.retry.NoneRetryStrategy()
    def state():
        fence()
        require(resolve(sdk,config)==(staging,instance))
        value=observe(sdk,config)
        free_headroom(value)
        bucket=empty_bucket(client,namespace,staging)
        require((bucket!="absent")==value["bucket"]["present"])
        require(bucket!="exact" or value["bucket"]["policy_exact"] is True)
        scope=probe.iam_scope(sdk,config,identity,root,staging,instance)
        require(scope==value["iam_scope"] and scope in ALLOWED_SCOPE)
        fence()
        return bucket,scope
    # Exactly four possible create-only calls. After each single attempt,
    # fresh readbacks and owner/main fence; no automatic retry on ambiguity.
    created=[]
    bucket,scope=state()
    if bucket=="absent":
        client.create_bucket(namespace,sdk.object_storage.models.CreateBucketDetails(
            compartment_id=staging,name=probe.BUCKET,public_access_type="NoPublicAccess",
            storage_tier="Standard",versioning="Disabled",auto_tiering="Disabled",object_events_enabled=False,freeform_tags=probe.TAGS),
            retry_strategy=no_retry)
        created.append("bucket")
        bucket,scope=state()
        require(bucket=="empty-no-rule")
    if bucket=="empty-no-rule":
        client.create_retention_rule(namespace,probe.BUCKET,sdk.object_storage.models.CreateRetentionRuleDetails(
            display_name=probe.RULE,duration=sdk.object_storage.models.Duration(time_amount=8,time_unit="DAYS")),
            retry_strategy=no_retry)
        created.append("retention")
        bucket,scope=state()
    require(bucket=="exact")
    if scope=="absent-no-broad-runtime-grant":
        identity.create_dynamic_group(sdk.identity.models.CreateDynamicGroupDetails(
            compartment_id=root,name=probe.GROUP,description="Registered staging backup custody for the exact adopted A1",
            matching_rule=probe.matching_rule(instance)),retry_strategy=no_retry)
        created.append("group")
        bucket,scope=state()
    require(bucket=="exact" and scope in ("partial-no-broad-runtime-grant","exact-no-broad-runtime-grant"))
    if scope=="partial-no-broad-runtime-grant":
        groups=probe.complete(identity.list_dynamic_groups(root,name=probe.GROUP,limit=2),2)
        require(len(groups)==1)
        group=groups[0]
        require(group.name==probe.GROUP and group.compartment_id==root and group.lifecycle_state=="ACTIVE" and
                group.matching_rule==probe.matching_rule(instance))
        statements=probe.policy_statements(group.id,staging)
        require(state()==("exact","partial-no-broad-runtime-grant"))
        identity.create_policy(sdk.identity.models.CreatePolicyDetails(
            compartment_id=staging,name=probe.POLICY,description="Only bounded registered staging backup custody",
            statements=statements),retry_strategy=no_retry)
        created.append("policy")
    require(state()==("exact","exact-no-broad-runtime-grant"))
    return {"bucket_private":True,"empty":True,"retention_days":8,"retention_locked":False,
            "instance_policy_exact":True,"instance_access_verified":False,"free_tier_no_upgrade":True,
            "monthly_requests_verified":False,"account_budget_verified":False,"created":created,
            "object_writes":0,"max_operational_bytes":probe.CAP}

def run(env,sdk,*,admit=dispatch.admit_exact_main_owner_request,apply=reconcile):
    initial=admit(env,dt.datetime.now(dt.timezone.utc),operation=OPERATION)
    def fence():
        require(admit(env,dt.datetime.now(dt.timezone.utc),operation=OPERATION)==initial)
    result=apply(sdk,control.config_from_env(sdk,env),fence)
    fence()
    return result

def main():
    try:
        import oci
        value=run(os.environ,oci)
        print("REGISTERED_BACKUP_CUSTODY "+json.dumps(value,sort_keys=True))
        return 0
    except Exception:
        print("REGISTERED_BACKUP_CUSTODY_BLOCKED inspect-read-only-before-retry",file=sys.stderr)
        return 1

if __name__=="__main__": raise SystemExit(main())
