"""Fixed nonprivileged OCI A1 instance-principal readback, no backup writes."""
import datetime as dt
import os
import re
import sys

import a1_registered_storage_probe as inventory
import oci_control_plane as control
import staging_dispatch as dispatch

OPERATION="a1-staging-backup-access"
MARKER="REGISTERED_BACKUP_INSTANCE_ACCESS_OK bucket_private=true retention_days=8 empty=true object_writes=0"
PHASES=("nonroot","metadata","metadata-name","metadata-shape","metadata-compartment","metadata-region","sdk","signer","namespace","bucket","par","retention","retention-id","retention-time","objects")
STATUS=("unverified","400","401","403","404","409","422","429","500","502","503","504")
COMMAND=r"""#!/bin/bash
set -eu
exec /opt/shadowops/registered-runtime-venv/bin/python -I -B - <<'PYTHON'
import os,sys,json,logging,urllib.request,re
from datetime import datetime
logging.disable(logging.CRITICAL)
P="nonroot"
def req(ok):
    if not ok: raise ValueError("unverified")
def complete(reply,rows):
    req(not reply.headers.get("opc-next-page") and isinstance(rows,list))
    return rows
try:
    req(os.geteuid()!=0)
    P="metadata"
    # Read only fixed scalar metadata; never retrieve the full document,
    # which may contain arbitrary user data and exceed an unrelated bound.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):return None
    base="http://169.254.169.254/opc/v2/instance/"
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def scalar(field):
        url=base+field
        with opener.open(urllib.request.Request(url,headers={"Authorization":"Bearer Oracle"}),timeout=3) as reply:
            raw=reply.read(513)
            req(reply.status==200 and 0<len(raw)<=512 and reply.geturl()==url)
        value=raw.decode("ascii").strip()
        if value.startswith('"'):value=json.loads(value)
        req(isinstance(value,str) and 0<len(value)<=256)
        return value
    P="metadata-name"
    req(scalar("displayName")=="chess-studio-staging")
    P="metadata-shape"
    req(scalar("shape")=="VM.Standard.A1.Flex")
    P="metadata-compartment"
    comp=scalar("compartmentId")
    req(re.fullmatch(r"ocid1\.compartment\.oc1\.[A-Za-z0-9._-]{10,200}",comp))
    P="metadata-region"
    req(scalar("canonicalRegionName")=="eu-frankfurt-1")
    P="sdk"
    import oci
    req(oci.__version__=="2.185.2")
    P="signer"
    signer=oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
    req(signer.region=="eu-frankfurt-1")
    client=oci.object_storage.ObjectStorageClient({"region":"eu-frankfurt-1"},signer=signer,timeout=(5,20),
        retry_strategy=oci.retry.NoneRetryStrategy())
    P="namespace"
    namespace=client.get_namespace().data
    req(isinstance(namespace,str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{2,62}",namespace))
    bucket="shadowops-staging-registered-backups"
    P="bucket"
    b=client.get_bucket(namespace,bucket).data
    req(b.name==bucket and b.namespace==namespace and b.compartment_id==comp and
        b.public_access_type=="NoPublicAccess" and b.storage_tier=="Standard" and
        b.versioning=="Disabled" and b.auto_tiering in (None,"Disabled") and
        b.replication_enabled is False and b.is_read_only is False and
        b.object_lifecycle_policy_etag is None and b.object_events_enabled is False and b.kms_key_id is None and
        b.freeform_tags=={"application":"shadowops","environment":"staging",
                         "purpose":"registered-backup","managed-by":"shadowops-infra"})
    P="par"
    reply=client.list_preauthenticated_requests(namespace,bucket,limit=1)
    req(complete(reply,reply.data)==[])
    P="retention"
    reply=client.list_retention_rules(namespace,bucket)
    rules=complete(reply,reply.data.items)
    req(len(rules)==1 and rules[0].display_name=="registered-staging-seven-day-restore" and
        type(rules[0].duration.time_amount) is int and rules[0].duration.time_amount==8 and
        rules[0].duration.time_unit=="DAYS" and rules[0].time_rule_locked is None)
    P="retention-id"
    req(isinstance(rules[0].id,str) and 0<len(rules[0].id)<=256)
    P="retention-time"
    req(isinstance(rules[0].time_modified,datetime))
    P="objects"
    reply=client.list_objects(namespace,bucket,limit=1)
    req(complete(reply,reply.data.objects)==[] and not reply.data.next_start_with)
    print("REGISTERED_BACKUP_INSTANCE_ACCESS_OK bucket_private=true retention_days=8 empty=true object_writes=0")
except Exception as exc:
    status=getattr(exc,"status",None)
    label=str(status) if type(status) is int and status in (400,401,403,404,409,422,429,500,502,503,504) else "unverified"
    print("REGISTERED_BACKUP_INSTANCE_ACCESS_BLOCKED phase="+P+" status="+label)
    sys.exit(1)
PYTHON
"""

def classify(output,state,code):
    if not isinstance(output,str) or len(output)>512:
        raise ValueError("malformed-instance-access")
    line=output.strip()
    if state=="SUCCEEDED" and type(code) is int and code==0 and line==MARKER:
        return MARKER,True
    if state!="SUCCEEDED" and type(code) is int and code!=0:
        pattern=r"REGISTERED_BACKUP_INSTANCE_ACCESS_BLOCKED phase=("+"|".join(PHASES)+r") status=("+"|".join(STATUS)+r")"
        if re.fullmatch(pattern,line):return line,False
    raise ValueError("unverified-instance-access")

def require(ok):
    if not ok:raise inventory.Blocked("registered-custody-access-precondition")

def run(env,sdk,*,admit=dispatch.admit_exact_main_owner_request,observe=inventory.observe,execute=None):
    if execute is None:
        from oci_host_probe import execute
    first=admit(env,dt.datetime.now(dt.timezone.utc),operation=OPERATION)
    config=control.config_from_env(sdk,env)
    v=observe(sdk,config)
    require(v["subscription_plan"]=="free-tier-no-upgrade" and v["home_region_verified"] is True and
            v["aggregate_approximate_storage"]=="under-1GiB" and
            v["reported_request_meter"]=="reported-under-25k" and v["iam_scope"]=="exact-no-broad-runtime-grant" and
            v["bucket_shape"]=="empty-exact" and v["bucket"]=={"present":True,"policy_exact":True,"below_dedicated_cap":True})
    require(admit(env,dt.datetime.now(dt.timezone.utc),operation=OPERATION)==first)
    execute(sdk,config,probe="registered-backup-access")
    require(admit(env,dt.datetime.now(dt.timezone.utc),operation=OPERATION)==first)

def main():
    try:
        import oci
        run(os.environ,oci)
        return 0
    except Exception:
        print("REGISTERED_BACKUP_INSTANCE_ACCESS_PRECHECK_OR_RUN_BLOCKED",file=sys.stderr)
        return 1

if __name__=="__main__":raise SystemExit(main())
