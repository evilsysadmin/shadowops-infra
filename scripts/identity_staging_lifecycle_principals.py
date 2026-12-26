"""Create-only scoped candidate principals; never change active Identity users.

The reviewed controller supplies owner admission and a serialized, private
create-only Vault store. No CLI, host activation, actual user deletion or
role assignment to any existing principal. Readback proves API metadata,
not passwords or authenticated effective privileges.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from urllib.parse import quote, urlsplit

import identity_staging_atlas_role_manager as manager
import identity_staging_lifecycle_role_plan as roleplan
from identity_staging_atlas_provision import validate_inputs
from identity_staging_atlas import _connection

from identity_staging_lifecycle_candidate_bundle import (
    ROLES, SECRET_NAME, TAGS, CLUSTER, MAX_BUNDLE, PrincipalBlocked, require,
    validate_bundle, make_bundle, private_uri, canonical, _unique_pairs,
)

def binding(client, project, uris):
    # Existing role manager checks exact old cluster and user scopes; retain the
    # whole private snapshot for comparison, never print the returned paths.
    report,old_users=roleplan._read_role_state(client,project,uris)
    require(set(report["existing_assignments"])=={"runtime","inventory","backup"}
            and set(report["existing_assignments"].values()) <= {"database-scoped","collection-scoped"}
            and roleplan.definitions(report)=={name:"exact" for name in roleplan.definition_payloads()})
    normalized=validate_inputs(*uris)
    host=_connection(normalized[0])[0]
    old_names={_connection(uri)[1] for uri in normalized}
    collection=client.request("GET","/api/atlas/v2/groups/"+project+"/clusters")
    require(isinstance(collection,dict) and isinstance(collection.get("results"),list)
            and type(collection.get("totalCount")) is int
            and collection["totalCount"]==len(collection["results"]))
    matches=[]
    for row in collection["results"]:
        require(isinstance(row,dict))
        if urlsplit((row.get("connectionStrings") or {}).get("standardSrv","")).hostname==host:
            matches.append(row)
    require(len(matches)==1 and isinstance(matches[0].get("name"),str)
            and CLUSTER.fullmatch(matches[0]["name"])
            and matches[0].get("groupId",project)==project)
    return {"project_id":project,"host":host,"cluster":matches[0]["name"]},old_names,old_users


def tags(bundle,kind):
    return [{"key":"managed-by","value":"shadowops-infra"},{"key":"environment","value":"staging"},
            {"key":"candidate","value":bundle["nonce"]},{"key":"purpose","value":kind}]


def verify_user(value,bundle,kind,*,role=None):
    row=bundle["credentials"][kind]
    expected_roles=[{"databaseName":"admin","roleName":role if role is not None else ROLES[kind]}]
    require(isinstance(value,dict))
    roles=value.get("roles")
    require(isinstance(roles,list) and len(roles)==1 and isinstance(roles[0],dict)
            and not set(roles[0])-{"databaseName","roleName","collectionName"}
            and not roles[0].get("collectionName")
            and [{"databaseName":roles[0].get("databaseName"),"roleName":roles[0].get("roleName")}]==expected_roles)
    require(value.get("username")==row["username"]
            and value.get("databaseName")=="admin" and value.get("groupId",bundle["project_id"])==bundle["project_id"]
            and value.get("scopes")==[{"name":bundle["cluster"],"type":"CLUSTER"}]
            and all(value.get(key,"NONE")=="NONE" for key in ("awsIAMType","ldapAuthType","oidcAuthType","x509Type"))
            and not value.get("deleteAfterDate"))
    labels=value.get("labels")
    require(isinstance(labels,list) and len(labels)==len(tags(bundle,kind))
            and all(isinstance(item,dict) and set(item)=={"key","value"} for item in labels)
            and {tuple(sorted(item.items())) for item in labels}=={tuple(sorted(item.items())) for item in tags(bundle,kind)})


def ensure(client, project, uris, store, *, fence, pause=time.sleep):
    """Expand new users only after durable new private credential custody."""
    fence()
    target,old_names,old_users=binding(client,project,uris)
    prefix="/api/atlas/v2/groups/"+project+"/databaseUsers"
    def recheck():
        fence()
        next_target,next_names,next_users=binding(client,project,uris)
        require((next_target,next_names,next_users)==(target,old_names,old_users))
    def path(bundle,kind):
        return prefix+"/admin/"+quote(bundle["credentials"][kind]["username"],safe="")
    bundle=store.load()
    custody_created=bundle is None
    if bundle is None:
        bundle=make_bundle(target,old_names)
        # Randomly named prospective users still must be proven absent.
        require(all(client.request("GET",path(bundle,kind),allow_missing=True) is None for kind in ROLES))
        recheck()
        store.create(bundle)
    bundle=validate_bundle(bundle,target,old_names)
    def custody():
        observed=validate_bundle(store.load(),target,old_names)
        require(hmac.compare_digest(canonical(bundle),canonical(observed)))
    custody()
    created=[]
    for kind in ROLES:
        current=client.request("GET",path(bundle,kind),allow_missing=True)
        if current is None:
            recheck()
            custody()
            # Do not overwrite or reset an existing user's password even if
            # its role or identity conflicts with the expected candidate.
            require(client.request("GET",path(bundle,kind),allow_missing=True) is None)
            fence()
            row=bundle["credentials"][kind]
            client.request("POST",prefix,{"databaseName":"admin","groupId":project,
                "username":row["username"],"password":row["password"],
                "roles":[{"databaseName":"admin","roleName":ROLES[kind]}],
                "scopes":[{"name":bundle["cluster"],"type":"CLUSTER"}],"labels":tags(bundle,kind)})
            created.append(kind)
        else:
            verify_user(current,bundle,kind)
        for attempt in range(30):
            current=client.request("GET",path(bundle,kind),allow_missing=True)
            if current is not None:
                verify_user(current,bundle,kind)
                break
            if attempt==29:
                raise PrincipalBlocked("Identity candidate readback unavailable")
            pause(2)
    recheck()
    custody()
    for kind in ROLES:
        verify_user(client.request("GET",path(bundle,kind)),bundle,kind)
    return {"environment":"staging","created_principal_kinds":created,
            "writes":len(created)+int(custody_created),"vault_custody":"created" if custody_created else "preserved",
            "candidate_principals":{kind:"metadata-exact" for kind in ROLES},
            "existing_assignments_changed":False,"writer_assigned":False,"restore_assigned":False,
            "effective_privileges_verified":False,"journal_verified":False,"activation_authorized":False}


class CandidateVault:
    """Fixed new candidate custody only; preserve existing active Vault secrets."""
    name=SECRET_NAME
    tags=TAGS
    description="ShadowOps staging Identity lifecycle candidate (not active)"
    retry_prefix="identity-staging-lifecycle-v3:"
    def __init__(self,sdk,config,request_id):
        from chronicles_api_provision import resolve_vault
        from oci_control_plane import resolve_existing_host, DEFAULT_REGION
        require(config.get("region")==DEFAULT_REGION and isinstance(request_id,str)
                and re.fullmatch(r"[1-9][0-9]{0,18}",request_id))
        self.sdk,self.request_id=sdk,request_id
        try:
            self.compartment,_=resolve_existing_host(sdk,config)
            self.vault,self.key,observed_compartment=resolve_vault(sdk,config,self.compartment)
            require(self.compartment==observed_compartment)
            self.client=sdk.vault.VaultsClient(config)
            self.reader=sdk.secrets.SecretsClient(config)
        except Exception:
            raise PrincipalBlocked("Identity candidate Vault binding unavailable") from None

    def _row(self):
        try:
            rows=self.sdk.pagination.list_call_get_all_results(
                self.client.list_secrets,self.compartment,vault_id=self.vault,name=self.name).data
        except Exception:
            raise PrincipalBlocked("Identity candidate Vault inventory unavailable") from None
        require(isinstance(rows,list) and len(rows)<=1)
        if not rows:return None
        row=rows[0]
        require(isinstance(row.id,str) and row.id.startswith("ocid1.vaultsecret.")
                and row.secret_name==self.name and row.vault_id==self.vault
                and row.key_id==self.key and row.compartment_id==self.compartment
                and row.lifecycle_state=="ACTIVE" and row.freeform_tags==self.tags)
        return row

    def load(self):
        row=self._row()
        if row is None:return None
        try:
            value=self.reader.get_secret_bundle_by_name(secret_name=self.name,
                vault_id=self.vault,stage="CURRENT").data
            require(value.secret_id==row.id)
            content=value.secret_bundle_content.content
            require(isinstance(content,str) and len(content)<=22000)
            raw=base64.b64decode(content,validate=True)
            require(len(raw)<=MAX_BUNDLE)
            result=json.loads(raw,object_pairs_hook=_unique_pairs)
            require(isinstance(result,dict))
            return result
        except Exception:
            raise PrincipalBlocked("Identity candidate Vault readback unavailable") from None

    def create(self,bundle):
        require(self._row() is None)
        raw=canonical(bundle)
        try:
            content=self.sdk.vault.models.Base64SecretContentDetails(
                content_type="BASE64",stage="CURRENT",content=base64.b64encode(raw).decode())
            details=self.sdk.vault.models.CreateSecretDetails(
                compartment_id=self.compartment,vault_id=self.vault,key_id=self.key,
                secret_name=self.name,freeform_tags=self.tags,
                description=self.description,secret_content=content)
            token=hashlib.sha256((self.retry_prefix+self.request_id).encode()).hexdigest()
            result=self.sdk.vault.VaultsClientCompositeOperations(self.client).create_secret_and_wait_for_state(
                details,wait_for_states=["ACTIVE"],waiter_kwargs={"max_interval_seconds":5,"max_wait_seconds":300},
                operation_kwargs={"opc_retry_token":token,"retry_strategy":self.sdk.retry.NoneRetryStrategy()}).data
            require(self._row().id==result.id)
        except Exception:
            raise PrincipalBlocked("Identity candidate Vault create unverified; inspect before retry") from None
        require(hmac.compare_digest(canonical(self.load()),raw))


def run(env, sdk, *, admit=roleplan.admitted, factory=manager.Client, vault=CandidateVault):
    from oci_control_plane import config_from_env, NEEDED
    require(env.get("CONFIRM")==roleplan.PRINCIPAL_CONFIRM)
    request,infra=admit(env)
    missing=[{"ATLAS_API_PUBLIC_KEY":"IDENTITY_ATLAS_API_PUBLIC_KEY",
              "ATLAS_API_PRIVATE_KEY":"IDENTITY_ATLAS_API_PRIVATE_KEY"}.get(key,key)
             for key in (*roleplan.KEYS,*NEEDED) if not env.get(key)]
    if missing:
        return {"request_id":request,"infra_sha":infra,"status":"missing-candidate-configuration",
                "missing_configuration_names":missing,"writes":0}
    def fence():
        require(admit(env)==(request,infra))
    try:
        # Never pass cloud credentials into Atlas or vice versa.
        config=config_from_env(sdk,env)
        client=factory(env["ATLAS_API_PUBLIC_KEY"],env["ATLAS_API_PRIVATE_KEY"])
        # Bind Atlas and prove all seven roles before even opening new custody.
        uris=[env[key] for key in roleplan.URI_KEYS]
        binding(client,env["IDENTITY_ATLAS_PROJECT_ID"],uris)
        store=vault(sdk,config,request)
        result=ensure(client,env["IDENTITY_ATLAS_PROJECT_ID"],uris,store,fence=fence)
        fence()
        return {"request_id":request,"infra_sha":infra,"status":"candidate-principals-prepared",**result}
    except Exception:
        return {"request_id":request,"infra_sha":infra,"status":"candidate-principals-unverified",
                "writes":"unverified","activation_authorized":False}


def main():
    import os
    import sys
    try:
        import oci
        result=run(os.environ,oci)
        print("STAGING_LIFECYCLE_PRINCIPALS "+json.dumps(result,sort_keys=True))
        return 0 if result["status"]=="candidate-principals-prepared" else 1
    except Exception:
        print("STAGING_LIFECYCLE_PRINCIPALS_BLOCKED",file=sys.stderr)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
