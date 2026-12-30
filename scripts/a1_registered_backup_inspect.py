"""Read-only, Tactical-only backup custody inspection; no creation entrypoint."""
from __future__ import annotations

import hmac
from urllib.parse import quote

import a1_registered_backup_bundle as b
import a1_registered_backup_provision as provision
import project_registered_backend_mongo as mongo
from identity_staging_lifecycle_candidate_bundle import canonical
from identity_staging_lifecycle_role_plan import ReadOnly


def observe(project, root, client, project_id, anchors, store, *, fence, runtime_reader):
    """Fixed metadata-only readback after an ambiguous create.

    Never open a database connection, enumerate unrelated users, or create a
    bundle. If custody is absent, do not claim a principal is absent.
    """
    from identity_staging_lifecycle_role_plan import ReadOnly
    client=ReadOnly(client)
    database, _=b.scope(project, root)
    b.require(getattr(store, "name", None)==b.secret_name(project, root))
    fence()
    target, old_names, old=mongo.phase("backup-atlas-binding",lambda:mongo.binding(client,project_id,anchors))
    runtime_uri=mongo.phase("backup-runtime-custody",runtime_reader)
    from urllib.parse import urlsplit
    b.require(mongo.backend.valid_mongo_uri(runtime_uri,database)
              and urlsplit(runtime_uri).hostname==target["host"])
    bundle=mongo.phase("backup-vault-read",store.load)
    def validate(value):
        value=b.validate(project,root,value)
        b.require(all(value[k]==v for k,v in target.items())
                  and value["credential"]["username"] not in old_names)
        b.bind_runtime(project,root,value,runtime_uri)
        return value
    def user_state(value):
        path="/api/atlas/v2/groups/"+project_id+"/databaseUsers/admin/"+quote(value["credential"]["username"],safe="")
        row=client.request("GET",path,allow_missing=True)
        if row is None:return "absent"
        provision.exact_user(row,value)
        return "read-metadata-exact"
    principal="not-observed"
    if bundle is not None:
        bundle=mongo.phase("backup-bundle-admission",lambda:validate(bundle))
        principal=mongo.phase("backup-user-metadata",lambda:user_state(bundle))
    fence()
    mongo.phase("backup-atlas-recheck",lambda:b.require(mongo.binding(client,project_id,anchors)==(target,old_names,old)))
    mongo.phase("backup-runtime-recheck",lambda:b.require(hmac.compare_digest(runtime_uri,runtime_reader())))
    again=mongo.phase("backup-vault-recheck",store.load)
    if bundle is None:
        b.require(again is None)
    else:
        mongo.phase("backup-vault-recheck",lambda:b.require(hmac.compare_digest(canonical(bundle),canonical(validate(again)))))
        mongo.phase("backup-user-recheck",lambda:b.require(user_state(bundle)==principal))
    fence()
    return {"project":project,"environment":"staging",
            "vault_custody":"absent" if bundle is None else "metadata-exact",
            "principal":principal,"writes":0,"existing_assignments_changed":False,
            "effective_privileges_verified":False,"backup_verified":False,"deployment_authorized":False}


def operate(env,sdk,*,admit=mongo.admitted,image=mongo.plan.image_observation,
            factory=mongo.Client,runtime_vault=mongo.GameMongoVault,backup_vault=provision.vault_type,
            runtime_candidate=mongo.read_verified_candidate,root=mongo.onboarding.ROOT):
    from oci_control_plane import config_from_env, NEEDED
    b.require(env.get("CONFIRM")==mongo.BACKUP_INSPECT_CONFIRM
              and env.get("PROJECT")==mongo.PROJECT=="tactical-shadowops")
    def admitted():
        return admit(env,backup=True,inspection=True)
    request,infra,source=mongo.phase("backup-owner-source-admission",admitted)
    def fence():
        b.require(admitted()==(request,infra,source))
    mongo.phase("backup-staging-configuration",lambda:b.require(all(env.get(name) for name in
        ("IDENTITY_ATLAS_PROJECT_ID","ATLAS_API_PUBLIC_KEY","ATLAS_API_PRIVATE_KEY",*mongo.URI_KEYS,*NEEDED))))
    candidate=mongo.phase("backup-signed-image",lambda:image(source))
    mongo.phase("backup-signed-image",lambda:b.require(candidate.get("status")=="image-attested"
                    and mongo.backend.DIGEST.fullmatch(candidate.get("digest",""))))
    fence()
    project_id=env["IDENTITY_ATLAS_PROJECT_ID"]
    anchors=[env[name] for name in mongo.URI_KEYS]
    client=ReadOnly(mongo.phase("backup-atlas-client",lambda:factory(env["ATLAS_API_PUBLIC_KEY"],env["ATLAS_API_PRIVATE_KEY"])))
    config=mongo.phase("backup-oci-config",lambda:config_from_env(sdk,env))
    runtime_store=mongo.phase("backup-vault-binding",lambda:runtime_vault(sdk,config,request))
    store=mongo.phase("backup-vault-binding",lambda:backup_vault(mongo.PROJECT,root)(sdk,config,request))
    b.require(runtime_store.vault==store.vault and runtime_store.compartment==store.compartment)
    def runtime_reader():
        value=runtime_candidate(client,project_id,anchors,runtime_store,fence=fence,project=mongo.PROJECT,root=root)
        b.require(value is not None)
        return mongo.private_uri(value)
    result=observe(mongo.PROJECT,root,client,project_id,anchors,store,fence=fence,runtime_reader=runtime_reader)
    fence()
    return result


def emit(result):
    # No data-derived value is ever passed to the logging sink. The run URL,
    # immutable workflow inputs and owner command identify the observation.
    b.require(result.get("project")=="tactical-shadowops" and result.get("environment")=="staging"
              and type(result.get("writes")) is int and result["writes"]==0
              and all(result.get(k) is False for k in ("existing_assignments_changed",
                    "effective_privileges_verified","backup_verified","deployment_authorized")))
    state=(result.get("vault_custody"),result.get("principal"))
    if state==("absent","not-observed"):
        print("REGISTERED_BACKUP_READER_OBSERVED custody=absent principal=not-observed writes=0 deployment_authorized=false")
    elif state==("metadata-exact","absent"):
        print("REGISTERED_BACKUP_READER_OBSERVED custody=metadata-exact principal=absent writes=0 deployment_authorized=false")
    elif state==("metadata-exact","read-metadata-exact"):
        print("REGISTERED_BACKUP_READER_OBSERVED custody=metadata-exact principal=read-metadata-exact writes=0 deployment_authorized=false")
    else:
        b.require(False)


if __name__=="__main__":
    import os
    import sys
    try:
        import oci
        emit(operate(os.environ,oci))
    except mongo.PhaseBlocked as exc:
        # A fixed code, never the exception string itself.
        allowed={"backup-owner-source-admission","backup-staging-configuration","backup-signed-image",
                 "backup-atlas-client","backup-oci-config","backup-vault-binding","backup-atlas-binding",
                 "backup-runtime-custody","backup-vault-read","backup-bundle-admission","backup-user-metadata",
                 "backup-atlas-recheck","backup-runtime-recheck","backup-vault-recheck","backup-user-recheck"}
        print("REGISTERED_BACKUP_READER_INSPECTION_BLOCKED phase="+next((v for v in sorted(allowed) if v==str(exc)),"unverified"),
              file=sys.stderr)
        raise SystemExit(1)
    except Exception:
        print("REGISTERED_BACKUP_READER_INSPECTION_BLOCKED phase=unverified",file=sys.stderr)
        raise SystemExit(1)
