"""Create-only backup reader/key preparation using existing Atlas/Vault authority.

The existing Mongo workflow selects this typed mode only after an exact owner
request. Trusted owner-fenced callers
must establish current runtime custody before invoking this controller. Never
change, adopt, rotate or delete an existing principal or secret. No data read.
"""
from __future__ import annotations

import base64
import hmac
import secrets
import time
from urllib.parse import quote

import a1_registered_backup_bundle as b
import a1_component_package as pkg
import project_registered_backend_mongo as mongo
from identity_staging_lifecycle_principals import CandidateVault
from identity_staging_lifecycle_candidate_bundle import canonical


def vault_type(project, root):
    _, audience = b.scope(project, root)
    name = b.secret_name(project, root)
    class BackupVault(CandidateVault):
        pass
    BackupVault.name = name
    BackupVault.tags = {"application": "shadowops-" + audience, "environment": "staging",
                        "managed-by": "shadowops-infra", "purpose": "backup-reader"}
    BackupVault.description = "ShadowOps " + audience + " staging dedicated backup reader and key"
    BackupVault.retry_prefix = name + ":"
    return BackupVault


def labels(bundle):
    return [{"key": k, "value": v} for k, v in (
        ("managed-by", "shadowops-infra"), ("environment", "staging"),
        ("project", bundle["project"]), ("purpose", "backup-reader"), ("candidate", bundle["nonce"])
    )]


def exact_user(row, bundle):
    b.require(isinstance(row, dict) and row.get("username") == bundle["credential"]["username"]
              and row.get("databaseName") == "admin"
              and row.get("groupId", bundle["project_id"]) == bundle["project_id"]
              and row.get("scopes") == [{"name": bundle["cluster"], "type": "CLUSTER"}]
              and all(row.get(k, "NONE") == "NONE" for k in ("awsIAMType", "ldapAuthType", "oidcAuthType", "x509Type"))
              and not row.get("deleteAfterDate"))
    roles = row.get("roles")
    b.require(isinstance(roles, list) and len(roles) == 1 and isinstance(roles[0], dict)
              and not set(roles[0]) - {"roleName", "databaseName", "collectionName"}
              and not roles[0].get("collectionName")
              and roles[0].get("roleName") == "read" and roles[0].get("databaseName") == bundle["database"])
    observed = row.get("labels")
    b.require(isinstance(observed, list) and len(observed) == len(labels(bundle))
              and all(isinstance(item, dict) and set(item) == {"key", "value"} for item in observed)
              and {tuple(sorted(item.items())) for item in observed} ==
                  {tuple(sorted(item.items())) for item in labels(bundle)})


def fresh(project, root, target):
    database, _ = b.scope(project, root)
    nonce = secrets.token_hex(12)
    return b.validate(project, root, {"schema": 1, "environment": "staging", "project": project,
        "database": database, **target, "nonce": nonce,
        "credential": {"username": b.username(project, root, nonce), "password": secrets.token_urlsafe(32)},
        "encryption_key": base64.b64encode(secrets.token_bytes(32)).decode("ascii")})


def ensure(project, root, client, project_id, anchors, store, *, fence, runtime_reader, pause=time.sleep):
    """Existing owner fence + private runtime URI reader are mandatory.

    Metadata-only proof, not an actual effective privilege or backup receipt.
    The runtime reader must be the existing independently verified candidate
    custody reader, not a caller-supplied URI or a public manifest.
    """
    database, _ = b.scope(project, root)
    b.require(getattr(store, "name", None) == b.secret_name(project, root))
    fence()
    target, old_names, old = mongo.binding(client, project_id, anchors)
    runtime_uri = runtime_reader()
    b.require(mongo.backend.valid_mongo_uri(runtime_uri, database))
    from urllib.parse import urlsplit
    b.require(urlsplit(runtime_uri).hostname == target["host"])
    prefix = "/api/atlas/v2/groups/" + project_id + "/databaseUsers"
    def path(bundle):
        return prefix + "/admin/" + quote(bundle["credential"]["username"], safe="")
    def valid(bundle):
        value = b.validate(project, root, bundle)
        b.require(all(value[k] == v for k, v in target.items())
                  and value["credential"]["username"] not in old_names)
        b.bind_runtime(project, root, value, runtime_uri)
        return value
    def recheck():
        fence()
        b.require(mongo.binding(client, project_id, anchors) == (target, old_names, old))
        observed = runtime_reader()
        b.require(isinstance(observed, str) and hmac.compare_digest(runtime_uri, observed))
    bundle = store.load()
    custody_created = bundle is None
    if bundle is None:
        bundle = valid(fresh(project, root, target))
        b.require(client.request("GET", path(bundle), allow_missing=True) is None)
        recheck()
        store.create(bundle)
    bundle = valid(bundle)
    def custody():
        b.require(hmac.compare_digest(canonical(bundle), canonical(valid(store.load()))))
    custody()
    current = client.request("GET", path(bundle), allow_missing=True)
    created = False
    if current is None:
        recheck()
        custody()
        b.require(client.request("GET", path(bundle), allow_missing=True) is None)
        fence()
        row = bundle["credential"]
        # The one possible Atlas write: a new database-scoped READ user.
        client.request("POST", prefix, {"databaseName": "admin", "groupId": project_id,
            "username": row["username"], "password": row["password"],
            "roles": [{"databaseName": database, "roleName": "read"}],
            "scopes": [{"name": target["cluster"], "type": "CLUSTER"}], "labels": labels(bundle)})
        created = True
    else:
        exact_user(current, bundle)
    for attempt in range(30):
        current = client.request("GET", path(bundle), allow_missing=True)
        if current is not None:
            exact_user(current, bundle)
            break
        if attempt == 29:
            raise pkg.Blocked("registered-backup-principal-unverified")
        pause(2)
    recheck()
    custody()
    exact_user(client.request("GET", path(bundle)), bundle)
    return {"project": project, "environment": "staging", "principal": "read-metadata-exact",
            "vault_custody": "created" if custody_created else "preserved",
            "writes": int(created) + int(custody_created), "existing_assignments_changed": False,
            "effective_privileges_verified": False, "backup_verified": False, "deployment_authorized": False}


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
        exact_user(row,value)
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


def operate(env, sdk, *, admit=mongo.admitted, image=mongo.plan.image_observation,
            factory=mongo.Client, runtime_vault=mongo.GameMongoVault, backup_vault=vault_type,
            runtime_candidate=mongo.read_verified_candidate, root=mongo.onboarding.ROOT):
    """Fixed existing workflow, exact owner comment + source admission."""
    from oci_control_plane import config_from_env, NEEDED
    inspection=env.get("CONFIRM")==mongo.BACKUP_INSPECT_CONFIRM
    opts={"backup":True,**({"inspection":True} if inspection else {})}
    def admitted():
        return admit(env,**opts)
    request, infra, source = mongo.phase("backup-owner-source-admission",admitted) if inspection else admitted()
    b.require(env.get("CONFIRM") in (mongo.BACKUP_CONFIRM,mongo.BACKUP_INSPECT_CONFIRM)
              and (not inspection or mongo.PROJECT=="tactical-shadowops") and env.get("PROJECT")==mongo.PROJECT)
    project = mongo.PROJECT
    b.scope(project, root)
    def checked(stage,fn):
        return mongo.phase(stage,fn) if inspection else fn()
    checked("backup-staging-configuration",lambda:b.require(all(env.get(name) for name in
            ("IDENTITY_ATLAS_PROJECT_ID","ATLAS_API_PUBLIC_KEY","ATLAS_API_PRIVATE_KEY",*mongo.URI_KEYS,*NEEDED))))
    def fence():
        b.require(admitted() == (request, infra, source))
    candidate=checked("backup-signed-image",lambda:image(source))
    checked("backup-signed-image",lambda:b.require(candidate.get("status")=="image-attested"
                    and mongo.backend.DIGEST.fullmatch(candidate.get("digest",""))))
    fence()
    project_id = env["IDENTITY_ATLAS_PROJECT_ID"]
    anchors = [env[name] for name in mongo.URI_KEYS]
    client=checked("backup-atlas-client",lambda:factory(env["ATLAS_API_PUBLIC_KEY"],env["ATLAS_API_PRIVATE_KEY"]))
    config=checked("backup-oci-config",lambda:config_from_env(sdk,env))
    runtime_store=checked("backup-vault-binding",lambda:runtime_vault(sdk,config,request))
    store=checked("backup-vault-binding",lambda:backup_vault(project,root)(sdk,config,request))
    checked("backup-vault-binding",lambda:b.require(runtime_store.vault==store.vault
                     and runtime_store.compartment==store.compartment))
    def runtime_reader():
        value = runtime_candidate(client, project_id, anchors, runtime_store,
                                  fence=fence, project=project, root=root)
        b.require(value is not None)
        return mongo.private_uri(value)
    result = (observe if inspection else ensure)(project, root, client, project_id, anchors, store,
                    fence=fence, runtime_reader=runtime_reader)
    fence()
    return {**result, "request_id": request, "infra_sha": infra, "source_sha": source,
            "image_digest": candidate["digest"]}


def public_receipt(result, env):
    """Emit only reviewed public metadata, never serialize a provider result."""
    inspection=env.get("CONFIRM")==mongo.BACKUP_INSPECT_CONFIRM
    states=("absent","metadata-exact") if inspection else ("created","preserved")
    state=next((v for v in states if result.get("vault_custody")==v),None)
    principals=("not-observed","absent","read-metadata-exact") if inspection else ("read-metadata-exact",)
    principal=next((v for v in principals if result.get("principal")==v),None)
    writes=next((v for v in (0,1,2) if type(result.get("writes")) is int and result["writes"]==v),None)
    b.require(state is not None and principal is not None and writes is not None
              and (not inspection or writes==0))
    request,infra,source=(env.get(k,"") for k in ("REQUEST_ID","INFRA_SHA","SOURCE_SHA"))
    b.require(mongo.dispatch.NUMBER.fullmatch(request) and mongo.dispatch.SHA.fullmatch(infra)
              and mongo.dispatch.SHA.fullmatch(source) and result.get("request_id")==request
              and result.get("infra_sha")==infra and result.get("source_sha")==source)
    project=next((v for v in ("tactical-shadowops","tactics-of-matthias") if env.get("PROJECT")==v),None)
    b.require(project==result.get("project") and project is not None
              and result.get("environment")=="staging"
              and all(result.get(k) is False for k in ("existing_assignments_changed","effective_privileges_verified","backup_verified","deployment_authorized")))
    digest=result.get("image_digest","")
    b.require(isinstance(digest,str) and mongo.backend.DIGEST.fullmatch(digest))
    return {"project":project,"environment":"staging","vault_custody":state,"principal":principal,
            "writes":writes,"request_id":request,"infra_sha":infra,"source_sha":source,
            "image_digest":digest,"existing_assignments_changed":False,"effective_privileges_verified":False,
            "backup_verified":False,"deployment_authorized":False}


if __name__ == "__main__":
    import os
    import json
    import sys
    try:
        import oci
        marker=("REGISTERED_BACKUP_READER_OBSERVED " if os.environ.get("CONFIRM")==mongo.BACKUP_INSPECT_CONFIRM
                else "REGISTERED_BACKUP_READER_PREPARED ")
        print(marker + json.dumps(public_receipt(operate(os.environ, oci),os.environ), sort_keys=True))
    except mongo.PhaseBlocked as exc:
        # Only fixed classifications, never provider text or private values.
        allowed={"backup-owner-source-admission","backup-staging-configuration","backup-signed-image",
                 "backup-atlas-client","backup-oci-config","backup-vault-binding","backup-atlas-binding","backup-runtime-custody",
                 "backup-vault-read","backup-bundle-admission","backup-user-metadata",
                 "backup-atlas-recheck","backup-runtime-recheck","backup-vault-recheck","backup-user-recheck",
                 "mongo-atlas-binding","mongo-vault-read","mongo-bundle-admission","mongo-user-metadata",
                 "mongo-atlas-recheck","mongo-vault-recheck"}
        print("REGISTERED_BACKUP_READER_BLOCKED phase="+next((name for name in sorted(allowed) if name==str(exc)),"unverified"),
              file=sys.stderr)
        raise SystemExit(1)
    except Exception:
        print("REGISTERED_BACKUP_READER_BLOCKED inspect-before-retry", file=sys.stderr)
        raise SystemExit(1)
