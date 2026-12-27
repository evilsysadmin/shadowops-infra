"""Pure candidate derivation and fixed journal schema transport for A1.

No live service activation, no admin writer, no restore user or old root
credentials. The root wrapper holds the common lock and owns provider read,
candidate file writes and temporary network.
"""
from __future__ import annotations

import json
import re
import subprocess
from identity_staging_atlas import _connection, atlas_service_config, DATABASE
from identity_staging_atlas_backup import IMAGE, NETWORK
from identity_staging_atlas_backup_v3 import validate_v3_config
from identity_staging_lifecycle_candidate_bundle import validate_bundle, private_uri, require

SCHEMA_ROLE="shadowops_identity_staging_lifecycle_schema"
INDEX="staging_native_stepup_nonce_unique"
JOURNAL="admin_native_stepup_journal"
MARKER="IDENTITY_LIFECYCLE_JOURNAL_INDEX_VERIFIED"


def derive(active,bundle,reader_sha,readers_sha256):
    require(isinstance(active,dict) and active.get("environment")=="staging"
            and active.get("mongo_ca_pem")=="" and active.get("mongo_privilege_mode")=="database-scoped"
            and active.get("admin_inventory_access_history") is True
            and not active.get("admin_lifecycle_enabled") and not active.get("admin_lifecycle_mongo_uri"))
    host,app_user=_connection(active.get("mongo_uri"))
    inv_host,inv_user=_connection(active.get("admin_inventory_mongo_uri"))
    require(host==inv_host and app_user!=inv_user and isinstance(bundle,dict))
    target={"project_id":bundle.get("project_id"),"host":host,"cluster":bundle.get("cluster")}
    validate_bundle(bundle,target,{app_user,inv_user})
    # Preserve all current registered origins, service proofs, invite policy,
    # signing seed and TLS identity. Only the two DB credentials and exact
    # supported privilege mode differ; lifecycle remains disabled.
    service=atlas_service_config(active,private_uri(bundle,"runtime"),private_uri(bundle,"inventory"))
    service.pop("mongo_privilege_mode")
    row=bundle["credentials"]["backup_v3"]
    backup={"environment":"staging","host":host,"username":row["username"],"password":row["password"],
            "backup_key":bundle["backup_key"],"snapshot_schema":3,"reader_sha":reader_sha,
            "readers_sha256":readers_sha256}
    validate_v3_config(backup)
    return service,backup


def derive_active_backup(active,bundle,reader_sha,readers_sha256):
    """Rebind only the existing backup reader after one-way lifecycle exposure."""
    require(isinstance(active,dict) and active.get("environment")=="staging"
            and active.get("mongo_ca_pem")=="" and active.get("mongo_privilege_mode","")==""
            and active.get("admin_inventory_access_history") is True
            and active.get("admin_lifecycle_enabled") is True)
    host,app_user=_connection(active.get("mongo_uri"))
    inv_host,inv_user=_connection(active.get("admin_inventory_mongo_uri"))
    writer_host,writer_user=_connection(active.get("admin_lifecycle_mongo_uri"))
    require(host==inv_host==writer_host and len({app_user,inv_user,writer_user})==3
            and isinstance(bundle,dict))
    target={"project_id":bundle.get("project_id"),"host":host,"cluster":bundle.get("cluster")}
    # The current runtime and inventory are already the scoped candidate
    # principals. They must match the same approved Vault bundle exactly.
    validate_bundle(bundle,target,{writer_user})
    require(active["mongo_uri"]==private_uri(bundle,"runtime")
            and active["admin_inventory_mongo_uri"]==private_uri(bundle,"inventory"))
    row=bundle["credentials"]["backup_v3"]
    backup={"environment":"staging","host":host,"username":row["username"],"password":row["password"],
            "backup_key":bundle["backup_key"],"snapshot_schema":3,"reader_sha":reader_sha,
            "readers_sha256":readers_sha256}
    validate_v3_config(backup)
    return backup


def schema_script(bundle):
    row=bundle["credentials"]["schema"]
    # Password is strictly validated in derive, sent exclusively on stdin.
    return ("const expectedUser="+json.dumps(row["username"])+";\nconst password="+json.dumps(row["password"])+";\n"
            +"const journalName="+json.dumps(JOURNAL)+";\nconst expectedRole="+json.dumps(SCHEMA_ROLE)+";\n"
            +"const indexName="+json.dumps(INDEX)+";\n")+r'''
const admin=db.getSiblingDB('admin');
const auth=admin.auth(expectedUser,password);
function denied(){throw new Error('schema candidate denied');}
if (!(auth===true || auth===1 || auth.ok===1)) denied();
const status=admin.runCommand({connectionStatus:1,showPrivileges:true});
const info=status.authInfo;
if(status.ok!==1 || !info || !Array.isArray(info.authenticatedUsers) || info.authenticatedUsers.length!==1
  || info.authenticatedUsers[0].user!==expectedUser || info.authenticatedUsers[0].db!=='admin'
  || !Array.isArray(info.authenticatedUserRoles) || info.authenticatedUserRoles.length!==1
  || info.authenticatedUserRoles[0].role!==expectedRole || info.authenticatedUserRoles[0].db!=='admin'
  || !Array.isArray(info.authenticatedUserPrivileges)) denied();
const seen=new Set();
for(const p of info.authenticatedUserPrivileges){
 if(!p.resource || Object.keys(p.resource).sort().join(',')!=='collection,db'
   || p.resource.db!=='shadowops_identity_staging' || p.resource.collection!==journalName
   || !Array.isArray(p.actions)) denied();
 for(const a of p.actions){if(!['createIndex','listIndexes'].includes(a)) denied();seen.add(a);}
}
if(seen.size!==2) denied();
const database=db.getSiblingDB('shadowops_identity_staging');
const journal=database.getCollection(journalName);
const key={environment:1,action:1,nonce:1};
function decodeIndexes(reply){
  if(reply.ok!==1){
    if(reply.code===26 || reply.codeName==='NamespaceNotFound') return [];
    denied();
  }
  if(!reply.cursor || !Array.isArray(reply.cursor.firstBatch) || String(reply.cursor.id)!=='0') denied();
  return reply.cursor.firstBatch;
}
function inspect(rows){
 if(!Array.isArray(rows) || rows.length>2) denied();
 let exact=false;
 for(const i of rows){
   if(!i || i.expireAfterSeconds!==undefined || i.sparse===true || i.partialFilterExpression!==undefined
      || i.hidden===true || i.collation!==undefined) denied();
   if(i.name==='_id_'){if(JSON.stringify(i.key)!==JSON.stringify({_id:1})) denied();continue;}
   if(i.name!==indexName || i.unique!==true || JSON.stringify(i.key)!==JSON.stringify(key) || exact) denied();
   exact=true;
 }
 return exact;
}
// Keep calls at top level: mongosh's file runner awaits its own shell
// operations there; a returned promise inside a helper escapes try/catch.
let prior;
try{
 const reply=database.runCommand({listIndexes:journalName,cursor:{batchSize:10}});
 prior=decodeIndexes(reply);
}catch(e){if(e.code===26 || e.codeName==='NamespaceNotFound')prior=[];else throw e;}
if(!inspect(prior)){
 const result=journal.createIndex(key,{name:indexName,unique:true});
 if(result!==indexName) denied();
}
const after=database.runCommand({listIndexes:journalName,cursor:{batchSize:10}});
if(!inspect(decodeIndexes(after))) denied();
print('IDENTITY_LIFECYCLE_JOURNAL_INDEX_VERIFIED');
'''


def verify_schema(bundle,network,*,runner=subprocess.run):
    require(isinstance(network,str) and NETWORK.fullmatch(network))
    uri="mongodb+srv://"+bundle["host"]+"/"+DATABASE+"?tls=true&authSource=admin"
    result=runner(["docker","run","--rm","-i","--network",network,
        "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true",
        "--pids-limit","64","--memory","256m","--cpus","0.20","--user","999:999",
        "--tmpfs","/tmp:rw,noexec,nosuid,size=32m","-e","HOME=/tmp","--entrypoint","mongosh",
        IMAGE,"--quiet","--norc",uri,"--file","/dev/stdin"],
        input=schema_script(bundle),text=True,capture_output=True,timeout=90,
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin"})
    require(result.returncode==0 and isinstance(result.stdout,str) and result.stdout.strip()==MARKER)
    return MARKER
