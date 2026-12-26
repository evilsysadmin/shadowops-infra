"""Pure schema for the independently provisioned Identity v3 candidate.

Used by both the protected controller and the fixed host-side reader. No
provider access, filesystem writes, credential logging or deployment.
"""
import base64
import json
import re
import secrets
from urllib.parse import quote

from identity_staging_atlas import DATABASE, normalize_atlas_uri

ROLES = {
    "runtime": "shadowops_identity_staging_runtime",
    "inventory": "shadowops_identity_staging_inventory",
    "backup_v3": "shadowops_identity_staging_backup_v3",
    "schema": "shadowops_identity_staging_lifecycle_schema",
}
# Writer remains unassigned until candidate evidence. Restore is explicitly
# excluded; neither is needed for an independently scoped candidate backup.
SECRET_NAME = "identity-staging-lifecycle-v3-candidate"
TAGS = {"application":"shadowops-identity","environment":"staging",
        "managed-by":"shadowops-infra","purpose":"lifecycle-v3-candidate"}
NONCE = re.compile(r"[a-f0-9]{24}\Z")
PASSWORD = re.compile(r"[A-Za-z0-9_-]{43}\Z")
CLUSTER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}\Z")
MAX_BUNDLE = 16384


class PrincipalBlocked(ValueError):
    pass


def require(condition):
    if not condition:
        raise PrincipalBlocked("Identity candidate principal admission blocked")


def username(kind, nonce):
    require(kind in ROLES and isinstance(nonce,str) and NONCE.fullmatch(nonce))
    return "shadowops_id_stg_v3_" + kind + "_" + nonce


def validate_bundle(bundle, target, old_names):
    require(isinstance(target,dict) and set(target)=={'project_id','host','cluster'}
            and isinstance(target['project_id'],str) and re.fullmatch(r'[a-f0-9]{24}',target['project_id'])
            and isinstance(target['host'],str) and re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,253}\.mongodb\.net',target['host'])
            and '..' not in target['host'] and isinstance(target['cluster'],str) and CLUSTER.fullmatch(target['cluster']))
    require(isinstance(bundle,dict) and set(bundle)=={"schema","environment","project_id","host","cluster",
            "nonce","credentials","backup_key"} and type(bundle["schema"]) is int and bundle["schema"]==1
            and bundle["environment"]=="staging"
            and all(bundle.get(k)==target[k] for k in ("project_id","host","cluster"))
            and isinstance(bundle["nonce"],str) and NONCE.fullmatch(bundle["nonce"])
            and isinstance(bundle["credentials"],dict) and set(bundle["credentials"])==set(ROLES))
    passwords=set()
    for kind,row in bundle["credentials"].items():
        require(isinstance(row,dict) and set(row)=={"username","password"}
                and row["username"]==username(kind,bundle["nonce"]) and row["username"] not in old_names
                and isinstance(row["password"],str) and PASSWORD.fullmatch(row["password"])
                and row["password"] not in passwords)
        passwords.add(row["password"])
    try:
        key=base64.b64decode(bundle["backup_key"],altchars=b"-_",validate=True)
        require(len(key)==32 and base64.urlsafe_b64encode(key).decode()==bundle["backup_key"])
    except (TypeError,ValueError):
        raise PrincipalBlocked("Identity candidate backup key invalid") from None
    return bundle


def make_bundle(target, old_names):
    nonce=secrets.token_hex(12)
    result={"schema":1,"environment":"staging",**target,"nonce":nonce,
            "credentials":{kind:{"username":username(kind,nonce),"password":secrets.token_urlsafe(32)}
                           for kind in ROLES},
            "backup_key":base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()}
    return validate_bundle(result,target,old_names)


def private_uri(bundle,kind):
    row=bundle["credentials"][kind]
    return normalize_atlas_uri("mongodb+srv://"+quote(row["username"],safe="")+":"+
        quote(row["password"],safe="")+"@"+bundle["host"]+"/"+DATABASE+"?tls=true&authSource=admin")


def canonical(bundle):
    raw=json.dumps(bundle,sort_keys=True,separators=(",",":")).encode()
    require(len(raw)<=MAX_BUNDLE)
    return raw


def _unique_pairs(pairs):
    result={}
    for key,value in pairs:
        require(key not in result)
        result[key]=value
    return result


