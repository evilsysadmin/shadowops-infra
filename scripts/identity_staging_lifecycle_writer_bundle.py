"""Pure schema for the independently provisioned lifecycle writer.
No provider access, filesystem writes, credential logging or deployment.
"""
import hashlib
import secrets
from urllib.parse import quote

from identity_staging_lifecycle_candidate_bundle import (
    canonical, validate_bundle, require, NONCE, PASSWORD,
)
from identity_staging_atlas import DATABASE, normalize_atlas_uri

SECRET_NAME="identity-staging-lifecycle-v3-writer"

def validate_writer(bundle,target,candidate,old_names):
    validate_bundle(candidate,target,old_names)
    require(isinstance(bundle,dict) and set(bundle)=={"schema","environment","project_id","host","cluster",
            "candidate_sha256","nonce","credentials"} and type(bundle["schema"]) is int and bundle["schema"]==1
            and bundle["environment"]=="staging" and all(bundle.get(k)==v for k,v in target.items())
            and bundle["candidate_sha256"]==hashlib.sha256(canonical(candidate)).hexdigest()
            and isinstance(bundle["nonce"],str) and NONCE.fullmatch(bundle["nonce"])
            and isinstance(bundle["credentials"],dict) and set(bundle["credentials"])=={"writer"})
    row=bundle["credentials"]["writer"]
    require(isinstance(row,dict) and set(row)=={"username","password"}
            and row["username"]=="shadowops_id_stg_v3_writer_"+bundle["nonce"]
            and row["username"] not in old_names
            and isinstance(row["password"],str) and PASSWORD.fullmatch(row["password"])
            and row["username"] not in {v["username"] for v in candidate["credentials"].values()}
            and row["password"] not in {v["password"] for v in candidate["credentials"].values()})
    return bundle


def make_writer(target,candidate,old_names):
    nonce=secrets.token_hex(12)
    return validate_writer({"schema":1,"environment":"staging",**target,
        "candidate_sha256":hashlib.sha256(canonical(candidate)).hexdigest(),"nonce":nonce,
        "credentials":{"writer":{"username":"shadowops_id_stg_v3_writer_"+nonce,
                                  "password":secrets.token_urlsafe(32)}}},target,candidate,old_names)


def private_writer_uri(bundle):
    row=bundle["credentials"]["writer"]
    value="mongodb+srv://"+quote(row["username"],safe="")+":"+quote(row["password"],safe="")+"@"+bundle["host"]+"/"+DATABASE+"?tls=true&authSource=admin"
    return normalize_atlas_uri(value)

