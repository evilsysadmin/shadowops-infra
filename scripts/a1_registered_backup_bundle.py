"""Private per-game backup credentials; never runtime or Identity credentials."""
from __future__ import annotations

import base64
import re
from urllib.parse import quote, unquote, urlsplit

import project_registered_backend as backend
import a1_component_package as pkg

# Fixed names are separate from all live runtime secrets and principals.
TARGETS = {
    "tactics-of-matthias": ("shadowops_tactics_staging", "tactics"),
    "tactical-shadowops": ("shadowops_tactical_staging", "tactical"),
}
NONCE = re.compile(r"[a-f0-9]{24}\Z")
PASSWORD = re.compile(r"[A-Za-z0-9_-]{43}\Z")
CLUSTER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}\Z")
HOST = re.compile(r"[a-z0-9][a-z0-9.-]{1,253}\.mongodb\.net\Z")
ATLAS = re.compile(r"[a-f0-9]{24}\Z")


def require(ok):
    pkg.require(ok, "registered-backup-bundle-unverified")


def scope(project, root):
    require(project in TARGETS)
    database, audience = TARGETS[project]
    spec = backend.target(project, root)
    require(spec["environment"] == "staging" and spec["database"] == database
            and spec["audience"] == audience)
    return database, audience


def secret_name(project, root):
    _, audience = scope(project, root)
    return "shadowops-" + audience + "-staging-backup-reader"


def username(project, root, nonce):
    _, audience = scope(project, root)
    require(isinstance(nonce, str) and NONCE.fullmatch(nonce))
    return "shadowops_" + audience + "_bkp_" + nonce


def matches(pattern, value):
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def key_bytes(raw):
    require(isinstance(raw, str) and bool(re.fullmatch(r"[A-Za-z0-9+/]{43}=", raw)))
    try:
        key = base64.b64decode(raw, validate=True)
        require(len(key) == 32 and base64.b64encode(key).decode("ascii") == raw)
        return key
    except Exception:
        raise pkg.Blocked("registered-backup-bundle-unverified") from None


def validate(project, root, bundle):
    database, _ = scope(project, root)
    require(isinstance(bundle, dict) and set(bundle) == {
        "schema", "environment", "project", "database", "project_id", "host", "cluster",
        "nonce", "credential", "encryption_key"
    } and type(bundle["schema"]) is int and bundle["schema"] == 1
        and bundle["environment"] == "staging" and bundle["project"] == project
        and bundle["database"] == database and matches(ATLAS, bundle["project_id"])
        and matches(HOST, bundle["host"]) and ".." not in bundle["host"]
        and matches(CLUSTER, bundle["cluster"]) and matches(NONCE, bundle["nonce"]))
    row = bundle["credential"]
    require(isinstance(row, dict) and set(row) == {"username", "password"}
            and row["username"] == username(project, root, bundle["nonce"])
            and matches(PASSWORD, row["password"]))
    key_bytes(bundle["encryption_key"])
    return bundle


def private_uri(project, root, bundle):
    bundle = validate(project, root, bundle)
    row = bundle["credential"]
    uri = ("mongodb+srv://" + quote(row["username"], safe="") + ":" + quote(row["password"], safe="")
           + "@" + bundle["host"] + "/" + bundle["database"]
           + "?tls=true&authSource=admin&retryWrites=false")
    require(backend.valid_mongo_uri(uri, bundle["database"]))
    return uri


def bind_runtime(project, root, bundle, runtime_uri):
    # Check the same fixed game database/cluster host, but different username.
    # This never grants backup access from the runtime reader/writer.
    bundle = validate(project, root, bundle)
    require(backend.valid_mongo_uri(runtime_uri, bundle["database"]))
    runtime = urlsplit(runtime_uri)
    require(runtime.hostname == bundle["host"] and unquote(runtime.username) != bundle["credential"]["username"])
    return private_uri(project, root, bundle), key_bytes(bundle["encryption_key"])
