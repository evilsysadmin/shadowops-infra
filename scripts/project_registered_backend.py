"""Shared declarative staging API runtime contract, not an installer/deployer.

Only reviewed descriptors select an API/vault/origin. Compose is generated
from fixed policy; callers cannot supply commands, paths, networks, images
or raw credentials. Vault bundle validation and exact private readiness
checks are used by the registered host adapter.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
from urllib.parse import parse_qs, urlsplit
import urllib.request

import project_onboarding as onboarding

PROFILE = "go-atlas-tunnel-v1"
# A private save store. It has its own edge credential and no Identity proof.
SAVE_PROFILE = "save-atlas-tunnel-v1"
PROFILES = {"tactics-of-matthias": PROFILE, "tactical-shadowops": SAVE_PROFILE}
DEFAULT_PROJECT = "tactics-of-matthias"
TUNNEL_IMAGE = "cloudflare/cloudflared@sha256:b269e8abd07a5bf6f3f4be65d5050b2174eca89c56a0241a8ff32a16aec454e4"
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
SHA = re.compile(r"[a-f0-9]{40}\Z")
SERVICE_PROOF = re.compile(r"soc1_[A-Za-z0-9_-]{43}\Z")
SAVE_CREDENTIAL = re.compile(r"tsc1_[A-Za-z0-9_-]{43}\Z")
SLUG = re.compile(r"[a-z][a-z0-9-]{1,39}\Z")
# Existing shared host ports must stay untouched.
RESERVED_PORTS = frozenset({18081, 18082, 18091})
VAULT_KEYS = frozenset({"schema_version", "project", "environment", "mongo_uri", "identity_service_proof", "tunnel_token"})
SAVE_VAULT_KEYS = (VAULT_KEYS - {"identity_service_proof"}) | {"save_service_credential"}


class BackendBlocked(ValueError):
    pass


def require(value, message):
    if not value:
        raise BackendBlocked(message)


def controlled_project(env):
    """One reviewed project per controller process.

    An unknown name keeps the default, and every admission still requires the
    requested project to equal the selected one, so it is refused there.
    """
    name = env.get("PROJECT", "")
    return name if name in PROFILES else DEFAULT_PROJECT


def valid_mongo_uri(value, database):
    """Match the staged Go runtime database/TLS syntax without connecting."""
    try:
        if not isinstance(value, str) or not value or len(value) > 4096:
            return False
        url = urlsplit(value)
        if (url.scheme != "mongodb+srv" or not url.username or not url.password
                or url.port is not None or not url.hostname or not url.hostname.endswith(".mongodb.net")
                or url.path != "/" + database or url.fragment):
            return False
        query = parse_qs(url.query, keep_blank_values=True, strict_parsing=True)
        allowed = {"tls", "authSource", "retryWrites", "w", "appName"}
        if not query.keys() <= allowed or any(len(v) != 1 or not v[0] for v in query.values()):
            return False
        return (query.get("tls") == ["true"] and query.get("authSource") in (["admin"], [database])
                and query.get("retryWrites", ["true"])[0] in ("true", "false")
                and query.get("w", ["majority"])[0] == "majority"
                and len(query.get("appName", [""])[0]) <= 128)
    except (ValueError, TypeError):
        return False


def target(project, root=onboarding.ROOT):
    # Inventory all registered specs to refuse duplicate resource assignments
    # rather than trusting an operator-supplied runtime path or port.
    descriptors = onboarding.catalog(root)
    specs = {}
    ports = set()
    for path in sorted((root / "config/registered-backends").glob("*.json")):
        data = onboarding.load_json(path)
        keys = {"schema_version","project","source_repository_id","profile","environment","loopback_port",
                "api_cpu_millis","api_memory_mib","tunnel_cpu_millis","tunnel_memory_mib"}
        require(set(data) == keys and type(data["schema_version"]) is int and data["schema_version"] == 1
                and type(data["source_repository_id"]) is int and 0 < data["source_repository_id"] <= 2**53-1
                and data["profile"] == PROFILES.get(data["project"]) and data["environment"] == "staging", "invalid backend specification")
        name = data["project"]
        require(isinstance(name,str) and SLUG.fullmatch(name) and path.stem == name
                and name in descriptors and name not in specs, "unregistered backend project")
        item = descriptors[name]
        backend, storage = item.get("backend"), item.get("persistence")
        audience = item["identity"]["audience"]
        require(backend and backend["provider"] == "oci-a1" and backend["rollout"] == "deferred"
                and storage and storage["provider"] == "mongodb" and storage["rollout"] == "deferred"
                and SLUG.fullmatch(audience)
                and storage["database"] == "shadowops_" + audience.replace("-","_") + "_staging",
                "unreviewed backend/database binding")
        port = data["loopback_port"]
        require(type(port) is int and 18083 <= port <= 18089
                and port not in RESERVED_PORTS and port not in ports, "backend port outside reserved staging range")
        ports.add(port)
        for key, minimum, maximum in (
            ("api_cpu_millis",100,500),("tunnel_cpu_millis",50,250),
            ("api_memory_mib",128,256),("tunnel_memory_mib",96,128)):
            require(type(data[key]) is int and minimum <= data[key] <= maximum, "backend resource limit outside policy")
        require(data["api_cpu_millis"]+data["tunnel_cpu_millis"] <= 750, "backend CPU budget outside policy")
        service = "shadowops-" + audience + "-staging"
        origin = "https://" + audience + "-api-staging.shadowops.dpdns.org"
        if backend.get("relay"):
            require(backend["relay"]["origin"] == origin, "unreviewed relay origin")
        specs[name] = {**data,"audience":audience,"database":storage["database"],
                       "source_repository":item["source"]["repository"],"source_workflow":".github/workflows/api.yml",
                       "env_prefix":audience.upper().replace("-","_"),
                       "image":"ghcr.io/evilsysadmin/"+audience+"-api",
                       "service":service,"network":service,
                       "vault_secret":service+"-runtime-env",
                       "runtime":"/etc/shadowops/"+audience+"-api-staging",
                       "origin":origin}
    require(project in specs, "no reviewed backend specification")
    return specs[project]


def summary(project, *, root=onboarding.ROOT):
    spec = target(project, root)
    return {**spec,"provisioning_authorized":False,"writes":0}


def compose(project, source_sha, image_digest, *, root=onboarding.ROOT):
    spec = target(project, root)
    require(isinstance(source_sha,str) and SHA.fullmatch(source_sha)
            and isinstance(image_digest,str) and DIGEST.fullmatch(image_digest), "exact source and immutable digest required")
    base = {"platform":"linux/arm64","user":"65532:65532","read_only":True,
            "restart":"unless-stopped","init":True,"security_opt":["no-new-privileges:true"],
            "cap_drop":["ALL"],"networks":["app"]}
    api = {**base,"image":spec["image"]+"@"+image_digest,
           "pids_limit":128,"mem_limit":str(spec["api_memory_mib"])+"m",
           "cpus":str(spec["api_cpu_millis"]/1000),
           "environment":{"ENVIRONMENT":"staging",spec["env_prefix"]+"_BUILD_SHA":source_sha},
           "env_file":[spec["runtime"]+"/api.env"],
           "ports":[f"127.0.0.1:{spec['loopback_port']}:8080"]}
    tunnel = {**base,"image":TUNNEL_IMAGE,"pids_limit":64,
              "mem_limit":str(spec["tunnel_memory_mib"])+"m","cpus":str(spec["tunnel_cpu_millis"]/1000),
              "command":["tunnel","--no-autoupdate","--metrics","127.0.0.1:20241","run"],
              "env_file":[spec["runtime"]+"/tunnel.env"]}
    # The host operator will start and probe the API before starting its tunnel.
    # No public listener, privileged container, mounts, or arbitrary shell.
    return {"name":spec["service"],"services":{"api":api,"tunnel":tunnel},
            "networks":{"app":{"name":spec["network"]}}}


def safe_value(value):
    return isinstance(value,str) and 0<len(value)<=4096 and not any(ord(ch)<32 or ch=="'" or ord(ch)==127 for ch in value)


def runtime_env(project, bundle, *, root=onboarding.ROOT):
    """Validate a Vault bundle and construct its two literal, root-only env files.
    The caller must write mode 0600 atomically; this function never writes.
    """
    spec = target(project, root)
    save = spec["profile"] == SAVE_PROFILE
    require(isinstance(bundle,dict) and set(bundle)==(SAVE_VAULT_KEYS if save else VAULT_KEYS) and type(bundle["schema_version"]) is int
            and bundle["schema_version"]==1 and bundle["project"]==project and bundle["environment"]=="staging",
            "runtime bundle identity mismatch")
    secret, shape = ("save_service_credential", SAVE_CREDENTIAL) if save else ("identity_service_proof", SERVICE_PROOF)
    for key in ("mongo_uri",secret,"tunnel_token"):
        require(safe_value(bundle[key]),"runtime bundle contains invalid value")
    require(valid_mongo_uri(bundle["mongo_uri"],spec["database"])
            and shape.fullmatch(bundle[secret])
            and re.fullmatch(r"[A-Za-z0-9._+/=-]{20,4096}",bundle["tunnel_token"]),"runtime bundle violates reviewed contract")
    def literal(rows):
        return "".join(f"{key}='{value}'\n" for key,value in rows)
    prefix=spec["env_prefix"]
    if save:
        return {"api.env":literal([(prefix+"_MONGODB_URI",bundle["mongo_uri"]),
                                   (prefix+"_SAVE_SERVICE_CREDENTIAL",bundle[secret])]),
                "tunnel.env":literal([("TUNNEL_TOKEN",bundle["tunnel_token"])])}
    return {"api.env":literal([(prefix+"_MONGO_URI",bundle["mongo_uri"]),
                               (prefix+"_IDENTITY_FRESHNESS_CREDENTIAL",bundle["identity_service_proof"])]),
            "tunnel.env":literal([("TUNNEL_TOKEN",bundle["tunnel_token"])])}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def verify_local_api(project, source_sha, *, root=onboarding.ROOT, opener=None):
    """Confirm the exact booted source only on the assigned loopback address."""
    spec=target(project,root)
    require(SHA.fullmatch(source_sha or ""),"exact source required")
    opener=opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    for path,expected in (("/api/ready",{"ok":True}),
        ("/api/release",{"service":spec["audience"]+"-api","environment":"staging","source_sha":source_sha})):
        try:
            url=f"http://127.0.0.1:{spec['loopback_port']}"+path
            with opener.open(urllib.request.Request(url,method="GET"),timeout=3) as response:
                raw=response.read(4097)
                require(response.status==200 and len(raw)<=4096,"local API receipt not verified")
                value=json.loads(raw)
                require(value==expected and (path!="/api/ready" or value.get("ok") is True),
                        "local API receipt not verified")
        except BackendBlocked:
            raise
        except Exception:
            raise BackendBlocked("local API receipt not verified") from None
    return {"project":project,"source_sha":source_sha,"ready":True}
