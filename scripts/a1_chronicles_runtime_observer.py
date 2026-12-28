"""Fixed Chronicles staging observation for the future common read-only entry.

Reuse the existing projected Docker reader and shared host guard. No CLI,
installation, sudo, arbitrary project selection, raw Env or credentials.
The caller must hold the shared intent and existing local reader lock before
using this library. A matching runtime is not provenance or rollback proof.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from contextlib import contextmanager
import fcntl
import os
import stat
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler, Request

import a1_component_consumer as component
import a1_component_package as pkg
import a1_release_gate as gate
import a1_runtime_adoption_observer as common
import project_registered_backend_host_plan as host
import shared_a1_host_guard as shared

PROJECT="shadowops-chronicles-staging"
API="chronicles-api"
TUNNEL="chronicles-tunnel"
TUNNEL_IMAGE="cloudflare/cloudflared@sha256:b269e8abd07a5bf6f3f4be65d5050b2174eca89c56a0241a8ff32a16aec454e4"
IMAGE="ghcr.io/evilsysadmin/chronicles-api@"
API_PORT={"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"18081"}]}
RECEIPT=Path("/var/lib/shadowops/chronicles-api-staging/last-verified-api.json")
FIELDS={**common.CONTAINER_FIELDS,"init":".HostConfig.Init"}
ORIGIN="http://127.0.0.1:18081"


class Blocked(ValueError):pass


def require(ok,reason):
    if not ok:raise Blocked(reason)


def receipt():
    raw=component.read_file(RECEIPT,0,4096,mode=0o600)
    row=json.loads(raw,object_pairs_hook=pkg.unique)
    require(isinstance(row,dict) and set(row)=={"project","services","digest","smoke","deployedAt"}
            and row["project"]==PROJECT and row["services"]==[API,TUNNEL]
            and row["smoke"] is True and isinstance(row["digest"],str) and pkg.HASH.fullmatch(row["digest"])
            and isinstance(row["deployedAt"],str) and len(row["deployedAt"])<=40,"local-receipt-unverified")
    try:
        instant=datetime.fromisoformat(row["deployedAt"])
        require(instant.tzinfo is not None and instant<=datetime.now(timezone.utc),"local-receipt-time-unverified")
    except (ValueError,TypeError):raise Blocked("local-receipt-time-unverified") from None
    return row


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise Blocked("loopback-redirect")


def ready(source,*,opener=None):
    opener=opener or build_opener(ProxyHandler({}),NoRedirect())
    for path in ("/api/health","/api/ready","/api/release"):
        url=ORIGIN+path
        with opener.open(Request(url,method="GET"),timeout=10) as response:
            require(response.status==200 and response.geturl()==url,"loopback-response-unverified")
            raw=response.read(4097)
        require(len(raw)<=4096,"loopback-response-size")
        if path=="/api/release":
            row=json.loads(raw,object_pairs_hook=pkg.unique)
            require(isinstance(row,dict) and row.get("build")==source,"loopback-source-mismatch")
    return True


def census(runner):
    rows=common.list_rows(runner,["docker","ps","--all","--no-trunc","--format",
                                  common.projection({"ID":".ID","Labels":".Labels"})])
    ids=set();selected={}
    for row in rows:
        ident=row.get("ID")
        require(isinstance(ident,str) and common.ID.fullmatch(ident) and ident not in ids,
                "inventory-id-unverified")
        ids.add(ident)
        project,service=shared._compose_labels(row.get("Labels"))
        if project==PROJECT:
            require(service in (API,TUNNEL) and service not in selected,"duplicate-or-foreign-service")
            selected[service]=ident
    require(set(selected)=={API,TUNNEL},"missing-chronicles-service")
    return selected


def verify_service(runner,ident,service,release):
    row=common.inspect(runner,"container",ident,FIELDS)
    api=service==API
    require(service in (API,TUNNEL),"unexpected-service")
    reference=IMAGE+release["image_digest"] if api else TUNNEL_IMAGE
    require(row["id"]==ident and row["reference"]==reference and row["running"] is True
            and row["user"]=="65532:65532" and row["readonly"] is True
            and row["privileged"] is False and row["init"] is True
            and row["memory"]==(256 if api else 128)*1024**2
            and row["cpu"]==(750 if api else 250)*10**6
            and row["pids"]==(128 if api else 64)
            and row["security"]==["no-new-privileges:true"] and row["caps"]==["ALL"]
            and not row["cap_add"] and row["mount_count"]==0
            and (row["ports"] or {})==(API_PORT if api else {})
            and row["network_mode"]==PROJECT and row["restart"]=="unless-stopped",
            "chronicles-runtime-projection-drift")
    image=common.inspect(runner,"image",row["image"],common.IMAGE_FIELDS)
    require(image["id"]==row["image"] and image["os"]=="linux" and image["architecture"]=="arm64"
            and isinstance(image["digests"],list) and reference in image["digests"]
            and (not api or image["revision"]==release["source_sha"]),"chronicles-image-drift")
    return image["id"]


def observe(release,*,slot_store,runner=host.docker,read_receipt=receipt,local_ready=ready):
    """Call only under reviewed stable entry and ordered locks.

    Validate last verified deployment marker plus actual container/image
    identity twice. The signed immutable slot is retained evidence even if
    the component timer later stages a new payload; it is not proof of which
    wrapper was executed by itself. That comes from the admitted transaction.
    """
    gate.release(release)
    require(slot_store.path.name==pkg.COMPONENT,"unexpected-component-store")
    slot_key=release["contract_digest"][7:]
    def snapshot():
        shared.verify_shared_a1_containers(runner)
        verified=read_receipt()
        require(verified["digest"]==release["image_digest"],"local-receipt-digest-mismatch")
        slot=slot_store.slot(slot_key)
        require(slot["payload_sha256"]==release["contract_digest"],"component-contract-drift")
        selected=census(runner)
        images={role:verify_service(runner,ident,role,release) for role,ident in selected.items()}
        return verified,slot,selected,images
    first=snapshot()
    require(local_ready(release["source_sha"]) is True,"chronicles-not-ready")
    require(snapshot()==first,"chronicles-runtime-changed")
    # Generation is from the independently admitted transaction, not Docker.
    # Return only exact observed identity; caller combines with producer E2E.
    return dict(release)


@contextmanager
def readonly_lock(path, uid=0):
    # Existing regular root-owned locks only, no O_CREAT. A read may not
    # create a policy or lock file to make missing state resemble readiness.
    component.trusted_path(path,uid)
    before=path.lstat()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        actual=os.fstat(fd)
        require(stat.S_ISREG(actual.st_mode) and actual.st_uid==uid and actual.st_nlink==1
                and not actual.st_mode&0o022 and (actual.st_dev,actual.st_ino)==(before.st_dev,before.st_ino),
                "unsafe-runtime-lock")
        fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def observe_locked(release):
    """Fixed future root reader operation; not exposed in installed entry.

    If a shared release transaction is being settled, its global lock is
    acquired by that caller first. Then component and legacy service locks
    are acquired here in the same order as the existing publisher.
    """
    require(os.geteuid()==0,"root-observer-required")
    store=component.Store(component.ROOT/pkg.COMPONENT,0)
    with readonly_lock(store.path/"lock"),readonly_lock(RECEIPT.parent/"deploy.lock"):
        return observe(release,slot_store=store)
