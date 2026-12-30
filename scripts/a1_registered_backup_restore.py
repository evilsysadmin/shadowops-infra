"""Fixed offline Mongo restore proof. No live database URI, port or host mount.

Only a rootless dedicated account may run the actual A1 adapter. BSON enters
through stdin and exits through stdout; mongod and temporary files use tmpfs.
No database contents, subprocess stderr or raw inspection are published.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import subprocess
import time

from bson import BSON, decode_all

import a1_registered_backup as backup
import a1_component_package as pkg

IMAGE = "docker.io/library/mongo@sha256:2e7d41a1f44c2298ee549ab9be485f1e09fc80864b39d55b2a738d7bd8651208"
ACCOUNT = "shadowops-runtime"
HOME = Path("/var/lib/shadowops-a1-runtime")
LABEL = "io.shadowops.registered-offline-restore"
CID = re.compile(r"[a-f0-9]{64}\Z")
MEM = 768 * 1024**2
# Podman 4.9 rejects uid/gid tmpfs options. Sticky, private namespace-only
# tmpfs lets the mapped non-root Mongo user create files without host binds.
# WiredTiger can preallocate multiple 100 MiB journal segments during startup.
# Leave space for that within the same 768 MiB total cgroup, no disk or swap.
TMPFS = {"/data/db": "rw,noexec,nosuid,nodev,notmpcopyup,size=384m,mode=1777", "/data/configdb": "rw,noexec,nosuid,nodev,notmpcopyup,size=8m,mode=1777", "/tmp": "rw,noexec,nosuid,nodev,notmpcopyup,size=32m,mode=1777"}


def require(ok, reason="registered-offline-restore-unverified"):
    pkg.require(ok, reason)


def command(args, *, uid, gid, env, input=None, timeout=60):
    # The privileged caller never executes Podman as root or trusts its env.
    opts = {"user": uid, "group": gid, "extra_groups": [gid]} if os.geteuid() == 0 else {}
    result = subprocess.run(["/usr/bin/podman", "--remote=false", *args], env=env,
                            input=input, capture_output=True, timeout=timeout, **opts)
    require(len(result.stdout) <= backup.MAX_BYTES + 65536, "registered-restore-output-limit")
    return result


def cgroup(pid, uid):
    require(type(pid) is int and pid > 1)
    raw = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    require(len(raw) == 1 and raw[0].startswith("0::/"))
    relative = Path(raw[0][4:])
    parent = Path("user.slice") / f"user-{uid}.slice"
    require(not relative.is_absolute() and ".." not in relative.parts and relative.is_relative_to(parent) and relative != parent)
    path = Path("/sys/fs/cgroup") / relative
    quota, period = map(int, (path / "cpu.max").read_text().split())
    require(0 < int((path / "memory.max").read_text()) <= MEM and
            (path / "memory.swap.max").read_text().strip() == "0" and
            0 < int((path / "pids.max").read_text()) <= 96 and 0 < 100*quota <= 40*period)


class Restorer:
    def __init__(self, uid, gid, home, *, invoke=command, limits=cgroup):
        self.uid, self.gid, self.home = uid, gid, Path(home)
        self.invoke, self.limits = invoke, limits
        runtime = Path("/run/user") / str(uid)
        self.env = {"PATH":"/usr/bin:/bin", "HOME":str(home), "LANG":"C.UTF-8",
                    "XDG_RUNTIME_DIR":str(runtime), "DBUS_SESSION_BUS_ADDRESS":"unix:path="+str(runtime/"bus")}

    def cli(self, *args, data=None, timeout=60, expected=0):
        result = self.invoke(args, uid=self.uid, gid=self.gid, env=self.env, input=data, timeout=timeout)
        require(result.returncode == expected, "registered-restore-container-operation")
        return result.stdout

    def exists(self, name):
        p = self.invoke(("container", "exists", name), uid=self.uid, gid=self.gid, env=self.env)
        require(p.returncode in (0,1), "registered-restore-container-inventory")
        return p.returncode == 0

    def inspect(self, name, nonce, iid):
        raw = json.loads(self.cli("container", "inspect", name))
        require(isinstance(raw,list) and len(raw)==1)
        row=raw[0]
        require(CID.fullmatch(row["Id"]) and row["Config"]["Labels"].get(LABEL)==nonce and row["Image"].removeprefix("sha256:")==iid)
        return row

    def isolate(self, row, name):
        h = row["HostConfig"]
        networks=row["NetworkSettings"].get("Networks") or {}
        # Podman 4.9 reports an inert "none" network record, unlike Docker.
        require(isinstance(networks,dict) and set(networks)<= {"none"} and
                all(isinstance(v,dict) and all(not v.get(k) for k in ("IPAddress","Gateway","GlobalIPv6Address","IPv6Gateway","MacAddress")) for v in networks.values()),
                "registered-restore-network-unverified")
        require(h["NetworkMode"]=="none" and h["ReadonlyRootfs"] is True and h["Privileged"] is False and
                not h.get("PortBindings") and all(not v for v in (row["NetworkSettings"].get("Ports") or {}).values()) and
                not h.get("Binds") and
                all(m.get("Type")=="tmpfs" and m.get("Destination") in TMPFS for m in row.get("Mounts",[])) and
                row["State"]["Running"] is True)
        self.limits(row["State"]["Pid"],self.uid)
        interfaces=self.cli("exec",name,"cat","/proc/net/dev").decode().splitlines()[2:]
        require({line.split(":",1)[0].strip() for line in interfaces}=={"lo"},"registered-restore-network-interface-unverified")
        # Observe the actual mount types in the container before sending BSON.
        mounts=self.cli("exec",name,"cat","/proc/self/mountinfo").decode().splitlines()
        found={fields[4]: (tail.split()[0],fields[5].split(",")) for line in mounts for prefix,tail in [line.split(" - ",1)] for fields in [prefix.split()]}
        require(all(found.get(p,(None,[]))[0]=="tmpfs" and set(("rw","nosuid","nodev","noexec"))<=set(found[p][1]) for p in TMPFS), "registered-restore-tmpfs-unverified")
        require(found.get("/",(None,[]))[0] in ("overlay","fuse-overlayfs","fuse.fuse-overlayfs","ext4") and "ro" in found["/"][1], "registered-restore-root-unverified")

    def not_running(self,row):
        """Finite classification; no mongod logs, raw state or BSON."""
        state=row.get("State",{})
        if state.get("OOMKilled") is True:
            raise pkg.Blocked("registered-restore-mongo-oom")
        raise pkg.Blocked("registered-restore-mongo-exited")

    def verify_engine(self):
        info=json.loads(self.cli("info","--format","json"))
        require(info["host"]["security"]["rootless"] is True and info["host"]["cgroupVersion"]=="v2"
                and info["host"]["cgroupManager"]=="systemd"
                and Path(info["store"]["graphRoot"]).is_relative_to(self.home),
                "registered-restore-engine-unverified")

    def cached_image(self):
        image=json.loads(self.cli("image","inspect",IMAGE))
        require(len(image)==1 and image[0]["Architecture"]=="arm64" and IMAGE in image[0]["RepoDigests"],
                "registered-restore-image-unverified")
        iid=image[0]["Id"].removeprefix("sha256:")
        require(CID.fullmatch(iid))
        return iid

    def image_state(self):
        reply=self.invoke(("image","exists",IMAGE),uid=self.uid,gid=self.gid,env=self.env)
        require(reply.returncode in (0,1),"registered-restore-image-inventory-unverified")
        if reply.returncode==1:return "absent"
        self.cached_image()
        return "cached"

    def prepare_image(self, *, free=lambda path:shutil.disk_usage(path).free):
        # The existing A1 synthetic pilot never seeded the Mongo image in its
        # permanent rootless store. Download only this fixed official pin,
        # before BSON reaches Podman; no new volume/credentials, no fallback tag.
        self.verify_engine()
        if self.image_state()=="absent":
            require(free(self.home)>=2*1024**3,"registered-restore-image-disk-unverified")
            self.cli("pull","--platform=linux/arm64",IMAGE,timeout=300)
            require(free(self.home)>=2*1024**3,"registered-restore-image-disk-unverified")
        return self.cached_image()

    def __call__(self, tx, rows):
        _,_,collection=backup.target(tx)
        expected=backup.exact_rows(rows)
        packed=b"".join(BSON.encode(r) for r in rows)
        require(len(packed)<=backup.MAX_BYTES)
        self.verify_engine()
        # Immutable, already cached image only. No registry network access during proof.
        iid=self.cached_image()
        nonce=secrets.token_hex(12); name="shadowops-offline-restore-"+nonce
        require(not self.exists(name))
        created=False
        try:
            args=["run","-d","--pull=never","--name",name,"--label",LABEL+"="+nonce,"--network=none",
                  "--read-only","--read-only-tmpfs=false","--image-volume=ignore","--cap-drop=ALL","--security-opt=no-new-privileges",
                  "--user=999:999","--env=HOME=/tmp","--env=MONGOSH_DISABLE_TELEMETRY=1","--memory=768m","--memory-swap=768m","--cpus=0.4","--pids-limit=96","--ulimit=core=0:0",
                  "--log-driver=none","--timeout=180","--no-hosts","--entrypoint=mongod"]
            for path,opts in TMPFS.items():args += ["--tmpfs",path+":"+opts]
            self.cli(*args,iid,"--bind_ip","127.0.0.1","--port","27017","--dbpath","/data/db","--wiredTigerCacheSizeGB","0.25","--nounixsocket","--quiet")
            created=True
            self.isolate(self.inspect(name,nonce,iid),name)
            for _ in range(30):
                result=self.invoke(("exec",name,"mongosh","--quiet","--eval","db.adminCommand({ping:1}).ok"),uid=self.uid,gid=self.gid,env=self.env,timeout=10)
                if result.returncode==0 and result.stdout.strip()==b"1":break
                # A stopped container cannot become ready by polling. Observe
                # exact owned identity, then fail promptly and clean up.
                state=self.inspect(name,nonce,iid)
                if state["State"]["Running"] is not True:self.not_running(state)
                time.sleep(1)
            else:raise pkg.Blocked("registered-restore-mongo-not-ready")
            # Collection is one of two constants from target(), not caller input.
            self.cli("exec",name,"mongosh","--quiet","--eval",f'db.getSiblingDB("{backup.RESTORE_DB}").createCollection("{collection}").ok')
            if packed:
                self.cli("exec","-i",name,"sh","-ec",'umask 077; cat > /tmp/restore.bson; mongorestore --quiet --host 127.0.0.1 --port 27017 --stopOnError --db "$1" --collection "$2" /tmp/restore.bson; rm -f /tmp/restore.bson',"restore",backup.RESTORE_DB,collection,data=packed)
            raw=self.cli("exec",name,"mongodump","--quiet","--host","127.0.0.1","--port","27017","--db",backup.RESTORE_DB,"--collection",collection,"--out","-")
            require(len(raw)<=backup.MAX_BYTES)
            actual=sorted(decode_all(raw),key=lambda d:d["_id"])
            require(backup.exact_rows(actual)==expected,"registered-restore-content-unverified")
            self.isolate(self.inspect(name,nonce,iid),name)
        finally:
            # Even a timed-out create may have created the named container.
            if created or self.exists(name):
                row=self.inspect(name,nonce,iid)
                self.cli("rm","-f",row["Id"])
            require(not self.exists(name),"registered-restore-cleanup-unverified")
        return {"rows":actual,"isolated":True}


def a1_engine():
    """Fixed root-owned caller validation, no provider mutation."""
    require(os.geteuid()==0 and os.uname().machine=="aarch64")
    user=pwd.getpwnam(ACCOUNT)
    require(user.pw_uid>=1000 and user.pw_shell=="/usr/sbin/nologin" and Path(user.pw_dir)==HOME)
    require(HOME.is_dir() and not HOME.is_symlink() and HOME.stat().st_uid==user.pw_uid and HOME.stat().st_mode & 0o077==0)
    # Do not expose private BSON to swap on a host without verified encrypted swap.
    require(len(Path("/proc/swaps").read_text().splitlines())==1,"registered-restore-host-swap-unverified")
    return Restorer(user.pw_uid,user.pw_gid,HOME)


def a1_cache_state():
    """Read-only preflight: no registry network, container or private BSON."""
    try:
        engine=a1_engine()
        engine.verify_engine()
        return engine.image_state()
    except Exception:return "unverified"


def a1_restore(tx, rows):
    """Fixed installed root caller; no CLI, paths, flags or external destination."""
    try:
        engine=a1_engine()
        engine.prepare_image()
        return engine(tx,rows)
    except Exception:
        raise pkg.Blocked("registered-offline-restore-unverified") from None
