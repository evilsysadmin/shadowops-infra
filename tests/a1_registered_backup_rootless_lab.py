"""Exercise the exact offline restore implementation with native Podman."""
from datetime import datetime
import json
from pathlib import Path
import os
import sys
import pwd
import traceback
from bson import Binary, Int64, Decimal128
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_backup_restore as restore
import a1_registered_backup as backup
import a1_release_gate as gate


def checked_invoke(args, **kwargs):
    result=restore.command(args,**kwargs)
    if result.returncode and args[:2] != ("container","exists"):
        # Only finite classifications, never print stderr, command args or data.
        err=result.stderr.lower()
        reasons=[name for name,phrase in (("unknown-flag",b"unknown flag"),("permission",b"permission denied"),("not-permitted",b"operation not permitted"),("cgroup",b"cgroup"),("mount",b"mount"),("user",b"user"),("invalid",b"invalid"),("missing",b"not found"),("container-state",b"container state"),("timeout",b"timeout")) if phrase in err]
        print("REGISTERED_RESTORE_CLI_BLOCKED command="+args[0]+" classifications="+','.join(reasons),flush=True)
    return result


class FixtureRestorer(restore.Restorer):
    def cli(self,*args,**kwargs):
        # Fixture only: retain startup diagnostics for the disposable synthetic
        # Mongo. The installed restorer continues to use --log-driver=none.
        if args and args[0]=="run":
            args=tuple("--log-driver=k8s-file" if x=="--log-driver=none" else x for x in args)
        return super().cli(*args,**kwargs)

    def not_running(self,row):
        state=row.get("State",{})
        code=state.get("ExitCode")
        print("REGISTERED_RESTORE_FIXTURE_EXIT oom="+str(state.get("OOMKilled") is True).lower()
              +" exit="+(str(code) if type(code) is int and 0<=code<=255 else "unknown"),flush=True)
        # No BSON has been provided when this method runs. Classify startup
        # diagnostics without relaying raw logs or identifiers.
        logs=self.invoke(("logs","--tail","100",row["Id"]),uid=self.uid,gid=self.gid,env=self.env,timeout=10)
        value=(logs.stdout+logs.stderr).lower()
        patterns={"no-space":(b"no space left",b"enospc"),
                  "wiredtiger":(b"wiredtiger error",b"wiredtiger panic"),
                  "assertion":(b"fatal assertion",b"fassert",b"fatal error"),
                  "permission":(b"permission denied",b"operation not permitted"),
                  "allocation":(b"cannot allocate memory",b"out of memory"),
                  "journal":(b"pre-alloc",b"prealloc",b"journal"),
                  "cpu":(b"illegal instruction",b"unsupported cpu"),
                  "signal":(b"signal 5",b"sigtrap",b"trace/breakpoint")}
        print("REGISTERED_RESTORE_FIXTURE_STARTUP classifications="+
              ",".join(k for k,phrases in patterns.items() if any(p in value for p in phrases)),flush=True)
        # Numeric Mongo log message IDs only, from this pre-BSON startup;
        # no raw diagnostic strings, hostnames or environment values.
        ids=set()
        for line in (logs.stdout+logs.stderr).splitlines():
            try:
                entry=json.loads(line)
                if entry.get("s") in ("E","F") and type(entry.get("id")) is int and 0<=entry["id"]<=100000000:
                    ids.add(entry["id"])
            except (ValueError,TypeError,AttributeError):pass
        print("REGISTERED_RESTORE_FIXTURE_FATAL_IDS "+",".join(map(str,sorted(ids)[:20])),flush=True)
        super().not_running(row)

    def isolate(self,row,name):
        h=row["HostConfig"]; n=row["NetworkSettings"]
        flags={"network_none":h.get("NetworkMode")=="none","readonly":h.get("ReadonlyRootfs") is True,
               "not_privileged":h.get("Privileged") is False,"no_port_bindings":not h.get("PortBindings"),
               "no_ports":all(not v for v in (n.get("Ports") or {}).values()),"no_networks":not n.get("Networks"),
               "only_none_network":set(n.get("Networks") or {})=={"none"},"no_binds":not h.get("Binds"),
               "tmpfs_only":all(m.get("Type")=="tmpfs" and m.get("Destination") in restore.TMPFS for m in row.get("Mounts",[])),
               "running":row["State"].get("Running") is True,"exit_zero":row["State"].get("ExitCode")==0}
        print("REGISTERED_RESTORE_FIXTURE_ISOLATION "+' '.join(k+'='+str(v).lower() for k,v in flags.items()),flush=True)
        super().isolate(row,name)


def run():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert os.uname().machine=="aarch64" and os.getuid()!=0
    user=pwd.getpwuid(os.getuid())
    engine=FixtureRestorer(user.pw_uid,user.pw_gid,user.pw_dir,invoke=checked_invoke)
    for lane in backup.TARGETS:
        tx=gate.transaction(lane,{"generation":2,"source_sha":"b"*40,"image_digest":"sha256:"+"b"*64,"contract_digest":"sha256:"+"c"*64},
                    {"generation":1,"source_sha":"a"*40,"image_digest":"sha256:"+"a"*64,"contract_digest":"sha256:"+"c"*64})
        rows=[{"_id":"fixture-a","revision":Int64(2),"checkpoint":{"synthetic":True,"time":datetime(2026,1,1),"binary":Binary(b"fixture",128)}},
              {"_id":"fixture-b","price":Decimal128("123.456"),"revision":Int64(3)}]
        result=engine(tx,rows)
        assert result["isolated"] and backup.exact_rows(result["rows"])==backup.exact_rows(rows)
        empty=engine(tx,[])
        assert empty=={"rows":[],"isolated":True}
        print("REGISTERED_OFFLINE_RESTORE_OK lane="+lane+" rootless=true network=none tmpfs=true exact_bson=true cleanup=true actual_a1=false synthetic=true",flush=True)

if __name__=="__main__":
    try: run()
    except Exception as exc:
        # Fixed source line numbers are safe even if the exception contains private data.
        frames=[str(f.lineno) for f in traceback.extract_tb(exc.__traceback__) if Path(f.filename).name=="a1_registered_backup_restore.py"]
        kind=type(exc).__name__ if type(exc).__name__ in {"Blocked","KeyError","TypeError","AttributeError","ValueError","TimeoutExpired","AssertionError","FileNotFoundError","PermissionError"} else "Other"
        print("REGISTERED_OFFLINE_RESTORE_LAB_BLOCKED kind="+kind+" lines="+','.join(frames),file=sys.stderr)
        raise SystemExit(1) from None
