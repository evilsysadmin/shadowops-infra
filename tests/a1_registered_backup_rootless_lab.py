"""Exercise the exact offline restore implementation with native Podman."""
from datetime import datetime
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


def run():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert os.uname().machine=="aarch64" and os.getuid()!=0
    user=pwd.getpwuid(os.getuid())
    engine=restore.Restorer(user.pw_uid,user.pw_gid,user.pw_dir,invoke=checked_invoke)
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
