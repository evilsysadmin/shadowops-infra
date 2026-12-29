"""Exercise the exact offline restore implementation with native Podman."""
from datetime import datetime
from pathlib import Path
import os
import sys
import pwd
from bson import Binary, Int64, Decimal128
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_backup_restore as restore
import a1_registered_backup as backup
import a1_release_gate as gate


def run():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert os.uname().machine=="aarch64" and os.getuid()!=0
    user=pwd.getpwuid(os.getuid())
    engine=restore.Restorer(user.pw_uid,user.pw_gid,user.pw_dir)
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
    except Exception:
        print("REGISTERED_OFFLINE_RESTORE_LAB_BLOCKED",file=sys.stderr)
        raise SystemExit(1) from None
