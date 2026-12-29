"""Actual private snapshot/restore on two disposable hosted Mongo containers."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import secrets
import subprocess
import sys
import tempfile
import time

from bson import Int64
from pymongo import MongoClient
from pymongo.errors import PyMongoError, OperationFailure

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_registered_backup as backup
import a1_release_gate as gate
import a1_component_package as pkg

IMAGE="mongo@sha256:2e7d41a1f44c2298ee549ab9be485f1e09fc80864b39d55b2a738d7bd8651208"
LABEL="io.shadowops.registered-backup-lab"


def require(ok,reason):
    if not ok: raise RuntimeError(reason)


def run():
    require(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted",
            "hosted-ci-only")
    nonce=secrets.token_hex(10)
    names=["shadowops-backup-source-"+nonce,"shadowops-backup-restore-"+nonce]
    created=[]
    def cli(*args):
        p=subprocess.run(["/usr/bin/docker","--host","unix:///var/run/docker.sock",*args],
                         capture_output=True,text=True,timeout=120)
        require(p.returncode==0,"fixture-docker-operation")
        return p.stdout.strip()
    def client(port,user=None,password=None):
        opts={"host":"127.0.0.1","port":port,"directConnection":True,
              "serverSelectionTimeoutMS":1500,"connectTimeoutMS":1500,"socketTimeoutMS":10000}
        if user:opts.update(username=user,password=password,authSource="admin")
        return MongoClient(**opts)
    def wait(fn):
        for _ in range(60):
            try:
                if fn():return
            except PyMongoError:pass
            time.sleep(.5)
        raise RuntimeError("mongo-fixture-not-ready")
    def admin_create(name,command):
        result=cli("exec",name,"mongosh","--quiet","--eval",command)
        require("FIXTURE_OK" in result,"fixture-mongo-bootstrap")
    def start(name,replica):
        # Dedicated random loopback port; no access to A1 or actual databases.
        # Internal key file generated within the disposable source container.
        if replica:
            cmd=["bash","-ec","umask 077; head -c 96 /dev/urandom | base64 >/tmp/rs-key; chown mongodb:mongodb /tmp/rs-key; exec docker-entrypoint.sh mongod --replSet labrs --keyFile /tmp/rs-key --bind_ip_all --wiredTigerCacheSizeGB 0.25"]
        else:
            cmd=["mongod","--auth","--bind_ip_all","--wiredTigerCacheSizeGB","0.25"]
        cli("run","-d","--name",name,"--label",LABEL+"="+nonce,"--memory=768m","--pids-limit=128",
            "--publish","127.0.0.1::27017",IMAGE,*cmd)
        created.append(name)
        port=cli("port",name,"27017/tcp")
        require(port.startswith("127.0.0.1:") and port.count(":")==1,"fixture-loopback-binding")
        return int(port.split(":")[1])
    try:
        print("REGISTERED_BACKUP_LAB_PHASE pull",flush=True)
        cli("pull",IMAGE)
        p1=start(names[0],True);p2=start(names[1],False)
        for port in (p1,p2):
            with client(port) as c:wait(lambda:c.admin.command("ping")["ok"]==1)
        print("REGISTERED_BACKUP_LAB_PHASE replica",flush=True)
        admin_create(names[0],'rs.initiate({_id:"labrs",members:[{_id:0,host:"127.0.0.1:27017"}]});print("FIXTURE_OK")')
        with client(p1) as c:wait(lambda:c.admin.command("hello")["isWritablePrimary"])
        # Localhost exception: first account only, fixed synthetic passwords.
        print("REGISTERED_BACKUP_LAB_PHASE create_fixture_admins",flush=True)
        passwords=[secrets.token_urlsafe(24) for _ in range(2)]
        for name,pwd in zip(names,passwords):
            admin_create(name,'db.getSiblingDB("admin").createUser({user:"fixtureRoot",pwd:"'+pwd+'",roles:["root"]});print("FIXTURE_OK")')
        with client(p1,"fixtureRoot",passwords[0]) as src, client(p2,"fixtureRoot",passwords[1]) as dst:
            # Distinct physical mongod processes, source replica and separate
            # isolated restore port; no restore API is exposed in live module.
            require(src.admin.command("hello")["setName"]=="labrs" and "setName" not in dst.admin.command("hello"),
                    "fixture-separate-mongo-target")
            print("REGISTERED_BACKUP_LAB_PHASE scoped_snapshot_restore",flush=True)
            for lane,(_,database,collection) in backup.TARGETS.items():
                tx=gate.transaction(lane,{"generation":2,"source_sha":"b"*40,"image_digest":"sha256:"+"b"*64,"contract_digest":"sha256:"+"c"*64},
                    {"generation":1,"source_sha":"a"*40,"image_digest":"sha256:"+"a"*64,"contract_digest":"sha256:"+"c"*64})
                rows=[{"_id":"fixture-a","revision":Int64(2),"checkpoint":{"synthetic":True}},
                      {"_id":"fixture-b","revision":Int64(3),"checkpoint":{"synthetic":True}}]
                src[database][collection].insert_many(rows)
                user="reader"+("tactics" if lane.endswith("tactics") else "tactical")
                password=secrets.token_urlsafe(24)
                src.admin.command("createUser",user,pwd=password,roles=[{"role":"read","db":database}])
                with client(p1,user,password) as reader:
                    encoded=backup.capture(reader,tx)
                    require(encoded==backup.exact_rows(rows),"fixture-snapshot-content")
                    try:reader[database][collection].insert_one({"_id":"not-allowed"})
                    except OperationFailure as exc:require(exc.code==13,"fixture-reader-write-denial")
                    else:raise RuntimeError("fixture-reader-overprivileged")
                with tempfile.TemporaryDirectory() as work:
                    custody=backup.Custody(Path(work),os.urandom(32),os.geteuid())
                    now=datetime.now(timezone.utc)
                    archive,_=custody.archive(tx,encoded,now,now+timedelta(days=8))
                    restored=dst[backup.RESTORE_DB][collection]
                    require(restored.count_documents({})==0,"fixture-restore-not-empty")
                    restored.insert_many(backup.decoded_rows(archive["rows"]))
                    receipt=custody.verify_restore(tx,restored.find({}).sort("_id",1),now=now)
                    require(receipt["logical_sha256"]==backup.logical_digest(encoded) and
                            receipt["ciphertext_sha256"]!=receipt["logical_sha256"],"fixture-restore-digest")
                    require(backup.exact_rows(src[database][collection].find({}).sort("_id",1))==encoded,
                            "fixture-source-changed")
                print("REGISTERED_BACKUP_LAB_OK lane="+lane+" snapshot=true encrypted=true isolated_restore=true read_only=true source_preserved=true actual_a1=false",flush=True)
    finally:
        for name in reversed(created):
            require(cli("inspect","--format",'{{index .Config.Labels "'+LABEL+'"}}',name)==nonce,
                    "fixture-cleanup-ownership")
            cli("rm","-f",name)


if __name__=="__main__":
    try:run()
    except Exception:
        # Never log connection strings, BSON rows, command contents or keys.
        print("REGISTERED_BACKUP_LAB_BLOCKED",file=sys.stderr)
        raise SystemExit(1) from None
