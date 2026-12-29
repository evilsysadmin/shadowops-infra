"""Hosted ARM64-only proof of the actual API-only Compose switch.

The fixture uses the existing synthetic images and session probe, no live
A1, no registry credentials, no ports, no host mounts, no real game data.
The production descriptor/image/admission readers are deliberately replaced
with fixed fixture-only equivalents; the actual adapter, Compose helper,
journal, and terminal/rollback transition are exercised.
"""
from contextlib import contextmanager
import json
from datetime import datetime,timedelta,timezone
import os
from pathlib import Path
import tempfile
import subprocess
import time
from unittest.mock import patch

import a1_component_consumer as component
import a1_release_gate as gate
import a1_registered_operator as operator
import a1_registered_release_adapter as adapter
import a1_runtime_container_lab as lab_module
import project_registered_backend_first as first

ROOT = Path(__file__).resolve().parents[1]
LANE = "registered-tactics"
PROJECT = "tactics-of-matthias"
LABEL = "io.shadowops.compose-lab"


def execute():
    lab = lab_module.Lab()  # rejects all non-GitHub-hosted environments
    lab_module.require(os.uname().machine == "aarch64", "native-arm64-required")
    name = "shadowops-compose-lab-" + lab.key
    require = lab_module.require
    with tempfile.TemporaryDirectory(prefix="shadowops-compose-lab-") as work:
        path = Path(work)
        spec = {"service": name, "runtime": str(path), "source_repository":"fixture/game"}
        config = path / "compose.json"
        journal_path = path / "journal"
        journal_path.mkdir(mode=0o700)
        journal = gate.Journal(component.Store(journal_path, os.geteuid()))
        journal.initialize()
        tags = {}
        # The existing helper's exact Compose selectors are used, not a local
        # substitute. Its runner only talks to this hosted runner's Docker.
        def compose(_, action):
            def runner(argv, **kwargs):
                require(argv[:3]==["docker","compose","--project-name"] and argv[3]==name,
                        "fixture-compose-selector")
                # The installed wrapper intentionally sets HOME=/root, which
                # is inaccessible to this hosted non-root runner. Use the
                # same isolated local Docker endpoint as the existing lab.
                result=subprocess.run([lab_module.DOCKER,"--host","unix:///var/run/docker.sock",*argv[1:]],
                    env={"PATH":"/usr/bin:/bin","HOME":os.environ.get("HOME","/tmp"),"LANG":"C.UTF-8"},**kwargs)
                if result.returncode:
                    print("A1_COMPOSE_FIXTURE_FAILURE action="+action+
                          " stderr="+result.stderr[-500:].replace("\n"," "),flush=True)
                return result
            first.compose_call(spec, action, runner=runner)
        def cid(role, release):
            rows = lab.docker("ps", "--all", "--filter",
                              "label=com.docker.compose.project="+name, "--filter",
                              "label=com.docker.compose.service="+role, "--format", "{{.ID}}")
            found = rows.splitlines()
            require(len(found)==1, "unique-fixture-container-required")
            out = lab.docker("container","inspect","--format",
                '{{.Id}}|{{.Image}}|{{.State.Running}}|{{index .Config.Labels "'+LABEL+'"}}',found[0])
            actual,image,running,owner=out.split("|")
            expected=release["image_digest"] if role=="api" else lab.images["a"]
            require(lab_module.CID.fullmatch(actual) and image==expected and running=="true"
                    and owner==lab.key,"fixture-container-identity")
            return actual,image
        def identity(_, version):
            return {"api":cid("api",version), "tunnel":cid("tunnel",version)}
        def read(_):
            require(config.stat().st_mode & 0o777==0o600,"fixture-compose-mode")
            return config.read_bytes()
        def replace(_, old, new):
            require(read(spec)==old,"fixture-compose-predecessor")
            component.atomic(config,new,0o600,replace=True)
        def render(project, release, root):
            require(project==PROJECT and release["image_digest"] in tags,"fixture-release-required")
            common={"network_mode":"none","read_only":True,"cap_drop":["ALL"],
                    "security_opt":["no-new-privileges:true"],"mem_limit":"128m","pids_limit":32,
                    "labels":{LABEL:lab.key}}
            body={"services":{
                "api":{**common,"image":tags[release["image_digest"]],"tmpfs":["/tmp:rw,noexec,nosuid,nodev,size=16m"],
                       "volumes":["fixture-data:/data"]},
                "tunnel":{**common,"image":tags[lab.images["a"]],"entrypoint":["/bin/sleep","600"]}},
                "volumes":{"fixture-data":{"external":True,"name":lab.volume}}}
            return component.canonical(body)
        def cached(_, version):
            actual=lab.docker("image","inspect","--format","{{.Id}}",tags[version["image_digest"]])
            require(actual==version["image_digest"],"fixture-image-cache")
        def probe(version,verb):
            output=lab.docker("exec",cid("api",version)[0],"/usr/local/bin/python3","-I","-B",
                              "/app/container_probe.py",verb)
            want="PILOT_CONTAINER_HEALTH "+version["source_sha"] if verb=="health" else "PILOT_CONTAINER_JOURNEY "+verb
            require(output==want,"fixture-probe-unverified")
        def ready(project, source_sha, **_):
            version=a if source_sha==a["source_sha"] else b
            require(project==PROJECT and version["source_sha"]==source_sha,"fixture-ready-source")
            for _ in range(40):
                try:
                    probe(version,"health")
                    return {"project":project,"source_sha":source_sha,"ready":True}
                except RuntimeError:
                    time.sleep(.25)
            raise RuntimeError("fixture-readiness-unverified")
        @contextmanager
        def guard():
            # Existing journal exercises its real durable Store lock; the
            # second guard is fixture-local, never the live shared host lock.
            f=path/"fixture-guard"
            with f.open("x"):
                try: yield
                finally: f.unlink()
        try:
            a,b=(lab_module.release(v,lab.build(v)) for v in ("a","b"))
            require(a["image_digest"]!=b["image_digest"],"distinct-fixture-images")
            for variant,version in (("a",a),("b",b)):
                tag="shadowops-compose-lab:"+lab.key+"-"+variant
                lab.docker("tag",version["image_digest"],tag)
                tags[version["image_digest"]]=tag
            lab.create_volume()
            component.atomic(config,render(PROJECT,a,ROOT),0o600)
            compose(spec,"start-api");compose(spec,"start-tunnel");ready(PROJECT,a["source_sha"])
            initial=identity(spec,a);probe(a,"write-a");probe(a,"check-a")
            tx=gate.transaction(LANE,b,a)
            real_switch=adapter.switch
            def switch(lane,old,new,root):
                require(journal.load()["active"]["phase"] in ("applying","rolling-back"),"missing-durable-intent")
                return real_switch(lane,old,new,root,read=read,replace=replace,cached=cached,
                                   identity=identity,compose=compose,ready=ready)
            with patch.object(adapter.backend,"target",return_value=spec), \
                 patch.object(adapter,"contract_digest",return_value=a["contract_digest"]), \
                 patch.object(adapter,"compose_bytes",side_effect=render), \
                 patch.object(adapter,"switch",side_effect=switch):
                # Actual operator/journal/Compose orchestration; private
                # provider/backup admissions are intentionally synthetic.
                instant=datetime.now(timezone.utc)
                @contextmanager
                def snapshot(project,sha,installed_hashes):
                    require(project==PROJECT and sha=="f"*40 and installed_hashes=={"fixture":"hash"},
                            "fixture-snapshot-scope")
                    yield ROOT
                def private_backup(project,root,request):
                    require(project==PROJECT and request==tx,"fixture-backup-scope")
                    h="sha256:"+"d"*64
                    return {"transaction":tx["id"],"release":a,"scope":PROJECT,
                        "backup_sha256":h,"restored_sha256":h,"ciphertext_sha256":"sha256:"+"e"*64,
                        "created_at":instant.isoformat().replace("+00:00","Z"),
                        "retained_until":(instant+timedelta(days=8)).isoformat().replace("+00:00","Z"),
                        "custody_verified":True,"restore_verified":True,"scope_isolated":True,
                        "remote_readback_verified":True,"retention_rule_observed":True}
                def observed(project,source,digest,root):
                    version=a if source==a["source_sha"] else b
                    require(project==PROJECT and digest==version["image_digest"],"fixture-projection")
                    identity(spec,version);ready(project,source)
                def predecessor(project,source,digest,root):
                    observed(project,source,digest,root)
                    return {"project":PROJECT,"first_receipt_verified":True,"image_digest_verified":True,"ready":True,"writes":0}
                def auth(project,root,request,outcome):
                    require(project==PROJECT and request==tx,"fixture-auth-scope")
                    if outcome=="candidate-failed":
                        probe(b,"fail-journey")
                        return {"transaction":tx["id"],"release":b,"outcome":outcome,
                                "authenticated_journey":False,"health":True}
                    probe(a,"check-after-rollback" if outcome=="rolled-back" else "check-a")
                    return gate.expected_receipt(tx,outcome)
                op=operator.Operator(journal,policy=lambda:{"fixture":"hash"},host_guard=guard,
                    read_backup=private_backup,read_existing_backup=private_backup,
                    verify_custody=lambda *_:True,authenticated=auth,now=lambda:instant,
                    fetch=lambda lane:("f"*40,tx),main=lambda repo:"f"*40 if repo==operator.INFRA else b["source_sha"],
                    attest=lambda *args:True,read_snapshot=snapshot,contract=lambda *_:a["contract_digest"],
                    initial=predecessor,projection=observed,capacity=lambda *_:True,cached=cached,
                    pull=lambda *args:cached(*args),identity=identity)
                require(op.plan(LANE)["phase"]=="predecessor-exact","fixture-operator-plan")
                require(op.apply(LANE)=="awaiting-authenticated-verification","fixture-apply")
                candidate=identity(spec,b)
                require(candidate["api"]!=initial["api"] and candidate["tunnel"]==initial["tunnel"],
                        "fixture-api-only-switch")
                require(op.rollback(LANE)=="awaiting-authenticated-rollback-verification","fixture-rollback")
                terminal=identity(spec,a)
                require(terminal["tunnel"]==initial["tunnel"] and terminal["api"]!=candidate["api"],
                        "fixture-api-only-rollback")
                probe(a,"check-a");probe(a,"write-after-rollback");probe(a,"check-after-rollback")
                require(op.settle(LANE,"rolled-back")=="rolled-back","fixture-terminal")
                require(op.apply(LANE)=="already-rolled-back","fixture-terminal-no-replay")
            print("A1_COMPOSE_REGISTERED_LAB_OK api_only=true tunnel_unchanged=true durable_journal=true checkpoint_preserved=true actual_a1=false synthetic=true common_operator=true")
        finally:
            # Only the randomly-named fixture project and its owned volume.
            # Never run against a real registered project name.
            if config.exists():
                compose(spec,"down")
                require(not lab.docker("ps","--all","--filter","label=com.docker.compose.project="+name,
                                       "--format","{{.ID}}"),"fixture-compose-cleanup")
            if lab.owned_volume:
                require(lab.volume_owner()==lab.key,"fixture-volume-owner")
                lab.docker("volume","rm",lab.volume)
                require(lab.volume_owner() is None,"fixture-volume-cleanup")
            for tag in tags.values():
                lab.docker("image","rm",tag)


if __name__ == "__main__":
    execute()
