"""Hosted ARM64-only proof of the actual API-only Compose switch.

The fixture uses the existing synthetic images and session probe, no live
A1, no registry credentials, no ports, no host mounts, no real game data.
The production descriptor/image/admission readers are deliberately replaced
with fixed fixture-only equivalents; the actual adapter, Compose helper,
journal, and terminal/rollback transition are exercised for two independently
owned runtime projects sharing one actual kernel/durable gate.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from datetime import datetime,timedelta,timezone
import os
from pathlib import Path
import tempfile
import subprocess
import time
from types import SimpleNamespace
from unittest.mock import patch

import a1_component_consumer as component
import a1_component_package as pkg
import a1_release_gate as gate
import a1_registered_operator as operator
import a1_registered_release_adapter as adapter
import a1_runtime_container_lab as lab_module
import project_registered_backend_first as first

ROOT = Path(__file__).resolve().parents[1]
LABEL = "io.shadowops.compose-lab"


@contextmanager
def fixture(lab, work, lane, a, b):
    project_name = adapter.LANES[lane]
    name = "shadowops-compose-lab-" + lab.key
    require = lab_module.require
    path = Path(work)
    spec = {"service": name, "runtime": str(path), "source_repository":"fixture/"+lane}
    config = path / "compose.json"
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
        require(project==project_name and release["image_digest"] in tags,"fixture-release-required")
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
        require(project==project_name and version["source_sha"]==source_sha,"fixture-ready-source")
        for _ in range(40):
            try:
                probe(version,"health")
                return {"project":project,"source_sha":source_sha,"ready":True}
            except RuntimeError:
                time.sleep(.25)
        raise RuntimeError("fixture-readiness-unverified")
    tx=gate.transaction(lane,b,a)
    reads={"capture":0,"existing":0}
    instant=datetime.now(timezone.utc)
    @contextmanager
    def snapshot(project,sha,installed_hashes):
        require(project==project_name and sha=="f"*40 and installed_hashes=={"fixture":"hash"},
                "fixture-snapshot-scope")
        yield ROOT
    def private_backup(project,root,request):
        require(project==project_name and request==tx,"fixture-backup-scope")
        h="sha256:"+"d"*64
        return {"transaction":tx["id"],"release":a,"scope":project_name,
            "backup_sha256":h,"restored_sha256":h,"ciphertext_sha256":"sha256:"+"e"*64,
            "created_at":instant.isoformat().replace("+00:00","Z"),
            "retained_until":(instant+timedelta(days=8)).isoformat().replace("+00:00","Z"),
            "custody_verified":True,"restore_verified":True,"scope_isolated":True,
            "remote_readback_verified":True,"retention_rule_observed":True}
    def capture(*args):
        reads["capture"]+=1
        return private_backup(*args)
    def existing(*args):
        reads["existing"]+=1
        return private_backup(*args)
    def observed(project,source,digest,root):
        version=a if source==a["source_sha"] else b
        require(project==project_name and digest==version["image_digest"],"fixture-projection")
        identity(spec,version);ready(project,source)
    def predecessor(project,source,digest,root):
        observed(project,source,digest,root)
        return {"project":project_name,"first_receipt_verified":True,"image_digest_verified":True,"ready":True,"writes":0}
    def auth(project,root,request,outcome):
        require(project==project_name and request==tx,"fixture-auth-scope")
        if outcome=="candidate-failed":
            probe(b,"fail-journey")
            return {"transaction":tx["id"],"release":b,"outcome":outcome,
                    "authenticated_journey":False,"health":True}
        probe(a,"check-after-rollback" if outcome=="rolled-back" else "check-a")
        return gate.expected_receipt(tx,outcome)
    def request_lane(value):
        require(value==lane,"fixture-lane-mismatch")
        return "f"*40,tx
    def main(repo):
        require(repo in (operator.INFRA,spec["source_repository"]),"fixture-repository-mismatch")
        return "f"*40 if repo==operator.INFRA else b["source_sha"]
    def local_obs(*_):
        # Never try the actual host's private backup reader in a hosted lab.
        return {"local_checkpoint":"unverified","effective_reader":"unverified",
                "restore_image":"unverified","reader_phase":"unverified"}
    try:
        for variant,version in (("a",a),("b",b)):
            tag="shadowops-compose-lab:"+lab.key+"-"+variant
            lab.docker("tag",version["image_digest"],tag)
            tags[version["image_digest"]]=tag
        lab.create_volume()
        component.atomic(config,render(project_name,a,ROOT),0o600)
        compose(spec,"start-api");compose(spec,"start-tunnel");ready(project_name,a["source_sha"])
        initial=identity(spec,a);probe(a,"write-a");probe(a,"check-a")
        yield SimpleNamespace(lane=lane,project=project_name,spec=spec,tx=tx,reads=reads,initial=initial,
            compose=compose,cached=cached,identity=identity,read=read,replace=replace,render=render,
            ready=ready,probe=probe,snapshot=snapshot,capture=capture,existing=existing,auth=auth,
            request_lane=request_lane,main=main,observed=observed,predecessor=predecessor,instant=instant,
            local_obs=local_obs)
    finally:
        # Only the randomly-named fixture project and its owned volume.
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


def execute():
    first_lab=lab_module.Lab()  # rejects all non-GitHub-hosted environments
    second_lab=lab_module.Lab()
    require=lab_module.require
    require(os.uname().machine=="aarch64","native-arm64-required")
    a,b=(lab_module.release(v,first_lab.build(v)) for v in ("a","b"))
    require(a["image_digest"]!=b["image_digest"],"distinct-fixture-images")
    # Both isolated projects use the same local reviewed fixture images, but
    # separate unique Compose identities, volume ownership and checkpoints.
    second_lab.images=dict(first_lab.images)
    require(first_lab.key!=second_lab.key and first_lab.volume!=second_lab.volume,"fixture-isolation")
    with tempfile.TemporaryDirectory(prefix="shadowops-compose-lab-") as work, ExitStack() as stack:
        path=Path(work)
        journal_path=path/"journal";journal_path.mkdir(mode=0o700)
        journal=gate.Journal(component.Store(journal_path,os.geteuid()));journal.initialize()
        @contextmanager
        def guard():
            # Shared fixture-local guard, not the live A1 host lock.
            f=path/"fixture-guard"
            with f.open("x"):
                try:yield
                finally:f.unlink()
        fixtures={}
        for lane,lab in (("registered-tactics",first_lab),("registered-tactical",second_lab)):
            dest=path/lane;dest.mkdir(mode=0o700)
            fixtures[lane]=stack.enter_context(fixture(lab,dest,lane,a,b))
        left,right=(fixtures[lane] for lane in ("registered-tactics","registered-tactical"))
        by_project={f.project:f for f in fixtures.values()}
        for f in fixtures.values():
            f.op=operator.Operator(journal,policy=lambda:{"fixture":"hash"},host_guard=guard,
                read_backup=f.capture,read_existing_backup=f.existing,
                custody_check=lambda *_:True,authenticated=f.auth,now=lambda f=f:f.instant,
                fetch=f.request_lane,main=f.main,attest=lambda *args:True,
                read_snapshot=f.snapshot,contract=lambda *_:a["contract_digest"],
                initial=f.predecessor,projection=f.observed,capacity=lambda *_:True,cached=f.cached,
                pull=f.cached,identity=f.identity,observe_backup=f.local_obs)
        require(left.initial["api"]!=right.initial["api"] and left.initial["tunnel"]!=right.initial["tunnel"],"fixture-distinct-containers")
        real_switch=adapter.switch
        contested=[]
        def expect_kernel_block():
            try:right.op.apply(right.lane)
            except BlockingIOError:return True
            return False
        def switch(lane,old,new,root):
            f=fixtures[lane]
            active=journal.load()["active"]
            require(active["transaction"]==f.tx and active["phase"] in ("applying","rolling-back"),"missing-durable-intent")
            if f is left and active["phase"]=="applying":
                # Second independent Operator competes while first still owns
                # the actual Store flock across the real Compose switch.
                with ThreadPoolExecutor(max_workers=1) as pool:
                    require(pool.submit(expect_kernel_block).result(timeout=10),"fixture-kernel-contention-not-blocked")
                require(journal.load()["active"]==active and right.reads=={"capture":0,"existing":0},"fixture-foreign-write")
                contested.append(True)
            return real_switch(lane,old,new,root,read=f.read,replace=f.replace,cached=f.cached,
                               identity=f.identity,compose=f.compose,ready=f.ready)
        with patch.object(adapter.backend,"target",side_effect=lambda project,root:by_project[project].spec), \
             patch.object(adapter,"contract_digest",return_value=a["contract_digest"]), \
             patch.object(adapter,"compose_bytes",side_effect=lambda project,release,root:by_project[project].render(project,release,root)), \
             patch.object(adapter,"switch",side_effect=switch):
            for f in (left,right):
                require(f.op.plan(f.lane)["phase"]=="predecessor-exact","fixture-operator-plan")
                require(f.op.apply(f.lane)=="awaiting-authenticated-verification","fixture-apply")
                candidate=f.identity(f.spec,b)
                require(candidate["api"]!=f.initial["api"] and candidate["tunnel"]==f.initial["tunnel"],"fixture-api-only-switch")
                if f is left:
                    require(contested==[True],"fixture-kernel-contention-missing")
                    # Even after the first command releases its kernel guard,
                    # an unresolved durable intent still blocks another lane.
                    active=journal.load();hold=right.op.plan(right.lane)
                    require(hold=={"lane":right.lane,"phase":"recover-active-intent-first","writes":0,
                                   "deployment_authorized":False},"fixture-durable-hold")
                    for action in (lambda:right.op.apply(right.lane),lambda:right.op.settle(right.lane,"committed")):
                        try:action()
                        except pkg.Blocked:pass
                        else:raise RuntimeError("fixture-foreign-lane-admitted")
                    require(journal.load()==active and right.reads=={"capture":0,"existing":0} and
                            right.identity(right.spec,a)==right.initial,"fixture-foreign-runtime-unchanged")
                    right.probe(a,"check-a")
                require(f.op.rollback(f.lane)=="awaiting-authenticated-rollback-verification","fixture-rollback")
                terminal=f.identity(f.spec,a)
                require(terminal["tunnel"]==f.initial["tunnel"] and terminal["api"]!=candidate["api"],"fixture-api-only-rollback")
                f.probe(a,"check-a");f.probe(a,"write-after-rollback");f.probe(a,"check-after-rollback")
                require(f.op.settle(f.lane,"rolled-back")=="rolled-back","fixture-terminal")
                require(f.op.apply(f.lane)=="already-rolled-back" and f.reads=={"capture":1,"existing":1},"fixture-terminal-no-replay")
                f.terminal=terminal
            state=journal.load()
            require(state["active"] is None and all(state["terminal"][f.lane]=={"transaction":f.tx,"outcome":"rolled-back"}
                for f in (left,right)),"fixture-two-lane-terminal")
            for f in (left,right):
                require(f.identity(f.spec,a)==f.terminal,"fixture-other-lane-mutated")
                f.probe(a,"check-after-rollback")
        print("A1_COMPOSE_REGISTERED_LAB_OK api_only=true tunnel_unchanged=true durable_journal=true checkpoint_preserved=true actual_a1=false synthetic=true common_operator=true")
    print("A1_COMPOSE_REGISTERED_TWO_LANES_OK kernel_contention=true durable_foreign_hold=true rollback_both=true checkpoints_preserved=true tunnels_unchanged=true cleanup=true actual_a1=false synthetic=true")


if __name__ == "__main__":
    execute()
