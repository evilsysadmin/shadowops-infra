"""Disposable native root fixture only: no provider or live host operations."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import subprocess
import signal
from unittest.mock import patch
import tempfile
from unittest.mock import Mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_registered_policy_transition as p
import a1_registered_policy_package as package
spec=importlib.util.spec_from_file_location("maintenance_control",ROOT/"host/a1-registered-root-policy-control.py")
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)

def bridge_lab():
    spec=importlib.util.spec_from_file_location("first_bridge",ROOT/"host/install-a1-registered-root-policy-control.py")
    b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
    def historical(source,path):
        return subprocess.check_output(["git","-c","safe.directory="+str(ROOT),"-C",str(ROOT),"show",source+":"+path])
    previous=package.generation(b.OLD,historical)
    assert p.digest(previous["manifest.json"])=="e901508ff37b70954665db65a5b374f6efb0533c6b30eab1ac40d09b1c798258"
    assert p.tree(previous)["wrapper_sha256"]==b.OLD_WRAPPER
    assert p.tree(previous)["sudoers_sha256"]==b.OLD_RULE
    source="b"*40
    candidate=package.generation(source,lambda _,path:(ROOT/path).read_bytes())
    expected=p.digest(candidate["manifest.json"])
    old_wrapper=historical(b.OLD,b.CONTROL);new_wrapper=(ROOT/b.CONTROL).read_bytes()
    old_rule=historical(b.OLD,package.BOUNDARY_PATHS["sudoers_sha256"])
    entry_raw=(ROOT/b.MAINT_ENTRY).read_bytes();rule_raw=(ROOT/b.MAINT_RULE).read_bytes()
    helpers={Path(name).name:(ROOT/name).read_bytes() for name in b.SUPPORT}
    helpers["manifest.json"]=(json.dumps({n:p.digest(v) for n,v in helpers.items()},sort_keys=True)+"\n").encode()
    assert p.tree(candidate)["sudoers_sha256"]==b.OLD_RULE and previous[p.LOCKFILE]==candidate[p.LOCKFILE]
    for scenario in ("success","sudoers-rejected","sigkill-after-swap","contested","later-maintenance"):
        with tempfile.TemporaryDirectory(prefix="shadowops-owner-bridge-lab-",dir="/var/lib") as name:
            base=Path(name);base.chmod(0o755)
            c.LIB=base/"library";c.STATE=base/"journal";c.MAINT_STATE=base/"maintenance-state"
            c.GUARD=base/"host.lock";c.WRAPPER=base/"wrapper";c.SUDOERS=base/"sudoers";c.MAINT=base/"maintenance"
            c.STATE.mkdir(mode=0o700)
            c.WRAPPER.write_bytes(old_wrapper);c.WRAPPER.chmod(0o755)
            c.SUDOERS.write_bytes(old_rule);c.SUDOERS.chmod(0o440)
            p.write_generation(c.LIB,previous,0)
            journal=c.STATE/"release-gate.json"
            data=(json.dumps({"schema":1,"active":None,"terminal":dict.fromkeys(c.LANES)},sort_keys=True)+"\n").encode()
            journal.write_bytes(data);journal.chmod(0o400)
            entry=base/"maintenance-entry";rule=base/"maintenance-sudoers"
            def quiet(_):return True
            def pause():
                assert not c.WRAPPER.exists()
                assert p.read_generation(c.LIB,0)==previous
            def verify():
                assert c.WRAPPER.read_bytes()==new_wrapper
                assert p.read_generation(c.LIB,0)==candidate
                return scenario!="sudoers-rejected"
            def run(action,fence=lambda:True):
                return b.bridge_transaction(action,source,expected,p,c,previous,candidate,old_wrapper,new_wrapper,old_rule,
                       entry_raw,rule_raw,helpers,entry=entry,rule=rule,fence=fence,
                       observe_quiet=quiet,pause=pause,verify_sudoers=verify)
            run("plan")
            assert not c.MAINT_STATE.exists() and not entry.exists() and not rule.exists()
            if scenario=="sigkill-after-swap":
                exchange=p.exchange
                def kill_after_swap(left,right):
                    exchange(left,right);os.kill(os.getpid(),signal.SIGKILL)
                pid=os.fork()
                if pid==0:
                    with patch.object(p,"exchange",kill_after_swap):run("install")
                    os._exit(99)
                _,status=os.waitpid(pid,0)
                assert os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL
                assert not c.WRAPPER.exists() and p.read_generation(c.LIB,0)==candidate
                run("rollback")
            elif scenario=="contested":
                with p.generation_guard(c.STATE/"policy-generation.lock",0,exclusive=False):
                    try:run("install")
                    except BlockingIOError:pass
                    else:raise AssertionError("bridge bypassed active lease")
                assert not c.MAINT_STATE.exists() and not entry.exists()
            elif scenario=="sudoers-rejected":
                try:run("install")
                except ValueError:pass
                else:raise AssertionError("invalid sudoers accepted")
            else:
                run("install")
                assert c.WRAPPER.read_bytes()==new_wrapper and rule.read_bytes()==rule_raw
                assert p.read_generation(c.LIB,0)==candidate
                assert entry.read_bytes()==entry_raw
                assert {n:(c.MAINT/n).read_bytes() for n in helpers}==helpers
                if scenario=="later-maintenance":
                    later=c.MAINT_STATE/("c"*64+".json");later.write_bytes(b"fixture")
                    try:run("rollback")
                    except ValueError:pass
                    else:raise AssertionError("rollback crossed later maintenance")
                    assert c.WRAPPER.read_bytes()==new_wrapper and rule.read_bytes()==rule_raw
                    assert p.read_generation(c.LIB,0)==candidate
                    later.unlink()
                run("rollback")
            assert journal.read_bytes()==data and c.SUDOERS.read_bytes()==old_rule
            assert c.WRAPPER.read_bytes()==old_wrapper and not rule.exists()
            assert p.read_generation(c.LIB,0)==previous
            if scenario!="contested":run("rollback")
    print("REGISTERED_ROOT_POLICY_BRIDGE_NATIVE_OK exact_predecessor=true atomic_generation=true rollback=true sigkill_recovered=true later_maintenance_protected=true journal_unchanged=true provider_writes=0 actual_a1=false")


def main():
    assert os.geteuid()==0 and os.uname().machine=="aarch64" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    with tempfile.TemporaryDirectory(prefix="shadowops-root-policy-lab-",dir="/var/lib") as name:
        base=Path(name);base.chmod(0o755)
        c.LIB=base/"library";c.STATE=base/"journal";c.MAINT_STATE=base/"maintenance-state";c.GUARD=base/"host.lock"
        c.WRAPPER=base/"wrapper";c.SUDOERS=base/"sudoers"
        for path in (c.STATE,c.MAINT_STATE):path.mkdir(mode=0o700)
        old="a"*40;new="b"*40
        def read(source,path):
            content=(ROOT/path).read_bytes()
            if path=="scripts/a1_registered_backup_remote.py" and source==old:return content+b"\n# fixture-predecessor\n"
            return content
        previous=package.generation(old,read);candidate=package.generation(new,read)
        c.WRAPPER.write_bytes(read(old,package.BOUNDARY_PATHS["wrapper_sha256"]));c.WRAPPER.chmod(0o755)
        c.SUDOERS.write_bytes(read(old,package.BOUNDARY_PATHS["sudoers_sha256"]));c.SUDOERS.chmod(0o440)
        p.write_generation(c.LIB,previous,0)
        journal=c.STATE/"release-gate.json";data=(json.dumps({"schema":1,"active":None,"terminal":dict.fromkeys(c.LANES)},sort_keys=True)+"\n").encode()
        journal.write_bytes(data);journal.chmod(0o400)
        olddigest=p.digest(previous["manifest.json"]);newdigest=p.digest(candidate["manifest.json"])
        signer=Mock(return_value=True)
        from types import SimpleNamespace
        fake=SimpleNamespace(generation=lambda revision: candidate,admitted=signer,source_fence=lambda source:True,owner_review_policy=lambda:True)
        assert c.run(["status",newdigest],p,fake)["status"]=="not-started"
        with p.generation_guard(c.STATE/"policy-generation.lock",0,exclusive=False):
            try:c.run(["apply",new,olddigest,newdigest],p,fake)
            except BlockingIOError:pass
            else:raise AssertionError("maintenance crossed an importing reader")
        assert journal.read_bytes()==data and p.read_generation(c.LIB,0)==previous
        assert c.run(["apply",new,olddigest,newdigest],p,fake)["status"]=="committed"
        assert c.run(["status",newdigest],p,fake)["status"]=="committed"
        assert journal.read_bytes()==data and p.read_generation(c.LIB,0)==candidate
        stage=c.LIB.parent/(".registered-release-generation-"+newdigest)
        assert p.read_generation(stage,0)==previous
        assert signer.call_count==2
        print("REGISTERED_ROOT_POLICY_NATIVE_OK exclusive_import_lease=true atomic_generation=true previous_retained=true journal_unchanged=true provider_writes=0 actual_a1=false")
if __name__=="__main__":main();bridge_lab()
