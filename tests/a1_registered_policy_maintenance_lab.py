"""Disposable native root fixture only: no provider or live host operations."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import Mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_registered_policy_transition as p
import a1_registered_policy_package as package
spec=importlib.util.spec_from_file_location("maintenance_control",ROOT/"host/a1-registered-root-policy-control.py")
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)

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
if __name__=="__main__":main()
