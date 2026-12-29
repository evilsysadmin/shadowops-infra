"""Actual native disposable root install boundary; never an A1/live path."""
import os
import importlib.util
import sys
import json
from pathlib import Path
import tempfile
import shutil
import traceback
import re

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def run():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert os.geteuid()==0 and os.uname().machine=="aarch64" and sys.version_info[:2]==(3,12)
    root=Path(tempfile.mkdtemp(prefix="registered-bootstrap-lab-",dir="/var/lib"))
    try:
        # Everything remains in this private, newly created runner directory.
        source=root/"source";source.mkdir(mode=0o700)
        for name in ("a1-registered-release-control.py","install-a1-registered-release-control.py",
                     "repair-registered-backend-snapshot.py","upgrade-registered-backend.py","install-a1-runtime-control.py"):
            (source/name).write_bytes((ROOT/"host"/name).read_bytes())
            (source/name).chmod(0o644)
        c=load("fixture_control",source/"a1-registered-release-control.py")
        installer=load("fixture_installer",source/"install-a1-registered-release-control.py")
        c.LIB=root/"library";c.WRAPPER=root/"wrapper";c.SUDOERS=root/"sudoers"
        c.VENV=root/"venv";c.STATE=root/"journal";c.BACKUP_STATE=root/"backups"
        actual=c.verify_policy
        c.verify_policy=lambda:actual(c.LIB,c.WRAPPER,c.SUDOERS)
        files={name:(ROOT/"scripts"/name).read_bytes() for name in c.MODULES}
        program=(ROOT/"host/a1-registered-release-control.py").read_bytes()
        rules=(ROOT/"host/a1-registered-release-control.sudoers").read_bytes()
        lock=(ROOT/"host/a1-registered-runtime-requirements.txt").read_bytes()
        manifest={"source_sha":"a"*40,"files":{name:c.digest(raw) for name,raw in files.items()},
                  "wrapper_sha256":c.digest(program),"sudoers_sha256":c.digest(rules),"dependency_sha256":c.digest(lock)}
        expected=(files,program,rules,lock,manifest)
        installer.ensure_venv(c,lock)
        installer.ensure_venv(c,lock)
        upgrade=load("fixture_upgrade",source/"upgrade-registered-backend.py")
        assert installer.install_new(c,"a"*40,expected,valid_sudoers=upgrade.valid_sudoers)
        assert not installer.install_new(c,"a"*40,expected,valid_sudoers=upgrade.valid_sudoers)
        assert c.verify_policy()==manifest
        assert c.trusted_venv(c.VENV,manifest["dependency_sha256"])
        state=json.loads((c.STATE/"release-gate.json").read_bytes())
        assert state["active"] is None and all(x is None for x in state["terminal"].values())
        # Exact new policy rejects changed code instead of auto-healing.
        target=c.LIB/"a1_registered_operator.py"
        target.write_bytes(b"synthetic-drift")
        try:c.verify_policy()
        except c.Blocked:pass
        else:raise AssertionError("policy drift accepted")
        # Actual renameat2 exchange of two root-owned disposable policies;
        # provoke a post-exchange failure and prove byte-exact rollback.
        helper=load("fixture_legacy_installer",source/"install-a1-runtime-control.py")
        legacy1=root/"legacy1";legacy2=root/"legacy2"
        before={"scripts/fixture.py":b"old"};after={"scripts/fixture.py":b"new"}
        helper.build_library(legacy1,before);helper.build_library(legacy2,before)
        replacements=[(legacy1,before,after),(legacy2,before,after)]
        try:
            with installer.exact_library_transition(helper,replacements):
                helper.same_library(legacy1,after,helper.trusted)
                helper.same_library(legacy2,after,helper.trusted)
                raise RuntimeError("fixture-rollback")
        except RuntimeError as error:
            assert str(error)=="fixture-rollback"
        helper.same_library(legacy1,before,helper.trusted)
        helper.same_library(legacy2,before,helper.trusted)
        with installer.exact_library_transition(helper,replacements):
            helper.same_library(legacy2,after,helper.trusted)
        helper.same_library(legacy1,after,helper.trusted)
        print("REGISTERED_BOOTSTRAP_LEGACY_EXCHANGE_OK root_fixture=true atomic_exchange=true exact_rollback=true actual_a1=false")
        print("REGISTERED_BOOTSTRAP_NATIVE_OK arm64=true root_fixture=true pinned_dependencies=true idempotent=true drift_denied=true empty_journal=true actual_a1=false")
    finally:shutil.rmtree(root)


if __name__=="__main__":
    try:run()
    except Exception as error:
        frames=[Path(f.filename).name+":"+str(f.lineno) for f in traceback.extract_tb(error.__traceback__)
                if Path(f.filename).name in {"a1_registered_bootstrap_arm64_lab.py","a1-registered-release-control.py",
                      "install-a1-registered-release-control.py","repair-registered-backend-snapshot.py","upgrade-registered-backend.py"}]
        reason=str(error) if type(error).__name__=="Blocked" and re.fullmatch(r"[a-z0-9-]{1,80}",str(error)) else "unverified"
        print("REGISTERED_BOOTSTRAP_NATIVE_BLOCKED kind="+type(error).__name__+" reason="+reason+" frames="+",".join(frames),file=sys.stderr)
        raise SystemExit(1) from None
