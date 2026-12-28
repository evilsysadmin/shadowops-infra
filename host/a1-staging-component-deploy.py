#!/usr/bin/python3 -I
"""Stable staging-only entry for the existing serialized owner publisher."""
import os
import stat
from pathlib import Path
import sys

sys.dont_write_bytecode=True
LIB=Path("/usr/local/lib/shadowops/a1-component-control")
# Refuse drift or symlinked/writable parents before importing privileged code.
for module in (LIB/"a1_component_consumer.py",LIB/"a1_component_package.py"):
    for path in (module,*module.parents):
        info=path.lstat()
        if info.st_uid!=0 or info.st_mode&0o022 or stat.S_ISLNK(info.st_mode):
            raise SystemExit(1)
        if path==module:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
                raise SystemExit(1)
        elif not stat.S_ISDIR(info.st_mode):
            raise SystemExit(1)
sys.path.insert(0,str(LIB))
import a1_component_consumer as consumer
import a1_component_package as pkg


def main(args):
    pkg.require(os.geteuid()==0 and len(args)==4,"deploy-arguments-invalid")
    component, expected, image, vault=args
    pkg.require(component==pkg.COMPONENT,"component-not-admitted")
    result=consumer.deploy_staging(consumer.Store(consumer.ROOT/component,0),
                                   component,expected,image,vault)
    print(result)


if __name__=="__main__":
    try: main(sys.argv[1:])
    except Exception as exc:
        if isinstance(exc,consumer.DeploymentBlocked):
            print(exc.line,file=sys.stderr)
        print("A1_STAGING_COMPONENT_DEPLOY_BLOCKED reason="+consumer.bounded_reason(exc),
              file=sys.stderr)
        raise SystemExit(1) from None
