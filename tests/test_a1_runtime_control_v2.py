"""Common reader v2 side-by-side with v1; no live root or Docker."""
from pathlib import Path
import importlib.util
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(module,filename):
    spec=importlib.util.spec_from_file_location(module,ROOT/filename)
    obj=importlib.util.module_from_spec(spec);spec.loader.exec_module(obj);return obj

v2=load("v2","host/a1-runtime-control-v2.py")
v1=load("v1","host/a1-runtime-control.py")
installer=load("installer","host/install-a1-runtime-control.py")
from test_a1_runtime_control import check

SOURCE="a"*40
ARGS=["observe-chronicles","123456789002","a"*40,"sha256:"+"b"*64,"sha256:"+"c"*64]


class V2Test(unittest.TestCase):
    def test_exact_two_read_only_commands(self):
        self.assertEqual(v2.parse(["observe-registered","tactics-of-matthias"]),("registered-tactics",None))
        self.assertEqual(v2.parse(ARGS)[0],"chronicles-api")
        for args in ([],["exec","id"],["observe-registered","tactical-shadowops"],
                     ["observe-registered","production"],ARGS+["extra"],
                     [*ARGS[:2],"production",*ARGS[3:]],["observe-chronicles","0",*ARGS[2:]],
                     ["observe-chronicles","9007199254740992",*ARGS[2:]],ARGS[:3]+["latest",ARGS[4]]):
            with self.assertRaises(v2.Blocked):v2.parse(args)
        self.assertTrue(v1.FILES.issubset(v2.FILES))
        self.assertNotEqual(installer.LIB,installer.V2_LIB)
        self.assertNotEqual(installer.ENTRY,installer.V2_ENTRY)
        self.assertNotEqual(installer.SUDOERS,installer.V2_SUDOERS)

    def test_side_by_side_install_retains_v1_and_verifies_v2_file_closure(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            old_paths=tuple(root/x for x in ("lib","entry","sudoers"))
            new_paths=tuple(root/x for x in ("lib-v2","entry-v2","sudoers-v2"))
            def package(module,wrapper,rule):
                return ((ROOT/wrapper).read_bytes(),(ROOT/rule).read_bytes(),
                        {n:(ROOT/n).read_bytes() for n in module.FILES})
            old=package(v1,installer.WRAPPER,installer.RULE)
            new=package(v2,installer.V2_WRAPPER,installer.V2_RULE)
            self.assertEqual(installer.install(old_paths,SOURCE,*old,check=check,valid_rule=lambda _:True),"installed")
            oldproof=v1.verify_policy(old_paths[0],old_paths[1],check=check)
            expected=v2.fingerprint(installer.manifest(SOURCE,new[0],new[2]),v2.contract_for(ROOT))
            self.assertEqual(installer.install(new_paths,SOURCE,*new,check=check,valid_rule=lambda _:True,
                verify=lambda:v2.verify_policy(new_paths[0],new_paths[1],check=check)==(SOURCE,expected)),"installed")
            self.assertEqual(installer.install(new_paths,SOURCE,*new,check=check,valid_rule=lambda _:True),"already-installed")
            self.assertEqual(v1.verify_policy(old_paths[0],old_paths[1],check=check),oldproof)
            self.assertEqual(old_paths[2].read_bytes(),old[1])
            target=new_paths[0]/"host/a1-runtime-control.py";target.write_text("changed")
            with self.assertRaises(v2.Blocked):v2.verify_policy(new_paths[0],new_paths[1],check=check)
            self.assertEqual(v1.verify_policy(old_paths[0],old_paths[1],check=check),oldproof)

    def test_failed_scope_validation_keeps_old_delegation(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            old_paths=tuple(root/x for x in ("lib","entry","sudoers"))
            new_paths=tuple(root/x for x in ("lib-v2","entry-v2","sudoers-v2"))
            installer.install(old_paths,SOURCE,b"old",b"old-rule",{"scripts/a.py":b"code"},
                              check=check,valid_rule=lambda _:True)
            with self.assertRaises(installer.Blocked):
                installer.install(new_paths,SOURCE,b"new",b"new-rule",{"scripts/b.py":b"code"},
                                  check=check,valid_rule=lambda _:True,scope=lambda:False)
            self.assertEqual(old_paths[2].read_bytes(),b"old-rule")
            self.assertFalse(new_paths[2].exists())

if __name__=="__main__":unittest.main()
