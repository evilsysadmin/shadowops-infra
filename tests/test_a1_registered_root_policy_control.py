import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch,Mock

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("control",ROOT/"host/a1-registered-root-policy-control.py")
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)

class Control(unittest.TestCase):
    def test_exact_arguments_no_shell_paths_or_production(self):
        self.assertEqual(c.parse(["status","f"*64]),("status","f"*64))
        self.assertEqual(c.parse(["recover","f"*64]),("recover","f"*64))
        self.assertEqual(c.parse(["apply","a"*40,"b"*64,"c"*64]),("apply","a"*40,"b"*64,"c"*64))
        for args in ([],["status"],["status","/etc/passwd"],["apply","main","b"*64,"c"*64],
                     ["rollback","a"*40,"b"*64,"c"*64],["apply","a"*40,"b"*64,"b"*64],
                     ["apply","a"*40,"b"*64,"c"*64,"--force"],["shell","/bin/sh"]):
            with self.assertRaises(ValueError):c.parse(args)
    def test_nonroot_cannot_load_any_installed_module(self):
        with patch.object(c.os,"geteuid",return_value=1000),patch.object(c,"load_maintenance") as load:
            with self.assertRaises(ValueError):c.main(["status","f"*64])
            load.assert_not_called()
    def test_same_fixed_import_generation_lock_as_runtime_wrapper(self):
        spec=importlib.util.spec_from_file_location("wrapper",ROOT/"host/a1-registered-release-control.py")
        w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
        self.assertEqual(c.STATE/"policy-generation.lock",w.POLICY_LOCK)
        # Guard acquired before policy verification, venv exec or any import.
        text=(ROOT/"host/a1-registered-release-control.py").read_text().split("def main(argv):",1)[1]
        self.assertLess(text.index("with generation_guard()"),text.index("manifest=verify_policy()"))
        self.assertLess(text.index("with generation_guard()"),text.index("sys.path.insert"))

    def test_owner_bridge_is_not_delegated_and_exact_parser(self):
        spec=importlib.util.spec_from_file_location("bridge",ROOT/"host/install-a1-registered-root-policy-control.py")
        b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
        self.assertEqual(b.parse(["plan","a"*40,"b"*64]),("plan","a"*40,"b"*64))
        for args in (["install","main","b"*64],["install","a"*40,"b"*64,"--force"],["shell","a"*40,"b"*64]):
            with self.assertRaises(ValueError):b.parse(args)
        rule=(ROOT/"host/a1-registered-root-policy-control.sudoers").read_text()
        self.assertNotIn("install-a1",rule);self.assertNotIn("/bin/sh",rule)
        self.assertIn("shadowops-registered-root-policy apply *",rule)

if __name__=="__main__":unittest.main()
