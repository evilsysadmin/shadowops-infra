"""Fixed reviewed, non-root source package and finite OCI result contract."""
import hashlib
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_runtime_rootless_command as c
import oci_host_probe as hp

class RootlessCommand(unittest.TestCase):
    def test_dedicated_classification_does_not_accept_old_pilot(self):
        self.assertEqual(c.classify_dedicated(c.PODMAN_ACK,"SUCCEEDED",0),(c.PODMAN_ACK,True))
        blocked=c.PODMAN_BLOCKED+"podman-manager-unavailable"
        self.assertEqual(c.classify_dedicated(blocked,"FAILED",1),(blocked,False))
        for bad in (c.ACK, c.PODMAN_ACK+"\nextra"):
            with self.assertRaises(ValueError):
                c.classify_dedicated(bad,"SUCCEEDED",0)

    def test_dedicated_only_exact_nonroot_no_argument_entry(self):
        self.assertEqual(hashlib.sha256((ROOT / "host/a1-runtime-pilot-entry.py").read_bytes()).hexdigest(), c.DEDICATED_ENTRY_SHA256)
        hp.assert_command_safe(c.DEDICATED_COMMAND)
        self.assertLessEqual(len(c.DEDICATED_COMMAND.encode()),4096)
        self.assertIn("['/usr/bin/sudo','-n','-u','shadowops-runtime','--',str(entry)]",c.DEDICATED_COMMAND)
        for bad in (c.DEDICATED_COMMAND.replace("shadowops-runtime","root"),c.DEDICATED_COMMAND+"\nid",c.DEDICATED_COMMAND.replace("str(entry)","str(entry),'extra'")):
            with self.assertRaises(hp.InventoryError):
                hp.assert_command_safe(bad)

    def test_exact_pinned_source(self):
        self.assertRegex(c.ROOTLESS_REVISION,r"^[0-9a-f]{40}$")
        self.assertEqual(len(c.ROOTLESS_FILES),4)
        for name,size,digest in c.ROOTLESS_FILES:
            raw=(ROOT/name).read_bytes()
            self.assertEqual(len(raw),size,name)
            self.assertEqual(hashlib.sha256(raw).hexdigest(),digest,name)
        hp.assert_command_safe(c.ROOTLESS_COMMAND)
        self.assertLessEqual(len(c.ROOTLESS_COMMAND.encode()),4096)
        for bad in (c.ROOTLESS_COMMAND+"\nwhoami",c.ROOTLESS_COMMAND.replace(c.ROOTLESS_REVISION,"f"*40)):
            with self.assertRaises(hp.InventoryError):hp.assert_command_safe(bad)
        self.assertNotIn("/var/run/docker.sock",c.ROOTLESS_COMMAND)
        self.assertNotIn("sudo ",c.ROOTLESS_COMMAND)

    def test_exact_success_or_finite_failure(self):
        self.assertEqual(c.classify(c.ACK,"SUCCEEDED",0),(c.ACK,True))
        blocked=c.ROOTLESS_BLOCKED+"user-manager-unavailable"
        self.assertEqual(c.classify(blocked,"FAILED",1),(blocked,False))
        for output,state,code in ((c.ACK,"FAILED",1),(blocked,"SUCCEEDED",0),
                (c.ACK+"\nextra","SUCCEEDED",0),(c.ACK,"SUCCEEDED",False),
                (blocked+"\nsecret","FAILED",1),(c.ROOTLESS_BLOCKED+"untrusted","FAILED",1)):
            with self.assertRaises(ValueError):c.classify(output,state,code)

if __name__=="__main__":
    unittest.main()
