import os
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import a1_registered_custody_host_probe as p
import oci_host_probe as host

class CustodyHostProbe(unittest.TestCase):
    def setUp(self):
        self.admit=Mock(return_value=("123","a"*40));self.observe=Mock(return_value={
            "subscription_plan":"free-tier-no-upgrade","home_region_verified":True,
            "aggregate_approximate_storage":"under-1GiB","reported_request_meter":"reported-under-25k",
            "iam_scope":"exact-no-broad-runtime-grant","bucket_shape":"empty-exact",
            "bucket":{"present":True,"policy_exact":True,"below_dedicated_cap":True}})
        self.execute=Mock()
        self.sdk=Mock()
        self.config={"region":"eu-frankfurt-1"}
        self.config_patch=patch.object(p.control,"config_from_env",return_value=self.config)
        self.config_patch.start();self.addCleanup(self.config_patch.stop)
    def run_probe(self):
        return p.run({},self.sdk,admit=self.admit,observe=self.observe,execute=self.execute)
    def test_exact_owner_gate_and_custody_before_instance_read(self):
        self.run_probe()
        self.execute.assert_called_once_with(self.sdk,self.config,probe="registered-backup-access")
        self.assertEqual(self.admit.call_count,3)
        self.assertTrue(all(c.kwargs["operation"]==p.OPERATION for c in self.admit.call_args_list))
    def test_paid_incomplete_or_unverified_scope_never_runs(self):
        for key,value in (("subscription_plan","paid-or-upgrade"),("reported_request_meter","unverified"),
                         ("bucket_shape","empty-no-rule"),("iam_scope","partial-no-broad-runtime-grant"),
                         ("aggregate_approximate_storage","under-10GiB")):
            before=self.observe.return_value[key];self.observe.return_value[key]=value
            with self.assertRaises(ValueError):self.run_probe()
            self.observe.return_value[key]=before
        self.execute.assert_not_called()
    def test_superseded_request_does_not_dispatch(self):
        self.admit.side_effect=[("123","a"*40),("123","b"*40)]
        with self.assertRaises(ValueError):self.run_probe()
        self.execute.assert_not_called()
    def test_command_is_fixed_nonroot_read_only(self):
        host.assert_command_safe(p.COMMAND)
        with self.assertRaises(host.InventoryError):host.assert_command_safe(p.COMMAND+"\nunknown")
        source=p.COMMAND.split("<<'PYTHON'\n",1)[1].rsplit("\nPYTHON",1)[0]
        compile(source,"<host-command>","exec")
        self.assertIn("os.geteuid()!=0",source)
        self.assertIn("InstancePrincipalsSecurityTokenSigner",source)
        self.assertIn("client.list_retention_rules(namespace,bucket)",source)
        self.assertNotIn("sudo ",source)
        for word in ("put_object","delete_object","create_bucket","update_bucket","get_object("):
            self.assertNotIn(word,source)
    def test_terminal_marker_must_be_exact_and_failure_only_finite(self):
        self.assertEqual(p.classify(p.MARKER,"SUCCEEDED",0),(p.MARKER,True))
        blocked="REGISTERED_BACKUP_INSTANCE_ACCESS_BLOCKED phase=bucket status=403"
        self.assertEqual(p.classify(blocked,"FAILED",1),(blocked,False))
        for result in ((p.MARKER,"SUCCEEDED",None),(p.MARKER,"FAILED",1),
                       (p.MARKER+"\nprivate","SUCCEEDED",0),(blocked+" extra","FAILED",1),
                       (blocked.replace("403","raw-provider"),"FAILED",1)):
            with self.assertRaises(ValueError):p.classify(*result)

if __name__=="__main__":unittest.main()
