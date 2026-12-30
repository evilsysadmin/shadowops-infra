import os
import contextlib
import io
from datetime import datetime, timezone
from types import SimpleNamespace as NS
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
    def test_root_custody_read_contract_and_safe_failure_phases(self):
        source=p.COMMAND.split("<<'PYTHON'\n",1)[1].rsplit("\nPYTHON",1)[0]
        comp="ocid1.compartment.oc1.."+"a"*32
        meta={"compartmentId":comp,"displayName":"chess-studio-staging","shape":"VM.Standard.A1.Flex",
              "canonicalRegionName":"eu-frankfurt-1"}
        url="http://169.254.169.254/opc/v2/instance/"
        replies=[]
        def fetch(request,timeout):
            self.assertEqual(timeout,3)
            self.assertEqual(request.get_header("Authorization"),"Bearer Oracle")
            field=request.full_url.removeprefix(url)
            self.assertIn(field,meta)
            reply=Mock(status=200)
            reply.geturl.return_value=request.full_url
            reply.__enter__=Mock(return_value=reply)
            reply.__exit__=Mock(return_value=False)
            reply.read.return_value=meta[field].encode()
            replies.append(reply)
            return reply
        opener=Mock()
        opener.open.side_effect=fetch
        client=Mock()
        client.get_namespace.return_value=NS(data="abc")
        client.get_bucket.return_value=NS(data=NS(
            name="shadowops-staging-registered-backups",namespace="abc",compartment_id=comp,
            public_access_type="NoPublicAccess",storage_tier="Standard",versioning="Disabled",
            auto_tiering=None,replication_enabled=False,is_read_only=False,object_lifecycle_policy_etag=None,
            object_events_enabled=False,kms_key_id=None,freeform_tags={"application":"shadowops",
                "environment":"staging","purpose":"registered-backup","managed-by":"shadowops-infra"}))
        client.list_preauthenticated_requests.return_value=NS(headers={},data=[])
        rule=NS(display_name="registered-staging-seven-day-restore",
                duration=NS(time_amount=8,time_unit="DAYS"),time_rule_locked=None,
                id="rule",time_modified=datetime.now(timezone.utc))
        client.list_retention_rules.return_value=NS(headers={},data=NS(items=[rule]))
        client.list_objects.return_value=NS(headers={},data=NS(objects=[],next_start_with=None))
        factory=Mock(return_value=client)
        sdk=NS(__version__="2.185.2",auth=NS(signers=NS(
            InstancePrincipalsSecurityTokenSigner=Mock(return_value=NS(region="eu-frankfurt-1")))),
            object_storage=NS(ObjectStorageClient=factory),retry=NS(NoneRetryStrategy=Mock()))
        def run(expected=None):
            out=io.StringIO()
            with patch.dict(sys.modules,{"oci":sdk}),patch("urllib.request.build_opener",return_value=opener), \
                    patch("os.geteuid",return_value=1001),contextlib.redirect_stdout(out),patch("logging.disable"):
                if expected:
                    with self.assertRaises(SystemExit) as exc:exec(compile(source,"<probe>","exec"),{})
                    self.assertEqual(exc.exception.code,1)
                    self.assertEqual(out.getvalue().strip(),"REGISTERED_BACKUP_INSTANCE_ACCESS_BLOCKED phase="+expected+" status=unverified")
                else:
                    exec(compile(source,"<probe>","exec"),{})
                    self.assertEqual(out.getvalue().strip(),p.MARKER)
        run()
        self.assertEqual(len(replies),4)
        for reply in replies:reply.read.assert_called_once_with(513)
        self.assertEqual(factory.call_args.args,({"region":"eu-frankfurt-1"},))
        client.list_retention_rules.assert_called_with("abc","shadowops-staging-registered-backups")
        meta["displayName"]="x"*513
        run("metadata-name")
        meta["displayName"]='"chess-studio-staging"'
        meta["shape"]="wrong"
        run("metadata-shape")
        meta["shape"]="VM.Standard.A1.Flex"
        meta["canonicalRegionName"]="us-ashburn-1"
        run("metadata-region")
        meta["canonicalRegionName"]="eu-frankfurt-1"
        rule.id=None
        run("retention-id")
        rule.id="rule"
        rule.time_modified=None
        run("retention-time")

    def test_terminal_marker_must_be_exact_and_failure_only_finite(self):
        self.assertEqual(p.classify(p.MARKER,"SUCCEEDED",0),(p.MARKER,True))
        blocked="REGISTERED_BACKUP_INSTANCE_ACCESS_BLOCKED phase=bucket status=403"
        self.assertEqual(p.classify(blocked,"FAILED",1),(blocked,False))
        for result in ((p.MARKER,"SUCCEEDED",None),(p.MARKER,"FAILED",1),
                       (p.MARKER+"\nprivate","SUCCEEDED",0),(blocked+" extra","FAILED",1),
                       (blocked.replace("403","raw-provider"),"FAILED",1)):
            with self.assertRaises(ValueError):p.classify(*result)

if __name__=="__main__":unittest.main()
