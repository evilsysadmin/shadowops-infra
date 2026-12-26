"""Disposable library tests only; no root, OCI, GitHub or live host writes."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('repair',ROOT/'host/repair-registered-backend-snapshot.py')
repair=importlib.util.module_from_spec(spec);spec.loader.exec_module(repair)

class RepairTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.library=Path(self.temp.name)/'library';self.library.mkdir(mode=0o755)
        self.old='a'*40;self.new='b'*40;self.wrapper=b'fixture'
        self.old_files={name:name.encode() for name in repair.MODULES}
        self.new_files={**self.old_files,repair.SNAPSHOT:b'fixed snapshot'}
        for name,data in self.old_files.items():(self.library/name).write_bytes(data)
        (self.library/'manifest.json').write_text(json.dumps(repair.manifest(self.old,self.old_files,self.wrapper)))
        self.check=lambda *args,**kwargs:None
    def run_install(self,**kw):
        return repair.install(self.library,self.old,self.new,self.old_files,self.new_files,self.wrapper,check=self.check,**kw)
    def test_exact_atomic_repair_and_idempotent(self):
        self.assertEqual(self.run_install(),'installed')
        self.assertEqual(repair.read_library(self.library,check=self.check),(repair.manifest(self.new,self.new_files,self.wrapper),self.new_files))
        self.assertEqual(self.run_install(),'already-installed')
    def test_reject_tampered_old_or_unreviewed_module(self):
        swap=Mock();path=self.library/repair.SNAPSHOT;path.write_bytes(b'wrong')
        with self.assertRaisesRegex(repair.Blocked,'installed-predecessor-unverified'):self.run_install(swap=swap)
        swap.assert_not_called();path.write_bytes(self.old_files[repair.SNAPSHOT])
        self.new_files['shared_a1_host_guard.py']=b'not reviewed'
        with self.assertRaisesRegex(repair.Blocked,'unexpected-policy-change'):self.run_install(swap=swap)
        swap.assert_not_called()
    def test_failed_exchange_leaves_original(self):
        with self.assertRaisesRegex(repair.Blocked,'atomic-exchange-unavailable'):
            self.run_install(swap=Mock(side_effect=repair.Blocked('atomic-exchange-unavailable')))
        self.assertEqual(repair.read_library(self.library,check=self.check),(repair.manifest(self.old,self.old_files,self.wrapper),self.old_files))

    def test_failed_post_exchange_verification_rolls_back(self):
        def swap(stage,library):
            repair.exchange(stage,library)
            if (library/repair.SNAPSHOT).read_bytes()==self.new_files[repair.SNAPSHOT]:
                (library/repair.SNAPSHOT).write_bytes(b'changed after exchange')
        with self.assertRaisesRegex(repair.Blocked,'installed-candidate-unverified'):self.run_install(swap=swap)
        self.assertEqual(repair.read_library(self.library,check=self.check),(repair.manifest(self.old,self.old_files,self.wrapper),self.old_files))
    def test_ambiguous_rollback_preserves_displaced_policy(self):
        calls=[]
        def swap(stage,library):
            if calls:raise OSError('fixture rollback stopped')
            repair.exchange(stage,library);calls.append(stage)
            (library/repair.SNAPSHOT).write_bytes(b'changed after exchange')
        with self.assertRaisesRegex(repair.Blocked,'rollback-unverified-stop'):self.run_install(swap=swap)
        self.assertEqual(repair.read_library(calls[0],check=self.check),(repair.manifest(self.old,self.old_files,self.wrapper),self.old_files))

if __name__=='__main__':unittest.main()
