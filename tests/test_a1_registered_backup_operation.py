"""Common private capture/restore/remote admission orchestration."""
from pathlib import Path
import tempfile
import os
import unittest
from unittest.mock import MagicMock,Mock,patch

from test_a1_registered_backup_remote import ObjectStore,COMPARTMENT,NOW,KEY,release,gate,backup,pkg,remote,data
import a1_registered_backup_operation as op

class OperationTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.lane="registered-tactical";self.project="tactical-shadowops"
        self.path=self.root/self.lane;self.path.mkdir(mode=0o700)
        self.tx=gate.transaction(self.lane,release(2,"b"),release(1,"a"))
        self.rows=[{"_id":"fixture","save":"synthetic-private"}]
        self.store=ObjectStore()
        self.restore=Mock(side_effect=lambda tx,rows:{"rows":rows,"isolated":True})
        self.mongo=MagicMock()
        self.private=Mock(return_value=("mongodb+srv://fixture:password@fixture.mongodb.net/shadowops_tactical_staging",KEY))
        self.operation=op.BackupOperation(restore_isolated=self.restore,object_client=lambda:self.store,
            compartment_reader=lambda:COMPARTMENT,budget=lambda n:True,no_retry=lambda:"none",now=lambda:NOW,
            read_private=self.private,mongo=self.mongo,state=self.root,uid=os.geteuid())
    def test_installed_legacy_compartment_is_not_used_for_remote_backup(self):
        legacy=Mock(side_effect=AssertionError("full metadata forbidden"))
        with patch.object(op.host,"imds_compartment",return_value=COMPARTMENT) as fixed:
            actual=op.BackupOperation(restore_isolated=self.restore,object_client=lambda:self.store,
                compartment=legacy,budget=lambda n:True,no_retry=lambda:"none")
            self.assertEqual(actual.compartment(),COMPARTMENT)
            fixed.assert_called_once()
        legacy.assert_not_called()

    def test_read_only_preflight_exact_presence_and_reader(self):
        cache=Mock(return_value="absent")
        with patch.object(backup,"exact_reader") as reader,patch.object(backup,"capture",side_effect=AssertionError("capture forbidden")):
            row=op.observe(self.project,self.root,self.tx,read_private=self.private,mongo=self.mongo,
                           state=self.root,uid=os.geteuid(),cache=cache)
        reader.assert_called_once()
        self.assertEqual(row,{"local_checkpoint":"absent","effective_reader":"verified","restore_image":"absent","reader_phase":"verified"})
        self.assertFalse(any(self.path.iterdir()))
        self.assertEqual(self.store.puts,0)
        archive=self.path/(self.tx["id"]+".backup")
        proof=self.path/(self.tx["id"]+".restore.json")
        archive.write_bytes(b"fixture-encrypted");archive.chmod(0o400)
        self.assertEqual(op.local_checkpoint(self.tx,state=self.root,uid=os.geteuid()),"archive-only")
        proof.write_bytes(b"fixture-proof");proof.chmod(0o400)
        self.assertEqual(op.local_checkpoint(self.tx,state=self.root,uid=os.geteuid()),"archive-and-proof")
        proof.unlink();proof.symlink_to(archive)
        self.assertEqual(op.local_checkpoint(self.tx,state=self.root,uid=os.geteuid()),"unverified")

    def test_read_only_preflight_reports_only_fixed_reader_phase(self):
        self.private.side_effect=op.host.ReadBlocked("backup-read-http-404")
        row=op.observe(self.project,self.root,self.tx,read_private=self.private,mongo=self.mongo,
                       state=self.root,uid=os.geteuid(),cache=lambda:"absent")
        self.assertEqual(row["reader_phase"],"backup-read-http-404")
        self.assertEqual(row["effective_reader"],"unverified")
        self.mongo.assert_not_called();self.assertEqual(self.store.puts,0)
        self.private.side_effect=None
        with patch.object(backup,"exact_reader",side_effect=pkg.Blocked("backup-reader-role-unverified")):
            row=op.observe(self.project,self.root,self.tx,read_private=self.private,mongo=self.mongo,
                           state=self.root,uid=os.geteuid(),cache=lambda:"absent")
        self.assertEqual(row["reader_phase"],"mongo-role")
        for reason,phase in (("backup-principal-too-broad","mongo-scope-broad"),
                             ("backup-scope-denial-unverified","mongo-scope-denial-unverified"),
                             ("backup-effective-privileges-unverified","mongo-effective-privileges-unverified"),
                             ("backup-effective-privileges-broad","mongo-effective-privileges-broad")):
            with patch.object(backup,"exact_reader",side_effect=pkg.Blocked(reason)):
                row=op.observe(self.project,self.root,self.tx,read_private=self.private,mongo=self.mongo,
                               state=self.root,uid=os.geteuid(),cache=lambda:"absent")
            self.assertEqual(row["reader_phase"],phase)
            self.assertEqual(row["effective_reader"],"unverified")
            self.assertEqual(self.store.puts,0)
        phase="mongo-denial-8000-atlas-auth-other"
        self.assertTrue(backup.DENIAL_PHASES<=op.READER_PHASES)
        with patch.object(backup,"exact_reader",side_effect=backup.ScopeDenialBlocked(phase)):
            row=op.observe(self.project,self.root,self.tx,read_private=self.private,mongo=self.mongo,
                           state=self.root,uid=os.geteuid(),cache=lambda:"absent")
        self.assertEqual(row["reader_phase"],phase)
        self.assertEqual(row["effective_reader"],"unverified")

    def test_restore_failure_has_finite_stage_and_no_remote_put(self):
        with patch.object(backup,"capture",return_value=backup.exact_rows(self.rows)):
            self.restore.side_effect=RuntimeError("private synthetic provider contents")
            with self.assertRaisesRegex(pkg.Blocked,"^backup-isolated-restore$"):
                self.operation.prepare(self.project,self.root,self.tx)
        self.assertEqual(self.store.puts,0)
        self.assertEqual(op.local_checkpoint(self.tx,state=self.root,uid=os.geteuid()),"archive-only")

    def test_prepare_and_existing_proof_no_new_capture_or_put(self):
        with patch.object(backup,"capture",return_value=backup.exact_rows(self.rows)) as capture, \
             patch.object(backup,"exact_reader"):
            receipt=self.operation.prepare(self.project,self.root,self.tx)
            self.assertTrue(data.backup_matches(receipt,self.tx,NOW))
            self.assertEqual(self.operation.existing(self.project,self.root,self.tx),receipt)
            self.assertEqual(self.operation.prepare(self.project,self.root,self.tx),receipt)
        capture.assert_called_once()
        self.restore.assert_called_once()
        self.assertEqual(self.store.puts,1)
        self.assertEqual({p.suffix for p in self.path.iterdir()},{".backup",".json"})
        self.assertTrue(all(p.stat().st_mode & 0o777==0o400 for p in self.path.iterdir()))
    def test_missing_restore_or_remote_never_create_on_rollback(self):
        with patch.object(backup,"capture",return_value=backup.exact_rows(self.rows)) as capture, \
             patch.object(backup,"exact_reader"):
            with self.assertRaises(pkg.Blocked):self.operation.existing(self.project,self.root,self.tx)
            capture.assert_not_called()
            self.operation.prepare(self.project,self.root,self.tx)
            self.store.objects.clear()
            with self.assertRaises(pkg.Blocked):self.operation.existing(self.project,self.root,self.tx)
            self.assertEqual(self.store.puts,1)
            capture.assert_called_once()
    def test_bad_restore_blocks_remote_upload(self):
        with patch.object(backup,"capture",return_value=backup.exact_rows(self.rows)),patch.object(backup,"exact_reader"):
            self.restore.side_effect=lambda *a:{"rows":self.rows,"isolated":False}
            with self.assertRaises(pkg.Blocked):self.operation.prepare(self.project,self.root,self.tx)
            self.assertEqual(self.store.puts,0)
            self.restore.side_effect=lambda *a:{"rows":[],"isolated":True}
            with self.assertRaises(pkg.Blocked):self.operation.prepare(self.project,self.root,self.tx)
            self.assertEqual(self.store.puts,0)

if __name__=="__main__":unittest.main()
