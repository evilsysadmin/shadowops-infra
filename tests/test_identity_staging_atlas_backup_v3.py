import base64
from contextlib import nullcontext,redirect_stdout,redirect_stderr
from datetime import datetime,timedelta,timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import identity_staging_atlas_backup_v3 as v3
from identity_staging_backup import BackupError,encrypt_snapshot
from test_identity_staging_backup import snapshot_v2,snapshot_v3


class LifecycleCandidateTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory()
  self.addCleanup(self.temp.cleanup)
  self.state=Path(self.temp.name)
  self.uid=os.getuid()
  self.cfg={'environment':'staging','host':'cluster.mongodb.net','username':'backup_v3_fixture',
            'password':'synthetic-private-password-123','backup_key':base64.urlsafe_b64encode(b'k'*32).decode(),
            'snapshot_schema':3,'reader_sha':'a'*40,'readers_sha256':'b'*64}
  self.now=datetime.now(timezone.utc)
  path=Path(__file__).resolve().parents[1]/'host'/'identity-atlas-staging-backup-v3.py'
  spec=importlib.util.spec_from_file_location('atlas_v3_host_fixture',path)
  self.host=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.host)

 def backup(self):
  encrypted=encrypt_snapshot(snapshot_v3(),self.cfg['backup_key'])
  return self.host.backup_locked(self.cfg,self.state,capture=lambda config:encrypted,expected_uid=self.uid,now=self.now)

 def rehearsal(self):
  def replay(value,*,require_lifecycle):
   self.assertTrue(require_lifecycle);self.assertEqual(value['schema'],3)
   return self.host.MARKER
  return self.host.rehearse_locked(self.cfg,self.state,restore=replay,expected_uid=self.uid,now=self.now)

 def read_json(self,name):
  return json.loads((self.state/name).read_text())

 def write_json(self,name,value):
  path=self.state/name
  path.write_text(json.dumps(value));path.chmod(0o600)

 def test_candidate_config_and_reader_digest_are_explicit(self):
  core=v3.validate_v3_config(self.cfg)
  self.assertEqual(set(core),v3.BASE_FIELDS)
  for change in ({'snapshot_schema':2},{'snapshot_schema':True},{'reader_sha':'main'},{'readers_sha256':'x'*64},{'environment':'production'}):
   with self.subTest(change=change),self.assertRaises(BackupError):
    v3.validate_v3_config({**self.cfg,**change})
  with self.assertRaises(BackupError):v3.validate_v3_config(core)
  self.assertEqual(v3.readers_digest({'b':b'2','a':b'1'}),v3.readers_digest({'a':b'1','b':b'2'}))
  self.assertNotEqual(v3.readers_digest({'a':b'1'}),v3.readers_digest({'a':b'2'}))

 def test_backup_rehearsal_and_verify_are_separate_from_v2(self):
  old=self.state/'last-atlas-backup.json'
  old.write_text('v2 receipt');old.chmod(0o600)
  (self.state/'atlas-backups').mkdir(mode=0o700)
  digest=self.backup()
  backup=self.read_json(v3.BACKUP_RECEIPT)
  self.assertEqual(backup['schema'],2);self.assertEqual(backup['snapshot_schema'],3)
  self.assertEqual(backup['sha256'],digest)
  self.assertNotIn(self.cfg['password'],json.dumps(backup))
  self.assertEqual(self.rehearsal(),digest)
  restore=self.read_json(v3.RESTORE_RECEIPT)
  self.assertEqual(restore['backup_filename'],backup['filename'])
  self.assertEqual(restore['backup_sha256'],digest)
  before={p.relative_to(self.state):p.read_bytes() for p in self.state.rglob('*') if p.is_file()}
  admitted=v3.require_v3_restore(self.cfg,self.state,now=self.now,expected_uid=self.uid)
  self.assertEqual(admitted['snapshot'],snapshot_v3())
  after={p.relative_to(self.state):p.read_bytes() for p in self.state.rglob('*') if p.is_file()}
  self.assertEqual(before,after)
  self.assertEqual(old.read_text(),'v2 receipt')
  self.assertFalse(list((self.state/'atlas-backups').iterdir()))

 def test_installed_v3_restore_requires_active_cluster_and_fingerprint(self):
  active={"environment":"staging","mongo_uri":"mongodb+srv://app:fixture@cluster.mongodb.net/shadowops_identity_staging?tls=true&authSource=admin",
          "admin_lifecycle_enabled":True,"admin_lifecycle_mongo_uri":"private"}
  with patch.object(v3,"read_json",return_value=self.cfg),patch.object(v3,"require_v3_restore",return_value={"receipt":{"sha256":"a"*64}}) as restore:
   self.assertEqual(v3.require_installed_v3_restore(active,self.state,verify_readers=lambda:self.cfg["readers_sha256"])["receipt"]["sha256"],"a"*64)
   restore.assert_called_once_with(self.cfg,self.state)
   restore.reset_mock()
   for bad in ({**active,"admin_lifecycle_enabled":False},{**active,"mongo_privilege_mode":"database-scoped"},
               {**active,"mongo_uri":active["mongo_uri"].replace("cluster.mongodb.net","foreign.mongodb.net")}):
    with self.assertRaises(BackupError):v3.require_installed_v3_restore(bad,self.state,verify_readers=lambda:self.cfg["readers_sha256"])
   with self.assertRaises(BackupError):v3.require_installed_v3_restore(active,self.state,verify_readers=lambda:"f"*64)
   restore.assert_not_called()

 def test_schema3_remains_eligible_after_permanent_exposure(self):
  from identity_staging_atlas_admission import mark_lifecycle_exposed
  digest=self.backup();self.rehearsal()
  mark_lifecycle_exposed(self.state,expected_uid=self.uid)
  self.assertEqual(v3.require_v3_restore(self.cfg,self.state,now=self.now,expected_uid=self.uid)['receipt']['sha256'],digest)

 def test_scheduled_v3_rehearsal_installed_but_not_activated(self):
  root=Path(__file__).resolve().parents[1]
  service=(root/'host/identity-atlas-staging-backup-v3.service').read_text()
  timer=(root/'host/identity-atlas-staging-backup-v3.timer').read_text()
  installer=(root/'host/install-identity-staging-lifecycle-v3.sh').read_text()
  self.assertIn('ExecStart=/usr/local/sbin/shadowops-identity-atlas-backup-v3 refresh',service)
  self.assertIn('ProtectSystem=strict',service)
  self.assertIn('OnCalendar=*-*-* 03,15:50:00 UTC',timer)
  self.assertIn('Persistent=true',timer)
  self.assertIn('installed_backup_service',installer)
  self.assertIn('installed_backup_timer',installer)
  self.assertNotIn('systemctl',installer)

 def test_mismatch_and_stale_receipts_fail_closed(self):
  self.backup();self.rehearsal()
  backup=self.read_json(v3.BACKUP_RECEIPT);restore=self.read_json(v3.RESTORE_RECEIPT)
  for change in ({'schema':1},{'snapshot_schema':2},{'cluster_sha256':'f'*64},{'reader_sha':'f'*40},
                 {'readers_sha256':'f'*64},{'filename':'../private.fernet'},{'sha256':'f'*64},
                 {'created_at':(self.now-timedelta(hours=25)).isoformat()},{'unknown':True}):
   self.write_json(v3.BACKUP_RECEIPT,{**backup,**change})
   with self.subTest(change=change),self.assertRaises(BackupError):
    v3.require_v3_restore(self.cfg,self.state,now=self.now,expected_uid=self.uid)
  self.write_json(v3.BACKUP_RECEIPT,backup)
  for change in ({'snapshot_schema':2},{'backup_sha256':'f'*64},{'backup_filename':'other.fernet'},
                 {'result':'unverified'},{'created_at':(self.now-timedelta(seconds=1)).isoformat()}):
   self.write_json(v3.RESTORE_RECEIPT,{**restore,**change})
   with self.subTest(change=change),self.assertRaises(BackupError):
    v3.require_v3_restore(self.cfg,self.state,now=self.now,expected_uid=self.uid)
  self.write_json(v3.RESTORE_RECEIPT,restore)
  path=self.state/v3.DIRECTORY/backup['filename']
  raw=path.read_bytes();tampered=raw[:-1]+bytes([raw[-1]^1]);path.write_bytes(tampered)
  with self.assertRaises(BackupError):v3.require_v3_backup(self.cfg,self.state,now=self.now,expected_uid=self.uid)
  self.write_json(v3.BACKUP_RECEIPT,{**backup,'sha256':hashlib.sha256(tampered).hexdigest()})
  with self.assertRaises(BackupError):v3.require_v3_backup(self.cfg,self.state,now=self.now,expected_uid=self.uid)

 def test_wrong_schema_never_writes_receipt_and_symlinks_rejected(self):
  encrypted=encrypt_snapshot(snapshot_v2(),self.cfg['backup_key'])
  with self.assertRaises(BackupError):
   self.host.backup_locked(self.cfg,self.state,capture=lambda config:encrypted,expected_uid=self.uid,now=self.now)
  self.assertFalse((self.state/v3.BACKUP_RECEIPT).exists())
  private=self.state/'private';private.write_text('fixture');private.chmod(0o600)
  link=self.state/'link';link.symlink_to(private)
  with self.assertRaises(OSError):v3.read_file(link,uid=self.uid)
  hard=self.state/'hard';os.link(private,hard)
  with self.assertRaises(BackupError):v3.read_file(private,uid=self.uid)
  hard.unlink();private.chmod(0o644)
  with self.assertRaises(BackupError):v3.read_file(private,uid=self.uid)

 def test_network_cleanup_and_explicit_schema(self):
  calls=[]
  def command(args):calls.append(args)
  def capture(config,network,*,include_lifecycle):
   self.assertTrue(include_lifecycle);self.assertEqual(set(config),v3.BASE_FIELDS)
   self.assertEqual(network,'shadowops-identity-atlas-backup-'+'c'*24)
   return b'encrypted'
  self.assertEqual(self.host.capture_v3(self.cfg,command=command,capture=capture,nonce='c'*24),b'encrypted')
  self.assertEqual(calls[-1],['rm','shadowops-identity-atlas-backup-'+'c'*24])
  def failed(*args,**kw):raise BackupError('synthetic failure')
  with self.assertRaises(BackupError):
   self.host.capture_v3(self.cfg,command=command,capture=failed,nonce='d'*24)
  self.assertEqual(calls[-1],['rm','shadowops-identity-atlas-backup-'+'d'*24])

 def test_verify_dispatch_never_captures_or_rehearses(self):
  out=io.StringIO()
  with patch.object(self.host,'STATE',self.state),patch.object(self.host,'trusted_parents'),patch.object(self.host,'private_directory'),patch.object(self.host,'existing_read_lock',return_value=nullcontext()),patch.object(self.host,'private_config',return_value=self.cfg),patch.object(self.host,'require_v3_restore',return_value={'receipt':{'sha256':'a'*64}}) as admit,patch.object(self.host,'backup_locked',side_effect=AssertionError('no backup')),patch.object(self.host,'rehearse_locked',side_effect=AssertionError('no rehearsal')),patch.object(self.host.os,'geteuid',return_value=0),patch.object(sys,'argv',['candidate','verify']),redirect_stdout(out):
   self.assertEqual(self.host.main(),0)
   admit.assert_called_once_with(self.cfg,self.state)
  self.assertEqual(out.getvalue().strip(),'IDENTITY_ATLAS_LIFECYCLE_V3_VERIFIED reader_sha='+self.cfg['reader_sha']+' backup_sha256='+'a'*64)
  self.assertEqual(list(self.state.iterdir()),[])

 def test_backup_failure_reports_only_fixed_diagnostics(self):
  for error,reason in ((BackupError('Invalid application access summary'),'application-history'),
                       (BackupError('sensitive fixture password'), 'unverified'),
                       (RuntimeError('sensitive fixture password'),'unverified')):
   out=io.StringIO()
   with patch.object(self.host,'STATE',self.state),patch.object(self.host,'trusted_parents'),patch.object(self.host,'private_directory'),patch.object(self.host,'exclusive',return_value=nullcontext()),patch.object(self.host,'private_config',return_value=self.cfg),patch.object(self.host,'backup_locked',side_effect=error),patch.object(self.host.os,'geteuid',return_value=0),patch.object(sys,'argv',['candidate','refresh']),redirect_stderr(out):
    self.assertEqual(self.host.main(),1)
   self.assertEqual(out.getvalue().strip(),'IDENTITY_ATLAS_LIFECYCLE_V3_BLOCKED phase=backup reason='+reason)
   self.assertNotIn('password',out.getvalue())

 def test_refresh_holds_one_exclusive_lock_across_capture_restore_verify(self):
  from contextlib import contextmanager
  calls=[]
  @contextmanager
  def lock(state):
   calls.append('lock')
   try: yield
   finally: calls.append('unlock')
  def capture(*args):calls.append('capture');return 'a'*64
  def restore(*args):calls.append('restore');return 'a'*64
  def verify(*args):calls.append('verify');return {'receipt':{'sha256':'a'*64}}
  out=io.StringIO()
  with patch.object(self.host,'STATE',self.state),patch.object(self.host,'trusted_parents'),patch.object(self.host,'private_directory'),patch.object(self.host,'exclusive',lock),patch.object(self.host,'private_config',return_value=self.cfg),patch.object(self.host,'backup_locked',side_effect=capture),patch.object(self.host,'rehearse_locked',side_effect=restore),patch.object(self.host,'require_v3_restore',side_effect=verify),patch.object(self.host.os,'geteuid',return_value=0),patch.object(sys,'argv',['candidate','refresh']),redirect_stdout(out):
   self.assertEqual(self.host.main(),0)
  self.assertEqual(calls,['lock','capture','restore','verify','unlock'])
  self.assertEqual(out.getvalue().strip(),'IDENTITY_ATLAS_LIFECYCLE_V3_REFRESHED reader_sha='+self.cfg['reader_sha']+' backup_sha256='+'a'*64)
  with patch.object(self.host,'STATE',self.state),patch.object(self.host,'trusted_parents'),patch.object(self.host,'private_directory'),patch.object(self.host,'exclusive',lock),patch.object(self.host,'private_config',return_value=self.cfg),patch.object(self.host,'backup_locked',return_value='a'*64),patch.object(self.host,'rehearse_locked',return_value='b'*64),patch.object(self.host,'require_v3_restore',side_effect=verify),patch.object(self.host.os,'geteuid',return_value=0),patch.object(sys,'argv',['candidate','refresh']),redirect_stdout(io.StringIO()):
   self.assertEqual(self.host.main(),1)

 def test_root_readers_bootstrap_never_reads_candidate_custody(self):
  out=io.StringIO()
  with patch.object(self.host,'installed_readers_digest',return_value='f'*64),patch.object(self.host,'private_config',side_effect=AssertionError('no custody')),patch.object(self.host,'exclusive',side_effect=AssertionError('no lock')),patch.object(self.host.os,'geteuid',return_value=0),patch.object(sys,'argv',['candidate','readers']),redirect_stdout(out):
   self.assertEqual(self.host.main(),0)
  self.assertEqual(out.getvalue().strip(),'IDENTITY_ATLAS_LIFECYCLE_V3_READERS readers_sha256='+'f'*64)
