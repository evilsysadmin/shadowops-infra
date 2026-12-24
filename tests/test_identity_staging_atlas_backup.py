import base64
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from identity_staging_atlas_backup import BackupError, snapshot
from identity_staging_backup import decrypt_snapshot

class AtlasBackupTests(unittest.TestCase):
 def test_credentials_are_only_passed_in_stdin_and_snapshot_is_encrypted(self):
  cfg={'environment':'staging','host':'cluster.mongodb.net','username':'backup_fixture','password':'synthetic-secret-password-123','backup_key':base64.urlsafe_b64encode(b'k'*32).decode()}
  value={'schema':2,'environment':'staging','database':'shadowops_identity_staging','collections':{name:[] for name in ('pending_accounts','sessions','staging_cka_tokens','admin_inventory_audit','staging_application_access_history')}}
  def run(args,**kwargs):
   self.assertFalse(any(cfg['password'] in arg or cfg['username'] in arg for arg in args))
   self.assertNotIn(cfg['password'],str(kwargs['env']))
   self.assertIn(cfg['password'],kwargs['input'])
   self.assertIn('--read-only',args)
   self.assertIn('shadowops-identity-atlas-backup-'+'a'*24,args)
   return type('Result',(),{'returncode':0,'stdout':json.dumps(value)})()
  encrypted=snapshot(cfg,'shadowops-identity-atlas-backup-'+'a'*24,runner=run)
  self.assertNotIn(b'pending_accounts',encrypted)
  self.assertEqual(decrypt_snapshot(encrypted,cfg['backup_key']),value)
 def test_snapshot_preserves_safe_validation_failure_and_hides_raw_json(self):
  cfg={'environment':'staging','host':'cluster.mongodb.net','username':'backup_fixture','password':'synthetic-secret-password-123','backup_key':base64.urlsafe_b64encode(b'k'*32).decode()}
  for raw,reason in [(json.dumps({'secret':'synthetic-secret'}),'Invalid staging snapshot envelope'),('synthetic-secret','Atlas snapshot JSON invalid')]:
   def run(*args,**kwargs):return type('Result',(),{'returncode':0,'stdout':raw})()
   with self.subTest(reason=reason),self.assertRaisesRegex(BackupError,'^'+reason+'$'):
    snapshot(cfg,'shadowops-identity-atlas-backup-'+'a'*24,runner=run)

 def test_unsafe_host_or_authentication_never_starts_container(self):
  good={'environment':'staging','host':'cluster.mongodb.net','username':'backup_fixture','password':'synthetic-secret-password-123','backup_key':base64.urlsafe_b64encode(b'k'*32).decode()}
  for field,value in [('host','evil.example'),('host','cluster.mongodb.net.attacker.net'),('environment','production'),('username','identity_root'),('password','bad')]:
   cfg={**good,field:value}
   with self.subTest(field=field),self.assertRaises(BackupError):snapshot(cfg,'shadowops-identity-atlas-backup-'+'a'*24,runner=lambda *args,**kwargs:self.fail('unsafe configuration reached Docker'))

class AtlasNetworkOwnershipTests(unittest.TestCase):
 def test_temporary_network_removed_after_success_and_failure(self):
  import importlib.util
  path=Path(__file__).resolve().parents[1]/'host'/'identity-atlas-staging-backup.py'
  spec=importlib.util.spec_from_file_location('atlas_backup_host',path)
  module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
  calls=[]
  def command(args):calls.append(args)
  def capture(config,network):self.assertEqual(network,'shadowops-identity-atlas-backup-'+'b'*24);return b'encrypted'
  self.assertEqual(module.capture_snapshot({},command=command,capture=capture,nonce='b'*24),b'encrypted')
  self.assertEqual(calls[-1],['rm','shadowops-identity-atlas-backup-'+'b'*24])
  calls.clear()
  def failed(config,network):raise BackupError('failure')
  with self.assertRaises(BackupError):module.capture_snapshot({},command=command,capture=failed,nonce='c'*24)
  self.assertEqual(calls[-1],['rm','shadowops-identity-atlas-backup-'+'c'*24])

 def test_host_writes_encrypted_snapshot_and_receipt_without_sensitive_data(self):
  import importlib.util
  import tempfile
  from unittest.mock import patch
  path=Path(__file__).resolve().parents[1]/'host'/'identity-atlas-staging-backup.py'
  spec=importlib.util.spec_from_file_location('atlas_backup_host_for_test',path)
  module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
  cfg={'environment':'staging','host':'cluster.mongodb.net','username':'backup_fixture','password':'synthetic-secret-password-123','backup_key':base64.urlsafe_b64encode(b'k'*32).decode()}
  value={'schema':2,'environment':'staging','database':'shadowops_identity_staging','collections':{name:[] for name in ('pending_accounts','sessions','staging_cka_tokens','admin_inventory_audit','staging_application_access_history')}}
  from identity_staging_backup import encrypt_snapshot
  encrypted=encrypt_snapshot(value,cfg['backup_key'])
  with tempfile.TemporaryDirectory() as temp:
   state=Path(temp);directory=state/'atlas-backups'
   with patch.object(module,'STATE',state),patch.object(module,'DIRECTORY',directory),patch.object(module,'trusted'),patch.object(module,'private_config',return_value=cfg),patch.object(module,'capture_snapshot',return_value=encrypted),patch.object(module.os,'geteuid',return_value=0),patch.object(sys,'argv',['runner','backup']),patch.object(module,'atlas_lock',return_value=__import__('contextlib').nullcontext()):
    self.assertEqual(module.main(),0)
   files=list(directory.glob('*.fernet'));self.assertEqual(len(files),1)
   self.assertEqual(decrypt_snapshot(files[0].read_bytes(),cfg['backup_key']),value)
   receipt=json.loads((state/'last-atlas-backup.json').read_text())
   self.assertEqual(receipt['backend'],'atlas')
   self.assertEqual(receipt['cluster_sha256'],__import__('hashlib').sha256(cfg['host'].encode()).hexdigest())
   self.assertNotIn(cfg['password'],json.dumps(receipt))

 def test_verify_only_admits_existing_authenticated_snapshot(self):
  import importlib.util
  import io
  import tempfile
  from contextlib import redirect_stdout, nullcontext
  from unittest.mock import patch
  path=Path(__file__).resolve().parents[1]/'host'/'identity-atlas-staging-backup.py'
  spec=importlib.util.spec_from_file_location('atlas_backup_verify_test',path)
  module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
  with tempfile.TemporaryDirectory() as temp:
   state=Path(temp);directory=state/'atlas-backups';directory.mkdir()
   before=list(state.rglob('*'))
   with patch.object(module,'STATE',state),patch.object(module,'DIRECTORY',directory),patch.object(module,'trusted'),patch.object(module,'private_config',return_value={'fixture':True}),patch.object(module,'capture_snapshot',side_effect=AssertionError('verify cannot capture')),patch.object(module,'write_private',side_effect=AssertionError('verify cannot write')),patch.object(module.os,'geteuid',return_value=0),patch.object(sys,'argv',['runner','verify']),patch.object(module,'atlas_lock',return_value=nullcontext()),patch('identity_staging_atlas_admission.require_recent_atlas_backup',return_value={}) as admit,redirect_stdout(io.StringIO()) as output:
    self.assertEqual(module.main(),0)
    admit.assert_called_once_with({'fixture':True},state)
    self.assertEqual(output.getvalue().strip(),'IDENTITY_ATLAS_STAGING_BACKUP_VERIFIED')
   self.assertEqual(before,list(state.rglob('*')))


class RestoreReconciliationTests(unittest.TestCase):
 def setUp(self):
  import importlib.util
  import tempfile
  from unittest.mock import patch
  self.temp=tempfile.TemporaryDirectory()
  self.addCleanup(self.temp.cleanup)
  self.state=Path(self.temp.name)
  path=Path(__file__).resolve().parents[1]/'host'/'identity-atlas-staging-backup.py'
  spec=importlib.util.spec_from_file_location('atlas_backup_refresh_test',path)
  self.module=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.module)
  self.cfg={'fixture':True}
  for target,value in [('STATE',self.state),('DIRECTORY',self.state/'atlas-backups')]:
   p=patch.object(self.module,target,value);p.start();self.addCleanup(p.stop)
  for target,kwargs in [('trusted',{}),('private_config',{'return_value':self.cfg}),
                         ('capture_snapshot',{'side_effect':AssertionError('no backup creation')}),
                         ('atlas_lock',{'side_effect':AssertionError('no nested lock')})]:
   p=patch.object(self.module,target,**kwargs);p.start();self.addCleanup(p.stop)
  p=patch.object(self.module.os,'geteuid',return_value=0);p.start();self.addCleanup(p.stop)
  p=patch.object(self.module,'rehearse_locked');self.rehearse=p.start();self.addCleanup(p.stop)

 def test_current_restore_noop(self):
  from unittest.mock import patch
  with patch('identity_staging_atlas_admission.require_recent_atlas_backup') as backup,patch('identity_staging_atlas_admission.require_atlas_restore_evidence') as restore:
   self.assertEqual(self.module.ensure_restore_locked(),'reused')
   backup.assert_called_once_with(self.cfg,self.state)
   restore.assert_called_once_with(self.cfg,self.state)
   self.rehearse.assert_not_called()

 def test_stale_restore_refreshed_once_and_reverified(self):
  from unittest.mock import patch
  with patch('identity_staging_atlas_admission.require_recent_atlas_backup'),patch('identity_staging_atlas_admission.require_atlas_restore_evidence',side_effect=[BackupError('stale'),{}]) as restore:
   self.assertEqual(self.module.ensure_restore_locked(),'refreshed')
   self.rehearse.assert_called_once_with(self.cfg)
   self.assertEqual(restore.call_count,2)

 def test_invalid_backup_or_pending_blocks_before_rehearsal(self):
  from unittest.mock import patch
  with patch('identity_staging_atlas_admission.require_recent_atlas_backup',side_effect=BackupError('invalid')) as backup:
   with self.assertRaises(BackupError):self.module.ensure_restore_locked()
   backup.assert_called_once()
   (self.state/'atlas-deploy-pending.json').symlink_to(self.state/'absent')
   with self.assertRaises(BackupError):self.module.ensure_restore_locked()
   backup.assert_called_once()
   self.rehearse.assert_not_called()

 def test_failed_reverification_blocks(self):
  from unittest.mock import patch
  with patch('identity_staging_atlas_admission.require_recent_atlas_backup'),patch('identity_staging_atlas_admission.require_atlas_restore_evidence',side_effect=BackupError('invalid')):
   with self.assertRaises(BackupError):self.module.ensure_restore_locked()
   self.rehearse.assert_called_once()

class AtlasLifecycleTransportTests(unittest.TestCase):
 def test_schema3_requires_explicit_transport_selection(self):
  from test_identity_staging_backup import snapshot_v2,snapshot_v3
  cfg={'environment':'staging','host':'cluster.mongodb.net','username':'backup_fixture','password':'synthetic-secret-password-123','backup_key':base64.urlsafe_b64encode(b'k'*32).decode()}
  def runner(value,expected):
   def run(args,**kwargs):
    self.assertFalse(any(cfg['password'] in arg or cfg['username'] in arg for arg in args))
    self.assertNotIn(cfg['password'],str(kwargs['env']))
    self.assertIn('snapshotSchema='+str(expected),kwargs['input'])
    self.assertEqual('admin_native_stepup_journal' in kwargs['input'],expected==3)
    return type('Result',(),{'returncode':0,'stdout':json.dumps(value)})()
   return run
  network='shadowops-identity-atlas-backup-'+'a'*24
  self.assertEqual(decrypt_snapshot(snapshot(cfg,network,runner=runner(snapshot_v3(),3),include_lifecycle=True),cfg['backup_key'])['schema'],3)
  with self.assertRaisesRegex(BackupError,'schema mismatch'):
   snapshot(cfg,network,runner=runner(snapshot_v2(),3),include_lifecycle=True)
  with self.assertRaisesRegex(BackupError,'schema mismatch'):
   snapshot(cfg,network,runner=runner(snapshot_v3(),2))
