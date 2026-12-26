from pathlib import Path
import copy
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from cryptography.fernet import Fernet
import identity_staging_backup as backup


def snapshot():
 return {'schema':1,'environment':'staging','database':backup.DATABASE,'collections':{
  'pending_accounts':[{'_id':'11111111-1111-4111-8111-111111111111','environment':'staging','state':'active','credentials_disabled':False,'credential_hash':'synthetic-hash','recovery_digest':'synthetic-old-proof','session_version':{'$numberLong':'7'},'credential_version':{'$numberLong':'3'}}],
  'sessions':[{'digest':'synthetic-handle-digest'}],'staging_cka_tokens':[{'token_jti':'synthetic-token'}]}}

def snapshot_v2():
 value=snapshot();value['schema']=2
 subject=value['collections']['pending_accounts'][0]['_id']
 date={'$date':{'$numberLong':'1730000000000'}}
 value['collections']['staging_application_access_history']=[{'_id':subject+':chronicles','environment':'staging','subject':subject,'application':'chronicles','first_at':date,'last_at':date}]
 value['collections']['admin_inventory_audit']=[{'_id':'a'*32,'environment':'staging','actor':subject,'action':'list_accounts','at':date,'returned':{'$numberInt':'1'}}]
 return value


def snapshot_v3():
 value=snapshot_v2();value['schema']=3
 actor=value['collections']['pending_accounts'][0]
 actor.update(role='admin',alias_key='admin_fixture')
 subject='22222222-2222-4222-8222-222222222222'
 target={**actor,'_id':subject,'alias_key':'retired_fixture','role':'user','state':'admin-retired','credentials_disabled':True}
 target.pop('credential_hash');target.pop('recovery_digest')
 value['collections']['pending_accounts'].append(target)
 nonce='c'*32
 value['collections'][backup.LIFECYCLE_JOURNAL]=[{'_id':'staging:native-stepup:'+nonce,'environment':'staging','nonce':nonce,'action':'native-retire','actor':actor['_id'],'subject':subject,'from_state':'admin-suspended','to_state':'admin-retired','actor_credential_version':{'$numberLong':'3'},'actor_session_version':{'$numberLong':'7'},'expected_credential_version':{'$numberLong':'2'},'expected_session_version':{'$numberLong':'6'},'authority':'current-native-admin-password','executed_at':{'$date':{'$numberLong':'1730000000000'}}}]
 return value


class AtlasBackupCredentialTests(unittest.TestCase):
 def test_refuses_unsafe_credentials_without_including_them_in_error(self):
  for username,password in [('identity_root','safe-test-password-1234'),('bad name','safe-test-password-1234'),('valid_user','short'),('valid_user','bad\npassword-with-control')]:
   with self.subTest(username=username), self.assertRaises(backup.BackupError) as failure:
    backup.atlas_export_script(username,password)
   self.assertNotIn(password,str(failure.exception))

class BackupTests(unittest.TestCase):
 def test_v2_preserves_history_and_audit_in_quarantine(self):
  value=snapshot_v2();key=Fernet.generate_key()
  value['collections']['pending_accounts'][0]['role']='admin'
  self.assertEqual(backup.decrypt_snapshot(backup.encrypt_snapshot(value,key),key),value)
  restored=backup.quarantine_restore(value)
  for name in backup.ADMIN_COLLECTIONS:self.assertEqual(restored['collections'][name],value['collections'][name])
  self.assertEqual(restored['collections']['sessions'],[])
  self.assertEqual(restored['collections']['staging_cka_tokens'],[])
  self.assertEqual(restored['collections']['pending_accounts'][0]['state'],'restore-review')
  self.assertEqual(restored['collections']['pending_accounts'][0]['role'],'user')

 def test_v2_round_trip_all_registered_applications(self):
  value=snapshot_v2();key=Fernet.generate_key()
  expected={'chess-studio','chronicles','cka-simulator','football','pawn-action','snooker','staradvs','bridgesquad','cyberradar','tactical'}
  self.assertEqual(backup.APPLICATIONS,expected)
  template=value['collections']['staging_application_access_history'][0]
  value['collections']['staging_application_access_history']=[{**template,'application':app,'_id':template['subject']+':'+app} for app in sorted(expected)]
  self.assertEqual(backup.decrypt_snapshot(backup.encrypt_snapshot(value,key),key),value)
  self.assertEqual(backup.quarantine_restore(value)['collections']['staging_application_access_history'],value['collections']['staging_application_access_history'])

 def test_v2_registered_portal_history_survives_quarantined_restore(self):
  value=snapshot_v2();key=Fernet.generate_key()
  template=value['collections']['staging_application_access_history'][0]
  portal='universe-portal'
  self.assertNotIn(portal,backup.APPLICATIONS)
  self.assertIn(portal,backup.REGISTERED_SNAPSHOT_APPLICATIONS)
  entry={**template,'application':portal,'_id':template['subject']+':'+portal}
  value['collections']['staging_application_access_history'].append(entry)
  self.assertEqual(backup.decrypt_snapshot(backup.encrypt_snapshot(value,key),key),value)
  restored=backup.quarantine_restore(value)
  self.assertEqual(restored['collections']['staging_application_access_history'],value['collections']['staging_application_access_history'])
  self.assertEqual(restored['collections']['sessions'],[])
  self.assertEqual(restored['collections']['pending_accounts'][0]['state'],'restore-review')
  for app,environment in [('unregistered-portal','staging'),(portal,'production')]:
   invalid=copy.deepcopy(value)
   invalid['collections']['staging_application_access_history'][-1].update(
    application=app,_id=template['subject']+':'+app,environment=environment)
   with self.assertRaises(backup.BackupError):backup.validate_snapshot(invalid)

 def test_registered_game_history_in_both_schemas(self):
  import json
  root=Path(__file__).resolve().parents[1]
  games={'shadowops-black-protocol':'blackprotocol','tactics-of-matthias':'tactics'}
  for game,app in games.items():
   contract=json.loads((root/'config/projects'/f'{game}.json').read_text())
   self.assertEqual(contract['identity']['audience'],app)
   self.assertNotIn(app,backup.APPLICATIONS)
  self.assertEqual(backup.REGISTERED_SNAPSHOT_APPLICATIONS,{'universe-portal',*games.values()})
  for fixture in (snapshot_v2,snapshot_v3):
   value=fixture();key=Fernet.generate_key()
   history=value['collections']['staging_application_access_history']
   before=history[0]
   for app in games.values():
    history.append({**before,'application':app,'_id':before['subject']+':'+app})
   self.assertEqual(backup.decrypt_snapshot(backup.encrypt_snapshot(value,key),key),value)
   restored=backup.quarantine_restore(value)
   self.assertEqual(restored['collections']['staging_application_access_history'],history)
   self.assertEqual(restored['collections']['sessions'],[])
   for app,environment in [('arbitrary-audience','staging'),('tactics','production')]:
    invalid=copy.deepcopy(value)
    invalid['collections']['staging_application_access_history'][-1].update(
     application=app,_id=before['subject']+':'+app,environment=environment)
    with self.assertRaises(backup.BackupError):backup.validate_snapshot(invalid)

 def test_registered_applications_match_identity_issuer(self):
  import re
  source=(Path(__file__).resolve().parents[1]/'services/identity/issuance/applications.go').read_text()
  self.assertEqual(backup.APPLICATIONS,set(re.findall(r'\bApplication\s*=\s*"([a-z0-9-]+)"',source)))

 def test_v2_rejects_bad_admin_records_and_missing_collections(self):
  for mutate in [lambda v:v['collections'].pop('admin_inventory_audit'),lambda v:v['collections']['staging_application_access_history'][0].update(environment='production'),lambda v:v['collections']['staging_application_access_history'][0].update(application='unknown'),lambda v:v['collections']['admin_inventory_audit'][0].update(actor='invalid'),lambda v:v['collections']['admin_inventory_audit'][0].update(returned=51),lambda v:v['collections']['staging_application_access_history'][0].update(last_at={'$date':{'$numberLong':'1'}})]:
   value=snapshot_v2();mutate(value)
   with self.assertRaises(backup.BackupError):backup.validate_snapshot(value)

 def test_real_encryption_authentication_and_independent_key(self):
  key=Fernet.generate_key();value=snapshot()
  encrypted=backup.encrypt_snapshot(value,key)
  self.assertNotIn(b'synthetic-hash',encrypted)
  self.assertEqual(backup.decrypt_snapshot(encrypted,key),value)
  for data,secret in [(encrypted[:-1]+b'x',key),(encrypted,Fernet.generate_key())]:
   with self.assertRaises(backup.BackupError):backup.decrypt_snapshot(data,secret)

 def test_restore_retains_uuid_but_removes_all_live_authentication(self):
  value=snapshot();original=copy.deepcopy(value)
  result=backup.quarantine_restore(value)
  self.assertEqual(value,original)
  row=result['collections']['pending_accounts'][0]
  self.assertEqual(row['_id'],value['collections']['pending_accounts'][0]['_id'])
  self.assertEqual(row['state'],'restore-review');self.assertTrue(row['credentials_disabled'])
  self.assertEqual(row['session_version'],{'$numberLong':'8'})
  self.assertEqual(row['credential_version'],{'$numberLong':'4'})
  self.assertNotIn('credential_hash',row);self.assertNotIn('recovery_digest',row)
  self.assertEqual(result['collections']['sessions'],[])
  self.assertEqual(result['collections']['staging_cka_tokens'],[])

 def test_retired_account_stays_terminal_after_authenticated_quarantine_restore(self):
  for factory in (snapshot,snapshot_v2):
   with self.subTest(schema=factory()['schema']):
    value=factory();row=value['collections']['pending_accounts'][0]
    row.update(state='admin-retired',alias_key='retired_fixture',credentials_disabled=True,role='user')
    original=copy.deepcopy(value); key=Fernet.generate_key()
    restored=backup.quarantine_restore(backup.decrypt_snapshot(backup.encrypt_snapshot(value,key),key))
    tombstone=restored['collections']['pending_accounts'][0]
    self.assertEqual(value,original)
    self.assertEqual(tombstone['_id'],row['_id'])
    self.assertEqual(tombstone['alias_key'],'retired_fixture')
    self.assertEqual(tombstone['state'],'admin-retired')
    self.assertTrue(tombstone['credentials_disabled'])
    self.assertEqual(tombstone['role'],'user')
    self.assertNotIn('credential_hash',tombstone)
    self.assertNotIn('recovery_digest',tombstone)
    self.assertEqual(tombstone['session_version'],{'$numberLong':'8'})
    self.assertEqual(tombstone['credential_version'],{'$numberLong':'4'})
    self.assertEqual(restored['collections']['sessions'],[])
    self.assertEqual(restored['collections']['staging_cka_tokens'],[])
    self.assertEqual(backup.quarantine_restore(restored)['collections']['pending_accounts'][0]['state'],'admin-retired')

 def test_v3_journal_is_authenticated_and_retained_in_opt_in_restore(self):
  value=snapshot_v3();key=Fernet.generate_key()
  encrypted=backup.encrypt_snapshot(value,key)
  restored=backup.quarantine_restore(backup.decrypt_snapshot(encrypted,key),require_lifecycle=True)
  self.assertEqual(restored['collections'][backup.LIFECYCLE_JOURNAL],value['collections'][backup.LIFECYCLE_JOURNAL])
  self.assertEqual(restored['collections']['pending_accounts'][1]['state'],'admin-retired')
  self.assertEqual(restored['collections']['pending_accounts'][0]['role'],'user')
  self.assertEqual(restored['collections']['sessions'],[])
  self.assertEqual(restored['collections']['staging_cka_tokens'],[])
  with self.assertRaises(backup.BackupError):backup.quarantine_restore(snapshot_v2(),require_lifecycle=True)
  default_export=backup.atlas_export_script('valid_user','safe-test-password-1234')
  v3_export=backup.atlas_export_script('valid_user','safe-test-password-1234',include_lifecycle=True)
  self.assertIn('snapshotSchema=2',default_export)
  self.assertNotIn(backup.LIFECYCLE_JOURNAL,default_export)
  self.assertIn('snapshotSchema=3',v3_export)
  self.assertIn(backup.LIFECYCLE_JOURNAL,v3_export)
  restore=backup.atlas_restore_script('valid_user','safe-test-password-1234',value,require_lifecycle=True)
  self.assertIn(backup.LIFECYCLE_JOURNAL,restore)
  self.assertIn('restore refuses nonempty destination',restore)
  self.assertNotIn('synthetic-hash',restore)

 def test_v3_direct_retirement_preserves_tombstone(self):
  value=snapshot_v3();value['collections'][backup.LIFECYCLE_JOURNAL][0]['from_state']='active'
  self.assertEqual(backup.quarantine_restore(value,require_lifecycle=True)['collections']['pending_accounts'][1]['state'],'admin-retired')

 def test_v3_refuses_invalid_or_inconsistent_journal(self):
  for change in (
   lambda v:v['collections'].pop(backup.LIFECYCLE_JOURNAL),
   lambda v:v['collections'][backup.LIFECYCLE_JOURNAL][0].update(environment='production'),
   lambda v:v['collections'][backup.LIFECYCLE_JOURNAL][0].update(action=['native-retire']),
   lambda v:v['collections'][backup.LIFECYCLE_JOURNAL][0].update(password='not-allowed'),
   lambda v:v['collections'][backup.LIFECYCLE_JOURNAL][0].update(from_state='credential-staged-disabled'),
   lambda v:v['collections'][backup.LIFECYCLE_JOURNAL][0].update(expected_credential_version={'$numberLong':'3'}),
   lambda v:v['collections'][backup.LIFECYCLE_JOURNAL].append(copy.deepcopy(v['collections'][backup.LIFECYCLE_JOURNAL][0])),
   lambda v:v['collections']['pending_accounts'][1].update(state='active'),
   lambda v:v['collections']['pending_accounts'][1].update(credentials_disabled=False),
  ):
   value=snapshot_v3();change(value)
   with self.assertRaises(backup.BackupError):backup.validate_snapshot(value)

 def test_cross_environment_and_corrupt_versions_cannot_be_restored(self):
  for mutate in [lambda v:v.update(environment='production'),lambda v:v.update(database='chronicles_staging'),lambda v:v['collections']['pending_accounts'][0].update(session_version={'$numberLong':'9223372036854775807'}),lambda v:v['collections']['pending_accounts'][0].update(environment='production')]:
   value=snapshot();mutate(value)
   with self.assertRaises(backup.BackupError):backup.quarantine_restore(value)


if __name__=='__main__':unittest.main()

class AtlasLifecyclePrivilegePreflightTests(unittest.TestCase):
 def test_v3_atlas_roles_are_checked_but_legacy_and_local_root_paths_unchanged(self):
  user='fixture_operator';password='synthetic-password-1234'
  v3_export=backup.atlas_export_script(user,password,include_lifecycle=True)
  v3_restore=backup.atlas_restore_script(user,password,snapshot_v3(),require_lifecycle=True)
  for script,role in ((v3_export,'shadowops_identity_staging_backup_v3'),(v3_restore,'shadowops_identity_staging_restore_v3')):
   self.assertIn(role,script)
   self.assertIn('connectionStatus:1,showPrivileges:true',script)
   self.assertIn('authenticatedUserRoles.length!==1',script)
   self.assertIn('admin_native_stepup_journal:find',script)
   self.assertIn('expectedPrivileges.every',script)
  self.assertNotIn('admin_native_stepup_journal:insert',v3_export)
  self.assertIn('admin_native_stepup_journal:insert',v3_restore)
  for script in (backup.atlas_export_script(user,password),
                 backup.atlas_restore_script(user,password,snapshot_v2()),
                 backup.export_script(password,include_lifecycle=True),
                 backup.restore_script(password,snapshot_v3(),require_lifecycle=True)):
   self.assertNotIn('connectionStatus:1',script)
