"""Bounded authenticated staging snapshots and a fail-closed restore plan."""
from __future__ import annotations
import copy
import json
import re
import uuid
from cryptography.fernet import Fernet, InvalidToken

DATABASE='shadowops_identity_staging'
LEGACY_COLLECTIONS={'pending_accounts','sessions','staging_cka_tokens'}
ADMIN_COLLECTIONS={'admin_inventory_audit','staging_application_access_history'}
COLLECTIONS=LEGACY_COLLECTIONS | ADMIN_COLLECTIONS
LIFECYCLE_JOURNAL='admin_native_stepup_journal'
LIFECYCLE_COLLECTIONS=COLLECTIONS | {LIFECYCLE_JOURNAL}
LIFECYCLE_TRANSITIONS={
    'native-suspend':{('active','admin-suspended')},
    'native-reactivate':{('admin-suspended','active')},
    'native-revoke-sessions':{('active','active')},
    'native-retire':{('active','admin-retired'),('admin-suspended','admin-retired')},
}
APPLICATIONS=frozenset({'chess-studio','chronicles','cka-simulator','football','pawn-action',
                        'snooker','staradvs','bridgesquad','cyberradar','tactical'})
# Reviewed registered staging-only audiences. Access history is data, never
# authority; do not extend the legacy issuer or accept arbitrary strings.
REGISTERED_SNAPSHOT_APPLICATIONS=frozenset({'universe-portal','blackprotocol','tactics'})
SNAPSHOT_APPLICATIONS=APPLICATIONS | REGISTERED_SNAPSHOT_APPLICATIONS
MAX_BYTES=16*1024*1024


class BackupError(ValueError):pass


def validate_snapshot(value):
    if not isinstance(value,dict) or set(value) != {'schema','environment','database','collections'} or type(value['schema']) is not int or value['schema'] not in (1,2,3) or value['environment'] != 'staging' or value['database'] != DATABASE:
        raise BackupError('Invalid staging snapshot envelope')
    collections=value['collections']
    expected={1:LEGACY_COLLECTIONS,2:COLLECTIONS,3:LIFECYCLE_COLLECTIONS}[value['schema']]
    if not isinstance(collections,dict) or set(collections) != expected:
        raise BackupError('Invalid staging snapshot collections')
    for rows in collections.values():
        if not isinstance(rows,list) or len(rows)>10000 or any(not isinstance(row,dict) for row in rows):
            raise BackupError('Invalid or oversized staging snapshot records')
    for row in collections['pending_accounts']:
        subject=row.get('_id')
        try:
            parsed=uuid.UUID(subject)
        except (ValueError,TypeError,AttributeError):
            raise BackupError('Invalid staging account reference') from None
        if parsed.version != 4 or str(parsed) != subject or row.get('environment') != 'staging':
            raise BackupError('Invalid staging account reference')
    if value['schema']>=2:
        for row in collections['staging_application_access_history']:
            subject=valid_subject(row.get('subject'))
            application=row.get('application')
            if row.get('environment')!='staging' or application not in SNAPSHOT_APPLICATIONS or row.get('_id')!=subject+':'+application:
                raise BackupError('Invalid application access summary')
            if ejson_date(row.get('first_at'))>ejson_date(row.get('last_at')):
                raise BackupError('Invalid application access timestamps')
        for row in collections['admin_inventory_audit']:
            valid_subject(row.get('actor'))
            if row.get('environment')!='staging' or row.get('action')!='list_accounts' or not isinstance(row.get('_id'),str) or not re.fullmatch('[a-f0-9]{32}',row['_id']) or integer(row.get('returned'))>50:
                raise BackupError('Invalid inventory audit record')
            ejson_date(row.get('at'))
    if value['schema']==3:
        validate_lifecycle_journal(collections)


def validate_lifecycle_journal(collections):
    fields={'_id','environment','action','nonce','actor','subject','from_state','to_state',
            'actor_credential_version','actor_session_version','expected_credential_version',
            'expected_session_version','authority','executed_at'}
    accounts={row['_id']:row for row in collections['pending_accounts']}
    if len(accounts)!=len(collections['pending_accounts']):
        raise BackupError('Duplicate account reference in lifecycle snapshot')
    seen=set()
    for row in collections[LIFECYCLE_JOURNAL]:
        nonce=row.get('nonce')
        if (set(row)!=fields or row.get('environment')!='staging' or row.get('authority')!='current-native-admin-password'
                or not isinstance(nonce,str) or not re.fullmatch('[a-f0-9]{32}',nonce)
                or row.get('_id')!='staging:native-stepup:'+nonce or nonce in seen):
            raise BackupError('Invalid native lifecycle journal record')
        seen.add(nonce)
        actor,subject=valid_subject(row.get('actor')),valid_subject(row.get('subject'))
        action=row.get('action')
        if (actor==subject or actor not in accounts or subject not in accounts or not isinstance(action,str) or action not in LIFECYCLE_TRANSITIONS
                or not isinstance(row.get('from_state'),str) or not isinstance(row.get('to_state'),str)
                or (row.get('from_state'),row.get('to_state')) not in LIFECYCLE_TRANSITIONS[action]):
            raise BackupError('Invalid native lifecycle journal transition')
        for field in ('actor_credential_version','actor_session_version','expected_credential_version','expected_session_version'):
            if integer(row.get(field))<1: raise BackupError('Invalid native lifecycle journal version')
        ejson_date(row.get('executed_at'))
        if action=='native-retire':
            target=accounts[subject]
            if (target.get('state')!='admin-retired' or target.get('credentials_disabled') is not True
                    or integer(target.get('credential_version'))<=integer(row.get('expected_credential_version'))
                    or integer(target.get('session_version'))<=integer(row.get('expected_session_version'))):
                raise BackupError('Retirement journal and account tombstone disagree')


def valid_subject(value):
    try: parsed=uuid.UUID(value)
    except (ValueError,TypeError,AttributeError): raise BackupError('Invalid subject') from None
    if parsed.version!=4 or str(parsed)!=value: raise BackupError('Invalid subject')
    return value


def ejson_date(value):
    if not isinstance(value,dict) or set(value)!={'$date'}: raise BackupError('Invalid snapshot timestamp')
    millis=integer(value['$date'])
    if millis>253402300799999: raise BackupError('Invalid snapshot timestamp')
    return millis


def encrypt_snapshot(value,key):
    validate_snapshot(value)
    raw=json.dumps(value,separators=(',',':')).encode()
    if len(raw)>MAX_BYTES:raise BackupError('Snapshot exceeds bounded pilot size')
    try:return Fernet(key).encrypt(raw)
    except (ValueError,TypeError):raise BackupError('Invalid independent backup key') from None


def decrypt_snapshot(ciphertext,key):
    if not isinstance(ciphertext,bytes) or len(ciphertext)>2*MAX_BYTES:
        raise BackupError('Invalid bounded encrypted snapshot')
    try:
        raw=Fernet(key).decrypt(ciphertext)
        if len(raw)>MAX_BYTES:raise ValueError('oversize')
        value=json.loads(raw)
        validate_snapshot(value)
        return value
    except (InvalidToken,ValueError,TypeError):
        raise BackupError('Staging snapshot authentication failed') from None


def integer(value):
    if isinstance(value,dict) and len(value)==1 and next(iter(value)) in {'$numberInt','$numberLong'}:
        value=next(iter(value.values()))
        if not isinstance(value,str) or not value.isdecimal() or len(value)>19:
            raise BackupError('Invalid snapshot version')
        value=int(value)
    if type(value) is not int or value<0 or value>=2**63-1:
        raise BackupError('Invalid snapshot version')
    return value


def quarantine_restore(value, *, require_lifecycle=False):
    """Restoration never revives a session, password or recovery proof.

    UUID/product bindings survive; accounts require a separate ownership review
    and new credentials before any later reactivation.
    """
    validate_snapshot(value)
    if require_lifecycle and value['schema']!=3:
        raise BackupError('Lifecycle-enabled restore requires a journal-bearing snapshot')
    restored=copy.deepcopy(value)
    restored['collections']['sessions']=[]
    restored['collections']['staging_cka_tokens']=[]
    for row in restored['collections']['pending_accounts']:
        # Retirement is terminal, including after a quarantine restore. Keep
        # the alias and immutable subject reserved; never turn a tombstone
        # into a recoverable account. Every other state remains quarantined.
        if row.get('state') != 'admin-retired':
            row['state']='restore-review'
        row['credentials_disabled']=True
        # Restored accounts must not recover platform privileges implicitly.
        row['role']='user'
        for field in ('credential_hash','password_hash','recovery_digest'):
            row.pop(field,None)
        for field in ('session_version','credential_version'):
            row[field]={'$numberLong':str(integer(row.get(field,0))+1)}
    return restored


def export_script(root_password, *, include_lifecycle=False):
    return _snapshot_export_script('identity_root', root_password, include_lifecycle=include_lifecycle)


def atlas_export_script(username, password, *, include_lifecycle=False):
    """Build a bounded export for a dedicated Atlas backup principal.

    Only send the returned script over an isolated process's standard input.
    Never put its credentials in a URI, argv, environment, logs or artifacts.
    """
    _validate_atlas_operator(username,password)
    return _snapshot_export_script(username,password, include_lifecycle=include_lifecycle, atlas_role=True)


def _validate_atlas_operator(username,password):
    if (not isinstance(username,str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{2,63}',username)
            or username == 'identity_root' or not isinstance(password,str)
            or not 16 <= len(password) <= 256 or any(ord(c) < 32 for c in password)):
        raise BackupError('Invalid Atlas operator credential')


def _atlas_v3_privilege_guard(user_variable, *, restore=False):
    """Fixed exact Atlas v3 privilege preflight, executed after authentication.

    No wildcard, broad or inherited extra privileges. Local root rehearsal and
    schema 2 retain their existing paths. The actual connection, not the role
    payload or username supplied by the caller, must match.
    """
    role='shadowops_identity_staging_restore_v3' if restore else 'shadowops_identity_staging_backup_v3'
    writes=ADMIN_COLLECTIONS | {LIFECYCLE_JOURNAL,'pending_accounts'} if restore else set()
    expected=sorted(collection+':'+action for collection in LIFECYCLE_COLLECTIONS
                    for action in (('find','insert') if collection in writes else ('find',)))
    return 'const expectedRole='+json.dumps(role)+';\nconst expectedPrivileges='+json.dumps(expected)+';\nconst expectedUser='+user_variable+';\n'+'''
const status=db.getSiblingDB('admin').runCommand({connectionStatus:1,showPrivileges:true});
const info=status.authInfo;
function privilegeDenied(){throw new Error('Atlas v3 privilege preflight denied');}
if(status.ok!==1 || !info || !Array.isArray(info.authenticatedUsers) || info.authenticatedUsers.length!==1
  || info.authenticatedUsers[0].user!==expectedUser || info.authenticatedUsers[0].db!=='admin'
  || !Array.isArray(info.authenticatedUserRoles) || info.authenticatedUserRoles.length!==1
  || info.authenticatedUserRoles[0].role!==expectedRole || info.authenticatedUserRoles[0].db!=='admin'
  || !Array.isArray(info.authenticatedUserPrivileges)) privilegeDenied();
const seen=new Set();
for(const p of info.authenticatedUserPrivileges){
 if(!p.resource || Object.keys(p.resource).sort().join(',')!=='collection,db'
   || p.resource.db!=='shadowops_identity_staging' || !Array.isArray(p.actions)) privilegeDenied();
 for(const action of p.actions){
  const key=p.resource.collection+':'+action;
  if(!expectedPrivileges.includes(key)) privilegeDenied();
  seen.add(key);
 }
}
if(seen.size!==expectedPrivileges.length || !expectedPrivileges.every(key=>seen.has(key))) privilegeDenied();
'''


def _snapshot_export_script(username,password, *, include_lifecycle=False, atlas_role=False):
    names=sorted(LIFECYCLE_COLLECTIONS if include_lifecycle else COLLECTIONS)
    schema=3 if include_lifecycle else 2
    role_guard=_atlas_v3_privilege_guard('backupUser') if atlas_role and include_lifecycle else ''
    return 'const backupUser='+json.dumps(username)+';\nconst backupPassword='+json.dumps(password)+';\nconst snapshotNames='+json.dumps(names)+';\nconst snapshotSchema='+str(schema)+';\n'+'''
const admin=db.getSiblingDB('admin');
const auth=admin.auth(backupUser,backupPassword);
if (!(auth === true || auth === 1 || auth.ok === 1)) throw new Error('backup authentication denied');
'''+role_guard+'''const session=db.getMongo().startSession();
session.startTransaction({readConcern:{level:'snapshot'}});
try {
 const stage=session.getDatabase('shadowops_identity_staging');
 const collections={};
 for (const name of snapshotNames) {
  const rows=stage.getCollection(name).find({}).limit(10001).toArray();
  if (rows.length>10000) throw new Error('pilot snapshot bound exceeded');
  collections[name]=EJSON.serialize(rows,{relaxed:false});
 }
 session.commitTransaction();
 print(JSON.stringify({schema:snapshotSchema,environment:'staging',database:'shadowops_identity_staging',collections}));
} catch (error) { try { session.abortTransaction(); } catch (_) {} throw error; }
finally { session.endSession(); }
'''


def restore_script(root_password,value, *, require_lifecycle=False):
    return _quarantine_restore_script('identity_root',root_password,value,require_lifecycle=require_lifecycle)


def atlas_restore_script(username,password,value, *, require_lifecycle=False):
    """Restore to an empty Atlas staging database using a dedicated operator."""
    _validate_atlas_operator(username,password)
    return _quarantine_restore_script(username,password,value,require_lifecycle=require_lifecycle,atlas_role=True)


def _quarantine_restore_script(username,password,value, *, require_lifecycle=False, atlas_role=False):
    # Only a quarantine plan is sent to Mongo; live credentials never reappear.
    restored=quarantine_restore(value,require_lifecycle=require_lifecycle)
    names=sorted(LIFECYCLE_COLLECTIONS if restored['schema']==3 else COLLECTIONS)
    audit_names=sorted((ADMIN_COLLECTIONS | {LIFECYCLE_JOURNAL}) if restored['schema']==3 else ADMIN_COLLECTIONS)
    role_guard=_atlas_v3_privilege_guard('restoreUser',restore=True) if atlas_role and restored['schema']==3 else ''
    return 'const restoreUser='+json.dumps(username)+';\nconst restorePassword='+json.dumps(password)+';\nconst snapshot='+json.dumps(restored)+';\nconst snapshotNames='+json.dumps(names)+';\nconst auditNames='+json.dumps(audit_names)+';\n'+'''
const auth=db.getSiblingDB('admin').auth(restoreUser,restorePassword);
if (!(auth === true || auth === 1 || auth.ok === 1)) throw new Error('restore authentication denied');
'''+role_guard+'''const session=db.getMongo().startSession();
try {
 session.withTransaction(()=>{
  const stage=session.getDatabase('shadowops_identity_staging');
  for (const name of snapshotNames) {
   if (stage.getCollection(name).findOne({}) !== null) throw new Error('restore refuses nonempty destination');
  }
  const rows=EJSON.deserialize(snapshot.collections.pending_accounts,{relaxed:false});
  if (rows.length) stage.getCollection('pending_accounts').insertMany(rows);
  for (const name of auditNames) {
   const saved=EJSON.deserialize(snapshot.collections[name] || [],{relaxed:false});
   if (saved.length) stage.getCollection(name).insertMany(saved);
  }
 },{readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});
 print('IDENTITY_STAGING_QUARANTINE_RESTORE_OK');
} finally { session.endSession(); }
'''
