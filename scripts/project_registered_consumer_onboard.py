#!/usr/bin/env python3
"""Owner-controlled registered staging consumer pilot: custody CAS + config-only activation.

No provider credentials, raw OCI output, user data or proof may enter public logs.
The root wrapper checks the installed reader and exact running image again.
"""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import subprocess
import time

import staging_dispatch as dispatch
from identity_staging_registered_reader_policy import REGISTERED_SOURCES, ROOT_ONLY_SOURCES
from identity_staging_lifecycle_candidate import source_admission, run_once as v3_run_once, exact_receipt as v3_exact_receipt
from identity_staging_atlas_backup_v3 import INSTALLED_READERS
from oci_control_plane import config_from_env, verified_run_command_host, DEFAULT_REGION
from chronicles_api_provision import resolve_vault
from project_registered_custody import observe, reconcile

ROOT=Path(__file__).resolve().parents[1]
PROJECT='tactics-of-matthias'
WRAPPER='/usr/local/sbin/shadowops-identity-registered-upgrade'
SOURCE='host/identity-staging-registered-upgrade.py'
CONFIRM='RECONCILE_REGISTERED_STAGING_CONSUMER'
MODES=('inspect','reconcile')
TERMINAL={'SUCCEEDED','FAILED','TIMED_OUT','CANCELED','EXPIRED'}

class Blocked(ValueError): pass

def require(condition,reason='admission-blocked'):
    if not condition: raise Blocked(reason)

def phase(reason,operation):
    try:return operation()
    except Blocked:raise
    except Exception:raise Blocked(reason) from None

def admitted(env,*,now=None,call=dispatch.gh,public=dispatch.identity_release):
    dispatch.check_context(env,'workflow_dispatch')
    request,issue,infra,reader,source,digest,mode,project=(env.get(key,'') for key in
        ('REQUEST_ID','DISPATCH_ISSUE','INFRA_SHA','READER_SHA','IDENTITY_SHA','IDENTITY_DIGEST','MODE','PROJECT'))
    require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue)
        and infra==env['GITHUB_SHA'] and dispatch.SHA.fullmatch(reader) and dispatch.SHA.fullmatch(source)
        and dispatch.DIGEST.fullmatch(digest) and mode in MODES and project==PROJECT
        and env.get('CONFIRM')==CONFIRM and env.get('GITHUB_ACTOR')=='github-actions[bot]'
        and env.get('GITHUB_TRIGGERING_ACTOR')=='github-actions[bot]')
    prefix=f'repos/{dispatch.REPO}'
    current=call(f'{prefix}/issues/{issue}'); comment=call(f'{prefix}/issues/comments/{request}')
    require(current['state']=='open' and 'pull_request' not in current and str(current['number'])==issue
        and dispatch.owner(current['user']) and current['author_association']=='OWNER')
    require(comment['id']==int(request) and dispatch.owner(comment['user']) and comment['author_association']=='OWNER'
        and comment['issue_url']==f'https://api.github.com/{prefix}/issues/{issue}'
        and comment['created_at']==comment['updated_at']
        and comment['body']==f'/shadowops staging identity-consumer-{mode} {project} {infra} {reader} {source} {digest}')
    created=dt.datetime.fromisoformat(comment['created_at'].replace('Z','+00:00'))
    require(dt.timedelta(0)<=(now or dt.datetime.now(dt.timezone.utc))-created<=dt.timedelta(hours=2))
    require(call(f'{prefix}/git/ref/heads/main')['object']['sha']==infra,'infra-superseded')
    require(public()=={'service':'shadowops-identity','environment':'staging','source_sha':source},'identity-source-changed')
    return request,infra,reader,source,digest,mode

def command(mode,infra,source,digest,wrapper_sha):
    require(mode in ('inspect-consumer','activate-consumer') and dispatch.SHA.fullmatch(infra)
        and dispatch.SHA.fullmatch(source) and dispatch.DIGEST.fullmatch(digest)
        and re.fullmatch('[a-f0-9]{64}',wrapper_sha))
    return ('set -eu\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n'
        +f'test -f {WRAPPER} && test ! -L {WRAPPER} && test "$(stat -c %u:%a {WRAPPER})" = 0:755 || exit 1\n'
        +f"printf '%s  %s\\n' {wrapper_sha} {WRAPPER} | sha256sum --check --status\n"
        +f'sudo --non-interactive {WRAPPER} {mode} {PROJECT} {infra} {source} {digest}\n')

def receipt(state,content,mode,infra,reader,source,digest):
    output=str(getattr(content,'text','') or '').strip()
    count=len(REGISTERED_SOURCES)+len(ROOT_ONLY_SOURCES)
    if reader is None:
        # Discovery is read-only. The caller must independently verify the
        # returned reader's Git ancestry and exact source bytes before writes.
        require(mode=='inspect-consumer','reader-discovery-inspect-only')
        pattern=(rf'REGISTERED_CONSUMER_HOST_OK mode=inspect-consumer project={PROJECT} infra_sha={infra}'
                 rf' reader_sha=([a-f0-9]{{40}}) files={count} source_sha={source} digest={digest}'
                 r' custody=(absent|present) active=(false|true)')
        match=re.fullmatch(pattern,output)
        if state=='SUCCEEDED' and type(getattr(content,'exit_code',None)) is int and content.exit_code==0 and match:
            actual,present,active=match.groups()
            require(present=='present' or active=='false','host-receipt-unverified-inspect')
            return {'reader_sha':actual,'present':present=='present','active':active=='true'}
    prefix=(f'REGISTERED_CONSUMER_HOST_OK mode={mode} project={PROJECT} infra_sha={infra}'
            f' reader_sha={reader} files={count} source_sha={source} digest={digest}')
    for present in (False,True):
        for active in (False,True):
            if active and not present:continue
            expected=prefix+' custody='+('present' if present else 'absent')+' active='+str(active).lower()
            if state=='SUCCEEDED' and type(getattr(content,'exit_code',None)) is int and content.exit_code==0 and output==expected:
                require(mode!='activate-consumer' or (present and active),'activation-unverified-inspect')
                return {'present':present,'active':active}
    allowed={'consumer-reader-receipt-unverified','consumer-custody-absent','consumer-activation-unverified-inspect',
             'reader-or-main-changed','reader-checkout-changed','source-or-reader-compatibility-blocked',
             'lock-busy','candidate-failed-rollback-verified','rollback-unverified-stop','restore-evidence-invalid',
             'pending-transition','unverified-host-state'}
    marker='REGISTERED_CONSUMER_HOST_BLOCKED reason='
    for line in output.splitlines():
        if line.startswith(marker) and line[len(marker):] in allowed:raise Blocked('host-'+line[len(marker):])
    raise Blocked('host-receipt-unverified-inspect')

def run_once(sdk,config,request,host,mode,infra,reader,source,digest,wrapper_sha,*,pause=time.sleep,clock=time.monotonic):
    script=command(mode,infra,source,digest,wrapper_sha)
    require(config.get('region')==DEFAULT_REGION and dispatch.NUMBER.fullmatch(request))
    require(verified_run_command_host(sdk,config)==host,'host-binding-changed')
    compartment,instance=host;models=sdk.compute_instance_agent.models
    details=models.CreateInstanceAgentCommandDetails(compartment_id=compartment,
        execution_time_out_in_seconds=1500 if mode=='activate-consumer' else 240,
        target=models.InstanceAgentCommandTarget(instance_id=instance),
        content=models.InstanceAgentCommandContent(source=models.InstanceAgentCommandSourceViaTextDetails(text=script),
            output=models.InstanceAgentCommandOutputViaTextDetails(output_type='TEXT')),
        display_name=f'identity-staging-{mode}-{request}')
    client=sdk.compute_instance_agent.ComputeInstanceAgentClient(config)
    result=phase('oci-command-submission-unverified-inspect',lambda:client.create_instance_agent_command(
        create_instance_agent_command_details=details,retry_strategy=sdk.retry.NoneRetryStrategy()).data)
    require(bool(getattr(result,'id',None)),'oci-command-submission-unverified-inspect')
    deadline=clock()+(1620 if mode=='activate-consumer' else 360)
    while clock()<deadline:
        execution=phase('oci-command-observation-unverified-inspect',lambda:client.get_instance_agent_command_execution(
            instance_agent_command_id=result.id,instance_id=instance).data)
        state=str(getattr(execution,'lifecycle_state','')).upper()
        if state in TERMINAL:return receipt(state,getattr(execution,'content',None),mode,infra,reader,source,digest)
        pause(5)
    raise Blocked('oci-command-timeout-inspect-before-retry')

def state(value):
    require(isinstance(value,dict) and set(value)=={'present','active'}
        and type(value['present']) is bool and type(value['active']) is bool
        and (not value['active'] or value['present']),'host-receipt-invalid')
    return value

def custody_state(value):
    require(isinstance(value,dict) and value.get('project')==PROJECT and value.get('status') in ('present','absent')
        and type(value.get('version')) is int and value['version']>0 and value.get('activation')=='not-verified'
        and type(value.get('changed')) is bool,'custody-receipt-invalid')
    return value

def backup_reader_compatible(backup_reader,infra,root=ROOT):
    """The active v3 backup keeps its original reader binding after a
    compatible root-policy update. Admit only identical backup-reader bytes;
    never rewrite a private backup config or fall back to schema 2."""
    require(dispatch.SHA.fullmatch(backup_reader) and dispatch.SHA.fullmatch(infra),'v3-reader-binding')
    def git(*args):
        return subprocess.run(['git','-C',str(root),*args],capture_output=True,timeout=30,check=True).stdout
    require(git('rev-parse','HEAD').decode().strip()==infra,'v3-reader-binding')
    git('merge-base','--is-ancestor',backup_reader,infra)
    files=tuple(sorted(INSTALLED_READERS))
    git('diff','--quiet',backup_reader,infra,'--',*files)
    git('diff','--quiet',infra,'--',*files)
    return True


def verify_v3(sdk,config,request,reader,mode,hashes,*,infra,root=ROOT,run=v3_run_once,compatible=backup_reader_compatible):
    require(mode=='verify','v3-mode-invalid')
    def validate(state,content,expected,selected):
        # Installed root command validates its private config, the actual
        # reader fingerprint, current schema3 bytes and matching rehearsal.
        # Accept a different historical SHA only with independent byte proof.
        raw=str(getattr(content,'text','') or '').strip()
        match=re.fullmatch(r'IDENTITY_ATLAS_LIFECYCLE_V3_VERIFIED reader_sha=([a-f0-9]{40}) backup_sha256=([a-f0-9]{64})',raw)
        if match is None:
            return v3_exact_receipt(state,content,expected,selected)
        bound=match.group(1)
        value=v3_exact_receipt(state,content,bound,selected)
        require(compatible(bound,infra,root=root) is True,'v3-reader-binding')
        return value
    return run(sdk,config,request,reader,mode,hashes,validate_receipt=validate)


def operate(env,*,sdk=None,root=ROOT,admit=admitted,sources=source_admission,host_find=verified_run_command_host,
            vault_find=resolve_vault,inspect=observe,write=reconcile,run=run_once,restore=verify_v3):
    request,infra,reader,source,digest,mode=phase('owner-admission',lambda:admit(env))
    def fence():
        require(phase('owner-source-recheck',lambda:admit(env))==(request,infra,reader,source,digest,mode),'owner-source-recheck')
    hashes=phase('reader-source-admission',lambda:sources(reader,infra,root=root))
    wrapper_sha=hashlib.sha256((root/SOURCE).read_bytes()).hexdigest()
    if sdk is None:import oci as sdk
    config=phase('oci-config',lambda:config_from_env(sdk,env))
    require(config.get('region')==DEFAULT_REGION)
    host=phase('host-admission',lambda:host_find(sdk,config))
    compartment,_=host
    vault,_,scope=phase('vault-binding',lambda:vault_find(sdk,config,compartment))
    require(scope==compartment,'vault-binding')
    def probe(verb='inspect-consumer'):
        fence()
        value=state(phase('host-operation-unverified-inspect',lambda:run(sdk,config,request,host,verb,infra,reader,source,digest,wrapper_sha)))
        fence()
        return value
    def read():
        result=custody_state(phase('custody-read',lambda:inspect(sdk,config,vault,compartment,PROJECT,root=root)))
        require(result['changed'] is False,'custody-read-invalid')
        return result
    first=probe(); prior=read()
    require(first['present']==(prior['status']=='present'),'custody-host-diverged')
    changed=False
    if mode=='reconcile':
        # Prove fresh schema-3 backup/restore before the only possible Vault CAS.
        fence()
        backup=phase('v3-restore-unverified',lambda:restore(sdk,config,request,reader,'verify',hashes,infra=infra,root=root))
        require(isinstance(backup,str) and re.fullmatch('[a-f0-9]{64}',backup),'v3-restore-unverified')
        fence()
        def compatible():
            return probe()==first
        result=custody_state(phase('custody-cas-unverified-inspect',lambda:write(sdk,config,vault,compartment,PROJECT,root=root,readers_compatible=compatible)))
        require(result['status']=='present' and result['version']>=prior['version'],'custody-cas-unverified-inspect')
        changed=result['changed']
        require(read()['version']==result['version'],'custody-version-changed')
        ready=probe()
        require(ready['present'] is True,'custody-host-diverged')
        first=probe('activate-consumer')
        require(first=={'present':True,'active':True},'activation-unverified-inspect')
    fence()
    return {'request_id':request,'infra_sha':infra,'reader_sha':reader,'project':PROJECT,
            'source_sha':source,'digest':digest,'mode':mode,'custody':'present' if first['present'] else 'absent',
            'active':first['active'],'custody_changed':changed,'authenticated_gameplay':'not-verified',
            'publication_authorized':False}

def main():
    try:print('REGISTERED_CONSUMER_ONBOARD_OK '+json.dumps(operate(os.environ),sort_keys=True));return 0
    except Blocked as exc:print('REGISTERED_CONSUMER_ONBOARD_BLOCKED reason='+str(exc),file=sys.stderr)
    except Exception:print('REGISTERED_CONSUMER_ONBOARD_BLOCKED reason=unverified',file=sys.stderr)
    return 1

if __name__=='__main__':raise SystemExit(main())
