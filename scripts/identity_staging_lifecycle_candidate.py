#!/usr/bin/env python3
"""Owner-dispatched, versioned candidate evidence only. Never activate Identity."""
import datetime as dt
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import staging_dispatch as dispatch
from identity_staging_release import canary_source_digests, installed_source_guard
from oci_control_plane import config_from_env, verified_run_command_host, DEFAULT_REGION

WRAPPER='/usr/local/sbin/shadowops-identity-atlas-backup-v3'
PREPARE_WRAPPER='/usr/local/sbin/shadowops-identity-atlas-lifecycle-prepare'
SOURCES={
    'host/identity-atlas-staging-backup-v3.py':(WRAPPER,'755'),
    'host/identity-atlas-staging-lifecycle-prepare.py':(PREPARE_WRAPPER,'755'),
    **{'scripts/'+name+'.py':('/usr/local/lib/shadowops/'+name+'.py','644') for name in (
        'identity_staging_atlas_backup_v3','identity_staging_atlas_backup',
        'identity_staging_backup','identity_staging_atlas_restore','identity_staging_atlas_lock',
        'identity_staging_lifecycle_candidate_bundle','identity_staging_lifecycle_host_candidate')},
}
OPERATIONS={'verify':('verify',),'refresh':('refresh',),'prepare':('prepare',)}
MARKERS={'refresh':'REFRESHED','verify':'VERIFIED'}
TERMINAL={'SUCCEEDED','FAILED','TIMED_OUT','CANCELED'}
CONFIRM='COLLECT_STAGING_LIFECYCLE_V3_EVIDENCE'


class Blocked(ValueError): pass


def require(condition):
    if not condition: raise Blocked('candidate-evidence-blocked')


def admitted(env, *, now=None, call=dispatch.gh):
    dispatch.check_context(env,'workflow_dispatch')
    request,issue,infra,reader,mode=(env.get(key,'') for key in
        ('REQUEST_ID','DISPATCH_ISSUE','INFRA_SHA','READER_SHA','MODE'))
    require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue))
    require(infra==env['GITHUB_SHA'] and dispatch.SHA.fullmatch(reader) and mode in OPERATIONS)
    require(env.get('CONFIRM')==CONFIRM and env.get('CANDIDATE_ENABLED')=='true')
    require(env.get('GITHUB_ACTOR')=='github-actions[bot]' and
            env.get('GITHUB_TRIGGERING_ACTOR')=='github-actions[bot]')
    prefix=f'repos/{dispatch.REPO}'
    current=call(f'{prefix}/issues/{issue}')
    comment=call(f'{prefix}/issues/comments/{request}')
    require(current['state']=='open' and 'pull_request' not in current
            and str(current['number'])==issue and dispatch.owner(current['user'])
            and current['author_association']=='OWNER')
    require(comment['id']==int(request) and dispatch.owner(comment['user'])
            and comment['author_association']=='OWNER'
            and comment['issue_url']==f'https://api.github.com/{prefix}/issues/{issue}'
            and comment['created_at']==comment['updated_at'])
    require(comment['body']==f'/shadowops staging identity-lifecycle-v3-{mode} {infra} {reader}')
    created=dt.datetime.fromisoformat(comment['created_at'].replace('Z','+00:00'))
    require(dt.timedelta(0)<=(now or dt.datetime.now(dt.timezone.utc))-created<=dt.timedelta(hours=2))
    require(call(f'{prefix}/git/ref/heads/main')['object']['sha']==infra)
    return request,infra,reader,mode


def source_admission(reader,infra,root=None):
    """Allow unrelated main advances, never changed or unreviewed reader bytes."""
    require(dispatch.SHA.fullmatch(reader) and dispatch.SHA.fullmatch(infra))
    root=Path(root) if root is not None else Path(__file__).resolve().parents[1]
    def git(*args):
        return subprocess.run(['git','-C',str(root),*args],capture_output=True,timeout=30,check=True)
    require(git('rev-parse','HEAD').stdout.decode().strip()==infra)
    git('merge-base','--is-ancestor',reader,infra)
    git('diff','--quiet',reader,infra,'--',*SOURCES)
    git('diff','--quiet',infra,'--',*SOURCES)
    for path in SOURCES:
        require(git('show',reader+':'+path).stdout==(root/path).read_bytes())
    return canary_source_digests(root,sources=SOURCES)


def command(mode,hashes):
    require(mode in OPERATIONS)
    wrapper=PREPARE_WRAPPER if mode=='prepare' else WRAPPER
    return installed_source_guard(SOURCES,hashes)+''.join(
        'sudo --non-interactive '+wrapper+' '+operation+'\n' for operation in OPERATIONS[mode])


def exact_receipt(state,content,reader,mode):
    code=getattr(content,'exit_code',None)
    require(state=='SUCCEEDED' and type(code) is int and code==0
            and mode in OPERATIONS and dispatch.SHA.fullmatch(reader))
    output=str(getattr(content,'text','') or '').strip().splitlines()
    require(len(output)==len(OPERATIONS[mode]))
    if mode=='prepare':
        match=re.fullmatch('IDENTITY_LIFECYCLE_CANDIDATE_PREPARED reader_sha='+reader+
                           ' source_sha=([a-f0-9]{40}) digest=(sha256:[a-f0-9]{64})',output[0])
        require(match is not None)
        return {'source_sha':match.group(1),'digest':match.group(2)}
    digest=None
    for operation,line in zip(OPERATIONS[mode],output):
        match=re.fullmatch('IDENTITY_ATLAS_LIFECYCLE_V3_'+MARKERS[operation]+
                           ' reader_sha='+reader+' backup_sha256=([a-f0-9]{64})',line)
        require(match is not None)
        require(digest is None or digest==match.group(1))
        digest=match.group(1)
    return digest


def run_once(sdk,config,request,reader,mode,hashes,*,pause=time.sleep,clock=time.monotonic):
    script=command(mode,hashes)
    require(dispatch.NUMBER.fullmatch(request) and config['region']==DEFAULT_REGION)
    compartment,instance=verified_run_command_host(sdk,config)
    models=sdk.compute_instance_agent.models
    details=models.CreateInstanceAgentCommandDetails(
        compartment_id=compartment,execution_time_out_in_seconds=1000,
        target=models.InstanceAgentCommandTarget(instance_id=instance),
        content=models.InstanceAgentCommandContent(
            source=models.InstanceAgentCommandSourceViaTextDetails(text=script),
            output=models.InstanceAgentCommandOutputViaTextDetails(output_type='TEXT')),
        display_name='identity-staging-lifecycle-v3-'+mode+'-'+request)
    client=sdk.compute_instance_agent.ComputeInstanceAgentClient(config)
    created=client.create_instance_agent_command(create_instance_agent_command_details=details,
                retry_strategy=sdk.retry.NoneRetryStrategy()).data
    require(bool(getattr(created,'id',None)))
    deadline=clock()+1140
    while clock()<deadline:
        execution=client.get_instance_agent_command_execution(instance_agent_command_id=created.id,instance_id=instance).data
        state=str(getattr(execution,'lifecycle_state','')).upper()
        if state in TERMINAL:
            return exact_receipt(state,getattr(execution,'content',None),reader,mode)
        pause(5)
    raise Blocked('candidate-command-timeout-inspect-before-retry')


def operate(env, *, admit=admitted, sources=source_admission, run=run_once, sdk=None):
    request,infra,reader,mode=admit(env)
    hashes=sources(reader,infra)
    if sdk is None: import oci as sdk
    config=config_from_env(sdk,env)
    digest=run(sdk,config,request,reader,mode,hashes)
    if mode=='prepare':
        require(isinstance(digest,dict) and set(digest)=={'source_sha','digest'}
                and dispatch.SHA.fullmatch(digest['source_sha']) and dispatch.DIGEST.fullmatch(digest['digest']))
        return ('STAGING_DISPATCH_LIFECYCLE_CANDIDATE_PREPARED request_id='+request+
                ' infra_sha='+infra+' reader_sha='+reader+' source_sha='+digest['source_sha']+' digest='+digest['digest'])
    require(isinstance(digest,str) and re.fullmatch('[a-f0-9]{64}',digest))
    return ('STAGING_DISPATCH_LIFECYCLE_V3_VERIFIED request_id='+request+
            ' infra_sha='+infra+' reader_sha='+reader+' mode='+mode+' backup_sha256='+digest)


def main():
    try:
        print(operate(os.environ)); return 0
    except Exception:
        print('LIFECYCLE_V3_WORKFLOW_BLOCKED: admission or evidence unverified; inspect before retry',file=sys.stderr)
        return 1


if __name__=='__main__': raise SystemExit(main())
