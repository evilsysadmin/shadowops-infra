#!/usr/bin/env python3
"""Owner-dispatched fixed staging lifecycle evidence and cutover."""
import datetime as dt
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import staging_dispatch as dispatch
from identity_staging_release import canary_source_digests
from oci_control_plane import config_from_env, verified_run_command_host, DEFAULT_REGION

WRAPPER='/usr/local/sbin/shadowops-identity-atlas-backup-v3'
PREPARE_WRAPPER='/usr/local/sbin/shadowops-identity-atlas-lifecycle-prepare'
ACTIVATE_WRAPPER='/usr/local/sbin/shadowops-identity-lifecycle-activate'
ACTIVATION_MODES={'stage-writer','scope','enable'}
SOURCES={
    'host/identity-atlas-staging-backup-v3.py':(WRAPPER,'755'),
    'host/identity-atlas-staging-lifecycle-prepare.py':(PREPARE_WRAPPER,'755'),
    'host/identity-atlas-staging-lifecycle-activate.py':(ACTIVATE_WRAPPER,'755'),
    **{'scripts/'+name+'.py':('/usr/local/lib/shadowops/'+name+'.py','644') for name in (
        'identity_staging_atlas_backup_v3','identity_staging_atlas_backup',
        'identity_staging_backup','identity_staging_atlas_restore','identity_staging_atlas_lock',
        'identity_staging_lifecycle_candidate_bundle','identity_staging_lifecycle_host_candidate',
        'identity_staging_lifecycle_activation','identity_staging_lifecycle_writer_bundle')},
}
OPERATIONS={'verify':('verify',),'refresh':('refresh',),'prepare':('prepare',),**{mode:(mode,) for mode in ACTIVATION_MODES}}
MARKERS={'refresh':'REFRESHED','verify':'VERIFIED'}
TERMINAL={'SUCCEEDED','FAILED','TIMED_OUT','CANCELED','EXPIRED'}
MAX_TEXT_BYTES=4096  # OCI Run Command direct text transport limit.
CONFIRM='COLLECT_STAGING_LIFECYCLE_V3_EVIDENCE'


class Blocked(ValueError): pass


class StageBlocked(Blocked):
    # Only literal categories from this module; never raw provider messages.
    pass


def phase(name, call):
    try:
        return call()
    except StageBlocked:
        raise
    except Exception:
        raise StageBlocked(name) from None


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
    # The root operator verifies signed installed policy, but the dispatcher
    # additionally fences drift in the common host policy and catalog.
    if reader!=infra:
        from identity_staging_registered_reader_policy import REGISTERED_SOURCES, ROOT_ONLY_SOURCES
        dependencies=tuple(row[0] for row in REGISTERED_SOURCES+ROOT_ONLY_SOURCES)+(
            'host/identity-atlas-staging-backup-v3.service','host/identity-atlas-staging-backup-v3.timer',
            'scripts/radar_atlas_connectivity.py','scripts/identity_staging_atlas_activation.py',
            'scripts/identity_staging_atlas_release_pair.py','scripts/identity_staging_atlas_transition.py',
            'scripts/radar_atlas_release_pair.py','scripts/radar_atlas_activation.py')
        git('diff','--quiet',reader,infra,'--',*dependencies)
        git('diff','--quiet',infra,'--',*dependencies)
    for path in SOURCES:
        require(git('show',reader+':'+path).stdout==(root/path).read_bytes())
    return canary_source_digests(root,sources=SOURCES)


def command(mode,hashes):
    require(mode in OPERATIONS)
    require(isinstance(hashes,dict) and set(hashes)==set(SOURCES)
            and all(isinstance(v,str) and re.fullmatch(r'[a-f0-9]{64}',v) for v in hashes.values()))
    # OCI plain-text scripts are limited to 4 KiB. Factor repeated checks
    # without removing a single path, uid, mode or hash admission check.
    script="""set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
check_dir(){ test -d "$1" && test ! -L "$1" && test "$(stat -c %u:%a "$1")" = 0:755; }
check_file(){ test -f "$1" && test ! -L "$1" && test "$(stat -c %u:%a "$1")" = "$2" && printf '%s  %s\n' "$3" "$1" | sha256sum --check --status; }
blocked(){ printf '%s\n' LIFECYCLE_V3_HOST_SOURCE_GUARD_BLOCKED >&2; exit 1; }
"""
    for directory in ('/usr/local','/usr/local/sbin','/usr/local/lib','/usr/local/lib/shadowops'):
        script+='check_dir '+directory+' || blocked\n'
    for source,(target,bits) in SOURCES.items():
        require(re.fullmatch(r'/usr/local/(?:sbin|lib/shadowops)/[a-zA-Z0-9_.-]+',target)
                and bits in {'644','755'})
        script+='check_file '+target+' 0:'+bits+' '+hashes[source]+' || blocked\n'
    wrapper=ACTIVATE_WRAPPER if mode in ACTIVATION_MODES else PREPARE_WRAPPER if mode=='prepare' else WRAPPER
    script+=''.join('sudo --non-interactive '+wrapper+' '+operation+'\n' for operation in OPERATIONS[mode])
    require(len(script.encode('ascii'))<=MAX_TEXT_BYTES)
    return script


def exact_receipt(state,content,reader,mode):
    code=getattr(content,'exit_code',None)
    output=str(getattr(content,'text','') or '').strip().splitlines()
    # Only exact fixed markers may be surfaced by the remote process.
    if state=='FAILED' and type(code) is int and code!=0:
        known={'LIFECYCLE_V3_HOST_SOURCE_GUARD_BLOCKED':'host-source-guard',
               'IDENTITY_LIFECYCLE_CANDIDATE_PREPARE_BLOCKED':'host-prepare',
               'IDENTITY_ATLAS_LIFECYCLE_V3_BLOCKED':'host-backup'}
        for line in output:
            if line in known:
                raise StageBlocked(known[line])
            match=re.fullmatch(r'IDENTITY_LIFECYCLE_ACTIVATION_BLOCKED phase=(admission|locked|stage-writer|scope|enable)',line)
            if match: raise StageBlocked('host-activation-'+match.group(1))
            match=re.fullmatch(r'IDENTITY_ATLAS_LIFECYCLE_V3_BLOCKED phase=(admission|state-admission|lock|custody|backup|restore|verify) reason=(application-history|application-history-time|inventory-audit|account-reference|lifecycle-journal|lifecycle-tombstone|atlas-transport|atlas-json|snapshot-bound|restore-leftover|restore-command|restore-rehearsal|reader-fingerprint|backup-evidence|restore-evidence|unverified)',line)
            if match:
                raise StageBlocked('host-'+match.group(1)+'-'+match.group(2))
    require(state=='SUCCEEDED' and type(code) is int and code==0
            and mode in OPERATIONS and dispatch.SHA.fullmatch(reader))
    require(len(output)==len(OPERATIONS[mode]))
    if mode in ACTIVATION_MODES:
        match=re.fullmatch('IDENTITY_LIFECYCLE_ACTIVATION_OK mode='+mode+' reader_sha='+reader+
                           ' source_sha=([a-f0-9]{40}) digest=(sha256:[a-f0-9]{64})',output[0])
        require(match is not None)
        return {'source_sha':match.group(1),'digest':match.group(2)}
    if mode=='prepare':
        active=re.fullmatch('IDENTITY_LIFECYCLE_ACTIVE_BACKUP_READER status=(rebound|current) reader_sha='+reader+
                            ' source_sha=([a-f0-9]{40}) digest=(sha256:[a-f0-9]{64})',output[0])
        if active is not None:
            return {'source_sha':active.group(2),'digest':active.group(3),'backup_reader':active.group(1)}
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


def run_once(sdk,config,request,reader,mode,hashes,*,pause=time.sleep,clock=time.monotonic,validate_receipt=exact_receipt):
    script=phase('command-construction',lambda:command(mode,hashes))
    require(dispatch.NUMBER.fullmatch(request) and config['region']==DEFAULT_REGION)
    compartment,instance=phase('oci-host-admission',lambda:verified_run_command_host(sdk,config))
    models=sdk.compute_instance_agent.models
    details=models.CreateInstanceAgentCommandDetails(
        compartment_id=compartment,execution_time_out_in_seconds=1000,
        target=models.InstanceAgentCommandTarget(instance_id=instance),
        content=models.InstanceAgentCommandContent(
            source=models.InstanceAgentCommandSourceViaTextDetails(text=script),
            output=models.InstanceAgentCommandOutputViaTextDetails(output_type='TEXT')),
        display_name='identity-staging-lifecycle-v3-'+mode+'-'+request)
    client=sdk.compute_instance_agent.ComputeInstanceAgentClient(config)
    created=phase('oci-command-submission-unverified',lambda:client.create_instance_agent_command(
        create_instance_agent_command_details=details,retry_strategy=sdk.retry.NoneRetryStrategy()).data)
    if not getattr(created,'id',None): raise StageBlocked('oci-command-submission-unverified')
    deadline=clock()+1140
    while clock()<deadline:
        execution=phase('oci-command-observation-unverified',lambda:client.get_instance_agent_command_execution(
            instance_agent_command_id=created.id,instance_id=instance).data)
        state=str(getattr(execution,'lifecycle_state','')).upper()
        if state in TERMINAL:
            return phase('oci-command-receipt-unverified',lambda:validate_receipt(
                state,getattr(execution,'content',None),reader,mode))
        pause(5)
    raise StageBlocked('oci-command-timeout-inspect-before-retry')


def operate(env, *, admit=admitted, sources=source_admission, run=run_once, sdk=None):
    request,infra,reader,mode=phase('owner-admission',lambda:admit(env))
    hashes=phase('reader-source-admission',lambda:sources(reader,infra))
    if sdk is None: import oci as sdk
    config=phase('oci-configuration',lambda:config_from_env(sdk,env))
    digest=phase('oci-command-unverified',lambda:run(sdk,config,request,reader,mode,hashes))
    if mode in ACTIVATION_MODES:
        require(isinstance(digest,dict) and set(digest)=={'source_sha','digest'}
                and dispatch.SHA.fullmatch(digest['source_sha']) and dispatch.DIGEST.fullmatch(digest['digest']))
        return ('STAGING_DISPATCH_LIFECYCLE_ACTIVATION_OK request_id='+request+
                ' infra_sha='+infra+' reader_sha='+reader+' mode='+mode+
                ' source_sha='+digest['source_sha']+' digest='+digest['digest'])
    if mode=='prepare':
        if isinstance(digest,dict) and set(digest)=={'source_sha','digest','backup_reader'}:
            require(digest['backup_reader'] in ('rebound','current') and dispatch.SHA.fullmatch(digest['source_sha'])
                    and dispatch.DIGEST.fullmatch(digest['digest']))
            return ('STAGING_DISPATCH_LIFECYCLE_ACTIVE_BACKUP_READER request_id='+request+
                    ' infra_sha='+infra+' reader_sha='+reader+' status='+digest['backup_reader']+
                    ' source_sha='+digest['source_sha']+' digest='+digest['digest'])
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
    except StageBlocked as exc:
        print('LIFECYCLE_V3_WORKFLOW_BLOCKED stage='+str(exc),file=sys.stderr)
        return 1
    except Exception:
        print('LIFECYCLE_V3_WORKFLOW_BLOCKED stage=receipt-unverified',file=sys.stderr)
        return 1


if __name__=='__main__': raise SystemExit(main())
