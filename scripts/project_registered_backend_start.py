#!/usr/bin/env python3
"""One first registered staging backend start, after exact prepared custody.

No provider mutation or DNS, one signed root transaction only, retained rollback.
The original prepare run and hash ledger must be independently admitted.
"""
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time

import staging_dispatch as dispatch
import a1_backend_source_lineage as lineage
import project_registered_backend_prepare as prepare
import project_registered_backend_journal as journal
from oci_control_plane import verified_run_command_host, DEFAULT_REGION

PROJECT=prepare.PROJECT
CONFIRM='START_REGISTERED_STAGING_BACKEND_FIRST'


def require(ok,reason='first-admission-blocked'):
    if not ok:raise prepare.Blocked(reason)


def admitted(env,*,now=None,call=dispatch.gh,ancestry=None,source_proof=lineage.classify,proof_cache=None):
    dispatch.check_context(env,'workflow_dispatch')
    request,issue,infra,source,prepared=(env.get(key,'') for key in ('REQUEST_ID','DISPATCH_ISSUE','INFRA_SHA','SOURCE_SHA','PREPARE_RUN_ID'))
    require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue) and dispatch.NUMBER.fullmatch(prepared)
        and infra==env['GITHUB_SHA'] and dispatch.SHA.fullmatch(source) and env.get('PROJECT')==PROJECT and env.get('CONFIRM')==CONFIRM
        and env.get('GITHUB_ACTOR')=='github-actions[bot]' and env.get('GITHUB_TRIGGERING_ACTOR')=='github-actions[bot]')
    prefix='repos/'+dispatch.REPO
    current=call(prefix+'/issues/'+issue);comment=call(prefix+'/issues/comments/'+request)
    require(current['state']=='open' and 'pull_request' not in current and str(current['number'])==issue
        and dispatch.owner(current['user']) and current['author_association']=='OWNER')
    require(comment['id']==int(request) and dispatch.owner(comment['user']) and comment['author_association']=='OWNER'
        and comment['issue_url']=='https://api.github.com/'+prefix+'/issues/'+issue
        and comment['created_at']==comment['updated_at']
        and comment['body']==f'/shadowops staging backend-first {PROJECT} {infra} {source} {prepared}')
    instant=now or dt.datetime.now(dt.timezone.utc)
    created=journal.moment(comment['created_at']);require(dt.timedelta(0)<=instant-created<=dt.timedelta(hours=2))
    require(call(prefix+'/git/ref/heads/main')['object']['sha']==infra,'infra-superseded')
    repo=call('repos/evilsysadmin/'+PROJECT)
    require(repo.get('id')==prepare.backend.target(PROJECT)['source_repository_id'] and repo.get('full_name')=='evilsysadmin/'+PROJECT
        and repo.get('private') is False and repo.get('default_branch')=='main'
        and call('repos/evilsysadmin/'+PROJECT+'/git/ref/heads/main')['object']['sha']==source,'game-source-superseded')
    run=call(prefix+'/actions/runs/'+prepared)
    match=re.fullmatch('Registered backend prepare '+re.escape(PROJECT)+' ([1-9][0-9]{0,18})',run.get('display_title',''))
    require(match is not None and run.get('id')==int(prepared) and run.get('event')=='workflow_dispatch'
        and run.get('path')==journal.WORKFLOW and type(run.get('run_attempt')) is int and run['run_attempt']==1
        and run.get('head_branch')=='main' and dispatch.SHA.fullmatch(run.get('head_sha',''))
        and run.get('repository',{}).get('id')==dispatch.REPO_ID and run.get('head_repository',{}).get('id')==dispatch.REPO_ID
        and journal.bot(run.get('actor')) and journal.bot(run.get('triggering_actor')) and run.get('status')=='completed'
        and run.get('conclusion')=='success','prepare-run-not-admitted')
    prior_request=match.group(1);prior=call(prefix+'/issues/comments/'+prior_request);prior_infra=run['head_sha']
    prior_body=re.fullmatch(re.escape(f'/shadowops staging backend-prepare {PROJECT} {prior_infra} ')+r'([0-9a-f]{40})',
                               prior.get('body','') if isinstance(prior.get('body'),str) else '')
    require(prior.get('id')==int(prior_request) and prior.get('issue_url')==comment['issue_url'] and dispatch.owner(prior.get('user',{}))
        and prior.get('author_association')=='OWNER' and prior.get('created_at')==prior.get('updated_at')
        and prior_body is not None
        and journal.moment(prior['created_at'])<=journal.moment(run['created_at'])<=journal.moment(run['updated_at'])<=instant,
        'prepare-request-not-admitted')
    prior_source=prior_body.group(1)
    if prior_source!=source:
        # Prepare owns only provider custody. Reuse it for Tactical's unchanged
        # complete backend input closure, never a divergent/changed backend.
        # The new image, host and live custody are still admitted for exact main.
        require(PROJECT==lineage.TACTICAL,'prepare-source-not-admitted')
        key=(PROJECT,prior_source,source)
        if proof_cache is None or key not in proof_cache:
            relation=prepare.phase('prepare-source-lineage-unverified',lambda:source_proof(PROJECT,prior_source,source,call))
            require(relation=='backend-compatible-ancestor','prepare-source-not-admitted')
            if proof_cache is not None:proof_cache[key]=relation
        else:
            require(proof_cache[key]=='backend-compatible-ancestor','prepare-source-not-admitted')
        require(call('repos/evilsysadmin/'+PROJECT+'/git/ref/heads/main')['object']['sha']==source,'game-source-superseded')
    if ancestry is None:
        def ancestry(old,new):
            return subprocess.run(['git','merge-base','--is-ancestor',old,new],cwd=prepare.ROOT,capture_output=True,timeout=30).returncode==0
    require(ancestry(prior_infra,infra) is True,'prepare-infra-not-ancestor')
    return request,infra,source


def exact_receipt(state,content,infra,source,digest):
    raw=str(getattr(content,'text','') or '').strip();prefix='REGISTERED_BACKEND_FIRST_RECEIPT '
    expected={'schema_version':1,'project':PROJECT,'environment':'staging','infra_sha':infra,'source_sha':source,
                'digest':digest,'api_ready':True,'tunnel_running':True,'publication_verified':False}
    if (state=='SUCCEEDED' and type(getattr(content,'exit_code',None)) is int and content.exit_code==0
            and raw.startswith(prefix) and len(raw)<=4096):
        actual=json.loads(raw[len(prefix):])
        require(isinstance(actual,dict) and set(actual)==set(expected) and all(type(actual[k]) is type(v) and actual[k]==v for k,v in expected.items()),'first-receipt-unverified-inspect')
        return actual
    marker='REGISTERED_BACKEND_FIRST_RECEIPT_BLOCKED reason='
    known={'first-release-blocked-rollback-verified','first-release-rollback-unverified-stop','runtime-identity-binding-unverified',
           'runtime-bundle-unverified','host-memory-insufficient','host-disk-insufficient','backend-port-reserved',
           'installed-policy-source-changed','infra-revision-changed','source-revision-changed','lock-busy',
           'existing-backend-requires-update-admission'}
    for line in raw.splitlines():
        if line.startswith(marker) and line[len(marker):] in known:raise prepare.Blocked(line[len(marker):])
    raise prepare.Blocked('first-receipt-unverified-inspect')


def first_once(sdk,config,request,host,infra,source,digest,wrapper_sha,*,pause=time.sleep,clock=time.monotonic):
    require(config.get('region')==DEFAULT_REGION and dispatch.NUMBER.fullmatch(request) and verified_run_command_host(sdk,config)==host,'host-binding-changed')
    compartment,instance=host;models=sdk.compute_instance_agent.models
    details=models.CreateInstanceAgentCommandDetails(compartment_id=compartment,execution_time_out_in_seconds=1500,
        target=models.InstanceAgentCommandTarget(instance_id=instance),
        content=models.InstanceAgentCommandContent(source=models.InstanceAgentCommandSourceViaTextDetails(text=prepare.host_command(infra,source,digest,wrapper_sha,action='first')),
            output=models.InstanceAgentCommandOutputViaTextDetails(output_type='TEXT')),display_name='registered-backend-first-'+request)
    client=sdk.compute_instance_agent.ComputeInstanceAgentClient(config)
    created=prepare.phase('first-submit-unverified-inspect',lambda:client.create_instance_agent_command(
        create_instance_agent_command_details=details,retry_strategy=sdk.retry.NoneRetryStrategy()).data)
    require(bool(getattr(created,'id',None)),'first-submit-unverified-inspect')
    # Fixed public stage marker only; no command ID, provider output or secret.
    # A subsequent read failure is not proof that the runtime did not start.
    print('REGISTERED_BACKEND_FIRST_COMMAND_ACCEPTED',flush=True)
    deadline=clock()+1620
    while clock()<deadline:
        execution=prepare.phase('first-observation-unverified-inspect',lambda:client.get_instance_agent_command_execution(instance_agent_command_id=created.id,instance_id=instance).data)
        state=str(getattr(execution,'lifecycle_state','')).upper()
        if state in prepare.TERMINAL:
            result=exact_receipt(state,getattr(execution,'content',None),infra,source,digest)
            print('REGISTERED_BACKEND_FIRST_ROOT_VERIFIED',flush=True)
            return result
        pause(5)
    raise prepare.Blocked('first-timeout-inspect-before-retry')


def operate(env,*,admit=admitted,start=first_once,controller=prepare.operate,image=None):
    options={'image':image} if image is not None else {}
    return controller(env,admit=admit,mode='first',first=start,**options)


def main():
    try:
        public_env={key:os.getenv(key,"") for key in (*prepare.PUBLIC_CONTEXT_KEYS,'PREPARE_RUN_ID')}
        proof_cache={}  # Immutable Git object proof only, scoped to this run.
        def admit_current(env):
            return admitted(env,proof_cache=proof_cache)
        request,infra,source=prepare.phase('public-admission',lambda:admit_current(public_env))
        candidate=prepare.phase('signed-image-admission',lambda:prepare.plan.image_observation(source))
        require(candidate.get('status')=='image-attested','signed-image-admission')
        receipt={**prepare.public_receipt(request,infra,source,candidate.get('digest','')),'runtime_started':True}
        def admitted_image(current):
            require(current==source,'game-source-superseded')
            return candidate
        result=operate(os.environ,admit=admit_current,image=admitted_image)
        require(isinstance(result,dict) and set(result)==set(receipt)|{'reader_sha'}
                and isinstance(result['reader_sha'],str) and dispatch.SHA.fullmatch(result['reader_sha'])
                and all(type(result[key]) is type(value) and result[key]==value for key,value in receipt.items()),'receipt-mismatch-inspect')
        # Exact source, image and Infra belong to the independently bound
        # run/request evidence. Never serialize secret-bearing controller data.
        print('REGISTERED_BACKEND_FIRST_OK {"project":"'+PROJECT+'","environment":"staging",'
              '"tunnel":"configured","runtime_custody":"exact","mongo":"metadata-exact",'
              '"identity":"'+prepare.IDENTITY_RECEIPT+'","dns":"absent","runtime_started":true,"publication_authorized":false}');return 0
    except prepare.Blocked as exc:print('REGISTERED_BACKEND_FIRST_BLOCKED phase='+str(exc),file=sys.stderr)
    except Exception:print('REGISTERED_BACKEND_FIRST_BLOCKED phase=unverified',file=sys.stderr)
    return 1

if __name__=='__main__':raise SystemExit(main())
