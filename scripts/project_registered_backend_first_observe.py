#!/usr/bin/env python3
"""Read only one owner-admitted historical first-start command.

No command submission, provider change, secret fetch, runtime mutation or DNS.
The instance, command name, original run/request, source and exact command
text are bound independently before a root receipt is trusted. When only
authenticated command metadata matches, report finite diagnostics, not proof.
"""
import datetime as dt
import base64
import hashlib
import json
import os
import re
import subprocess
import sys

import staging_dispatch as dispatch
import project_registered_backend_prepare as prepare
import project_registered_backend_start as start
import project_registered_backend_journal as journal
from oci_control_plane import config_from_env, verified_run_command_host, DEFAULT_REGION

PROJECT=prepare.PROJECT
CONFIRM='OBSERVE_REGISTERED_STAGING_BACKEND_FIRST'
WORKFLOW='.github/workflows/project-registered-backend-first.yml'
MAX_PAGES=12
PAGE_SIZE=100
RECEIPT_STATES={'ACCEPTED','ACKED','IN_PROGRESS','SUCCEEDED','FAILED','TIMED_OUT','CANCELED','EXPIRED','ACKED_CANCELED'}


def require(ok,reason='first-observe-admission-blocked'):
    if not ok:raise prepare.Blocked(reason)


def admitted(env,*,now=None,call=dispatch.gh,ancestry=None):
    dispatch.check_context(env,'workflow_dispatch')
    request,issue,infra,source,first_run=(env.get(key,'') for key in ('REQUEST_ID','DISPATCH_ISSUE','INFRA_SHA','SOURCE_SHA','FIRST_RUN_ID'))
    require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue) and dispatch.NUMBER.fullmatch(first_run)
        and infra==env['GITHUB_SHA'] and dispatch.SHA.fullmatch(source) and env.get('PROJECT')==PROJECT and env.get('CONFIRM')==CONFIRM
        and env.get('GITHUB_ACTOR')=='github-actions[bot]' and env.get('GITHUB_TRIGGERING_ACTOR')=='github-actions[bot]')
    prefix='repos/'+dispatch.REPO
    current=call(prefix+'/issues/'+issue);comment=call(prefix+'/issues/comments/'+request)
    require(current['state']=='open' and 'pull_request' not in current and str(current['number'])==issue
        and dispatch.owner(current['user']) and current['author_association']=='OWNER')
    require(comment['id']==int(request) and dispatch.owner(comment['user']) and comment['author_association']=='OWNER'
        and comment['issue_url']=='https://api.github.com/'+prefix+'/issues/'+issue and comment['created_at']==comment['updated_at']
        and comment['body']==f'/shadowops staging backend-first-observe {PROJECT} {infra} {source} {first_run}')
    instant=now or dt.datetime.now(dt.timezone.utc)
    require(dt.timedelta(0)<=instant-journal.moment(comment['created_at'])<=dt.timedelta(hours=2))
    require(call(prefix+'/git/ref/heads/main')['object']['sha']==infra,'infra-superseded')
    repo=call('repos/evilsysadmin/'+PROJECT)
    require(repo.get('id')==prepare.backend.target(PROJECT)['source_repository_id'] and repo.get('full_name')=='evilsysadmin/'+PROJECT
        and repo.get('private') is False and repo.get('default_branch')=='main','source-repository-unverified')
    run=call(prefix+'/actions/runs/'+first_run)
    match=re.fullmatch('Registered backend first '+re.escape(PROJECT)+' ([1-9][0-9]{0,18})',run.get('display_title',''))
    require(match is not None and run.get('id')==int(first_run) and run.get('event')=='workflow_dispatch'
        and run.get('path')==WORKFLOW and type(run.get('run_attempt')) is int and run['run_attempt']==1
        and run.get('head_branch')=='main' and dispatch.SHA.fullmatch(run.get('head_sha',''))
        and run.get('repository',{}).get('id')==dispatch.REPO_ID and run.get('head_repository',{}).get('id')==dispatch.REPO_ID
        and journal.bot(run.get('actor')) and journal.bot(run.get('triggering_actor')) and run.get('status')=='completed'
        and run.get('conclusion') in ('success','failure','cancelled','timed_out'),'first-run-not-admitted')
    original=match.group(1);prior=call(prefix+'/issues/comments/'+original);prior_infra=run['head_sha']
    body=re.fullmatch(re.escape(f'/shadowops staging backend-first {PROJECT} {prior_infra} {source} ')+r'[1-9][0-9]{0,18}',prior.get('body',''))
    require(prior.get('id')==int(original) and prior.get('issue_url')==comment['issue_url'] and dispatch.owner(prior.get('user',{}))
        and prior.get('author_association')=='OWNER' and prior.get('created_at')==prior.get('updated_at') and body is not None
        and journal.moment(prior['created_at'])<=journal.moment(run['created_at'])<=journal.moment(run['updated_at'])<=instant,
        'first-request-not-admitted')
    if ancestry is None:
        def ancestry(old,new):
            return subprocess.run(['git','merge-base','--is-ancestor',old,new],cwd=prepare.ROOT,capture_output=True,timeout=30).returncode==0
    require(ancestry(prior_infra,infra) is True,'first-infra-not-ancestor')
    return request,infra,source,first_run,original,prior_infra,journal.moment(run['created_at']),journal.moment(run['updated_at'])


def instant(value):
    require(isinstance(value,dt.datetime) and value.tzinfo is not None,'command-time-unverified')
    return value


def find_execution(client,host,original,lower,upper):
    compartment,instance=host;name='registered-backend-first-'+original
    seen_pages=set();matches=[];last=None;page=None
    for _ in range(MAX_PAGES):
        kwargs={'limit':PAGE_SIZE,'sort_by':'TIMECREATED','sort_order':'DESC'}
        if page:kwargs['page']=page
        response=client.list_instance_agent_command_executions(compartment_id=compartment,instance_id=instance,**kwargs)
        rows=response.data
        require(isinstance(rows,list) and len(rows)<=PAGE_SIZE,'command-list-unverified')
        older=False
        for row in rows:
            created=instant(getattr(row,'time_created',None))
            require(last is None or created<=last,'command-list-order-unverified');last=created
            if created<lower:older=True;continue
            if created<=upper and getattr(row,'display_name',None)==name:
                require(getattr(row,'instance_id',None)==instance,'command-instance-mismatch')
                identifier=getattr(row,'instance_agent_command_id',None)
                require(isinstance(identifier,str) and re.fullmatch(r'ocid1\.[A-Za-z0-9._-]{10,250}',identifier),'command-id-unverified')
                matches.append(identifier)
        next_page=response.headers.get('opc-next-page')
        if older or not next_page:
            require(len(matches)==1,'command-not-unique-or-not-observed')
            return matches[0]
        require(isinstance(next_page,str) and next_page not in seen_pages,'command-pagination-unverified')
        seen_pages.add(next_page);page=next_page
    raise prepare.Blocked('command-pagination-bound')


def wrapper_sha(infra):
    require(dispatch.SHA.fullmatch(infra),'first-infra-not-admitted')
    result=subprocess.run(['git','show',infra+':host/registered-backend-staging.py'],cwd=prepare.ROOT,capture_output=True,timeout=30)
    require(result.returncode==0 and 0<len(result.stdout)<=65536,'first-wrapper-unverified')
    return hashlib.sha256(result.stdout).hexdigest()


def read_result(client,host,original,prior_infra,source,digest,lower,upper,*,hash_wrapper=wrapper_sha):
    compartment,instance=host
    identifier=find_execution(client,host,original,lower,upper)
    command=client.get_instance_agent_command(identifier).data
    require(getattr(command,'id',None)==identifier and getattr(command,'display_name',None)=='registered-backend-first-'+original
        and getattr(command,'compartment_id',None)==compartment and getattr(command.target,'instance_id',None)==instance
        and lower<=instant(command.time_created)<=upper,'command-binding-unverified')
    content=command.content;script=content.source
    require(getattr(script,'source_type',None)=='TEXT' and getattr(content.output,'output_type',None)=='TEXT','command-transport-unverified')
    sha=hash_wrapper(prior_infra)
    # Both reviewed transports execute exactly the same fixed first action.
    candidates=(prepare.first_legacy_text(prior_infra,source,digest,sha),prepare.host_command(prior_infra,source,digest,sha,action='first'))
    text=getattr(script,'text',None);digest_value=getattr(script,'text_sha256',None)
    hashes=set();encoded=set()
    for candidate in candidates:
        raw=candidate.encode('utf-8')
        checksum=hashlib.sha256(raw)
        hashes.update((checksum.hexdigest(),'sha256:'+checksum.hexdigest(),base64.b64encode(checksum.digest()).decode('ascii')))
        encoded.add(base64.b64encode(raw).decode('ascii'))
    # Accept only equivalent encodings of the exact fixed bytes (or their
    # cryptographic checksum when text is absent). Never accept a mismatch
    # just because the command name and instance match.
    verified=text in candidates or text in encoded or (not text and isinstance(digest_value,str) and digest_value in hashes)
    binding='exact'
    if not verified:
        form='missing' if not digest_value else 'hex' if isinstance(digest_value,str) and re.fullmatch(r'[0-9a-f]{64}',digest_value) else 'base64' if isinstance(digest_value,str) and re.fullmatch(r'[A-Za-z0-9+/]{43}=',digest_value) else 'other'
        binding=('present' if text else 'absent')+'-hash-'+form
    execution=client.get_instance_agent_command_execution(instance_agent_command_id=identifier,instance_id=instance).data
    require(getattr(execution,'instance_agent_command_id',None)==identifier and getattr(execution,'instance_id',None)==instance
        and getattr(execution,'display_name',None)=='registered-backend-first-'+original
        and lower<=instant(execution.time_created)<=upper,'execution-binding-unverified')
    state=str(getattr(execution,'lifecycle_state','')).upper();require(state in RECEIPT_STATES,'execution-state-unverified')
    content=execution.content;exit_code=getattr(content,'exit_code',None)
    raw=getattr(content,'text',None)
    # Never emit raw provider content, command ID, secret, or arbitrary error.
    # A prior root receipt is historical, not permission to publish DNS.
    result={'state':state,'exit_code':exit_code if type(exit_code) is int and 0<=exit_code<=255 else None,
            'text_present':isinstance(raw,str) and bool(raw.strip()),'command_text_verified':bool(verified),
            'command_binding':binding,'root_receipt':'unverified','reason':'not-verified'}
    if state in prepare.TERMINAL:
        try:
            start.exact_receipt(state,content,prior_infra,source,digest)
        except prepare.Blocked as exc:
            if str(exc) in prepare.FIRST_BLOCK_REASONS:
                result.update(root_receipt='blocked' if verified else 'diagnostic-blocked',reason=str(exc))
        except (ValueError,TypeError):
            pass
        else:
            result.update(root_receipt='verified-at-execution' if verified else 'matching-output-unverified-command',
                          reason='none' if verified else 'not-verified')
    return result


def observe(env,*,sdk=None,admit=admitted,image=prepare.plan.image_observation,host_find=verified_run_command_host):
    args=prepare.phase('first-observe-admission',lambda:admit(env))
    request,infra,source,first_run,original,prior_infra,lower,upper=args
    candidate=prepare.phase('first-observe-signed-image',lambda:image(source))
    require(candidate.get('status')=='image-attested' and dispatch.DIGEST.fullmatch(candidate.get('digest','')),'first-signed-image-unverified')
    if sdk is None:import oci as sdk
    config=prepare.phase('first-observe-oci-config',lambda:config_from_env(sdk,env));require(config.get('region')==DEFAULT_REGION)
    host=prepare.phase('first-observe-host',lambda:host_find(sdk,config))
    client=sdk.compute_instance_agent.ComputeInstanceAgentClient(config)
    result=prepare.phase('first-observe-command',lambda:read_result(client,host,original,prior_infra,source,candidate['digest'],lower,upper))
    require(prepare.phase('first-observe-recheck',lambda:admit(env))==args,'first-observe-admission-changed')
    return {'request_id':request,'first_run_id':first_run,'first_request_id':original,'infra_sha':infra,'source_sha':source,
            'project':PROJECT,'environment':'staging',**result,'writes':0,'runtime_current_verified':False,'publication_authorized':False}


def public_observation(result):
    # The controller receives OCI credentials. Never serialize its result or
    # environment-derived identifiers. Output exclusively selected constants,
    # after checking the exact finite schema and non-mutation flags.
    expected={'request_id','first_run_id','first_request_id','infra_sha','source_sha','project','environment',
              'state','exit_code','text_present','command_text_verified','command_binding','root_receipt','reason','writes','runtime_current_verified','publication_authorized'}
    require(isinstance(result,dict) and set(result)==expected and result['project']==PROJECT
        and result['environment']=='staging' and type(result['writes']) is int and result['writes']==0
        and result['runtime_current_verified'] is False and result['publication_authorized'] is False,
        'first-observe-receipt-unverified')
    state=next((v for v in RECEIPT_STATES if v==result['state']),None)
    receipt=next((v for v in ('unverified','blocked','verified-at-execution','diagnostic-blocked','matching-output-unverified-command') if v==result['root_receipt']),None)
    reason=next((v for v in ('not-verified','none',*prepare.FIRST_BLOCK_REASONS) if v==result['reason']),None)
    binding=next((v for v in ('exact',*(a+'-hash-'+b for a in ('present','absent') for b in ('missing','hex','base64','other')))
                  if v==result['command_binding']),None)
    require(state is not None and receipt is not None and reason is not None and binding is not None
        and type(result['command_text_verified']) is bool and result['command_text_verified']==(binding=='exact')
        and (receipt not in ('blocked','verified-at-execution') or binding=='exact')
        and (receipt not in ('diagnostic-blocked','matching-output-unverified-command') or binding!='exact')
        and type(result['text_present']) is bool,'first-observe-receipt-unverified')
    exit_code=None
    if result['exit_code'] is not None:
        require(type(result['exit_code']) is int,'first-observe-receipt-unverified')
        exit_code=next((v for v in range(256) if v==result['exit_code']),None)
        require(exit_code is not None,'first-observe-receipt-unverified')
    project='tactical-shadowops' if PROJECT=='tactical-shadowops' else 'tactics-of-matthias'
    return {'project':project,'environment':'staging','state':state,'exit_code':exit_code,
            'text_present':True if result['text_present'] else False,'command_text_verified':binding=='exact',
            'command_binding':binding,'root_receipt':receipt,'reason':reason,
            'writes':0,'runtime_current_verified':False,'publication_authorized':False}


def main():
    try:
        result=observe(os.environ)
        print('REGISTERED_BACKEND_FIRST_OBSERVED '+json.dumps(public_observation(result),sort_keys=True));return 0
    except prepare.Blocked as exc:
        print('REGISTERED_BACKEND_FIRST_OBSERVE_BLOCKED phase='+str(exc),file=sys.stderr)
    except Exception:
        print('REGISTERED_BACKEND_FIRST_OBSERVE_BLOCKED phase=unverified',file=sys.stderr)
    return 1


if __name__=='__main__':raise SystemExit(main())
