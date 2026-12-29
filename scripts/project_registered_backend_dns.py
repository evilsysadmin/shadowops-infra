#!/usr/bin/env python3
"""Bounded DNS admission for a verified, already-started registered staging API."""
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

import project_registered_backend as backend
import project_registered_backend_journal as journal
import project_registered_backend_provider as provider
import staging_dispatch as dispatch

PROJECT=backend.controlled_project(os.environ)
SAVE=backend.PROFILES[PROJECT]==backend.SAVE_PROFILE
HOST=('tactical' if SAVE else 'tactics')+'-api-staging.shadowops.dpdns.org'
# The guest must reach the game's own refusal, and nothing else may answer.
GUEST=('/api/save','GET') if SAVE else ('/api/tactics/runs','POST')
PROBES=(GUEST,('/api/ready','GET'),('/api/release','GET'),('/','GET'))
CONFIRM='PUBLISH_REGISTERED_STAGING_BACKEND_DNS'
RECOVER='RECOVER_REGISTERED_STAGING_BACKEND_DNS'
FIRST_WORKFLOW='.github/workflows/project-registered-backend-first.yml'

class Blocked(ValueError): pass

def require(ok,stage='admission'):
    if not ok: raise Blocked(stage)

def admitted(env,*,now=None,call=dispatch.gh,ancestry=None):
    dispatch.check_context(env,'workflow_dispatch')
    request,issue,infra,source,first_run=(env.get(k,'') for k in ('REQUEST_ID','DISPATCH_ISSUE','INFRA_SHA','SOURCE_SHA','FIRST_RUN_ID'))
    recovery=env.get('CONFIRM')==RECOVER
    require(not recovery or PROJECT=='tactical-shadowops')
    action='backend-dns-recover' if recovery else 'backend-dns'
    conclusion='failure' if recovery else 'success'
    require(all(dispatch.NUMBER.fullmatch(v) for v in (request,issue,first_run))
            and infra==env['GITHUB_SHA'] and dispatch.SHA.fullmatch(source)
            and env.get('PROJECT')==PROJECT and env.get('CONFIRM') in (CONFIRM,RECOVER)
            and env.get('GITHUB_ACTOR')==env.get('GITHUB_TRIGGERING_ACTOR')==journal.BOT)
    prefix='repos/'+dispatch.REPO
    current=call(prefix+'/issues/'+issue); comment=call(prefix+'/issues/comments/'+request)
    require(str(current['number'])==issue and current['state']=='open' and 'pull_request' not in current
            and current['author_association']=='OWNER' and dispatch.owner(current['user']))
    require(comment['id']==int(request) and comment['author_association']=='OWNER'
            and dispatch.owner(comment['user']) and comment['created_at']==comment['updated_at']
            and comment['issue_url']==f'https://api.github.com/{prefix}/issues/{issue}'
            and comment['body']==f'/shadowops staging {action} {PROJECT} {infra} {source} {first_run}')
    instant=now or dt.datetime.now(dt.timezone.utc)
    require(dt.timedelta(0)<=instant-journal.moment(comment['created_at'])<=dt.timedelta(hours=2))
    require(call(prefix+'/git/ref/heads/main')['object']['sha']==infra,'infra-superseded')
    repo=call('repos/evilsysadmin/'+PROJECT)
    require(repo.get('id')==backend.target(PROJECT)['source_repository_id'] and repo.get('full_name')=='evilsysadmin/'+PROJECT
            and repo.get('private') is False and repo.get('default_branch')=='main'
            and call('repos/evilsysadmin/'+PROJECT+'/git/ref/heads/main')['object']['sha']==source,'game-source-superseded')
    run=call(prefix+'/actions/runs/'+first_run)
    match=re.fullmatch('Registered backend first '+re.escape(PROJECT)+' ([1-9][0-9]{0,18})',run.get('display_title',''))
    require(match is not None and run.get('id')==int(first_run) and run.get('event')=='workflow_dispatch'
            and run.get('path')==FIRST_WORKFLOW and type(run.get('run_attempt')) is int and run['run_attempt']==1
            and run.get('head_branch')=='main' and dispatch.SHA.fullmatch(run.get('head_sha',''))
            and run.get('repository',{}).get('id')==dispatch.REPO_ID and run.get('head_repository',{}).get('id')==dispatch.REPO_ID
            and journal.bot(run.get('actor')) and journal.bot(run.get('triggering_actor')) and run.get('status')=='completed'
            and run.get('conclusion')==conclusion,'first-run-unverified')
    prior_id=match.group(1); prior=call(prefix+'/issues/comments/'+prior_id); old=run['head_sha']
    pattern=re.escape(f'/shadowops staging backend-first {PROJECT} {old} {source} ')+r'[1-9][0-9]{0,18}'
    require(prior.get('id')==int(prior_id) and prior.get('issue_url')==comment['issue_url'] and dispatch.owner(prior.get('user',{}))
            and prior.get('author_association')=='OWNER' and prior.get('created_at')==prior.get('updated_at')
            and re.fullmatch(pattern,prior.get('body',''))
            and journal.moment(prior['created_at'])<=journal.moment(run['created_at'])<=journal.moment(run['updated_at'])<=instant
            and instant-journal.moment(run['updated_at'])<=(dt.timedelta(days=7) if recovery else dt.timedelta(hours=2)),'first-request-unverified')
    if ancestry is None:
        def ancestry(a,b):return subprocess.run(['git','merge-base','--is-ancestor',a,b],capture_output=True,timeout=30).returncode==0
    require(ancestry(old,infra) is True,'first-infra-not-ancestor')
    jobs=call(prefix+'/actions/runs/'+first_run+'/jobs?per_page=100')
    rows=jobs.get('jobs')
    require(isinstance(rows,list) and jobs.get('total_count')==len(rows) and len(rows)<100,'first-jobs-incomplete')
    actual=[row for row in rows if row.get('name')=='first']
    require(len(actual)==1 and actual[0].get('run_id')==int(first_run) and actual[0].get('status')=='completed'
            and actual[0].get('conclusion')==conclusion,'first-job-unverified')
    return request,infra,source,first_run

class DNSClient(provider.Client):
    """Only delete the exact new record on failed verification."""
    def delete_new(self,zone,ident):
        require(provider.HEX.fullmatch(zone) and provider.HEX.fullmatch(ident),'rollback-id-unverified')
        try:
            request=urllib.request.Request(provider.API+'/zones/'+zone+'/dns_records/'+ident,method='DELETE',
                headers={'Authorization':'Bearer '+self._token,'Accept':'application/json'})
            with self._opener.open(request,timeout=30) as reply:
                raw=reply.read(4097)
                require(len(raw)<=4096 and 200<=reply.status<300,'rollback-response-unverified')
                data=json.loads(raw)
            require(data.get('success') is True and data.get('result',{}).get('id')==ident,'rollback-response-unverified')
        except Blocked:raise
        except Exception:raise Blocked('rollback-request-unverified') from None

def exact_record(tunnel,zone,owned):
    path='/zones/'+zone+'/dns_records'
    rows=provider.collection(tunnel.client,path,{'name':tunnel.host})
    require(len(rows)<=1,'dns-ambiguous')
    if not rows:return None
    r=rows[0]; ident=r.get('id','')
    require(isinstance(ident,str) and provider.HEX.fullmatch(ident) and r.get('name')==tunnel.host
            and r.get('type')=='CNAME' and r.get('content')==owned+'.cfargotunnel.com'
            and r.get('proxied') is True and r.get('comment')==tunnel.comment,'dns-not-owned')
    return ident

def healthy(tunnel,owned):
    row=tunnel.tunnel(owned)
    require(row is not None and row.get('status')=='healthy' and isinstance(row.get('connections'),list)
            and len(row['connections'])>0,'tunnel-not-healthy')
    require(tunnel.configuration(owned)=='converged','tunnel-config-unverified')

def status(host,path,method):
    require(host==HOST,'probe-host-unverified')
    require((path,method) in PROBES,'probe-path-unverified')
    opener=urllib.request.build_opener(backend.NoRedirect())
    req=urllib.request.Request('https://'+host+path,method=method,data=b'{}' if method=='POST' else None,
        headers={'User-Agent':'ShadowOps-Tactics-DNS-Guest/1.0','Accept':'application/json','Cache-Control':'no-cache',
                 **({'Content-Type':'application/json'} if method=='POST' else {})})
    def observed(code,headers,body=b''):
        if SAVE:
            # Exact refusal of the save service; an edge page never matches it.
            return code,(code==401 and headers is not None and body==b'{"error":"unauthorized"}'
                and headers.get("X-Content-Type-Options")=="nosniff"
                and headers.get("Content-Type","").split(";",1)[0].strip()=="application/json"
                and headers.get("Cache-Control")=="no-store")
        # The signed-origin middleware emits its exact own marker before
        # Identity. A generic edge 403 is not evidence that the origin was reached.
        proof=(code==403 and headers is not None
               and headers.get("X-ShadowOps-Tactics-Origin-Error")=="proof"
               and headers.get("Content-Type","").split(";",1)[0].strip()=="application/json"
               and headers.get("Cache-Control")=="no-store")
        return code,proof
    try:
        with opener.open(req,timeout=8) as r:return observed(r.status,r.headers)
    except urllib.error.HTTPError as error:
        result=observed(error.code,error.headers,error.read(129) if SAVE else b'');error.close();return result
    except (OSError,urllib.error.URLError):return 0,False

def probe(host,fetch=status,*,pause=time.sleep):
    expected=((401 if SAVE else 403,True),(404,False),(404,False),(404,False))
    for attempt in range(18):
        observed=tuple(fetch(host,p,m) for p,m in PROBES)
        if observed==expected:return True
        if any(200<=code<400 for code,_ in observed):break
        if attempt<17:pause(5)
    if observed[0]==expected[0]: print("DNS_GUEST_ORIGIN_PROOF_OBSERVED")
    else: print("DNS_GUEST_ORIGIN_PROOF_UNVERIFIED")
    if observed[1:]==expected[1:]: print("DNS_PRIVATE_PATHS_DENIED")
    else: print("DNS_PRIVATE_PATHS_UNVERIFIED")
    return False

def publish(tunnel,owned,*,fence,verify=probe):
    zone=tunnel.zone();healthy(tunnel,owned);existing=exact_record(tunnel,zone,owned)
    new=None
    fence();healthy(tunnel,owned)
    require(exact_record(tunnel,zone,owned)==existing,'dns-race')
    if existing is None:
        payload={'type':'CNAME','name':tunnel.host,'content':owned+'.cfargotunnel.com','proxied':True,'ttl':1,'comment':tunnel.comment}
        try:
            result=tunnel.client.call('POST','/zones/'+zone+'/dns_records',payload)['result']
        except Exception:raise Blocked('dns-create-unverified-inspect') from None
        ident=result.get('id') if isinstance(result,dict) else None
        require(isinstance(ident,str) and provider.HEX.fullmatch(ident),'dns-create-unverified-inspect')
        new=ident
    try:
        fence();healthy(tunnel,owned)
        require(exact_record(tunnel,zone,owned)==(new or existing),'dns-readback-unverified')
        require(verify(tunnel.host) is True,'anonymous-boundary-unverified')
        healthy(tunnel,owned);fence()
        require(exact_record(tunnel,zone,owned)==(new or existing),'dns-readback-unverified')
    except Exception:
        if new is not None:
            # Remove only the new exact record from this transaction; do not
            # delete an existing or ambiguous record on a later failed run.
            try:
                require(exact_record(tunnel,zone,owned)==new,'rollback-ownership-unverified')
                tunnel.client.delete_new(zone,new)
                require(exact_record(tunnel,zone,owned) is None,'rollback-unverified')
            except Exception:raise Blocked('dns-rollback-unverified-stop') from None
            raise Blocked('dns-publish-blocked-rollback-verified') from None
        raise Blocked('existing-dns-unverified-no-write') from None
    return True

def recover_runtime(env,expected,fence,*,image=None,host=None):
    """Observe the private installed first receipt, signed digest and guest denial.

    A failed historical first job is not a successful receipt. A new exact
    bounded OCI read-only inspection is mandatory before any DNS mutation.
    """
    import project_registered_backend_plan as plan
    require(PROJECT=='tactical-shadowops' and env.get('CONFIRM')==RECOVER,'recovery-not-admitted')
    request,infra,source,_=expected
    image=image or plan.image_observation
    host=host or plan.host_observation
    fence()
    candidate=image(source)
    require(isinstance(candidate,dict) and set(candidate)=={'status','digest','source_lineage'}
            and candidate['status']=='image-attested' and candidate['source_lineage']=='exact-main'
            and isinstance(candidate['digest'],str) and dispatch.DIGEST.fullmatch(candidate['digest']),
            'recovery-image-unverified')
    result=host(env,request,infra,source,candidate['digest'],fence)
    runtime={'status':'observed','ready':True,'release_matches':True,'guest_denied':True,
             'writes':0,'image_digest_verified':False,'publication_authorized':False}
    require(isinstance(result,dict)
            and set(result)=={'status','reason','root_observation','runtime_observation'}
            and result['status']=='blocked'
            and result['reason']=='host-existing-backend-requires-update-admission'
            and plan.valid_root_observation(result['root_observation'])
            and plan.valid_runtime_observation(result['runtime_observation'])
            and result['runtime_observation']==runtime,'recovery-runtime-unverified')
    fence()
    return True


def operate(env,*,admit=admitted,make_journal=journal.Journal,make_client=DNSClient,publisher=publish,recover=recover_runtime):
    expected=admit(env);ledger=make_journal(PROJECT,env,read_only=True);receipts=ledger.lookup()
    require(set(receipts)=={'tunnel','vault'},'custody-unverified')
    client=make_client(env['CLOUDFLARE_ACCOUNT_ID'],env['CLOUDFLARE_API_TOKEN'])
    tunnel=provider.Tunnel(PROJECT,client);owned=tunnel.resolve_owned(receipts['tunnel'])
    require(owned is not None,'tunnel-ownership-unverified')
    def fence():
        require(admit(env)==expected and ledger.lookup()==receipts,'admission-changed')
    if env.get('CONFIRM')==RECOVER:
        require(recover(env,expected,fence) is True,'recovery-runtime-unverified')
        print('REGISTERED_BACKEND_DNS_RECOVERY_VERIFIED private_first_receipt=true image_attested=true guest_denied=true writes=0')
    return publisher(tunnel,owned,fence=fence)

def main():
    try:
        require(operate(os.environ) is True)
        print('REGISTERED_BACKEND_DNS_OK project='+PROJECT+' staging=true guest_denied=true private_paths_hidden=true frontend_published=false')
        return 0
    except Blocked as error:
        # Fixed local stages only. No Cloudflare data or response bytes.
        stages={'admission','recovery-not-admitted','recovery-image-unverified','recovery-runtime-unverified','infra-superseded','game-source-superseded','first-run-unverified','first-request-unverified','first-infra-not-ancestor','first-jobs-incomplete','first-job-unverified','custody-unverified','tunnel-ownership-unverified','admission-changed','dns-ambiguous','dns-not-owned','tunnel-not-healthy','tunnel-config-unverified','dns-race','dns-create-unverified-inspect','dns-create-readback-unverified','dns-rollback-unverified-stop','dns-publish-blocked-rollback-verified','existing-dns-unverified-no-write'}
        print('REGISTERED_BACKEND_DNS_BLOCKED phase='+ (str(error) if str(error) in stages else 'unverified'),file=sys.stderr)
    except Exception:
        print('REGISTERED_BACKEND_DNS_BLOCKED phase=unverified',file=sys.stderr)
    return 1
if __name__=='__main__':raise SystemExit(main())
