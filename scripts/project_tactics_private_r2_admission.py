"""Owner-bound first private frontend admission after verified staging DNS."""
import datetime as dt
import re
import subprocess
import urllib.error
import urllib.request

import project_registered_backend as backend
import project_registered_backend_dns as dns
import project_registered_backend_journal as journal
import staging_dispatch as dispatch

PROJECT='tactics-of-matthias'
HOST='staging.tactics.shadowops.dpdns.org'
ORIGIN='tactics-api-staging.shadowops.dpdns.org'
DNS_WORKFLOW='.github/workflows/project-registered-backend-dns.yml'

class Blocked(ValueError): pass

def require(ok):
    if not ok: raise Blocked('Tactics private frontend admission blocked')

def admit(env, *, now=None, call=dispatch.gh, ancestor=None, live=dns.probe):
    dispatch.check_context(env,'workflow_dispatch')
    request,issue,infra,source,holding,hreq,release,dns_run=(env.get(k,'') for k in
        ('REQUEST_ID','DISPATCH_ISSUE','INFRA_SHA','SOURCE_SHA','HOLDING_SHA','HOLDING_REQUEST_ID','CONFIRM_RELEASE','DNS_RUN_ID'))
    require(all(dispatch.NUMBER.fullmatch(v) for v in (request,issue,dns_run))
        and infra==env['GITHUB_SHA'] and env.get('REVIEWED_INFRA_SHA')==infra
        and dispatch.SHA.fullmatch(source) and dispatch.SHA.fullmatch(holding)
        and re.fullmatch(r'[a-f0-9]{32}',hreq) and re.fullmatch(r'releases/[a-f0-9]{16}',release)
        and env.get('PROJECT')==PROJECT and env.get('PRIVATE_R2_FIRST_CONFIRM')=='PUBLISH_PRIVATE_R2_STAGING_FIRST'
        and env.get('GITHUB_ACTOR')==env.get('GITHUB_TRIGGERING_ACTOR')==journal.BOT)
    prefix='repos/'+dispatch.REPO
    current=call(prefix+'/issues/'+issue);comment=call(prefix+'/issues/comments/'+request)
    require(str(current['number'])==issue and current['state']=='open' and 'pull_request' not in current
        and current['author_association']=='OWNER' and dispatch.owner(current['user']))
    require(comment['id']==int(request) and comment['author_association']=='OWNER' and dispatch.owner(comment['user'])
        and comment['created_at']==comment['updated_at'] and comment['issue_url']==f'https://api.github.com/{prefix}/issues/{issue}'
        and comment['body']==f'/shadowops staging backend-r2-first {PROJECT} {infra} {source} {holding} {hreq} {release} {dns_run}')
    instant=now or dt.datetime.now(dt.timezone.utc)
    require(dt.timedelta(0)<=instant-journal.moment(comment['created_at'])<=dt.timedelta(hours=2))
    require(call(prefix+'/git/ref/heads/main')['object']['sha']==infra)
    repo=call('repos/evilsysadmin/'+PROJECT)
    require(repo.get('id')==backend.target(PROJECT)['source_repository_id'] and repo.get('full_name')=='evilsysadmin/'+PROJECT
        and repo.get('private') is False and repo.get('default_branch')=='main'
        and call('repos/evilsysadmin/'+PROJECT+'/git/ref/heads/main')['object']['sha']==source)
    run=call(prefix+'/actions/runs/'+dns_run)
    match=re.fullmatch(r'Registered backend DNS tactics-of-matthias ([1-9][0-9]{0,18})',run.get('display_title',''))
    require(match is not None and run.get('id')==int(dns_run) and run.get('event')=='workflow_dispatch'
        and run.get('path')==DNS_WORKFLOW and type(run.get('run_attempt')) is int and run['run_attempt']==1
        and run.get('head_branch')=='main' and dispatch.SHA.fullmatch(run.get('head_sha',''))
        and run.get('repository',{}).get('id')==dispatch.REPO_ID and run.get('head_repository',{}).get('id')==dispatch.REPO_ID
        and journal.bot(run.get('actor')) and journal.bot(run.get('triggering_actor')) and run.get('status')=='completed'
        and run.get('conclusion')=='success')
    prior_id=match.group(1);prior=call(prefix+'/issues/comments/'+prior_id);old=run['head_sha']
    pattern=re.escape(f'/shadowops staging backend-dns {PROJECT} {old} {source} ')+r'[1-9][0-9]{0,18}'
    require(prior.get('id')==int(prior_id) and prior.get('issue_url')==comment['issue_url'] and dispatch.owner(prior.get('user',{}))
        and prior.get('author_association')=='OWNER' and prior.get('created_at')==prior.get('updated_at')
        and re.fullmatch(pattern,prior.get('body',''))
        and journal.moment(prior['created_at'])<=journal.moment(run['created_at'])<=journal.moment(run['updated_at'])<=instant)
    if ancestor is None:
        def ancestor(a,b):return subprocess.run(['git','merge-base','--is-ancestor',a,b],capture_output=True,timeout=30).returncode==0
    require(ancestor(old,infra) is True)
    jobs=call(prefix+'/actions/runs/'+dns_run+'/jobs?per_page=100')
    rows=jobs.get('jobs')
    require(isinstance(rows,list) and jobs.get('total_count')==len(rows) and len(rows)<100)
    actual=[row for row in rows if row.get('name')=='dns']
    require(len(actual)==1 and actual[0].get('run_id')==int(dns_run) and actual[0].get('status')=='completed'
        and actual[0].get('conclusion')=='success')
    require(live(ORIGIN) is True)
    return request,infra,source,dns_run,release

def guest_frontend_api(*,opener=None):
    """Fixed anonymous request; no body read and no session change."""
    req=urllib.request.Request('https://'+HOST+'/api/tactics/runs',method='POST',data=b'{}',
        headers={'Origin':'https://'+HOST,'Content-Type':'application/json','User-Agent':'ShadowOps-Tactics-Frontend-Guest/1.0'})
    try:
        with (opener or urllib.request.build_opener(backend.NoRedirect())).open(req,timeout=10) as r:
            return False
    except urllib.error.HTTPError as error:
        ok=error.code==401;error.close();return ok
    except (OSError,urllib.error.URLError):return False
