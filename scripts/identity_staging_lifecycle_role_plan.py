#!/usr/bin/env python3
"""Read-only, owner-admitted Atlas control-plane role observation for staging."""
import datetime as dt
import json
import os
import sys
from urllib.parse import quote

import staging_dispatch as dispatch
import identity_staging_atlas_role_manager as manager
from identity_staging_atlas_roles import lifecycle_payloads

CONFIRM = 'OBSERVE_STAGING_LIFECYCLE_ROLES'
ACTION = 'identity-lifecycle-role-plan'
URI_KEYS = tuple('IDENTITY_ATLAS_STAGING_'+k+'_URI' for k in ('RUNTIME','INVENTORY','BACKUP'))
KEYS = ('IDENTITY_ATLAS_PROJECT_ID','ATLAS_API_PUBLIC_KEY','ATLAS_API_PRIVATE_KEY') + URI_KEYS


def admitted(env, *, now=None, call=dispatch.gh):
    dispatch.check_context(env,'workflow_dispatch')
    request, issue, infra = (env.get(key,'') for key in ('REQUEST_ID','DISPATCH_ISSUE','INFRA_SHA'))
    dispatch.require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue))
    dispatch.require(infra==env['GITHUB_SHA'] and env.get('CONFIRM')==CONFIRM)
    dispatch.require(env.get('GITHUB_ACTOR')=='github-actions[bot]' and
                     env.get('GITHUB_TRIGGERING_ACTOR')=='github-actions[bot]')
    prefix=f'repos/{dispatch.REPO}'
    current=call(f'{prefix}/issues/{issue}')
    comment=call(f'{prefix}/issues/comments/{request}')
    dispatch.require(current['state']=='open' and 'pull_request' not in current
                     and str(current['number'])==issue and dispatch.owner(current['user'])
                     and current['author_association']=='OWNER')
    dispatch.require(comment['id']==int(request) and dispatch.owner(comment['user'])
                     and comment['author_association']=='OWNER'
                     and comment['issue_url']==f'https://api.github.com/{prefix}/issues/{issue}'
                     and comment['created_at']==comment['updated_at']
                     and comment['body']==f'/shadowops staging {ACTION} {infra}')
    created=dt.datetime.fromisoformat(comment['created_at'].replace('Z','+00:00'))
    dispatch.require(dt.timedelta(0)<=(now or dt.datetime.now(dt.timezone.utc))-created<=dt.timedelta(hours=2))
    dispatch.require(call(f'{prefix}/git/ref/heads/main')['object']['sha']==infra)
    return request,infra


class ReadOnly:
    def __init__(self, client):
        self.client=client

    def request(self, method, path, body=None, allow_missing=False):
        if method!='GET' or body is not None:
            raise ValueError('read-only observation')
        return self.client.request('GET',path,allow_missing=allow_missing)


def role_plan(client, project, uris):
    # Reuse the audited staging cluster/project binding and existing user
    # classification. The wrapper prohibits any write even if reused code
    # were accidentally changed to request one.
    ro=ReadOnly(client)
    roles,users=manager.build_plan(ro,project,uris)
    role_exists={kind:not missing for kind,_,missing in roles}
    assignments={}
    for kind,_,old,_,target in users:
        if old==[{'roleName':target,'databaseName':'admin'}] and role_exists[kind]:
            assignments[kind]='collection-scoped'
        elif all(r['databaseName']=='shadowops_identity_staging' for r in old):
            assignments[kind]='database-scoped'
        else:
            assignments[kind]='other-not-admitted'
    expected={'runtime','inventory','backup'}
    if set(assignments)!=expected:
        raise ValueError('incomplete assignment observation')
    prefix='/api/atlas/v2/groups/'+project+'/customDBRoles/roles/'
    versioned={}
    for role in lifecycle_payloads():
        name=role['roleName']
        current=ro.request('GET',prefix+quote(name,safe=''),allow_missing=True)
        versioned[name]=('missing' if current is None else
                         'exact' if manager.canonical_role(current)==manager.canonical_role(role) else 'conflict')
    return {'existing_assignments':assignments,'versioned_roles':versioned,
            'effective_privileges_verified':False,'journal_verified':False,'writes':0}


def observe(env, *, admit=admitted, factory=manager.Client):
    request,infra=admit(env)
    missing=[{'ATLAS_API_PUBLIC_KEY':'IDENTITY_ATLAS_API_PUBLIC_KEY',
              'ATLAS_API_PRIVATE_KEY':'IDENTITY_ATLAS_API_PRIVATE_KEY'}.get(key,key)
             for key in KEYS if not env.get(key)]
    if missing:
        return {'request_id':request,'infra_sha':infra,'status':'missing-existing-atlas-configuration',
                'missing_configuration_names':missing,'writes':0}
    try:
        client=factory(env['ATLAS_API_PUBLIC_KEY'],env['ATLAS_API_PRIVATE_KEY'])
        result=role_plan(client,env['IDENTITY_ATLAS_PROJECT_ID'],[env[k] for k in URI_KEYS])
    except Exception:
        return {'request_id':request,'infra_sha':infra,'status':'atlas-observation-unverified','writes':0}
    # Recheck exact owner request/main after the read-only response.
    if admit(env)!=(request,infra):
        raise ValueError('observation no longer admitted')
    return {'request_id':request,'infra_sha':infra,'status':'observed',**result}


def main():
    try:
        result=observe(os.environ)
        print('STAGING_LIFECYCLE_ROLE_PLAN '+json.dumps(result,sort_keys=True))
        return 0 if result['status']=='observed' else 1
    except Exception:
        print('STAGING_LIFECYCLE_ROLE_PLAN_BLOCKED',file=sys.stderr)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
