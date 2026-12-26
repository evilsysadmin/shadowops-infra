#!/usr/bin/env python3
"""Owner-admitted Atlas staging role observation and create-only preparation."""
import datetime as dt
import json
import os
import sys
import time
from urllib.parse import quote

import staging_dispatch as dispatch
import identity_staging_atlas_role_manager as manager
from identity_staging_atlas_roles import lifecycle_payloads, payloads

CONFIRM = 'OBSERVE_STAGING_LIFECYCLE_ROLES'
ACTION = 'identity-lifecycle-role-plan'
PREPARE_ACTION = 'identity-lifecycle-role-prepare'
PREPARE_CONFIRM = 'CREATE_STAGING_LIFECYCLE_ROLE_DEFINITIONS'
PRINCIPAL_ACTION = 'identity-lifecycle-role-principals'
PRINCIPAL_CONFIRM = 'CREATE_STAGING_LIFECYCLE_CANDIDATE_PRINCIPALS'
URI_KEYS = tuple('IDENTITY_ATLAS_STAGING_'+k+'_URI' for k in ('RUNTIME','INVENTORY','BACKUP'))
KEYS = ('IDENTITY_ATLAS_PROJECT_ID','ATLAS_API_PUBLIC_KEY','ATLAS_API_PRIVATE_KEY') + URI_KEYS


def admitted(env, *, now=None, call=dispatch.gh):
    dispatch.check_context(env,'workflow_dispatch')
    request, issue, infra = (env.get(key,'') for key in ('REQUEST_ID','DISPATCH_ISSUE','INFRA_SHA'))
    dispatch.require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue))
    action = {CONFIRM: ACTION, PREPARE_CONFIRM: PREPARE_ACTION, PRINCIPAL_CONFIRM: PRINCIPAL_ACTION}.get(env.get('CONFIRM'))
    dispatch.require(infra==env['GITHUB_SHA'] and action is not None)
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
                     and comment['body']==f'/shadowops staging {action} {infra}')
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


def _read_role_state(client, project, uris):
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
    legacy={manager.ROLE_BY_KIND[kind]: 'exact' if exists else 'missing'
            for kind,exists in role_exists.items()}
    return ({'existing_assignments':assignments,'legacy_roles':legacy,'versioned_roles':versioned,
             'effective_privileges_verified':False,'journal_verified':False,'writes':0}, users)


def role_plan(client, project, uris):
    # Private old-role, scope and username/path snapshot is never in receipt.
    return _read_role_state(client, project, uris)[0]


def definition_payloads():
    legacy = {row['roleName']:row for row in payloads()
              if row['roleName'] in set(manager.ROLE_BY_KIND.values())}
    return {**legacy, **{row['roleName']:row for row in lifecycle_payloads()}}


def definitions(report):
    return {**report['legacy_roles'], **report['versioned_roles']}



def prepare_roles(client, project, uris, *, fence, pause=time.sleep):
    """Only create missing, fixed staging custom role definitions.

    No database-user grant, role modification, account mutation or journal
    creation. Existing database-scoped users are an explicitly supported
    staging predecessor; leave them untouched while expanding new definitions.
    Refuse unknown assignments, conflicts or drift of the private user snapshot.
    After ambiguous mutation, stop; a new request must re-observe definitions.
    """
    before, old_users = _read_role_state(client, project, uris)
    expected = definition_payloads()
    observed = definitions(before)
    assignments = before['existing_assignments']
    if (set(assignments) != {'runtime', 'inventory', 'backup'}
            or not set(assignments.values()) <= {'collection-scoped','database-scoped'}
            or set(observed) != set(expected)
            or not set(observed.values()) <= {'exact', 'missing'}):
        raise ValueError('staging role preparation prerequisites not verified')
    prefix = '/api/atlas/v2/groups/' + project + '/customDBRoles/roles'
    created = []
    fence()
    for name, role in expected.items():
        path = prefix + '/' + quote(name, safe='')
        current = client.request('GET', path, allow_missing=True)
        if current is None:
            # A role disappearing after the original observation is drift,
            # not implicit authorization to recreate or restore it.
            if observed[name] != 'missing':
                raise ValueError('staging role drift')
            fence()
            # Re-observe the complete project and existing user assignments
            # immediately before every POST, including roles not yet created.
            check, users = _read_role_state(client, project, uris)
            current_definitions = definitions(check)
            if (check['existing_assignments'] != assignments or users != old_users
                    or set(current_definitions) != set(expected)
                    or not set(current_definitions.values()) <= {'exact','missing'}
                    or any(current_definitions[old] != 'exact'
                           for old in expected if observed[old] == 'exact' or old in created)):
                raise ValueError('staging role drift')
            if current_definitions[name] == 'missing':
                fence()
                client.request('POST', prefix, role)
                created.append(name)
        elif manager.canonical_role(current) != manager.canonical_role(role):
            raise ValueError('staging role conflict')
        for attempt in range(30):
            current = client.request('GET', path, allow_missing=True)
            if current is not None:
                if manager.canonical_role(current) != manager.canonical_role(role):
                    raise ValueError('staging role conflict')
                break
            if attempt == 29:
                raise ValueError('staging role readback unavailable')
            pause(2)
    after, users = _read_role_state(client, project, uris)
    if (after['existing_assignments'] != assignments or users != old_users
            or definitions(after) != {name: 'exact' for name in expected}):
        raise ValueError('staging role preparation not verified')
    fence()
    return {**after, 'writes':len(created), 'created_roles':created,
            'assignments_changed':False,'account_mutation_authorized':False}


def observe(env, *, admit=admitted, factory=manager.Client):
    request,infra=admit(env)
    if env.get('CONFIRM') == PRINCIPAL_CONFIRM:
        raise ValueError('candidate principals require their distinct protected job')
    missing=[{'ATLAS_API_PUBLIC_KEY':'IDENTITY_ATLAS_API_PUBLIC_KEY',
              'ATLAS_API_PRIVATE_KEY':'IDENTITY_ATLAS_API_PRIVATE_KEY'}.get(key,key)
             for key in KEYS if not env.get(key)]
    if missing:
        return {'request_id':request,'infra_sha':infra,'status':'missing-existing-atlas-configuration',
                'missing_configuration_names':missing,'writes':0}
    prepare = env.get('CONFIRM') == PREPARE_CONFIRM
    def fence():
        if admit(env)!=(request,infra):
            raise ValueError('observation no longer admitted')
    try:
        client=factory(env['ATLAS_API_PUBLIC_KEY'],env['ATLAS_API_PRIVATE_KEY'])
        args = (client, env['IDENTITY_ATLAS_PROJECT_ID'], [env[k] for k in URI_KEYS])
        result=prepare_roles(*args, fence=fence) if prepare else role_plan(*args)
    except Exception:
        # A transport failure after a POST is ambiguous; never report zero
        # writes or automatically retry a potentially completed creation.
        return {'request_id':request,'infra_sha':infra,
                'status':'atlas-role-preparation-unverified' if prepare else 'atlas-observation-unverified',
                'writes':'unverified' if prepare else 0}
    # Recheck exact owner request/main after the read-only response.
    if admit(env)!=(request,infra):
        raise ValueError('observation no longer admitted')
    return {'request_id':request,'infra_sha':infra,'status':'roles-prepared' if prepare else 'observed',**result}


def main():
    try:
        result=observe(os.environ)
        print('STAGING_LIFECYCLE_ROLE_PLAN '+json.dumps(result,sort_keys=True))
        return 0 if result['status'] in ('observed', 'roles-prepared') else 1
    except Exception:
        print('STAGING_LIFECYCLE_ROLE_PLAN_BLOCKED',file=sys.stderr)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
