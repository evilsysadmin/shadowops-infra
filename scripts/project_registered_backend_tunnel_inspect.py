"""Owner-authorized GET-only diagnostic of an already receipted staging tunnel."""
import datetime as dt
import os
import sys
from urllib.parse import urlsplit

import project_registered_backend as backend
import project_registered_backend_journal as journal
import project_registered_backend_provider as provider
import staging_dispatch as dispatch

PROJECT = backend.controlled_project(os.environ)
CONFIRM = 'INSPECT_REGISTERED_STAGING_TUNNEL'

class Blocked(ValueError):
    pass

def require(condition):
    if not condition:
        raise Blocked('tunnel diagnostic admission blocked')

def admit(env, *, now=None, call=dispatch.gh):
    dispatch.check_context(env, 'workflow_dispatch')
    request, issue, infra, source = (env.get(k,'') for k in ('REQUEST_ID','DISPATCH_ISSUE','INFRA_SHA','SOURCE_SHA'))
    require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue)
            and infra == env['GITHUB_SHA'] and dispatch.SHA.fullmatch(source)
            and env.get('PROJECT') == PROJECT and env.get('CONFIRM') == CONFIRM
            and env.get('GITHUB_ACTOR') == env.get('GITHUB_TRIGGERING_ACTOR') == journal.BOT)
    prefix='repos/'+dispatch.REPO
    current=call(prefix+'/issues/'+issue); comment=call(prefix+'/issues/comments/'+request)
    require(str(current['number'])==issue and current['state']=='open' and 'pull_request' not in current
            and current['author_association']=='OWNER' and dispatch.owner(current['user']))
    require(comment['id']==int(request) and comment['author_association']=='OWNER'
            and dispatch.owner(comment['user']) and comment['created_at']==comment['updated_at']
            and comment['issue_url']==f'https://api.github.com/{prefix}/issues/{issue}'
            and comment['body']==f'/shadowops staging backend-tunnel-inspect {PROJECT} {infra} {source}')
    time=dt.datetime.fromisoformat(comment['created_at'].replace('Z','+00:00'))
    require(dt.timedelta(0)<= (now or dt.datetime.now(dt.timezone.utc))-time<=dt.timedelta(hours=2))
    require(call(prefix+'/git/ref/heads/main')['object']['sha']==infra)
    require(call('repos/evilsysadmin/'+PROJECT+'/git/ref/heads/main')['object']['sha']==source)
    return request,infra,source

class ReadOnlyClient(provider.Client):
    """No mutation or token endpoint. Preserve only bounded HTTP status."""
    def call(self, method, path, payload=None):
        import re
        parsed=urlsplit(path)
        root="/accounts/"+self.account+"/cfd_tunnel"
        require(method=='GET' and payload is None and not parsed.scheme
                and not parsed.netloc and not parsed.fragment
                and (parsed.path in ("/zones",root)
                     or re.fullmatch(r"/zones/[a-f0-9]{32}/dns_records",parsed.path)
                     or re.fullmatch(re.escape(root)+r"/[a-f0-9-]{36}/configurations",parsed.path)))
        return super().call(method,path,payload)

def shape(tunnel, owned):
    row=tunnel.tunnel(owned)
    dns=tunnel.dns(tunnel.zone(),owned)
    # No provider data values besides closed, predefined comparisons traverse stdout.
    if row.get('status')=='inactive': print('TUNNEL_STATE inactive')
    elif row.get('status')=='healthy': print('TUNNEL_STATE healthy')
    elif row.get('status')=='down': print('TUNNEL_STATE down')
    elif row.get('status')=='degraded': print('TUNNEL_STATE degraded')
    else: print('TUNNEL_STATE unverified')
    if row.get('connections')==[]: print('TUNNEL_CONNECTIONS empty')
    elif 'connections' not in row: print('TUNNEL_CONNECTIONS absent')
    elif row.get('connections') is None: print('TUNNEL_CONNECTIONS null')
    else: print('TUNNEL_CONNECTIONS nonempty-or-unverified')
    if dns=='absent': print('TUNNEL_DNS absent')
    else: print('TUNNEL_DNS present')
    try:
        value=tunnel.client.call('GET',tunnel.tunnels+'/'+owned+'/configurations')['result']
    except provider.ProviderHTTPBlocked as error:
        if error.status==404: print('TUNNEL_CONFIGURATION http-404')
        elif error.status==403: print('TUNNEL_CONFIGURATION http-403')
        elif error.status==400: print('TUNNEL_CONFIGURATION http-400')
        else: print('TUNNEL_CONFIGURATION http-other')
        return
    except provider.ProviderBlocked:
        print('TUNNEL_CONFIGURATION provider-request-blocked')
        return
    if value is None:
        print('TUNNEL_CONFIGURATION null-result')
        return
    if not isinstance(value,dict):
        print('TUNNEL_CONFIGURATION malformed')
        return
    if value.get('tunnel_id')!=owned or value.get('source')!='cloudflare':
        print('TUNNEL_CONFIGURATION ownership-mismatch')
        return
    if type(value.get('version')) is int and value['version']==0: print('TUNNEL_VERSION zero')
    elif type(value.get('version')) is int and value['version']>0: print('TUNNEL_VERSION positive')
    else: print('TUNNEL_VERSION unverified')
    config=value.get('config')
    if config==tunnel.config:
        print('TUNNEL_CONFIGURATION exact')
        return
    if config is None:
        print('TUNNEL_CONFIGURATION null-config')
        return
    if not isinstance(config,dict):
        print('TUNNEL_CONFIGURATION malformed-config')
        return
    if set(config)-{'ingress','warp-routing','originRequest'}: print('TUNNEL_CONFIG_KEYS unexpected')
    else: print('TUNNEL_CONFIG_KEYS known')
    ingress=config.get('ingress')
    if ingress==tunnel.ingress: print('TUNNEL_INGRESS exact')
    elif ingress==[]: print('TUNNEL_INGRESS empty')
    elif ingress is None: print('TUNNEL_INGRESS absent-or-null')
    elif isinstance(ingress,list) and all(isinstance(x,dict) and x.get('originRequest')=={} for x in ingress) and [{k:v for k,v in x.items() if k!='originRequest'} for x in ingress]==tunnel.ingress:
        print('TUNNEL_INGRESS exact-with-empty-origin-request')
    else: print('TUNNEL_INGRESS different')
    if config.get('warp-routing')=={'enabled':False}: print('TUNNEL_WARP disabled')
    elif config.get('warp-routing') is None: print('TUNNEL_WARP absent-or-null')
    else: print('TUNNEL_WARP different')
    if config.get('originRequest') in ({},None): print('TUNNEL_ORIGIN_REQUEST empty-or-absent')
    else: print('TUNNEL_ORIGIN_REQUEST different')

def operate(env, *, admitted=admit, make_client=ReadOnlyClient, make_journal=journal.Journal):
    expected=admitted(env)
    print('TUNNEL_INSPECTION_OWNER_ADMITTED')
    ledger=make_journal(PROJECT,env,read_only=True)
    receipts=ledger.lookup()
    require('tunnel' in receipts)
    print('TUNNEL_INSPECTION_RECEIPT_VERIFIED')
    client=make_client(env['CLOUDFLARE_ACCOUNT_ID'],env['CLOUDFLARE_API_TOKEN'])
    tunnel=provider.Tunnel(PROJECT,client)
    try:
        owned=tunnel.resolve_owned(receipts['tunnel'])
    except provider.ProviderBlocked as exc:
        # Only known, local exception text maps to literal closed markers.
        if str(exc)=="provider collection incomplete": print('TUNNEL_INSPECTION_COLLECTION_INCOMPLETE')
        elif str(exc)=="provider collection completeness unverified": print('TUNNEL_INSPECTION_COLLECTION_UNVERIFIED')
        elif str(exc)=="tunnel receipt does not match provider inventory": print('TUNNEL_INSPECTION_OWNERSHIP_MISMATCH')
        else: print('TUNNEL_INSPECTION_PROVIDER_UNVERIFIED')
        raise
    require(owned is not None)
    print('TUNNEL_INSPECTION_OWNERSHIP_VERIFIED')
    shape(tunnel,owned)
    require(admitted(env)==expected and ledger.lookup()==receipts)
    print('REGISTERED_TUNNEL_INSPECTION_OK read_only=true')

def main():
    try:
        operate(os.environ)
        return 0
    except Exception:
        print('REGISTERED_TUNNEL_INSPECTION_BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':
    raise SystemExit(main())
