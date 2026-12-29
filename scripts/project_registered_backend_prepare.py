#!/usr/bin/env python3
"""Owner-controlled *prepare only*: exact registered tunnel and runtime Vault.

Read-only host admission/Identity proof precede the first provider mutation.
Existing resources require immutable hash-only custody evidence. Never start a
container, publish DNS/Pages, print private payloads, replace or delete.
"""
import datetime as dt
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error

import staging_dispatch as dispatch
import project_registered_backend as backend
import project_registered_backend_plan as plan
import project_registered_backend_provider as provider
import project_registered_backend_journal as journal
import project_registered_consumer_onboard as consumer
from project_registered_backend_mongo import GameMongoVault, read_verified_candidate, private_uri, URI_KEYS
from project_registered_custody import _read as read_identity
from identity_staging_atlas_role_manager import Client as AtlasClient
from oci_control_plane import config_from_env, verified_run_command_host, DEFAULT_REGION

ROOT=Path(__file__).resolve().parents[1]
PROJECT=backend.controlled_project(os.environ)
SAVE=backend.PROFILES[PROJECT]==backend.SAVE_PROFILE
IDENTITY_RECEIPT='not-used' if SAVE else 'active-proof-exact'
ACTION='backend-prepare'
CONFIRM='PREPARE_REGISTERED_STAGING_BACKEND'
WRAPPER='/usr/local/sbin/shadowops-registered-backend'
IDENTITY_IMAGE='ghcr.io/evilsysadmin/shadowops-identity'
REQUIRED=('IDENTITY_ATLAS_PROJECT_ID','ATLAS_API_PUBLIC_KEY','ATLAS_API_PRIVATE_KEY',*URI_KEYS,
          'OCI_TENANCY_OCID','OCI_USER_OCID','OCI_FINGERPRINT','OCI_PRIVATE_KEY','CLOUDFLARE_ACCOUNT_ID','CLOUDFLARE_API_TOKEN')
TERMINAL={'SUCCEEDED','FAILED','TIMED_OUT','CANCELED','EXPIRED'}

class Blocked(ValueError): pass

def require(ok,reason='admission-blocked'):
    if not ok:raise Blocked(reason)

def phase(reason,operation):
    try:return operation()
    except Blocked:raise
    except Exception:raise Blocked(reason) from None

def admitted(env,*,now=None,call=dispatch.gh):
    dispatch.check_context(env,'workflow_dispatch')
    request,issue,infra,source=(env.get(key,'') for key in ('REQUEST_ID','DISPATCH_ISSUE','INFRA_SHA','SOURCE_SHA'))
    require(dispatch.NUMBER.fullmatch(request) and dispatch.NUMBER.fullmatch(issue) and infra==env['GITHUB_SHA']
        and dispatch.SHA.fullmatch(source) and env.get('PROJECT')==PROJECT and env.get('CONFIRM')==CONFIRM
        and env.get('GITHUB_ACTOR')=='github-actions[bot]' and env.get('GITHUB_TRIGGERING_ACTOR')=='github-actions[bot]')
    prefix='repos/'+dispatch.REPO
    current=call(prefix+'/issues/'+issue);comment=call(prefix+'/issues/comments/'+request)
    require(current['state']=='open' and 'pull_request' not in current and str(current['number'])==issue
        and dispatch.owner(current['user']) and current['author_association']=='OWNER')
    require(comment['id']==int(request) and dispatch.owner(comment['user']) and comment['author_association']=='OWNER'
        and comment['issue_url']=='https://api.github.com/'+prefix+'/issues/'+issue
        and comment['created_at']==comment['updated_at']
        and comment['body']==f'/shadowops staging {ACTION} {PROJECT} {infra} {source}')
    created=dt.datetime.fromisoformat(comment['created_at'].replace('Z','+00:00'))
    require(dt.timedelta(0)<=(now or dt.datetime.now(dt.timezone.utc))-created<=dt.timedelta(hours=2))
    require(call(prefix+'/git/ref/heads/main')['object']['sha']==infra,'infra-superseded')
    repo=call('repos/evilsysadmin/'+PROJECT)
    require(repo.get('id')==backend.target(PROJECT)['source_repository_id'] and repo.get('full_name')=='evilsysadmin/'+PROJECT
        and repo.get('private') is False and repo.get('default_branch')=='main'
        and call('repos/evilsysadmin/'+PROJECT+'/git/ref/heads/main')['object']['sha']==source,'game-source-superseded')
    return request,infra,source

IDENTITY_READ_RETRY_DELAYS=(5,10)
IDENTITY_TRANSIENT_HTTP=frozenset({429,502,503,504})


def read_public_identity(public, *, recheck=lambda:None, pause=time.sleep):
    # Fixed GET-only observation; the caller checks the exact signed tuple.
    # Retrying a failed read must never repeat an OCI/provider mutation.
    for attempt in range(len(IDENTITY_READ_RETRY_DELAYS)+1):
        if attempt:
            pause(IDENTITY_READ_RETRY_DELAYS[attempt-1])
            recheck()
        try:
            return public()
        except urllib.error.HTTPError as exc:
            status=exc.code
            exc.close()
            # Status alone is safe; never print the response, URL or headers.
            if status not in IDENTITY_TRANSIENT_HTTP:
                require(type(status) is int and 100<=status<=599,'public-identity-release-unverified')
                raise Blocked('public-identity-release-http-'+str(status)) from None
            reason='http-'+str(status)
        except urllib.error.URLError as exc:
            if not isinstance(exc.reason,(TimeoutError,ConnectionError)):raise
            reason='transport'
        except (TimeoutError,ConnectionError):
            reason='transport'
        if attempt<len(IDENTITY_READ_RETRY_DELAYS):
            print('REGISTERED_BACKEND_IDENTITY_READ_RETRY reason='+reason+' attempt='+str(attempt+1),flush=True)
    raise Blocked('public-identity-release-unavailable')


def identity_release(public=dispatch.identity_release,runner=subprocess.run):
    value=read_public_identity(public);source=value.get('source_sha','')
    require(dispatch.SHA.fullmatch(source) and value=={'service':'shadowops-identity','environment':'staging','source_sha':source},'identity-release-unverified')
    def manifest(ref):
        raw=runner(['docker','buildx','imagetools','inspect',ref,'--format','{{json .Manifest}}'],capture_output=True,check=True,timeout=60).stdout
        require(len(raw)<=131072,'identity-image-unverified');return json.loads(raw)
    digest=manifest(IDENTITY_IMAGE+':staging-'+source).get('digest','')
    require(dispatch.DIGEST.fullmatch(digest) and manifest(IDENTITY_IMAGE+'@'+digest).get('digest')==digest,'identity-image-unverified')
    runner(['gh','attestation','verify','oci://'+IDENTITY_IMAGE+'@'+digest,'--repo',dispatch.REPO,
        '--signer-workflow',dispatch.REPO+'/.github/workflows/identity-service.yml','--source-ref','refs/heads/main','--source-digest',source],
        capture_output=True,check=True,timeout=90)
    require(read_public_identity(public)==value,'identity-source-changed')
    return source,digest

# Only finite diagnostics from the installed root operator may cross OCI's
# text receipt. Never stream sudo, Git, Docker or registry stderr to logs.
HOST_BLOCK_REASONS=(
    'wrapper-absent-or-unsafe','wrapper-hash-mismatch','inspector-exit-unverified','inspector-success-unverified',
    'invalid-request','root-required','untrusted-installed-policy',
    'unexpected-installed-policy-files','installed-wrapper-mismatch',
    'installed-reader-mismatch','untrusted-host-lock','installed-reader-changed',
    'existing-backend-requires-update-admission','host-memory-insufficient',
    'host-disk-insufficient','backend-port-reserved','backend-network-already-exists',
    'installed-policy-source-changed','infra-revision-changed','source-revision-changed',
    'image-attestation-unverified','lock-busy','unverified-host-state')
HOST_BLOCK_PREFIX='REGISTERED_BACKEND_HOST_PLAN_BLOCKED reason='

FIRST_BLOCK_PREFIX='REGISTERED_BACKEND_FIRST_RECEIPT_BLOCKED reason='
FIRST_BLOCK_REASONS=(
    'wrapper-absent-or-unsafe','wrapper-hash-mismatch','first-exit-unverified','first-success-unverified',
    'invalid-request','root-required','untrusted-installed-policy','unexpected-installed-policy-files',
    'installed-wrapper-mismatch','installed-reader-mismatch','untrusted-host-lock','installed-reader-changed',
    'first-release-rollback-unverified-stop','first-release-blocked-rollback-verified',
    'runtime-bundle-unverified','vault-locator-unverified','image-pull-unverified','runtime-identity-binding-unverified',
    'installed-policy-source-changed','infra-revision-changed','source-revision-changed','image-attestation-unverified',
    'existing-backend-requires-update-admission','host-memory-insufficient','host-disk-insufficient',
    'backend-port-reserved','backend-network-already-exists','lock-busy','unverified-host-state')


def first_legacy_text(infra,source,digest,wrapper_sha):
    # Historical command binding ONLY. Never submit this command.
    require(dispatch.SHA.fullmatch(infra) and dispatch.SHA.fullmatch(source) and dispatch.DIGEST.fullmatch(digest)
            and re.fullmatch('[a-f0-9]{64}',wrapper_sha))
    return ('set -eu\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n'
        +f'test -f {WRAPPER} && test ! -L {WRAPPER} && test "$(stat -c %u:%a {WRAPPER})" = 0:755 || exit 1\n'
        +f"printf '%s  %s\n' {wrapper_sha} {WRAPPER} | sha256sum --check --status\n"
        +f'sudo --non-interactive {WRAPPER} first {PROJECT} {infra} {source} {digest}\n')


def host_command(infra,source,digest,wrapper_sha,*,action='inspect'):
    require(action in ('inspect','first') and dispatch.SHA.fullmatch(infra) and dispatch.SHA.fullmatch(source) and dispatch.DIGEST.fullmatch(digest)
            and re.fullmatch('[a-f0-9]{64}',wrapper_sha))
    if action=='first':
        # OCI inline output can omit stderr; only emit a fixed known root
        # marker. Never relay arbitrary Docker, sudo, Vault or provider output.
        cases='|'.join(f"'{FIRST_BLOCK_PREFIX}{reason}'" for reason in FIRST_BLOCK_REASONS)
        script=('set -eu\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n'
            +f"if ! (test -f {WRAPPER} && test ! -L {WRAPPER} && test \"$(stat -c %u:%a {WRAPPER})\" = 0:755); then "
            +f"printf '%s\\n' '{FIRST_BLOCK_PREFIX}wrapper-absent-or-unsafe'; exit 1; fi\n"
            +f"if ! printf '%s  %s\\n' {wrapper_sha} {WRAPPER} | sha256sum --check --status; then "
            +f"printf '%s\\n' '{FIRST_BLOCK_PREFIX}wrapper-hash-mismatch'; exit 1; fi\n"
            +f'if result=$(sudo --non-interactive {WRAPPER} first {PROJECT} {infra} {source} {digest} 2>&1); then\n'
            +"  case \"$result\" in\n  'REGISTERED_BACKEND_FIRST_RECEIPT '{*) printf '%s\\n' \"$result\" ;;\n"
            +f"  *) printf '%s\\n' '{FIRST_BLOCK_PREFIX}first-success-unverified'; exit 1 ;;\n  esac\nelse\n  case \"$result\" in\n"
            +f"  {cases}) printf '%s\\n' \"$result\" ;;\n"+f"  *) printf '%s\\n' '{FIRST_BLOCK_PREFIX}first-exit-unverified' ;;\n"
            +'  esac\n  exit 1\nfi\n')
        require(len(script.encode('ascii'))<=4096,'host-command-text-limit')
        return script
    # OCI text output can omit stderr. Capture it privately and emit a fixed
    # marker for known blocked reasons, not an arbitrary command diagnostic.
    # OCI Run Command inline TEXT is limited to 4 KiB, and returned TEXT to
    # 1 KiB. Share one case arm instead of duplicating the full public marker.
    cases='|'.join(f"'{HOST_BLOCK_PREFIX}{reason}'" for reason in HOST_BLOCK_REASONS)
    script=('set -eu\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n'
        +f"if ! (test -f {WRAPPER} && test ! -L {WRAPPER} && test \"$(stat -c %u:%a {WRAPPER})\" = 0:755); then "
        +f"printf '%s\\n' '{HOST_BLOCK_PREFIX}wrapper-absent-or-unsafe'; exit 1; fi\n"
        +f"if ! printf '%s  %s\\n' {wrapper_sha} {WRAPPER} | sha256sum --check --status; then "
        +f"printf '%s\\n' '{HOST_BLOCK_PREFIX}wrapper-hash-mismatch'; exit 1; fi\n"
        +f'if result=$(sudo --non-interactive {WRAPPER} inspect {PROJECT} {infra} {source} {digest} 2>&1); then\n'
        +"  case \"$result\" in\n  'REGISTERED_BACKEND_HOST_PLAN '{*) printf '%s\\n' \"$result\" ;;\n"
        +f"  *) printf '%s\\n' '{HOST_BLOCK_PREFIX}inspector-success-unverified'; exit 1 ;;\n  esac\nelse\n  case \"$result\" in\n"
        +f"  {cases}) printf '%s\\n' \"$result\" ;;\n"+f"  *) printf '%s\\n' '{HOST_BLOCK_PREFIX}inspector-exit-unverified' ;;\n"
        +'  esac\n  exit 1\nfi\n')
    require(len(script.encode('ascii'))<=4096,'host-command-text-limit')
    return script

class ExistingBackend(Blocked):
    """Verified existing runtime observation is never first eligibility."""
    def __init__(self, observation):
        super().__init__('host-existing-backend-requires-update-admission')
        self.observation=observation


def receipt_unique(pairs):
    value={}
    for key,item in pairs:
        require(key not in value,'host-admission-unverified')
        value[key]=item
    return value


def existing_observation(value,infra,source,digest):
    wanted={'project':PROJECT,'environment':'staging','first_backend_feasible':False,
            'first_receipt_verified':True,'image_digest_verified':True,'runtime_projection':'matched',
            'ready':True,'writes':0,'deployment_authorized':False,'publication_authorized':False,
            'infra_sha':infra,'source_sha':source,'digest':digest,'image_attested':True,
            'vault_verified':False,'identity_verified':False,'tunnel_ownership_verified':False}
    require(isinstance(value,dict) and set(value)==set(wanted)|{'reader_sha'}
            and all(type(value[k]) is type(v) and value[k]==v for k,v in wanted.items())
            and isinstance(value['reader_sha'],str) and dispatch.SHA.fullmatch(value['reader_sha']),
            'host-admission-unverified')
    # Only finite, non-secret flags, no root file contents or local image IDs.
    return {'status':'observed','first_receipt_verified':True,'image_digest_verified':True,
            'runtime_projection':'matched','ready':True,'image_attested':True,
            'writes':0,'deployment_authorized':False,'publication_authorized':False}


def host_receipt(state,content,infra,source,digest,root=ROOT):
    raw=str(getattr(content,'text','') or '').strip();prefix='REGISTERED_BACKEND_HOST_PLAN '
    if state=='SUCCEEDED' and type(getattr(content,'exit_code',None)) is int and content.exit_code==0 and raw.startswith(prefix) and len(raw.encode())<=1024:
        value=json.loads(raw[len(prefix):],object_pairs_hook=receipt_unique);spec=backend.target(PROJECT,root)
        if isinstance(value,dict) and value.get('first_backend_feasible') is False:
            raise ExistingBackend(existing_observation(value,infra,source,digest))
        wanted={'project':PROJECT,'environment':'staging','first_backend_feasible':True,
                'requested_mib':spec['api_memory_mib']+spec['tunnel_memory_mib'],'loopback_port':spec['loopback_port'],
                'deployment_authorized':False,'writes':0,'infra_sha':infra,'source_sha':source,'digest':digest,
                'image_attested':True,'vault_verified':False,'identity_verified':False,'tunnel_ownership_verified':False}
        require(isinstance(value,dict) and set(value)==set(wanted)|{'reader_sha','available_mib','disk_free_mib'}
                and all(type(value[k]) is type(v) and value[k]==v for k,v in wanted.items())
                and dispatch.SHA.fullmatch(value['reader_sha']) and type(value['available_mib']) is int
                and value['available_mib']>=wanted['requested_mib']+1024 and type(value['disk_free_mib']) is int
                and value['disk_free_mib']>=2048,'host-admission-unverified')
        return {'reader_sha':value['reader_sha'],'available_mib':value['available_mib'],'disk_free_mib':value['disk_free_mib']}
    if state=='FAILED' and type(getattr(content,'exit_code',None)) is int and content.exit_code!=0:
        for reason in HOST_BLOCK_REASONS:
            if raw==HOST_BLOCK_PREFIX+reason:
                raise Blocked('host-'+reason)
        raise Blocked('host-failed-output-unverified')
    if state=='TIMED_OUT':raise Blocked('host-command-timed-out')
    if state in {'CANCELED','EXPIRED'}:raise Blocked('host-command-not-executed')
    if state=='SUCCEEDED':raise Blocked('host-success-receipt-unverified')
    raise Blocked('host-admission-unverified')

def host_inspect(sdk,config,request,host,infra,source,digest,wrapper_sha,*,pause=time.sleep,clock=time.monotonic):
    require(verified_run_command_host(sdk,config)==host,'host-binding-changed')
    compartment,instance=host;models=sdk.compute_instance_agent.models
    details=models.CreateInstanceAgentCommandDetails(compartment_id=compartment,execution_time_out_in_seconds=480,
        target=models.InstanceAgentCommandTarget(instance_id=instance),
        content=models.InstanceAgentCommandContent(source=models.InstanceAgentCommandSourceViaTextDetails(text=host_command(infra,source,digest,wrapper_sha)),
        output=models.InstanceAgentCommandOutputViaTextDetails(output_type='TEXT')),display_name='registered-backend-inspect-'+request)
    client=sdk.compute_instance_agent.ComputeInstanceAgentClient(config)
    result=phase('oci-inspect-submit-unverified',lambda:client.create_instance_agent_command(
        create_instance_agent_command_details=details,retry_strategy=sdk.retry.NoneRetryStrategy()).data)
    require(bool(getattr(result,'id',None)),'oci-inspect-submit-unverified')
    deadline=clock()+600
    while clock()<deadline:
        execution=client.get_instance_agent_command_execution(instance_agent_command_id=result.id,instance_id=instance).data
        state=str(getattr(execution,'lifecycle_state','')).upper()
        if state in TERMINAL:return host_receipt(state,getattr(execution,'content',None),infra,source,digest)
        pause(5)
    raise Blocked('host-inspect-timeout')

def operate(env,*,sdk=None,root=ROOT,admit=admitted,image=plan.image_observation,identity=identity_release,
            public=dispatch.identity_release,host_find=verified_run_command_host,inspect_host=host_inspect,
            inspect_identity=consumer.run_once,admit_identity_reader=consumer.source_admission,identity_read=read_identity,mongo_read=read_verified_candidate,
            atlas_factory=AtlasClient,mongo_factory=GameMongoVault,cf_factory=provider.Client,
            tunnel_factory=provider.Tunnel,vault_factory=provider.Vault,journal_factory=journal.Journal,
            mode='prepare',first=None):
    require(mode in ('prepare','first') and (callable(first) if mode=='first' else first is None),'operation-mode-invalid')
    request,infra,source=phase('owner-source-admission',lambda:admit(env))
    require(all(env.get(name) for name in REQUIRED),'missing-staging-configuration')
    candidate=phase('signed-image-admission',lambda:image(source))
    require(candidate.get('status')=='image-attested' and dispatch.DIGEST.fullmatch(candidate.get('digest','')),'signed-image-admission')
    digest=candidate['digest'];identity_source,identity_digest=phase('identity-image-admission',identity)
    require(dispatch.SHA.fullmatch(identity_source) and dispatch.DIGEST.fullmatch(identity_digest),'identity-image-admission')
    def owner_fence():
        require(phase('owner-source-recheck',lambda:admit(env))==(request,infra,source),'owner-source-recheck')
    def source_fence():
        owner_fence()
        observed=phase('public-identity-release',lambda:read_public_identity(public,recheck=owner_fence))
        require(observed=={'service':'shadowops-identity','environment':'staging','source_sha':identity_source},'identity-source-changed')
    if sdk is None:import oci as sdk
    config=phase('oci-config',lambda:config_from_env(sdk,env));require(config.get('region')==DEFAULT_REGION)
    host=phase('host-admission',lambda:host_find(sdk,config))
    source_fence()
    wrapper_hash=hashlib.sha256((root/'host/registered-backend-staging.py').read_bytes()).hexdigest()
    capacity=phase('host-admission',lambda:inspect_host(sdk,config,request,host,infra,source,digest,wrapper_hash))
    reader=capacity.get('reader_sha','');require(dispatch.SHA.fullmatch(reader),'host-admission')
    if not SAVE:
     identity_hash=hashlib.sha256((root/consumer.SOURCE).read_bytes()).hexdigest()
     live=phase('identity-active-admission',lambda:inspect_identity(sdk,config,request,host,'inspect-consumer',infra,None,identity_source,identity_digest,identity_hash))
     identity_reader=live.get('reader_sha','')
     require(live=={'present':True,'active':True,'reader_sha':identity_reader} and dispatch.SHA.fullmatch(identity_reader),'identity-not-active')
     phase('identity-reader-source-admission',lambda:admit_identity_reader(identity_reader,infra,root=root))
    source_fence()
    store=phase('mongo-vault-binding',lambda:mongo_factory(sdk,config,request))
    runtime=phase('runtime-vault-binding',lambda:vault_factory(PROJECT,sdk,config,root=root))
    require(store.vault==runtime.vault and store.compartment==runtime.compartment==host[0],'vault-binding')
    atlas=phase('atlas-configuration',lambda:atlas_factory(env['ATLAS_API_PUBLIC_KEY'],env['ATLAS_API_PRIVATE_KEY']))
    anchors=[env[key] for key in URI_KEYS]
    mongo=phase('mongo-custody-verify',lambda:mongo_read(atlas,env['IDENTITY_ATLAS_PROJECT_ID'],anchors,store,fence=source_fence,root=root))
    require(isinstance(mongo,dict),'mongo-custody-absent');uri=private_uri(mongo)
    require(backend.valid_mongo_uri(uri,backend.target(PROJECT,root)['database']),'mongo-uri-invalid')
    def identity_proof():
        # The save store holds its own credential beside its Mongo principal.
        if SAVE:
            credential=mongo.get('save_service_credential','')
            require(isinstance(credential,str) and backend.SAVE_CREDENTIAL.fullmatch(credential),'save-credential-absent')
            return credential,None,None
        _,_,_,bundle,version,etag=phase('identity-custody-read',lambda:identity_read(sdk,config,store.vault,store.compartment,root=root))
        proof=bundle.get('consumers',{}).get('tactics','')
        require(isinstance(proof,str) and backend.SERVICE_PROOF.fullmatch(proof),'identity-proof-absent')
        return proof,version,etag
    identity_bound=identity_proof()
    def fence():
        source_fence()
        require(identity_proof()==identity_bound,'identity-custody-changed')
        # Mongo credential bytes are stable; full Atlas metadata is checked both
        # before provider writes and after private runtime custody is verified.
        observed=phase('mongo-vault-recheck',store.load)
        require(isinstance(observed,dict) and hmac.compare_digest(json.dumps(observed,sort_keys=True),json.dumps(mongo,sort_keys=True)), 'mongo-custody-changed')
    cf=phase('provider-client',lambda:cf_factory(env['CLOUDFLARE_ACCOUNT_ID'],env['CLOUDFLARE_API_TOKEN']))
    tunnel=phase('provider-contract',lambda:tunnel_factory(PROJECT,cf,root=root))
    ledger=phase('provider-ledger',lambda:journal_factory(PROJECT,env,root=root,**({'read_only':True} if mode=='first' else {})))
    receipts=phase('provider-ledger-read',ledger.lookup)
    owned_tunnel=phase('tunnel-inventory',lambda:tunnel.resolve_owned(receipts.get('tunnel')))
    owned_vault=phase('runtime-vault-inventory',lambda:runtime.resolve_owned(receipts.get('vault')))
    require(tunnel.inspect(owned_tunnel)['dns']=='absent','backend-dns-already-present')
    fence()
    if mode=='first':
        require(set(receipts)=={'tunnel','vault'} and owned_tunnel and owned_vault,'provider-preparation-absent')
        tunnel_id=owned_tunnel
        token=phase('existing-tunnel-token',lambda:tunnel.read_token(tunnel_id))
    else:
        tunnel_id,token=phase('tunnel-prepare-unverified-inspect',lambda:tunnel.prepare(owned_tunnel,fence=fence,
            record=lambda value:ledger.record('tunnel',value,fence=fence)))
    bundle={'schema_version':1,'project':PROJECT,'environment':'staging','mongo_uri':uri,
        ('save_service_credential' if SAVE else 'identity_service_proof'):identity_bound[0],'tunnel_token':token}
    backend.runtime_env(PROJECT,bundle,root=root)
    if mode=='first':
        vault_id=owned_vault
        require(phase('runtime-custody-readback',lambda:runtime.read_exact(vault_id,bundle,fence=fence)) is True,'runtime-custody-readback')
    else:
        vault_id=phase('runtime-custody-unverified-inspect',lambda:runtime.ensure(owned_vault,bundle,fence=fence,
            record=lambda value:ledger.record('vault',value,fence=fence),request_id=request))
    final=phase('provider-readback',ledger.lookup)
    require(final=={'tunnel':journal.resource_hash(PROJECT,'tunnel',tunnel_id),'vault':journal.resource_hash(PROJECT,'vault',vault_id)},'provider-ledger-mismatch')
    observed=phase('tunnel-readback',lambda:tunnel.inspect(tunnel_id));require(observed['tunnel']=='converged' and observed['dns']=='absent','tunnel-readback')
    again=phase('mongo-metadata-recheck',lambda:mongo_read(atlas,env['IDENTITY_ATLAS_PROJECT_ID'],anchors,store,fence=source_fence,root=root))
    require(again==mongo,'mongo-custody-changed');fence()
    started=False
    if mode=='first':
        # No provider writes are possible on the first-release path. Recheck
        # exact owned tunnel and fixed runtime bytes, then run one root command.
        require(tunnel.inspect(tunnel_id)==observed,'tunnel-changed')
        require(runtime.read_exact(vault_id,bundle,fence=fence) is True,'runtime-custody-readback')
        result=phase('first-release-unverified-inspect',lambda:first(sdk,config,request,host,infra,source,digest,wrapper_hash))
        require(result=={'schema_version':1,'project':PROJECT,'environment':'staging','infra_sha':infra,
            'source_sha':source,'digest':digest,'api_ready':True,'tunnel_running':True,'publication_verified':False},'first-release-unverified-inspect')
        started=True;fence()
    return {'request_id':request,'infra_sha':infra,'source_sha':source,'image_digest':digest,'reader_sha':reader,
            'project':PROJECT,'environment':'staging','tunnel':'configured','runtime_custody':'exact',
            'mongo':'metadata-exact','identity':IDENTITY_RECEIPT,'dns':'absent','runtime_started':started,
            'publication_authorized':False}

# The public receipt is constructed *before* opening any private provider
# credential. Never serialize the result of a secret-bearing controller.
PUBLIC_CONTEXT_KEYS=("GITHUB_REPOSITORY","GITHUB_REPOSITORY_ID","GITHUB_REF","GITHUB_EVENT_NAME",
    "GITHUB_RUN_ATTEMPT","GITHUB_SHA","GITHUB_ACTOR","GITHUB_TRIGGERING_ACTOR","REQUEST_ID","DISPATCH_ISSUE",
    "INFRA_SHA","SOURCE_SHA","PROJECT","CONFIRM")

def public_receipt(request,infra,source,digest):
    require(dispatch.NUMBER.fullmatch(request) and dispatch.SHA.fullmatch(infra)
        and dispatch.SHA.fullmatch(source) and dispatch.DIGEST.fullmatch(digest),'receipt-admission')
    return {'request_id':request,'infra_sha':infra,'source_sha':source,'image_digest':digest,
            'project':PROJECT,'environment':'staging','tunnel':'configured','runtime_custody':'exact',
            'mongo':'metadata-exact','identity':IDENTITY_RECEIPT,'dns':'absent','runtime_started':False,
            'publication_authorized':False}

def main():
    try:
        public_env={key:os.getenv(key,"") for key in PUBLIC_CONTEXT_KEYS}
        request,infra,source=phase('public-admission',lambda:admitted(public_env))
        candidate=phase('signed-image-admission',lambda:plan.image_observation(source))
        require(candidate.get('status')=='image-attested','signed-image-admission')
        receipt=public_receipt(request,infra,source,candidate.get('digest',''))
        def admitted_image(current):
            require(current==source,'game-source-superseded')
            return candidate
        result=operate(os.environ,image=admitted_image)
        # Allow only the known metadata result internally, never print it.
        require(isinstance(result,dict) and set(result)==set(receipt)|{'reader_sha'}
                and isinstance(result['reader_sha'],str) and dispatch.SHA.fullmatch(result['reader_sha'])
                and all(type(result[key]) is type(value) and result[key]==value for key,value in receipt.items()),'receipt-mismatch-inspect')
        # Exact SHAs and request IDs already appear in the independently
        # admitted GitHub run/owner comment and hash-only ledger. The public
        # log is a literal closed receipt, with no environment-derived data.
        print('REGISTERED_BACKEND_PREPARED {"project":"'+PROJECT+'","environment":"staging",'
              '"tunnel":"configured","runtime_custody":"exact","mongo":"metadata-exact",'
              '"identity":"'+IDENTITY_RECEIPT+'","dns":"absent","runtime_started":false,"publication_authorized":false}');return 0
    except Blocked as exc:print('REGISTERED_BACKEND_PREPARE_BLOCKED phase='+str(exc),file=sys.stderr)
    except Exception:print('REGISTERED_BACKEND_PREPARE_BLOCKED phase=unverified',file=sys.stderr)
    return 1

if __name__=='__main__':raise SystemExit(main())
