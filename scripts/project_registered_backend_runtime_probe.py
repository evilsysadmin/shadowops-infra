"""Nonprivileged fixed Tactical loopback health observation.

Only three credential-free GETs. No runtime files, Docker socket, sudo,
authentication, player data, or publication authorization.
"""
import json
import re
import time

from oci_control_plane import verified_run_command_host, DEFAULT_REGION

MARKER='REGISTERED_BACKEND_RUNTIME_PROBE '
SHA=re.compile(r'[0-9a-f]{40}\Z')
NUMBER=re.compile(r'[1-9][0-9]{0,18}\Z')
TERMINAL={'SUCCEEDED','FAILED','TIMED_OUT','CANCELED','EXPIRED'}


class Blocked(ValueError):pass


def require(ok):
    if not ok:raise Blocked('runtime-observation-unverified')


def command(source):
    require(isinstance(source,str) and SHA.fullmatch(source))
    return """set -eu
PATH=/usr/bin:/bin
export PATH
python3 -I - '"""+source+"""' <<'PYHOST'
import json,sys,urllib.request,urllib.error
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw): return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def get(path,expected=None):
    req=urllib.request.Request('http://127.0.0.1:18084'+path,method='GET',headers={'Accept':'application/json','Cache-Control':'no-cache'})
    try:
        with opener.open(req,timeout=5) as response:
            if expected is None:return response.status==401
            raw=response.read(4097)
            return response.status==200 and len(raw)<=4096 and json.loads(raw)==expected
    except urllib.error.HTTPError as error:
        status=error.code;error.close()
        return expected is None and status==401
    except Exception:return False
ready=get('/api/ready',{'ok':True})
release=get('/api/release',{'service':'tactical-api','environment':'staging','source_sha':sys.argv[1]})
guest=get('/api/save')
print('REGISTERED_BACKEND_RUNTIME_PROBE '+json.dumps({'ready':ready,'release_matches':release,'guest_denied':guest},sort_keys=True))
PYHOST
"""


def receipt(state,content):
    text=getattr(content,'text',None)
    require(state=='SUCCEEDED' and type(getattr(content,'exit_code',None)) is int and content.exit_code==0
        and isinstance(text,str) and len(text.encode())<=1024 and text.strip().startswith(MARKER))
    value=json.loads(text.strip()[len(MARKER):])
    require(isinstance(value,dict) and set(value)=={'ready','release_matches','guest_denied'} and all(type(v) is bool for v in value.values()))
    return {'status':'observed','ready':True if value['ready'] else False,
            'release_matches':True if value['release_matches'] else False,
            'guest_denied':True if value['guest_denied'] else False,
            'writes':0,'image_digest_verified':False,'publication_authorized':False}


def inspect(sdk,config,request,host,source,*,pause=time.sleep,clock=time.monotonic):
    require(config.get('region')==DEFAULT_REGION and isinstance(request,str) and NUMBER.fullmatch(request)
        and verified_run_command_host(sdk,config)==host)
    models=sdk.compute_instance_agent.models
    compartment,instance=host
    details=models.CreateInstanceAgentCommandDetails(compartment_id=compartment,execution_time_out_in_seconds=120,
        target=models.InstanceAgentCommandTarget(instance_id=instance),
        content=models.InstanceAgentCommandContent(source=models.InstanceAgentCommandSourceViaTextDetails(text=command(source)),
            output=models.InstanceAgentCommandOutputViaTextDetails(output_type='TEXT')),display_name='registered-backend-runtime-observe-'+request)
    client=sdk.compute_instance_agent.ComputeInstanceAgentClient(config)
    created=client.create_instance_agent_command(create_instance_agent_command_details=details,
        retry_strategy=sdk.retry.NoneRetryStrategy()).data
    require(bool(getattr(created,'id',None)))
    deadline=clock()+480
    while clock()<deadline:
        result=client.get_instance_agent_command_execution(instance_agent_command_id=created.id,instance_id=instance).data
        state=str(getattr(result,'lifecycle_state','')).upper()
        if state in TERMINAL:return receipt(state,getattr(result,'content',None))
        pause(5)
    raise Blocked('runtime-observation-timeout')
