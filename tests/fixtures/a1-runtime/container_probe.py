"""Fixed local-only Docker fixture queries. No arbitrary path or request data."""
import json
from pathlib import Path
import sys
import urllib.error
import urllib.request

opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
port=int(Path('/tmp/pilot-port').read_text())
if not 1024<=port<=65535:raise SystemExit(1)
def request(path,token=None,save=None):
    headers={} if token is None else {'Cookie':'fixture_session='+token}
    data=None if save is None else json.dumps(save).encode()
    if data is not None:headers['Content-Type']='application/json'
    req=urllib.request.Request(f'http://127.0.0.1:{port}'+path,data=data,headers=headers)
    try:
        with opener.open(req,timeout=2) as r:return r.status,json.loads(r.read(4096))
    except urllib.error.HTTPError as e:
        with e:return e.code,json.loads(e.read(4096))
def require(value):
    if not value:raise ValueError()
try:
    verb=sys.argv[1]
    require(len(sys.argv)==2 and verb in ('health','write-a','check-a','fail-journey','write-after-rollback','check-after-rollback'))
    code,health=request('/health');require(code==200 and health['health']=='pass')
    source=health['release']['source_sha'];require(source in ('a'*40,'b'*40))
    if verb=='health':print('PILOT_CONTAINER_HEALTH '+source)
    else:
        require(request('/save')[0]==401)
        if verb=='fail-journey':require(source=='b'*40 and request('/save','fixture-pilot-only')[0]==503)
        else:
            require(source=='a'*40 and request('/save','fixture-other-only')==(200,{'subject':'other','version':0,'payload':''}))
            if verb in ('write-a','write-after-rollback'):
                value={'version':1,'payload':'checkpoint-a'} if verb=='write-a' else {'version':2,'payload':'after-rollback'}
                require(request('/save','fixture-pilot-only',value)==(200,{'version':value['version']}))
            if verb in ('check-a','check-after-rollback'):
                expected={'subject':'pilot','version':1,'payload':'checkpoint-a'} if verb=='check-a' else {'subject':'pilot','version':2,'payload':'after-rollback'}
                require(request('/save','fixture-pilot-only')==(200,expected))
        print('PILOT_CONTAINER_JOURNEY '+verb)
except Exception:raise SystemExit(1) from None
