"""Bounded nonprivileged staging host metadata, not runtime admission."""
import hashlib
import itertools
import json
from pathlib import Path

# Fixed reviewed paths derived from installed operator source. No discovery
# walk, private data reads, Docker access, flock or host mutation.
WRAPPERS={
    'chess':'/usr/local/sbin/chess-studio-deploy',
    'chronicles':'/usr/local/sbin/shadowops-chronicles-api',
    'registered':'/usr/local/sbin/shadowops-registered-backend',
    'identity':'/usr/local/sbin/shadowops-identity-registered-upgrade',
    'runtime-control':'/usr/local/sbin/shadowops-runtime-control',
    'component-control':'/usr/local/sbin/shadowops-staging-component-deploy',
}
# Only installed executable public code already inventoried in Infra. Chess
# belongs to another repo and has no exact trusted source in this checkout.
SOURCES={
    'chronicles':'host/chronicles-api-deploy.py',
    'registered':'host/registered-backend-staging.py',
    'identity':'host/identity-staging-registered-upgrade.py',
    'runtime-control':'host/a1-runtime-control.py',
    'component-control':'host/a1-staging-component-deploy.py',
}

def expected(root=Path(__file__).resolve().parents[1]):
    manifest=json.loads((root/'config/a1-installed/components.json').read_text())
    if manifest.get('owner')!={'uid':0,'gid':0} or manifest.get('environment')!='staging' or manifest.get('mode')!='inventory-only':
        raise ValueError('reviewed wrapper manifest boundary changed')
    rows=[f for c in manifest['components'] for f in c['files']]
    result={}
    for name,source in SOURCES.items():
        matches=[f for f in rows if f['target']==WRAPPERS[name]]
        if matches!=[{'source':source,'target':WRAPPERS[name],'mode':'0755'}]:
            raise ValueError('reviewed wrapper manifest drift')
        raw=(root/source).read_bytes()
        if not 0<len(raw)<=1048576:raise ValueError('reviewed wrapper size invalid')
        result[name]=hashlib.sha256(raw).hexdigest()
    return result

EXPECTED=expected()
LOCKS={
    'chess':'/var/lib/chess-studio/deploy.lock',
    'chronicles':'/var/lib/shadowops/chronicles-api-staging/deploy.lock',
    'registered':'/var/lib/shadowops/registered-backend.lock',
    'identity':'/var/lib/shadowops/identity-staging/registered-image-upgrade.lock',
}
UNITS={
    'chess-watcher':'chess-studio-deploy-watcher.service',
    'chess-signal':'chess-studio-staging-signal.timer',
    'component-timer':'shadowops-a1-components.timer',
    'identity-backup':'identity-atlas-staging-backup-v3.timer',
}
PAIRS=tuple(a+'-vs-'+b for a,b in itertools.combinations(LOCKS,2))
FILE_STATES={'root-file','absent','unsafe','unknown'}
UNIT_STATES={'active','inactive','failed','activating','deactivating','absent','unknown'}
RELATIONS={'distinct','same','unknown'}
DRIFT=FILE_STATES-{'root-file'}|{'match','different','unmanaged'}
HOST_BODY="""import hashlib,itertools,json,os,stat,subprocess
from pathlib import Path
if os.geteuid()==0:raise SystemExit(1)
def meta(path,executable=False):
 p=Path(path)
 try:
  for parent in reversed(p.parents):
   s=os.lstat(parent)
   if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:return ('unsafe',None)
  s=os.lstat(p)
  if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022 or (executable and (s.st_nlink!=1 or not s.st_mode&0o100)):return ('unsafe',None)
  return ('root-file',(s.st_dev,s.st_ino))
 except FileNotFoundError:return ('absent',None)
 except OSError:return ('unknown',None)
def drift(name,path,state):
 if name not in EXPECTED:return 'unmanaged'
 if state!='root-file':return state
 try:
  fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
  with os.fdopen(fd,'rb') as f:
   a=os.fstat(f.fileno())
   if not stat.S_ISREG(a.st_mode) or a.st_uid!=0 or a.st_nlink!=1 or a.st_mode&0o022:return 'unsafe'
   if not 0<a.st_size<=1048576:return 'unknown'
   data=f.read(1048577);b=os.fstat(f.fileno());c=os.lstat(path)
   k=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns,x.st_mode,x.st_uid,x.st_gid,x.st_nlink)
   if len(data)!=a.st_size or k(a)!=k(b) or k(b)!=k(c):return 'unknown'
   return 'match' if a.st_gid==0 and stat.S_IMODE(a.st_mode)==0o755 and hashlib.sha256(data).hexdigest()==EXPECTED[name] else 'different'
 except OSError:return 'unknown'
def unit(name):
 try:
  r=subprocess.run(['/usr/bin/systemctl','show','--no-pager','--property=LoadState','--property=ActiveState',name],capture_output=True,timeout=5)
  if len(r.stdout)>256:return 'unknown'
  rows=r.stdout.decode('ascii').splitlines()
  if len(rows)!=2:return 'unknown'
  values=dict(x.split('=',1) for x in rows)
  if set(values)!={'LoadState','ActiveState'}:return 'unknown'
  if values=={'LoadState':'not-found','ActiveState':'inactive'}:return 'absent'
  if r.returncode==0 and values['LoadState']=='loaded' and values['ActiveState'] in ('active','inactive','failed','activating','deactivating'):return values['ActiveState']
 except (OSError,ValueError,subprocess.SubprocessError):pass
 return 'unknown'
locks={k:meta(p) for k,p in LOCKS.items()}
relations={a+'-vs-'+b:('unknown' if None in (locks[a][1],locks[b][1]) else 'same' if locks[a][1]==locks[b][1] else 'distinct') for a,b in itertools.combinations(locks,2)}
wrappers={k:meta(p,True)[0] for k,p in WRAPPERS.items()}
print(json.dumps({'schema':2,'operator':'nonroot','wrappers':wrappers,'drift':{k:drift(k,p,wrappers[k]) for k,p in WRAPPERS.items()},'locks':{k:v[0] for k,v in locks.items()},'relations':relations,'units':{k:unit(v) for k,v in UNITS.items()}},sort_keys=True,separators=(',',':')))
"""
COMMAND=("set -eu\n/usr/bin/python3 -I - <<'PYHOST'\n"+
         'WRAPPERS='+repr(WRAPPERS)+'\nEXPECTED='+repr(EXPECTED)+'\nLOCKS='+repr(LOCKS)+'\nUNITS='+repr(UNITS)+'\n'+HOST_BODY+'PYHOST\n')


def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('duplicate census key')
        result[key]=value
    return result


def classify(output):
    if len(output.encode())>1024 or len(output.splitlines())!=1:
        raise ValueError('invalid bounded census')
    row=json.loads(output,object_pairs_hook=unique)
    if not isinstance(row,dict) or set(row)!={'schema','operator','wrappers','drift','locks','relations','units'} or type(row['schema']) is not int or row['schema']!=2 or row['operator']!='nonroot':
        raise ValueError('invalid census schema')
    for field,keys,states in [('wrappers',WRAPPERS,FILE_STATES),('drift',WRAPPERS,DRIFT),('locks',LOCKS,FILE_STATES),('relations',PAIRS,RELATIONS),('units',UNITS,UNIT_STATES)]:
        value=row[field]
        if not isinstance(value,dict) or set(value)!=set(keys) or any(type(v) is not str or v not in states for v in value.values()):
            raise ValueError('invalid census fields')
    for name,state in row['wrappers'].items():
        verdict=row['drift'][name]
        if name not in EXPECTED:
            if verdict!='unmanaged':raise ValueError('unmanaged wrapper drift')
        elif state=='root-file':
            if verdict not in ('match','different','unknown','unsafe'):raise ValueError('invalid wrapper drift')
        elif verdict!=state:raise ValueError('inconsistent wrapper drift')
    for a,b in itertools.combinations(LOCKS,2):
        relation=row['relations'][a+'-vs-'+b]
        if (row['locks'][a]==row['locks'][b]=='root-file')!=(relation!='unknown'):
            raise ValueError('invalid lock relation')
    for a,b,c in itertools.combinations(LOCKS,3):
        relations=[row['relations'][x+'-vs-'+y] for x,y in ((a,b),(a,c),(b,c))]
        if relations.count('same')==2 and 'distinct' in relations:
            raise ValueError('inconsistent lock relation')
    # These are observed inode relations, NEVER proof of mutual exclusion,
    # publisher ownership or complete host coverage. Drift is a bounded
    # comparison of only the reviewed public wrappers, never activation permission.
    return 'SHADOWOPS_A1_FLEET_CENSUS '+json.dumps(row,sort_keys=True,separators=(',',':'))+' host_mutations=none runtime_admission=not-verified'
