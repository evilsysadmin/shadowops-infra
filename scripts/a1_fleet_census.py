"""Bounded nonprivileged staging host metadata, not runtime admission."""
import itertools
import json

# Fixed reviewed paths derived from installed operator source. No discovery
# walk, private file reads, Docker access, flock or host mutation.
WRAPPERS={
    'chess':'/usr/local/sbin/chess-studio-deploy',
    'chronicles':'/usr/local/sbin/shadowops-chronicles-api',
    'registered':'/usr/local/sbin/shadowops-registered-backend',
    'identity':'/usr/local/sbin/shadowops-identity-registered-upgrade',
    'runtime-control':'/usr/local/sbin/shadowops-runtime-control',
    'component-control':'/usr/local/sbin/shadowops-staging-component-deploy',
}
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
HOST_BODY="""import itertools,json,os,stat,subprocess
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
print(json.dumps({'schema':1,'operator':'nonroot','wrappers':{k:meta(p,True)[0] for k,p in WRAPPERS.items()},'locks':{k:v[0] for k,v in locks.items()},'relations':relations,'units':{k:unit(v) for k,v in UNITS.items()}},sort_keys=True,separators=(',',':')))
"""
COMMAND=("set -eu\n/usr/bin/python3 -I - <<'PYHOST'\n"+
         'WRAPPERS='+repr(WRAPPERS)+'\nLOCKS='+repr(LOCKS)+'\nUNITS='+repr(UNITS)+'\n'+HOST_BODY+'PYHOST\n')


def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('duplicate census key')
        result[key]=value
    return result


def classify(output):
    if len(output.encode())>4096 or len(output.splitlines())!=1:
        raise ValueError('invalid bounded census')
    row=json.loads(output,object_pairs_hook=unique)
    if not isinstance(row,dict) or set(row)!={'schema','operator','wrappers','locks','relations','units'} or type(row['schema']) is not int or row['schema']!=1 or row['operator']!='nonroot':
        raise ValueError('invalid census schema')
    for field,keys,states in [('wrappers',WRAPPERS,FILE_STATES),('locks',LOCKS,FILE_STATES),('relations',PAIRS,RELATIONS),('units',UNITS,UNIT_STATES)]:
        value=row[field]
        if not isinstance(value,dict) or set(value)!=set(keys) or any(type(v) is not str or v not in states for v in value.values()):
            raise ValueError('invalid census fields')
    for a,b in itertools.combinations(LOCKS,2):
        relation=row['relations'][a+'-vs-'+b]
        if (row['locks'][a]==row['locks'][b]=='root-file')!=(relation!='unknown'):
            raise ValueError('invalid lock relation')
    for a,b,c in itertools.combinations(LOCKS,3):
        relations=[row['relations'][x+'-vs-'+y] for x,y in ((a,b),(a,c),(b,c))]
        if relations.count('same')==2 and 'distinct' in relations:
            raise ValueError('inconsistent lock relation')
    # These are observed inode relations, NEVER proof of mutual exclusion,
    # publisher ownership, complete host coverage or installed source bytes.
    return 'SHADOWOPS_A1_FLEET_CENSUS '+json.dumps(row,sort_keys=True,separators=(',',':'))+' host_mutations=none runtime_admission=not-verified'
