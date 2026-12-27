#!/usr/bin/env python3
"""Independent Football admission and bounded static delivery; no OCI authority."""
from __future__ import annotations
import hashlib
import json
import mimetypes
import os
from pathlib import Path,PurePosixPath
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import football_pages as pages
import project_player_release_notes as notes

REPO='evilsysadmin/football-of-matthias'
WORKFLOW='chess-football-godot-poc.yml'
XI_WORKFLOW='football-xi-endurance.yml'
XI_CHECK='XI · 60s live match and restart recovery'
HOST='staging.football.shadowops.dpdns.org'
BUCKET='chess-studio-assets'
PREFIX='football-of-matthias/staging'
CDN='https://assets.chess-studio.shadowops.dpdns.org'
HEX=re.compile(r'[a-f0-9]{40}')
AUTHENTICATION={'provider':'shadowops-id','audience':'football','required':True}
BUDGET=7_000_000_000
FOOTBALL_BUDGET=536_870_912
PUBLIC_HEADERS={'User-Agent':'ShadowOps-Football-Delivery/1.0 (+https://github.com/evilsysadmin/shadowops-infra)'}

class DeliveryError(ValueError):pass

def github(path):
 prefix='/repos/'+REPO+'/compare/'
 exact_compare=re.fullmatch(re.escape(prefix)+r'[a-f0-9]{40}\.\.\.[a-f0-9]{40}\?per_page=1',path)
 if (not path.startswith('/repos/'+REPO+'/') or '//' in path
     or ('..' in path and exact_compare is None)
     or (path.startswith(prefix) and exact_compare is None)):
  raise DeliveryError('Source path outside Football')
 request=urllib.request.Request('https://api.github.com'+path,headers={'Authorization':'Bearer '+os.environ['GH_TOKEN'],'Accept':'application/vnd.github+json'})
 try:
  with urllib.request.urlopen(request,timeout=25) as response:return json.load(response)
 except Exception:raise DeliveryError('Football source evidence unavailable') from None

def public_release():
 request=urllib.request.Request('https://'+HOST+'/release.json',headers={**PUBLIC_HEADERS,'Cache-Control':'no-cache'})
 try:
  with urllib.request.urlopen(request,timeout=8) as response:return json.loads(response.read(65536))
 except (OSError,ValueError):return None

def verified_push_runs(reader,sha,workflow,needed):
 """Only fully successful main/push workflows for this exact immutable SHA."""
 query=urllib.parse.urlencode({'head_sha':sha,'branch':'main','event':'push','per_page':20})
 result=reader(f'/repos/{REPO}/actions/workflows/{workflow}/runs?'+query)
 for run in result.get('workflow_runs',[]):
  if (run.get('head_sha')!=sha or run.get('head_branch')!='main' or run.get('event')!='push'
      or run.get('status')!='completed' or run.get('conclusion')!='success'):continue
  rid=run.get('id')
  if type(rid) is not int:raise DeliveryError('Invalid source run')
  jobs=reader(f'/repos/{REPO}/actions/runs/{rid}/jobs?per_page=100').get('jobs',[])
  passed={j.get('name') for j in jobs if j.get('status')=='completed'
          and j.get('conclusion')=='success' and j.get('completed_at')}
  if needed<=passed:yield run

def source_head(reader):
 current=reader(f'/repos/{REPO}/commits/main')
 sha=current.get('sha','') if isinstance(current,dict) else ''
 if not isinstance(sha,str) or not HEX.fullmatch(sha):
  raise DeliveryError('Full source SHA required')
 return sha

def require_ancestor(reader,ancestor,descendant):
 """Prove exact immutable source lineage; never infer ancestry from dates."""
 if any(not isinstance(sha,str) or not HEX.fullmatch(sha) for sha in (ancestor,descendant)):
  raise DeliveryError('Full source SHAs required')
 if ancestor==descendant:return
 proof=reader(f'/repos/{REPO}/compare/{ancestor}...{descendant}?per_page=1')
 if not isinstance(proof,dict):raise DeliveryError('Football ancestry evidence missing')
 base,merge=proof.get('base_commit'),proof.get('merge_base_commit')
 if not (proof.get('status')=='ahead' and type(proof.get('ahead_by')) is int
         and proof['ahead_by']>0 and type(proof.get('behind_by')) is int
         and proof['behind_by']==0 and isinstance(base,dict) and base.get('sha')==ancestor
         and isinstance(merge,dict) and merge.get('sha')==ancestor):
  raise DeliveryError('Football source is not an ancestor of the required revision')

def admit(reader=github,*,source_sha=None):
 # Exact-SHA mode is an offline-tested prerequisite for queued publication.
 # Existing publisher callers still select current main until the live
 # predecessor and R2 cleanup fences have been migrated.
 current=source_head(reader)
 sha=current if source_sha is None else source_sha
 require_ancestor(reader,sha,current)
 # XI lives in a separate workflow: checking only the visual/Web release run
 # could publish a broken or pending 22-player match. Never admit without both.
 if not next(verified_push_runs(reader,sha,XI_WORKFLOW,{XI_CHECK}),None):
  return None
 needed={'Football · required visual gate','Real Chromium · Godot Web boot','Manager · deterministic career and save isolation','validate'}
 for run in verified_push_runs(reader,sha,WORKFLOW,needed):
  rid=run['id']
  artifacts=reader(f'/repos/{REPO}/actions/runs/{rid}/artifacts?per_page=100').get('artifacts',[])
  matches=[a for a in artifacts if a.get('name')=='football-staging-'+sha and a.get('expired') is False]
  if len(matches)!=1:raise DeliveryError('Unique source artifact required')
  artifact=matches[0]
  if not re.fullmatch(r'sha256:[a-f0-9]{64}',artifact.get('digest','')):raise DeliveryError('Artifact digest required')
  if source_sha is not None:
   require_ancestor(reader,sha,source_head(reader))
  return {'source_sha':sha,'run_id':rid,'artifact_id':artifact['id'],'artifact_digest':artifact['digest']}
 return None

def digest_file(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def validate(root,sha):
 if not HEX.fullmatch(sha):raise DeliveryError('Full source SHA required')
 root=root.resolve();manifest=json.loads((root/'delivery.json').read_text())
 if manifest.get('application')!='football-of-matthias' or manifest.get('environment')!='staging' or manifest.get('source_sha')!=sha:
  raise DeliveryError('Wrong source artifact identity')
 entries=manifest.get('files')
 if type(entries) is not dict or not 5<=len(entries)<=400:raise DeliveryError('Bounded artifact manifest required')
 actual={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and p.name!='delivery.json'}
 if actual!=set(entries) or any(p.is_symlink() for p in root.rglob('*')):raise DeliveryError('Extra, missing or symlink artifact file')
 total=0
 for name,item in entries.items():
  path=PurePosixPath(name)
  if path.is_absolute() or '..' in path.parts or path.parts[0] not in {'web','runtime'} or not re.fullmatch(r'[A-Za-z0-9_./-]+',name):raise DeliveryError('Unsafe artifact path')
  file=root/name
  if name=='web/'+notes.PATH and not 1<=file.stat().st_size<=notes.MAX_BYTES:raise DeliveryError('Invalid player release notes size')
  if type(item) is not dict or type(item.get('bytes')) is not int or not 0<=item['bytes']<=100_000_000 or file.stat().st_size!=item['bytes'] or digest_file(file)!=item.get('sha256'):
   raise DeliveryError('Artifact bytes differ from source evidence')
  total+=item['bytes']
 if total>200_000_000:raise DeliveryError('Release exceeds bounded static budget')
 release=json.loads((root/'web/release.json').read_text());runtime=json.loads((root/'web/runtime.json').read_text())
 if release.get('authentication')!=AUTHENTICATION or not (root/'web/_worker.js').is_file():raise DeliveryError('ShadowOps ID edge gate required; anonymous release rejected')
 if release.get('source_sha')!=sha or release.get('application')!='football-of-matthias' or release.get('environment')!='staging' or release.get('runtime')!=runtime:raise DeliveryError('Frontend release differs from runtime')
 if runtime.get('version')!=1 or runtime.get('sourceSha')!=sha or not re.fullmatch(r'[a-f0-9]{16}',runtime.get('release','')):raise DeliveryError('Invalid runtime identity')
 expected=f'{CDN}/{PREFIX}/releases/{runtime["release"]}/index.html'
 if runtime.get('index')!=expected:raise DeliveryError('Runtime URL outside owned Football prefix')
 hashes=hashlib.sha256();runtime_entries={}
 for path in sorted((root/'runtime').rglob('*')):
  if not path.is_file():continue
  name=path.relative_to(root/'runtime').as_posix();raw=path.read_bytes()
  hashes.update(name.encode()+b'\0'+raw)
  runtime_entries[name]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
 if hashes.hexdigest()[:16]!=runtime['release'] or runtime_entries!=release.get('files'):
  raise DeliveryError('Runtime hash does not match immutable pointer')
 note_file=root/'web'/notes.PATH
 if note_file.exists():
  try:
   raw=note_file.read_bytes();notes.validate(raw,sha)
   receipt={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
   if release.get('player_notes')!=receipt:raise ValueError()
  except (OSError,ValueError):raise DeliveryError('Invalid player release notes receipt') from None
 elif 'player_notes' in release:raise DeliveryError('Player release notes receipt lacks its file')
 if not {'index.html','index.js','index.wasm','index.pck'}<=set(runtime_entries):raise DeliveryError('Incomplete Godot runtime')
 if any(p.stat().st_size>25*1024**2 for p in (root/'web').rglob('*') if p.is_file()):raise DeliveryError('Pages static-file budget exceeded')
 return release

# R2 object HTTP metadata: Wrangler's remote upload uses the same
# Cache-Control request header on PUT. Keep this scoped to our release
# objects; do not change shared zone configuration or disable WAF.
RUNTIME_CACHE_CONTROL='public, max-age=31536000, immutable, no-transform'

def r2_request(method,path,*,data=None,content_type='application/json',cache_control=None):
 headers={'Authorization':'Bearer '+pages.required('FOOTBALL_R2_API_TOKEN'),'Content-Type':content_type,'Accept':'application/json','cf-r2-storage-class':'Standard'}
 if cache_control is not None:
  if method!='PUT' or '/objects/'+PREFIX+'/releases/' not in path:
   raise DeliveryError('Runtime cache metadata outside Football release upload')
  headers['Cache-Control']=cache_control
 req=urllib.request.Request(pages.API+path,method=method,data=data,headers=headers)
 try:
  with urllib.request.urlopen(req,timeout=60) as response:body=json.load(response)
 except urllib.error.HTTPError as error:raise DeliveryError('R2 operation rejected HTTP '+str(error.code)) from None
 except (OSError,ValueError):raise DeliveryError('R2 operation unavailable') from None
 if not isinstance(body,dict) or body.get('success') is False:raise DeliveryError('R2 operation failed')
 return body

def inventory(account):
 root=f'/accounts/{account}/r2/buckets/{BUCKET}/objects'
 values={};cursor=None;seen=set()
 for _ in range(100):
  query={'per_page':1000}
  if cursor:query['cursor']=cursor
  response=r2_request('GET',root+'?'+urllib.parse.urlencode(query))
  rows=response.get('result')
  if not isinstance(rows,list):raise DeliveryError('Complete R2 inventory required')
  for row in rows:
   key,size=row.get('key'),row.get('size')
   if type(key) is not str or not key or key in values or type(size) is not int or size<0:raise DeliveryError('Invalid R2 inventory')
   values[key]=size
  info=response.get('result_info',{})
  if info.get('is_truncated') is False or (not info.get('is_truncated') and len(rows)<1000):return values
  cursor=info.get('cursor')
  if not isinstance(cursor,str) or not cursor or cursor in seen:raise DeliveryError('Truncated R2 inventory')
  seen.add(cursor)
 raise DeliveryError('R2 inventory exceeds bounded scan')

def budget(current,additions):
 projected=sum(current.values())+sum(size-current.get(key,0) for key,size in additions.items())
 football=sum(size for key,size in current.items() if key.startswith(PREFIX+'/'))+sum(size-current.get(key,0) for key,size in additions.items())
 if projected>BUDGET or football>FOOTBALL_BUDGET:raise DeliveryError('Always Free headroom exhausted; no upload authorized')
 print(f'FOOTBALL_R2_FREE_CAPACITY projected_bytes={projected} football_bytes={football}')

def publish_runtime(root,sha):
 release=validate(root,sha);account=pages.required('CLOUDFLARE_ACCOUNT_ID')
 if not re.fullmatch('[a-f0-9]{32}',account):raise DeliveryError('Exact Cloudflare account required')
 prefix=PREFIX+'/releases/'+release['runtime']['release']+'/'
 additions={prefix+name:item['bytes'] for name,item in release['files'].items()}
 current=inventory(account)
 try:
  budget(current,additions) # before the first PUT
 except DeliveryError as error:
  if str(error)!='Always Free headroom exhausted; no upload authorized':
   raise
  # No bypass: the verified candidate must still fit after safe automatic GC.
  # Only the already-admitted protected-main publisher may prune obsoletes.
  from football_r2_auto_gc import reclaim_if_needed
  reclaim_if_needed(account,additions,source_sha=sha)
  budget(inventory(account),additions)
 for name,item in release['files'].items():
  path=root/'runtime'/name;key=prefix+name
  # Immutable payloads are never repointed to another game's path.
  content_type={'.wasm':'application/wasm','.pck':'application/octet-stream','.js':'text/javascript; charset=utf-8','.html':'text/html; charset=utf-8'}.get(path.suffix,mimetypes.guess_type(name)[0] or 'application/octet-stream')
  uri=f'/accounts/{account}/r2/buckets/{BUCKET}/objects/'+urllib.parse.quote(key,safe='/-._~')
  r2_request('PUT',uri,data=path.read_bytes(),content_type=content_type,cache_control=RUNTIME_CACHE_CONTROL)
 print('FOOTBALL_R2_IMMUTABLE_RELEASE_UPLOADED source_sha='+sha)

def verify_runtime_bytes(release):
 # All four core objects come from the exact validated source artifact.
 # Stream bounded bytes; a stale CDN object cannot pass on HTTP 200 alone.
 base=release['runtime']['index'].rsplit('/',1)[0]+'/'
 for name in ('index.html','index.js','index.wasm','index.pck'):
  expected=release['files'][name];uri=base+name
  request=urllib.request.Request(uri,headers={**PUBLIC_HEADERS,'Cache-Control':'no-cache, no-transform','Accept-Encoding':'identity'})
  with urllib.request.urlopen(request,timeout=45) as response:
   if response.status!=200 or response.geturl()!=uri:raise DeliveryError('Public runtime HTTP or redirect mismatch: '+name)
   # Report only bounded response metadata, never HTML bodies, cookies or secrets.
   headers=getattr(response,'headers',{})
   details=' expected_bytes='+str(expected['bytes'])+' content_length='+str(headers.get('Content-Length','unknown'))[:32]+' content_encoding='+str(headers.get('Content-Encoding','identity'))[:32]+' content_type='+str(headers.get('Content-Type','unknown'))[:80]+' cache_status='+str(headers.get('CF-Cache-Status','unknown'))[:32]+' cache_control='+str(headers.get('Cache-Control','unknown'))[:120]
   digest=hashlib.sha256();size=0
   while True:
    chunk=response.read(min(262144,expected['bytes']-size+1))
    if not chunk:break
    size+=len(chunk)
    if size>expected['bytes']:raise DeliveryError('Public runtime size mismatch: '+name+details+' observed_at_least='+str(size))
    digest.update(chunk)
   if size!=expected['bytes'] or digest.hexdigest()!=expected['sha256']:
    raise DeliveryError('Public runtime bytes mismatch: '+name+details+' observed_bytes='+str(size))
  print('FOOTBALL_PUBLIC_RUNTIME_BYTES_VERIFIED file='+name+' bytes='+str(size)+' sha256='+expected['sha256'])


def verify_before_publish(root,sha):
 # Validate against trusted artifact, never the CDN's own assertions.
 # R2 can precede edge availability; allow a bounded retry, but do not
 # publish the Pages pointer until every exact byte matches.
 release=validate(root,sha)
 for attempt in range(3):
  try:
   verify_runtime_bytes(release)
   print('FOOTBALL_PREPUBLISH_RUNTIME_BYTES_VERIFIED source_sha='+sha)
   return
  except (OSError,DeliveryError) as error:
   if attempt==2:raise
   reason=str(error) if isinstance(error,DeliveryError) else 'transport '+type(error).__name__
   print('FOOTBALL_PREPUBLISH_RUNTIME_RETRY attempt='+str(attempt+1)+' '+reason)
   time.sleep(5 if attempt==0 else 15)


def verify_public(sha,root):
 if not HEX.fullmatch(sha):raise DeliveryError('Exact source SHA required')
 expected=validate(root,sha)
 deadline=time.monotonic()+420
 while time.monotonic()<deadline:
  current=public_release()
  if current and current.get('application')=='football-of-matthias' and current.get('environment')=='staging' and current.get('source_sha')==sha and current.get('authentication')==AUTHENTICATION:
   runtime=current.get('runtime',{});uri=runtime.get('index','')
   if uri!=f'{CDN}/{PREFIX}/releases/{runtime.get("release")}/index.html' or runtime.get('sourceSha')!=sha:raise DeliveryError('Public runtime identity mismatch')
   if runtime!=expected['runtime'] or current.get('files')!=expected['files'] or ('player_notes' in current)!=('player_notes' in expected) or current.get('player_notes')!=expected.get('player_notes'):
    raise DeliveryError('Public release manifest differs from admitted artifact')
   verify_runtime_bytes(expected)
   print('FOOTBALL_STAGING_PUBLIC_VERIFIED source_sha='+sha+' host='+HOST);return
  time.sleep(8)
 raise DeliveryError('Public Football staging did not converge')

def main():
 action=sys.argv[1]
 if action=='candidate':
  candidate=admit()
  output=Path(os.environ['GITHUB_OUTPUT'])
  if candidate is None:
   with output.open('a') as f:f.write('publish=false\n')
   print('FOOTBALL_WAITING_FOR_SOURCE_CI');return
  current=public_release();publish=os.environ.get('FOOTBALL_FORCE_REDEPLOY')=='true' or not(current and current.get('source_sha')==candidate['source_sha'] and current.get('application')=='football-of-matthias' and current.get('authentication')==AUTHENTICATION)
  with output.open('a') as f:
   for key,value in candidate.items():f.write(f'{key}={value}\n')
   f.write('publish='+str(publish).lower()+'\n')
  print('FOOTBALL_SOURCE_ADMITTED source_sha='+candidate['source_sha']+' publish='+str(publish).lower())
 elif action=='validate':validate(Path(sys.argv[2]),sys.argv[3]);print('FOOTBALL_ARTIFACT_BYTES_VERIFIED')
 elif action=='runtime':publish_runtime(Path(sys.argv[2]),sys.argv[3])
 elif action=='verify-runtime':verify_before_publish(Path(sys.argv[2]),sys.argv[3])
 elif action=='verify':verify_public(sys.argv[2],Path(sys.argv[3]))
 else:raise DeliveryError('Unknown Football delivery operation')

if __name__=='__main__':
 try:main()
 except Exception as error:
  print('FOOTBALL_DELIVERY_BLOCKED '+(str(error) if isinstance(error,DeliveryError) else 'type='+type(error).__name__),file=sys.stderr);raise SystemExit(1)
