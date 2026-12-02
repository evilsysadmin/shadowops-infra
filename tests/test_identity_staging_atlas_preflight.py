import importlib.util
import json
import unittest
import sys
import stat
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))

path=Path(__file__).resolve().parents[1]/'host'/'identity-atlas-staging-preflight.py'
spec=importlib.util.spec_from_file_location('atlas_preflight_host',path)
preflight=importlib.util.module_from_spec(spec);spec.loader.exec_module(preflight)
DIGEST='sha256:'+'a'*64
SHA='b'*40
LABELS=json.dumps({'org.opencontainers.image.revision':SHA,'org.opencontainers.image.source':'https://github.com/evilsysadmin/shadowops-infra'})

class AtlasPreflightTests(unittest.TestCase):
 def test_run_uses_fixed_network_and_readonly_config_and_cleans_up(self):
  calls=[]
  def run(args,timeout=120):
   calls.append(args)
   return LABELS if args[1:3]==['image','inspect'] else ''
  self.assertEqual(preflight.execute(DIGEST,SHA,runner=run,nonce='c'*24),'IDENTITY_ATLAS_PREFLIGHT_OK source_sha='+SHA+' digest='+DIGEST)
  self.assertEqual(calls[-1],['docker','network','rm','shadowops-identity-atlas-probe-'+'c'*24])
  command=next(c for c in calls if c[1:2]==['run'])
  self.assertIn('--read-only',command)
  self.assertIn('--cap-drop',command)
  self.assertIn('type=bind,src=/etc/shadowops/identity-staging/atlas-service.json,dst=/run/secrets/identity-staging.json,readonly',command)
  self.assertEqual(command[-1],'preflight')
  self.assertFalse(any('password' in item.lower() for item in command))
 def test_failed_probe_cleans_network_and_wrong_image_never_creates_one(self):
  calls=[]
  def failed(args,timeout=120):
   calls.append(args)
   if args[1:2]==['run']:raise preflight.PreflightError('synthetic failure')
   return LABELS if args[1:3]==['image','inspect'] else ''
  with self.assertRaises(preflight.PreflightError):preflight.execute(DIGEST,SHA,runner=failed,nonce='d'*24)
  self.assertEqual(calls[-1],['docker','network','rm','shadowops-identity-atlas-probe-'+'d'*24])
  calls=[]
  def wrong(args,timeout=120):
   calls.append(args)
   return '{}' if args[1:3]==['image','inspect'] else ''
  with self.assertRaises(preflight.PreflightError):preflight.execute(DIGEST,SHA,runner=wrong,nonce='e'*24)
  self.assertFalse(any(c[1:3]==['network','create'] for c in calls))

 def test_tactical_candidate_uses_fixed_readonly_mount(self):
  calls=[]
  def run(args,timeout=120):
   calls.append(args)
   return LABELS if args[1:3]==['image','inspect'] else ''
  private=SimpleNamespace(st_mode=stat.S_IFREG|0o400,st_uid=65532,st_size=1024)
  with patch.object(Path,'lstat',return_value=private):
   self.assertEqual(preflight.execute(DIGEST,SHA,runner=run,nonce='f'*24,config_path=preflight.TACTICAL_CONFIG),'IDENTITY_ATLAS_PREFLIGHT_OK source_sha='+SHA+' digest='+DIGEST)
  command=next(c for c in calls if c[1:2]==['run'])
  self.assertIn('type=bind,src=/etc/shadowops/identity-staging/atlas-tactical-service.json,dst=/run/secrets/identity-staging.json,readonly',command)
  self.assertEqual(calls[-1],['docker','network','rm','shadowops-identity-atlas-probe-'+'f'*24])

 def test_tactical_candidate_refuses_unsafe_files_before_docker(self):
  for mode,uid,size in [(stat.S_IFLNK|0o400,65532,1024),(stat.S_IFREG|0o600,65532,1024),(stat.S_IFREG|0o400,0,1024),(stat.S_IFREG|0o400,65532,131073)]:
   calls=[]
   with patch.object(Path,'lstat',return_value=SimpleNamespace(st_mode=mode,st_uid=uid,st_size=size)):
    with self.assertRaises(preflight.PreflightError):
     preflight.execute(DIGEST,SHA,runner=lambda *a,**k:calls.append(a),config_path=preflight.TACTICAL_CONFIG)
   self.assertEqual(calls,[])
  with self.assertRaises(preflight.PreflightError):
   preflight.execute(DIGEST,SHA,runner=lambda *a,**k:self.fail('Unexpected Docker invocation'),config_path='/tmp/atlas-tactical-service.json')
