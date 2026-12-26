import hashlib, io, json, sys, tempfile, unittest, zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import tactical_source_admission as src
import tactical_release_package as pkg
import tactical_staging_publish as pub
import project_player_release_notes as notes
from unittest.mock import patch

SHA='a'*40
class Reader:
 def __init__(self):self.bad_step=False;self.skip_preflight=False
 def get(self,path):
  if path.endswith('/commits/main'):return {'sha':SHA}
  if '/workflows/' in path:return {'workflow_runs':[{'head_sha':SHA,'head_branch':'main','event':'push','status':'completed','conclusion':'success','id':42}]}
  if '/jobs?' in path:return {'jobs':[{'name':'validate','status':'completed','conclusion':'success','completed_at':'now','steps':[{'name':name,'status':'completed','conclusion':'skipped' if (self.bad_step and name=='Browser smoke') or (self.skip_preflight and name=='Verify protected staging distribution contract') else 'success'} for name in src.REQUIRED_STEPS]}]}
  if '/artifacts?' in path:return {'artifacts':[{'name':src.ARTIFACT+SHA,'expired':False,'id':5,'size_in_bytes':123,'digest':'sha256:'+'b'*64}]}
  raise AssertionError(path)
def archive(path,sha=SHA,extra=None):
 with zipfile.ZipFile(path,'w') as z:
  for name,data in {'index.html':'<html></html>','assets/app.js':'console.log(1)','release.json':json.dumps({'source_sha':sha}),**(extra or {})}.items():z.writestr(name,data)
 return 'sha256:'+hashlib.sha256(path.read_bytes()).hexdigest()

class DeliveryTests(unittest.TestCase):
 def test_exact_green_private_source_and_required_steps(self):
  r=Reader();self.assertEqual(src.admit(r,SHA)['artifact_id'],5)
  r.bad_step=True
  with self.assertRaises(src.AdmissionError):src.admit(r,SHA)
 def test_legacy_reader_reuses_bounded_metadata_transport(self):
  from unittest.mock import MagicMock
  from urllib.error import HTTPError
  with self.assertRaises(src.AdmissionError):
   src.GithubReader('')
  reader=src.GithubReader('synthetic-read-token')
  self.assertIsInstance(reader,src.shared.GithubEvidenceReader)
  self.assertEqual(reader.policy,src.POLICY)
  opener=MagicMock()
  response=opener.open.return_value.__enter__.return_value
  response.status=200
  response.read.return_value=json.dumps({'sha':SHA}).encode()
  with patch.object(reader,'opener',opener):
   self.assertEqual(src.current_sha(reader),SHA)
   request=opener.open.call_args.args[0]
   self.assertEqual(request.full_url,'https://api.github.com/repos/'+src.SOURCE+'/commits/main')
   self.assertEqual(request.get_method(),'GET')
   self.assertEqual(request.get_header('Authorization'),'Bearer synthetic-read-token')
   response.read.assert_called_once_with(2_000_001)
   for path in ('/repos/'+src.SOURCE+'/actions/artifacts/5/zip',
                '/repos/'+src.SOURCE+'/contents/index.html',
                '/repos/evilsysadmin/other/commits/main'):
    with self.assertRaises(src.AdmissionError):reader.get(path)
   self.assertEqual(opener.open.call_count,1)
   opener.open.side_effect=HTTPError(request.full_url,302,'synthetic-secret-detail',{},None)
   with self.assertRaises(src.AdmissionError) as failure:src.current_sha(reader)
   self.assertNotIn('synthetic-secret-detail',str(failure.exception))
  request=src.shared.urllib.request.Request('https://api.github.com')
  with self.assertRaisesRegex(src.AdmissionError,'Unexpected GitHub evidence redirect'):
   src.shared._NoRedirect().redirect_request(request,None,302,'Found',{},'https://example.invalid')

 def test_package_protects_source_and_refuses_wrong_revision_or_worker(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip';receipt=archive(z)
   result=pkg.prepare(z,receipt,SHA,root/'out')
   self.assertEqual(result,pkg.verify(root/'out',SHA,receipt))
   self.assertEqual(result['authentication']['audience'],'tactical')
   self.assertEqual((root/'out'/'_worker.js').read_bytes(),pkg.EDGE.read_bytes())
   for i,(sha,extra) in enumerate([('b'*40,None),(SHA,{'_worker.js':'evil'}),(SHA,{'../evil':'evil'})]):
    receipt=archive(z,sha,extra)
    with self.assertRaises(pkg.PackageError):pkg.prepare(z,receipt,SHA,root/str(i))
 def test_optional_player_notes_preserved_and_bound_to_source_manifest(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip'
   value={"schema":1,"source_sha":SHA,"entries":[{"id":"inventory-overlay","kind":"improvement","text":"Abrir almacén sin salir."}]}
   data=json.dumps(value,ensure_ascii=False).encode()
   receipt=archive(z,extra={notes.PATH:data})
   result=pkg.prepare(z,receipt,SHA,root/'out')
   self.assertEqual((root/'out'/notes.PATH).read_bytes(),data)
   self.assertEqual(result["files"][notes.PATH],pkg.manifests.file_receipt(data))
   self.assertEqual(result,pkg.verify(root/'out',SHA,receipt))
   (root/'out'/notes.PATH).write_bytes(data+b" ")
   with self.assertRaises(pkg.PackageError):pkg.verify(root/'out',SHA,receipt)
   # Legacy candidate still publishes byte-for-byte without the optional file.
   receipt=archive(z)
   result=pkg.prepare(z,receipt,SHA,root/'legacy')
   self.assertNotIn(notes.PATH,result["files"])
   self.assertEqual(result,pkg.verify(root/'legacy',SHA,receipt))
 def test_player_notes_reject_stale_malformed_or_oversized_data_before_extract(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip'
   row={"id":"inventory-overlay","kind":"fix","text":"El botón Cerrar vuelve."}
   valid={"schema":1,"source_sha":SHA,"entries":[row]}
   invalid=[{"source_sha":"b"*40},{"schema":True},{"entries":[row,row]},
            {"entries":[{**row,"text":"<script>"}]},{"entries":[{**row,"text":"http://example.invalid"}]},
            {"entries":[{**row,"text":"bad\ntext"}]},{"entries":[{**row,"text":"x"*161}]},
            {"entries":[{**row,"kind":"other"}]},{"entries":[{**row,"id":"Bad ID"}]},
            {"entries":[{**row,"extra":"x"}]},{"entries":[{**row,"id":str(i)} for i in range(13)]},
            {"unexpected":"x"}]
   payloads=[json.dumps({**valid,**change}) for change in invalid]+['{"schema":1,"schema":1}', 'x'*4097]
   for i,data in enumerate(payloads):
    receipt=archive(z,extra={notes.PATH:data})
    target=root/f'blocked-{i}'
    with self.assertRaises(pkg.PackageError):pkg.prepare(z,receipt,SHA,target)
    self.assertFalse(target.exists())
   # No arbitrary new JSON locations: only the reviewed optional filename.
   receipt=archive(z,extra={'assets/arbitrary.json':'{}'})
   with self.assertRaises(pkg.PackageError):pkg.prepare(z,receipt,SHA,root/'unreviewed')
 def test_tactical_delegates_to_shared_protected_web_profile(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip';receipt=archive(z)
   original=pkg.protected.prepare
   with patch.object(pkg.protected,'prepare',wraps=original) as prepare:
    result=pkg.prepare(z,receipt,SHA,root/'out')
    self.assertEqual(prepare.call_args.kwargs['application'],'tactical-shadowops')
    self.assertIs(prepare.call_args.kwargs['trusted_worker'],pkg.trusted_worker)
    self.assertIs(prepare.call_args.kwargs['load_archive'],src.load_verified_archive)
   self.assertEqual(result,pkg.verify(root/'out',SHA,receipt))
   other={'provider':'shadowops-id','audience':'another-game','required':True}
   with self.assertRaises(pkg.PackageError):
    pkg.protected.verify(root/'out',SHA,receipt,application='another-game',
                         authentication=other,trusted_worker=pkg.trusted_worker,error=pkg.PackageError)
 def test_shared_profile_rejects_noncanonical_archive_paths(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip'
   for i,name in enumerate(['assets//app.js','assets/./extra.js','_worker.js']):
    receipt=archive(z,extra={name:'unexpected'})
    with self.assertRaises(pkg.PackageError):pkg.prepare(z,receipt,SHA,root/str(i))
    self.assertFalse((root/str(i)).exists())
 def test_generated_worker_is_authoritative_only_with_exact_reference_parity(self):
  with patch.object(pkg.workers,'render_registered',wraps=pkg.workers.render_registered) as render:
   self.assertEqual(pkg.trusted_worker(),pkg.EDGE.read_bytes())
   render.assert_called_once_with('tactical-shadowops')
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip';receipt=archive(z)
   original=pkg.prepare(z,receipt,SHA,root/'out')
   self.assertEqual(original['files']['_worker.js']['sha256'],pkg.digest(pkg.EDGE.read_bytes()))
   for value in (b'unreviewed worker',pkg.EDGE.read_bytes()+b'\n'):
    with patch.object(pkg.workers,'render_registered',return_value=value):
     with self.assertRaisesRegex(pkg.PackageError,'differs from reviewed reference'):
      pkg.prepare(z,receipt,SHA,root/'blocked')
     self.assertFalse((root/'blocked').exists())
     with self.assertRaises(pkg.PackageError):pkg.verify(root/'out',SHA,receipt)
   with patch.object(pkg.workers,'render_registered',side_effect=ValueError('bad catalog')):
    with self.assertRaisesRegex(pkg.PackageError,'Cannot render'):
     pkg.prepare(z,receipt,SHA,root/'blocked')
    self.assertFalse((root/'blocked').exists())
   self.assertEqual(pkg.verify(root/'out',SHA,receipt),original)

 def test_shared_manifest_rejects_duplicate_fields_and_noncanonical_types(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip';receipt=archive(z)
   original=pkg.prepare(z,receipt,SHA,root/'out')
   path=root/'out'/'release.json'
   for change in ({'schema':True},{'authentication':{**pkg.AUTH,'required':1}},
                  {'source_repository':'unexpected'}, {'environment':'production'}):
    path.write_text(json.dumps({**original,**change}))
    with self.assertRaises(pkg.PackageError):pkg.verify(root/'out',SHA,receipt)
   path.write_text('{"schema":1,'+json.dumps(original)[1:])
   with self.assertRaises(pkg.PackageError):pkg.verify(root/'out',SHA,receipt)
   pkg.manifests.write_manifest(path,original)
   self.assertEqual(pkg.verify(root/'out',SHA,receipt),original)
   self.assertFalse(pkg.manifests.matches_file({'sha256':pkg.digest(b'x'),'bytes':True},b'x'))

 def test_package_uses_verified_snapshot_even_if_original_zip_changes(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip';receipt=archive(z)
   original=src.load_verified_archive
   def replace_after_validation(path,digest):
    result=original(path,digest)
    archive(path,extra={'assets/app.js':'unverified bytes','_worker.js':'unexpected worker'})
    return result
   with patch.object(src,'load_verified_archive',side_effect=replace_after_validation) as load:
    result=pkg.prepare(z,receipt,SHA,root/'out')
    load.assert_called_once_with(z,receipt)
   self.assertEqual((root/'out'/'assets/app.js').read_bytes(),b'console.log(1)')
   self.assertEqual((root/'out'/'_worker.js').read_bytes(),pkg.EDGE.read_bytes())
   self.assertEqual(pkg.verify(root/'out',SHA,receipt),result)

 def test_first_activation_requires_absent_resources_and_live_issuer(self):
  inventory={'project':'absent','domain':'absent','dns':'absent'}
  with patch.object(pub.readiness,'inspect',return_value=inventory):
   self.assertEqual(pub.plan_automatic_release(None,SHA,check_issuer=lambda:None),{'publish':True,'reason':'first-activation'})
   def unexpected_issuer():
    raise AssertionError('ordinary release must not enter first activation')
   with self.assertRaises(pub.ReadinessBlocked) as blocked:
    pub.plan_automatic_release(None,SHA,check_issuer=unexpected_issuer,existing_only=True)
   self.assertEqual(blocked.exception.stage,'explicit-first-activation-required')
   with self.assertRaises(RuntimeError):pub.plan_automatic_release(None,SHA,check_issuer=lambda:(_ for _ in ()).throw(RuntimeError()))
  with patch.object(pub.readiness,'inspect',return_value={**inventory,'project':'present'}):
   with self.assertRaises(pub.ProvisionError):pub.plan_automatic_release(None,SHA,check_issuer=lambda:None)

 def test_existing_release_recovers_after_guest_probe_failure_without_reupload(self):
  from contextlib import redirect_stderr, redirect_stdout
  plan=pub.plan_automatic_release
  inventory={'project':'present','domain':'present','dns':'present'}
  alias='staging-test.pages.dev'
  canonical=SHA  # the previous upload committed before its guest check failed
  status=503
  def read(address):
   if alias in address:return 404
   return status if address.endswith('/release.json') else 401
  def audit(client,expected):
   if canonical!=expected:raise pub.ReleaseAlignmentBlocked('source-mismatch',canonical)
   return canonical
  def run(path):
   stdout,stderr=io.StringIO(),io.StringIO()
   with patch.dict(pub.os.environ,{'GITHUB_OUTPUT':str(path)}), redirect_stdout(stdout), redirect_stderr(stderr):
    result=pub.main()
   return result,stdout.getvalue(),stderr.getvalue()
  with tempfile.TemporaryDirectory() as tmp, patch.object(sys,'argv',['publish','auto-plan',SHA,'--existing-only']), patch.object(pub,'Client'), patch.object(pub.readiness,'inspect',return_value=inventory), patch.object(pub,'require_private'), patch.object(pub,'require_existing_binding'), patch.object(pub,'actual_alias_hosts',return_value=[alias]), patch.object(pub,'audit_canonical_release',side_effect=audit) as canonical_probe, patch.object(pub,'plan_automatic_release',side_effect=lambda client,sha,**kw:plan(client,sha,read_status=read,check_issuer=lambda:None,**kw)):
   path=Path(tmp)/'blocked'
   result,out,err=run(path)
   self.assertEqual(result,1)
   self.assertIn('stage=guest-custom-release observed=503',err)
   self.assertNotIn('SHA_VERIFIED',out)
   self.assertFalse(path.exists())
   canonical_probe.assert_not_called()
   status=401
   path=Path(tmp)/'current'
   result,out,err=run(path)
   self.assertEqual(result,0,err)
   self.assertEqual(path.read_text(),'publish=false\nreason=current\n')
   self.assertIn(f'TACTICAL_STAGING_CURRENT_SHA_VERIFIED source={SHA} deployed={SHA} guest=denied authenticated=not-tested',out)
   self.assertNotIn('PUBLISHED_SHA_VERIFIED',out)
   canonical='b'*40
   path=Path(tmp)/'drift'
   result,out,err=run(path)
   self.assertEqual(result,0,err)
   self.assertEqual(path.read_text(),'publish=true\nreason=source-mismatch\n')
   self.assertNotIn('CURRENT_SHA_VERIFIED',out)

 def test_static_art_is_allowed_but_active_content_is_not(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip'
   receipt=archive(z,extra={'art/briefing/v1/background.webp':'image'})
   pkg.prepare(z,receipt,SHA,root/'out')
   self.assertTrue((root/'out'/'art/briefing/v1/background.webp').is_file())
   for i,name in enumerate(['art/worker.js','art/x.html','art/x.svg','art/.hidden.webp','art/a/../../x.png']):
    receipt=archive(z,extra={name:'unexpected'})
    with self.assertRaises(pkg.PackageError):pkg.prepare(z,receipt,SHA,root/str(i))

 def test_static_sfx_allowed_but_unexpected_audio_paths_are_not(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip'
   receipt=archive(z,extra={'audio/sfx/step-hard-0.wav':'sound','audio/sfx/p226-tail-0.mp3':'sound'})
   pkg.prepare(z,receipt,SHA,root/'out')
   self.assertTrue((root/'out/audio/sfx/step-hard-0.wav').is_file())
   for i,name in enumerate(['audio/sfx/app.js','audio/sfx/.hidden.wav','audio/sfx/nested/x.mp3','audio/other/x.wav']):
    receipt=archive(z,extra={name:'unexpected'})
    with self.assertRaises(pkg.PackageError):pkg.prepare(z,receipt,SHA,root/str(i))

 def test_audio_attribution_is_the_only_markdown_exception(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);z=root/'source.zip'
   receipt=archive(z,extra={'audio/sfx/SOURCES.md':'Attribution'})
   pkg.prepare(z,receipt,SHA,root/'out')
   self.assertEqual((root/'out/audio/sfx/SOURCES.md').read_text(),'Attribution')
   for i,name in enumerate(['audio/sfx/OTHER.md','art/SOURCES.md','SOURCES.md']):
    receipt=archive(z,extra={name:'unexpected'})
    with self.assertRaises(pkg.PackageError):pkg.prepare(z,receipt,SHA,root/str(i))

 def test_distribution_preflight_is_mandatory_for_publication(self):
  r=Reader()
  r.skip_preflight=True
  with self.assertRaises(src.AdmissionError):src.admit(r,SHA)
  r.skip_preflight=False
  self.assertEqual(src.admit(r,SHA)['source_sha'],SHA)

 def test_readiness_diagnostics_distinguish_inactive_identity_and_partial_resources(self):
  with self.assertRaises(pub.ReadinessBlocked) as failure:
   pub.issuer_ready(lambda _: b'unrelated login')
  self.assertEqual(failure.exception.stage,'identity-audience-not-active')
  with patch.object(pub.readiness,'inspect',return_value={'project':'present','domain':'absent','dns':'absent'}):
   with self.assertRaises(pub.ReadinessBlocked) as failure:
    pub.plan_automatic_release(None,SHA)
  self.assertEqual(failure.exception.stage,'incomplete-staging-ownership')
  with self.assertRaises(ValueError):pub.ReadinessBlocked('arbitrary provider data')

 def test_readiness_cli_emits_only_fixed_stage(self):
  from contextlib import redirect_stderr
  output=io.StringIO()
  with patch.object(sys,'argv',['publish','auto-plan',SHA]), patch.object(pub,'Client'), patch.object(pub,'plan_automatic_release',side_effect=pub.ReadinessBlocked('identity-audience-not-active')), redirect_stderr(output):
   self.assertEqual(pub.main(),1)
  self.assertEqual(output.getvalue().strip(),'TACTICAL_STAGING_BLOCKED type=ProvisionError stage=identity-audience-not-active')

 def test_identity_http_rejection_is_not_transport_failure(self):
  import urllib.error
  for code in (400,403,404,429,503):
   def reject(url):
    raise urllib.error.HTTPError(url,code,'synthetic provider message',{},None)
   with self.assertRaises(pub.ReadinessBlocked) as failure:
    pub.issuer_ready(reject)
   self.assertEqual(failure.exception.stage,'identity-http-rejected')
   self.assertEqual(failure.exception.http_status,code)
  def unavailable(url):
   raise urllib.error.URLError('synthetic DNS failure')
  with self.assertRaises(pub.ReadinessBlocked) as failure:
   pub.issuer_ready(unavailable)
  self.assertEqual(failure.exception.stage,'identity-endpoint-unavailable')
  self.assertIsNone(failure.exception.http_status)

 def test_identity_cli_reports_status_without_provider_payload(self):
  from contextlib import redirect_stderr
  output=io.StringIO()
  with patch.object(sys,'argv',['publish','auto-plan',SHA]), patch.object(pub,'Client'), patch.object(pub,'plan_automatic_release',side_effect=pub.ReadinessBlocked('identity-http-rejected',400)), redirect_stderr(output):
   self.assertEqual(pub.main(),1)
  self.assertEqual(output.getvalue().strip(),'TACTICAL_STAGING_BLOCKED type=ProvisionError stage=identity-http-rejected http_status=400')

 def test_jwks_probe_requires_usable_public_key_and_bounded_json(self):
  key={'kty':'OKP','crv':'Ed25519','use':'sig','kid':'key-1','x':'A'*43}
  pub.issuer_keys_ready(lambda url: json.dumps({'keys':[key]}).encode())
  for value in [b'not-json',b'x'*32769,b'null',b'{"keys":[]}',
                json.dumps({'keys':[{**key,'d':'private'}]}).encode(),
                json.dumps({'keys':[key]*21}).encode()]:
   with self.assertRaises(pub.ReadinessBlocked) as failure:
    pub.issuer_keys_ready(lambda _:value)
   self.assertEqual(failure.exception.stage,'identity-jwks-invalid')

 def test_jwks_probe_distinguishes_http_and_transport_without_payload(self):
  import urllib.error
  def reject(url):
   raise urllib.error.HTTPError(url,503,'private provider detail',{},None)
  with self.assertRaises(pub.ReadinessBlocked) as failure:
   pub.issuer_keys_ready(reject)
  self.assertEqual((failure.exception.stage,failure.exception.http_status),('identity-jwks-http-rejected',503))
  def unavailable(url):
   raise urllib.error.URLError('synthetic network failure')
  with self.assertRaises(pub.ReadinessBlocked) as failure:
   pub.issuer_keys_ready(unavailable)
  self.assertEqual(failure.exception.stage,'identity-jwks-unavailable')

 def test_public_probe_receipt_does_not_claim_authenticated_acceptance(self):
  from contextlib import redirect_stdout
  output=io.StringIO()
  with patch.object(pub,'issuer_ready') as login, patch.object(pub,'issuer_keys_ready') as keys, redirect_stdout(output):
   pub.identity_public_probe()
  login.assert_called_once_with()
  keys.assert_called_once_with()
  self.assertIn('authenticated_session=not-tested',output.getvalue())
