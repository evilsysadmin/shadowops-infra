"""Synthetic provider orchestration; no OCI, Cloudflare, Atlas or GitHub writes."""
import datetime as dt
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import project_registered_backend_prepare as p
import project_registered_backend_journal as j
import staging_dispatch as d

INFRA='a'*40;SOURCE='b'*40;READER='c'*40;IDENTITY='d'*40;DIGEST='sha256:'+'1'*64;ID_DIGEST='sha256:'+'2'*64
TUNNEL='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';VAULT='ocid1.vaultsecret.fixture-example'
URI='mongodb+srv://fixture:synthetic@sample.mongodb.net/shadowops_tactics_staging?tls=true&authSource=admin'
UID={'id':d.OWNER_ID,'login':d.OWNER,'type':'User'}

class PrepareTests(unittest.TestCase):
    def test_public_identity_transient_read_retry_is_bounded_and_refenced(self):
        import urllib.error
        from io import BytesIO
        good={'service':'shadowops-identity','environment':'staging','source_sha':IDENTITY}
        unavailable=lambda code:urllib.error.HTTPError('https://fixture.invalid',code,'fixture',{},BytesIO())
        read=Mock(side_effect=[unavailable(503),urllib.error.URLError(TimeoutError()),good])
        delays=[];fence=Mock()
        self.assertEqual(p.read_public_identity(read,recheck=fence,pause=delays.append),good)
        self.assertEqual((read.call_count,fence.call_count,delays),(3,2,[5,10]))
        read=Mock(side_effect=unavailable(502));delays=[];fence.reset_mock()
        with self.assertRaisesRegex(p.Blocked,'^public-identity-release-unavailable$'):
            p.read_public_identity(read,recheck=fence,pause=delays.append)
        self.assertEqual((read.call_count,fence.call_count,delays),(3,2,[5,10]))

    def test_public_identity_hard_failure_or_supersession_never_retries(self):
        import ssl, urllib.error
        from io import BytesIO
        for status in (401,403,404):
            read=Mock(side_effect=urllib.error.HTTPError('https://fixture.invalid',status,'PRIVATE_RESPONSE',{},BytesIO()))
            with self.assertRaisesRegex(p.Blocked,'^public-identity-release-http-'+str(status)+'$'):
                p.read_public_identity(read,pause=Mock(),recheck=Mock())
            self.assertEqual(read.call_count,1)
        for failure in (urllib.error.URLError(ssl.SSLCertVerificationError('fixture')),
                        ValueError('invalid JSON')):
            read=Mock(side_effect=failure);fence=Mock();pause=Mock()
            with self.assertRaises(type(failure)):
                p.read_public_identity(read,recheck=fence,pause=pause)
            self.assertEqual(read.call_count,1);fence.assert_not_called();pause.assert_not_called()
        read=Mock(side_effect=TimeoutError());fence=Mock(side_effect=p.Blocked('owner-source-recheck'))
        with self.assertRaisesRegex(p.Blocked,'^owner-source-recheck$'):
            p.read_public_identity(read,recheck=fence,pause=lambda _:None)
        self.assertEqual(read.call_count,1)

    def test_owner_admission_and_source(self):
        now=dt.datetime.fromisoformat('2026-12-25T10:00:00+00:00')
        env={'GITHUB_REPOSITORY':d.REPO,'GITHUB_REPOSITORY_ID':str(d.REPO_ID),'GITHUB_REF':'refs/heads/main',
             'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':INFRA,'GITHUB_ACTOR':'github-actions[bot]',
             'GITHUB_TRIGGERING_ACTOR':'github-actions[bot]','REQUEST_ID':'7','DISPATCH_ISSUE':'8','INFRA_SHA':INFRA,
             'SOURCE_SHA':SOURCE,'PROJECT':p.PROJECT,'CONFIRM':p.CONFIRM}
        issue={'state':'open','number':8,'user':UID,'author_association':'OWNER'}
        comment={'id':7,'user':UID,'author_association':'OWNER','issue_url':f'https://api.github.com/repos/{d.REPO}/issues/8',
                 'created_at':'2026-12-25T09:59:00Z','updated_at':'2026-12-25T09:59:00Z',
                 'body':f'/shadowops staging backend-prepare {p.PROJECT} {INFRA} {SOURCE}'}
        repo={'id':p.backend.target(p.PROJECT)['source_repository_id'],'full_name':'evilsysadmin/'+p.PROJECT,
              'private':False,'default_branch':'main'}
        call=Mock(side_effect=[issue,comment,{'object':{'sha':INFRA}},repo,{'object':{'sha':SOURCE}}])
        self.assertEqual(p.admitted(env,now=now,call=call),('7',INFRA,SOURCE))
        for bad in ({'PROJECT':'pawn-action'},{'GITHUB_RUN_ATTEMPT':'2'},{'GITHUB_ACTOR':'evilsysadmin'},{'SOURCE_SHA':'x;id'}):
            with self.assertRaises((p.Blocked,d.Blocked)):p.admitted({**env,**bad},now=now,call=Mock())
    def test_host_root_output_is_exact_and_false_flags(self):
        spec=p.backend.target(p.PROJECT)
        candidate={'project':p.PROJECT,'environment':'staging','first_backend_feasible':True,
                   'available_mib':3000,'requested_mib':spec['api_memory_mib']+spec['tunnel_memory_mib'],
                   'disk_free_mib':10000,'loopback_port':spec['loopback_port'],'deployment_authorized':False,'writes':0,
                   'infra_sha':INFRA,'source_sha':SOURCE,'digest':DIGEST,'image_attested':True,'vault_verified':False,
                   'identity_verified':False,'tunnel_ownership_verified':False,'reader_sha':READER}
        def read(value):return p.host_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text='REGISTERED_BACKEND_HOST_PLAN '+json.dumps(value)),INFRA,SOURCE,DIGEST)
        self.assertEqual(read(candidate),{'reader_sha':READER,'available_mib':3000,'disk_free_mib':10000})
        self.assertLessEqual(len(('REGISTERED_BACKEND_HOST_PLAN '+json.dumps(candidate)).encode()),1024)
        with self.assertRaisesRegex(p.Blocked,'host-success-receipt-unverified'):
            p.host_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text='REGISTERED_BACKEND_HOST_PLAN {'+' '*1024+json.dumps(candidate)[1:]),INFRA,SOURCE,DIGEST)
        for bad in ({'first_backend_feasible':False},{'available_mib':1},{'deployment_authorized':True},{'source_sha':READER},{'private':'secret'}):
            with self.assertRaises(p.Blocked):read({**candidate,**bad})
        cmd=p.host_command(INFRA,SOURCE,DIGEST,'e'*64)
        self.assertIn('sha256sum --check --status',cmd);self.assertNotIn(' first ',cmd)
        self.assertLessEqual(len(cmd.encode('ascii')),4096)  # Actual OCI TEXT input limit
    def test_existing_projection_is_distinct_blocked_first_receipt(self):
        candidate={'project':p.PROJECT,'environment':'staging','first_backend_feasible':False,
                   'first_receipt_verified':True,'image_digest_verified':True,'runtime_projection':'matched',
                   'ready':True,'writes':0,'deployment_authorized':False,'publication_authorized':False,
                   'infra_sha':INFRA,'source_sha':SOURCE,'digest':DIGEST,'image_attested':True,
                   'vault_verified':False,'identity_verified':False,'tunnel_ownership_verified':False,'reader_sha':READER}
        def read(value):return p.host_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text='REGISTERED_BACKEND_HOST_PLAN '+json.dumps(value)),INFRA,SOURCE,DIGEST)
        with self.assertRaises(p.ExistingBackend) as caught:read(candidate)
        self.assertTrue(caught.exception.observation['image_digest_verified'])
        self.assertFalse(caught.exception.observation['publication_authorized'])
        self.assertLessEqual(len(('REGISTERED_BACKEND_HOST_PLAN '+json.dumps(candidate)).encode()),1024)
        for bad in ({'image_digest_verified':False},{'publication_authorized':True},{'source_sha':READER},{'private':'secret'}):
            with self.assertRaises(p.Blocked) as caught:read({**candidate,**bad})
            self.assertNotIsInstance(caught.exception,p.ExistingBackend)

    def test_host_failures_are_distinct_and_redacted(self):
        for reason in p.HOST_BLOCK_REASONS:
            with self.assertRaisesRegex(p.Blocked,'^host-'+reason+'$'):
                p.host_receipt('FAILED',SimpleNamespace(exit_code=1,text=p.HOST_BLOCK_PREFIX+reason),INFRA,SOURCE,DIGEST)
        for state,code,raw,reason in (
                ('FAILED',1,'SYNTHETIC_SECRET','host-failed-output-unverified'),
                ('FAILED',1,p.HOST_BLOCK_PREFIX+'lock-busy\nSYNTHETIC_SECRET','host-failed-output-unverified'),
                ('TIMED_OUT',None,'SYNTHETIC_SECRET','host-command-timed-out'),
                ('EXPIRED',None,'SYNTHETIC_SECRET','host-command-not-executed'),
                ('SUCCEEDED',0,'SYNTHETIC_SECRET','host-success-receipt-unverified')):
            with self.assertRaisesRegex(p.Blocked,'^'+reason+'$'):
                p.host_receipt(state,SimpleNamespace(exit_code=code,text=raw),INFRA,SOURCE,DIGEST)

    def test_shell_private_stderr_becomes_only_fixed_stdout(self):
        import hashlib, os, subprocess, tempfile
        with tempfile.TemporaryDirectory() as work:
            tmp=Path(work);wrapper=tmp/'fixture-wrapper';wrapper.write_text('reviewed fixture')
            wrapper.chmod(0o755)
            fake_stat=tmp/'stat';fake_stat.write_text('#!/bin/sh\necho 0:755\n');fake_stat.chmod(0o755)
            fake_sudo=tmp/'sudo';fake_sudo.write_text('#!/bin/sh\necho "$FIXTURE_OUTPUT" >&2\nexit "$FIXTURE_CODE"\n');fake_sudo.chmod(0o755)
            digest=hashlib.sha256(wrapper.read_bytes()).hexdigest()
            with patch.object(p,'WRAPPER',str(wrapper)):
                script=p.host_command(INFRA,SOURCE,DIGEST,digest).replace('PATH=/usr/sbin:/usr/bin:/sbin:/bin','PATH='+str(tmp)+':/usr/bin:/bin')
                def run(output,code):
                    return subprocess.run(['sh','-c',script],env={**os.environ,'FIXTURE_OUTPUT':output,'FIXTURE_CODE':str(code)},capture_output=True,text=True)
                for output,code,wanted in ((p.HOST_BLOCK_PREFIX+'lock-busy',1,'lock-busy'),('SYNTHETIC_SECRET',1,'inspector-exit-unverified'),('SYNTHETIC_SECRET',0,'inspector-success-unverified')):
                    result=run(output,code)
                    self.assertEqual((result.returncode,result.stdout.strip(),result.stderr),(1,p.HOST_BLOCK_PREFIX+wanted,''))
                wrapper.write_text('different fixture');result=run('SYNTHETIC_SECRET',1)
                self.assertEqual(result.stdout.strip(),p.HOST_BLOCK_PREFIX+'wrapper-hash-mismatch')
                wrapper.unlink();result=run('SYNTHETIC_SECRET',1)
                self.assertEqual(result.stdout.strip(),p.HOST_BLOCK_PREFIX+'wrapper-absent-or-unsafe')

    def test_first_transport_captures_fixed_stderr_without_leaking_other_output(self):
        import hashlib, os, subprocess, tempfile
        with tempfile.TemporaryDirectory() as work:
            tmp=Path(work);wrapper=tmp/'fixture-wrapper';wrapper.write_text('reviewed fixture')
            wrapper.chmod(0o755)
            fake_stat=tmp/'stat';fake_stat.write_text('#!/bin/sh\necho 0:755\n');fake_stat.chmod(0o755)
            fake_sudo=tmp/'sudo';fake_sudo.write_text('#!/bin/sh\necho "$FIXTURE_OUTPUT" >&2\nexit "$FIXTURE_CODE"\n');fake_sudo.chmod(0o755)
            digest=hashlib.sha256(wrapper.read_bytes()).hexdigest()
            with patch.object(p,'WRAPPER',str(wrapper)):
                script=p.host_command(INFRA,SOURCE,DIGEST,digest,action='first').replace('PATH=/usr/sbin:/usr/bin:/sbin:/bin','PATH='+str(tmp)+':/usr/bin:/sbin')
                self.assertLessEqual(len(script.encode('ascii')),4096)
                def run(output,code):
                    return subprocess.run(['sh','-c',script],env={**os.environ,'FIXTURE_OUTPUT':output,'FIXTURE_CODE':str(code)},capture_output=True,text=True)
                for output,code,wanted in ((p.FIRST_BLOCK_PREFIX+'runtime-bundle-unverified',1,'runtime-bundle-unverified'),
                    ('PRIVATE_FIXTURE',1,'first-exit-unverified'),('PRIVATE_FIXTURE',0,'first-success-unverified')):
                    result=run(output,code)
                    self.assertEqual((result.returncode,result.stdout.strip(),result.stderr),(1,p.FIRST_BLOCK_PREFIX+wanted,''))
                result=run('REGISTERED_BACKEND_FIRST_RECEIPT {"synthetic":true}',0)
                self.assertEqual((result.returncode,result.stdout.strip(),result.stderr),(0,'REGISTERED_BACKEND_FIRST_RECEIPT {"synthetic":true}',''))

    def fixture(self):
        seen=[];records={};mongo={'fixture':'safe'};proof='soc1_'+'Q'*43
        store=SimpleNamespace(vault='private-vault',compartment='private-comp',load=lambda:mongo)
        def record(kind,value,*,fence):
            fence();seen.append('record-'+kind);records[kind]=j.resource_hash(p.PROJECT,kind,value)
        ledger=SimpleNamespace(lookup=lambda:dict(records),record=record)
        def tunnel_prepare(owned,*,fence,record):
            fence();seen.append('tunnel');record(TUNNEL);return TUNNEL,'Z'*40
        tunnel=SimpleNamespace(resolve_owned=lambda _:None,inspect=lambda owned:{'tunnel':'converged' if owned else 'absent','dns':'absent'},prepare=tunnel_prepare)
        def vault_ensure(owned,bundle,*,fence,record,request_id):
            fence();seen.append('vault');self.assertEqual(bundle['mongo_uri'],URI);self.assertEqual(bundle['identity_service_proof'],proof)
            record(VAULT);return VAULT
        runtime=SimpleNamespace(vault=store.vault,compartment=store.compartment,resolve_owned=lambda _:None,ensure=vault_ensure)
        def host(*a):seen.append('host');return {'reader_sha':READER,'available_mib':3000,'disk_free_mib':10000}
        def identity(*a):
            self.assertIsNone(a[6]);seen.append('identity');return {'present':True,'active':True,'reader_sha':IDENTITY}
        def identity_admit(reader,infra,**kw):self.assertEqual((reader,infra),(IDENTITY,INFRA));seen.append('identity-reader')
        def mongo_read(*a,**kw):seen.append('mongo');return mongo
        def read(*a,**kw):return (None,None,None,{'consumers':{'tactics':proof}},3,'etag')
        kwargs={'sdk':object(),'admit':lambda e:('7',INFRA,SOURCE),'image':lambda s:{'status':'image-attested','digest':DIGEST},
                'identity':lambda:(IDENTITY,ID_DIGEST),'public':lambda:{'service':'shadowops-identity','environment':'staging','source_sha':IDENTITY},
                'host_find':lambda *a:('private-comp','host'),'inspect_host':host,'inspect_identity':identity,'admit_identity_reader':identity_admit,'identity_read':read,
                'mongo_read':mongo_read,'atlas_factory':Mock(),'mongo_factory':lambda *a:store,'cf_factory':Mock(),
                'tunnel_factory':lambda *a,**kw:tunnel,'vault_factory':lambda *a,**kw:runtime,'journal_factory':lambda *a,**kw:ledger}
        return seen,records,kwargs
    def run_fixture(self,kw):
        with patch.object(p,'config_from_env',return_value={'region':p.DEFAULT_REGION}),patch.object(p,'private_uri',return_value=URI):
            return p.operate({key:'fixture' for key in p.REQUIRED},**kw)
    def test_capacity_identity_mongo_before_mutation_and_hash_receipts(self):
        seen,records,kw=self.fixture();result=self.run_fixture(kw)
        self.assertEqual(seen,['host','identity','identity-reader','mongo','tunnel','record-tunnel','vault','record-vault','mongo'])
        self.assertEqual(set(records),{'tunnel','vault'});self.assertFalse(result['runtime_started']);self.assertFalse(result['publication_authorized'])
        self.assertEqual(result['runtime_custody'],'exact');self.assertEqual(result['dns'],'absent')
        self.assertNotIn('private-',str(result));self.assertNotIn(URI,str(result));self.assertNotIn(TUNNEL,str(result))
    def test_inactive_identity_or_failed_host_blocks_provider_writes(self):
        for gate in ('host','identity','identity-reader','mongo'):
            seen,records,kw=self.fixture()
            if gate=='host':kw['inspect_host']=Mock(side_effect=RuntimeError('PRIVATE'))
            if gate=='identity':kw['inspect_identity']=Mock(return_value={'present':True,'active':False})
            if gate=='identity-reader':kw['admit_identity_reader']=Mock(side_effect=RuntimeError('PRIVATE'))
            if gate=='mongo':kw['mongo_read']=Mock(return_value=None)
            with self.assertRaises(p.Blocked):self.run_fixture(kw)
            self.assertNotIn('tunnel',seen);self.assertNotIn('vault',seen);self.assertEqual(records,{})
    def test_first_path_requires_receipts_and_never_mutates_provider(self):
        seen,records,kw=self.fixture()
        original=kw['journal_factory'](None,None)
        tunnel=kw['tunnel_factory'](None,None)
        vault=kw['vault_factory'](None,None,None)
        records.update({'tunnel':j.resource_hash(p.PROJECT,'tunnel',TUNNEL),'vault':j.resource_hash(p.PROJECT,'vault',VAULT)})
        tunnel.resolve_owned=lambda digest:TUNNEL
        vault.resolve_owned=lambda digest:VAULT
        tunnel.read_token=Mock(return_value='Z'*40)
        vault.read_exact=Mock(return_value=True)
        def first(*a):
            seen.append('first')
            return {'schema_version':1,'project':p.PROJECT,'environment':'staging','infra_sha':INFRA,
                'source_sha':SOURCE,'digest':DIGEST,'api_ready':True,'tunnel_running':True,'publication_verified':False}
        kw.update(mode='first',first=first)
        result=self.run_fixture(kw)
        self.assertTrue(result['runtime_started']);self.assertFalse(result['publication_authorized'])
        self.assertNotIn('tunnel',seen);self.assertNotIn('vault',seen);self.assertEqual(seen.count('first'),1)
        self.assertEqual(vault.read_exact.call_count,2)
        records.clear();seen.clear()
        with self.assertRaisesRegex(p.Blocked,'provider-preparation-absent'):self.run_fixture(kw)
        self.assertNotIn('first',seen)

    def test_transient_after_first_does_not_repeat_root_start_or_provider_writes(self):
        seen,records,kw=self.fixture()
        tunnel=kw['tunnel_factory'](None,None);vault=kw['vault_factory'](None,None,None)
        records.update({'tunnel':j.resource_hash(p.PROJECT,'tunnel',TUNNEL),'vault':j.resource_hash(p.PROJECT,'vault',VAULT)})
        tunnel.resolve_owned=lambda _:TUNNEL
        vault.resolve_owned=lambda _:VAULT
        tunnel.read_token=Mock(return_value='Z'*40)
        vault.read_exact=Mock(return_value=True)
        good=kw['public']();reads=[]
        def public():
            reads.append('first' in seen)
            if 'first' in seen:raise TimeoutError()
            return good
        def first(*a):
            seen.append('first')
            return {'schema_version':1,'project':p.PROJECT,'environment':'staging','infra_sha':INFRA,
                'source_sha':SOURCE,'digest':DIGEST,'api_ready':True,'tunnel_running':True,'publication_verified':False}
        kw.update(mode='first',first=first,public=public)
        with patch.object(p,'IDENTITY_READ_RETRY_DELAYS',(0,0)):
            with self.assertRaisesRegex(p.Blocked,'^public-identity-release-unavailable$'):
                self.run_fixture(kw)
        self.assertEqual(seen.count('first'),1)
        self.assertEqual(reads.count(True),3)
        self.assertNotIn('tunnel',seen);self.assertNotIn('vault',seen)

    def test_cli_receipt_is_independent_of_secret_bearing_controller_result(self):
        from contextlib import redirect_stdout,redirect_stderr
        from io import StringIO
        receipt=p.public_receipt('7',INFRA,SOURCE,DIGEST)
        for extra in ({}, {'private':'SYNTHETIC_SECRET_SHOULD_NOT_APPEAR'}):
            out,err=StringIO(),StringIO()
            with patch.object(p,'admitted',return_value=('7',INFRA,SOURCE)) as admit, \
                 patch.object(p.plan,'image_observation',return_value={'status':'image-attested','digest':DIGEST}), \
                 patch.object(p,'operate',return_value={**receipt,'reader_sha':READER,**extra}), \
                 patch.dict(p.os.environ,{'CLOUDFLARE_API_TOKEN':'SYNTHETIC_SECRET_SHOULD_NOT_APPEAR'}), \
                 redirect_stdout(out),redirect_stderr(err):
                code=p.main()
                self.assertNotIn('CLOUDFLARE_API_TOKEN',admit.call_args.args[0])
            if extra:self.assertEqual(code,1);self.assertEqual(out.getvalue(),'')
            else:self.assertEqual(code,0);self.assertEqual(json.loads(out.getvalue().split(' ',1)[1]),{k:v for k,v in receipt.items() if k not in ('request_id','infra_sha','source_sha','image_digest')})
            self.assertNotIn('SYNTHETIC_SECRET_SHOULD_NOT_APPEAR',out.getvalue()+err.getvalue())

    def test_identity_change_before_provider_blocks(self):
        seen,records,kw=self.fixture()
        good=(None,None,None,{'consumers':{'tactics':'soc1_'+'Q'*43}},3,'etag')
        kw['identity_read']=Mock(side_effect=[good,(None,None,None,{'consumers':{'tactics':'soc1_'+'Z'*43}},4,'new')])
        with self.assertRaisesRegex(p.Blocked,'identity-custody-changed'):self.run_fixture(kw)
        self.assertNotIn('tunnel',seen);self.assertEqual(records,{})

if __name__=='__main__':unittest.main()
