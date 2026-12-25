"""Offline controller proof: no real account, Vault, runner or provider calls."""
import datetime as dt
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import project_registered_consumer_onboard as m
import staging_dispatch as d

INFRA='a'*40;READER='b'*40;SOURCE='c'*40;DIGEST='sha256:'+'d'*64
NOW=dt.datetime.fromisoformat('2026-12-25T10:00:00+00:00')
UID={'id':d.OWNER_ID,'login':d.OWNER,'type':'User'}

class ControllerTests(unittest.TestCase):
    def env(self,mode='reconcile'):
        return {'GITHUB_REPOSITORY':d.REPO,'GITHUB_REPOSITORY_ID':str(d.REPO_ID),'GITHUB_REF':'refs/heads/main',
                'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':INFRA,
                'GITHUB_ACTOR':'github-actions[bot]','GITHUB_TRIGGERING_ACTOR':'github-actions[bot]',
                'PROJECT':m.PROJECT,'MODE':mode,'CONFIRM':m.CONFIRM,'REQUEST_ID':'7','DISPATCH_ISSUE':'8',
                'INFRA_SHA':INFRA,'READER_SHA':READER,'IDENTITY_SHA':SOURCE,'IDENTITY_DIGEST':DIGEST}
    def test_owner_comment_and_current_public_release(self):
        env=self.env();issue={'state':'open','number':8,'user':UID,'author_association':'OWNER'}
        comment={'id':7,'user':UID,'author_association':'OWNER','issue_url':f'https://api.github.com/repos/{d.REPO}/issues/8',
                 'created_at':'2026-12-25T09:59:00Z','updated_at':'2026-12-25T09:59:00Z',
                 'body':f'/shadowops staging identity-consumer-reconcile {m.PROJECT} {INFRA} {READER} {SOURCE} {DIGEST}'}
        def admit(**overrides):
            args=overrides.pop('rows',[issue,comment,{'object':{'sha':INFRA}}])
            return m.admitted({**env,**overrides},now=NOW,call=Mock(side_effect=args),public=lambda:{'service':'shadowops-identity','environment':'staging','source_sha':SOURCE})
        self.assertEqual(admit(),('7',INFRA,READER,SOURCE,DIGEST,'reconcile'))
        for changes in ({'PROJECT':'pawn-action'},{'GITHUB_ACTOR':'evilsysadmin'},{'GITHUB_RUN_ATTEMPT':'2'},
                        {'IDENTITY_DIGEST':DIGEST+';id'},{'rows':[issue,{**comment,'body':comment['body']+' extra'}]},
                        {'rows':[issue,comment,{'object':{'sha':READER}}]}):
            with self.assertRaises((m.Blocked,d.Blocked)):admit(**changes)
    def test_fixed_command_and_exact_redacted_receipt(self):
        script=m.command('inspect-consumer',INFRA,SOURCE,DIGEST,'e'*64)
        self.assertIn(f'sudo --non-interactive {m.WRAPPER} inspect-consumer {m.PROJECT} {INFRA} {SOURCE} {DIGEST}',script)
        self.assertIn('sha256sum --check --status',script)
        self.assertNotIn('ocid1.',script)
        for mode in ('activate','/bin/sh','inspect-consumer;id'):
            with self.assertRaises(m.Blocked):m.command(mode,INFRA,SOURCE,DIGEST,'e'*64)
        count=len(m.REGISTERED_SOURCES)+len(m.ROOT_ONLY_SOURCES)
        base=(f'REGISTERED_CONSUMER_HOST_OK mode=inspect-consumer project={m.PROJECT} infra_sha={INFRA}'
              f' reader_sha={READER} files={count} source_sha={SOURCE} digest={DIGEST}')
        def parse(output,mode='inspect-consumer',state='SUCCEEDED',code=0):
            return m.receipt(state,SimpleNamespace(text=output,exit_code=code),mode,INFRA,READER,SOURCE,DIGEST)
        self.assertEqual(parse(base+' custody=absent active=false'),{'present':False,'active':False})
        for value in (base+' custody=absent active=true',base+' custody=present active=false\nSECRET',base.replace(READER,INFRA)+' custody=present active=true'):
            with self.assertRaises(m.Blocked):parse(value)
        with self.assertRaisesRegex(m.Blocked,'activation-unverified-inspect'):
            parse(base.replace('inspect-consumer','activate-consumer')+' custody=present active=false','activate-consumer')
        with self.assertRaisesRegex(m.Blocked,'host-receipt-unverified-inspect'):
            parse('provider-secret',state='FAILED',code=1)
    def test_discover_identity_reader_only_on_exact_read_only_receipt(self):
        count=len(m.REGISTERED_SOURCES)+len(m.ROOT_ONLY_SOURCES)
        base=(f'REGISTERED_CONSUMER_HOST_OK mode=inspect-consumer project={m.PROJECT} infra_sha={INFRA}'
              f' reader_sha={READER} files={count} source_sha={SOURCE} digest={DIGEST}')
        def parse(text,mode='inspect-consumer'):
            return m.receipt('SUCCEEDED',SimpleNamespace(text=text,exit_code=0),mode,INFRA,None,SOURCE,DIGEST)
        self.assertEqual(parse(base+' custody=present active=true'),{'reader_sha':READER,'present':True,'active':True})
        for raw in (base+' custody=absent active=true',base+' custody=present active=true\nPRIVATE',base.replace(SOURCE,INFRA)+' custody=present active=true'):
            with self.assertRaises(m.Blocked):parse(raw)
        with self.assertRaisesRegex(m.Blocked,'reader-discovery-inspect-only'):
            parse(base.replace('inspect-consumer','activate-consumer')+' custody=present active=true','activate-consumer')

    def test_run_command_posts_once_and_blocks_on_unknown_receipt(self):
        # All OCI objects are synthetic; no provider credentials or real host.
        from types import SimpleNamespace as N
        models=N(**{key:(lambda **kw:N(**kw)) for key in ('CreateInstanceAgentCommandDetails',
            'InstanceAgentCommandTarget','InstanceAgentCommandContent','InstanceAgentCommandSourceViaTextDetails',
            'InstanceAgentCommandOutputViaTextDetails')})
        client=Mock();client.create_instance_agent_command.return_value=N(data=N(id='private-command'))
        client.get_instance_agent_command_execution.return_value=N(data=N(lifecycle_state='FAILED',content=N(exit_code=1,text='PRIVATE')))
        retry=object();sdk=N(compute_instance_agent=N(models=models,ComputeInstanceAgentClient=lambda cfg:client),retry=N(NoneRetryStrategy=lambda:retry))
        with patch.object(m,'verified_run_command_host',return_value=('comp','host')),self.assertRaisesRegex(m.Blocked,'host-receipt-unverified-inspect'):
            m.run_once(sdk,{'region':m.DEFAULT_REGION},'7',('comp','host'),'inspect-consumer',INFRA,READER,SOURCE,DIGEST,'e'*64)
        client.create_instance_agent_command.assert_called_once()
        self.assertIs(client.create_instance_agent_command.call_args.kwargs['retry_strategy'],retry)
        client.get_instance_agent_command_execution.assert_called_once()
        client.reset_mock();client.create_instance_agent_command.side_effect=TimeoutError('PRIVATE')
        with patch.object(m,'verified_run_command_host',return_value=('comp','host')),self.assertRaisesRegex(m.Blocked,'oci-command-submission-unverified-inspect'):
            m.run_once(sdk,{'region':m.DEFAULT_REGION},'7',('comp','host'),'activate-consumer',INFRA,READER,SOURCE,DIGEST,'e'*64)
        client.create_instance_agent_command.assert_called_once();client.get_instance_agent_command_execution.assert_not_called()

    def fixture(self,mode='reconcile'):
        seen=[];custody={'present':False,'version':1};states={'active':False}
        def record(*a,**kw):
            verb=a[4];seen.append(verb)
            if verb=='activate-consumer':states['active']=True
            return {'present':custody['present'],'active':states['active']}
        def read(*a,**kw):
            seen.append('read')
            return {'project':m.PROJECT,'status':'present' if custody['present'] else 'absent','version':custody['version'],'changed':False,'activation':'not-verified'}
        def write(*a,**kw):
            seen.append('cas');self.assertTrue(kw['readers_compatible']())
            changed=not custody['present'];custody['present']=True;custody['version']+=int(changed)
            return {**read(),'changed':changed}
        def restore(*a,**kw):seen.append('restore');return 'f'*64
        kwargs={'sdk':object(),'admit':lambda env:('7',INFRA,READER,SOURCE,DIGEST,mode),
                'sources':lambda *a,**kw:{},'host_find':lambda *a:('private-compartment','private-host'),
                'vault_find':lambda *a:('private-vault','private-key','private-compartment'),
                'run':record,'inspect':read,'write':write,'restore':restore}
        return seen,custody,states,kwargs
    def test_inspect_only_has_no_cas_or_activation(self):
        seen,_,_,kw=self.fixture('inspect')
        with patch.object(m,'config_from_env',return_value={'region':m.DEFAULT_REGION}):result=m.operate({},**kw)
        self.assertEqual(seen,['inspect-consumer','read'])
        self.assertFalse(result['active']);self.assertFalse(result['publication_authorized'])
        self.assertNotIn('private-',str(result))
    def test_restore_before_single_cas_then_active_proof(self):
        seen,_,_,kw=self.fixture()
        with patch.object(m,'config_from_env',return_value={'region':m.DEFAULT_REGION}):result=m.operate({},**kw)
        self.assertEqual(seen,['inspect-consumer','read','restore','cas','inspect-consumer','read','read','inspect-consumer','activate-consumer'])
        self.assertTrue(result['active']);self.assertTrue(result['custody_changed'])
        self.assertFalse(result['publication_authorized'])
        self.assertNotIn('private-',str(result))
    def test_restore_or_host_custody_mismatch_blocks_writes(self):
        for failed in ('restore','host'):
            seen,_,_,kw=self.fixture()
            if failed=='restore':kw['restore']=Mock(side_effect=RuntimeError('PRIVATE'))
            else:kw['run']=lambda *a:{'present':True,'active':False}
            with patch.object(m,'config_from_env',return_value={'region':m.DEFAULT_REGION}),self.assertRaises(m.Blocked) as error:
                m.operate({},**kw)
            self.assertNotIn('PRIVATE',str(error.exception));self.assertNotIn('cas',seen)
            self.assertNotIn('activate-consumer',seen)
    def test_v3_restore_accepts_only_byte_compatible_historical_binding(self):
        old="e"*40
        text=f"IDENTITY_ATLAS_LIFECYCLE_V3_VERIFIED reader_sha={old} backup_sha256="+"f"*64
        def run(*a,validate_receipt):
            return validate_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text=text),READER,'verify')
        compatible=Mock(return_value=True)
        self.assertEqual(m.verify_v3(None,{},'7',READER,'verify',{},infra=INFRA,run=run,compatible=compatible),'f'*64)
        compatible.assert_called_once_with(old,INFRA,root=m.ROOT)
        compatible.return_value=False
        with self.assertRaisesRegex(m.Blocked,'v3-reader-binding'):
            m.verify_v3(None,{},'7',READER,'verify',{},infra=INFRA,run=run,compatible=compatible)

    def test_backup_reader_git_compatibility_rejects_changed_backup_bytes(self):
        import tempfile,subprocess
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            def git(*args):return subprocess.check_output(['git','-C',temp,*args],stderr=subprocess.DEVNULL).decode().strip()
            git('init','-q');git('config','user.name','Fixture');git('config','user.email','fixture@example.invalid')
            for name in m.INSTALLED_READERS:
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('reviewed')
            git('add','.');git('commit','-qm','initial');old=git('rev-parse','HEAD')
            (root/'unrelated.txt').write_text('new policy');git('add','.');git('commit','-qm','unrelated');current=git('rev-parse','HEAD')
            self.assertTrue(m.backup_reader_compatible(old,current,root))
            (root/next(iter(m.INSTALLED_READERS))).write_text('changed backup code')
            git('add','.');git('commit','-qm','changed');changed=git('rev-parse','HEAD')
            with self.assertRaises(subprocess.CalledProcessError):m.backup_reader_compatible(old,changed,root)

    def test_unknown_activation_no_blind_retry(self):
        seen,_,_,kw=self.fixture();original=kw['run']
        def run(*a,**k):
            if a[4]=='activate-consumer':seen.append('activate-consumer');raise TimeoutError('PRIVATE')
            return original(*a,**k)
        kw['run']=run
        with patch.object(m,'config_from_env',return_value={'region':m.DEFAULT_REGION}),self.assertRaises(m.Blocked):m.operate({},**kw)
        self.assertEqual(seen.count('activate-consumer'),1);self.assertEqual(seen.count('cas'),1)

if __name__=='__main__':unittest.main()
