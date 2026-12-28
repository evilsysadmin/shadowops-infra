"""Synthetic first admission: no real provider mutation, host, or user accounts."""
import datetime as dt
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import project_registered_backend_start as s
import project_registered_backend_prepare as p
import project_registered_backend_journal as j
import staging_dispatch as d

INFRA='a'*40;SOURCE='b'*40;OLD='c'*40;DIGEST='sha256:'+'1'*64
UID={'id':d.OWNER_ID,'login':d.OWNER,'type':'User'};BOT={'id':j.BOT_ID,'login':j.BOT,'type':'Bot'}
NOW=dt.datetime.fromisoformat('2026-12-25T10:00:00+00:00')

class StartTests(unittest.TestCase):
    def test_exact_owner_and_successful_prepare_origin(self):
        env={'GITHUB_REPOSITORY':d.REPO,'GITHUB_REPOSITORY_ID':str(d.REPO_ID),'GITHUB_REF':'refs/heads/main',
             'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':INFRA,'GITHUB_ACTOR':'github-actions[bot]',
             'GITHUB_TRIGGERING_ACTOR':'github-actions[bot]','REQUEST_ID':'7','DISPATCH_ISSUE':'8','INFRA_SHA':INFRA,
             'SOURCE_SHA':SOURCE,'PROJECT':p.PROJECT,'CONFIRM':s.CONFIRM,'PREPARE_RUN_ID':'80'}
        issue={'state':'open','number':8,'user':UID,'author_association':'OWNER'}
        url=f'https://api.github.com/repos/{d.REPO}/issues/8'
        comment={'id':7,'user':UID,'author_association':'OWNER','issue_url':url,
                 'created_at':'2026-12-25T09:59:00Z','updated_at':'2026-12-25T09:59:00Z',
                 'body':f'/shadowops staging backend-first {p.PROJECT} {INFRA} {SOURCE} 80'}
        repo={'id':p.backend.target(p.PROJECT)['source_repository_id'],'full_name':'evilsysadmin/'+p.PROJECT,'private':False,'default_branch':'main'}
        run={'id':80,'display_title':f'Registered backend prepare {p.PROJECT} 70','event':'workflow_dispatch','path':j.WORKFLOW,
             'run_attempt':1,'head_branch':'main','head_sha':OLD,'repository':{'id':d.REPO_ID},'head_repository':{'id':d.REPO_ID},
             'actor':BOT,'triggering_actor':BOT,'status':'completed','conclusion':'success','created_at':'2026-12-25T09:41:00Z','updated_at':'2026-12-25T09:48:00Z'}
        prior={'id':70,'issue_url':url,'user':UID,'author_association':'OWNER','created_at':'2026-12-25T09:40:00Z','updated_at':'2026-12-25T09:40:00Z',
               'body':f'/shadowops staging backend-prepare {p.PROJECT} {OLD} {SOURCE}'}
        def admitted(r=run,c=prior,a=True,project=p.PROJECT,source_proof=None,cache=None,latest=SOURCE):
            local_env={**env,'PROJECT':project}
            local_comment={**comment,'body':comment['body'].replace(p.PROJECT,project)}
            local_repo={'id':p.backend.target(project)['source_repository_id'],'full_name':'evilsysadmin/'+project,'private':False,'default_branch':'main'}
            local_run={**r,'display_title':r['display_title'].replace(p.PROJECT,project)}
            local_prior={**c,'body':c['body'].replace(p.PROJECT,project)}
            mock=Mock(side_effect=[issue,local_comment,{'object':{'sha':INFRA}},local_repo,{'object':{'sha':SOURCE}},local_run,local_prior,{'object':{'sha':latest}}])
            options={} if source_proof is None else {'source_proof':source_proof}
            with patch.object(s,'PROJECT',project):
                return s.admitted(local_env,now=NOW,call=mock,ancestry=lambda *_:a,proof_cache=cache,**options)
        self.assertEqual(admitted(),('7',INFRA,SOURCE))
        for r in ({**run,'conclusion':'failure'},{**run,'path':'wrong'}, {**run,'actor':UID},{**run,'run_attempt':2}):
            with self.assertRaises(p.Blocked):admitted(r=r)
        with self.assertRaises(p.Blocked):admitted(c={**prior,'body':prior['body'].replace(SOURCE,OLD)})
        with self.assertRaises(p.Blocked):admitted(a=False)
        # Exact source remains the default; only the Tactical profile can reuse
        # a historical successful preparation with a complete immutable proof.
        historical={**prior,'body':prior['body'].replace(SOURCE,OLD)}
        compatible=Mock(return_value='backend-compatible-ancestor');cache={}
        self.assertEqual(admitted(c=historical,project='tactical-shadowops',source_proof=compatible,cache=cache),('7',INFRA,SOURCE))
        self.assertEqual(compatible.call_count,1)
        self.assertEqual(compatible.call_args.args[:3],('tactical-shadowops',OLD,SOURCE))
        self.assertEqual(admitted(c=historical,project='tactical-shadowops',source_proof=compatible,cache=cache),('7',INFRA,SOURCE))
        self.assertEqual(compatible.call_count,1)
        with self.assertRaisesRegex(p.Blocked,'game-source-superseded'):
            admitted(c=historical,project='tactical-shadowops',source_proof=compatible,cache=cache,latest=OLD)
        for relation in ('source-superseded','backend-inputs-changed','exact-main',None):
            with self.assertRaisesRegex(p.Blocked,'prepare-source-not-admitted'):
                admitted(c=historical,project='tactical-shadowops',source_proof=Mock(return_value=relation),cache={})
        with self.assertRaisesRegex(p.Blocked,'prepare-source-lineage-unverified'):
            admitted(c=historical,project='tactical-shadowops',source_proof=Mock(side_effect=RuntimeError('PRIVATE')),cache={})
        with self.assertRaisesRegex(p.Blocked,'prepare-source-not-admitted'):
            admitted(c=historical,project='tactics-of-matthias',source_proof=compatible)
    def test_exact_first_receipt_and_private_error_redacted(self):
        value={'schema_version':1,'project':p.PROJECT,'environment':'staging','infra_sha':INFRA,'source_sha':SOURCE,'digest':DIGEST,
               'api_ready':True,'tunnel_running':True,'publication_verified':False}
        def read(v):return s.exact_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text='REGISTERED_BACKEND_FIRST_RECEIPT '+json.dumps(v)),INFRA,SOURCE,DIGEST)
        self.assertEqual(read(value),value)
        for bad in ({'api_ready':False},{'publication_verified':True},{'source_sha':OLD},{'private':'secret'}):
            with self.assertRaises(p.Blocked):read({**value,**bad})
        with self.assertRaisesRegex(p.Blocked,'first-release-blocked-rollback-verified'):
            s.exact_receipt('FAILED',SimpleNamespace(exit_code=1,text='REGISTERED_BACKEND_FIRST_RECEIPT_BLOCKED reason=first-release-blocked-rollback-verified'),INFRA,SOURCE,DIGEST)
        with self.assertRaisesRegex(p.Blocked,'first-receipt-unverified-inspect'):
            s.exact_receipt('FAILED',SimpleNamespace(exit_code=1,text='PRIVATE'),INFRA,SOURCE,DIGEST)
    def test_cli_never_serializes_secret_controller_data(self):
        from contextlib import redirect_stdout,redirect_stderr
        from io import StringIO
        receipt={**p.public_receipt('7',INFRA,SOURCE,DIGEST),'runtime_started':True}
        for extra in ({},{'secret':'PRIVATE_SYNTHETIC_PROOF'}):
            out,err=StringIO(),StringIO()
            with patch.object(s,'admitted',return_value=('7',INFRA,SOURCE)) as admit, \
                 patch.object(p.plan,'image_observation',return_value={'status':'image-attested','digest':DIGEST}), \
                 patch.object(s,'operate',return_value={**receipt,'reader_sha':'f'*40,**extra}), \
                 patch.dict(s.os.environ,{'OCI_PRIVATE_KEY':'PRIVATE_SYNTHETIC_PROOF'}),redirect_stdout(out),redirect_stderr(err):
                code=s.main();self.assertNotIn('OCI_PRIVATE_KEY',admit.call_args.args[0])
            if extra:self.assertEqual(code,1);self.assertEqual(out.getvalue(),'')
            else:self.assertEqual(code,0);self.assertEqual(json.loads(out.getvalue().split(' ',1)[1]),{k:v for k,v in receipt.items() if k not in ('request_id','infra_sha','source_sha','image_digest')})
            self.assertNotIn('PRIVATE_SYNTHETIC_PROOF',out.getvalue()+err.getvalue())

    def test_controller_first_mode_explicit(self):
        control=Mock(return_value={'runtime_started':True,'publication_authorized':False})
        admit=Mock();start=Mock();self.assertTrue(s.operate({},admit=admit,start=start,controller=control)['runtime_started'])
        control.assert_called_once_with({},admit=admit,mode='first',first=start)

if __name__=='__main__':unittest.main()
