import datetime as dt
from pathlib import Path
import sys
import urllib.error
import unittest
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import project_tactics_private_r2_admission as t
import project_private_r2_first_publish as first
import staging_dispatch as dispatch

class Admission(unittest.TestCase):
    def test_exact_dns_job_and_live_proof_required(self):
        owner={'id':dispatch.OWNER_ID,'login':dispatch.OWNER,'type':'User'}
        bot={'id':t.journal.BOT_ID,'login':t.journal.BOT,'type':'Bot'}
        infra='a'*40;source='b'*40;old='c'*40;holding='d'*40;hreq='e'*32;release='releases/'+'f'*16
        date='2026-12-25T18:00:00Z'; now=dt.datetime.fromisoformat('2026-12-25T18:01:00+00:00')
        env={'GITHUB_REPOSITORY':dispatch.REPO,'GITHUB_REPOSITORY_ID':str(dispatch.REPO_ID),
        'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':infra,
        'GITHUB_ACTOR':t.journal.BOT,'GITHUB_TRIGGERING_ACTOR':t.journal.BOT,'DISPATCH_ISSUE':'123','REQUEST_ID':'456',
        'INFRA_SHA':infra,'REVIEWED_INFRA_SHA':infra,'SOURCE_SHA':source,'DNS_RUN_ID':'789','PROJECT':t.PROJECT,
        'HOLDING_SHA':holding,'HOLDING_REQUEST_ID':hreq,'CONFIRM_RELEASE':release,'PRIVATE_R2_FIRST_CONFIRM':first.CONFIRM}
        issue={'number':123,'state':'open','author_association':'OWNER','user':owner}
        url=f'https://api.github.com/repos/{dispatch.REPO}/issues/123'
        comment={'id':456,'author_association':'OWNER','user':owner,'created_at':date,'updated_at':date,
        'issue_url':url,'body':f'/shadowops staging backend-r2-first {t.PROJECT} {infra} {source} {holding} {hreq} {release} 789'}
        prior=dict(comment,id=555,body=f'/shadowops staging backend-dns {t.PROJECT} {old} {source} 77')
        run={'id':789,'display_title':f'Registered backend DNS {t.PROJECT} 555','event':'workflow_dispatch',
             'path':t.DNS_WORKFLOW,'run_attempt':1,'head_branch':'main','head_sha':old,
             'repository':{'id':dispatch.REPO_ID},'head_repository':{'id':dispatch.REPO_ID},
             'actor':bot,'triggering_actor':bot,'status':'completed','conclusion':'success','created_at':date,'updated_at':date}
        repo={'id':t.backend.target(t.PROJECT)['source_repository_id'],'full_name':'evilsysadmin/'+t.PROJECT,'private':False,'default_branch':'main'}
        jobs={'total_count':1,'jobs':[{'name':'dns','run_id':789,'status':'completed','conclusion':'success'}]}
        def verify(r=run,jobs=jobs,ancestor=True,live=True):
            c=Mock(side_effect=[issue,comment,{'object':{'sha':infra}},repo,{'object':{'sha':source}},r,prior,jobs])
            return t.admit(env,now=now,call=c,ancestor=lambda *_:ancestor,live=lambda _:live)
        self.assertEqual(verify(),('456',infra,source,'789',release))
        for kw in ({'r':dict(run,conclusion='failure')},{'jobs':{'total_count':1,'jobs':[dict(jobs['jobs'][0],conclusion='skipped')]}},{'ancestor':False},{'live':False}):
            with self.assertRaises(t.Blocked):verify(**kw)

    def test_probe_frontend_denial_never_reads_body_or_sends_credentials(self):
        opener=Mock()
        error=urllib.error.HTTPError('https://'+t.HOST+'/api/tactics/runs',401,'denied',{},None)
        opener.open.side_effect=error
        self.assertTrue(t.guest_frontend_api(opener=opener))
        request=opener.open.call_args.args[0]
        self.assertEqual(request.data,b'{}')
        self.assertNotIn('Authorization',request.headers);self.assertNotIn('Cookie',request.headers)
        opener.open.side_effect=urllib.error.HTTPError(request.full_url,403,'denied',{},None)
        self.assertFalse(t.guest_frontend_api(opener=opener))

    def test_tactics_context_requires_exact_bot_admission_and_separate_reader(self):
        env={'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_REPOSITORY':first.evidence.REPO,
             'GITHUB_REF':'refs/heads/main','GITHUB_ACTOR':t.journal.BOT,'GITHUB_RUN_ATTEMPT':'1',
             'GITHUB_SHA':'a'*40,'REVIEWED_INFRA_SHA':'a'*40,'PRIVATE_R2_FIRST_CONFIRM':first.CONFIRM,
             'REGISTERED_PAGES_APPLY_ENABLED':'enabled','PROJECT':t.PROJECT,'SOURCE_SHA':'b'*40,
             'HOLDING_SHA':'c'*40,'HOLDING_REQUEST_ID':'d'*32,'CONFIRM_RELEASE':'releases/'+'f'*16,
             'PAGES_PROVISION_TOKEN':'one','PAGES_DEPLOY_TOKEN':'one','CLOUDFLARE_INVENTORY_READ_TOKEN':'three'}
        with patch.object(t,'admit',return_value=('synthetic',)) as verify:
            first.require_context(env);verify.assert_called_once_with(env)
            with self.assertRaises(first.PublicationBlocked):first.require_context(dict(env,GITHUB_ACTOR='evilsysadmin'))
            for changes in ({'PAGES_DEPLOY_TOKEN':'three'},{'PAGES_PROVISION_TOKEN':'three'},
                             {'CLOUDFLARE_INVENTORY_READ_TOKEN':'one'},{'PAGES_PROVISION_TOKEN':''}):
                with self.assertRaises(first.PublicationBlocked):first.require_context(dict(env,**changes))
            verify.assert_called_once_with(env)

if __name__=='__main__':unittest.main()
