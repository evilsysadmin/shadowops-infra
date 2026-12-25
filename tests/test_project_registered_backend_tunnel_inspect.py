import contextlib
import io
import datetime as dt
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import project_registered_backend_tunnel_inspect as inspect
import project_registered_backend_provider as provider
import staging_dispatch as dispatch

class DiagnosticTests(unittest.TestCase):
    def test_read_only_client_blocks_other_resource_and_token_fetch(self):
        client=inspect.ReadOnlyClient('a'*32,'A'*30,opener=Mock())
        root='/accounts/'+'a'*32+'/cfd_tunnel'
        with patch.object(provider.Client,'call',return_value={'result':{}}) as call:
            for method,path in [('POST',root),('PUT',root),('GET',root+'/123/token'),('GET','/user/tokens'),('GET','/accounts/'+'b'*32+'/cfd_tunnel')]:
                with self.assertRaises(inspect.Blocked):
                    client.call(method,path)
            call.assert_not_called()
            for path in ['/zones?name=staging',root+'?name=tactics',root+'/12345678-1234-1234-1234-123456789abc/configurations']:
                client.call('GET',path)
            self.assertEqual(call.call_count,3)
    def test_redacted_literal_receipt_for_provider_variations(self):
        class Tunnel:
            tunnels='/accounts/a/cfd_tunnel'
            ingress=[{'hostname':'hidden.example','path':'path','service':'http://api:8080'},{'service':'http_status:404'}]
            config={'ingress':ingress,'warp-routing':{'enabled':False}}
            def tunnel(self,owned):return {'status':'inactive','connections':[],'other':'NEVER_PRINT'}
            def zone(self):return 'zone'
            def dns(self,*args):return 'absent'
        t=Tunnel(); t.client=Mock()
        cases=[
            ({'tunnel_id':'owned','source':'cloudflare','version':0,'config':None},'TUNNEL_CONFIGURATION null-config'),
            ({'tunnel_id':'owned','source':'cloudflare','version':0,'config':{}},'TUNNEL_INGRESS absent-or-null'),
            ({'tunnel_id':'owned','source':'cloudflare','version':4,'config':t.config},'TUNNEL_CONFIGURATION exact'),
            ({'tunnel_id':'owned','source':'cloudflare','version':1,'config':{'ingress':[dict(x,originRequest={}) for x in t.ingress],'warp-routing':{'enabled':False}}},'TUNNEL_INGRESS exact-with-empty-origin-request'),
            ({'tunnel_id':'owned','source':'cloudflare','version':0,'config':{'bad':'NEVER_PRINT'}},'TUNNEL_CONFIG_KEYS unexpected'),
            (None,'TUNNEL_CONFIGURATION null-result')]
        for v,marker in cases:
            t.client.call.return_value={'result':v}
            out=io.StringIO()
            with contextlib.redirect_stdout(out):inspect.shape(t,'owned')
            self.assertIn(marker,out.getvalue())
            self.assertNotIn('NEVER_PRINT',out.getvalue())
            self.assertNotIn('hidden.example',out.getvalue())
        t.client.call.side_effect=provider.ProviderHTTPBlocked(404)
        out=io.StringIO()
        with contextlib.redirect_stdout(out):inspect.shape(t,'owned')
        self.assertIn('TUNNEL_CONFIGURATION http-404',out.getvalue())
    def test_child_rechecks_owner_current_sha_and_exact_command(self):
        user={'id':dispatch.OWNER_ID,'login':dispatch.OWNER,'type':'User'}
        infra='a'*40; source='b'*40
        time='2026-12-25T17:00:00Z'; now=dt.datetime.fromisoformat('2026-12-25T17:01:00+00:00')
        env={'GITHUB_REPOSITORY':dispatch.REPO,'GITHUB_REPOSITORY_ID':str(dispatch.REPO_ID),
        'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':infra,
        'GITHUB_ACTOR':'github-actions[bot]','GITHUB_TRIGGERING_ACTOR':'github-actions[bot]','DISPATCH_ISSUE':'123',
        'REQUEST_ID':'456','INFRA_SHA':infra,'SOURCE_SHA':source,'PROJECT':inspect.PROJECT,'CONFIRM':inspect.CONFIRM}
        issue={'number':123,'state':'open','author_association':'OWNER','user':user}
        comment={'id':456,'author_association':'OWNER','user':user,'created_at':time,'updated_at':time,
        'issue_url':f'https://api.github.com/repos/{dispatch.REPO}/issues/123','body':f'/shadowops staging backend-tunnel-inspect {inspect.PROJECT} {infra} {source}'}
        def verify(c=comment,main=infra,game=source):
            return inspect.admit(env,now=now,call=Mock(side_effect=[issue,c,{'object':{'sha':main}},{'object':{'sha':game}}]))
        self.assertEqual(verify(),('456',infra,source))
        for c in [dict(comment,body=comment['body']+' extra'),dict(comment,updated_at='2026-12-25T17:00:01Z'),dict(comment,user={'id':1})]:
            with self.assertRaises(inspect.Blocked):verify(c)
        with self.assertRaises(inspect.Blocked):verify(main=source)
        with self.assertRaises(inspect.Blocked):verify(game=infra)
    def test_real_journal_integration_reads_historical_receipt_without_post(self):
        from test_project_registered_backend_journal import Fake, ENV, NOW, TUNNEL, PROJECT
        ledger_fake=Fake()
        original=inspect.journal.Journal(PROJECT,ENV,call=ledger_fake.call,now=lambda:NOW)
        original.record("tunnel",TUNNEL,fence=lambda:None)
        ledger_fake.run["status"]="completed"
        def journal_factory(project,env,*,read_only):
            return inspect.journal.Journal(project,env,call=ledger_fake.call,now=lambda:NOW,read_only=read_only)
        fake_tunnel=Mock()
        fake_tunnel.resolve_owned.return_value=TUNNEL
        with patch.object(inspect.provider,"Tunnel",return_value=fake_tunnel), patch.object(inspect,"shape") as shape:
            with contextlib.redirect_stdout(io.StringIO()):
                inspect.operate({**ENV,"REQUEST_ID":"999","GITHUB_RUN_ID":"888",
                    "CLOUDFLARE_ACCOUNT_ID":"a"*32,"CLOUDFLARE_API_TOKEN":"a"*30},
                    admitted=lambda e:("fixed","infra","source"),make_journal=journal_factory,make_client=Mock())
            shape.assert_called_once_with(fake_tunnel,TUNNEL)
        self.assertEqual(len(ledger_fake.writes()),1)

    def test_no_receipt_means_no_cloudflare_calls(self):
        ledger=Mock();ledger.lookup.return_value={}; factory=Mock()
        with self.assertRaises(inspect.Blocked):inspect.operate({},admitted=lambda e:('r','i','s'),make_journal=lambda *a,**k:ledger,make_client=factory)
        factory.assert_not_called()

if __name__=='__main__':unittest.main()
