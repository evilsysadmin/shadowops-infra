import copy
import datetime as dt
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import project_registered_backend_dns as d
import project_registered_backend_provider as provider
import staging_dispatch as dispatch
from test_project_registered_backend_provider import Fake as ProviderFake, ACCOUNT, ZONE, ID, DNS, PROJECT

RECORD='c'*32
class Fake(ProviderFake):
    def __init__(self):
        super().__init__();self.deletes=[]
    def call(self,method,path,payload=None):
        if method=='POST' and path==DNS:
            self.calls.append((method,path))
            self.records.append(dict(payload,id=RECORD))
            return {'success':True,'result':self.records[-1].copy()}
        return super().call(method,path,payload)
    def delete_new(self,zone,ident):
        assert zone==ZONE and ident==RECORD
        self.deletes.append(ident);self.records=[]

class DNSReceipt(unittest.TestCase):
    def setUp(self):
        self.cf=Fake()
        self.t=provider.Tunnel(PROJECT,self.cf)
        self.cf.row={'id':ID,'name':self.t.name,'config_src':'cloudflare','deleted_at':None,'status':'healthy','connections':[{'id':'one'}]}
        self.cf.config={'tunnel_id':ID,'source':'cloudflare','version':1,'config':copy.deepcopy(self.t.config)}
        self.fence=Mock()
    def test_create_once_then_idempotent_exact_readback(self):
        self.assertTrue(d.publish(self.t,ID,fence=self.fence,verify=lambda host:True))
        self.assertEqual(self.cf.writes(),[('POST',DNS)])
        self.assertTrue(d.publish(self.t,ID,fence=self.fence,verify=lambda host:True))
        self.assertEqual(self.cf.writes(),[('POST',DNS)])
        self.assertEqual(self.cf.deletes,[])
    def test_first_failed_probe_rolls_back_only_fresh_exact_record(self):
        with self.assertRaisesRegex(d.Blocked,'rollback-verified'):
            d.publish(self.t,ID,fence=self.fence,verify=lambda host:False)
        self.assertEqual(self.cf.deletes,[RECORD]);self.assertEqual(self.cf.records,[])
    def test_existing_or_foreign_dns_never_deleted_or_overwritten(self):
        self.assertTrue(d.publish(self.t,ID,fence=self.fence,verify=lambda host:True))
        with self.assertRaisesRegex(d.Blocked,'existing-dns-unverified-no-write'):
            d.publish(self.t,ID,fence=self.fence,verify=lambda host:False)
        self.cf.records[0]['comment']='foreign'
        with self.assertRaisesRegex(d.Blocked,'dns-not-owned'):
            d.publish(self.t,ID,fence=self.fence,verify=lambda host:True)
        self.assertEqual(self.cf.writes(),[('POST',DNS)]);self.assertEqual(self.cf.deletes,[])
    def test_tunnel_must_be_healthy_exact_have_connections_and_fresh_fence(self):
        self.cf.row['status']='inactive'
        with self.assertRaisesRegex(d.Blocked,'not-healthy'):
            d.publish(self.t,ID,fence=self.fence,verify=lambda host:True)
        self.cf.row['status']='healthy';self.cf.row['connections']=[]
        with self.assertRaisesRegex(d.Blocked,'not-healthy'):
            d.publish(self.t,ID,fence=self.fence,verify=lambda host:True)
        self.cf.row['connections']=[{'id':'one'}];self.fence.side_effect=d.Blocked('changed')
        with self.assertRaisesRegex(d.Blocked,'changed'):
            d.publish(self.t,ID,fence=self.fence,verify=lambda host:True)
        self.assertEqual(self.cf.writes(),[])
    def test_only_exact_signed_origin_403_and_hidden_paths_404_pass(self):
        found=[]
        def sample(host,path,method):
            found.append((path,method))
            return (403,True) if path=='/api/tactics/runs' else (404,False)
        self.assertTrue(d.probe(self.t.host,sample,pause=lambda _:None))
        self.assertEqual(found,[('/api/tactics/runs','POST'),('/api/ready','GET'),('/api/release','GET'),('/','GET')])
        self.assertFalse(d.probe(self.t.host,lambda *_:(200,False),pause=lambda _:None))
        self.assertFalse(d.probe(self.t.host,lambda h,p,m:(403,False) if p=='/api/tactics/runs' else (404,False),pause=lambda _:None))
        self.assertFalse(d.probe(self.t.host,lambda h,p,m:(401,False) if p=='/api/tactics/runs' else (404,False),pause=lambda _:None))
        self.assertFalse(d.probe(self.t.host,lambda *_:(503,False),pause=lambda _:None))
    def test_http_probe_no_redirects_no_response_body(self):
        opener=Mock();reply=Mock();reply.status=403
        reply.headers={"X-ShadowOps-Tactics-Origin-Error":"proof","Content-Type":"application/json","Cache-Control":"no-store"}
        reply.__enter__=Mock(return_value=reply);reply.__exit__=Mock(return_value=False)
        opener.open.return_value=reply
        with patch.object(d.urllib.request,'build_opener',return_value=opener):
            self.assertEqual(d.status(self.t.host,'/api/tactics/runs','POST'),(403,True))
            reply.headers={}
            self.assertEqual(d.status(self.t.host,'/api/tactics/runs','POST'),(403,False))
        reply.read.assert_not_called()
        req=opener.open.call_args.args[0]
        self.assertEqual(req.data,b'{}');self.assertNotIn('Authorization',req.headers)
        with self.assertRaises(d.Blocked):d.status('foreign.invalid','/api/tactics/runs','POST')

class Admission(unittest.TestCase):
    def test_rejects_non_executed_or_stale_first_job(self):
        owner={'id':dispatch.OWNER_ID,'login':dispatch.OWNER,'type':'User'}
        bot={'id':d.journal.BOT_ID,'login':d.journal.BOT,'type':'Bot'}
        infra='a'*40;source='b'*40;old='c'*40
        date='2026-12-25T18:00:00Z'; now=dt.datetime.fromisoformat('2026-12-25T18:01:00+00:00')
        env={'GITHUB_REPOSITORY':dispatch.REPO,'GITHUB_REPOSITORY_ID':str(dispatch.REPO_ID),
        'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':infra,
        'GITHUB_ACTOR':d.journal.BOT,'GITHUB_TRIGGERING_ACTOR':d.journal.BOT,'DISPATCH_ISSUE':'123','REQUEST_ID':'456',
        'INFRA_SHA':infra,'SOURCE_SHA':source,'FIRST_RUN_ID':'789','PROJECT':PROJECT,'CONFIRM':d.CONFIRM}
        issue={'number':123,'state':'open','author_association':'OWNER','user':owner}
        url=f'https://api.github.com/repos/{dispatch.REPO}/issues/123'
        comment={'id':456,'author_association':'OWNER','user':owner,'created_at':date,'updated_at':date,
        'issue_url':url,'body':f'/shadowops staging backend-dns {PROJECT} {infra} {source} 789'}
        prior=dict(comment,id=555,body=f'/shadowops staging backend-first {PROJECT} {old} {source} 777')
        run={'id':789,'display_title':f'Registered backend first {PROJECT} 555','event':'workflow_dispatch',
             'path':d.FIRST_WORKFLOW,'run_attempt':1,'head_branch':'main','head_sha':old,
             'repository':{'id':dispatch.REPO_ID},'head_repository':{'id':dispatch.REPO_ID},
             'actor':bot,'triggering_actor':bot,'status':'completed','conclusion':'success','created_at':date,'updated_at':date}
        repo={'id':d.backend.target(PROJECT)['source_repository_id'],'full_name':'evilsysadmin/'+PROJECT,'private':False,'default_branch':'main'}
        jobs={'total_count':1,'jobs':[{'name':'first','run_id':789,'status':'completed','conclusion':'success'}]}
        def verify(r=run,jobs=jobs,ancestor=True):
            c=Mock(side_effect=[issue,comment,{'object':{'sha':infra}},repo,{'object':{'sha':source}},r,prior,jobs])
            return d.admitted(env,now=now,call=c,ancestry=lambda *_:ancestor)
        self.assertEqual(verify(),('456',infra,source,'789'))
        with self.assertRaises(d.Blocked):verify(r=dict(run,conclusion='failure'))
        with self.assertRaises(d.Blocked):verify(jobs={'total_count':1,'jobs':[dict(jobs['jobs'][0],conclusion='skipped')]})
        with self.assertRaises(d.Blocked):verify(ancestor=False)

if __name__=='__main__':unittest.main()
