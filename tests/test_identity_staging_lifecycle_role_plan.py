import copy
import datetime as dt
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import identity_staging_lifecycle_role_plan as p
import staging_dispatch as d

SHA='a'*40
NOW=dt.datetime(2026,12,24,16,tzinfo=dt.timezone.utc)
STAMP='2026-12-24T15:59:00Z'
OWNER={'id':d.OWNER_ID,'login':d.OWNER,'type':'User'}
ENV={'GITHUB_REPOSITORY':d.REPO,'GITHUB_REPOSITORY_ID':str(d.REPO_ID),
     'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch',
     'GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':SHA,'GITHUB_ACTOR':'github-actions[bot]',
     'GITHUB_TRIGGERING_ACTOR':'github-actions[bot]','REQUEST_ID':'456',
     'DISPATCH_ISSUE':'123','INFRA_SHA':SHA,'CONFIRM':p.CONFIRM}
ISSUE={'state':'open','number':123,'user':OWNER,'author_association':'OWNER'}
COMMENT={'id':456,'user':OWNER,'author_association':'OWNER',
         'issue_url':f'https://api.github.com/repos/{d.REPO}/issues/123',
         'body':f'/shadowops staging {p.ACTION} {SHA}','created_at':STAMP,'updated_at':STAMP}


class Plan(unittest.TestCase):
    def test_child_admits_only_exact_owner_current_main(self):
        def call(comment=COMMENT,main=SHA):
            return Mock(side_effect=[ISSUE,comment,{'object':{'sha':main}}])
        self.assertEqual(p.admitted(ENV,now=NOW,call=call()),('456',SHA))
        for change in ({'body':COMMENT['body']+' extra'}, {'updated_at':'other'},
                       {'user':{'id':99,'login':d.OWNER,'type':'User'}}):
            with self.assertRaises(d.Blocked):
                p.admitted(ENV,now=NOW,call=call(COMMENT|change))
        with self.assertRaises(d.Blocked):
            p.admitted(ENV,now=NOW,call=call(main='b'*40))
        c=call()
        with self.assertRaises(d.Blocked):
            p.admitted(ENV|{'GITHUB_ACTOR':d.OWNER},now=NOW,call=c)
        c.assert_not_called()

    def test_candidate_principals_child_admits_only_distinct_owner_command(self):
        env=ENV|{'CONFIRM':p.PRINCIPAL_CONFIRM}
        comment=COMMENT|{'body':f'/shadowops staging {p.PRINCIPAL_ACTION} {SHA}'}
        self.assertEqual(p.admitted(env,now=NOW,call=Mock(side_effect=[ISSUE,comment,{'object':{'sha':SHA}}])),('456',SHA))
        with self.assertRaises(d.Blocked):
            p.admitted(env,now=NOW,call=Mock(side_effect=[ISSUE,COMMENT,{'object':{'sha':SHA}}]))
        with self.assertRaises(ValueError):
            p.observe(env,admit=Mock(return_value=('456',SHA)),factory=Mock())

    def test_missing_config_no_client_and_denied_no_details(self):
        admit=Mock(return_value=('456',SHA))
        factory=Mock(side_effect=RuntimeError('sensitive raw data'))
        missing=p.observe({},admit=admit,factory=factory)
        self.assertEqual(missing['status'],'missing-existing-atlas-configuration')
        self.assertEqual(missing['missing_configuration_names'],[
            'IDENTITY_ATLAS_PROJECT_ID','IDENTITY_ATLAS_API_PUBLIC_KEY','IDENTITY_ATLAS_API_PRIVATE_KEY',*p.URI_KEYS])
        partial={k:'private-test-value' for k in p.KEYS}
        partial['ATLAS_API_PRIVATE_KEY']=''
        missing=p.observe(partial,admit=admit,factory=factory)
        self.assertEqual(missing['missing_configuration_names'],['IDENTITY_ATLAS_API_PRIVATE_KEY'])
        self.assertNotIn('private-test-value',str(missing))
        factory.assert_not_called()
        env={k:'private-test-value' for k in p.KEYS}
        report=p.observe(env,admit=admit,factory=factory)
        self.assertEqual(report['status'],'atlas-observation-unverified')
        self.assertNotIn('private-test-value',str(report))
        self.assertNotIn('sensitive raw data',str(report))

    def test_readonly_and_role_classification(self):
        role=p.manager.ROLE_BY_KIND
        role_plan=[(k,{},False) for k in role]
        user_plan=[('runtime','private-path',[{'roleName':role['runtime'],'databaseName':'admin'}],None,role['runtime']),
                   ('inventory','private-path',[{'roleName':'readWrite','databaseName':'shadowops_identity_staging'}],None,role['inventory']),
                   ('backup','private-path',[{'roleName':'readAnyDatabase','databaseName':'admin'}],None,role['backup'])]
        expected=p.lifecycle_payloads()
        client=Mock()
        client.request.side_effect=[expected[0],None,expected[2]|{'actions':[]},expected[3]]
        with patch.object(p.manager,'build_plan',return_value=(role_plan,user_plan)):
            report=p.role_plan(client,'a'*24,['private-uri']*3)
        self.assertEqual(report['existing_assignments'],{'runtime':'collection-scoped','inventory':'database-scoped','backup':'other-not-admitted'})
        self.assertEqual(set(report['versioned_roles'].values()),{'exact','missing','conflict'})
        self.assertFalse(report['effective_privileges_verified'])
        self.assertEqual(report['writes'],0)
        self.assertNotIn('private-path',str(report))
        self.assertTrue(all(c.args[0]=='GET' for c in client.request.call_args_list))
        n=client.request.call_count
        with self.assertRaises(ValueError):
            p.ReadOnly(client).request('POST','private-path',{})
        self.assertEqual(client.request.call_count,n)

    def test_main_readmission(self):
        admit=Mock(side_effect=[('456',SHA),('456','b'*40)])
        env={k:'synthetic-value' for k in p.KEYS}
        with patch.object(p,'role_plan',return_value={'writes':0}):
            with self.assertRaises(ValueError):
                p.observe(env,admit=admit,factory=Mock())


class Prepare(unittest.TestCase):
    def setUp(self):
        self.payloads=p.definition_payloads()
        self.existing={}
        self.calls=[]
        self.client=Mock()
        self.client.request.side_effect=self.request
        self.fence=Mock()
        self.project='a'*24
        self.uris=['synthetic-uri']*3
        self.assignments=dict.fromkeys(('runtime','inventory','backup'),'database-scoped')
        self.private_snapshot=['fixture-principal-and-scope']
        self.observe_patch=patch.object(p,'_read_role_state',side_effect=self.plan)
        self.observe_patch.start()
        self.addCleanup(self.observe_patch.stop)

    def plan(self,client,project,uris):
        assert client is self.client and project==self.project and uris==self.uris
        states={name: 'exact' if name in self.existing and self.existing[name]==role else
                'conflict' if name in self.existing else 'missing' for name,role in self.payloads.items()}
        legacy=set(p.manager.ROLE_BY_KIND.values())
        return ({'existing_assignments':dict(self.assignments),
                 'legacy_roles':{name:state for name,state in states.items() if name in legacy},
                 'versioned_roles':{name:state for name,state in states.items() if name not in legacy},
                 'writes':0,'effective_privileges_verified':False,'journal_verified':False},
                list(self.private_snapshot))

    def request(self,method,path,body=None,allow_missing=False):
        self.calls.append((method,path))
        prefix='/api/atlas/v2/groups/'+self.project+'/customDBRoles/roles'
        if method=='GET':
            assert path.startswith(prefix+'/') and allow_missing
            return copy.deepcopy(self.existing.get(path.split('/')[-1]))
        assert method=='POST' and path==prefix and body==self.payloads[body['roleName']]
        assert body['roleName'] not in self.existing
        self.existing[body['roleName']]=copy.deepcopy(body)
        return copy.deepcopy(body)

    def run_prepare(self):
        return p.prepare_roles(self.client,self.project,self.uris,fence=self.fence,pause=lambda _:None)

    def writes(self):
        return [call for call in self.calls if call[0]!='GET']

    def test_create_only_seven_roles_with_database_scoped_predecessor_no_grants(self):
        result=self.run_prepare()
        self.assertEqual(result['writes'],7)
        self.assertEqual(set(result['created_roles']),set(self.payloads))
        self.assertFalse(result['assignments_changed'])
        self.assertNotIn('fixture-principal-and-scope',str(result))
        self.assertEqual(set(result['existing_assignments'].values()),{'database-scoped'})
        self.assertFalse(result['account_mutation_authorized'])
        self.assertFalse(result['effective_privileges_verified'])
        self.assertFalse(result['journal_verified'])
        self.assertEqual(self.run_prepare()['writes'],0)
        self.assertEqual(len(self.writes()),7)
        self.assertTrue(all(path.endswith('/customDBRoles/roles') for _,path in self.writes()))

    def test_conflicts_and_broad_existing_users_block_before_create(self):
        name=next(iter(self.payloads))
        self.existing[name]={**self.payloads[name],'actions':[]}
        with self.assertRaises(ValueError):self.run_prepare()
        self.existing.clear()
        self.assignments['backup']='other-not-admitted'
        with self.assertRaises(ValueError):self.run_prepare()
        self.assertEqual(self.writes(),[])

    def test_fence_and_changed_assignment_abort_before_next_post(self):
        def changed(method,path,body=None,allow_missing=False):
            result=self.request(method,path,body,allow_missing)
            if method=='POST':self.assignments['runtime']='other-not-admitted'
            return result
        self.client.request.side_effect=changed
        with self.assertRaises(ValueError):self.run_prepare()
        self.assertEqual(len(self.writes()),1)
        self.assignments['runtime']='database-scoped'
        self.fence.side_effect=ValueError('stale revision')
        with self.assertRaises(ValueError):self.run_prepare()
        self.assertEqual(len(self.writes()),1)

    def test_private_user_scope_drift_blocks_even_with_same_public_classification(self):
        def changed(method,path,body=None,allow_missing=False):
            result=self.request(method,path,body,allow_missing)
            if method=='POST':self.private_snapshot.append('changed-scope')
            return result
        self.client.request.side_effect=changed
        with self.assertRaises(ValueError):self.run_prepare()
        self.assertEqual(len(self.writes()),1)
        self.assertEqual(set(self.assignments.values()),{'database-scoped'})

    def test_ambiguous_post_not_retried_and_fresh_observation_recovers(self):
        def lost(method,path,body=None,allow_missing=False):
            result=self.request(method,path,body,allow_missing)
            if method=='POST':raise RuntimeError('private provider response')
            return result
        self.client.request.side_effect=lost
        with self.assertRaises(RuntimeError): self.run_prepare()
        self.assertEqual(len(self.writes()),1)
        self.client.request.side_effect=self.request
        self.assertEqual(self.run_prepare()['writes'],6)
        self.assertEqual(len(self.writes()),7)

    def test_ambiguity_report_never_claims_zero_or_logs_error(self):
        env={k:'synthetic-value' for k in p.KEYS}|{'CONFIRM':p.PREPARE_CONFIRM}
        with patch.object(p,'prepare_roles',side_effect=RuntimeError('sensitive raw data')):
            report=p.observe(env,admit=Mock(return_value=('456',SHA)),factory=Mock())
        self.assertEqual(report['status'],'atlas-role-preparation-unverified')
        self.assertEqual(report['writes'],'unverified')
        self.assertNotIn('sensitive raw data',str(report))

    def test_prepare_child_requires_distinct_exact_owner_request(self):
        env=ENV|{'CONFIRM':p.PREPARE_CONFIRM}
        comment=COMMENT|{'body':f'/shadowops staging {p.PREPARE_ACTION} {SHA}'}
        self.assertEqual(p.admitted(env,now=NOW,call=Mock(side_effect=[ISSUE,comment,{'object':{'sha':SHA}}])),('456',SHA))
        for bad_env,bad_comment in ((ENV,comment),(env,COMMENT),
                                    (env,comment|{'updated_at':'other'})):
            with self.assertRaises(d.Blocked):
                p.admitted(bad_env,now=NOW,call=Mock(side_effect=[ISSUE,bad_comment,{'object':{'sha':SHA}}]))


if __name__=='__main__':
    unittest.main()
