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


if __name__=='__main__':
    unittest.main()
