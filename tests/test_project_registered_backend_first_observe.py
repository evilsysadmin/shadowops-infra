"""Fixed read-only OCI result recovery with synthetic command metadata."""
import datetime as dt
import json
from pathlib import Path
import sys
from types import SimpleNamespace as N
import unittest
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import project_registered_backend_first_observe as o
import project_registered_backend_prepare as p
import project_registered_backend_journal as j
import staging_dispatch as d

INFRA='a'*40;OLD='b'*40;SOURCE='c'*40;DIGEST='sha256:'+'1'*64;HASH='d'*64
HOST=('private-compartment','private-instance');ID='ocid1.instanceagentcommand.fixture-example'
LOW=dt.datetime.fromisoformat('2026-12-28T22:00:00+00:00');HIGH=LOW+dt.timedelta(minutes=8);TIME=LOW+dt.timedelta(minutes=1)
NAME='registered-backend-first-81'
OWNER={'id':d.OWNER_ID,'login':d.OWNER,'type':'User'}
BOT={'id':j.BOT_ID,'login':j.BOT,'type':'Bot'}

class ObserveTests(unittest.TestCase):
    def fixture(self,state='FAILED',raw='',exit_code=1):
        command_text=p.first_legacy_text(OLD,SOURCE,DIGEST,HASH)
        summary=N(display_name=NAME,instance_id=HOST[1],instance_agent_command_id=ID,time_created=TIME)
        cmd=N(id=ID,display_name=NAME,compartment_id=HOST[0],target=N(instance_id=HOST[1]),time_created=TIME,
              content=N(source=N(source_type='TEXT',text=command_text,text_sha256=None),output=N(output_type='TEXT')))
        exe=N(instance_agent_command_id=ID,instance_id=HOST[1],display_name=NAME,time_created=TIME,lifecycle_state=state,
              content=N(text=raw,exit_code=exit_code))
        client=Mock();client.list_instance_agent_command_executions.return_value=N(data=[summary],headers={})
        client.get_instance_agent_command.return_value=N(data=cmd)
        client.get_instance_agent_command_execution.return_value=N(data=exe)
        return client,cmd,exe,summary

    def read(self,client):
        result=o.read_result(client,HOST,'81',OLD,SOURCE,DIGEST,LOW,HIGH,hash_wrapper=lambda _:HASH)
        self.assertNotIn(ID,str(result));self.assertNotIn('private-',str(result))
        self.assertNotIn('PRIVATE_FIXTURE',str(result))
        self.assertFalse(any('create' in str(x) or 'cancel' in str(x) for x in client.method_calls))
        return result

    def test_empty_output_is_unknown_not_replay_authorization(self):
        client,_,_,_=self.fixture()
        self.assertEqual(self.read(client),{'state':'FAILED','exit_code':1,'text_present':False,'command_text_verified':True,'command_binding':'exact','root_receipt':'unverified','reason':'not-verified'})

    def test_only_exact_known_marker_passes(self):
        client,_,_,_=self.fixture(raw=p.FIRST_BLOCK_PREFIX+'runtime-bundle-unverified')
        self.assertEqual(self.read(client)['reason'],'runtime-bundle-unverified')
        client,_,_,_=self.fixture(raw=p.FIRST_BLOCK_PREFIX+'runtime-bundle-unverified\nPRIVATE_FIXTURE')
        self.assertEqual(self.read(client)['root_receipt'],'unverified')
        client,_,_,_=self.fixture(state='SUCCEEDED',raw='REGISTERED_BACKEND_FIRST_RECEIPT {invalid',exit_code=0)
        self.assertEqual(self.read(client)['root_receipt'],'unverified')
        receipt={'schema_version':1,'project':p.PROJECT,'environment':'staging','infra_sha':OLD,'source_sha':SOURCE,
                 'digest':DIGEST,'api_ready':True,'tunnel_running':True,'publication_verified':False}
        client,_,_,_=self.fixture(state='SUCCEEDED',raw='REGISTERED_BACKEND_FIRST_RECEIPT '+json.dumps(receipt),exit_code=0)
        self.assertEqual(self.read(client)['root_receipt'],'verified-at-execution')

    def test_wrong_command_or_duplicate_or_unknown_pagination_never_reads_output(self):
        for kind in ('wrong-host','duplicate','wrong-name','wrong-time','wrong-command-time','wrong-compartment'):
            client,cmd,exe,summary=self.fixture()
            if kind=='wrong-host':cmd.target.instance_id='foreign'
            if kind=='duplicate':client.list_instance_agent_command_executions.return_value.data=[summary,summary]
            if kind=='wrong-name':summary.display_name='registered-backend-first-82'
            if kind=='wrong-time':summary.time_created=HIGH+dt.timedelta(seconds=1)
            if kind=='wrong-command-time':cmd.time_created=HIGH+dt.timedelta(seconds=1)
            if kind=='wrong-compartment':cmd.compartment_id='foreign'
            with self.assertRaises(p.Blocked):self.read(client)
            client.get_instance_agent_command_execution.assert_not_called()
        client,_,_,_=self.fixture()
        client.list_instance_agent_command_executions.return_value=N(data=[],headers={'opc-next-page':'repeated'})
        with self.assertRaisesRegex(p.Blocked,'command-pagination-unverified'):self.read(client)

    def test_public_projection_never_serializes_secret_bearing_identifiers_or_unknown_fields(self):
        value={'request_id':'PRIVATE_FIXTURE','first_run_id':'PRIVATE_FIXTURE','first_request_id':'PRIVATE_FIXTURE',
               'infra_sha':'PRIVATE_FIXTURE','source_sha':'PRIVATE_FIXTURE','project':p.PROJECT,'environment':'staging',
               'state':'FAILED','exit_code':1,'text_present':False,'command_text_verified':True,'command_binding':'exact','root_receipt':'unverified','reason':'not-verified',
               'writes':0,'runtime_current_verified':False,'publication_authorized':False}
        result=o.public_observation(value)
        self.assertNotIn('PRIVATE_FIXTURE',str(result));self.assertNotIn('request_id',result)
        self.assertEqual(result['state'],'FAILED');self.assertEqual(result['exit_code'],1)
        for bad in ({'extra':'PRIVATE_FIXTURE'},{'state':'PRIVATE_FIXTURE'},{'reason':'PRIVATE_FIXTURE'},{'exit_code':True},{'publication_authorized':True},{'command_binding':'PRIVATE_FIXTURE'},{'command_text_verified':False},{'root_receipt':'diagnostic-blocked'}):
            with self.assertRaises(p.Blocked):o.public_observation({**value,**bad})

    def test_exact_base64_transport_and_checksum_encodings(self):
        import base64,hashlib
        for form in ('base64-text','sha256-hex','sha256-base64'):
            client,cmd,_,_=self.fixture()
            raw=cmd.content.source.text.encode('utf-8')
            if form=='base64-text':cmd.content.source.text=base64.b64encode(raw).decode('ascii')
            else:
                cmd.content.source.text=None
                checksum=hashlib.sha256(raw)
                cmd.content.source.text_sha256=checksum.hexdigest() if form=='sha256-hex' else base64.b64encode(checksum.digest()).decode('ascii')
            self.assertEqual(self.read(client)['state'],'FAILED')
        client,cmd,_,_=self.fixture();cmd.content.source.text='PRIVATE_FIXTURE';cmd.content.source.text_sha256='f'*64
        result=self.read(client)
        self.assertEqual(result['command_binding'],'present-hash-hex')
        self.assertFalse(result['command_text_verified'])
        self.assertEqual(result['root_receipt'],'unverified')

    def test_metadata_only_diagnostics_do_not_verify_root_receipt(self):
        receipt={'schema_version':1,'project':p.PROJECT,'environment':'staging','infra_sha':OLD,'source_sha':SOURCE,
                 'digest':DIGEST,'api_ready':True,'tunnel_running':True,'publication_verified':False}
        client,cmd,_,_=self.fixture(state='SUCCEEDED',raw='REGISTERED_BACKEND_FIRST_RECEIPT '+json.dumps(receipt),exit_code=0)
        cmd.content.source.text='PRIVATE_FIXTURE'
        result=self.read(client)
        self.assertEqual(result['command_binding'],'present-hash-missing')
        self.assertFalse(result['command_text_verified'])
        self.assertEqual(result['root_receipt'],'matching-output-unverified-command')
        client,cmd,_,_=self.fixture(raw=p.FIRST_BLOCK_PREFIX+'runtime-bundle-unverified')
        cmd.content.source.text='PRIVATE_FIXTURE'
        result=self.read(client)
        self.assertEqual(result['root_receipt'],'diagnostic-blocked')
        self.assertEqual(result['reason'],'runtime-bundle-unverified')
        client,cmd,_,_=self.fixture(raw='PRIVATE_FIXTURE')
        cmd.content.source.text='PRIVATE_FIXTURE'
        self.assertEqual(self.read(client)['root_receipt'],'unverified')

    def test_owner_and_original_run_bound(self):
        project=p.PROJECT;url=f'https://api.github.com/repos/{d.REPO}/issues/8'
        env={'GITHUB_REPOSITORY':d.REPO,'GITHUB_REPOSITORY_ID':str(d.REPO_ID),'GITHUB_REF':'refs/heads/main',
             'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':INFRA,'GITHUB_ACTOR':'github-actions[bot]',
             'GITHUB_TRIGGERING_ACTOR':'github-actions[bot]','REQUEST_ID':'7','DISPATCH_ISSUE':'8','INFRA_SHA':INFRA,
             'SOURCE_SHA':SOURCE,'PROJECT':project,'CONFIRM':o.CONFIRM,'FIRST_RUN_ID':'80'}
        issue={'state':'open','number':8,'user':OWNER,'author_association':'OWNER'}
        moment=lambda t:t.isoformat()
        comment={'id':7,'user':OWNER,'author_association':'OWNER','issue_url':url,
                 'created_at':moment(HIGH),'updated_at':moment(HIGH),
                 'body':f'/shadowops staging backend-first-observe {project} {INFRA} {SOURCE} 80'}
        repo={'id':p.backend.target(project)['source_repository_id'],'full_name':'evilsysadmin/'+project,'private':False,'default_branch':'main'}
        run={'id':80,'display_title':f'Registered backend first {project} 81','event':'workflow_dispatch','path':o.WORKFLOW,
             'run_attempt':1,'head_branch':'main','head_sha':OLD,'repository':{'id':d.REPO_ID},'head_repository':{'id':d.REPO_ID},
             'actor':BOT,'triggering_actor':BOT,'status':'completed','conclusion':'failure','created_at':moment(LOW),'updated_at':moment(HIGH)}
        prior={'id':81,'issue_url':url,'user':OWNER,'author_association':'OWNER','created_at':moment(LOW),'updated_at':moment(LOW),
               'body':f'/shadowops staging backend-first {project} {OLD} {SOURCE} 99'}
        def inspect(r=run,c=prior,a=True):
            call=Mock(side_effect=[issue,comment,{'object':{'sha':INFRA}},repo,r,c])
            return o.admitted(env,now=HIGH,call=call,ancestry=lambda *_:a)
        self.assertEqual(inspect(),('7',INFRA,SOURCE,'80','81',OLD,LOW,HIGH))
        for bad in ({**run,'display_title':f'Registered backend first observe {project} 81'},{**run,'run_attempt':2},{**run,'status':'in_progress'}):
            with self.assertRaises(p.Blocked):inspect(r=bad)
        with self.assertRaises(p.Blocked):inspect(c={**prior,'body':prior['body'].replace(SOURCE,INFRA)})
        with self.assertRaises(p.Blocked):inspect(a=False)

if __name__=='__main__':unittest.main()
