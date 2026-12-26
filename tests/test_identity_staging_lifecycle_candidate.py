import datetime as dt
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import identity_staging_lifecycle_candidate as candidate
import staging_dispatch as dispatch

INFRA='a'*40
READER='b'*40
DIGEST='c'*64
NOW=dt.datetime(2026,12,24,tzinfo=dt.timezone.utc)
STAMP='2026-12-23T23:59:00Z'
OWNER={'id':dispatch.OWNER_ID,'login':dispatch.OWNER,'type':'User'}


class CandidateEvidenceTests(unittest.TestCase):
    def fixture(self,mode='verify'):
        env={'GITHUB_REPOSITORY':dispatch.REPO,'GITHUB_REPOSITORY_ID':str(dispatch.REPO_ID),
             'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1',
             'GITHUB_SHA':INFRA,'GITHUB_ACTOR':'github-actions[bot]','GITHUB_TRIGGERING_ACTOR':'github-actions[bot]',
             'REQUEST_ID':'456','DISPATCH_ISSUE':'123','INFRA_SHA':INFRA,'READER_SHA':READER,'MODE':mode,
             'CONFIRM':candidate.CONFIRM,'CANDIDATE_ENABLED':'true'}
        issue={'state':'open','number':123,'user':dict(OWNER),'author_association':'OWNER'}
        comment={'id':456,'user':dict(OWNER),'author_association':'OWNER',
                 'issue_url':f'https://api.github.com/repos/{dispatch.REPO}/issues/123',
                 'created_at':STAMP,'updated_at':STAMP,
                 'body':f'/shadowops staging identity-lifecycle-v3-{mode} {INFRA} {READER}'}
        return env,issue,comment

    def test_owner_child_exact_confirmation_and_opt_in(self):
        for mode in candidate.OPERATIONS:
            env,issue,comment=self.fixture(mode)
            call=Mock(side_effect=[issue,comment,{'object':{'sha':INFRA}}])
            self.assertEqual(candidate.admitted(env,now=NOW,call=call),('456',INFRA,READER,mode))
            self.assertEqual(call.call_count,3)
        for key,value in [('CANDIDATE_ENABLED',''),('CONFIRM','wrong'),('GITHUB_ACTOR','evilsysadmin'),
                          ('GITHUB_RUN_ATTEMPT','2'),('MODE','deploy'),('READER_SHA','main'),
                          ('INFRA_SHA','f'*40),('DISPATCH_ISSUE','0')]:
            env,issue,comment=self.fixture()
            env[key]=value
            call=Mock()
            with self.assertRaises((ValueError,TypeError)):
                candidate.admitted(env,now=NOW,call=call)
            call.assert_not_called()

    def test_child_rechecks_owner_unedited_exact_comment_and_live_main(self):
        for change in ({'body':f'/shadowops staging identity-lifecycle-v3-refresh {INFRA} {READER}'},
                       {'body':f'/shadowops staging identity-lifecycle-v3-verify {INFRA} {READER};env'},
                       {'user':{**OWNER,'id':99}},{'updated_at':'2026-12-23T23:59:01Z'},
                       {'issue_url':'https://example.invalid'},{'author_association':'COLLABORATOR'}):
            env,issue,comment=self.fixture()
            call=Mock(side_effect=[issue,{**comment,**change}])
            with self.assertRaises(ValueError): candidate.admitted(env,now=NOW,call=call)
        env,issue,comment=self.fixture()
        call=Mock(side_effect=[issue,comment,{'object':{'sha':'d'*40}}])
        with self.assertRaises(ValueError): candidate.admitted(env,now=NOW,call=call)

    def test_command_is_exact_source_guard_and_only_fixed_operation(self):
        hashes={name:'1'*64 for name in candidate.SOURCES}
        for mode in ('verify','refresh'):
            command=candidate.command(mode,hashes)
            self.assertTrue(command.endswith('sudo --non-interactive '+candidate.WRAPPER+' '+mode+'\n'))
            self.assertEqual(command.count('sudo --non-interactive'),1)
            for path,bits in candidate.SOURCES.values():
                self.assertIn(path,command)
                self.assertIn('0:'+bits,command)
            self.assertIn('sha256sum --check --status',command)
            self.assertNotIn('atlas-backup-v3.json',command)
            self.assertNotIn('backup-vault',command)
        with self.assertRaises(ValueError): candidate.command('refresh;env',hashes)
        with self.assertRaises(ValueError): candidate.command('verify',{})
        hashes[next(iter(hashes))]='evil;env'
        with self.assertRaises(ValueError): candidate.command('verify',hashes)

    def test_compact_oci_transport_preserves_every_guard(self):
        # Actual Bash, fixture-only paths and UID, never sudo or real host files.
        for mode in candidate.OPERATIONS:
            hashes={name:hashlib.sha256(name.encode()).hexdigest() for name in candidate.SOURCES}
            script=candidate.command(mode,hashes)
            self.assertLessEqual(len(script.encode('ascii')),4096)
            self.assertEqual(script.count('check_file '),len(candidate.SOURCES))
            self.assertEqual(script.count('check_dir '),4)
            for name,(path,bits) in candidate.SOURCES.items():
                self.assertIn(f'check_file {path} 0:{bits} {hashes[name]} || blocked',script)
            with tempfile.TemporaryDirectory() as tmp:
                fake=Path(tmp)/'local'
                for directory in (fake,fake/'sbin',fake/'lib',fake/'lib/shadowops'):
                    directory.mkdir()
                    directory.chmod(0o755)
                for name,(path,bits) in candidate.SOURCES.items():
                    file=Path(path.replace('/usr/local',str(fake)))
                    file.write_text(name)
                    file.chmod(int(bits,8))
                wrapper=candidate.ACTIVATE_WRAPPER if mode in candidate.ACTIVATION_MODES else candidate.PREPARE_WRAPPER if mode=='prepare' else candidate.WRAPPER
                script=script.replace('sudo --non-interactive '+wrapper+' '+mode,
                                      "printf '%s\\n' FIXTURE_COMMAND_REACHED")
                script=script.replace('/usr/local',str(fake)).replace('0:755',f'{os.getuid()}:755').replace('0:644',f'{os.getuid()}:644')
                def execute():
                    return subprocess.run(['bash','-c',script],capture_output=True,text=True,timeout=10)
                self.assertEqual(execute().stdout.strip(),'FIXTURE_COMMAND_REACHED')
                # Same bytes but wrong permission; changed bytes; symlink.
                name=next(iter(candidate.SOURCES))
                path,bits=candidate.SOURCES[name]
                file=Path(path.replace('/usr/local',str(fake)))
                file.chmod(0o777)
                self.assertNotEqual(execute().returncode,0)
                file.chmod(int(bits,8))
                file.write_text('changed')
                failed=execute()
                self.assertNotEqual(failed.returncode,0)
                self.assertNotIn('FIXTURE_COMMAND_REACHED',failed.stdout)
                self.assertEqual(failed.stderr.strip(),'LIFECYCLE_V3_HOST_SOURCE_GUARD_BLOCKED')
                file.unlink()
                other=fake/'same-bytes'
                other.write_text(name)
                other.chmod(int(bits,8))
                file.symlink_to(other)
                self.assertNotEqual(execute().returncode,0)
        with patch.object(candidate,'MAX_TEXT_BYTES',100):
            with self.assertRaises(ValueError):
                candidate.command('prepare',hashes)

    def test_diagnostics_do_not_emit_provider_details(self):
        with self.assertRaises(candidate.StageBlocked) as exc:
            candidate.operate({},admit=Mock(side_effect=ValueError('private-fixture')))
        self.assertEqual(str(exc.exception),'owner-admission')
        with self.assertRaises(candidate.StageBlocked) as exc:
            candidate.exact_receipt('FAILED',SimpleNamespace(exit_code=1,
                text='private-fixture\nLIFECYCLE_V3_HOST_SOURCE_GUARD_BLOCKED'),READER,'prepare')
        self.assertEqual(str(exc.exception),'host-source-guard')
        with self.assertRaises(candidate.StageBlocked) as exc:
            candidate.exact_receipt('FAILED',SimpleNamespace(exit_code=1,
                text='IDENTITY_ATLAS_LIFECYCLE_V3_BLOCKED phase=backup reason=application-history'),READER,'refresh')
        self.assertEqual(str(exc.exception),'host-backup-application-history')
        with self.assertRaises(ValueError) as exc:
            candidate.exact_receipt('FAILED',SimpleNamespace(exit_code=1,
                text='IDENTITY_ATLAS_LIFECYCLE_V3_BLOCKED phase=backup reason=private-fixture'),READER,'refresh')
        self.assertNotIn('private-fixture',str(exc.exception))

    def test_prepare_is_literal_root_command_and_exact_candidate_receipt(self):
        hashes={name:'1'*64 for name in candidate.SOURCES}
        command=candidate.command('prepare',hashes)
        self.assertTrue(command.endswith('sudo --non-interactive '+candidate.PREPARE_WRAPPER+' prepare\n'))
        self.assertEqual(command.count('sudo --non-interactive'),1)
        self.assertIn(candidate.PREPARE_WRAPPER,command)
        self.assertNotIn('backup-vault',command)
        output=f'IDENTITY_LIFECYCLE_CANDIDATE_PREPARED reader_sha={READER} source_sha={INFRA} digest=sha256:{DIGEST}'
        self.assertEqual(candidate.exact_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text=output),READER,'prepare'),
                         {'source_sha':INFRA,'digest':'sha256:'+DIGEST})
        for invalid in (output+'\nextra',output.replace(READER,'f'*40),output.replace('source_sha='+INFRA,'source_sha=main')):
            with self.assertRaises(ValueError):
                candidate.exact_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text=invalid),READER,'prepare')
        with patch.object(candidate,'config_from_env',return_value={}):
            receipt=candidate.operate({},admit=lambda env:('456',INFRA,READER,'prepare'),
                sources=lambda *args:hashes,run=lambda *args:{'source_sha':INFRA,'digest':'sha256:'+DIGEST},sdk=Mock())
        self.assertEqual(receipt,
            f'STAGING_DISPATCH_LIFECYCLE_CANDIDATE_PREPARED request_id=456 infra_sha={INFRA} reader_sha={READER} source_sha={INFRA} digest=sha256:{DIGEST}')

    def test_active_backup_rebind_receipt_is_distinct_and_exact(self):
        for status in ('rebound','current'):
            output=f'IDENTITY_LIFECYCLE_ACTIVE_BACKUP_READER status={status} reader_sha={READER} source_sha={INFRA} digest=sha256:{DIGEST}'
            value=candidate.exact_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text=output),READER,'prepare')
            self.assertEqual(value,{'source_sha':INFRA,'digest':'sha256:'+DIGEST,'backup_reader':status})
            for invalid in (output+'\nextra',output.replace(status,'rotated'),output.replace(READER,'f'*40)):
                with self.assertRaises(ValueError):
                    candidate.exact_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text=invalid),READER,'prepare')
            with patch.object(candidate,'config_from_env',return_value={}):
                receipt=candidate.operate({},admit=lambda env:('456',INFRA,READER,'prepare'),
                    sources=lambda *args: {},run=lambda *args:value,sdk=Mock())
            self.assertIn('STAGING_DISPATCH_LIFECYCLE_ACTIVE_BACKUP_READER',receipt)
            self.assertIn('status='+status,receipt)

    def test_activation_receipt_cannot_be_substituted_for_another_phase(self):
        for mode in candidate.ACTIVATION_MODES:
            output=f'IDENTITY_LIFECYCLE_ACTIVATION_OK mode={mode} reader_sha={READER} source_sha={INFRA} digest=sha256:{DIGEST}'
            self.assertEqual(candidate.exact_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text=output),READER,mode),
                             {'source_sha':INFRA,'digest':'sha256:'+DIGEST})
            with self.assertRaises(ValueError):
                candidate.exact_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text=output),READER,'prepare')
            for invalid in (output+'\nextra',output.replace(READER,'f'*40),output.replace('mode='+mode,'mode=deploy')):
                with self.assertRaises(ValueError):
                    candidate.exact_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text=invalid),READER,mode)

    def test_actual_git_source_ancestry_and_unchanged_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def git(*args):
                return subprocess.run(['git','-C',tmp,*args],check=True,capture_output=True).stdout.decode().strip()
            git('init','-q')
            git('config','user.name','fixture')
            git('config','user.email','fixture@example.invalid')
            for path in candidate.SOURCES:
                file=root/path
                file.parent.mkdir(parents=True,exist_ok=True)
                file.write_text('reviewed:'+path)
            git('add','.')
            git('commit','-qm','reviewed')
            reader=git('rev-parse','HEAD')
            (root/'unrelated').write_text('unrelated')
            git('add','.')
            git('commit','-qm','unrelated')
            infra=git('rev-parse','HEAD')
            self.assertEqual(set(candidate.source_admission(reader,infra,root)),set(candidate.SOURCES))
            file=root/next(iter(candidate.SOURCES))
            file.write_text('dirty')
            with self.assertRaises(subprocess.CalledProcessError): candidate.source_admission(reader,infra,root)
            git('add','.')
            git('commit','-qm','changed reader')
            with self.assertRaises(subprocess.CalledProcessError): candidate.source_admission(reader,git('rev-parse','HEAD'),root)
            # Even the previously reviewed pair is stale once the checkout changes.
            with self.assertRaises(ValueError): candidate.source_admission(reader,infra,root)

    def test_oci_host_exact_command_once_and_receipts(self):
        for mode,marker in candidate.MARKERS.items():
            output=f'IDENTITY_ATLAS_LIFECYCLE_V3_{marker} reader_sha={READER} backup_sha256={DIGEST}'
            content=SimpleNamespace(exit_code=0,text=output)
            models=SimpleNamespace(**{name:SimpleNamespace for name in (
                'CreateInstanceAgentCommandDetails','InstanceAgentCommandTarget','InstanceAgentCommandContent',
                'InstanceAgentCommandSourceViaTextDetails','InstanceAgentCommandOutputViaTextDetails')})
            client=SimpleNamespace(create_instance_agent_command=Mock(return_value=SimpleNamespace(data=SimpleNamespace(id='fixture'))),
                get_instance_agent_command_execution=Mock(return_value=SimpleNamespace(data=SimpleNamespace(lifecycle_state='SUCCEEDED',content=content))))
            sdk=SimpleNamespace(compute_instance_agent=SimpleNamespace(models=models,ComputeInstanceAgentClient=lambda cfg:client),
                                retry=SimpleNamespace(NoneRetryStrategy=lambda:'no-retry'))
            hashes={name:'1'*64 for name in candidate.SOURCES}
            with patch.object(candidate,'verified_run_command_host',return_value=('compartment','adopted')):
                self.assertEqual(candidate.run_once(sdk,{'region':candidate.DEFAULT_REGION},'456',READER,mode,hashes),DIGEST)
            client.create_instance_agent_command.assert_called_once()
            kwargs=client.create_instance_agent_command.call_args.kwargs
            self.assertEqual(kwargs['retry_strategy'],'no-retry')
            self.assertEqual(kwargs['create_instance_agent_command_details'].target.instance_id,'adopted')
            for invalid in ('private-fixture',output+'\nprivate-fixture',output.replace(READER,'f'*40),output.replace(marker,'WRONG')):
                with self.assertRaises(ValueError) as err:
                    candidate.exact_receipt('SUCCEEDED',SimpleNamespace(exit_code=0,text=invalid),READER,mode)
                self.assertNotIn('private-fixture',str(err.exception))
            for state,code in [('FAILED',0),('SUCCEEDED',1),('SUCCEEDED',False),('SUCCEEDED',0.0),('SUCCEEDED','0'),('SUCCEEDED',None)]:
                with self.assertRaises(ValueError):
                    candidate.exact_receipt(state,SimpleNamespace(exit_code=code,text=output),READER,mode)

    def test_no_oci_before_admission_and_source_check(self):
        run=Mock()
        with self.assertRaises(ValueError):
            candidate.operate({},admit=Mock(side_effect=ValueError()),run=run)
        run.assert_not_called()
        with self.assertRaises(ValueError):
            candidate.operate({},admit=lambda env:('456',INFRA,READER,'refresh'),
                sources=Mock(side_effect=ValueError()),run=run)
        run.assert_not_called()

    def test_bootstrap_and_workflow_have_no_generic_privilege(self):
        root=Path(__file__).resolve().parents[1]
        policy=(root/'host/identity-staging-lifecycle-v3.sudoers').read_text()
        self.assertIn(candidate.WRAPPER+' refresh, '+candidate.WRAPPER+' verify',policy)
        self.assertNotIn('*',policy)
        self.assertNotIn(' readers',policy)
        self.assertIn(candidate.PREPARE_WRAPPER+' prepare',policy)
        self.assertNotIn(candidate.PREPARE_WRAPPER+' prepare ',policy)
        installer=(root/'host/install-identity-staging-lifecycle-v3.sh').read_text()
        for forbidden in ('systemctl','backup-vault','atlas-backup-v3.json','docker ','--force'):
            self.assertNotIn(forbidden,installer)
        self.assertIn('LIFECYCLE_V3_COMMON_READERS_MISMATCH',installer)
        self.assertIn('merge-base --is-ancestor',installer)
        workflow=(root/'.github/workflows/identity-staging-lifecycle-v3.yml').read_text()
        for required in ("github.actor == 'github-actions[bot]'","github.triggering_actor == 'github-actions[bot]'",
                         "github.run_attempt == '1'","inputs.infra_sha == github.sha",
                         'SHADOWOPS_STAGING_LIFECYCLE_V3_CANDIDATE_ENABLED',
                         'group: shadowops-oci-host-operations','cancel-in-progress: false'):
            self.assertIn(required,workflow)
        self.assertNotIn('actions: write',workflow)
        batch=(root/'host/install-shadowops-staging-operators.sh').read_text()
        self.assertIn('ls-remote --exit-code https://github.com/evilsysadmin/shadowops-infra.git refs/heads/main',batch)
        self.assertIn('install-identity-staging.sh" "$expected" --readers-only',batch)
        self.assertIn('install-identity-staging-lifecycle-v3.sh" "$expected"',batch)
        self.assertNotIn('systemctl',batch)
        self.assertNotIn('docker ',batch)
        common=(root/'host/install-identity-staging.sh').read_text()
        self.assertIn('if [[ "$readers_only" != --readers-only ]]; then\n  install -o root -g root -m 0644 "$repo/host/identity-staging-backup.service"',common)
        self.assertIn('systemctl enable --now shadowops-identity-staging-backup.timer\nfi',common)



if __name__=='__main__': unittest.main()
