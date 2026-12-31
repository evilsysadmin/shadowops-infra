"""Immutable Git tree equality for a fixed save API closure. No network."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock,patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import a1_backend_source_lineage as p
import project_registered_backend_plan as plan
import json,subprocess

A='a'*40;B='b'*40;D='sha256:'+'c'*64;REPO='repos/evilsysadmin/tactical-shadowops'

def row(name,sha,typ='blob'):
    return {'path':name,'sha':sha,'mode':'040000' if typ=='tree' else '100644','type':typ}

def tree(sha,rows):return {'sha':sha,'truncated':False,'tree':rows}

class Evidence:
    def __init__(self):
        self.proof={'status':'ahead','ahead_by':82,'behind_by':0,'base_commit':{'sha':A},'merge_base_commit':{'sha':A}}
        self.source_root='1'*40;self.current_root='2'*40;self.server='3'*40;self.src='4'*40;self.gh='5'*40;self.workflows='6'*40
        dirs=[row('server',self.server,'tree'),row('src',self.src,'tree'),row('.github',self.gh,'tree'),row('.dockerignore','7'*40)]
        self.trees={self.source_root:tree(self.source_root,dirs+[row('art','8'*40,'tree')]),
                    self.current_root:tree(self.current_root,copy.deepcopy(dirs)+[row('art','9'*40,'tree')]),
                    self.server:tree(self.server,[row('Dockerfile','0'*40)]),
                    self.src:tree(self.src,[row('operativeRoster.js','d'*40),row('operativeIdentity.js','e'*40)]),
                    self.gh:tree(self.gh,[row('workflows',self.workflows,'tree')]),
                    self.workflows:tree(self.workflows,[row('api.yml','f'*40),row('save-image-ci.yml','a'*40),row('mongo-save-ci.yml','b'*40)])}
        self.calls=[]
    def call(self,path):
        self.calls.append(path)
        if path==REPO+'/compare/'+A+'...'+B+'?per_page=1':return self.proof
        if path==REPO+'/git/commits/'+A:return {'sha':A,'tree':{'sha':self.source_root}}
        if path==REPO+'/git/commits/'+B:return {'sha':B,'tree':{'sha':self.current_root}}
        if path.startswith(REPO+'/git/trees/'):
            return self.trees[path.rsplit('/',1)[1]]
        if path==REPO+'/git/ref/heads/main':return {'object':{'sha':B}}
        raise AssertionError(path)

class BackendLineageTests(unittest.TestCase):
    def test_exact_main_unchanged_and_tactics_not_expanded(self):
        call=Mock()
        self.assertEqual(p.classify('tactical-shadowops',A,A,call),'exact-main')
        self.assertEqual(p.classify('tactics-of-matthias',A,B,call),'source-superseded')
        call.assert_not_called()
    def test_frontend_changes_do_not_invalidate_exact_backend_inputs(self):
        e=Evidence()
        self.assertEqual(p.classify(p.TACTICAL,A,B,e.call),'backend-compatible-ancestor')
        self.assertFalse(any('recursive=1' in x or '/contents/' in x for x in e.calls))
        self.assertEqual(len([v for v in e.calls if '/compare/' in v]),1)
    def test_changed_server_or_ignore_input_blocks(self):
        for path in ('server','.dockerignore','src','.github'):
            e=Evidence()
            row=next(x for x in e.trees[e.current_root]['tree'] if x['path']==path)
            if path in ('src','.github','server'):
                old=row['sha'];new='c'*40;e.trees[new]=copy.deepcopy(e.trees[old]);e.trees[new]['sha']=new;row['sha']=new
                if path=='src':e.trees[new]['tree'][0]['sha']='0'*40
                elif path=='.github':
                    e.trees[new]['tree'][0]['sha']='7'*40
                    e.trees['7'*40]=copy.deepcopy(e.trees[e.workflows]);e.trees['7'*40]['sha']='7'*40;e.trees['7'*40]['tree'][0]['sha']='0'*40
                else:e.trees[new]['tree'][0]['sha']='0'*40
            else:row['sha']='0'*40
            with self.subTest(path=path):self.assertEqual(p.classify(p.TACTICAL,A,B,e.call),'backend-inputs-changed')
    def test_chapter_data_add_change_remove_or_type_change_is_backend_input(self):
        for change in ('add','edit','remove','symlink'):
            e=Evidence()
            if change!='add':e.trees[e.src]['tree'].append(row('campaignChapters.js','c'*40))
            target=next(x for x in e.trees[e.current_root]['tree'] if x['path']=='src')
            new='9'*40;e.trees[new]=copy.deepcopy(e.trees[e.src]);e.trees[new]['sha']=new;target['sha']=new
            rows=e.trees[new]['tree']
            if change=='add':rows.append(row('campaignChapters.js','b'*40))
            elif change=='edit':rows[-1]['sha']='b'*40
            elif change=='remove':rows.pop()
            else:rows[-1]['mode']='120000'
            with self.subTest(change=change):
                if change=='symlink':
                    with self.assertRaises(p.Blocked):p.classify(p.TACTICAL,A,B,e.call)
                else:self.assertEqual(p.classify(p.TACTICAL,A,B,e.call),'backend-inputs-changed')
        e=Evidence();e.trees[e.src]['tree'].append(row('campaignChapters.js','c'*40))
        self.assertEqual(p.classify(p.TACTICAL,A,B,e.call),'backend-compatible-ancestor')

    def test_divergence_truncation_or_symlink_never_admitted(self):
        for fault in ('diverge','truncate','symlink','wrong-commit','missing-required'):
            e=Evidence()
            if fault=='diverge':e.proof['status']='diverged'
            elif fault=='truncate':e.trees[e.current_root]['truncated']=True
            elif fault=='symlink':e.trees[e.current_root]['tree'][3]['mode']='120000'
            elif fault=='wrong-commit':e.current_root='0'*40
            elif fault=='missing-required':e.trees[e.current_root]['tree'].pop(0)
            with self.subTest(fault=fault),self.assertRaises((p.Blocked,KeyError)):p.classify(p.TACTICAL,A,B,e.call)
    def test_read_only_plan_rechecks_lineage_before_and_after_attestation(self):
        e=Evidence();manifest=json.dumps({'digest':D,'manifests':[{'platform':{'os':'linux','architecture':'arm64'}},{'platform':{'os':'linux','architecture':'amd64'}}]}).encode()
        proc=Mock(side_effect=[subprocess.CompletedProcess([],0,stdout=manifest),subprocess.CompletedProcess([],0,stdout=manifest),subprocess.CompletedProcess([],0,stdout=b'bounded')])
        with patch.object(plan,'PROJECT',p.TACTICAL),patch.object(plan,'IMAGE','ghcr.io/evilsysadmin/tactical-api'):
            result=plan.image_observation(A,call=e.call,runner=proc)
        self.assertEqual(result,{'status':'image-attested','digest':D,'source_lineage':'backend-compatible-ancestor'})
        self.assertEqual(len([x for x in e.calls if '/compare/' in x]),2)
        self.assertIn(A,proc.call_args_list[-1].args[0])
        self.assertIn('evilsysadmin/tactical-shadowops/.github/workflows/api.yml',proc.call_args_list[-1].args[0])
    def test_changed_backend_never_calls_registry(self):
        e=Evidence();e.trees[e.current_root]['tree'][3]['sha']='0'*40;proc=Mock()
        with patch.object(plan,'PROJECT',p.TACTICAL),patch.object(plan,'IMAGE','ghcr.io/evilsysadmin/tactical-api'):
            self.assertEqual(plan.image_observation(A,call=e.call,runner=proc),{'status':'backend-inputs-changed'})
        proc.assert_not_called()

if __name__=='__main__':unittest.main()
