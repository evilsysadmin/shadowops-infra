"""Tactical saves use their own names everywhere; Tactics keeps its contract."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import project_registered_backend as backend
import project_registered_backend_host_custody as custody

TACTICAL,TACTICS='tactical-shadowops','tactics-of-matthias'
URI='mongodb+srv://fixture:synthetic@sample.mongodb.net/shadowops_{}_staging?tls=true&authSource=admin'

def save_bundle(**changes):
    return {'schema_version':1,'project':TACTICAL,'environment':'staging','mongo_uri':URI.format('tactical'),
            'save_service_credential':'tsc1_'+'q'*43,'tunnel_token':'Z'*40,**changes}

def selected(project,code):
    """Controllers pick their project once, from the environment, at import."""
    env={'PATH':os.environ['PATH'],'PYTHONPATH':str(ROOT/'scripts'),**({} if project is None else {'PROJECT':project})}
    result=subprocess.run([sys.executable,'-B','-c',code],env=env,capture_output=True,text=True,timeout=60,cwd=ROOT)
    if result.returncode:raise AssertionError(result.stderr)
    return json.loads(result.stdout)

NAMES='''import json
import project_registered_backend_mongo as m,project_registered_backend_plan as pl,project_registered_backend_prepare as p
import project_registered_backend_start as s,project_registered_backend_dns as d,project_registered_backend_tunnel_inspect as t
v=m.GameMongoVault
print(json.dumps({"projects":sorted({m.PROJECT,pl.PROJECT,p.PROJECT,s.PROJECT,d.PROJECT,t.PROJECT}),"database":[m.DATABASE,pl.DATABASE],
 "principal":m.PRINCIPAL,"vault":[v.name,v.tags["application"],v.retry_prefix],"image":pl.IMAGE,"dns":[d.HOST,d.GUEST],"identity":p.IDENTITY_RECEIPT}))'''

class TacticalTests(unittest.TestCase):
    def test_no_name_is_shared_between_the_two_games(self):
        a,b=backend.target(TACTICAL),backend.target(TACTICS)
        for key in ('database','service','network','vault_secret','runtime','origin','image','loopback_port','source_repository','source_repository_id','env_prefix'):
            self.assertNotEqual(a[key],b[key],key)
        self.assertEqual(a['origin'],'https://tactical-api-staging.shadowops.dpdns.org')
        self.assertIn("SAVE_ORIGIN='"+a['origin']+"'",(ROOT/'edge/tactical-identity-gate.mjs').read_text())
    def test_controllers_select_one_project_and_default_to_tactics(self):
        mine,other=selected(TACTICAL,NAMES),selected(TACTICS,NAMES)
        self.assertEqual(mine['projects'],[TACTICAL]);self.assertEqual(other['projects'],[TACTICS])
        self.assertEqual(mine['database'],['shadowops_tactical_staging']*2);self.assertEqual(mine['image'],'ghcr.io/evilsysadmin/tactical-api')
        self.assertEqual(mine['identity'],'not-used');self.assertEqual(other['identity'],'active-proof-exact')
        self.assertNotIn('tactics',json.dumps(mine))
        for unknown in (None,'','pawn-action','../x'):self.assertEqual(selected(unknown,NAMES),other)
    def test_tactics_names_are_unchanged(self):
        self.assertEqual(selected(TACTICS,NAMES),{'projects':[TACTICS],'database':['shadowops_tactics_staging']*2,'principal':'shadowops_tactics_stg_',
            'vault':['shadowops-tactics-staging-mongo-candidate','shadowops-tactics','shadowops-tactics-staging-mongo-candidate:'],
            'image':'ghcr.io/evilsysadmin/tactics-api','dns':['tactics-api-staging.shadowops.dpdns.org',['/api/tactics/runs','POST']],'identity':'active-proof-exact'})
    def test_runtime_files_hold_exactly_what_the_save_service_reads(self):
        env=backend.runtime_env(TACTICAL,save_bundle())
        self.assertEqual(env['api.env'],"TACTICAL_MONGODB_URI='"+URI.format('tactical')+"'\nTACTICAL_SAVE_SERVICE_CREDENTIAL='tsc1_"+'q'*43+"'\n")
        for bad in ({'mongo_uri':URI.format('tactics')},{'project':TACTICS},{'save_service_credential':'soc1_'+'q'*43},{'save_service_credential':"tsc1_'"},{'identity_service_proof':'soc1_'+'q'*43}):
            with self.assertRaises(backend.BackendBlocked):backend.runtime_env(TACTICAL,save_bundle(**bad))
        with self.assertRaises(backend.BackendBlocked):backend.runtime_env(TACTICS,save_bundle(project=TACTICS))
    def test_profiles_cannot_be_swapped(self):
        self.assertEqual(backend.PROFILES,{TACTICS:'go-atlas-tunnel-v1',TACTICAL:'save-atlas-tunnel-v1'})
    def test_host_reads_only_the_tactical_bundle_without_identity(self):
        calls=[]
        def runner(args,**kw):
            calls.append(kw['env']['SHADOWOPS_SECRET_NAME'])
            return subprocess.CompletedProcess(args,0,base64.b64encode(json.dumps(save_bundle()).encode()).decode(),'')
        value=custody.read_bound_bundle(TACTICAL,ROOT,locator=lambda:'ocid1.vault.oc1.eu-frankfurt-1.'+'a'*20,sdk=lambda:None,runner=runner)
        self.assertEqual(value,save_bundle());self.assertEqual(calls,['shadowops-tactical-staging-runtime-env'])
    def test_mongo_candidate_carries_its_own_save_credential(self):
        value=selected(TACTICAL,'''import json,project_registered_backend_mongo as m
t={"project_id":"a"*24,"host":"sample.mongodb.net","cluster":"Cluster0"};s=m.review(m.PROJECT)
a,b=m.make_bundle(t,s,set()),m.make_bundle(t,s,set())
bad=[]
for change in ({"save_service_credential":"x"},{"database":"shadowops_tactics_staging"},{"credential":{**a["credential"],"username":"shadowops_tactics_stg_"+a["nonce"]}}):
    try:m.validate({**a,**change},t,s,set());bad.append(True)
    except m.MongoBlocked:pass
print(json.dumps({"ok":m.backend.valid_mongo_uri(m.private_uri(a),s["database"]),"shape":bool(m.backend.SAVE_CREDENTIAL.fullmatch(a["save_service_credential"])),"unique":a["save_service_credential"]!=b["save_service_credential"],"roles":s["database"],"bad":bad}))''')
        self.assertEqual(value,{'ok':True,'shape':True,'unique':True,'roles':'shadowops_tactical_staging','bad':[]})
    def test_tunnel_and_guest_probe_expose_only_the_save_route(self):
        value=selected(TACTICAL,'''import json,re,project_registered_backend_provider as pr,project_registered_backend_dns as d
class C:account="a"*32
t=pr.Tunnel("tactical-shadowops",C());r=re.compile(t.ingress[0]["path"])
good=((401,True),(404,False),(404,False),(404,False));seen=[]
def fetch(rows):
    def one(h,p,m):seen.append((p,m));return rows[len(seen)%4-1]
    return one
import io,contextlib
with contextlib.redirect_stdout(io.StringIO()):
    ok=d.probe(d.HOST,fetch(good),pause=lambda _:None);seen.clear()
    edge=d.probe(d.HOST,fetch(((401,False),)+good[1:]),pause=lambda _:None);seen.clear()
    leak=d.probe(d.HOST,fetch((good[0],(200,False))+good[2:]),pause=lambda _:None)
print(json.dumps({"host":t.host,"routes":[bool(r.match(p)) for p in ("/api/save","/api/ready","/api/release","/readyz","/api/save/x")],"last":t.ingress[-1],"probe":[ok,edge,leak]}))''')
        self.assertEqual(value,{'host':'tactical-api-staging.shadowops.dpdns.org','routes':[True,False,False,False,False],'last':{'service':'http_status:404'},'probe':[True,False,False]})

    def test_prepare_writes_the_save_bundle_without_touching_identity(self):
        value=selected(TACTICAL,'''import json,sys;sys.path.insert(0,"tests")
from unittest.mock import Mock
import test_project_registered_backend_prepare as T
p=T.p;T.URI=T.URI.replace("tactics","tactical");x=T.PrepareTests();seen,records,kw=x.fixture()
token="tsc1_"+"q"*43;mongo={"save_service_credential":token};kept=[]
runtime=kw["vault_factory"]();store=kw["mongo_factory"]();store.load=lambda:mongo
def ensure(owned,bundle,*,fence,record,request_id):fence();kept.append(bundle);record(T.VAULT);return T.VAULT
runtime.ensure=ensure
def forbidden(*a,**k):raise AssertionError("identity")
kw.update(mongo_read=lambda *a,**k:mongo,inspect_identity=forbidden,admit_identity_reader=forbidden,identity_read=forbidden)
out=x.run_fixture(kw)
print(json.dumps({"bundle":sorted(kept[0]),"credential":kept[0]["save_service_credential"]==token,"uri":kept[0]["mongo_uri"]==T.URI,"project":out["project"],"identity":out["identity"],"started":out["runtime_started"],"leak":token in str(out),"order":seen}))''')
        self.assertEqual(value,{'bundle':['environment','mongo_uri','project','save_service_credential','schema_version','tunnel_token'],'credential':True,'uri':True,
            'project':TACTICAL,'identity':'not-used','started':False,'leak':False,'order':['host','tunnel','record-tunnel','record-vault']})

if __name__=='__main__':unittest.main()
